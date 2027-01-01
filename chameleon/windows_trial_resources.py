# SPDX-License-Identifier: GPL-3.0-or-later
"""Match a paused trial's inherited storage and socket slots to its original reservation."""

from contextlib import ExitStack
from dataclasses import asdict, dataclass
from hashlib import sha256
import os
import socket
from time import monotonic, sleep

from .boot_artifacts import BootArtifactError
from .controller import Budget, ContainmentRejected
from .evidence_manifest import canonical_json
from .host_link_identity import HostLinkIdentityError, _identity, _open_directory, _read_entry
from .qemu_runtime import QemuRuntimeError, _MAX_STAT, _start_ticks
from .qemu_stream_attachment import QemuStreamAttachmentError
from .tap_descriptor import _KCMP_FILE
from .windows_boot_assignment import AssignmentSource
from .windows_export_writer import _same, _slots, _tables
from .windows_inspection_channels import InspectionChannels, OriginalChannels, _inventory
from .windows_inspection_storage import InspectionStorage
from .windows_inspection_threads import InspectionThreads
from .windows_paused_inspection import _waitable
from .windows_supervision import _Process
from .windows_supervisor_arguments import ProviderLayout, TrialProviderLayout
from .windows_supervisor_files import StorageSample, _sample as _storage_slot, observe_inherited_storage
from .windows_supervisor_sockets import LiveSockets, SocketTable, check_tpm_sockets, live_sockets
from .windows_trial_hardware import TrialProfile
from .windows_trial_leases import TrialReservation


def _require(valid: bool) -> None:
    if not valid:
        raise ContainmentRejected("Windows trial provider resources differ from enrollment")


@dataclass(frozen=True, slots=True, repr=False)
class TrialResources:
    """Observer-owned anchors. Never transfer a workload descriptor to the observer."""

    reservation: TrialReservation
    initial: SocketTable
    expected_inodes: tuple[int, int, int, int]
    assignment: AssignmentSource | None = None

    def __post_init__(self) -> None:
        _require(self.assignment is None or type(self.assignment) is AssignmentSource)
        expected = self.expected_inodes
        _require(type(expected) is tuple and len(expected) == 4
                 and all(type(inode) is int and 0 < inode < 2**32 for inode in expected))
        _require(len(set(expected)) == len(self.initial) == len(dict(self.initial)) == 4)
        _require({identity[1] for _, identity in self.initial} == set(expected))

    def observe(self, qemu: _Process, swtpm: _Process, layout: TrialProviderLayout, budget: Budget) -> str:
        """Return a private comparison digest, without claiming that socket peers were verified."""
        return self._sample(qemu, swtpm, layout, budget)[0]

    def _layout(self, layout: TrialProviderLayout) -> ProviderLayout:
        lease = self.reservation
        _require(type(layout) is TrialProviderLayout and type(layout.profile) is TrialProfile)
        _require(type(lease) is TrialReservation and layout.state_fd == lease.state_fd)
        profile = layout.profile.restored
        # The four original sockets also include the endpoint kept by the controller.
        launches = (
            profile.code_fd, profile.vars_fd, profile.disk_fd, layout.state_fd,
            lease.reservation_fd, layout.profile.writer_fd, *(slot for slot, _ in self.initial),
            *(duplicate for _, duplicate in lease.leases),
        )
        _require(len(launches) == len(set(launches)) == 12)
        _require(layout.profile.assignment == self.assignment)
        if self.assignment is not None:
            _require(self.assignment.fd not in launches)
        # QEMU owns both of these endpoints. Membership alone cannot identify
        # which one the controller originally paired with the monitor.
        by_inode = {identity[1]: slot for slot, identity in self.initial}
        _, monitor, link, control = self.expected_inodes
        _require((profile.monitor_fd, profile.tpm_fd, layout.control_fd)
                 == (by_inode[monitor], by_inode[link], by_inode[control]))
        return ProviderLayout(profile, layout.state_fd, layout.control_fd)

    def _wait_tpm_idle(self, swtpm: _Process, layout: TrialProviderLayout, budget: Budget) -> None:
        """Wait for two idle samples before inspecting every descriptor after exec."""
        inherited = self._layout(layout)
        lease = self.reservation
        _require(type(swtpm) is _Process and self.assignment is not None)
        _require(lease.controller.pid == os.getpid() and swtpm.pid != os.getpid())
        lease.check(budget)
        control = dict(self.initial)[inherited.control_fd]
        limit = Budget(budget.run_id, min(budget.deadline, monotonic() + 4), budget.cancellation)
        previous = False
        try:
            with ExitStack() as stack:
                directory = _open_directory(stack, "fd", parent=swtpm.directory)
                while True:
                    limit.check()
                    swtpm.check(lease.proc, parent=lease.controller.pid)
                    _require(_waitable(swtpm.pidfd))
                    _require(_identity(os.stat(str(inherited.control_fd), dir_fd=directory)) == control)
                    _require(_identity(os.stat(str(inherited.state_fd), dir_fd=directory)) == lease.state_identity)
                    raw = _read_entry(swtpm.directory, "stat", _MAX_STAT)
                    _require(_start_ticks(raw, swtpm.pid) == swtpm.ticks)
                    state = raw.rpartition(b") ")[2].split()[0]
                    _require(state in (b"R", b"S", b"D"))
                    swtpm.check(lease.proc, parent=lease.controller.pid)
                    limit.check()
                    # Sleeping is a scheduling hint only. All handoff checks still run in full.
                    if previous and state == b"S":
                        return
                    previous = state == b"S"
                    sleep(min(0.025, max(0, limit.deadline - monotonic())))
        except TimeoutError:
            raise
        except (HostLinkIdentityError, QemuRuntimeError, QemuStreamAttachmentError, OSError, ValueError, OverflowError) as exc:
            raise ContainmentRejected("Cannot confirm Windows TPM startup") from exc

    def check_tpm_handoff(
        self, swtpm: _Process, layout: TrialProviderLayout, pipe: tuple[int, int], budget: Budget,
    ) -> None:
        """Check the first transfer while the controller still owns both QEMU sockets."""
        inherited = self._layout(layout)
        lease = self.reservation
        controller = lease.controller
        _require(type(swtpm) is _Process and self.assignment is not None)
        _require(controller.pid == os.getpid() and swtpm.pid != controller.pid)
        lease.check(budget)
        try:
            swtpm.check(lease.proc, parent=controller.pid)
            with ExitStack() as stack:
                group = InspectionThreads.hold(stack, swtpm.directory, swtpm.pid, budget)
                before = _tables(group, budget)
                check_tpm_sockets(controller.directory, swtpm.directory, inherited.control_fd, self.initial, budget)
                state = inherited.state_fd
                p = inherited.profile
                storage = InspectionStorage(p.code_fd, p.vars_fd, p.disk_fd, state, self.assignment)
                slots = _open_directory(stack, "fd", parent=swtpm.directory)
                sockets, _ = _inventory(swtpm.directory, slots, budget, "swtpm", storage)
                _require(sockets == {inherited.control_fd: self.expected_inodes[3]})
                _require(not _slots(swtpm.directory, pipe, budget, reader=None))
                held = _storage_slot(controller.directory, state, expected=lease.state, size=None, controller=True)
                child = _storage_slot(swtpm.directory, state, expected=lease.state, size=None, controller=False)
                _require(held.metadata[:2] == lease.state_identity and held.metadata == child.metadata)
                _require(held.mount == child.mount and (held.flags ^ child.flags) & ~os.O_CLOEXEC == 0)
                _same(controller.pid, swtpm.pid, _KCMP_FILE, state, state)
                _require(_tables(group, budget) == before)
            swtpm.check(lease.proc, parent=controller.pid)
        except TimeoutError:
            raise
        except (BootArtifactError, HostLinkIdentityError, QemuStreamAttachmentError, OSError, ValueError, OverflowError) as exc:
            raise ContainmentRejected("Cannot confirm Windows TPM descriptor transfer") from exc
        lease.check(budget)

    def _sample(
        self, qemu: _Process, swtpm: _Process, layout: TrialProviderLayout, budget: Budget,
    ) -> tuple[str, StorageSample, LiveSockets]:
        _require(type(qemu) is _Process and type(swtpm) is _Process)
        inherited = self._layout(layout)
        lease = self.reservation
        controller = lease.controller
        lease.check(budget)
        for process in (qemu, swtpm):
            process.check(lease.proc, parent=controller.pid)
        storage = observe_inherited_storage(
            controller, qemu, swtpm, inherited, state=lease.state, state_identity=lease.state_identity, budget=budget,
            assignment=self.assignment,
        )
        sockets = live_sockets(
            controller.directory, qemu.directory, swtpm.directory, inherited, self.initial, budget,
        )
        for process in (qemu, swtpm):
            process.check(lease.proc, parent=controller.pid)
        lease.check(budget)
        record = {
            "kind": "windows-trial-resources", "schema_version": 1,
            "claim_record_sha256": lease.enrollment.claim_record_sha256,
            "boot_id": lease.enrollment.boot_id, "run_id": budget.run_id,
            "controller": [controller.pid, controller.ticks], "qemu": [qemu.pid, qemu.ticks],
            "swtpm": [swtpm.pid, swtpm.ticks], "leases": lease.leases,
            "state_fd": lease.state_fd, "reservation_fd": lease.reservation_fd,
            "writer_fd": layout.profile.writer_fd, "storage": [asdict(item) for item in storage],
            "expected_inodes": self.expected_inodes, "initial_sockets": self.initial, "live_sockets": sockets,
        }
        if self.assignment is not None:
            record.update(schema_version=2, assignment=self.assignment.as_record())
        return sha256(canonical_json(record)).hexdigest(), storage, sockets

    def confirm_channels(
        self, qemu: _Process, swtpm: _Process, layout: TrialProviderLayout, budget: Budget, *,
        controller: socket.socket, original: OriginalChannels, current: InspectionChannels,
        previous: InspectionChannels | None, observed_sha256: str,
    ) -> None:
        """Match a fresh controller peer measurement to the independent resource sample."""
        _require(type(original) is OriginalChannels and type(current) is InspectionChannels)
        _require(previous is None or type(previous) is InspectionChannels)
        _require(isinstance(controller, socket.socket) and self.reservation.controller.pid == os.getpid())
        original.check(current, previous)
        digest, storage, sockets = self._sample(qemu, swtpm, layout, budget)
        _require(type(observed_sha256) is str and observed_sha256 == digest)
        _require(current.generations == ((qemu.pid, qemu.ticks), (swtpm.pid, swtpm.ticks)))
        _require(len(current.threads) == len(current.storage) == len(current.data_slots) == 2)
        _require(all(role in roster for role, roster in zip(current.generations, current.threads, strict=True)))
        pairs = current.monitor, current.control, current.data
        _require(all(pair.namespace == original.namespace.identity
                     and pair.namespace_cookie == current.monitor.namespace_cookie for pair in pairs))
        _require(self.expected_inodes == (
            current.monitor.broker.inode, current.monitor.peer.inode,
            current.control.broker.inode, current.control.peer.inode,
        ))
        local, emulator, tpm = sockets
        _require(controller.fileno() == local[0][0] and local[0][1][1] == current.monitor.broker.inode)
        # Both negotiated data slots are dynamic. Their socket identities must
        # be the two additional endpoints that the outside observer measured.
        qdata, tdata = current.data_slots
        _require(dict(emulator).get(qdata, (None, None))[1] == current.data.broker.inode)
        _require(dict(tpm).get(tdata, (None, None))[1] == current.data.peer.inode)
        _require(len({end.inode for pair in pairs for end in (pair.broker, pair.peer)}) == 6)
        _require(len({end.cookie for pair in pairs for end in (pair.broker, pair.peer)}) == 6)
        for item in storage:
            rows = current.storage[1 if item.number == layout.state_fd else 0]
            expected = (item.number, *item.metadata[:2], item.mount, item.flags)
            _require(tuple(row for row in rows if row[0] == item.number) == (expected,))
        budget.check()
