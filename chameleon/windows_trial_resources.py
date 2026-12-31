# SPDX-License-Identifier: GPL-3.0-or-later
"""Match a paused trial's inherited storage and socket slots to its original reservation."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import os
import socket

from .controller import Budget, ContainmentRejected
from .evidence_manifest import canonical_json
from .windows_boot_assignment import AssignmentSource
from .windows_inspection_channels import InspectionChannels, OriginalChannels
from .windows_supervision import _Process
from .windows_supervisor_arguments import ProviderLayout, TrialProviderLayout
from .windows_supervisor_files import StorageSample, observe_inherited_storage
from .windows_supervisor_sockets import LiveSockets, SocketTable, live_sockets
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

    def _sample(
        self, qemu: _Process, swtpm: _Process, layout: TrialProviderLayout, budget: Budget,
    ) -> tuple[str, StorageSample, LiveSockets]:
        lease = self.reservation
        _require(type(layout) is TrialProviderLayout and type(layout.profile) is TrialProfile)
        _require(type(lease) is TrialReservation and layout.state_fd == lease.state_fd)
        _require(type(qemu) is _Process and type(swtpm) is _Process)
        controller = lease.controller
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
        inherited = ProviderLayout(profile, layout.state_fd, layout.control_fd)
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
