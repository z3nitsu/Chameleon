# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe the two Linux directory leases and the durable Windows trial markers."""

from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import stat
from uuid import UUID

from . import boot_artifacts as boot
from . import windows_snapshot as cold
from .controller import Budget, ContainmentRejected
from .controller_lease_observation import _LOCK_ROW
from .host_link_identity import HostLinkIdentityError, _boot_id, _identity, _open_directory, _read_entry, _require_procfs
from .qemu_console_attachment import _FDINFO, _MAX_FDINFO
from .tap_descriptor import _KCMP_FILE, _native_abi
from .windows_deployment import require_operator
from .windows_export_writer import _same
from .windows_inspection_review import _read
from .windows_installer_files import _check_budget
from .windows_machine import _ACTIVE, _present, _retired_name
from .windows_restored_files import _claim_record
from .windows_supervision import SupervisorEnrollment, _Process
from .windows_supervisor_claim import _recheck
from .windows_supervisor_peers import descriptor_links


_ERROR = "Cannot verify the Windows trial reservation and controller leases"


def _require(valid: bool) -> None:
    if not valid:
        raise ContainmentRejected(_ERROR)


def _locked_directory(
    controller: _Process, slot: int, path: PurePosixPath, expected: os.stat_result, budget: Budget,
) -> tuple[int, int]:
    """Inspect fdinfo without opening a workload handle or trying to acquire its lock."""
    with ExitStack() as stack:
        files = _open_directory(stack, "fd", parent=controller.directory)
        info = _open_directory(stack, "fdinfo", parent=controller.directory)
        name = str(slot)
        _require(os.readlink(name, dir_fd=files) == str(path))
        _require(os.path.samestat(os.stat(name, dir_fd=files), expected))
        raw = _read_entry(info, name, _MAX_FDINFO)
        head = _FDINFO.match(raw)
        _require(head is not None and int(head[4]) == expected.st_ino)
        flags = int(head[2], 8)
        _require(flags & (os.O_PATH | os.O_DIRECTORY | os.O_CLOEXEC | os.O_ACCMODE)
                 == os.O_DIRECTORY | os.O_CLOEXEC | os.O_RDONLY)
        # A directory lease on this description has exactly one whole-file write lock.
        tail = raw[head.end():]
        _require(tail.startswith(b"lock:\t") and tail.endswith(b"\n"))
        lock = _LOCK_ROW.fullmatch(tail[6:-1])
        _require(lock is not None)
        blocked, kind, mode, direction, owner, major, minor, inode, start, end = lock.groups()
        _require((blocked, kind, mode, direction, start, end) == (None, b"FLOCK", b"ADVISORY", b"WRITE", b"0", b"EOF"))
        _require(inode is not None and int(owner) == controller.pid and int(inode) == expected.st_ino
                 and (int(major, 16), int(minor, 16)) == (os.major(expected.st_dev), os.minor(expected.st_dev)))
        # Both acquisitions retain a private duplicate for the life of the lease.
        # A fresh open in the original slot cannot stand in for that description.
        copies = []
        for other, target in descriptor_links(files, budget):
            if other == slot or target != str(path):
                continue
            metadata = _read_entry(info, str(other), _MAX_FDINFO)
            if b"lock:" not in metadata:
                continue
            _require(other >= 3 and not copies and metadata == raw)
            _same(controller.pid, controller.pid, _KCMP_FILE, slot, other)
            copies.append(other)
        _require(len(copies) == 1)
        _require(os.readlink(name, dir_fd=files) == str(path) and os.path.samestat(os.stat(name, dir_fd=files), expected))
        _require(_read_entry(info, name, _MAX_FDINFO) == raw)
        return int(head[3]), copies[0]


class TrialReservation:
    """Hold independent path and marker identities across a single observation."""

    def __init__(
        self, stack: ExitStack, *, controller: _Process, trials: Path, registry: Path, state_fd: int,
        reservation_fd: int, enrollment: SupervisorEnrollment, plan: dict, budget: Budget,
    ) -> None:
        require_operator()
        _check_budget(budget)
        _require(_native_abi() and type(controller) is _Process and type(enrollment) is SupervisorEnrollment)
        _require(budget.run_id == enrollment.run_id and controller.pid == enrollment.controller_pid
                 and controller.ticks == enrollment.controller_start_ticks)
        _require(all(type(fd) is int and 3 <= fd < 2**31 for fd in (state_fd, reservation_fd)))
        _require(state_fd != reservation_fd and isinstance(trials, Path) and isinstance(registry, Path))
        self.controller, self.enrollment = controller, enrollment
        self.state_fd, self.reservation_fd = state_fd, reservation_fd
        try:
            vm = plan["lab"]["vm_uuid"]
            _require(type(vm) is str and str(UUID(vm)) == vm and UUID(vm).int != 0)
            _require(plan["require_prelaunch"] is True and enrollment.run_id in plan["control_ids"] + plan["changed_ids"])
            self.state = cold._path(str(trials)) / enrollment.run_id
            parent = cold._path(str(registry))
            _require(not self.state.is_relative_to(parent) and not parent.is_relative_to(self.state))
            self.slot = parent / vm
            self.proc = _open_directory(stack, "/proc")
            _require_procfs(self.proc)
            dirs, flags = boot._linux_flags()
            self.local = boot._directory_chain(str(self.state), os.geteuid(), dirs, stack)
            self.external = boot._directory_chain(str(self.slot), os.geteuid(), dirs, stack)
            for chain in (self.local, self.external):
                _require(len(chain) >= 3 and chain[-1].initial.st_dev == chain[-2].initial.st_dev)
                for item in chain[-2:]:
                    _require(item.initial.st_uid == os.geteuid() and stat.S_IMODE(item.initial.st_mode) == 0o700)
            root = self.local[-1]
            self.state_identity = _identity(root.initial)
            _require(self.state_identity != _identity(self.external[-1].initial))
            raw = _claim_record(root.initial, enrollment.run_id, vm, plan["inputs"]["deployment_sha256"],
                                plan["lab"]["baseline_sha256"])
            _require(sha256(raw).hexdigest() == enrollment.claim_sha256)
            self.retired = _retired_name(enrollment.run_id)
            self.active = _read(stack, self.external[-1], _ACTIVE, flags)
            _require(self.active[1] == raw)
            marker = boot._entry_stat(cold._CLAIM, root.fd)
            _require(stat.S_ISREG(marker.st_mode) and stat.S_IMODE(marker.st_mode) == 0o400
                     and marker.st_dev == root.initial.st_dev and marker.st_uid == os.geteuid()
                     and marker.st_nlink == 1 and marker.st_size == len(raw))
            self.marker = cold._File(cold._open(stack, root.fd, cold._CLAIM, flags), marker), raw
            self.leases = self._sample(budget)
        except TimeoutError:
            raise
        except (HostLinkIdentityError, OSError, ValueError, KeyError, TypeError) as exc:
            raise ContainmentRejected(_ERROR) from exc

    def _sample(self, budget: Budget) -> tuple[tuple[int, int], tuple[int, int]]:
        _check_budget(budget)
        _require(budget.run_id == self.enrollment.run_id and _boot_id(self.proc) == self.enrollment.boot_id)
        self.controller.check(self.proc)
        state = _locked_directory(self.controller, self.state_fd, self.state, self.local[-1].initial, budget)
        slot = _locked_directory(self.controller, self.reservation_fd, self.slot, self.external[-1].initial, budget)
        _recheck(self.local[-1].fd, cold._CLAIM, self.marker)
        _recheck(self.external[-1].fd, _ACTIVE, self.active)
        _require(not _present(self.external[-1].fd, self.retired))
        # swtpm may create its own lock entry in the state directory.
        boot._check_chain(self.local, exact_private=False)
        boot._check_chain(self.external)
        self.controller.check(self.proc)
        budget.check()
        return state, slot

    def check(self, budget: Budget) -> None:
        """Confirm both original leases, both markers and the enrolled controller generation."""
        try:
            _require(self._sample(budget) == self.leases)
        except TimeoutError:
            raise
        except (HostLinkIdentityError, OSError, ValueError) as exc:
            raise ContainmentRejected(_ERROR) from exc
