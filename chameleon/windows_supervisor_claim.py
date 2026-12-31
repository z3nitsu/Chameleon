# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe a live controller's reservation and journal without acquiring its locks."""

from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import PurePosixPath
import stat
from typing import TYPE_CHECKING
from uuid import UUID

from . import boot_artifacts as boot
from .config import decode_json_object
from .evidence_manifest import canonical_json
from .windows_inspection_review import _NAMES, _guard, _inventory, _read
from .windows_machine import _ACTIVE, _present, _retired_name
from .windows_snapshot import _File
from .windows_supervisor_pipe import _digest, _require

if TYPE_CHECKING:
    from .windows_supervision import SupervisorEnrollment


def _claim(raw: bytes, enrollment: "SupervisorEnrollment") -> dict:
    # Authenticate the entire record before selecting any registry entry from it.
    _require(sha256(raw).hexdigest() == enrollment.claim_record_sha256)
    data = decode_json_object(raw)
    machine, version = data["vm_uuid"], data["qemu_version"]
    _require(type(machine) is str and len(machine) == 36)
    identifier = UUID(machine)
    _require(identifier.int != 0 and str(identifier) == machine)
    _require(type(version) is list and len(version) == 3
             and all(type(part) is int and 0 <= part < 2**63 for part in version))
    expected = {
        "schema_version": 4, "kind": "windows-paused-claim", "vm_uuid": machine,
        "run_id": enrollment.run_id, "claim_sha256": enrollment.claim_sha256, "qemu_version": version,
        "provider_kind": "supervised", "inspection_policy_sha256": enrollment.inspection_policy_sha256,
    }
    for key in ("deployment_sha256", "snapshot_sha256", "provider_sha256", "trial_sha256"):
        if key != "trial_sha256" or key in data:
            _digest(data[key])
            expected[key] = data[key]
    _require(raw == canonical_json(expected))
    return data


def _check_active(raw: bytes, claim: dict) -> tuple[int, int]:
    _require(sha256(raw).hexdigest() == claim["claim_sha256"])
    marker = decode_json_object(raw)
    device, inode = marker["device"], marker["inode"]
    _require(type(device) is int and 0 <= device < 2**64 and type(inode) is int and 0 < inode < 2**64)
    _require(raw == canonical_json({
        "schema_version": 1, "kind": "windows-restore-claim", "run_id": claim["run_id"],
        "vm_uuid": claim["vm_uuid"], "deployment_sha256": claim["deployment_sha256"],
        "snapshot_sha256": claim["snapshot_sha256"], "device": device, "inode": inode,
    }))
    return device, inode


def _recheck(directory: int, name: str, record: tuple[_File, bytes]) -> None:
    item, raw = record
    item.check(directory, name)
    _require(os.pread(item.fd, len(raw) + 1, 0) == raw)
    item.check(directory, name)


class ControllerClaim:
    """Pin the controller's published files until the retirement reply is sent."""

    def __init__(
        self, stack: ExitStack, journal: PurePosixPath, registry: PurePosixPath, enrollment: "SupervisorEnrollment",
    ):
        self.stack = stack
        self.enrollment = enrollment
        dirs, self.flags = boot._linux_flags()
        self.journal = boot._directory_chain(str(journal), os.geteuid(), dirs, stack)
        root = self.journal[-1]
        _require(stat.S_IMODE(root.initial.st_mode) == 0o700)
        item, raw = _read(stack, root, "claim.json", self.flags)
        claim = _claim(raw, enrollment)
        self.deployment_sha256 = claim["deployment_sha256"]
        self.vm_uuid = claim["vm_uuid"]
        self.provider_sha256 = claim["provider_sha256"]
        self.arguments: dict[str, str] = {}
        self.files = {"claim.json": (item, raw)}
        self.slot = boot._directory_chain(str(registry / claim["vm_uuid"]), os.geteuid(), dirs, stack)
        _require(len(self.slot) >= 3)
        for entry in self.slot[-2:]:
            _require(entry.initial.st_uid == os.geteuid() and stat.S_IMODE(entry.initial.st_mode) == 0o700)
        _require(self.slot[-1].initial.st_dev == self.slot[-2].initial.st_dev)
        self.retired = _retired_name(enrollment.run_id)
        self.active = _read(stack, self.slot[-1], _ACTIVE, self.flags)
        self.state_identity = _check_active(self.active[1], claim)
        self.check()

    def pin_intents(self, providers: tuple[tuple[int, int], ...] | None) -> None:
        """Only an interrupted startup may retire with a prefix of the two guard records."""
        root = self.journal[-1]
        names = _inventory(root.fd, _NAMES[:-1])
        _require(tuple(self.files) == ("claim.json",))
        guards = []
        for name in names[1:]:
            item, raw = _read(self.stack, root, name, self.flags)
            guard = _guard(raw, name.removesuffix(".json"), self.enrollment.run_id, self.enrollment.claim_sha256)
            _require(guard.boot_id == self.enrollment.boot_id and guard.pid != self.enrollment.controller_pid
                     and guard.ticks >= self.enrollment.controller_start_ticks)
            if guards:
                previous = guards[-1]
                _require(guard.pid != previous.pid and guard.ticks >= previous.ticks
                         and guard.arguments != previous.arguments)
            guards.append(guard)
            self.files[name] = (item, raw)
        if providers is not None:
            # The journal publishes swtpm first. Live requests carry QEMU first.
            _require(len(providers) == 2 and tuple((g.pid, g.ticks) for g in reversed(guards)) == providers)
            self.arguments = {"qemu": guards[1].arguments, "swtpm": guards[0].arguments}

    def check(self) -> None:
        slot, root = self.slot[-1].fd, self.journal[-1].fd
        before = boot._state(os.fstat(root), exact=True)
        _recheck(slot, _ACTIVE, self.active)
        for name, record in self.files.items():
            _recheck(root, name, record)
        _require(not _present(slot, self.retired))
        _require(_inventory(root, _NAMES[:-1]) == tuple(self.files))
        boot._check_chain(self.slot)
        boot._check_chain(self.journal, exact_private=False)
        _require(boot._state(os.fstat(root), exact=True) == before)
