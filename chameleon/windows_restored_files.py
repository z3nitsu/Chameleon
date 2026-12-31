# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind one private, writable Windows restore before handing it to a provider."""

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import re
import stat
from time import monotonic

from . import boot_artifacts as boot
from . import windows_snapshot as cold
from .config import ConfigurationError
from .controller import Budget
from .evidence_manifest import canonical_json
from .windows_deployment import read_deployment
from .windows_gpt import has_windows_partitions, inspect_gpt
from .windows_inspection_capacity import InspectionResources
from .windows_installer import RestoredProfile
from .windows_installer_files import _channel, _check_budget, _file_states, _verify_bytes
from .windows_machine import _ACTIVE, MachineClaim, MachineSlot
from .windows_study_trial import TrialClaim


_TPM = "tpm2-00.permall"
_ERROR = "Windows restore is unsafe, already claimed or inconsistent with the pinned state"


def _require(condition: bool) -> None:
    if not condition:
        raise ConfigurationError(_ERROR)


def _channels(profile: RestoredProfile) -> tuple[tuple[int, int], tuple[int, int]]:
    channels = (_channel(profile.monitor_fd), _channel(profile.tpm_fd))
    _require(channels[0] != channels[1])
    return channels


@dataclass(slots=True)
class _StoppedTPM:
    """After retirement keep the exact lock entry, or its absence, through publication."""

    lifetime: ExitStack
    pinned: bool = False
    lock: cold._File | None = None

    def pin(self, directory: int, present: bool) -> None:
        _require(not self.pinned)
        if present:
            _, flags = boot._linux_flags()
            with ExitStack() as pending:
                self.lock = cold._pin_tpm_lock(pending, directory, flags)
                self.lifetime.enter_context(pending.pop_all())
        self.pinned = True

    def check(self, directory: int, present: bool) -> None:
        if self.pinned:
            _require(present == (self.lock is not None))
            if self.lock is not None:
                self.lock.check(directory, ".lock")
        elif present:
            # A live swtpm may legitimately hold the lock before retirement.
            cold._tpm_lock_info(directory)


@dataclass(frozen=True, slots=True)
class RestoredFiles:
    """Keep the context open through confirmed retirement of QEMU and the TPM."""

    profile: RestoredProfile
    _chain: list[boot._Directory]
    _files: dict[str, cold._File]
    _states: tuple[tuple[int, ...], ...]
    _peers: tuple[tuple[int, int], tuple[int, int]]
    _tpm_sha256: str
    _budget: Budget
    _reservation: MachineClaim
    _stopped: _StoppedTPM

    @property
    def claim_sha256(self) -> str:
        """Pin to retain in the controller journal before child handoff."""
        return sha256(self._reservation.record).hexdigest()

    @property
    def reservation_fd(self) -> int:
        """Report the locked registry slot number to the observer. Never pass this handle to a child."""
        return self._reservation.slot.fd

    @property
    def state_fd(self) -> int:
        """Directory descriptor for the TPM child's inherited state directory."""
        return self._chain[-1].fd

    def _check(self, *, handoff: bool, stopping: bool = False) -> None:
        import fcntl

        self._budget.check()
        self._reservation.check()
        directory = self.state_fd
        boot._check_chain(self._chain, exact_private=False)
        names = cold._inventory(directory, extra=cold._CLAIM)
        tpm_locked = handoff and ".lock" in names
        if stopping:
            self._stopped.pin(directory, tpm_locked)
        self._stopped.check(directory, tpm_locked)
        if tpm_locked:
            names.remove(".lock")
        _require(names == self._files.keys())
        for name, item in self._files.items():
            if name == _TPM and tpm_locked:
                # swtpm reapplies the private mode on startup, changing ctime.
                # Revalidate all other metadata and the bytes between two
                # exact checks of the held descriptor and directory entry.
                old, now = item.info, os.fstat(item.fd)
                _require(boot._identity(now) == boot._identity(old) and now.st_nlink == old.st_nlink
                         and now.st_size == old.st_size and now.st_mtime_ns == old.st_mtime_ns)
                item = cold._File(item.fd, now)
                item.check(directory, name)
                _verify_bytes(item.fd, now.st_size, self._tpm_sha256, self._budget)
            item.check(directory, name)
        _require(_file_states(self.profile) == self._states)
        # A fresh open of the same inode would pass metadata checks. Reassert
        # each lease while a separate duplicate still owns the original lock.
        for fd in (directory, self.profile.disk_fd, self.profile.vars_fd):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not handoff:
            _require(_channels(self.profile) == self._peers)
        if self._stopped.pinned:
            self._stopped.check(directory, ".lock" in cold._inventory(directory, extra=cold._CLAIM))
        self._reservation.check()
        self._budget.check()

    def recheck(self) -> None:
        """Verify paths, files and unused channels before child handoff."""
        try:
            self._check(handoff=False)
        except TimeoutError:
            raise
        except (boot.BootArtifactError, OSError):
            raise ConfigurationError(_ERROR) from None

    def recheck_files(self) -> None:
        """Revalidate prelaunch storage. The controller verifies live channel peers."""
        try:
            self._check(handoff=True)
        except TimeoutError:
            raise
        except (boot.BootArtifactError, OSError):
            raise ConfigurationError(_ERROR) from None

    def verify_stopped(self, deployment: Path, deployment_sha256: str, snapshot_sha256: str) -> None:
        """After both exits, hold the TPM and disk locks and verify bytes without releasing the UUID."""
        import fcntl

        try:
            self._check(handoff=True, stopping=True)
        except TimeoutError:
            raise
        except (boot.BootArtifactError, OSError):
            raise ConfigurationError(_ERROR) from None
        plan = read_deployment(deployment, deployment_sha256)["deployment"]
        _require(self._reservation.record == _claim_record(
            os.fstat(self.state_fd), self._budget.run_id, plan["vm_uuid"], deployment_sha256, snapshot_sha256,
        ))
        for fd in (self.profile.disk_fd, self.profile.vars_fd):
            cold._range_lock(fd, fcntl.F_WRLCK)
        _verify_bytes(self.profile.code_fd, self.profile.code_bytes, plan["inputs"]["uefi_code"]["sha256"], self._budget)
        _, actual = cold._snapshot_manifest(self._files, plan, deployment_sha256, self._budget)
        _require(actual == snapshot_sha256)
        _check_layout(self._files["disk.raw"])
        self.recheck_files()


def _validate_claim(run_id: str, snapshot_sha256: str) -> None:
    _require(type(run_id) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", run_id) is not None)
    _require(type(snapshot_sha256) is str and boot._SHA256.fullmatch(snapshot_sha256) is not None)


def _claim_record(
    directory: os.stat_result, run_id: str, vm_uuid: str, deployment_sha256: str, snapshot_sha256: str,
) -> bytes:
    return canonical_json({
        "schema_version": 1, "kind": "windows-restore-claim", "run_id": run_id,
        "vm_uuid": vm_uuid, "deployment_sha256": deployment_sha256, "snapshot_sha256": snapshot_sha256,
        "device": directory.st_dev, "inode": directory.st_ino,
    })


def _check_layout(disk: cold._File) -> None:
    layout = inspect_gpt(disk.fd, disk.info.st_size)
    _require(has_windows_partitions(layout))


def _check_trial_copy(
    trial: TrialClaim, chain: list[boot._Directory], files: dict[str, cold._File],
    state: str, run_id: str, vm_uuid: str, deployment_sha256: str, snapshot_sha256: str,
) -> None:
    # Match the assignment to the held directory, even after an earlier read-only check.
    parent, root = chain[-2:]
    _require(parent.initial.st_dev == root.initial.st_dev and parent.initial.st_uid == os.geteuid()
             and stat.S_IMODE(parent.initial.st_mode) == 0o700)
    _require(trial.matches(
        state, run_id, vm_uuid, deployment_sha256, snapshot_sha256,
        cold._copy_identity(parent.fd, root.fd, files),
    ))


def verify_claimed_restore(
    state: str, deployment: Path, deployment_sha256: str, snapshot_sha256: str, run_id: str,
) -> dict[str, object]:
    """Compare a consumed copy to its cold pin after independent shutdown verification."""
    return _check_claimed_restore(state, deployment, deployment_sha256, snapshot_sha256, run_id)


def retire_claimed_restore(
    state: str, deployment: Path, deployment_sha256: str, snapshot_sha256: str, run_id: str, *,
    registry: Path | str, claim_sha256: str, confirm_processes_retired: bool,
) -> dict[str, object]:
    """Release only an independently retired, unchanged paused restore."""
    _require(confirm_processes_retired is True and isinstance(claim_sha256, str)
             and boot._SHA256.fullmatch(claim_sha256) is not None)
    return _check_claimed_restore(
        state, deployment, deployment_sha256, snapshot_sha256, run_id, retirement=(registry, claim_sha256),
    )


def _open_claimed(
    stack: ExitStack, state: str, plan: dict, deployment_sha256: str, snapshot_sha256: str, run_id: str,
    pins: tuple[Path | str, str] | None,
) -> tuple[list[boot._Directory], dict[str, cold._File], bytes, MachineClaim | None]:
    slot = None if pins is None else MachineSlot.acquire(stack, pins[0], state, plan["vm_uuid"], run_id)
    dirs, flags = boot._linux_flags()
    chain = boot._directory_chain(str(cold._path(state)), os.geteuid(), dirs, stack)
    root = chain[-1]
    _require(stat.S_IMODE(root.initial.st_mode) == 0o700)
    record = _claim_record(root.initial, run_id, plan["vm_uuid"], deployment_sha256, snapshot_sha256)
    reservation = None
    if pins is not None and slot is not None:
        _require(sha256(record).hexdigest() == pins[1])
        reservation = slot.match(stack, record)
    files = cold._open_state(stack, root.fd, flags, 0o600, capture=False, claim=record)
    return chain, files, record, reservation


@dataclass(frozen=True, slots=True, kw_only=True)
class ReplacementRequest:
    """Keep the consumed state pin independent of the identity of the new copy."""

    action: str
    directory: str
    state_sha256: str
    copy_sha256: str | None = None

    def target(self, protected: tuple[PurePosixPath, ...]) -> PurePosixPath:
        _require(self.action in ("prepare-replacement", "verify-replacement"))
        _require(type(self.state_sha256) is str and boot._SHA256.fullmatch(self.state_sha256) is not None)
        if self.action == "prepare-replacement":
            _require(self.copy_sha256 is None)
        else:
            _require(type(self.copy_sha256) is str and boot._SHA256.fullmatch(self.copy_sha256) is not None)
        target = cold._path(self.directory)
        for other in protected:
            _require(not target.is_relative_to(other) and not other.is_relative_to(target))
        return target


def _replacement_copy(
    stack: ExitStack, request: ReplacementRequest, target: PurePosixPath, budget: Budget,
    original: list[boot._Directory], baseline_files: dict[str, cold._File], before: dict,
    check_destination: Callable[[list[boot._Directory]], None],
) -> str:
    if request.action == "prepare-replacement":
        outputs = cold._copy_outputs(baseline_files, before, budget)
        inventory, copy_id = cold._publish(
            stack, target, 0o600, outputs, budget, source=(original, baseline_files),
            check_destination=check_destination,
        )
        _require(inventory == before["files"])
        return copy_id

    dirs, flags = boot._linux_flags()
    chain = boot._directory_chain(str(target), os.geteuid(), dirs, stack)
    _require(len(chain) >= 2)
    parent, root = chain[-2:]
    _require(stat.S_IMODE(root.initial.st_mode) == 0o700 and stat.S_IMODE(parent.initial.st_mode) == 0o700
             and parent.initial.st_uid == os.geteuid() and parent.initial.st_dev == root.initial.st_dev)
    check_destination(chain)
    files = cold._open_state(stack, root.fd, flags, 0o600, capture=False)
    copy_id = cold._copy_identity(parent.fd, root.fd, files)
    _require(copy_id == request.copy_sha256)
    for name, item in files.items():
        expected = before["files"][name]
        _require(item.info.st_size == expected["bytes"] and item.digest(budget) == expected["sha256"])
    cold._check_set(root.fd, files)
    boot._check_chain(chain)
    check_destination(chain)
    stack.callback(cold._confirm_copy, chain[:-1], target.name, root.fd, files, copy_id)
    return copy_id


def compare_claimed_restore(
    state: str, deployment: Path, deployment_sha256: str, snapshot_sha256: str, run_id: str, *,
    registry: Path | str, claim_sha256: str, baseline: str, confirm_processes_retired: bool,
    replacement: ReplacementRequest | None = None,
) -> dict[str, object]:
    """Compare the reserved copy and optionally prepare or recheck a separate restore."""
    _validate_claim(run_id, snapshot_sha256)
    _require(confirm_processes_retired is True and type(claim_sha256) is str
             and boot._SHA256.fullmatch(claim_sha256) is not None)
    plan = read_deployment(deployment, deployment_sha256)["deployment"]
    source = cold._path(baseline)
    protected = cold._path(state), cold._path(str(registry))
    for other in protected:
        _require(not source.is_relative_to(other) and not other.is_relative_to(source))
    extra = {}
    if replacement is not None:
        _require(type(replacement) is ReplacementRequest)
        target = replacement.target((*protected, source))
    budget = Budget(run_id, monotonic() + 7200)
    try:
        with ExitStack() as stack:
            chain, files, _, reservation = _open_claimed(
                stack, state, plan, deployment_sha256, snapshot_sha256, run_id, (registry, claim_sha256),
            )
            if reservation is None or reservation.name != _ACTIVE:
                raise ConfigurationError("The Windows restore requires an active reservation")
            dirs, flags = boot._linux_flags()
            original = boot._directory_chain(str(source), os.geteuid(), dirs, stack)
            _require(stat.S_IMODE(original[-1].initial.st_mode) == 0o700)
            baseline_files = cold._open_state(stack, original[-1].fd, flags, 0o400, capture=False)
            before, expected = cold._snapshot_manifest(baseline_files, plan, deployment_sha256, budget)
            _require(expected == snapshot_sha256)
            _check_layout(baseline_files["disk.raw"])
            # Even a damaged partition table is evidence. Never mount or interpret the used disk.
            after, actual = cold._snapshot_manifest(files, plan, deployment_sha256, budget)
            if replacement is not None:
                _require(actual == replacement.state_sha256)
                excluded = (chain[-1], original[-1], *reservation.slot.chain[-2:])

                def check_destination(parents: list[boot._Directory]) -> None:
                    _require(not any(os.path.samestat(item.initial, guard.initial)
                                     for item in parents for guard in excluded))
                    cold._check_set(chain[-1].fd, files)
                    boot._check_chain(chain)
                    reservation.check()
                    budget.check()

                copy_id = _replacement_copy(
                    stack, replacement, target, budget, original, baseline_files, before, check_destination,
                )
                extra = {"replacement_verified": True, "copy_sha256": copy_id}
            for path, inventory in ((original, baseline_files), (chain, files)):
                cold._check_set(path[-1].fd, inventory)
                boot._check_chain(path)
            reservation.check()
            budget.check()
    except (boot.BootArtifactError, OSError, OverflowError, ValueError) as exc:
        if replacement is not None and replacement.action == "prepare-replacement":
            raise ConfigurationError(
                "Windows replacement publication unconfirmed. Preserve all original, staged and final files"
            ) from None
        if isinstance(exc, TimeoutError):
            raise ConfigurationError("Windows state comparison timed out") from None
        raise ConfigurationError("Cannot compare the reserved Windows copy with its pinned baseline") from None
    changed = sorted(name for name, item in before["files"].items() if item != after["files"][name])
    return {
        "schema_version": 1, "action": replacement.action if replacement else "compare-claimed-restore",
        "ok": True, "run_id": run_id, **extra,
        "deployment_sha256": deployment_sha256, "claim_sha256": claim_sha256,
        "snapshot_sha256": expected, "state_sha256": actual, "baseline_files": before["files"],
        "files": after["files"], "changed_files": changed, "unchanged": not changed,
        "process_retirement": "operator-confirmed", "reservation_retired": False, "reusable": False,
        "execution_allowed": False, "guest_started": False, "live_verified": False,
    }


def _check_claimed_restore(
    state: str, deployment: Path, deployment_sha256: str, snapshot_sha256: str, run_id: str, *,
    retirement: tuple[Path | str, str] | None = None,
) -> dict[str, object]:
    _validate_claim(run_id, snapshot_sha256)
    plan = read_deployment(deployment, deployment_sha256)["deployment"]
    budget = Budget(run_id, monotonic() + 7200)
    try:
        with ExitStack() as stack:
            chain, files, record, reservation = _open_claimed(
                stack, state, plan, deployment_sha256, snapshot_sha256, run_id, retirement,
            )
            manifest, actual = cold._snapshot_manifest(files, plan, deployment_sha256, budget)
            _require(actual == snapshot_sha256)
            _check_layout(files["disk.raw"])
            cold._check_set(chain[-1].fd, files)
            boot._check_chain(chain)
            budget.check()
            if reservation is not None:
                reservation.retire()
    except TimeoutError:
        raise ConfigurationError("Claimed restore verification timed out") from None
    except (boot.BootArtifactError, OSError, OverflowError, ValueError):
        raise ConfigurationError("Cannot verify the restore claim and unchanged machine state") from None
    receipt = {
        "schema_version": 1, "action": "verify-claimed-restore", "ok": True, "run_id": run_id,
        "deployment_sha256": deployment_sha256, "snapshot_sha256": actual, "files": manifest["files"],
        "claim_sha256": sha256(record).hexdigest(), "unchanged": True, "reusable": False,
        "execution_allowed": False, "guest_started": False,
    }
    if retirement is not None:
        receipt.update(action="retire-claimed-restore", reservation_retired=True, process_retirement="operator-confirmed")
    return receipt


def _claim(
    stack: ExitStack, state: str, plan: dict, deployment_sha256: str, snapshot_sha256: str,
    code_fd: int, monitor_fd: int, tpm_fd: int, budget: Budget, slot: MachineSlot,
    resources: InspectionResources | None, trial: TrialClaim | None,
) -> RestoredFiles:
    import fcntl

    dirs, flags = boot._linux_flags()
    chain = boot._directory_chain(str(cold._path(state)), os.geteuid(), dirs, stack)
    root = chain[-1]
    _require(stat.S_IMODE(root.initial.st_mode) == 0o700)
    files = cold._open_state(stack, root.fd, flags, 0o600, capture=False, exclusive=True)
    profile = RestoredProfile._from_plan(
        plan, code_fd=code_fd, vars_fd=files["uefi-vars.fd"].fd, disk_fd=files["disk.raw"].fd,
        monitor_fd=monitor_fd, tpm_fd=tpm_fd,
    )
    for fd in (root.fd, profile.disk_fd, profile.vars_fd):
        stack.callback(os.close, os.dup(fd))
    states, peers = _file_states(profile), _channels(profile)
    if resources is not None:
        resources.observe(budget, admit=profile)
    _verify_bytes(code_fd, profile.code_bytes, plan["inputs"]["uefi_code"]["sha256"], budget)
    manifest, actual = cold._snapshot_manifest(files, plan, deployment_sha256, budget)
    _require(actual == snapshot_sha256)
    _check_layout(files["disk.raw"])
    if resources is not None:
        # Buffered verification can charge the controller's cgroup for
        # page cache. Check again before writing either reservation.
        resources.observe(budget, admit=profile)
    cold._check_set(root.fd, files)
    _require(_file_states(profile) == states and _channels(profile) == peers)
    for fd in (root.fd, profile.disk_fd, profile.vars_fd):
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    boot._check_chain(chain)
    slot.require_free()
    if trial is not None:
        _check_trial_copy(trial, chain, files, state, budget.run_id, profile.vm_uuid,
                          deployment_sha256, snapshot_sha256)
    budget.check()

    # Consume the restore before exposing any descriptors. Even a partial marker
    # prevents a retry after a crash or an unconfirmed directory sync.
    record = _claim_record(root.initial, budget.run_id, profile.vm_uuid, deployment_sha256, snapshot_sha256)
    fd = cold._open(stack, root.fd, cold._CLAIM, flags | os.O_RDWR | os.O_CREAT | os.O_EXCL)
    cold._write_bytes(fd, record, budget)
    os.fchmod(fd, 0o400)
    os.fsync(fd)
    os.fsync(root.fd)
    info = os.fstat(fd)
    _require(info.st_nlink == 1 and os.pread(fd, len(record) + 1, 0) == record)
    files[cold._CLAIM] = cold._File(fd, info)
    reservation = slot.publish(stack, record, budget)
    pinned = RestoredFiles(profile, chain, files, states, peers, manifest["files"][_TPM]["sha256"],
                           budget, reservation, _StoppedTPM(stack))

    # QEMU acquires its own byte-range locks. Retain the exclusive flock on
    # the restore directory and every original file until both children exit.
    for file in (profile.disk_fd, profile.vars_fd):
        os.lseek(file, 0, os.SEEK_SET)
        cold._range_lock(file, fcntl.F_UNLCK)
    pinned.recheck()
    budget.check()
    return pinned


@contextmanager
def claim_restored_files(
    state: str, deployment: Path, deployment_sha256: str, snapshot_sha256: str, *,
    registry: Path | str, code_fd: int, monitor_fd: int, tpm_fd: int, budget: Budget,
    resources: InspectionResources | None = None, trial: TrialClaim | None = None,
) -> Iterator[RestoredFiles]:
    """Consume a fresh v2 restore. Context exit alone never retires its UUID."""
    _check_budget(budget)
    _require(resources is None or type(resources) is InspectionResources)
    _require(trial is None or type(trial) is TrialClaim)
    _validate_claim(budget.run_id, snapshot_sha256)
    plan = read_deployment(deployment, deployment_sha256)["deployment"]
    with ExitStack() as stack:
        try:
            slot = MachineSlot.acquire(stack, registry, state, plan["vm_uuid"], budget.run_id)
            slot.admit()
            pinned = _claim(stack, state, plan, deployment_sha256, snapshot_sha256, code_fd, monitor_fd, tpm_fd,
                            budget, slot, resources, trial)
        except TimeoutError:
            raise
        except (boot.BootArtifactError, OSError, OverflowError, ValueError):
            raise ConfigurationError(_ERROR) from None
        yield pinned
