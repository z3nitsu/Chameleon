# SPDX-License-Identifier: GPL-3.0-or-later
"""Load private operator enrollments for the managed Blackout controller."""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
import sys
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, closing, contextmanager, nullcontext
from dataclasses import asdict, replace
from pathlib import Path, PurePosixPath
from threading import Event
from typing import TYPE_CHECKING, Literal, cast

from . import boot_artifacts
from .blackout_profile import BLACKOUT_QUIET_FIXTURE_ID, BLACKOUT_SMOKE_FIXTURE_ID
from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .console_capture import LogIdentity
from .controller import (
    STORAGE_CAPACITY_EXHAUSTED, Budget, EvidenceStatus, LabBusy, Outcome, RecoveryRequired,
    RunRecord, RunSpec, TerminalEvidencePublisher, TerminalLifecycleRow,
)
from .evidence_storage import EvidenceStorageBinding, EvidenceStoragePolicy
from .qemu_runtime import QemuProcessPolicy
from .run_cancellation import cancellation_signals as _cancellation_signals
from .storage import StoragePolicy
from .storage_capacity import is_storage_capacity_error
from .virtlogd import VirtlogdPolicy
from .virtualization import _DIGEST, _MAX_XML_BYTES, LabBinding, PreflightError
from .worlds import validate_world

if TYPE_CHECKING:
    from .controller import Controller
    from .smoke_control import SmokeLab, SmokeLibvirtControl
    from .smoke_journal import SmokeJournal

_LAB_FIELDS = frozenset({
    "schema_version", "lab_id", "binding", "storage", "baseline_xml", "boot", "qemu_uid", "virtlogd_sha256",
})
_BOOT_FIELDS = frozenset({"directory", "directory_owner_uid", "kernel", "initrd"})
_PIN_FIELDS = frozenset({"path", "owner_uid", "sha256"})
_CONTROLLER_DB = "controller.sqlite3"
_MUTATION_DB = "mutations.sqlite3"
_SQLITE_SUFFIXES = ("", "-journal", "-wal", "-shm")
_PAIR_REGISTRY = ".chameleon-pair.sqlite3"
_STATE_BOOTSTRAP_LOCK = ".chameleon-registration.lock"
_EVIDENCE_INITIALIZING = ".chameleon-blackout-external.initializing"
_EVIDENCE_READY = ".chameleon-blackout-external.ready"
_EVIDENCE_PENDING = f".{_EVIDENCE_INITIALIZING}.pending"
_EVIDENCE_MODES = (_EVIDENCE_INITIALIZING, _EVIDENCE_READY, _EVIDENCE_PENDING)
_EVIDENCE_MODE_BYTES = 65
_STATE_FILES = tuple(
    base + suffix
    for base in (_CONTROLLER_DB, _MUTATION_DB, f"{_CONTROLLER_DB}.lease")
    for suffix in _SQLITE_SUFFIXES
)
_REGISTRY_SCHEMA = """
CREATE TABLE IF NOT EXISTS state_registration (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    deployment_sha256 TEXT NOT NULL,
    state_path TEXT NOT NULL,
    state_device TEXT NOT NULL,
    state_inode TEXT NOT NULL
)
"""
_PAIR_COMPLETE_SCHEMA = "CREATE TABLE IF NOT EXISTS paired_registration_complete (singleton INTEGER PRIMARY KEY)"
_MAX_ERROR_CHARS = 512


def _require_linux() -> None:
    if sys.platform != "linux":
        raise ConfigurationError("Blackout run and recovery require the Linux lab host")


def _fields(value: object, fields: frozenset[str], label: str) -> dict[str, object]:
    if not isinstance(value, dict) or value.keys() != fields:
        raise ConfigurationError(f"The {label} must contain exactly its enrolled fields")
    return value


def _private_path(path: Path, label: str) -> Path:
    absolute = path.absolute()
    if not boot_artifacts._canonical_path(absolute.as_posix()):
        raise ConfigurationError(f"The {label} path must be a canonical Linux path")
    return absolute


def _read_operator_file(path: Path, *, limit: int, label: str) -> bytes:
    absolute = _private_path(path, label)
    account_uid = os.geteuid()
    try:
        directory_flags, file_flags = boot_artifacts._linux_flags()
        with ExitStack() as stack:
            parent_path = str(absolute.parent)
            parent_uid = boot_artifacts._entry_stat(parent_path, None).st_uid
            if parent_uid not in (0, account_uid):
                raise ConfigurationError(f"The {label} directory must be owned by root or the operator")
            chain = boot_artifacts._directory_chain(parent_path, parent_uid, directory_flags, stack)
            parent = chain[-1]
            initial = boot_artifacts._entry_stat(absolute.name, parent.fd)
            if (
                not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1 or initial.st_dev != parent.initial.st_dev
                or initial.st_uid not in (0, account_uid) or initial.st_mode & 0o022 or not 0 < initial.st_size <= limit
            ):
                raise ConfigurationError(f"The {label} must be a bounded, protected regular file")
            descriptor = os.open(absolute.name, file_flags, dir_fd=parent.fd)
            stack.callback(os.close, descriptor)
            expected = boot_artifacts._state(initial, exact=True)
            if boot_artifacts._state(os.fstat(descriptor), exact=True) != expected:
                raise ConfigurationError(f"The {label} changed while opening")
            data = bytearray()
            while len(data) <= initial.st_size:
                chunk = os.read(descriptor, min(64 * 1024, initial.st_size + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            if (
                len(data) != initial.st_size
                or boot_artifacts._state(os.fstat(descriptor), exact=True) != expected
                or boot_artifacts._state(boot_artifacts._entry_stat(absolute.name, parent.fd), exact=True) != expected
            ):
                raise ConfigurationError(f"The {label} changed during inspection")
            boot_artifacts._check_chain(chain)
            return bytes(data)
    except (OSError, boot_artifacts.BootArtifactError) as exc:
        raise ConfigurationError(f"The {label} could not be safely opened or read") from exc


def _boot_pin(value: object) -> boot_artifacts.BootArtifactPin:
    data = _fields(value, _PIN_FIELDS, "boot artifact pin")
    return boot_artifacts.BootArtifactPin(
        cast(str, data["path"]), cast(int, data["owner_uid"]), cast(str, data["sha256"]),
    )


def load_smoke_lab(path: Path) -> SmokeLab:
    """Load a complete operator enrollment without probing or altering the lab."""
    _require_linux()
    raw = decode_json_object(_read_operator_file(path, limit=MAX_CONFIG_BYTES, label="Blackout operator configuration"))
    version = raw.get("schema_version")
    if type(version) is not int or version not in (1, 2, 3):
        raise ConfigurationError("Only Blackout operator configuration schema versions 1, 2, and 3 are supported")
    fields = _LAB_FIELDS
    if version == 2:
        fields |= {"evidence_storage"}
    elif version == 3:
        fields |= {"fixture_id"}
        if "evidence_storage" in raw:
            fields |= {"evidence_storage"}
    data = _fields(raw, fields, "Blackout operator configuration")
    fixture_id = BLACKOUT_SMOKE_FIXTURE_ID
    if version == 3:
        if data["fixture_id"] != BLACKOUT_QUIET_FIXTURE_ID:
            raise ConfigurationError("Blackout operator configuration schema version 3 requires the blackout-quiet fixture")
        fixture_id = BLACKOUT_QUIET_FIXTURE_ID
    evidence_storage = EvidenceStoragePolicy.from_mapping(data["evidence_storage"]) if "evidence_storage" in data else None
    lab_id = data["lab_id"]
    if not isinstance(lab_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", lab_id):
        raise ConfigurationError("The lab ID must be a bounded provisioned identifier")
    location = data["baseline_xml"]
    if not isinstance(location, str) or not boot_artifacts._canonical_path(location):
        raise ConfigurationError("The baseline XML requires a canonical absolute Linux path")
    binding_data, storage_data = data["binding"], data["storage"]
    if not isinstance(binding_data, dict) or not isinstance(storage_data, dict):
        raise ConfigurationError("Blackout binding and storage policy must be JSON objects")
    try:
        binding = LabBinding.from_mapping(binding_data)
        storage = StoragePolicy.from_mapping(storage_data)
        if storage.lab_binding_sha256 != binding.sha256:
            raise ConfigurationError("The storage policy belongs to a different lab binding")
        boot_data = _fields(data["boot"], _BOOT_FIELDS, "boot policy")
        boot = boot_artifacts.BootArtifactsPolicy(
            cast(str, boot_data["directory"]), cast(int, boot_data["directory_owner_uid"]),
            _boot_pin(boot_data["kernel"]), _boot_pin(boot_data["initrd"]),
        )
        qemu = QemuProcessPolicy(cast(int, data["qemu_uid"]))
        log = VirtlogdPolicy(cast(str, data["virtlogd_sha256"]))
        baseline = _read_operator_file(Path(location), limit=_MAX_XML_BYTES, label="blank baseline XML")
        if hashlib.sha256(baseline).hexdigest() != binding.domain_xml_sha256:
            raise ConfigurationError("The baseline XML differs from the binding's enrolled digest")
        from .smoke_control import SmokeLab

        return SmokeLab(lab_id, binding, storage, baseline, boot, qemu, log,
                        evidence_storage=evidence_storage, fixture_id=fixture_id)
    except PreflightError as exc:
        raise ConfigurationError(str(exc)) from exc


def _entry_if_present(name: str, directory_fd: int) -> os.stat_result | None:
    try:
        return boot_artifacts._entry_stat(name, directory_fd)
    except FileNotFoundError:
        return None


def _private_database(info: os.stat_result, directory_device: int, account_uid: int) -> bool:
    return (
        stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == account_uid
        and info.st_dev == directory_device and not info.st_mode & 0o022
    )


def _blackout_state_identity(state: Path, account_uid: int) -> LogIdentity:
    initial = state.lstat()
    if not stat.S_ISDIR(initial.st_mode) or stat.S_IMODE(initial.st_mode) != 0o700 or initial.st_uid != account_uid:
        raise ConfigurationError("The existing state directory must be mode 0700 and owned by the operator")
    return LogIdentity(initial.st_dev, initial.st_ino)


def _blackout_journal_entries(root: int, device: int, account_uid: int) -> set[str]:
    present: set[str] = set()
    for name in _STATE_FILES:
        info = _entry_if_present(name, root)
        if info is not None:
            if not _private_database(info, device, account_uid):
                raise ConfigurationError("The state contains an unsafe journal or journal sidecar")
            present.add(name)
    return present


def _require_no_blackout_evidence_mode(root: int) -> None:
    if any(_entry_if_present(name, root) is not None for name in _EVIDENCE_MODES):
        raise ConfigurationError("This state root is reserved for dedicated Blackout evidence")


def _prepare_state(state: Path, *, recover: bool) -> LogIdentity | None:
    """Validate an existing private state root and identify any known durable state."""
    account_uid = os.geteuid()
    try:
        identity = _blackout_state_identity(state, account_uid)
        with _state_bootstrap_lock(state, identity) as root:
            _require_unpaired_state(root)
            _require_no_blackout_evidence_mode(root)
            present = _blackout_journal_entries(root, identity.device, account_uid)
            evidence = _entry_if_present("evidence", root)
            if evidence is not None and (
                not stat.S_ISDIR(evidence.st_mode) or stat.S_IMODE(evidence.st_mode) != 0o700
                or evidence.st_uid != account_uid or evidence.st_dev != identity.device
            ):
                raise ConfigurationError("The evidence directory must be an operator-owned local 0700 directory")
            if _CONTROLLER_DB not in present:
                if present:
                    raise ConfigurationError("The controller journal is missing from existing Blackout state")
                if recover:
                    return None
            elif _MUTATION_DB not in present or evidence is None:
                raise ConfigurationError("Existing Blackout state requires its mutations journal and evidence directory")
            if evidence is None:
                os.mkdir("evidence", mode=0o700, dir_fd=root)
                os.fsync(root)
            return identity
    except (OSError, boot_artifacts.BootArtifactError) as exc:
        raise ConfigurationError("The existing private Blackout state could not be safely opened") from exc


def _bind_registry(
    registry: Path, deployment: str, state: Path, state_identity: LogIdentity, *, initialize: bool = True,
    pair_progress: Literal["read", "complete"] | None = None,
) -> bool:
    expected = (deployment, str(state), str(state_identity.device), str(state_identity.inode))
    with closing(sqlite3.connect(f"{registry.as_uri()}?mode=rw", uri=True)) as db, db:
        db.execute("PRAGMA synchronous = FULL")
        db.execute("BEGIN IMMEDIATE")
        if initialize:
            db.execute(_REGISTRY_SCHEMA)
            db.execute(
                "INSERT OR IGNORE INTO state_registration VALUES (1, ?, ?, ?, ?)",
                expected,
            )
        recorded = db.execute(
            "SELECT deployment_sha256, state_path, state_device, state_inode FROM state_registration WHERE singleton = 1"
        ).fetchone()
        if recorded != expected:
            raise ConfigurationError("This VM is registered to a different deployment or private state root")
        if pair_progress is None:
            return False
        if pair_progress == "complete":
            db.execute(_PAIR_COMPLETE_SCHEMA)
        return db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'paired_registration_complete'"
        ).fetchone() == (1,)


def _registry_file(
    name: str, anchor: boot_artifacts._Directory, account_uid: int,
) -> os.stat_result | None:
    current = None
    sidecars_present = False
    for suffix in _SQLITE_SUFFIXES:
        info = _entry_if_present(f"{name}{suffix}", anchor.fd)
        if info is None:
            continue
        if not _private_database(info, anchor.initial.st_dev, account_uid) or stat.S_IMODE(info.st_mode) != 0o600:
            raise ConfigurationError("The VM state registry contains an unsafe database or sidecar")
        if not suffix:
            current = info
        else:
            sidecars_present = True
    if current is None and sidecars_present:
        raise ConfigurationError("The VM state registry database is missing while sidecars exist")
    return current


def _verify_state_root(state: Path, expected: LogIdentity, account_uid: int, directory_flags: int) -> None:
    with ExitStack() as stack:
        chain = boot_artifacts._directory_chain(str(state), account_uid, directory_flags, stack)
        initial = chain[-1].initial
        if stat.S_IMODE(initial.st_mode) != 0o700 or LogIdentity(initial.st_dev, initial.st_ino) != expected:
            raise ConfigurationError("The private state root changed during enrollment")
        boot_artifacts._check_chain(chain)


def _require_unpaired_state(directory_fd: int) -> None:
    if any(_entry_if_present(_PAIR_REGISTRY + suffix, directory_fd) is not None for suffix in _SQLITE_SUFFIXES):
        raise ConfigurationError("This private state root is reserved for paired enrollment")


@contextmanager
def _state_bootstrap_lock(state: Path, expected: LogIdentity) -> Iterator[int]:
    _require_linux()
    import fcntl

    try:
        account_uid = os.geteuid()
        directory_flags, file_flags = boot_artifacts._linux_flags()
        with ExitStack() as stack:
            chain = boot_artifacts._directory_chain(str(state), account_uid, directory_flags, stack)
            anchor = chain[-1]
            if stat.S_IMODE(anchor.initial.st_mode) != 0o700 or LogIdentity(anchor.initial.st_dev, anchor.initial.st_ino) != expected:
                raise ConfigurationError("The private state root changed during enrollment")
            lock = os.open(_STATE_BOOTSTRAP_LOCK, file_flags | os.O_CREAT | os.O_RDWR, mode=0o600, dir_fd=anchor.fd)
            stack.callback(os.close, lock)
            opened = os.fstat(lock)
            if not _private_database(opened, expected.device, account_uid) or stat.S_IMODE(opened.st_mode) != 0o600:
                raise ConfigurationError("The controller bootstrap lock is not a private local regular file")
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise LabBusy("The private state root already has an enrollment in progress") from exc
            after = os.fstat(anchor.fd)
            if boot_artifacts._identity(after) != boot_artifacts._identity(anchor.initial):
                raise ConfigurationError("The private state root changed during enrollment")
            boot_artifacts._check_chain([*chain[:-1], replace(anchor, initial=after)])
            if boot_artifacts._identity(boot_artifacts._entry_stat(_STATE_BOOTSTRAP_LOCK, anchor.fd)) != boot_artifacts._identity(opened):
                raise ConfigurationError("The controller bootstrap lock changed identity")
            os.fsync(anchor.fd)
            yield anchor.fd
            _verify_state_root(state, expected, account_uid, directory_flags)
            if boot_artifacts._identity(boot_artifacts._entry_stat(_STATE_BOOTSTRAP_LOCK, anchor.fd)) != boot_artifacts._identity(opened):
                raise ConfigurationError("The controller bootstrap lock changed identity")
    except (OSError, boot_artifacts.BootArtifactError) as exc:
        raise ConfigurationError("Could not safely hold the private controller bootstrap lock") from exc


def _domain_registry_name(binding: LabBinding) -> str:
    # Keep the historical filename so a VM cannot acquire a second state authority.
    return f".chameleon-blackout-{binding.domain_uuid}.sqlite3"


def _register_state_registry(
    directory: Path, name: str, deployment: str, state: Path, state_identity: LogIdentity,
    *, registration: Literal["establish", "new", "existing"],
    pair_progress: Literal["read", "complete"] | None = None,
) -> bool:
    account_uid = os.geteuid()
    try:
        directory_flags, file_flags = boot_artifacts._linux_flags()
        _verify_state_root(state, state_identity, account_uid, directory_flags)
        with ExitStack() as stack:
            chain = boot_artifacts._directory_chain(str(directory), account_uid, directory_flags, stack)
            anchor = chain[-1]
            registered = _registry_file(name, anchor, account_uid)
            boot_artifacts._check_chain(chain)
            if registered is not None and registration == "new":
                raise ConfigurationError("The VM already has a state registration; its existing journals are required")
            if registered is None:
                if registration == "existing":
                    raise ConfigurationError("The VM has no existing state registration")
                try:
                    descriptor = os.open(name, file_flags | os.O_CREAT | os.O_EXCL, mode=0o600, dir_fd=anchor.fd)
                except FileExistsError:
                    if registration == "new":
                        raise ConfigurationError("Another process established the VM state registration") from None
                else:
                    os.close(descriptor)
                registered = _registry_file(name, anchor, account_uid)
                if registered is None:
                    raise ConfigurationError("The new VM state registry disappeared before opening")
            complete = _bind_registry(
                directory / name, deployment, state, state_identity,
                initialize=registration != "existing", pair_progress=pair_progress,
            )
            final = _registry_file(name, anchor, account_uid)
            if final is None or boot_artifacts._identity(final) != boot_artifacts._identity(registered):
                raise ConfigurationError("The VM state registry changed identity during registration")
            os.fsync(anchor.fd)
            after = os.fstat(anchor.fd)
            if boot_artifacts._identity(after) != boot_artifacts._identity(anchor.initial):
                raise ConfigurationError("The VM state registry directory changed identity or permissions")
            boot_artifacts._check_chain([*chain[:-1], replace(anchor, initial=after)])
        _verify_state_root(state, state_identity, account_uid, directory_flags)
        return complete
    except (OSError, sqlite3.DatabaseError, boot_artifacts.BootArtifactError) as exc:
        raise ConfigurationError("Could not safely open the private VM state registry") from exc


def _register_domain_state(
    binding: LabBinding, deployment_sha256: str, state: Path, state_identity: LogIdentity,
    *, registration: Literal["establish", "new", "existing"],
) -> None:
    """Use the same exclusive physical-domain registry across managed profiles."""
    if type(deployment_sha256) is not str or _DIGEST.fullmatch(deployment_sha256) is None:
        raise ConfigurationError("Single-domain registration requires a deployment SHA-256")
    with _state_bootstrap_lock(state, state_identity) as root:
        _require_unpaired_state(root)
        _register_state_registry(
            Path(binding.disk_path).parent, _domain_registry_name(binding), deployment_sha256, state, state_identity,
            registration=registration,
        )


def _register_state(lab: SmokeLab, state: Path, state_identity: LogIdentity) -> None:
    _register_domain_state(lab.binding, lab.sha256, state, state_identity, registration="establish")


def _blackout_evidence_mode(state: Path, root: int, identity: LogIdentity, deployment: str, owner: int) -> str | None:
    markers = [(name, info) for name in _EVIDENCE_MODES if (info := _entry_if_present(name, root)) is not None]
    if len(markers) > 1:
        raise ConfigurationError("Dedicated Blackout evidence has conflicting initialization markers")
    if not markers:
        return None
    name, info = markers[0]
    if not _private_database(info, identity.device, owner) or stat.S_IMODE(info.st_mode) != 0o600:
        raise ConfigurationError("The dedicated Blackout evidence marker is unsafe")
    if name != _EVIDENCE_PENDING and (
        _read_operator_file(state / name, limit=_EVIDENCE_MODE_BYTES, label="dedicated Blackout evidence marker")
        != deployment.encode("ascii") + b"\n"
    ):
        raise ConfigurationError("The dedicated Blackout state belongs to another evidence enrollment")
    return name


def _check_external_journals(state: Path, lab: SmokeLab, present: set[str], *, initializing: bool) -> None:
    checks = (
        (_CONTROLLER_DB, "lab", "singleton, lab_id, lab_binding_sha256", (1, lab.lab_id, lab.sha256), ("runs", "events")),
        (_MUTATION_DB, "deployment", "singleton, sha256", (1, lab.sha256),
         ("mutations", "enrollments", "simulator_host_boots", "simulator_ready_records")),
    )
    for name, table, columns, expected, activity in checks:
        if name not in present:
            if not initializing or any(name + suffix in present for suffix in _SQLITE_SUFFIXES[1:]):
                raise ConfigurationError("Dedicated Blackout evidence requires the complete original lifecycle journals")
            continue
        with closing(sqlite3.connect(f"{(state / name).as_uri()}?mode=rw", uri=True)) as db:
            required = (table, *activity)
            placeholders = ",".join("?" for _ in required)
            tables = {row[0] for row in db.execute(
                f"SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ({placeholders})", required,
            )}
            registered = db.execute(f"SELECT {columns} FROM {table} LIMIT 2").fetchall() if table in tables else []
            if registered != [expected] and (registered or not initializing):
                raise ConfigurationError("An existing Blackout journal belongs to another enrollment")
            if not initializing and tables != set(required):
                raise ConfigurationError("Dedicated Blackout evidence requires the complete original lifecycle journals")
            if initializing and any(db.execute(f"SELECT 1 FROM {entry} LIMIT 1").fetchone()
                                    for entry in activity if entry in tables):
                raise ConfigurationError("Initializing dedicated Blackout state already contains lifecycle activity")


@contextmanager
def _bind_blackout_evidence(lab: SmokeLab, state: Path, *, allow_new: bool) -> Iterator[EvidenceStorageBinding]:
    """Initialize or reopen dedicated storage under the state bootstrap lock."""
    from .smoke_evidence import _commit_once

    assert lab.evidence_storage is not None
    account_uid = os.geteuid()
    identity = _blackout_state_identity(state, account_uid)
    with _state_bootstrap_lock(state, identity) as root:
        _require_unpaired_state(root)
        if _entry_if_present("evidence", root) is not None:
            raise ConfigurationError("Dedicated Blackout evidence cannot be combined with internal state evidence")
        present = _blackout_journal_entries(root, identity.device, account_uid)
        deployment = lab.sha256
        mode = _blackout_evidence_mode(state, root, identity, deployment, account_uid)
        initializing = mode != _EVIDENCE_READY
        if initializing and (not allow_new or (
            present and (mode != _EVIDENCE_INITIALIZING or any(
                name.startswith(f"{_CONTROLLER_DB}.lease") for name in present
            ))
        )):
            raise ConfigurationError("Dedicated Blackout evidence requires the complete original lifecycle journals")
        _check_external_journals(state, lab, present, initializing=initializing)
        storage = EvidenceStorageBinding(
            lab.evidence_storage, state, identity, deployment,
            excluded_devices=frozenset({lab.storage.filesystem_device}),
        )
        storage.observe()
        if initializing:
            _commit_once(state / _EVIDENCE_INITIALIZING, deployment.encode("ascii") + b"\n", _EVIDENCE_MODE_BYTES)
        _register_state_registry(
            Path(lab.binding.disk_path).parent, _domain_registry_name(lab.binding), deployment, state, identity,
            registration="establish" if initializing and not present else "existing",
        )
        if initializing and not present:
            storage.bind(allow_new=True)
        else:
            storage.verify(require_empty=initializing)
        yield storage
        if initializing:
            _check_external_journals(state, lab, _blackout_journal_entries(root, identity.device, account_uid), initializing=False)
            storage.verify(require_empty=True)
            os.fsync(root)
            os.rename(_EVIDENCE_INITIALIZING, _EVIDENCE_READY, src_dir_fd=root, dst_dir_fd=root)
            os.fsync(root)


def _managed_record_result(record: RunRecord, *, ok: bool, status: str) -> tuple[int, dict[str, object]]:
    record_fields = asdict(record)
    phase = record_fields.pop("storage_capacity_failure")
    result: dict[str, object] = {"ok": ok, "status": status, "record": record_fields}
    if phase is not None:
        result["diagnostic"] = {"code": STORAGE_CAPACITY_EXHAUSTED, "phase": phase.value}
    return (0 if ok else 1), result


def _storage_capacity_result() -> tuple[int, dict[str, object]]:
    return 1, {
        "ok": False, "status": "failed", "record": None,
        "diagnostic": {"code": STORAGE_CAPACITY_EXHAUSTED, "phase": None},
    }


def _record_result(record: RunRecord, *, recover: bool) -> tuple[int, dict[str, object]]:
    if record.pending:
        ok, status = False, "pending"
    elif recover:
        ok, status = True, "recovered"
    else:
        ok = record.outcome is Outcome.COMPLETED and record.exit_code == 0
        status = "completed" if ok else "failed"
    return _managed_record_result(record, ok=ok, status=status)


def _run_cancellable(controller: Controller, spec: RunSpec) -> RunRecord:
    """Request cooperative cancellation during a managed run or replay."""
    with _cancellation_signals() as cancellation:
        return controller.run(spec, cancellation=cancellation)


type _PublicationScope = Callable[[RunRecord, Budget], AbstractContextManager[None]]


class _ObservedPublisher:
    """Bracket the enrolled publisher during a storage qualification run."""

    def __init__(self, publisher: TerminalEvidencePublisher, scope: _PublicationScope) -> None:
        self._publisher = publisher
        self._scope = scope

    def publish_terminal(self, record: RunRecord, budget: Budget) -> Literal[EvidenceStatus.PARTIAL] | None:
        with self._scope(record, budget):
            return self._publisher.publish_terminal(record, budget)
        # Even a defective observer must never turn a failed write into an acknowledgement.
        raise ConfigurationError("The publication observer suppressed a storage failure")


def run_blackout_command(
    action: str, *, lab_path: Path, state_path: Path, world_path: Path | None = None,
    replay_source: str | None = None, source_manifest_sha256: str | None = None,
    control_factory: Callable[[SmokeLab, SmokeJournal, RunSpec], SmokeLibvirtControl] | None = None,
    expected_run_id: str | None = None, expected_publication: RunRecord | None = None,
    publication_scope: _PublicationScope | None = None,
    verify_publication: Callable[[], None] | None = None,
    qualification_cancellation: Event | None = None,
) -> tuple[int, dict[str, object]]:
    """Manage the enrolled fixture, with an optional internal qualification factory for a run."""
    if action not in ("run", "recover", "replay"):
        raise ConfigurationError("Unsupported Blackout controller action")
    if control_factory is not None and (action != "run" or not callable(control_factory)):
        raise ConfigurationError("A Blackout qualification factory requires an original run")
    if qualification_cancellation is not None and (control_factory is None or type(qualification_cancellation) is not Event):
        raise ConfigurationError("An existing cancellation event requires a Blackout qualification run")
    if publication_scope is not None and (not callable(publication_scope) or control_factory is None):
        raise ConfigurationError("A publication observer requires an enrolled qualification run")
    if verify_publication is not None and (expected_publication is None or not callable(verify_publication)):
        raise ConfigurationError("Publication input verification requires pinned recovery")
    if expected_publication is not None and (
        action != "recover" or type(expected_publication) is not RunRecord or expected_run_id != expected_publication.run_id
    ):
        raise ConfigurationError("A pinned publication requires recovery of the same run")
    if expected_run_id is not None and action != "recover":
        raise ConfigurationError("An expected pending run ID requires Blackout recovery")
    replaying = action == "replay"
    if source_manifest_sha256 is not None and not replaying:
        raise ConfigurationError("A source manifest pin requires Blackout replay")
    if replaying != (replay_source is not None) or replaying != (world_path is None):
        raise ConfigurationError("Supply the sealed source for replay or the world file for run and recovery")
    _require_linux()
    recover = action == "recover"
    try:
        lab = load_smoke_lab(lab_path)
        if (publication_scope is not None or expected_publication is not None) and lab.evidence_storage is None:
            raise ConfigurationError("Storage qualification requires independent Blackout evidence")
        from .replay import prepare_replay
        from .smoke_backend import SmokeBackend, smoke_replay_lifecycle, smoke_replay_resources, smoke_replay_spec, smoke_run_spec

        state = _private_path(state_path, "Blackout state")
        resource_capture = action == "run"
        lifecycle_capture = action == "run"
        replay_source_manifest_sha256 = None
        if replay_source is None:
            assert world_path is not None
            world = validate_world(decode_json_object(
                _read_operator_file(world_path, limit=MAX_CONFIG_BYTES, label="Blackout world configuration")
            ))
            if world.settings()["name"] != "blackout":
                raise ConfigurationError("The fixed Blackout smoke requires a Blackout v1 world")
            spec = smoke_run_spec(world, fixture_id=lab.fixture_id)

        state_identity = None
        storage_binding = nullcontext()
        if lab.evidence_storage is None:
            state_identity = _prepare_state(state, recover=recover or replaying)
            if state_identity is None:
                if replaying:
                    raise ConfigurationError("Replay requires an existing state root with the sealed source experiment")
                return 0, {"ok": True, "status": "no-pending-run", "record": None}
        else:
            storage_binding = _bind_blackout_evidence(lab, state, allow_new=action == "run" and publication_scope is None)

        with storage_binding as storage:
            evidence_root = state / "evidence" if storage is None else storage.root
            if replay_source is not None:
                plan = prepare_replay(evidence_root, replay_source, manifest_sha256=source_manifest_sha256)
                if storage is not None:
                    storage.verify()
                spec = smoke_replay_spec(plan, lab)
                resource_capture = smoke_replay_resources(plan)
                lifecycle_capture = smoke_replay_lifecycle(plan)
                world = plan.world
                replay_source_manifest_sha256 = plan.source_manifest_sha256
            if state_identity is not None:
                _register_state(lab, state, state_identity)

            from .controller import Controller
            from .smoke_control import SmokeLibvirtControl
            from .smoke_evidence import SmokeEvidenceStore
            from .smoke_journal import SmokeJournal

            journal = SmokeJournal(state / _MUTATION_DB, deployment_sha256=lab.sha256)
            journal.require_settled()
            if control_factory is None:
                control = SmokeLibvirtControl(lab, journal)
            else:
                control = control_factory(lab, journal, spec)
                if not isinstance(control, SmokeLibvirtControl) or control.lab is not lab or control._journal is not journal:
                    raise ConfigurationError("The Blackout qualification control must use the enrolled lab and mutation journal")

            def read_lifecycle(
                record: RunRecord, check_budget: Callable[[], None],
            ) -> tuple[TerminalLifecycleRow, ...] | None:
                return controller.terminal_lifecycle(record, check_budget)

            root_check = {} if storage is None else {"verify_root": storage.verify}
            evidence = SmokeEvidenceStore(evidence_root, lifecycle_reader=read_lifecycle, **root_check)
            backend = SmokeBackend(
                control, evidence, world, replay_of=replay_source, resource_capture=resource_capture,
                lifecycle_capture=lifecycle_capture, replay_source_manifest_sha256=replay_source_manifest_sha256,
            )
            publisher = evidence if publication_scope is None else _ObservedPublisher(evidence, publication_scope)
            controller = Controller(
                state / _CONTROLLER_DB, lab.lab_id, backend, lab_binding_sha256=lab.sha256, publisher=publisher,
            )
        if recover:
            # Reconciliation uses the controller's independent recovery budgets.
            if expected_publication is not None:
                result = controller.recover(
                    expected_spec=spec, expected_run_id=expected_run_id, expected_publication=expected_publication,
                    verify_publication=verify_publication,
                )
            elif expected_run_id is None:
                result = controller.recover(expected_spec=spec)
            else:
                result = controller.recover(expected_spec=spec, expected_run_id=expected_run_id)
            if result is None:
                return 0, {"ok": True, "status": "no-pending-run", "record": None}
        elif qualification_cancellation is not None:
            # The enclosing qualification owns SIGINT and SIGTERM through
            # cleanup and readback. A second handler would hide cancellation.
            if qualification_cancellation.is_set():
                raise ConfigurationError("Blackout qualification was cancelled before dispatch")
            result = controller.run(spec, cancellation=qualification_cancellation)
        else:
            result = _run_cancellable(controller, spec)
        code, response = _record_result(result, recover=recover)
        if replay_source is not None:
            response["replay_of"] = replay_source
            response["replay_source_manifest_sha256"] = replay_source_manifest_sha256
        return code, response
    except (LabBusy, RecoveryRequired) as exc:
        status = "busy" if isinstance(exc, LabBusy) else "recovery-required"
        return 1, {"ok": False, "status": status, "error": str(exc)[:_MAX_ERROR_CHARS]}
    except (OSError, sqlite3.Error, ValueError) as exc:
        if is_storage_capacity_error(exc):
            return _storage_capacity_result()
        if isinstance(exc, ValueError):
            raise ConfigurationError(str(exc)[:_MAX_ERROR_CHARS]) from exc
        raise ConfigurationError("The enrolled Blackout state could not be opened or updated") from exc
