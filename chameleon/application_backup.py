# SPDX-License-Identifier: GPL-3.0-or-later
"""Portable, receipt-pinned application evidence with independently enrolled replacement journals."""

from collections import defaultdict
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
import errno
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import sys
from uuid import uuid4

from . import application_registry as registry
from . import boot_artifacts as boot
from .application_deadline import DEFAULT_SOURCE_TIMEOUT, DEFAULT_TIMEOUT, Deadline, Grant, ReadTimeout
from .application_integrity import checked, protected
from .application_packets import SERVICE_COLLECTORS
from .application_quarantine import require_healthy
from .application_recovery import _read, journal_names, lock_root
from .application_roster import _PLAN_LIMIT, verify_shared
from .application_run import read_verified_run
from .application_witness import watch_root
from .config import ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .linux_file_publication import rename_noreplace, write_private_file
from .operator_files import private_path, read_operator_file

_MANIFEST = "manifest.json"
_RESTORE = "restoration.json"
_MANIFEST_LIMIT = 1024 * 1024
_MAX_BYTES = 32 * 1024 * 1024
_MAX_RUNS = 256
_MAX_COPIES = 16


def _require(ok: object) -> None:
    if not ok:
        raise ConfigurationError("Backup inventory, storage identities or evidence differ")


@contextmanager
def _operation() -> Iterator[None]:
    if sys.platform != "linux" or not os.geteuid():
        raise ConfigurationError("Backup operations require an unprivileged Linux operator")
    try:
        yield
    except ConfigurationError:
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError, OverflowError) as exc:
        raise ConfigurationError("Cannot verify or publish backup. Preserve the original media and pins") from exc


def _digest(raw: bytes) -> str:
    return sha256(raw).hexdigest()


def _hex(value: str, length: int = 64) -> bool:
    return isinstance(value, str) and len(value) == length and re.fullmatch("[0-9a-f]+", value) is not None


def _inventory(fd: int, names: set[str]) -> None:
    remaining = names.copy()
    with os.scandir(fd) as entries:
        for entry in entries:
            _require(entry.name in remaining)
            remaining.remove(entry.name)
    _require(not remaining)


def _open(stack: ExitStack, path: Path, device: int | None = None) -> int:
    dirs, _ = boot._linux_flags()
    chain = boot._directory_chain(str(path), os.geteuid(), dirs, stack)
    leaf = chain[-1]
    _require(stat.S_IMODE(leaf.initial.st_mode) == 0o700 and (device is None or leaf.initial.st_dev == device))
    stack.callback(boot._check_chain, chain)
    return leaf.fd


def _plan_name(pin: str) -> str:
    return "plan-" + pin + ".json"


@dataclass
class _Snapshot:
    # Only verified fixed journal filenames and hexadecimal identities enter the output tree.
    plans: dict[str, bytes] = field(default_factory=dict)
    roots: dict[str, dict[str, dict[str, bytes]]] = field(default_factory=dict)
    runs: dict[str, dict] = field(default_factory=dict)
    sessions: dict[str, dict[str, list[tuple[Path, str]]]] = field(default_factory=dict)
    size: int = 0

    def charge(self, raw: bytes) -> None:
        self.size += len(raw)
        _require(self.size <= _MAX_BYTES)

    def plan(self, path: Path, pin: str) -> None:
        _require(_hex(pin) and pin not in self.plans)
        raw = read_operator_file(path, limit=_PLAN_LIMIT, label="backup plan", private=True)
        self.charge(raw)
        self.plans[pin] = raw

    def add(self, directory: Path, pin: str, source: str, device: int) -> None:
        run = directory.name
        _require(_hex(source) and _hex(run, 32) and _hex(pin) and run not in self.runs)
        with ExitStack() as stack:
            fd = _open(stack, directory, device)
            _, flags = boot._linux_flags()
            names = journal_names(fd)
            _require(not any(name.startswith(".writing-") for name in names))
            files = {name: _read(fd, flags, name) for name in names}
            for raw in files.values():
                self.charge(raw)
            receipt, records = read_verified_run(directory, pin)
            _require(all(files[name] == raw for name, raw in records.items()))
            checked(files["start.json"], required=True)
            checked(files["receipt.json"], required=True)
            _require(receipt["schema_version"] == 2 and receipt["cleanup"] == "retired"
                     and "journal_sha256" in receipt["stages"]["retired"])
            _require(all(_read(fd, flags, name) == raw for name, raw in files.items()))
        session = receipt.get("service_session")
        shared = decode_json_object(files["plan.json"]).get("collector") in SERVICE_COLLECTORS
        _require(shared == (session is not None))
        if session:
            cohorts = self.sessions.setdefault(session["group_sha256"], {})
            cohorts.setdefault(session["session"], []).append((directory, pin))
        self.runs[run] = {"source": source, "receipt_sha256": pin,
                          "files": {name: _digest(raw) for name, raw in files.items()}}
        self.roots.setdefault(source, {})[run] = files

    def finalize(self, paths: dict[str, Path]) -> bytes:
        _require(self.sessions.keys() == self.plans.keys())
        seen = set()
        for pin, cohorts in self.sessions.items():
            for session, members in cohorts.items():
                _require(len({self.runs[path.name]["source"] for path, _ in members}) == len(members))
                _require(session not in seen and verify_shared(paths[pin], pin, members)["session"] == session)
                seen.add(session)
        raw = canonical_json({"version": 1, "runs": self.runs,
                              "plans": {pin: _digest(data) for pin, data in self.plans.items()}})
        _require(len(raw) <= _MANIFEST_LIMIT)
        return raw


def _capture(
    vault: int, runs: list[tuple[Path, str]], plans: list[tuple[Path, str]],
) -> tuple[_Snapshot, bytes]:
    _require(1 <= len(runs) <= _MAX_RUNS and len(plans) <= len(runs))
    snapshot = _Snapshot()
    for path, pin in plans:
        snapshot.plan(path, pin)
    grouped = defaultdict(list)
    for directory, pin in runs:
        path = private_path(directory, "source journal")
        grouped[path.parent].append((path, pin))
    for root, selected in grouped.items():
        with ExitStack() as stack:
            stack.enter_context(watch_root(root, "backup"))
            chain, _, flags = lock_root(stack, root)
            fd = chain[-1].fd
            require_healthy(root, fd)
            storage = registry.open_registry(stack, root, fd, flags)
            _require(storage is not None and storage.witness is not None and not registry._present(fd, "active"))
            for directory in (fd, storage.state, storage.witness):
                registry._check_devices(directory, vault)
            for path, pin in selected:
                snapshot.add(path, pin, storage.enrollment, os.fstat(fd).st_dev)
            boot._check_chain(chain)
    return snapshot, snapshot.finalize({pin: path for path, pin in plans})


def _load(path: Path, pin: str, *, replacement: bool = False) -> tuple[_Snapshot, bytes, dict[str, str]]:
    """Check the entire immutable tree before any destination is created or enrollment resumed."""
    _require(_hex(pin))
    snapshot = _Snapshot()
    bindings = {}
    with ExitStack() as stack:
        fd = _open(stack, path)
        device = os.fstat(fd).st_dev
        raw = read_operator_file(path / _MANIFEST, limit=_MANIFEST_LIMIT, label="backup manifest", private=True)
        _require(_digest(raw) == pin)
        manifest = decode_json_object(raw)
        runs, plans = manifest["runs"], manifest["plans"]
        _require(type(runs) is dict and 1 <= len(runs) <= _MAX_RUNS and type(plans) is dict and len(plans) <= len(runs))
        paths = {}
        for plan in plans:
            _require(_hex(plan))
            paths[plan] = path / _plan_name(plan)
            snapshot.plan(paths[plan], plan)
        for run, record in runs.items():
            source = record["source"]
            _require(_hex(source) and _hex(run, 32))
            snapshot.add(path / source / run, record["receipt_sha256"], source, device)
        _require(snapshot.finalize(paths) == raw)
        top = {_MANIFEST, *snapshot.roots, *(_plan_name(key) for key in paths)}
        if replacement:
            top.add(_RESTORE)
        _inventory(fd, top)
        _, flags = boot._linux_flags()
        for source, journals in snapshot.roots.items():
            with ExitStack() as handles:
                root = _open(handles, path / source, device)
                if replacement:
                    marker = registry._LOCAL if registry._present(root, registry._LOCAL) else registry._ENROLLING
                    bindings[source] = _digest(_read(root, flags, marker))
                else:
                    marker = registry._ARCHIVE
                    _require(_read(root, flags, marker) == canonical_json({"backup_sha256": pin}))
                _inventory(root, {marker, *journals})
        if replacement:
            restored = read_operator_file(path / _RESTORE, limit=_MANIFEST_LIMIT, label="restoration", private=True)
            _require(restored == _restoration(pin, bindings))
    return snapshot, raw, bindings


def _restoration(pin: str, bindings: dict[str, str]) -> bytes:
    return canonical_json(protected({"version": 1, "backup_sha256": pin, "enrollments": bindings}))


@contextmanager
def _mkdir(parent: int, name: str) -> Iterator[int]:
    dirs, _ = boot._linux_flags()
    os.mkdir(name, 0o700, dir_fd=parent)
    fd = os.open(name, dirs, dir_fd=parent)
    try:
        info = os.fstat(fd)
        _require(info.st_dev == os.fstat(parent).st_dev and info.st_uid == os.geteuid()
                 and stat.S_IMODE(info.st_mode) == 0o700)
        yield fd
        os.fsync(fd)
        _require(os.path.samestat(info, boot._entry_stat(name, parent)))
    finally:
        os.close(fd)


def _install(
    parent: int, path: Path, snapshot: _Snapshot, raw: bytes, *, vault: int | None = None, ready: str | None = None,
) -> None:
    _, flags = boot._linux_flags()
    staging = ".restore-" + uuid4().hex
    pin = _digest(raw)
    bindings = {}

    def write(fd: int, name: str, payload: bytes) -> None:
        write_private_file(fd, flags, name, payload, os.geteuid())

    with _mkdir(parent, staging) as top:
        write(top, _MANIFEST, raw)
        for key, plan in snapshot.plans.items():
            write(top, _plan_name(key), plan)
        for source, runs in snapshot.roots.items():
            with _mkdir(top, source) as root:
                if vault is None:
                    write(root, registry._ARCHIVE, canonical_json({"backup_sha256": pin}))
                else:
                    bindings[source] = registry.prepare_replacement(path / source, root, flags, vault)
                for run, files in runs.items():
                    with _mkdir(root, run) as journal:
                        for name, data in files.items():
                            write(journal, name, data)
        if vault is not None:
            write(top, _RESTORE, _restoration(pin, bindings))
    os.fsync(parent)
    _load(path.parent / staging, pin, replacement=vault is not None)
    rename_noreplace(parent, staging, ready or path.name)
    os.fsync(parent)


def _report(snapshot: _Snapshot, pin: str) -> dict:
    return {"ok": True, "backup_sha256": pin, "runs": len(snapshot.runs), "payload_bytes": snapshot.size,
            "receipts": {run: item["receipt_sha256"] for run, item in snapshot.runs.items()}}


def backup_runs(backup: Path, runs: list[tuple[Path, str]], plans: list[tuple[Path, str]]) -> dict:
    """Publish a new self-contained archive, never writing to its selected journals."""
    with _operation(), ExitStack() as stack:
        path = private_path(backup, "backup")
        parent = registry._auxiliary(stack, str(path.parent))
        _require(not registry._present(parent, path.name))
        snapshot, raw = _capture(parent, runs, plans)
        _install(parent, path, snapshot, raw)
        verified, _, _ = _load(path, _digest(raw))
        return _report(verified, _digest(raw))


def _locations(backup: Path, replicas: list[Path] | None, pin: str, *reserved: Path) -> list[Path]:
    _require(_hex(pin) and len(replicas or []) < _MAX_COPIES)
    paths = []
    for item in [backup, *(replicas or [])]:
        path = private_path(item, "backup")
        for other in (*reserved, *paths):
            _require(not path.is_relative_to(other) and not other.is_relative_to(path))
        paths.append(path)
    return paths


def _source(stack: ExitStack, path: Path, pin: str) -> tuple[int, _Snapshot, bytes]:
    # Release every descriptor of a rejected candidate before considering the next.
    with _operation(), ExitStack() as handles:
        vault = _open(handles, path)
        snapshot, raw, _ = _load(path, pin)
        _require(os.path.samestat(os.fstat(vault), path.stat(follow_symlinks=False)))
        stack.enter_context(handles.pop_all())
        return vault, snapshot, raw


def _separate(left: int, right: int) -> None:
    # The second argument also undergoes the persistent-filesystem check.
    registry._check_devices(left, right)
    registry._check_devices(right, left)


def replicate_backup(
    backup: Path, destination: Path, pin: str, *, source_timeout: int = DEFAULT_SOURCE_TIMEOUT,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict:
    """Copy one verified snapshot to independent storage without replacing any existing entry."""
    with _operation():
        budget = Deadline(timeout, source_timeout)
        target = private_path(destination, "replica")
        path, = _locations(backup, None, pin, target)
        return budget.run(lambda grant: _replicate(path, target, pin, grant), writable=True)


def _replicate(path: Path, target: Path, pin: str, grant: Grant) -> dict:
    with _operation(), ExitStack() as stack:
        vault, snapshot, raw = _source(stack, path, pin)
        grant()
        parent = registry._auxiliary(stack, str(target.parent))
        _separate(vault, parent)
        created = not registry._present(parent, target.name)
        if created:
            _install(parent, target, snapshot, raw)
        else:
            os.fsync(parent)
        _open(stack, target, os.fstat(parent).st_dev)
        verified, _, _ = _load(target, pin)
        return {**_report(verified, pin), "created": created}


def _verify(path: Path, pin: str) -> dict:
    with _operation(), ExitStack() as stack:
        vault, snapshot, _ = _source(stack, path, pin)
        info = os.fstat(vault)
        return {"report": _report(snapshot, pin), "identity": [info.st_dev, info.st_ino]}


def _audit_copy(path: Path, pin: str) -> dict:
    try:
        return _verify(path, pin)
    except ConfigurationError:
        return {}


def _audit_devices(verified: dict[Path, list[int]]) -> dict:
    try:
        _check_audit_devices(verified)
    except ConfigurationError:
        return {"independent": False}
    return {"independent": True}


def _check_audit_devices(verified: dict[Path, list[int]]) -> None:
    with _operation(), ExitStack() as stack:
        devices = []
        for path, identity in verified.items():
            vault = _open(stack, path)
            info = os.fstat(vault)
            _require(identity == [info.st_dev, info.st_ino])
            for previous in devices:
                _separate(previous, vault)
            devices.append(vault)


def verify_backup(
    backup: Path, pin: str, *, replicas: list[Path] | None = None, source_timeout: int = DEFAULT_SOURCE_TIMEOUT,
    timeout: int = DEFAULT_TIMEOUT,
) -> dict:
    """Audit all requested copies. A usable copy alone does not establish redundancy."""
    with _operation():
        budget = Deadline(timeout, source_timeout)
        paths = _locations(backup, replicas, pin)
        if not replicas:
            return budget.run(lambda _: _verify(paths[0], pin))["report"]
        verified = {}
        for index, path in enumerate(paths):
            try:
                result = budget.run(lambda _: _audit_copy(path, pin))
            except ReadTimeout:
                budget.timed_out.append(index)
                continue
            if result:
                verified[path] = result["identity"]
        independent = False
        if len(verified) >= 2:
            try:
                independent = budget.run(lambda _: _audit_devices(verified))["independent"]
            except ReadTimeout:
                pass
        copies = [path in verified for path in paths]
        return budget.report({"ok": all(copies) and independent, "backup_sha256": pin,
                              "verified_copies": copies, "independent": independent})


def _domains(stack: ExitStack, target: Path) -> tuple[list[int], list[list[int]]]:
    parent = registry._auxiliary(stack, str(target.parent))
    _, peers = registry._domains(stack, target, parent)
    _require(len(peers) == 2)
    directories = [parent, *peers]
    identities = []
    for fd in directories:
        info = os.fstat(fd)
        identities.append([info.st_dev, info.st_ino, os.fstatvfs(fd).f_fsid])
    return directories, identities


def _enclosing_volume(stack: ExitStack, path: Path) -> int:
    # A stalled directory lookup cannot be retried in the winning worker. Its
    # private parent proves placement only if no mount intervenes at this entry.
    parent = registry._auxiliary(stack, str(path.parent))
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as mounts:
        for line in mounts:
            point = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), line.split()[4])
            _require(not Path(point).is_relative_to(path))
    return parent


def _placement(path: Path, target: Path, *, enclosing: bool = False) -> dict:
    with _operation(), ExitStack() as stack:
        directories, identities = _domains(stack, target)
        if enclosing:
            copy = _enclosing_volume(stack, path)
        else:
            try:
                copy = _open(stack, path)
            except OSError as exc:
                if exc.errno not in (errno.ENOENT, errno.EIO, errno.ENODEV, errno.ENXIO, errno.ESTALE, errno.ETIMEDOUT):
                    raise
                return {"domains": identities, "available": False}
        for directory in directories:
            registry._check_devices(copy, directory)
        return {"domains": identities, "available": not enclosing}


def restore_backup(
    backup: Path, destination: Path, pin: str, *, replicas: list[Path] | None = None,
    source_timeout: int = DEFAULT_SOURCE_TIMEOUT, timeout: int = DEFAULT_TIMEOUT,
) -> dict:
    """Bound source selection and grant at most one worker permission to publish."""
    with _operation():
        budget = Deadline(timeout, source_timeout)
        target = private_path(destination, "replacement")
        ready = ".restoring-" + registry._key(target)
        peers = [Path(os.environ[key]) for key in (registry._STATE, registry._WITNESS) if key in os.environ]
        paths = _locations(backup, replicas, pin, target, target.parent / ready, *peers)
        domains = None
        available = []
        for index, path in enumerate(paths):
            try:
                placement = budget.run(lambda _: _placement(path, target))
            except ReadTimeout:
                budget.timed_out.append(index)
                placement = budget.run(lambda _: _placement(path, target, enclosing=True))
            if domains is None:
                domains = placement["domains"]
            _require(domains == placement["domains"])
            if placement["available"]:
                available.append(index)
        for index in available:
            try:
                result = budget.run(lambda grant: _restore(paths[index], target, pin, ready, domains, grant),
                                    writable=True)
            except ReadTimeout:
                budget.timed_out.append(index)
                continue
            if result:
                if replicas:
                    result["source_index"] = index
                return budget.report(result)
        if budget.timed_out:
            raise ConfigurationError("Backup sources timed out and no complete copy verified")
        raise ConfigurationError("No complete backup matches the retained digest")


def _restore(path: Path, target: Path, pin: str, ready: str, expected_domains: list[list[int]], grant: Grant) -> dict:
    with _operation(), ExitStack() as stack:
        try:
            vault, snapshot, raw = _source(stack, path, pin)
        except ConfigurationError:
            return {}
        grant()
        directories, identities = _domains(stack, target)
        _require(identities == expected_domains)
        for directory in directories:
            registry._check_devices(vault, directory)
        parent = directories[0]
        published = registry._present(parent, target.name)
        if published:
            _require(not registry._present(parent, ready))
        elif not registry._present(parent, ready):
            _install(parent, target, snapshot, raw, vault=vault, ready=ready)
        os.fsync(parent)
        # Bind each held inode to its future path. The staging path cannot
        # authenticate as a live run root, even after an interrupted enrollment.
        work = target if published else target.parent / ready
        dirs, _ = boot._linux_flags()
        tree = os.open(work.name, dirs, dir_fd=parent)
        stack.callback(os.close, tree)
        _require(os.fstat(tree).st_dev == os.fstat(parent).st_dev)
        _, _, bindings = _load(work, pin, replacement=True)
        for source, expected in bindings.items():
            with ExitStack() as handles:
                root = target / source
                chain, _, flags = lock_root(handles, work / source)
                fd = chain[-1].fd
                marker = registry._LOCAL if registry._present(fd, registry._LOCAL) else registry._ENROLLING
                _require(_digest(_read(fd, flags, marker)) == expected)
                enrolled = registry.open_registry(handles, root, fd, flags, create=not published)
                _require(enrolled is not None and enrolled.witness is not None and enrolled.enrollment == expected)
                for directory in (fd, enrolled.state, enrolled.witness):
                    registry._check_devices(vault, directory)
                require_healthy(root, fd)
                boot._check_chain(chain, exact_private=False)
        if not published:
            _require(_load(work, pin, replacement=True)[2] == bindings)
            _require(os.path.samestat(os.fstat(tree), boot._entry_stat(ready, parent)))
            rename_noreplace(parent, ready, target.name)
            os.fsync(parent)
        _require(os.path.samestat(os.fstat(tree), boot._entry_stat(target.name, parent)))
        verified, _, current = _load(target, pin, replacement=True)
        _require(current == bindings)
        return {**_report(verified, pin), "enrollments": bindings}
