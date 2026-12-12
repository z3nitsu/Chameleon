# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure the stable SQLite files shared by one managed deployment."""

from contextlib import ExitStack
from datetime import UTC, datetime
from hashlib import sha256
import os
from pathlib import Path
import sqlite3
import stat
import sys

from .controller_lease_observation import observe_controller_lease
from .controller_status import _JOURNAL_LIMIT, _controller_database, _lab, _read_database, _run
from .evidence_allocation import _STAT_BLOCK_BYTES, _allocation_state
from .evidence_manifest import EvidenceError, _SHA256, _matching, canonical_json
from .host_link_identity import HostLinkIdentityError, read_host_boot_id
from .journal_storage_comparison import _EMPTY_IDS, append_run_id, validate_journal_storage
from .paired_state import _ANALYSIS_DB, _PAIRED_RUN_DB, _SIMULATOR_DB
from .smoke_cli import _CONTROLLER_DB, _MUTATION_DB, _SQLITE_SUFFIXES, _entry_if_present, _private_database
from .smoke_journal import _host_boot_id


_LEASE = _CONTROLLER_DB + ".lease"
_SINGLE = {"controller": _CONTROLLER_DB, "analysis": _MUTATION_DB}
_PAIRED = {
    "controller": _CONTROLLER_DB, "analysis": _ANALYSIS_DB,
    "paired": _PAIRED_RUN_DB, "simulator": _SIMULATOR_DB,
}
_NAMES = frozenset((*_SINGLE.values(), *_PAIRED.values(), _LEASE))


def _identity_digest(info: os.stat_result) -> str:
    return sha256(canonical_json([info.st_dev, info.st_ino])).hexdigest()


def _inventory(root: int, directory: os.stat_result) -> dict[str, os.stat_result]:
    files = {}
    for name in _NAMES:
        for suffix in _SQLITE_SUFFIXES[1:]:
            if _entry_if_present(name + suffix, root) is not None:
                raise EvidenceError("Journal storage cannot be measured while SQLite sidecars exist")
        entry = _entry_if_present(name, root)
        if entry is None:
            continue
        if not _private_database(entry, directory.st_dev, directory.st_uid) or entry.st_size > _JOURNAL_LIMIT:
            raise EvidenceError("Journal storage requires protected local files within the size limit")
        files[name] = entry
    databases = files.keys() - {_LEASE}
    if databases not in (set(_SINGLE.values()), set(_PAIRED.values())):
        raise EvidenceError("Expected a complete single-domain or paired journal set")
    return files


def _snapshot(state: Path, root: int) -> tuple[os.stat_result, dict[str, os.stat_result]]:
    directory = os.fstat(root)
    if (
        directory.st_uid != os.geteuid() or stat.S_IMODE(directory.st_mode) != 0o700
        or state.resolve(strict=True) != state or _allocation_state(directory) != _allocation_state(state.lstat())
    ):
        raise EvidenceError("Journal storage requires a stable operator-owned 0700 state directory")
    return directory, _inventory(root, directory)


def _require_tables(db: sqlite3.Connection, *names: str) -> None:
    for name in names:
        row = db.execute("SELECT type, rootpage FROM sqlite_schema WHERE name = ?", (name,)).fetchone()
        if row is None or row[0] != "table" or type(row[1]) is not int or row[1] <= 0:
            raise EvidenceError("The journal lacks a required lifecycle table")


def _role_binding(db: sqlite3.Connection) -> str:
    _require_tables(db, "deployment", "mutations", "enrollments")
    rows = db.execute("SELECT singleton, sha256 FROM deployment LIMIT 2").fetchall()
    if len(rows) != 1 or type(rows[0][0]) is not int or rows[0][0] != 1:
        raise EvidenceError("Invalid domain journal deployment record")
    if db.execute("SELECT 1 FROM mutations WHERE acknowledged_utc IS NULL LIMIT 1").fetchone():
        raise EvidenceError("Resolve pending domain mutations before measuring journal storage")
    return _matching(rows[0][1], "domain journal binding", _SHA256)


def _check_journals(dbs: dict[str, sqlite3.Connection], deployment: str) -> tuple[int, int, str]:
    controller = dbs["controller"]
    _require_tables(controller, "lab", "runs", "events")
    if _lab(controller)[1] != deployment:
        raise EvidenceError("Controller journal does not match the pinned deployment")
    if _run(controller, None) or controller.execute("SELECT 1 FROM runs WHERE end_utc IS NULL LIMIT 1").fetchone():
        raise EvidenceError("Resolve pending controller work before measuring journal storage")
    # Controller reservations append to the rowid table. Keep start-clock
    # ordering independent for the later check against selected manifests.
    runs, fingerprint = 0, _EMPTY_IDS
    for row in controller.execute("SELECT run_id FROM runs ORDER BY rowid"):
        fingerprint = append_run_id(fingerprint, row[0])
        runs += 1
    events = controller.execute("SELECT count(*) FROM events").fetchone()[0]
    analysis = _role_binding(dbs["analysis"])
    if "paired" in dbs:
        simulator = _role_binding(dbs["simulator"])
        pair = dbs["paired"]
        _require_tables(pair, "paired_deployment", "paired_before_start", "paired_simulator_ready")
        rows = pair.execute(
            "SELECT singleton, deployment_sha256, analysis_sha256, simulator_sha256 FROM paired_deployment LIMIT 2"
        ).fetchall()
        if (
            analysis == simulator or len(rows) != 1 or type(rows[0][0]) is not int
            or tuple(rows[0]) != (1, deployment, analysis, simulator)
        ):
            raise EvidenceError("Paired journal does not match the deployment and role journals")
    elif analysis != deployment:
        raise EvidenceError("Domain journal does not match the pinned deployment")
    return runs, events, fingerprint


def _require_no_writer(state: Path) -> None:
    if observe_controller_lease(state / _LEASE) != ("not-observed", None):
        raise EvidenceError("The controller lease is held or its observation is unavailable")


def _file_report(entry: os.stat_result) -> dict[str, object]:
    return {
        "identity_sha256": _identity_digest(entry), "logical_bytes": entry.st_size,
        "allocated_bytes": entry.st_blocks * _STAT_BLOCK_BYTES,
    }


def _measure(state: Path, deployment: str) -> dict[str, object]:
    started = datetime.now(UTC).isoformat()
    boot = _host_boot_id(read_host_boot_id())
    with ExitStack() as stack:
        root = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        stack.callback(os.close, root)
        directory, files = _snapshot(state, root)
        initial = {name: _allocation_state(info) for name, info in files.items()}
        layout = _PAIRED if _PAIRED_RUN_DB in files else _SINGLE
        if _LEASE in files:
            _require_no_writer(state)
        # Pin every header before starting the bounded read transactions. Opening
        # the lease directly could release a same-process controller's POSIX lock.
        with ExitStack() as reads:
            paths = {key: reads.enter_context(_controller_database(state, name=name)) for key, name in layout.items()}
            dbs = {key: reads.enter_context(_read_database(path)) for key, path in paths.items()}
            runs, events, fingerprint = _check_journals(dbs, deployment)
        if _LEASE in files:
            _require_no_writer(state)
        elif runs or events:
            raise EvidenceError("A used controller journal requires its original lease file")
        final_directory, final = _snapshot(state, root)
        if (
            _allocation_state(directory) != _allocation_state(final_directory)
            or initial != {name: _allocation_state(info) for name, info in final.items()}
        ):
            raise EvidenceError("Controller state or file allocation changed during the measurement")
    if read_host_boot_id() != boot:
        raise EvidenceError("Host boot identity changed during the journal measurement")
    measured: dict[str, object] = {role: _file_report(files[name]) for role, name in layout.items()}
    measured["lease"] = _file_report(files[_LEASE]) if _LEASE in files else None
    report: dict[str, object] = {
        "schema_version": 2, "scope": "managed-journal-storage", "profile": "paired" if layout is _PAIRED else "single",
        "host_boot_sha256": sha256(boot.encode("ascii")).hexdigest(),
        "deployment_sha256": deployment, "state_identity_sha256": _identity_digest(directory),
        "checked_from_utc": started, "checked_until_utc": datetime.now(UTC).isoformat(),
        "stat_block_bytes": _STAT_BLOCK_BYTES, "files": measured,
        "total_logical_bytes": sum(entry.st_size for entry in files.values()),
        "total_allocated_bytes": sum(entry.st_blocks for entry in files.values()) * _STAT_BLOCK_BYTES,
        "run_count": runs, "event_count": events, "run_ids_sha256": fingerprint, "live_containment_verified": False,
    }
    validate_journal_storage(report)
    return report


def measure_journal_storage(state: Path, *, deployment_sha256: str) -> dict[str, object]:
    """Read a managed Linux deployment's journal allocation under operator-enforced quiescence."""
    _matching(deployment_sha256, "deployment SHA-256", _SHA256)
    if sys.platform != "linux" or not isinstance(state, Path):
        raise EvidenceError("Journal storage measurement requires a Linux controller state path")
    try:
        return _measure(state.absolute(), deployment_sha256)
    except EvidenceError:
        raise
    except (HostLinkIdentityError, OSError, RuntimeError, sqlite3.Error, ValueError):
        raise EvidenceError("Journal storage is unavailable or the protected journal set is invalid") from None
