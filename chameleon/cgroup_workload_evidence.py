# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain and verify cgroup counter observations for a native network workload."""

from dataclasses import asdict, dataclass
from hashlib import sha256
from uuid import UUID

from .cgroup_counters import (
    CgroupResourceError,
    MAX_CGROUP_COUNTER_BYTES,
    MAX_CGROUP_PROCESSES_BYTES,
    MAX_CGROUP_STATS_BYTES,
    MEMORY_CONTROL_FIELDS,
    MemoryControl,
    parse_cgroup_counter,
    parse_cgroup_processes,
    parse_cgroup_stats,
    parse_memory_control,
)
from .config import ConfigurationError, decode_json_object
from .events import MAX_COUNTER
from .evidence_manifest import EvidenceError, _fields, _matching, _SHA256, _unsigned, canonical_json, experiment_id
from .native_workload_profile import require_distinct_guest_arguments, validate_workload_profile, verify_workload_profile_roster
from .network_environment import MAX_MACHINES
from .qemu_batch_journal import BatchGeneration


CGROUP_WORKLOAD_ARTIFACT = "workload-resources.json"
MAX_CGROUP_WORKLOAD_BYTES = 128 * 1024
ISOLATION_CGROUP_WORKLOAD_SCOPE = "native-udp-isolation-study-cgroup-v2"

_SCOPE = "native-udp-batch-cgroup-v2"
_SUPPORTED_SCOPES = (_SCOPE, ISOLATION_CGROUP_WORKLOAD_SCOPE)
_SNAPSHOT_SCOPE = "current-cgroup-v2-counters"
SUPERVISED_SCOPE = "supervised-cgroup-v2-counters"
_MAX_PID = 2**31 - 1
_MAX_U64 = 2**64 - 1
_CPU_FIELDS = ("usage_usec", "user_usec", "system_usec")
_TREE_FIELDS = ("nr_descendants", "nr_dying_descendants")
_GENERATION_FIELDS = {"pid", "start_ticks", "argv_sha256"}
_PHASES = ("before", "admitted", "retired")
_DOCUMENT_FIELDS = {"schema_version", "scope", "run_id", "boot_id", "controller_pid", "guests", *_PHASES}
_RAW_FIELDS = {"memory.current", "memory.peak", "cpu.stat", "cgroup.stat"}
_OBSERVATION_FIELDS = {
    "schema_version", "scope", "scope_sha256", "window_start_ns", "window_end_ns", "process_count",
    "descendants", "dying_descendants", "memory_current_bytes", "lifetime_memory_peak_bytes",
    "cpu_usage_usec", "cpu_user_usec", "cpu_system_usec", "raw",
}
_MEMBERSHIP_FIELDS = {"before", "after"}
# Envelopes 2 and 3 share the same kernel records. Later samples add memory
# controls and then the observer identities needed to compare PIDs and times.
_SAMPLE_VERSION = {1: 1, 2: 2, 3: 2, 4: 3, 5: 4}
WORKLOAD_SAMPLE_VERSION = 4


@dataclass(frozen=True, slots=True, kw_only=True)
class NativeCgroupWorkload:
    run_id: str
    boot_id: str
    controller_pid: int
    guests: tuple[BatchGeneration, ...]
    before: dict[str, object]
    admitted: dict[str, object]
    retired: dict[str, object]
    scope: str = _SCOPE
    launch_profile: dict[str, object] | None = None


@dataclass(frozen=True, slots=True)
class _Observation:
    scope_sha256: str
    start_ns: int
    end_ns: int
    peak_bytes: int
    cpu: tuple[int, int, int]
    memory_control: MemoryControl | None
    observer_namespaces: dict[str, dict[str, int]] | None

    def require_successor(self, later: "_Observation") -> None:
        if self.observer_namespaces != later.observer_namespaces:
            raise EvidenceError("Observer PID or time namespace changed between workload samples")
        if self.scope_sha256 != later.scope_sha256:
            raise EvidenceError("The workload cgroup scope changed between counter observations")
        if (
            self.end_ns > later.start_ns or self.peak_bytes > later.peak_bytes
            or any(first > last for first, last in zip(self.cpu, later.cpu, strict=True))
        ):
            raise EvidenceError("Cgroup workload observations overlap or cumulative counters decreased")
        if self.memory_control is not None and later.memory_control is not None:
            try:
                self.memory_control.require_successor(later.memory_control)
            except CgroupResourceError as exc:
                raise EvidenceError(str(exc)) from exc


def _require_boot_id(value: object) -> None:
    if type(value) is str and len(value) == 36:
        try:
            boot = UUID(value)
        except ValueError:
            pass
        else:
            if boot.int and str(boot) == value:
                return
    raise EvidenceError("Invalid cgroup workload boot UUID")


def _ordered_guests(guests: tuple[BatchGeneration, ...]) -> tuple[BatchGeneration, ...]:
    if (
        type(guests) is not tuple or not 1 <= len(guests) <= MAX_MACHINES
        or any(type(guest) is not BatchGeneration for guest in guests)
        or len({guest.pid for guest in guests}) != len(guests)
    ):
        raise EvidenceError("A cgroup workload requires a bounded roster of unique guest generations")
    require_distinct_guest_arguments(guests)
    return tuple(sorted(guests, key=lambda guest: guest.pid))


def _require_controller(value: object, guests: tuple[BatchGeneration, ...]) -> int:
    pid = _unsigned(value, "cgroup workload controller PID", _MAX_PID)
    if not pid or any(guest.pid == pid for guest in guests):
        raise EvidenceError("The cgroup workload controller PID must be positive and distinct from the guest roster")
    return pid


def _check_guest_rows(value: object, guests: tuple[BatchGeneration, ...]) -> None:
    if type(value) is not list or len(value) != len(guests):
        raise EvidenceError("The retained cgroup guest roster differs from the native batch")
    for raw, guest in zip(value, guests, strict=True):
        row = _fields(raw, "cgroup guest generation", _GENERATION_FIELDS)
        if (
            _unsigned(row["pid"], "cgroup guest PID", _MAX_PID) != guest.pid
            or _unsigned(row["start_ticks"], "cgroup guest start ticks", _MAX_U64) != guest.start_ticks
            or row["argv_sha256"] != guest.argv_sha256
        ):
            raise EvidenceError("The retained cgroup guest generation differs from the native batch")


def _ascii_bytes(value: object, limit: int) -> bytes:
    if type(value) is not str or len(value) > limit or not value.isascii():
        raise EvidenceError("The retained cgroup counter text is invalid or oversized")
    return value.encode("ascii")


def _time(value: object) -> int:
    return _unsigned(value, "cgroup monotonic timestamp", MAX_COUNTER)


def _verify_membership(value: object, expected: frozenset[int]) -> None:
    membership = _fields(value, "cgroup process membership", _MEMBERSHIP_FIELDS)
    for boundary in ("before", "after"):
        try:
            pids = parse_cgroup_processes(_ascii_bytes(membership[boundary], MAX_CGROUP_PROCESSES_BYTES))
        except CgroupResourceError as exc:
            raise EvidenceError("Invalid retained cgroup process membership text") from exc
        if pids != expected:
            raise EvidenceError("The retained cgroup process membership differs from the expected phase roster")


def _observer_namespaces(value: object) -> dict[str, dict[str, int]]:
    entries = _fields(value, "workload observer namespaces", {"pid", "time"})
    result = {}
    for name, entry in entries.items():
        pair = _fields(entry, "observer namespace identity", {"device", "inode"})
        identity = {key: _unsigned(number, "observer namespace identifier", _MAX_U64) for key, number in pair.items()}
        if not all(identity.values()):
            raise EvidenceError("Observer namespace identities must be positive")
        result[name] = identity
    if result["pid"] == result["time"]:
        raise EvidenceError("The PID and time namespace identities must be distinct")
    return result


def _counters(value: object, *, version: int, required_scope: str = _SNAPSHOT_SCOPE) -> _Observation:
    fields = _OBSERVATION_FIELDS if version == 1 else _OBSERVATION_FIELDS | {"membership"}
    if version >= 4:
        fields = fields | {"observer_namespaces"}
    row = _fields(value, "cgroup observation", fields)
    if type(row["schema_version"]) is not int or row["schema_version"] != version or row["scope"] != required_scope:
        raise EvidenceError("Invalid cgroup counter observation version or scope")
    scope = _matching(row["scope_sha256"], "cgroup scope digest", _SHA256)
    start, end = _time(row["window_start_ns"]), _time(row["window_end_ns"])
    if start >= end:
        raise EvidenceError("The cgroup counter observation window is empty or reversed")

    namespaces = _observer_namespaces(row["observer_namespaces"]) if version >= 4 else None
    raw_fields = _RAW_FIELDS | MEMORY_CONTROL_FIELDS if version >= 3 else _RAW_FIELDS
    raw = _fields(row["raw"], "raw cgroup counters", raw_fields)
    try:
        current = parse_cgroup_counter(_ascii_bytes(raw["memory.current"], MAX_CGROUP_COUNTER_BYTES))
        peak = parse_cgroup_counter(_ascii_bytes(raw["memory.peak"], MAX_CGROUP_COUNTER_BYTES))
        cpu = parse_cgroup_stats(_ascii_bytes(raw["cpu.stat"], MAX_CGROUP_STATS_BYTES), _CPU_FIELDS)
        tree = parse_cgroup_stats(_ascii_bytes(raw["cgroup.stat"], MAX_CGROUP_STATS_BYTES), _TREE_FIELDS)
        control = parse_memory_control(raw) if version >= 3 else None
    except CgroupResourceError as exc:
        raise EvidenceError("Invalid raw cgroup workload counters") from exc
    if current > peak or any(tree[field] for field in _TREE_FIELDS):
        raise EvidenceError("The cgroup workload requires a leaf and consistent current and peak memory")

    expected = {
        "descendants": tree["nr_descendants"], "dying_descendants": tree["nr_dying_descendants"],
        "memory_current_bytes": current, "lifetime_memory_peak_bytes": peak,
        "cpu_usage_usec": cpu["usage_usec"], "cpu_user_usec": cpu["user_usec"], "cpu_system_usec": cpu["system_usec"],
    }
    if any(_unsigned(row[key], "projected cgroup counter", _MAX_U64) != expected_value
           for key, expected_value in expected.items()):
        raise EvidenceError("The cgroup observation counters differ from their expected values")
    return _Observation(scope, start, end, peak, (cpu["usage_usec"], cpu["user_usec"], cpu["system_usec"]), control, namespaces)


def _observation(
    value: object, expected_processes: frozenset[int], *, version: int, required_scope: str = _SNAPSHOT_SCOPE,
) -> _Observation:
    if not isinstance(value, dict):
        raise EvidenceError("Invalid cgroup observation")
    counters = _counters(value, version=version, required_scope=required_scope)
    if _unsigned(value["process_count"], "cgroup process count", _MAX_U64) != len(expected_processes):
        raise EvidenceError("The cgroup process count differs from the expected phase roster")
    if version >= 2:
        _verify_membership(value["membership"], expected_processes)
    return counters


def verify_workload_sample(
    snapshot: dict[str, object], expected_pids: frozenset[int], *, previous: dict[str, object] | None,
) -> MemoryControl:
    """Apply the packet checks before proceeding past each live measurement."""
    return _verify_sample(snapshot, expected_pids, previous, _SNAPSHOT_SCOPE)


def verify_supervised_sample(
    snapshot: dict[str, object], expected_pids: frozenset[int], *, previous: dict[str, object] | None,
) -> MemoryControl:
    """Require counters obtained from outside the target cgroup."""
    return _verify_sample(snapshot, expected_pids, previous, SUPERVISED_SCOPE)


def _verify_sample(
    snapshot: dict[str, object], expected_pids: frozenset[int], previous: dict[str, object] | None, scope: str,
) -> MemoryControl:
    current = _observation(snapshot, expected_pids, version=WORKLOAD_SAMPLE_VERSION, required_scope=scope)
    if current.memory_control is None:
        raise EvidenceError("The workload sample lacks memory controls")
    if previous is not None:
        # The previous phase checked its own roster, which differs from the current one.
        _counters(previous, version=WORKLOAD_SAMPLE_VERSION, required_scope=scope).require_successor(current)
    return current.memory_control


def _phases(
    document: dict[str, object], controller_pid: int, guests: tuple[BatchGeneration, ...], *, version: int,
) -> tuple[_Observation, _Observation, _Observation]:
    controller = frozenset({controller_pid})
    workload = controller.union(guest.pid for guest in guests)
    before = _observation(document["before"], controller, version=version)
    admitted = _observation(document["admitted"], workload, version=version)
    retired = _observation(document["retired"], controller, version=version)
    before.require_successor(admitted)
    admitted.require_successor(retired)
    return before, admitted, retired


def encode_cgroup_workload(workload: NativeCgroupWorkload) -> bytes:
    """Encode reviewed counter snapshots as a bounded canonical artifact."""
    if type(workload) is not NativeCgroupWorkload:
        raise EvidenceError("Expected a typed native cgroup workload")
    if type(workload.scope) is not str or workload.scope not in _SUPPORTED_SCOPES:
        raise EvidenceError("The cgroup workload requires a reviewed scope")
    run_id = experiment_id(workload.run_id)
    _require_boot_id(workload.boot_id)
    guests = _ordered_guests(workload.guests)
    controller_pid = _require_controller(workload.controller_pid, guests)
    version = workload.before.get("schema_version") if type(workload.before) is dict else None
    if type(version) is not int or version not in _SAMPLE_VERSION.values():
        raise EvidenceError("Invalid cgroup counter observation version")
    if workload.scope == ISOLATION_CGROUP_WORKLOAD_SCOPE and version == 1:
        raise EvidenceError("The isolation cgroup workload requires exact process membership")
    if version >= 3 and workload.launch_profile is None:
        raise EvidenceError("Cgroup memory controls require a launch profile")
    document = {
        "schema_version": version, "scope": workload.scope, "run_id": run_id, "boot_id": workload.boot_id,
        "controller_pid": controller_pid, "guests": [asdict(guest) for guest in guests],
        "before": workload.before, "admitted": workload.admitted, "retired": workload.retired,
    }
    _phases(document, controller_pid, guests, version=version)
    if workload.launch_profile is not None:
        if version == 1:
            raise EvidenceError("A launch profile requires exact process membership")
        document["schema_version"] = version + 1
        document["launch_profile"] = validate_workload_profile(workload.launch_profile, guest_count=len(guests))
    raw = canonical_json(document) + b"\n"
    if len(raw) > MAX_CGROUP_WORKLOAD_BYTES:
        raise EvidenceError("The cgroup workload artifact exceeds its byte limit")
    return raw


def verify_cgroup_workload(
    raw: bytes, *, run_id: str, boot_id: str, guests: tuple[BatchGeneration, ...],
    broker_window: tuple[int, int], first_resume_ns: int, expected_scope: str = _SCOPE,
    domain_initrds: dict[str, str | None] | None = None,
) -> dict[str, object]:
    """Reconstruct retained counters and bind their phases to the verified batch observation."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_CGROUP_WORKLOAD_BYTES:
        raise EvidenceError("The cgroup workload artifact is empty or exceeds its byte limit")
    if type(expected_scope) is not str or expected_scope not in _SUPPORTED_SCOPES:
        raise EvidenceError("The cgroup workload requires a reviewed expected scope")
    if type(broker_window) is not tuple or len(broker_window) != 2:
        raise EvidenceError("The cgroup workload requires the native batch broker window")
    broker_start, broker_end = map(_time, broker_window)
    first_resume = _time(first_resume_ns)
    expected_run = experiment_id(run_id)
    _require_boot_id(boot_id)
    ordered = _ordered_guests(guests)

    try:
        document = decode_json_object(raw)
    except ConfigurationError as exc:
        raise EvidenceError("Invalid cgroup workload JSON") from exc
    version = document.get("schema_version")
    _fields(document, "cgroup workload artifact", _DOCUMENT_FIELDS | ({"launch_profile"} if version in (3, 4, 5) else set()))
    if (
        type(version) is not int or version not in _SAMPLE_VERSION or document["scope"] != expected_scope
        or document["run_id"] != expected_run or document["boot_id"] != boot_id
    ):
        raise EvidenceError("The cgroup workload differs from the native batch version, run, boot or scope")
    if expected_scope == ISOLATION_CGROUP_WORKLOAD_SCOPE and version == 1:
        raise EvidenceError("The isolation cgroup workload requires exact process membership")
    controller_pid = _require_controller(document["controller_pid"], ordered)
    _check_guest_rows(document["guests"], ordered)
    profile = None
    if version >= 3:
        if type(domain_initrds) is not dict or len(domain_initrds) != len(ordered) or any(
            (digest is None) != (expected_scope == _SCOPE) for digest in domain_initrds.values()
        ):
            raise EvidenceError("The launch profile requires the original domain roster for this workload")
        profile = verify_workload_profile_roster(document["launch_profile"], domain_initrds)
    before, admitted, retired = _phases(document, controller_pid, ordered, version=_SAMPLE_VERSION[version])
    if not before.end_ns <= broker_start <= admitted.start_ns < admitted.end_ns <= first_resume < broker_end <= retired.start_ns:
        raise EvidenceError("Cgroup workload observations do not bracket native broker admission and retirement")
    if canonical_json(document) + b"\n" != raw:
        raise EvidenceError("The cgroup workload artifact is not canonical JSON")

    summary = {
        "scope": expected_scope, "scope_sha256": before.scope_sha256,
        "membership_verification": "count-only" if version == 1 else "exact-pid-set",
        **({"launch_profile": profile} if profile is not None else {}),
        "window_start_ns": before.start_ns, "window_end_ns": retired.end_ns, "guest_count": len(ordered),
        "cpu_usage_delta_usec": retired.cpu[0] - before.cpu[0], "memory_peak_before_bytes": before.peak_bytes,
        "lifetime_memory_peak_bytes": retired.peak_bytes,
        "peak_increased_during_observation": retired.peak_bytes > before.peak_bytes,
        "artifact": CGROUP_WORKLOAD_ARTIFACT, "artifact_sha256": sha256(raw).hexdigest(),
    }
    if before.observer_namespaces is not None:
        summary["observer_namespaces"] = before.observer_namespaces
    if before.memory_control is not None and retired.memory_control is not None:
        summary["memory_control"] = before.memory_control.summary_through(retired.memory_control)
    return summary
