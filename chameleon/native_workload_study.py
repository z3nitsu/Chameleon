# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare verified cgroup measurements from repeated native network experiments."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from itertools import pairwise
from pathlib import Path
import sys
from typing import Any, cast

from .cgroup_counters import _MAX_COUNTER
from .config import decode_json_object
from .evidence_allocation import EvidenceAllocationError, _AllocationTarget, _STAT_BLOCK_BYTES
from .evidence_manifest import EvidenceError, _SHA256, _unsigned, canonical_json, experiment_id
from .isolation_study_packet import _VerifiedIsolationStudy, _read_verified_isolation_study
from .native_packet_allocation import observe_native_packet_allocation
from .udp_peer_probe_batch_packet import _VerifiedUdpProbeBatchPacket, _read_verified_udp_probe_batch_packet


MAX_WORKLOAD_RUNS = 8
_METRICS = (
    "cpu_usage_delta_usec", "observation_duration_ns", "broker_duration_ns",
    "lifetime_memory_peak_bytes", "logical_packet_bytes",
)
_LIMITATIONS = (
    "Verify controller versions, host load and effective cgroup limits separately.",
    "Guest argument digests include per-launch identifiers and file descriptors. Use them to locate the original launches.",
    "Monotonic windows require the same host boot and time namespace. Membership was checked only at sampled boundaries.",
    "Distinct scope digests do not prove exclusive use. Use a fresh dedicated cgroup for each run.",
    "Memory peaks cover the cgroup lifetime. A previously reached peak can hide the workload's actual peak.",
)


@dataclass(frozen=True, slots=True)
class _Run:
    boot_id: str
    version: int
    inputs: dict[str, Any]
    launches: frozenset[str]
    generations: frozenset[tuple[int, int]]
    values: dict[str, Any]


def _read_run(path: Path, pin: str, kind: str) -> _Run:
    if kind == "udp-batch":
        return _run_from_packet(_read_verified_udp_probe_batch_packet(path, expected_manifest_sha256=pin))
    return _run_from_packet(_read_verified_isolation_study(path, expected_manifest_sha256=pin))


def _run_from_packet(packet: _VerifiedUdpProbeBatchPacket | _VerifiedIsolationStudy) -> _Run:
    inputs: dict[str, Any] = {}
    if isinstance(packet, _VerifiedUdpProbeBatchPacket):
        if len(packet.broker_versions) != 1:
            raise EvidenceError("All environments in a measured batch must use the same UDP broker version")
        inputs["broker_version"] = next(iter(packet.broker_versions))
    report: dict[str, Any] = packet.report
    counters = report.get("workload_resources")
    if not counters or counters["membership_verification"] != "exact-pid-set":
        raise EvidenceError("Each workload requires a measured packet with exact process membership")
    if "launch_profile" in counters:
        inputs["launch_profile"] = counters["launch_profile"]
    if "observer_namespaces" in counters:
        inputs["observer_namespaces"] = counters["observer_namespaces"]
    if "memory_control" in counters:
        inputs["leaf_memory_limit_bytes"] = counters["memory_control"]["limit_bytes"]

    # Use the same marker bytes as the replay verifier. No directory rescan or
    # second lookup of untrusted files is needed to recover the inventory.
    inventory = cast(dict[str, dict[str, Any]], decode_json_object(packet.manifest)["artifacts"])
    if isinstance(packet, _VerifiedUdpProbeBatchPacket):
        exits = [entry for pair in report["pairs"] for entry in pair["recorded_clean_exits"]]
        static = [pair["artifacts"][key] for pair in report["pairs"] for key in ("ports.json", "topology.json")]
    else:
        exits = report["recorded_clean_exits"]
        static = ["enrollment.json"]
    inputs["resume_order"] = [
        {key: row[key] for key in ("instance_id", "machine_id", "domain_uuid")} for row in report["resume_ack_ns"]
    ]
    inputs["artifact_digests"] = {name: inventory[name]["sha256"] for name in static}
    return _Run(
        boot_id=report["boot_id"], version=report["version"], inputs=inputs,
        launches=frozenset(entry["owner"]["launch_id"] for entry in exits),
        generations=frozenset((entry["generation"]["pid"], entry["generation"]["start_ticks"]) for entry in exits),
        values={
            **{key: value for key, value in counters.items() if key != "launch_profile"},
            "run_id": report["run_id"], "manifest_sha256": report["manifest_sha256"],
            "guest_argv_sha256": {
                entry["owner"]["member"]["domain_uuid"]: entry["generation"]["argv_sha256"] for entry in exits
            },
            "observation_duration_ns": counters["window_end_ns"] - counters["window_start_ns"],
            "broker_duration_ns": report["window_end_ns"] - report["window_start_ns"],
            "logical_packet_bytes": len(packet.manifest) + sum(item["size_bytes"] for item in inventory.values()),
        },
    )


def _extrema(rows: list[dict[str, Any]], metric: str) -> dict[str, object]:
    values = [row[metric] for row in rows]
    low, high = min(values), max(values)
    return {
        "minimum": low, "maximum": high,
        "minimum_runs": [row["run_id"] for row in rows if row[metric] == low],
        "maximum_runs": [row["run_id"] for row in rows if row[metric] == high],
    }


def _measured_run(stack: ExitStack, target: _AllocationTarget, pin: str, kind: str) -> _Run:
    packet, storage = stack.enter_context(observe_native_packet_allocation(
        target.selected_root / target.run_id, kind=kind, manifest_sha256=pin, target=target,
    ))
    expected = _VerifiedUdpProbeBatchPacket if kind == "udp-batch" else _VerifiedIsolationStudy
    if type(packet) is not expected:
        raise EvidenceError("The measured packet differs from the requested workload kind")
    run = _run_from_packet(packet)
    if (
        storage["run_id"] != run.values["run_id"] or storage["manifest_sha256"] != run.values["manifest_sha256"]
        or storage["total_logical_bytes"] != run.values["logical_packet_bytes"]
    ):
        raise EvidenceError("Storage differs from the verified workload packet and its retained byte count")
    run.values.update(storage=storage, allocated_packet_bytes=storage["total_allocated_bytes"])
    return run


def compare_native_workloads(
    packets: tuple[tuple[Path, str], ...], *, kind: str, include_storage: bool = False,
    required_leaf_memory_bytes: int | None = None, require_observer_namespaces: bool = False,
) -> dict[str, object]:
    """Verify a series against an optional finite leaf limit and optionally measure its files on Linux."""
    if type(require_observer_namespaces) is not bool:
        raise EvidenceError("The workload observer namespace requirement must be a boolean")
    if type(include_storage) is not bool:
        raise EvidenceError("Storage selection must be a boolean")
    if required_leaf_memory_bytes is not None and not _unsigned(
        required_leaf_memory_bytes, "required leaf memory.max byte count", _MAX_COUNTER,
    ):
        raise EvidenceError("The required leaf memory.max byte count must be positive")
    if type(kind) is not str or kind not in ("udp-batch", "isolation-study"):
        raise EvidenceError("Choose one native UDP batch or isolation study packet kind")
    if type(packets) is not tuple or not 2 <= len(packets) <= MAX_WORKLOAD_RUNS:
        raise EvidenceError(f"A workload comparison requires 2 to {MAX_WORKLOAD_RUNS} packets")
    identifiers: set[str] = set()
    pins: set[str] = set()
    for pair in packets:
        if type(pair) is not tuple or len(pair) != 2 or not isinstance(pair[0], Path):
            raise EvidenceError("Each workload requires a packet directory and manifest SHA-256")
        path, pin = pair
        if type(pin) is not str or not _SHA256.fullmatch(pin):
            raise EvidenceError("Each workload requires an exact lowercase manifest SHA-256")
        run_id = experiment_id(path.name)
        if run_id in identifiers or pin in pins:
            raise EvidenceError("Workload runs and manifest pins must be distinct")
        identifiers.add(run_id)
        pins.add(pin)

    if not include_storage:
        runs = [_read_run(path, pin, kind) for path, pin in packets]
        return _compare(
            runs, kind, include_storage=False, required_leaf_memory_bytes=required_leaf_memory_bytes,
            require_observer_namespaces=require_observer_namespaces,
        )
    if sys.platform != "linux":
        raise EvidenceError("Native workload allocation measurement requires Linux")
    # Bind every directory before reading the first marker. Retain the handles
    # until the comparison and the final file checks have both succeeded.
    try:
        targets = [(_AllocationTarget.select(path.absolute().parent, path.name), pin) for path, pin in packets]
        with ExitStack() as stack:
            runs = [_measured_run(stack, target, pin, kind) for target, pin in targets]
            return _compare(
                runs, kind, include_storage=True, required_leaf_memory_bytes=required_leaf_memory_bytes,
                require_observer_namespaces=require_observer_namespaces,
            )
    except EvidenceAllocationError as exc:
        raise EvidenceError(str(exc)) from exc
    except OSError as exc:
        raise EvidenceError("Could not finish measuring native workload storage") from exc


def _compare(
    runs: list[_Run], kind: str, *, include_storage: bool, required_leaf_memory_bytes: int | None,
    require_observer_namespaces: bool,
) -> dict[str, object]:
    namespaces = runs[0].inputs.get("observer_namespaces")
    if require_observer_namespaces and namespaces is None:
        raise EvidenceError("The comparison requires recorded PID and time namespace identities")
    if any(run.inputs.get("observer_namespaces") != namespaces for run in runs):
        raise EvidenceError("Workloads have different or missing PID or time namespace identities")
    runs.sort(key=lambda run: run.values["window_start_ns"])
    first = runs[0]
    # A recorded null means the kernel returned "max". Older measurements omit the key.
    unrecorded = object()
    limit = first.inputs.get("leaf_memory_limit_bytes", unrecorded)
    if required_leaf_memory_bytes is not None:
        if limit is unrecorded:
            raise EvidenceError("The required leaf memory.max was not recorded")
        if limit is None:
            raise EvidenceError("The recorded leaf memory.max is unlimited but a finite limit was required")
        if limit != required_leaf_memory_bytes:
            raise EvidenceError("The recorded leaf memory.max differs from the required byte limit")
    scopes: set[str] = set()
    launches: set[str] = set()
    generations: set[tuple[int, int]] = set()
    argument_digests: set[str] = set()
    for run in runs:
        if run.inputs.get("leaf_memory_limit_bytes", unrecorded) != limit:
            raise EvidenceError("The leaf memory.max setting differs or was recorded for only some workloads")
        if run.boot_id != first.boot_id or run.version != first.version or run.inputs != first.inputs:
            raise EvidenceError("Workload packets differ in boot, format, broker version, guest assignment or enrolled inputs")
        if run.values["scope_sha256"] in scopes:
            raise EvidenceError("Measured runs must have distinct cgroup scopes")
        if not launches.isdisjoint(run.launches) or not generations.isdisjoint(run.generations):
            raise EvidenceError("A workload repeats a guest launch or process generation")
        # Every direct QEMU command includes its unique launch ID in the guest name.
        digests = set(run.values["guest_argv_sha256"].values())
        if len(digests) != len(run.launches) or not argument_digests.isdisjoint(digests):
            raise EvidenceError("Distinct guest launches must have distinct argument digests")
        scopes.add(run.values["scope_sha256"])
        launches.update(run.launches)
        generations.update(run.generations)
        argument_digests.update(digests)
    for earlier, later in pairwise(runs):
        if earlier.values["window_end_ns"] > later.values["window_start_ns"]:
            raise EvidenceError("Measured workload observation windows overlap")
        # /proc start times are boot-clock ticks. Compare their order separately
        # from monotonic nanoseconds and allow distinct PIDs in the same tick.
        if max(t for _, t in earlier.generations) > min(t for _, t in later.generations):
            raise EvidenceError("Guest start ticks contradict the workload observation order")
    rows = [run.values for run in runs]
    limitations = list(_LIMITATIONS)
    if namespaces is None:
        limitations.insert(0, "Legacy measurements lack PID and time namespace identities. Verify both scopes separately.")
    else:
        limitations.insert(0, "Matching PID and time namespace identities cannot exclude reuse between runs.")
    if limit is unrecorded:
        limitations.insert(0, "These measurements lack leaf memory.max readings and local memory event counters.")
    else:
        limitations.insert(0, "Leaf memory.max readings exclude ancestor limits and changes between samples.")
        if limit is None:
            limitations.insert(0, "A null leaf limit means the kernel reported max at each sample.")
    if "launch_profile" not in first.inputs:
        limitations.insert(0, "Legacy measurements lack a launch profile. Verify guest software and resource settings separately.")
    storage = {}
    metrics = _METRICS
    if include_storage:
        metrics = (*metrics, "allocated_packet_bytes")
        storage = {
            "stat_block_bytes": _STAT_BLOCK_BYTES,
            "total_logical_bytes": sum(row["logical_packet_bytes"] for row in rows),
            "total_allocated_bytes": sum(row["allocated_packet_bytes"] for row in rows),
        }
        limitations.append(
            "Allocation includes the packet directories and completion markers at inspection time. "
            "Shared blocks can be counted more than once. Temporary and peak disk use are outside this measurement."
        )
    else:
        limitations.append(
            "Logical packet bytes include the completion marker. Filesystem allocation and temporary storage require separate measurements."
        )
    version = 2 if include_storage else 1
    if required_leaf_memory_bytes is not None:
        version = 3
    return {
        "schema_version": 4 if require_observer_namespaces else version,
        **({"observer_namespaces_required": True} if require_observer_namespaces else {}),
        "scope": "native-workload-comparison", "packet_kind": kind,
        **({"required_leaf_memory_bytes": required_leaf_memory_bytes} if required_leaf_memory_bytes is not None else {}),
        "packet_version": first.version, "boot_id": first.boot_id, "run_count": len(rows),
        "guest_count": first.values["guest_count"], "workload_inputs": first.inputs,
        "workload_inputs_sha256": sha256(canonical_json(first.inputs)).hexdigest(),
        "runs": rows, "extrema": {metric: _extrema(rows, metric) for metric in metrics},
        **({"storage": storage} if include_storage else {}),
        "limitations": limitations,
    }
