# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain and verify one concurrent tagged UDP qualification batch."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass
from hashlib import sha256
import os
from pathlib import Path
import stat
from typing import TYPE_CHECKING, cast

from . import boot_artifacts as boot
from .cgroup_workload_evidence import (
    CGROUP_WORKLOAD_ARTIFACT, MAX_CGROUP_WORKLOAD_BYTES, encode_cgroup_workload, verify_cgroup_workload,
)
from .config import decode_json_object
from .controller import Budget
from .events import MAX_COUNTER
from .evidence_manifest import EvidenceError, _fields, experiment_id
from .native_packet_publication import _require_publication_budget, _resume_native_packet
from .native_workload_profile import require_native_launches
from .network_attribution import NetworkAttributionError, NetworkAttributor, NetworkEnvironmentBindings, _LOGICAL_ID, _MAX_ENVIRONMENTS
from .network_environment import MAX_MACHINES, validate_network_environment
from .qemu_batch_journal import BatchGeneration, BatchMember
from .qemu_network_scope import require_qemu_network_scope
from .udp_peer_probe_console import UdpPeerProbeStarted
from .udp_peer_probe_evidence import UdpPeerProbeEvidence
from .udp_peer_probe_files import _read_file
from .udp_peer_probe_packet import (
    _COMPLETE, _LIMITS, _ROLES, _SHA256, _UdpProbePacketOutput, _json, _known_names, _prepare_packet,
    _read_canonical, _verify_observations,
)
from .udp_peer_probe_trace import decode_udp_probe_port

if TYPE_CHECKING:
    from .qemu_udp_peer_batch import NativeUdpProbeBatchResult, NativeUdpProbePair


BATCH_UDP_PROBE_SCOPE = "retained-native-udp-peer-probe-batch"
_MAX_BATCH_MARKER_BYTES = 128 * 1024
_MARKER_FIELDS = {"version", "scope", "run_id", "instances", "receiver_barrier_ns", "resume_ack_ns", "artifacts"}
_ACK_FIELDS = {"instance_id", "machine_id", "domain_uuid", "monotonic_ns"}


@dataclass(frozen=True, slots=True)
class _PairFacts:
    environment: NetworkEnvironmentBindings
    members: tuple[BatchMember, BatchMember]
    generations: tuple[BatchGeneration, BatchGeneration]
    launch_ids: tuple[str, str]
    boot_id: str
    tag: str
    broker_version: int
    window: tuple[int, int]
    first_completion_ns: int
    largest_console_bytes: int
    report: dict[str, object]


def _instances(value: object) -> tuple[str, ...]:
    if type(value) is not list or not 2 <= len(value) <= _MAX_ENVIRONMENTS or 2 * len(value) > MAX_MACHINES:
        raise EvidenceError("The UDP batch requires a bounded set of pairs")
    if any(type(instance) is not str or _LOGICAL_ID.fullmatch(instance) is None for instance in value):
        raise EvidenceError("The UDP batch has an invalid instance ID")
    if len(set(value)) != len(value):
        raise EvidenceError("The UDP batch requires distinct environment instances")
    return tuple(value)


def _time(value: object) -> int:
    if type(value) is not int or not 0 <= value <= MAX_COUNTER:
        raise EvidenceError("The UDP batch requires bounded monotonic nanoseconds")
    return value


def _artifact_names(instance: str) -> dict[str, str]:
    return {name: f"{instance}.{name}" for name in _LIMITS}


def _pair_facts(
    instance: str, payloads: dict[str, bytes], evidence: UdpPeerProbeEvidence, started: UdpPeerProbeStarted,
    exits: list[dict[str, object]],
) -> _PairFacts:
    """Extract batch facts after the single-pair verifier checked every source."""
    if evidence.instance_id != instance or evidence.traffic_tag_sha256 is None:
        raise EvidenceError("The UDP batch requires exact tagged evidence for each enrolled instance")
    plan = validate_network_environment(decode_json_object(payloads["topology.json"]))
    if len(cast(list[object], plan.settings()["machines"])) != 2:
        raise EvidenceError("Each UDP batch environment must enroll exactly two machines")
    require_qemu_network_scope(plan, scope="complete", peer_routing=True)
    ports = decode_json_object(payloads["ports.json"])
    sender, receiver = (decode_udp_probe_port(ports[role]) for role in _ROLES)
    environment = NetworkEnvironmentBindings(instance, plan, (sender.attachment, receiver.attachment))

    owners = {row["role"]: cast(dict[str, object], row["owner"]) for row in exits}
    generations = {row["role"]: cast(dict[str, object], row["generation"]) for row in exits}
    sender_owner, receiver_owner = (owners[role] for role in _ROLES)
    sender_generation, receiver_generation = (BatchGeneration(**generations[role]) for role in _ROLES)
    broker = decode_json_object(payloads["broker-observations.json"])
    captures = cast(list[dict[str, object]], broker["captures"])
    first_completion = min(
        cast(int, row["completed_ns"])
        for capture in captures for row in cast(list[dict[str, object]], capture["exchanges"])
    )
    return _PairFacts(
        environment=environment,
        members=(BatchMember(**cast(dict[str, str], sender_owner["member"])),
                 BatchMember(**cast(dict[str, str], receiver_owner["member"]))),
        generations=(sender_generation, receiver_generation),
        launch_ids=(cast(str, sender_owner["launch_id"]), cast(str, receiver_owner["launch_id"])),
        boot_id=cast(str, sender_owner["boot_id"]),
        tag=evidence.traffic_tag_sha256,
        broker_version=cast(int, broker["version"]),
        window=(_time(broker["window_start_ns"]), _time(broker["window_end_ns"])),
        first_completion_ns=first_completion,
        largest_console_bytes=max(len(payloads["sender.raw"]), len(payloads["receiver.raw"])),
        report={**evidence.to_dict(), "receiver_started": asdict(started), "recorded_clean_exits": exits,
                "artifacts": _artifact_names(instance)},
    )


def _require_workload_console_limit(resources: dict[str, object], largest_console_bytes: int) -> None:
    """Check stopped consoles against the per-file limit when the verified workload retains a launch profile."""
    profile = cast(dict[str, object] | None, resources.get("launch_profile"))
    if profile is not None and largest_console_bytes > cast(int, profile["serial_limit_bytes"]):
        raise EvidenceError("A retained guest console exceeds the workload serial limit")


def _batch_report(
    document: dict[str, object], manifest: bytes, facts: tuple[_PairFacts, ...], *, workload: bytes | None,
) -> dict[str, object]:
    try:
        NetworkAttributor(tuple(pair.environment for pair in facts))
    except NetworkAttributionError as exc:
        raise EvidenceError("The UDP batch requires independent enrolled adapter segments") from exc
    members = tuple(member for pair in facts for member in pair.members)
    generations = tuple(generation for pair in facts for generation in pair.generations)
    if (
        len({pair.boot_id for pair in facts}) != 1 or len({pair.window for pair in facts}) != 1
        or len({pair.tag for pair in facts}) != len(facts)
        or len({member.domain_uuid for member in members}) != len(members)
        or len({generation.pid for generation in generations}) != len(members)
        or len({launch_id for pair in facts for launch_id in pair.launch_ids}) != len(members)
    ):
        raise EvidenceError("The UDP batch requires one boot and broker window, with distinct domains, processes, launches and tags")
    require_native_launches(zip(members, generations, strict=True))

    start, end = facts[0].window
    barrier = _time(document["receiver_barrier_ns"])
    rows = document["resume_ack_ns"]
    count = len(facts)
    expected = tuple(pair.members[1] for pair in facts) + tuple(pair.members[0] for pair in facts)
    if type(rows) is not list or len(rows) != len(expected):
        raise EvidenceError("The UDP batch resume acknowledgments must cover every enrolled member")
    acknowledgments = []
    previous = start
    for raw, member in zip(rows, expected, strict=True):
        row = _fields(raw, "UDP batch resume acknowledgment", _ACK_FIELDS)
        if (row["instance_id"], row["machine_id"], row["domain_uuid"]) != (
            member.instance_id, member.machine_id, member.domain_uuid,
        ):
            raise EvidenceError("The UDP batch requires acknowledgments in exact receiver-first order")
        when = _time(row["monotonic_ns"])
        if not previous <= when < end:
            raise EvidenceError("A UDP batch resume acknowledgment falls outside the ordered broker window")
        acknowledgments.append(when)
        previous = when
    if not acknowledgments[count - 1] <= barrier <= acknowledgments[count]:
        raise EvidenceError("The UDP batch receiver barrier must precede every sender resume")
    if any(pair.first_completion_ns < previous for pair in facts):
        raise EvidenceError("A UDP batch broker exchange completed before all guests acknowledged resume")

    report: dict[str, object] = {
        "version": document["version"], "scope": BATCH_UDP_PROBE_SCOPE, "run_id": document["run_id"],
        "manifest_sha256": sha256(manifest).hexdigest(), "boot_id": facts[0].boot_id,
        "window_start_ns": start, "window_end_ns": end, "receiver_barrier_ns": barrier,
        "resume_ack_ns": rows, "pairs": [pair.report for pair in facts],
    }
    if workload is not None:
        resources = verify_cgroup_workload(
            workload, run_id=cast(str, document["run_id"]), boot_id=facts[0].boot_id, guests=generations,
            broker_window=(start, end), first_resume_ns=acknowledgments[0],
            domain_initrds={member.domain_uuid: None for member in members},
        )
        _require_workload_console_limit(resources, max(pair.largest_console_bytes for pair in facts))
        report["workload_resources"] = resources
    return report


def _prepare_batch(
    run_id: str, pairs: tuple[NativeUdpProbePair, ...], result: NativeUdpProbeBatchResult,
) -> tuple[dict[str, bytes], bytes, dict[str, object]]:
    from .qemu_udp_peer_batch import NativeUdpProbeBatchResult, NativeUdpProbePair

    if type(result) is not NativeUdpProbeBatchResult or result.run_id != run_id:
        raise EvidenceError("The native UDP batch differs from the reserved run")
    if (
        type(pairs) is not tuple or not 2 <= len(pairs) <= _MAX_ENVIRONMENTS or 2 * len(pairs) > MAX_MACHINES
        or type(result.pairs) is not tuple or len(result.pairs) != len(pairs)
        or any(type(pair) is not NativeUdpProbePair for pair in pairs)
    ):
        raise EvidenceError("The native UDP batch result requires the exact bounded pair roster")
    instances = _instances([pair.environment.instance_id for pair in pairs])
    resumes = result.resume_ack_ns
    if type(resumes) is not tuple or len(resumes) != 2 * len(pairs) or any(
        type(row) is not tuple or len(row) != 2 or type(row[0]) is not BatchMember for row in resumes
    ):
        raise EvidenceError("The native UDP batch requires typed receiver-first resume acknowledgments")
    rows = [{**asdict(member), "monotonic_ns": _time(when)} for member, when in resumes]

    flattened = {}
    facts = []
    for instance, pair, retained in zip(instances, pairs, result.pairs, strict=True):
        payloads, _, report = _prepare_packet(run_id, pair.environment, pair.sender.guest.port, pair.receiver.guest.port, retained)
        observed = _pair_facts(instance, payloads, retained.evidence, retained.receiver_started,
                               cast(list[dict[str, object]], report["recorded_clean_exits"]))
        if (
            observed.tag != pair.traffic_tag_sha256 or tuple(member.domain_uuid for member in observed.members)
            != (pair.sender.guest.binding.domain_uuid, pair.receiver.guest.binding.domain_uuid)
        ):
            raise EvidenceError("The native UDP batch evidence differs from the enrolled tag or domain")
        facts.append(observed)
        flattened.update({target: payloads[name] for name, target in _artifact_names(instance).items()})

    workload = None
    if result.workload is not None:
        workload = encode_cgroup_workload(result.workload)
        if not 0 < len(workload) <= MAX_CGROUP_WORKLOAD_BYTES:
            raise EvidenceError("The UDP batch workload resource evidence exceeds its byte limit")
        flattened[CGROUP_WORKLOAD_ARTIFACT] = workload
    document = {
        "version": 2 if workload is not None else 1,
        "scope": BATCH_UDP_PROBE_SCOPE, "run_id": run_id, "instances": list(instances),
        "receiver_barrier_ns": _time(result.receiver_barrier_ns), "resume_ack_ns": rows,
        "artifacts": {name: {"size_bytes": len(raw), "sha256": sha256(raw).hexdigest()} for name, raw in flattened.items()},
    }
    manifest = _json(document)
    if len(manifest) > _MAX_BATCH_MARKER_BYTES:
        raise EvidenceError("The UDP batch completion marker exceeds its byte limit")
    return flattened, manifest, _batch_report(document, manifest, tuple(facts), workload=workload)


def publish_udp_probe_batch_packet(
    output_handle: _UdpProbePacketOutput, pairs: tuple[NativeUdpProbePair, ...], result: NativeUdpProbeBatchResult,
    *, bind_publication: Callable[[str, int, int], None] | None = None, budget: Budget | None = None,
) -> dict[str, object]:
    """Seal the original observations after the shared deployment retires."""
    if type(output_handle) is not _UdpProbePacketOutput:
        raise EvidenceError("The UDP batch requires an anchored native packet output")
    if bind_publication is not None and not callable(bind_publication):
        raise EvidenceError("UDP batch publication binding must be callable")
    run_id = output_handle._claim_publication()
    if budget is not None:
        _require_publication_budget(budget, run_id, label="UDP batch")
        budget.check()
    payloads, manifest, report = _prepare_batch(run_id, pairs, result)
    if budget is not None:
        budget.check()
    if bind_publication is not None:
        device, inode = output_handle._publication_identity()
        if budget is not None:
            budget.check()
        bind_publication(sha256(manifest).hexdigest(), device, inode)
    output_handle._publish_prepared(payloads, manifest, check_budget=budget.check if budget is not None else None)
    return report


@dataclass(frozen=True, slots=True)
class _VerifiedUdpProbeBatchPacket:
    report: dict[str, object]
    pairs: dict[str, tuple[UdpPeerProbeEvidence, bytes]]
    workload: bytes | None
    manifest: bytes
    broker_versions: frozenset[int]


def _read_batch_artifact(read: Callable[[str, int], bytes], name: str, maximum: int, value: object) -> bytes:
    record = _fields(value, "UDP batch packet artifact digest", {"size_bytes", "sha256"})
    size, digest = record["size_bytes"], record["sha256"]
    if type(size) is not int or not 0 < size <= maximum or type(digest) is not str or not _SHA256.fullmatch(digest):
        raise EvidenceError("A UDP batch packet artifact has an invalid size or digest")
    raw = read(name, size)
    if len(raw) != size or sha256(raw).hexdigest() != digest:
        raise EvidenceError("A UDP batch packet artifact failed integrity verification")
    return raw


def _verify_udp_batch_packet_contents(
    run_id: str, manifest: bytes, *, read: Callable[[str, int], bytes],
    require_names: Callable[[set[str]], None],
) -> _VerifiedUdpProbeBatchPacket:
    experiment_id(run_id)
    if type(manifest) is not bytes or not 0 < len(manifest) <= _MAX_BATCH_MARKER_BYTES:
        raise EvidenceError("The UDP batch packet complete marker has an invalid size")
    document = _read_canonical(manifest, "UDP batch packet complete marker", _MARKER_FIELDS, versions=(1, 2))
    if document["scope"] != BATCH_UDP_PROBE_SCOPE or document["run_id"] != run_id:
        raise EvidenceError("The UDP batch packet marker differs from its reserved run or scope")
    instances = _instances(document["instances"])
    limits = {target: _LIMITS[name] for instance in instances for name, target in _artifact_names(instance).items()}
    if document["version"] == 2:
        limits[CGROUP_WORKLOAD_ARTIFACT] = MAX_CGROUP_WORKLOAD_BYTES
    inventory = _fields(document["artifacts"], "UDP batch packet artifact inventory", set(limits))
    require_names({*limits, _COMPLETE})

    facts = []
    verified_pairs = {}
    for instance in instances:
        payloads = {name: _read_batch_artifact(read, target, limits[target], inventory[target])
                    for name, target in _artifact_names(instance).items()}
        evidence, started, exits = _verify_observations(payloads, run_id)
        facts.append(_pair_facts(instance, payloads, evidence, started, cast(list[dict[str, object]], exits["exits"])))
        verified_pairs[instance] = evidence, payloads["broker.jsonl"]
    workload = None
    if document["version"] == 2:
        name = CGROUP_WORKLOAD_ARTIFACT
        workload = _read_batch_artifact(read, name, limits[name], inventory[name])
    report = _batch_report(document, manifest, tuple(facts), workload=workload)
    return _VerifiedUdpProbeBatchPacket(
        report, verified_pairs, workload, manifest, frozenset(pair.broker_version for pair in facts),
    )


def _read_verified_udp_probe_batch_packet(
    directory: Path, *, expected_manifest_sha256: str | None = None,
) -> _VerifiedUdpProbeBatchPacket:
    """Keep the report and original broker and workload bytes after full batch verification."""
    if expected_manifest_sha256 is not None and (
        type(expected_manifest_sha256) is not str or not _SHA256.fullmatch(expected_manifest_sha256)
    ):
        raise EvidenceError("The UDP batch packet pin requires a lowercase manifest SHA-256")
    try:
        path = directory.absolute()
        run_id = experiment_id(path.name)
        declared = path.lstat()
        if (
            path.resolve(strict=True) != path or not stat.S_ISDIR(declared.st_mode)
            or getattr(declared, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise EvidenceError("The UDP batch packet must be an ordinary directory")

        def require_names(allowed: set[str]) -> None:
            with os.scandir(path) as entries:
                if _known_names(entries, allowed) != allowed:
                    raise EvidenceError("The UDP batch packet is incomplete")

        marker = path / _COMPLETE
        manifest = _read_file(marker, _MAX_BATCH_MARKER_BYTES, "UDP batch packet complete marker")
        if expected_manifest_sha256 is not None and sha256(manifest).hexdigest() != expected_manifest_sha256:
            raise EvidenceError("The UDP batch packet differs from its recorded manifest SHA-256")
        verified = _verify_udp_batch_packet_contents(
            run_id, manifest, read=lambda name, limit: _read_file(path / name, limit, name), require_names=require_names,
        )
        if (
            boot._state(path.lstat(), exact=True) != boot._state(declared, exact=True) or path.resolve(strict=True) != path
            or _read_file(marker, _MAX_BATCH_MARKER_BYTES, "UDP batch packet complete marker") != manifest
        ):
            raise EvidenceError("The UDP batch packet changed during verification")
        return verified
    except EvidenceError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise EvidenceError("Could not verify the retained UDP batch packet") from exc


def verify_udp_probe_batch_packet(directory: Path, *, expected_manifest_sha256: str | None = None) -> dict[str, object]:
    """Check the optional completion marker pin before replaying every pair and the shared batch scope."""
    return _read_verified_udp_probe_batch_packet(directory, expected_manifest_sha256=expected_manifest_sha256).report


def resume_udp_probe_batch_packet(
    root: Path, *, owner_uid: int, run_id: str, manifest_sha256: str,
    directory_device: int, directory_inode: int, budget: Budget,
) -> dict[str, object]:
    """Recover a fully staged batch under its original journal and private directory pin."""
    def verify(manifest: bytes, read: Callable[[str, int], bytes], require_names: Callable[[set[str]], None]) -> dict[str, object]:
        return _verify_udp_batch_packet_contents(run_id, manifest, read=read, require_names=require_names).report

    return _resume_native_packet(
        root, owner_uid=owner_uid, run_id=run_id, manifest_sha256=manifest_sha256, directory_device=directory_device,
        directory_inode=directory_inode, budget=budget, label="UDP batch", marker_limit=_MAX_BATCH_MARKER_BYTES, verify=verify,
    )
