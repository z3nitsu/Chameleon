# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify bracketed simulator qdisc samples in the original paired console."""

from base64 import b64encode
from dataclasses import asdict, dataclass, field
from hashlib import sha256

from .config import ConfigurationError, decode_json_object
from .events import MAX_COUNTER, RawReference
from .evidence_manifest import EvidenceError, artifact_id as validate_artifact_id, canonical_json
from .link_topology import LinkTopologyError, NetworkNamespaceIdentity
from .network_smoke_enrollment import AnalysisPeerEnrollment
from .paired_dns_measurement_protocol import ATTEMPT_COUNT
from .qdisc_statistics import QdiscCounterDelta, QdiscCounters, QdiscStatisticsError, inspect_qdisc_statistics, qdisc_counter_delta
from .simulation import NetemPlan, compile_simulation
from .simulator_boot import SimulatorBootEnrollment
from .simulator_dns_terminal import (
    MAX_TERMINAL_FRAME_BYTES, SimulatorDnsAttemptIngress, SimulatorDnsTerminalError, SimulatorDnsTerminalObservation,
    require_terminal_dns_query, scheduled_dns_frame_identity,
)
from .simulator_netem import SimulatorNetemError, SimulatorNetemObservation, _MAX_OUTPUT_BYTES
from .simulator_paired_console import (
    MAX_SIMULATOR_STARTUP_BYTES, SimulatorLinkReadback, SimulatorPairedConsoleError, _KERNEL_RELEASE, _TC_VERSION,
    find_paired_simulator_readiness,
)
from .simulator_peer_enrollment import SimulatorPeerEnrollment
from .simulator_qdisc_sample import (
    MAX_SIMULATOR_QDISC_SAMPLE_NS as QDISC_SAMPLE_MAX_BRACKET_NS, SimulatorQdiscSample, _require_retained_settings,
)
from .simulator_readiness import SimulatorReadinessError, _wire_bytes
from .worlds import MAX_TIMEOUT_SECONDS


PAIRED_QDISC_RECORD_PREFIX = b"CHAMELEON_PAIRED_QDISC_V1 "
PAIRED_DNS_QDISC_RECORD_PREFIX = b"CHAMELEON_PAIRED_QDISC_V2 "
PAIRED_DNS_INGRESS_QDISC_RECORD_PREFIX = b"CHAMELEON_PAIRED_QDISC_V3 "
MAX_PAIRED_QDISC_CONSOLE_BYTES = MAX_SIMULATOR_STARTUP_BYTES
MAX_PAIRED_QDISC_RECORD_BYTES = 12 * 1024
_MAX_INGRESS_QDISC_RECORD_BYTES = 14 * 1024
# The simulator worker allows 30 seconds of startup and five seconds beyond its work budget.
MAX_PAIRED_QDISC_WINDOW_NS = (MAX_TIMEOUT_SECONDS + 35) * 1_000_000_000
_MARKER_STEM = b"CHAMELEON_PAIRED_QDISC"
_FIELDS = frozenset({
    "version", "phase", "world_sha256", "peer_enrollment_sha256", "link_policy_sha256", "ifindex", "kernel_release",
    "tc_version", "namespace", "before_ns", "after_ns", "qdisc_sha256", "qdisc_base64",
})


class PairedQdiscConsoleError(ValueError):
    """The retained console cannot establish paired qdisc observations."""


@dataclass(frozen=True, slots=True)
class PairedQdiscSampleReadback:
    """A guest-declared monotonic bracket and its original sample record."""

    phase: str
    namespace: NetworkNamespaceIdentity
    before_ns: int
    after_ns: int
    raw_qdisc: bytes = field(repr=False)
    qdisc_sha256: str
    counters: QdiscCounters
    raw_ref: RawReference
    terminal: SimulatorDnsTerminalObservation | None = None
    ingress: tuple[SimulatorDnsAttemptIngress, ...] | None = None

    @property
    def offset(self) -> int:
        return self.raw_ref.offset

    @property
    def length(self) -> int:
        return self.raw_ref.length


@dataclass(frozen=True, slots=True)
class PairedQdiscObservation:
    """Original scheduler samples and their aggregate counter differences."""

    before: PairedQdiscSampleReadback
    after: PairedQdiscSampleReadback
    delta: QdiscCounterDelta


def _check_phase_and_clock(phase: object, before_ns: object, after_ns: object) -> None:
    if type(phase) is not str or phase not in ("before", "after"):
        raise PairedQdiscConsoleError("A paired qdisc sample requires the before or after phase")
    if (
        type(before_ns) is not int or type(after_ns) is not int or not 0 <= before_ns < after_ns <= MAX_COUNTER
        or after_ns - before_ns > QDISC_SAMPLE_MAX_BRACKET_NS
    ):
        raise PairedQdiscConsoleError("The paired qdisc sample has an invalid guest monotonic bracket")


def _verified_counters(raw: bytes, plan: NetemPlan | None, seed: int | None) -> QdiscCounters:
    try:
        counters = inspect_qdisc_statistics(raw, plan=plan)
    except QdiscStatisticsError as exc:
        raise PairedQdiscConsoleError(f"The paired qdisc listing is invalid: {exc}") from exc
    if counters.seed != seed:
        raise PairedQdiscConsoleError("The paired qdisc seed differs from the verified startup link")
    return counters


def _require_analysis_peer(analysis: AnalysisPeerEnrollment, peer: SimulatorPeerEnrollment) -> None:
    if (
        type(analysis) is not AnalysisPeerEnrollment or analysis.link_policy_sha256 != peer.link_policy_sha256
        or analysis.analysis_mac == peer.simulator_mac
    ):
        raise PairedQdiscConsoleError("The terminal DNS observer requires the exact paired analysis peer")


def _require_terminal(
    terminal: SimulatorDnsTerminalObservation | None, *, analysis: AnalysisPeerEnrollment,
    peer: SimulatorPeerEnrollment, sample_start_ns: int,
) -> SimulatorDnsTerminalObservation:
    if type(terminal) is not SimulatorDnsTerminalObservation or not 0 <= terminal.observed_ns <= sample_start_ns:
        raise PairedQdiscConsoleError("The terminal DNS ingress must precede the final queue sample")
    try:
        require_terminal_dns_query(terminal.frame, analysis=analysis, peer=peer)
    except SimulatorDnsTerminalError as exc:
        raise PairedQdiscConsoleError("The terminal DNS ingress differs from the enrolled wire query") from exc
    return terminal


def _require_attempt_ingress(
    ingress: tuple[SimulatorDnsAttemptIngress, ...], *, analysis: AnalysisPeerEnrollment,
    peer: SimulatorPeerEnrollment, terminal: SimulatorDnsTerminalObservation | None,
) -> None:
    if type(ingress) is not tuple or len(ingress) > ATTEMPT_COUNT:
        raise PairedQdiscConsoleError("The paired qdisc record has an invalid scheduled ingress count")
    if terminal is None:
        if ingress:
            raise PairedQdiscConsoleError("The first queue sample cannot contain scheduled DNS ingress")
        return

    index, observed_ns = -1, 0
    for item in ingress:
        if (
            type(item) is not SimulatorDnsAttemptIngress or type(item.index) is not int
            or not index < item.index < ATTEMPT_COUNT or type(item.observed_ns) is not int
            or not observed_ns <= item.observed_ns <= terminal.observed_ns
        ):
            raise PairedQdiscConsoleError("Scheduled DNS ingress must use ordered unique attempts and monotonic observations")
        try:
            scheduled_dns_frame_identity(item.frame, index=item.index, analysis=analysis, peer=peer)
        except SimulatorDnsTerminalError as exc:
            raise PairedQdiscConsoleError("Scheduled DNS ingress differs from the enrolled wire query") from exc
        index, observed_ns = item.index, item.observed_ns


def encode_paired_qdisc_sample(
    phase: str, *, boot: SimulatorBootEnrollment, peer: SimulatorPeerEnrollment,
    observation: SimulatorNetemObservation, sample: SimulatorQdiscSample,
    analysis: AnalysisPeerEnrollment | None = None, terminal: SimulatorDnsTerminalObservation | None = None,
    ingress: tuple[SimulatorDnsAttemptIngress, ...] | None = None,
) -> bytes:
    """Encode one sample from the enrolled simulator's verified scheduler."""
    if (
        type(boot) is not SimulatorBootEnrollment or type(peer) is not SimulatorPeerEnrollment
        or peer.boot_enrollment_sha256 != boot.sha256 or type(observation) is not SimulatorNetemObservation
        or type(sample) is not SimulatorQdiscSample or type(sample.namespace) is not NetworkNamespaceIdentity
    ):
        raise PairedQdiscConsoleError("A paired qdisc sample requires the original boot, peer and link observations")
    _check_phase_and_clock(phase, sample.before_ns, sample.after_ns)
    plan = compile_simulation(boot.world).netem
    try:
        _require_retained_settings(observation)
    except SimulatorNetemError as exc:
        raise PairedQdiscConsoleError("The paired startup qdisc differs from the reviewed world") from exc
    if (observation.plan != plan or _KERNEL_RELEASE.fullmatch(observation.kernel_release) is None
            or _TC_VERSION.fullmatch(observation.tc_version) is None):
        raise PairedQdiscConsoleError("The paired qdisc sample has invalid startup link metadata")
    _verified_counters(sample.raw_qdisc, plan, observation.observed_seed)

    record = {
        "version": 1, "phase": phase, "world_sha256": boot.world.sha256, "peer_enrollment_sha256": peer.sha256,
        "link_policy_sha256": peer.link_policy_sha256, "ifindex": observation.ifindex, "kernel_release": observation.kernel_release,
        "tc_version": observation.tc_version, "namespace": asdict(sample.namespace),
        "before_ns": sample.before_ns, "after_ns": sample.after_ns, "qdisc_sha256": sha256(sample.raw_qdisc).hexdigest(),
        "qdisc_base64": b64encode(sample.raw_qdisc).decode("ascii"),
    }
    prefix = PAIRED_QDISC_RECORD_PREFIX
    if analysis is not None:
        _require_analysis_peer(analysis, peer)
        record.update(version=2, analysis_peer_sha256=analysis.sha256)
        prefix = PAIRED_DNS_QDISC_RECORD_PREFIX
        if phase == "after":
            terminal = _require_terminal(terminal, analysis=analysis, peer=peer, sample_start_ns=sample.before_ns)
            record["terminal"] = {
                "observed_ns": terminal.observed_ns, "frame_sha256": sha256(terminal.frame).hexdigest(),
                "frame_base64": b64encode(terminal.frame).decode("ascii"),
            }
        elif terminal is not None:
            raise PairedQdiscConsoleError("The first queue sample cannot contain terminal DNS ingress")
        if ingress is not None:
            _require_attempt_ingress(ingress, analysis=analysis, peer=peer, terminal=terminal)
            record.update(version=3, attempt_ingress=[{
                "index": item.index, "observed_ns": item.observed_ns, "frame_sha256": sha256(item.frame).hexdigest(),
                "frame_base64": b64encode(item.frame).decode("ascii"),
            } for item in ingress])
            prefix = PAIRED_DNS_INGRESS_QDISC_RECORD_PREFIX
    elif ingress is not None:
        raise PairedQdiscConsoleError("Scheduled DNS ingress requires the reviewed analysis peer")
    elif terminal is not None:
        raise PairedQdiscConsoleError("Terminal DNS ingress requires the reviewed analysis peer")
    frame = prefix + canonical_json(record) + b"\n"
    if len(frame) > (_MAX_INGRESS_QDISC_RECORD_BYTES if ingress is not None else MAX_PAIRED_QDISC_RECORD_BYTES):
        raise PairedQdiscConsoleError("The paired qdisc sample exceeds its console record limit")
    return frame


def _decode_record(
    payload: bytes, link: SimulatorLinkReadback, plan: NetemPlan | None, raw_ref: RawReference,
    *, version: int, analysis: AnalysisPeerEnrollment | None, peer: SimulatorPeerEnrollment,
) -> PairedQdiscSampleReadback:
    try:
        data = decode_json_object(payload)
    except ConfigurationError as exc:
        raise PairedQdiscConsoleError("The paired qdisc sample has invalid JSON framing") from exc
    fields = _FIELDS
    if analysis is not None:
        fields |= {"analysis_peer_sha256"}
        if data.get("phase") == "after":
            fields |= {"terminal"}
    if version == 3:
        fields |= {"attempt_ingress"}
    if data.keys() != fields or type(data["version"]) is not int or data["version"] != version:
        raise PairedQdiscConsoleError("The paired qdisc sample has unknown fields or version")
    phase, before_ns, after_ns = data["phase"], data["before_ns"], data["after_ns"]
    _check_phase_and_clock(phase, before_ns, after_ns)
    identity = (data["world_sha256"], data["peer_enrollment_sha256"], data["link_policy_sha256"],
                data["ifindex"], data["kernel_release"], data["tc_version"])
    if type(data["ifindex"]) is not int or identity != (
        link.world_sha256, link.peer_enrollment_sha256, link.link_policy_sha256,
        link.ifindex, link.kernel_release, link.tc_version,
    ):
        raise PairedQdiscConsoleError("The paired qdisc sample differs from the verified startup link identity")

    namespace = data["namespace"]
    if type(namespace) is not dict or namespace.keys() != {"boot_id", "device", "inode"}:
        raise PairedQdiscConsoleError("The paired qdisc sample requires the reviewed guest namespace fields")
    try:
        scope = NetworkNamespaceIdentity(**namespace)
    except LinkTopologyError as exc:
        raise PairedQdiscConsoleError("The paired qdisc sample has an invalid guest namespace identity") from exc
    try:
        raw = _wire_bytes(data["qdisc_base64"], _MAX_OUTPUT_BYTES)
    except SimulatorReadinessError as exc:
        raise PairedQdiscConsoleError("The paired qdisc sample has invalid listing encoding") from exc
    digest = sha256(raw).hexdigest()
    if data["qdisc_sha256"] != digest:
        raise PairedQdiscConsoleError("The paired qdisc sample differs from its digest or canonical JSON")
    counters = _verified_counters(raw, plan, link.observed_seed)
    terminal = None
    ingress = None
    if analysis is not None:
        if data["analysis_peer_sha256"] != analysis.sha256:
            raise PairedQdiscConsoleError("The paired qdisc record changes the enrolled analysis peer")
        if phase == "after":
            terminal = _decode_terminal(data["terminal"], analysis=analysis, peer=peer, sample_start_ns=before_ns)
        if version == 3:
            ingress = _decode_attempt_ingress(data["attempt_ingress"], analysis=analysis, peer=peer, terminal=terminal)
    if canonical_json(data) != payload:
        raise PairedQdiscConsoleError("The paired qdisc sample differs from its digest or canonical JSON")
    return PairedQdiscSampleReadback(phase, scope, before_ns, after_ns, raw, digest, counters, raw_ref, terminal, ingress)


def _decode_terminal(
    data: object, *, analysis: AnalysisPeerEnrollment, peer: SimulatorPeerEnrollment, sample_start_ns: int,
) -> SimulatorDnsTerminalObservation:
    if type(data) is not dict or data.keys() != {"observed_ns", "frame_sha256", "frame_base64"}:
        raise PairedQdiscConsoleError("The paired qdisc record requires the exact terminal observation fields")
    try:
        frame = _wire_bytes(data["frame_base64"], MAX_TERMINAL_FRAME_BYTES)
        terminal = SimulatorDnsTerminalObservation(frame, data["observed_ns"])
    except (SimulatorReadinessError, SimulatorDnsTerminalError) as exc:
        raise PairedQdiscConsoleError("The terminal DNS frame or observation time is invalid") from exc
    if data["frame_sha256"] != sha256(frame).hexdigest():
        raise PairedQdiscConsoleError("The terminal DNS frame differs from its recorded digest")
    return _require_terminal(terminal, analysis=analysis, peer=peer, sample_start_ns=sample_start_ns)


def _decode_attempt_ingress(
    values: object, *, analysis: AnalysisPeerEnrollment, peer: SimulatorPeerEnrollment,
    terminal: SimulatorDnsTerminalObservation | None,
) -> tuple[SimulatorDnsAttemptIngress, ...]:
    if type(values) is not list or len(values) > ATTEMPT_COUNT:
        raise PairedQdiscConsoleError("The paired qdisc record has an invalid scheduled ingress count")
    samples = []
    for value in values:
        if type(value) is not dict or value.keys() != {"index", "observed_ns", "frame_sha256", "frame_base64"}:
            raise PairedQdiscConsoleError("The paired qdisc record requires the exact scheduled ingress fields")
        try:
            frame = _wire_bytes(value["frame_base64"], MAX_TERMINAL_FRAME_BYTES)
            item = SimulatorDnsAttemptIngress(index=value["index"], frame=frame, observed_ns=value["observed_ns"])
        except (SimulatorReadinessError, SimulatorDnsTerminalError) as exc:
            raise PairedQdiscConsoleError("The scheduled DNS frame or observation fields are invalid") from exc
        if value["frame_sha256"] != sha256(frame).hexdigest():
            raise PairedQdiscConsoleError("The scheduled DNS frame differs from its recorded digest")
        samples.append(item)
    ingress = tuple(samples)
    _require_attempt_ingress(ingress, analysis=analysis, peer=peer, terminal=terminal)
    return ingress


def verify_paired_qdisc_console(
    console: bytes, *, startup_prefix: bytes, boot: SimulatorBootEnrollment, peer: SimulatorPeerEnrollment,
    artifact_id: str = "paired-simulator-qdisc-console", analysis: AnalysisPeerEnrollment | None = None,
) -> PairedQdiscObservation:
    """Bind both original samples to paired readiness and recheck their aggregate counters."""
    if (
        type(console) is not bytes or not 0 < len(console) <= MAX_PAIRED_QDISC_CONSOLE_BYTES
        or type(startup_prefix) is not bytes or not 0 < len(startup_prefix) < len(console)
        or not console.startswith(startup_prefix)
    ):
        raise PairedQdiscConsoleError("A bounded paired qdisc console must preserve its original startup prefix")
    try:
        artifact_id = validate_artifact_id(artifact_id)
        # Verify the full console too so a second claimed startup cannot follow the sealed prefix.
        ready = find_paired_simulator_readiness(startup_prefix, boot=boot, peer=peer)
        find_paired_simulator_readiness(console, boot=boot, peer=peer)
    except (EvidenceError, SimulatorPairedConsoleError) as exc:
        raise PairedQdiscConsoleError("The paired qdisc console lacks valid startup observations or an artifact identity") from exc
    if ready is None:
        raise PairedQdiscConsoleError("The paired qdisc console lacks complete original readiness")

    if analysis is not None:
        _require_analysis_peer(analysis, peer)
    records = _read_samples(
        console, link=ready.link, plan=compile_simulation(boot.world).netem, peer=peer, analysis=analysis, artifact_id=artifact_id,
    )
    if records.keys() != {"before", "after"}:
        raise PairedQdiscConsoleError("The paired qdisc console requires one before and one after sample")
    before, after = records["before"], records["after"]
    if not (ready.link.offset + ready.link.length <= before.offset < before.offset + before.length <= ready.service.offset
            and after.offset >= len(startup_prefix)):
        raise PairedQdiscConsoleError("The paired qdisc samples do not bracket the original readiness and startup prefix")
    if before.namespace != after.namespace:
        raise PairedQdiscConsoleError("The paired qdisc samples differ in guest namespace identity")
    if before.after_ns > after.before_ns or after.after_ns - before.before_ns > MAX_PAIRED_QDISC_WINDOW_NS:
        raise PairedQdiscConsoleError("The paired qdisc samples overlap or exceed the guest observation window")
    if after.terminal is not None and after.terminal.observed_ns < before.after_ns:
        raise PairedQdiscConsoleError("The terminal DNS ingress preceded the first queue sample")
    if after.ingress and after.ingress[0].observed_ns < before.after_ns:
        raise PairedQdiscConsoleError("Scheduled DNS ingress preceded the first queue sample")
    try:
        delta = qdisc_counter_delta(before.counters, after.counters)
    except QdiscStatisticsError as exc:
        raise PairedQdiscConsoleError(f"The paired qdisc counters disagree: {exc}") from exc
    return PairedQdiscObservation(before, after, delta)


def _read_samples(
    console: bytes, *, link: SimulatorLinkReadback, plan: NetemPlan | None, peer: SimulatorPeerEnrollment,
    analysis: AnalysisPeerEnrollment | None, artifact_id: str,
) -> dict[str, PairedQdiscSampleReadback]:
    variants = ((1, PAIRED_QDISC_RECORD_PREFIX),) if analysis is None else (
        (2, PAIRED_DNS_QDISC_RECORD_PREFIX), (3, PAIRED_DNS_INGRESS_QDISC_RECORD_PREFIX),
    )
    records: dict[str, PairedQdiscSampleReadback] = {}
    seen_version = None
    offset = 0
    while offset < len(console):
        newline = console.find(b"\n", offset)
        end = len(console) if newline < 0 else newline
        line = console[offset:end].removesuffix(b"\r")
        partial_marker = bool(line) and _MARKER_STEM.startswith(line) and (newline < 0 or line.startswith(b"CHAMELEON_"))
        if _MARKER_STEM in line or partial_marker:
            length = end + 1 - offset
            match = next(((version, prefix) for version, prefix in variants if line.startswith(prefix)), None)
            if newline < 0 or match is None:
                raise PairedQdiscConsoleError("The paired qdisc console contains a malformed or truncated sample marker")
            version, prefix = match
            if seen_version is not None and seen_version != version:
                raise PairedQdiscConsoleError("The paired qdisc console mixes different sample versions")
            seen_version = version
            if length > (_MAX_INGRESS_QDISC_RECORD_BYTES if version == 3 else MAX_PAIRED_QDISC_RECORD_BYTES):
                raise PairedQdiscConsoleError("The paired qdisc console contains an overlong sample record")
            reference = RawReference(artifact_id, offset, length)
            record = _decode_record(line[len(prefix):], link, plan, reference, version=version, analysis=analysis, peer=peer)
            if record.phase in records:
                raise PairedQdiscConsoleError("The paired qdisc console contains duplicate sample phases")
            records[record.phase] = record
        if newline < 0:
            break
        offset = newline + 1

    return records


def require_paired_qdisc_startup(
    startup_prefix: bytes, *, boot: SimulatorBootEnrollment, peer: SimulatorPeerEnrollment, analysis: AnalysisPeerEnrollment,
) -> PairedQdiscSampleReadback:
    """Verify the DNS profile's first observation before admitting analysis traffic."""
    _require_analysis_peer(analysis, peer)
    try:
        ready = find_paired_simulator_readiness(startup_prefix, boot=boot, peer=peer)
    except SimulatorPairedConsoleError as exc:
        raise PairedQdiscConsoleError("The DNS queue observation lacks original simulator readiness") from exc
    if ready is None:
        raise PairedQdiscConsoleError("The DNS queue observation lacks original simulator readiness")
    records = _read_samples(
        startup_prefix, link=ready.link, plan=compile_simulation(boot.world).netem, peer=peer,
        analysis=analysis, artifact_id="paired-simulator-console",
    )
    if records.keys() != {"before"}:
        raise PairedQdiscConsoleError("Simulator readiness requires one initial queue sample and no terminal sample")
    before = records["before"]
    if not ready.link.offset + ready.link.length <= before.offset < before.offset + before.length <= ready.service.offset:
        raise PairedQdiscConsoleError("The DNS queue sample must follow link readback and precede service readiness")
    return before
