# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind original paired qdisc records to a durably admitted console."""

from dataclasses import dataclass, field
from hashlib import sha256

from .console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from .evidence_manifest import EvidenceError, canonical_json
from .events import Collector
from .paired_network_smoke_evidence import PairedNetworkSmokeProvenance, _StagedSimulatorStartup
from .paired_qdisc_console import PairedQdiscConsoleError, PairedQdiscObservation, verify_paired_qdisc_console


PAIRED_QDISC_COLLECTOR = Collector("paired-simulator-qdisc", "1")
PAIRED_QDISC_CONSOLE = "paired-simulator-qdisc-console"
PAIRED_QDISC_INDEX = "paired-simulator-qdisc-index"
MAX_PAIRED_QDISC_INDEX_BYTES = 2048


class PairedQdiscEvidenceError(EvidenceError):
    """The retained statistics differ from their admitted source."""


def _admitted_output(startup: _StagedSimulatorStartup) -> tuple[LogIdentity, int]:
    admission = startup.host_admission
    if admission is None or admission.role_identities is None:
        raise PairedQdiscEvidenceError("Paired qdisc evidence requires the original admitted simulator output identity")
    return admission.role_identities[1].output, admission.observed_size_bytes


@dataclass(frozen=True, slots=True)
class PairedQdiscEvidence:
    """Verified aggregate counters, exact original console bytes and their index."""

    observation: PairedQdiscObservation
    console: bytes = field(repr=False)
    index_bytes: bytes = field(repr=False)


def _verify_console(
    run_id: str, provenance: PairedNetworkSmokeProvenance, startup: _StagedSimulatorStartup, console: bytes,
) -> PairedQdiscEvidence:
    _, admitted_extent = _admitted_output(startup)
    try:
        observed = verify_paired_qdisc_console(
            console, startup_prefix=startup.prefix, boot=provenance.simulator_boot, peer=provenance.simulator_peer,
            artifact_id=PAIRED_QDISC_CONSOLE,
            analysis=provenance.analysis_peer if provenance.simulator_image.dns_qdisc_analysis_peer_sha256 is not None else None,
        )
    except PairedQdiscConsoleError as exc:
        raise PairedQdiscEvidenceError(f"Paired qdisc statistics could not be established: {exc}") from exc
    if observed.after.ingress is not None and provenance.simulator_image.dns_qdisc_permanent_neighbors is not True:
        raise PairedQdiscEvidenceError("Scheduled simulator DNS ingress requires the permanent-neighbor profile")
    if observed.after.offset < admitted_extent:
        raise PairedQdiscEvidenceError("The terminal qdisc record overlaps the simulator output observed at admission")
    index = canonical_json({
        "schema_version": 1,
        "scope": "simulator-egress-qdisc-aggregate",
        "experiment_id": run_id,
        "provenance_sha256": sha256(provenance.encoded()).hexdigest(),
        "startup_index_sha256": sha256(startup.index(run_id)).hexdigest(),
        "console_sha256": sha256(console).hexdigest(),
        "console_size_bytes": len(console),
        "before": observed.before.raw_ref.to_dict(),
        "after": observed.after.raw_ref.to_dict(),
    }) + b"\n"
    return PairedQdiscEvidence(observed, console, index)


def verify_paired_qdisc_capture(
    run_id: str, provenance: PairedNetworkSmokeProvenance, startup: _StagedSimulatorStartup, capture: ConsoleCaptureResult,
) -> PairedQdiscEvidence:
    """Require the exact admitted output and its complete bounded stopped read."""
    output, _ = _admitted_output(startup)
    if (
        type(capture) is not ConsoleCaptureResult or type(capture.data) is not bytes or capture.end is not CaptureEnd.EOF
        or type(capture.size_bytes) is not int or capture.size_bytes != len(capture.data)
        or type(capture.identity) is not LogIdentity or capture.identity != output
    ):
        raise PairedQdiscEvidenceError("Paired qdisc statistics require the complete original simulator console read")
    return _verify_console(run_id, provenance, startup, capture.data)


def decode_paired_qdisc_evidence(
    run_id: str, provenance: PairedNetworkSmokeProvenance, startup: _StagedSimulatorStartup, index: bytes, console: bytes,
) -> PairedQdiscEvidence:
    """Recompute the entire index and aggregate counters from original bytes."""
    if type(index) is not bytes or not 0 < len(index) <= MAX_PAIRED_QDISC_INDEX_BYTES:
        raise PairedQdiscEvidenceError("The paired qdisc index exceeds its byte limit")
    verified = _verify_console(run_id, provenance, startup, console)
    if verified.index_bytes != index:
        raise PairedQdiscEvidenceError("The paired qdisc index differs from the original admitted records")
    return verified
