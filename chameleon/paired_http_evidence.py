# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind retained peer-scoped simulator HTTP logs to accepted startup bytes."""

from __future__ import annotations

from dataclasses import dataclass, field
from hashlib import sha256
from typing import Literal

from .config import decode_json_object
from .console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from .evidence_manifest import EvidenceError, canonical_json, experiment_id
from .events import MAX_COUNTER, RawReference
from .http_log import HttpLogResult, normalize_http_log
from .paired_http_console import (
    MAX_PAIRED_HTTP_BYTES,
    MAX_PAIRED_HTTP_CONSOLE_BYTES,
    MAX_PAIRED_HTTP_RECORDS,
    MAX_PAIRED_HTTP_ROW_BYTES,
    HttpConsoleSource,
    PairedHttpConsoleCapture,
    PairedHttpConsoleError,
    decode_http_console_capture,
    require_http_console_source,
)
from .paired_network_smoke_evidence import PAIRED_STARTUP_ARTIFACT, PairedNetworkSmokeProvenance
from .simulator_paired_console import (
    PairedSimulatorConsoleReadiness, SimulatorPairedConsoleError, find_paired_simulator_readiness,
)


PAIRED_HTTP_CONSOLE_ARTIFACT = "paired-simulator-http-console"
PAIRED_HTTP_LOG_ARTIFACT = "paired-simulator-http-log"
PAIRED_HTTP_INDEX = "paired-simulator-http-index"
MAX_PAIRED_HTTP_INDEX_BYTES = 16 * 1024


class PairedHttpEvidenceError(EvidenceError):
    """Retained simulator HTTP evidence differs from the paired capture contract."""


def _startup_facts(
    startup_prefix: bytes, provenance: PairedNetworkSmokeProvenance,
) -> tuple[PairedSimulatorConsoleReadiness, HttpConsoleSource]:
    if type(provenance) is not PairedNetworkSmokeProvenance:
        raise PairedHttpEvidenceError("Paired HTTP evidence requires the exact paired provenance")
    try:
        readiness = find_paired_simulator_readiness(
            startup_prefix, boot=provenance.simulator_boot, peer=provenance.simulator_peer,
        )
        if readiness is None:
            raise PairedHttpEvidenceError("Paired HTTP evidence requires prior complete simulator readiness")
        source = require_http_console_source(startup_prefix, boot=provenance.simulator_boot)
    except (SimulatorPairedConsoleError, PairedHttpConsoleError) as exc:
        raise PairedHttpEvidenceError("The accepted simulator prefix lacks a valid paired HTTP source") from exc
    if source.offset + source.length > readiness.service.offset:
        raise PairedHttpEvidenceError("The paired HTTP source must precede simulator service readiness")
    return readiness, source


def require_paired_http_startup_source(
    startup_prefix: bytes, *, provenance: PairedNetworkSmokeProvenance,
) -> HttpConsoleSource:
    """Read the declared HTTP export source preceding accepted service readiness."""
    return _startup_facts(startup_prefix, provenance)[1]


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedHttpEvidence:
    """Retain a stopped simulator console and original NGINX log rows.

    The caller supplies the durably accepted prefix and owns attribution to the
    enrolled simulator and stopped run. A local file end describes that file.
    Source declaration, exported rows and response status are simulator-side
    records and do not attest client delivery or collection completeness.
    """

    run_id: str
    provenance: PairedNetworkSmokeProvenance
    startup_prefix: bytes = field(repr=False)
    console: bytes = field(repr=False)
    console_end: CaptureEnd
    observed_console_size_bytes: int
    _readiness: PairedSimulatorConsoleReadiness = field(init=False, repr=False)
    _decoded: PairedHttpConsoleCapture = field(init=False, repr=False)
    capture_completeness: Literal["unknown"] = field(default="unknown", init=False)

    def __post_init__(self) -> None:
        try:
            experiment_id(self.run_id)
        except EvidenceError as exc:
            raise PairedHttpEvidenceError("Paired HTTP evidence requires a canonical experiment ID") from exc
        if (
            type(self.console) is not bytes or not 0 < len(self.console) <= MAX_PAIRED_HTTP_CONSOLE_BYTES
            or type(self.console_end) is not CaptureEnd or type(self.observed_console_size_bytes) is not int
            or not len(self.console) <= self.observed_console_size_bytes <= MAX_COUNTER
            or (self.console_end is CaptureEnd.EOF) != (len(self.console) == self.observed_console_size_bytes)
        ):
            raise PairedHttpEvidenceError("Paired HTTP evidence has an invalid stopped console extent or end")
        readiness, source = _startup_facts(self.startup_prefix, self.provenance)
        try:
            decoded = decode_http_console_capture(self.startup_prefix, self.console, boot=self.provenance.simulator_boot)
        except PairedHttpConsoleError as exc:
            raise PairedHttpEvidenceError("The stopped simulator console failed HTTP source or framing validation") from exc
        if decoded.source != source:
            raise PairedHttpEvidenceError("The stopped simulator console has a different HTTP source")
        try:
            final_readiness = find_paired_simulator_readiness(
                self.console, boot=self.provenance.simulator_boot, peer=self.provenance.simulator_peer,
            )
        except SimulatorPairedConsoleError as exc:
            raise PairedHttpEvidenceError("The stopped simulator console has conflicting startup records") from exc
        if (
            final_readiness is None or final_readiness.link != readiness.link
            or (final_readiness.service.offset, final_readiness.service.length)
            != (readiness.service.offset, readiness.service.length)
        ):
            raise PairedHttpEvidenceError("The stopped simulator console has different startup record locators")
        object.__setattr__(self, "_readiness", readiness)
        object.__setattr__(self, "_decoded", decoded)

    @classmethod
    def from_capture(
        cls, *, run_id: str, provenance: PairedNetworkSmokeProvenance, startup_prefix: bytes,
        capture: ConsoleCaptureResult,
    ) -> PairedHttpEvidence:
        """Build evidence from a caller-verified, enrolled stopped-console read."""
        if type(capture) is not ConsoleCaptureResult or type(capture.identity) is not LogIdentity:
            raise PairedHttpEvidenceError("Paired HTTP evidence requires an enrolled stopped console capture")
        return cls(
            run_id=run_id, provenance=provenance, startup_prefix=startup_prefix, console=capture.data,
            console_end=capture.end, observed_console_size_bytes=capture.size_bytes,
        )

    @property
    def raw_log(self) -> bytes:
        """Read the exact original newline-terminated payloads in exporter order."""
        return self._decoded.raw_log

    @property
    def limit_reasons(self) -> tuple[str, ...]:
        reasons: list[str] = []
        if self.console_end is CaptureEnd.OVERFLOW:
            reasons.append("host-console-overflow")
        if self._decoded.limited:
            reasons.append("guest-export-limit")
        if self._decoded.truncated_tail:
            reasons.append("truncated-export-tail")
        return tuple(reasons)

    @property
    def index_bytes(self) -> bytes:
        """Serialize the bounded, deterministic links between all original bytes."""
        service = self._readiness.service
        source = self._decoded.source
        return canonical_json({
            "schema_version": 1,
            "experiment_id": self.run_id,
            "scope": "simulator-peer-http-access-log",
            "provenance_sha256": sha256(self.provenance.encoded()).hexdigest(),
            "boot_enrollment_sha256": source.boot_enrollment_sha256,
            "capture_completeness": self.capture_completeness,
            "startup": {
                "sha256": self._readiness.prefix_sha256,
                "size_bytes": len(self.startup_prefix),
                "service": RawReference(PAIRED_STARTUP_ARTIFACT, service.offset, service.length).to_dict(),
            },
            "source": RawReference(PAIRED_HTTP_CONSOLE_ARTIFACT, source.offset, source.length).to_dict(),
            "console": {
                "artifact_id": PAIRED_HTTP_CONSOLE_ARTIFACT, "sha256": sha256(self.console).hexdigest(),
                "size_bytes": len(self.console), "observed_size_bytes": self.observed_console_size_bytes,
                "end": self.console_end.value,
            },
            "raw_log": {
                "artifact_id": PAIRED_HTTP_LOG_ARTIFACT, "sha256": sha256(self.raw_log).hexdigest(),
                "size_bytes": len(self.raw_log),
            },
            "limits": {
                "console_bytes": MAX_PAIRED_HTTP_CONSOLE_BYTES, "raw_log_bytes": MAX_PAIRED_HTTP_BYTES,
                "row_bytes": MAX_PAIRED_HTTP_ROW_BYTES, "rows": MAX_PAIRED_HTTP_RECORDS,
            },
            "limit_reasons": list(self.limit_reasons),
            "rows": [{
                "console": RawReference(PAIRED_HTTP_CONSOLE_ARTIFACT, row.console_offset, row.console_length).to_dict(),
                "raw_log": RawReference(PAIRED_HTTP_LOG_ARTIFACT, row.raw_offset, row.raw_length).to_dict(),
                "raw_sha256": row.raw_sha256,
            } for row in self._decoded.rows],
        }) + b"\n"

    def normalize(self) -> HttpLogResult:
        """Derive eligible server-side events linked to the original NGINX rows."""
        return normalize_http_log(self.raw_log, experiment_id=self.run_id, artifact_id=PAIRED_HTTP_LOG_ARTIFACT)

    @classmethod
    def decode(
        cls, index_bytes: bytes, *, run_id: str, provenance: PairedNetworkSmokeProvenance,
        startup_prefix: bytes, console: bytes, raw_log: bytes,
    ) -> PairedHttpEvidence:
        """Rebuild an index from retained artifacts and require canonical equality."""
        if (
            type(index_bytes) is not bytes or not 0 < len(index_bytes) <= MAX_PAIRED_HTTP_INDEX_BYTES
            or type(raw_log) is not bytes or len(raw_log) > MAX_PAIRED_HTTP_BYTES
        ):
            raise PairedHttpEvidenceError("Paired HTTP index or raw log exceeds its bounds")
        try:
            metadata = decode_json_object(index_bytes)["console"]
            if not isinstance(metadata, dict):
                raise ValueError
            end = CaptureEnd(metadata["end"])
            size = metadata["observed_size_bytes"]
        except (KeyError, TypeError, ValueError) as exc:
            raise PairedHttpEvidenceError("The retained paired HTTP index is invalid") from exc
        item = cls(
            run_id=run_id, provenance=provenance, startup_prefix=startup_prefix, console=console,
            console_end=end, observed_console_size_bytes=size,
        )
        if item.raw_log != raw_log or item.index_bytes != index_bytes:
            raise PairedHttpEvidenceError("The retained paired HTTP console, index and raw log do not agree")
        return item
