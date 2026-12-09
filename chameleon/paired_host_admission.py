# SPDX-License-Identifier: GPL-3.0-or-later
"""Path-free recorded host admission tied to a paired simulator startup prefix."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256

from .evidence_manifest import EvidenceError
from .paired_run_journal import (
    PairedBeforeStart, PairedSimulatorReady, _check_readiness_ranges, _facts_sha256, _readiness_sha256,
)
from .simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from .smoke_journal import _digest

_FIELDS = {
    "schema_version", "before_start", "analysis_identity_sha256", "simulator_identity_sha256",
    "observed_size_bytes", "readiness_sha256",
}


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedHostAdmission:
    """Retain the portable subset of an accepted, durably recorded paired startup."""

    before_start: PairedBeforeStart
    analysis_identity_sha256: str
    simulator_identity_sha256: str
    observed_size_bytes: int
    readiness_sha256: str

    def __post_init__(self) -> None:
        if type(self.before_start) is not PairedBeforeStart:
            raise EvidenceError("Paired host admission requires the typed before-start record")
        if type(self.observed_size_bytes) is not int or not 0 < self.observed_size_bytes <= MAX_SIMULATOR_STARTUP_BYTES:
            raise EvidenceError("Paired host admission has an invalid observed extent")
        try:
            for digest in (self.analysis_identity_sha256, self.simulator_identity_sha256, self.readiness_sha256):
                _digest(digest)
        except ValueError as exc:
            raise EvidenceError("Paired host admission requires exact role and readiness digests") from exc
        if self.analysis_identity_sha256 == self.simulator_identity_sha256:
            raise EvidenceError("Paired host admission requires distinct role identity digests")

    @classmethod
    def from_journal(cls, before: PairedBeforeStart, ready: PairedSimulatorReady) -> PairedHostAdmission:
        if (
            type(before) is not PairedBeforeStart or type(ready) is not PairedSimulatorReady
            or ready.run_id != before.run_id or ready.before_start_sha256 != before.sha256
        ):
            raise EvidenceError("Paired readiness differs from the original before-start record")
        proof = cls(
            before_start=before, analysis_identity_sha256=_facts_sha256(ready.analysis),
            simulator_identity_sha256=_facts_sha256(ready.simulator),
            observed_size_bytes=ready.observed_size_bytes, readiness_sha256=ready.sha256,
        )
        proof.verify_readiness(
            prefix_sha256=sha256(ready.prefix).hexdigest(), prefix_bytes=len(ready.prefix), frame_ranges=ready.frame_ranges,
        )
        return proof

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "before_start": asdict(self.before_start),
            "analysis_identity_sha256": self.analysis_identity_sha256,
            "simulator_identity_sha256": self.simulator_identity_sha256,
            "observed_size_bytes": self.observed_size_bytes,
            "readiness_sha256": self.readiness_sha256,
        }

    @classmethod
    def from_mapping(cls, value: object) -> PairedHostAdmission:
        if (
            type(value) is not dict or value.keys() != _FIELDS
            or type(value["schema_version"]) is not int or value["schema_version"] != 1
            or type(value["before_start"]) is not dict
        ):
            raise EvidenceError("Paired host admission has an unsupported version or fields")
        try:
            before = PairedBeforeStart(**value["before_start"])
        except (TypeError, ValueError) as exc:
            raise EvidenceError("Paired host admission has an invalid before-start record") from exc
        return cls(
            before_start=before, analysis_identity_sha256=value["analysis_identity_sha256"],
            simulator_identity_sha256=value["simulator_identity_sha256"],
            observed_size_bytes=value["observed_size_bytes"], readiness_sha256=value["readiness_sha256"],
        )

    def verify_readiness(
        self, *, prefix_sha256: str, prefix_bytes: int, frame_ranges: tuple[int, int, int, int],
    ) -> None:
        """Recompute the journal digest from an independently verified prefix and raw locators."""
        try:
            _digest(prefix_sha256)
            _check_readiness_ranges(prefix_bytes, self.observed_size_bytes, frame_ranges)
        except ValueError as exc:
            raise EvidenceError("Paired host admission has an invalid readiness prefix or frame ranges") from exc
        expected = _readiness_sha256(
            run_id=self.before_start.run_id, before_start_sha256=self.before_start.sha256,
            analysis_identity_sha256=self.analysis_identity_sha256, simulator_identity_sha256=self.simulator_identity_sha256,
            prefix_sha256=prefix_sha256, observed_size_bytes=self.observed_size_bytes, frame_ranges=frame_ranges,
        )
        if expected != self.readiness_sha256:
            raise EvidenceError("Paired host admission differs from the recorded readiness digest")
