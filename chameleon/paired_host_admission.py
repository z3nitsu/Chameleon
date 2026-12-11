# SPDX-License-Identifier: GPL-3.0-or-later
"""Path-free recorded host admission tied to a paired simulator startup prefix."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from hashlib import sha256
from typing import cast

from .console_capture import LogIdentity
from .evidence_manifest import EvidenceError
from .link_topology import LinkTopologyError, NetworkNamespaceIdentity, _ifindex
from .paired_run_journal import (
    PairedBeforeStart, PairedSimulatorReady, _check_readiness_ranges, _facts_sha256, _readiness_sha256,
)
from .simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from .smoke_journal import ProcessGeneration, SmokeRunIdentity, _digest

_FIELDS = {
    "schema_version", "before_start", "analysis_identity_sha256", "simulator_identity_sha256",
    "observed_size_bytes", "readiness_sha256",
}
_CAPTURE_SCOPE_FIELDS = {"boot_id", "device", "inode", "analysis_ifindex"}
_ROLE_FIELDS = {"output", "directory", "definition_sha256", "process"}


def _decode_role_identity(value: object) -> SmokeRunIdentity:
    if type(value) is not dict or value.keys() != _ROLE_FIELDS:
        raise EvidenceError("Paired host admission has an invalid role identity")
    try:
        return SmokeRunIdentity(
            output=LogIdentity(**value["output"]), directory=LogIdentity(**value["directory"]),
            definition_sha256=value["definition_sha256"], process=ProcessGeneration(**value["process"]),
        )
    except (TypeError, ValueError) as exc:
        raise EvidenceError("Paired host admission has an invalid role identity") from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedHostAdmission:
    """Retain the portable subset of an accepted, durably recorded paired startup."""

    before_start: PairedBeforeStart
    analysis_identity_sha256: str
    simulator_identity_sha256: str
    observed_size_bytes: int
    readiness_sha256: str
    capture_scope: tuple[NetworkNamespaceIdentity, int] | None = None
    role_identities: tuple[SmokeRunIdentity, SmokeRunIdentity] | None = None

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
        if self.capture_scope is not None:
            if (
                type(self.capture_scope) is not tuple or len(self.capture_scope) != 2
                or type(self.capture_scope[0]) is not NetworkNamespaceIdentity or not _ifindex(self.capture_scope[1])
            ):
                raise EvidenceError("Paired host admission has an invalid analysis TAP capture scope")
            if self.capture_scope[0].boot_id != self.before_start.host_boot_id:
                raise EvidenceError("Paired capture scope differs from the original host boot")
        if self.role_identities is not None:
            if type(self.role_identities) is not tuple or len(self.role_identities) != 2:
                raise EvidenceError("Paired host admission requires both original role identities")
            digests = (self.analysis_identity_sha256, self.simulator_identity_sha256)
            for identity, digest in zip(self.role_identities, digests, strict=True):
                if (
                    type(identity) is not SmokeRunIdentity or type(identity.process) is not ProcessGeneration
                    or type(identity.output) is not LogIdentity or type(identity.directory) is not LogIdentity
                    or identity.output.device != identity.directory.device or identity.output == identity.directory
                    or type(identity.definition_sha256) is not str
                ):
                    raise EvidenceError("Paired host admission has an invalid role identity")
                try:
                    _digest(identity.definition_sha256)
                except ValueError as exc:
                    raise EvidenceError("Paired host admission has an invalid role definition digest") from exc
                if _facts_sha256(identity) != digest:
                    raise EvidenceError("Paired host admission role identity differs from its recorded digest")
            analysis, simulator = self.role_identities
            first = cast(ProcessGeneration, analysis.process)
            second = cast(ProcessGeneration, simulator.process)
            if first.pid == second.pid or first.active_id == second.active_id or analysis.output == simulator.output:
                raise EvidenceError("Paired host admission requires distinct role process and output identities")

    @classmethod
    def from_journal(
        cls, before: PairedBeforeStart, ready: PairedSimulatorReady, *,
        capture_scope: tuple[NetworkNamespaceIdentity, int] | None = None, retain_role_identities: bool = False,
    ) -> PairedHostAdmission:
        """Use capture scope from the original verified host topology when available."""
        if (
            type(before) is not PairedBeforeStart or type(ready) is not PairedSimulatorReady
            or type(retain_role_identities) is not bool
            or ready.run_id != before.run_id or ready.before_start_sha256 != before.sha256
        ):
            raise EvidenceError("Paired readiness differs from the original before-start record")
        proof = cls(
            before_start=before, analysis_identity_sha256=_facts_sha256(ready.analysis),
            simulator_identity_sha256=_facts_sha256(ready.simulator),
            observed_size_bytes=ready.observed_size_bytes, readiness_sha256=ready.sha256,
            capture_scope=capture_scope, role_identities=(ready.analysis, ready.simulator) if retain_role_identities else None,
        )
        proof.verify_readiness(
            prefix_sha256=sha256(ready.prefix).hexdigest(), prefix_bytes=len(ready.prefix), frame_ranges=ready.frame_ranges,
        )
        return proof

    def to_dict(self) -> dict[str, object]:
        fields: dict[str, object] = {
            "schema_version": 1,
            "before_start": asdict(self.before_start),
            "analysis_identity_sha256": self.analysis_identity_sha256,
            "simulator_identity_sha256": self.simulator_identity_sha256,
            "observed_size_bytes": self.observed_size_bytes,
            "readiness_sha256": self.readiness_sha256,
        }
        if self.capture_scope is not None:
            namespace, ifindex = self.capture_scope
            fields.update(schema_version=2, capture_scope={**asdict(namespace), "analysis_ifindex": ifindex})
        if self.role_identities is not None:
            analysis, simulator = self.role_identities
            fields.setdefault("capture_scope", None)
            fields.update(schema_version=3, role_identities={"analysis": asdict(analysis), "simulator": asdict(simulator)})
        return fields

    @classmethod
    def from_mapping(cls, value: object) -> PairedHostAdmission:
        if type(value) is not dict or type(value.get("schema_version")) is not int:
            raise EvidenceError("Paired host admission has an unsupported version or fields")
        version = value["schema_version"]
        additional = {1: set(), 2: {"capture_scope"}, 3: {"capture_scope", "role_identities"}}.get(version)
        if additional is None or value.keys() != _FIELDS | additional or type(value["before_start"]) is not dict:
            raise EvidenceError("Paired host admission has an unsupported version or fields")
        try:
            before = PairedBeforeStart(**value["before_start"])
        except (TypeError, ValueError) as exc:
            raise EvidenceError("Paired host admission has an invalid before-start record") from exc
        capture_scope = None
        if version == 2 or (version == 3 and value["capture_scope"] is not None):
            scope = value["capture_scope"]
            if type(scope) is not dict or scope.keys() != _CAPTURE_SCOPE_FIELDS:
                raise EvidenceError("Paired host admission has an invalid analysis TAP capture scope")
            try:
                namespace = NetworkNamespaceIdentity(boot_id=scope["boot_id"], device=scope["device"], inode=scope["inode"])
            except LinkTopologyError as exc:
                raise EvidenceError("Paired host admission has an invalid capture namespace") from exc
            capture_scope = (namespace, scope["analysis_ifindex"])
        role_identities = None
        if version == 3:
            roles = value["role_identities"]
            if type(roles) is not dict or roles.keys() != {"analysis", "simulator"}:
                raise EvidenceError("Paired host admission requires both original role identities")
            role_identities = (_decode_role_identity(roles["analysis"]), _decode_role_identity(roles["simulator"]))
        return cls(
            before_start=before, analysis_identity_sha256=value["analysis_identity_sha256"],
            simulator_identity_sha256=value["simulator_identity_sha256"],
            observed_size_bytes=value["observed_size_bytes"], readiness_sha256=value["readiness_sha256"],
            capture_scope=capture_scope, role_identities=role_identities,
        )

    @property
    def resource_generations(self) -> tuple[tuple[int, int], tuple[int, int]] | None:
        """Return the admitted analysis and simulator generations for resource sampling."""
        if self.role_identities is None:
            return None
        analysis, simulator = (cast(ProcessGeneration, identity.process) for identity in self.role_identities)
        return (analysis.pid, analysis.start_ticks), (simulator.pid, simulator.start_ticks)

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
