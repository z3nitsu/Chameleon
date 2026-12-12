# SPDX-License-Identifier: GPL-3.0-or-later
"""Canonical offline enrollment for the immutable simulator guest boot image."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from hashlib import sha256

from .boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from .config import ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .simulator_readiness import SimulatorReadinessError, _readiness_profile
from .simulator_supervisor import SimulatorProviderPins
from .worlds import WorldPlan, validate_world


MAX_SIMULATOR_BOOT_BYTES = 8192
ANALYSIS_NEIGHBOR_FILE = "analysis-neighbor.v1.json"
DNS_QDISC_ANALYSIS_PEER_FILE = "dns-qdisc-analysis-peer.v1.json"
DNS_QDISC_PERMANENT_NEIGHBORS_FILE = "dns-qdisc-permanent-neighbors.v1"
DNS_QDISC_PERMANENT_NEIGHBORS_MARKER = b"CHAMELEON_DNS_QDISC_PERMANENT_NEIGHBORS_V1\n"
_VERSION = 1
_FIELDS = {"version", "world", "configuration_sha256", "providers"}
_PROVIDERS = {"dns", "http"}
_DIGEST = re.compile(r"[0-9a-f]{64}")


class SimulatorBootError(ValueError):
    """The immutable simulator boot enrollment does not match its closed profile."""


def _valid_digest(value: object) -> bool:
    return type(value) is str and _DIGEST.fullmatch(value) is not None


@dataclass(frozen=True, slots=True)
class SimulatorImageReceipt:
    """Bind the reviewed build's compressed bytes to its boot enrollment."""

    busybox_sha256: str
    runtime_manifest_sha256: str
    enrollment_sha256: str
    init_sha256: str
    runtime_files: int
    runtime_bytes: int
    archive_sha256: str
    archive_bytes: int
    peer_enrollment_sha256: str | None = None
    netem_module_sha256: str | None = None
    common_archive_members_v1_sha256: str | None = None
    dns_qdisc_analysis_peer_sha256: str | None = None
    dns_qdisc_permanent_neighbors: bool | None = None
    analysis_neighbor_sha256: str | None = None

    def __post_init__(self) -> None:
        if not all(map(_valid_digest, (
            self.busybox_sha256, self.runtime_manifest_sha256, self.enrollment_sha256,
            self.init_sha256, self.archive_sha256,
        ))):
            raise SimulatorBootError("Simulator image receipt requires canonical digests")
        if self.peer_enrollment_sha256 is not None and not _valid_digest(self.peer_enrollment_sha256):
            raise SimulatorBootError("Simulator image receipt has an invalid peer enrollment digest")
        if self.netem_module_sha256 is not None and (
            self.peer_enrollment_sha256 is None or not _valid_digest(self.netem_module_sha256)
        ):
            raise SimulatorBootError("Simulator image receipt requires paired enrollment for its netem module digest")
        if self.common_archive_members_v1_sha256 is not None and not _valid_digest(self.common_archive_members_v1_sha256):
            raise SimulatorBootError("Simulator image receipt has an invalid common archive member digest")
        if self.dns_qdisc_analysis_peer_sha256 is not None and (
            self.peer_enrollment_sha256 is None or not _valid_digest(self.dns_qdisc_analysis_peer_sha256)
        ):
            raise SimulatorBootError("Simulator image receipt requires paired enrollment for its DNS qdisc analysis peer digest")
        if self.dns_qdisc_permanent_neighbors is not None and (
            self.dns_qdisc_permanent_neighbors is not True or self.dns_qdisc_analysis_peer_sha256 is None
        ):
            raise SimulatorBootError("Simulator image receipt requires the paired DNS qdisc analysis peer for permanent neighbors")
        if self.analysis_neighbor_sha256 is not None and (
            self.peer_enrollment_sha256 is None or self.dns_qdisc_analysis_peer_sha256 is not None
            or not _valid_digest(self.analysis_neighbor_sha256)
        ):
            raise SimulatorBootError("The analysis neighbor digest requires a paired simulator without the DNS queue profile")
        if (
            type(self.runtime_files) is not int or self.runtime_files < 1
            or type(self.runtime_bytes) is not int or self.runtime_bytes < 1
            or type(self.archive_bytes) is not int or not 0 < self.archive_bytes < MAX_BOOT_ARTIFACT_BYTES
        ):
            raise SimulatorBootError("Simulator image receipt has invalid file counts or byte extents")

    def to_dict(self) -> dict[str, object]:
        """Preserve legacy receipt bytes when optional build commitments are absent."""
        data = asdict(self)
        if self.common_archive_members_v1_sha256 is None:
            del data["common_archive_members_v1_sha256"]
        if self.dns_qdisc_analysis_peer_sha256 is None:
            del data["dns_qdisc_analysis_peer_sha256"]
        if self.dns_qdisc_permanent_neighbors is None:
            del data["dns_qdisc_permanent_neighbors"]
        if self.analysis_neighbor_sha256 is None:
            del data["analysis_neighbor_sha256"]
        return data


@dataclass(frozen=True, slots=True)
class SimulatorBootEnrollment:
    """One effective world, exact enabled provider pins, and config identity."""

    world: WorldPlan
    pins: SimulatorProviderPins
    configuration_sha256: str = field(init=False)
    canonical_json: bytes = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if (
            type(self.world) is not WorldPlan or type(self.world.canonical_json) is not bytes
            or type(self.pins) is not SimulatorProviderPins
        ):
            raise SimulatorBootError("Simulator boot enrollment requires a typed world and provider pins")
        try:
            export, configuration = _readiness_profile(self.world)
        except (ConfigurationError, SimulatorReadinessError) as exc:
            raise SimulatorBootError("Simulator boot enrollment requires a canonical connected world") from exc
        providers = {}
        for role, enabled, digest in (
            ("dns", export.dns_response is not None, self.pins.dns_sha256),
            ("http", export.http_status_code is not None, self.pins.http_sha256),
        ):
            if enabled:
                if not _valid_digest(digest):
                    raise SimulatorBootError(f"The enabled simulator {role} role needs a lowercase SHA-256 pin")
                providers[role] = digest
            elif digest is not None:
                raise SimulatorBootError(f"The disabled simulator {role} role cannot carry a provider pin")

        raw = canonical_json({
            "version": _VERSION,
            "world": self.world.settings(),
            "configuration_sha256": configuration,
            "providers": providers,
        })
        if len(raw) > MAX_SIMULATOR_BOOT_BYTES:
            raise SimulatorBootError("The simulator boot enrollment exceeds its byte limit")
        object.__setattr__(self, "configuration_sha256", configuration)
        object.__setattr__(self, "canonical_json", raw)

    @property
    def sha256(self) -> str:
        """SHA-256 of the full canonical enrollment record."""
        return sha256(self.canonical_json).hexdigest()


def enroll_simulator_boot(world: WorldPlan, pins: SimulatorProviderPins) -> SimulatorBootEnrollment:
    """Freeze a canonical record for an admitted simulator image build."""
    return SimulatorBootEnrollment(world, pins)


def decode_simulator_boot(raw: bytes) -> SimulatorBootEnrollment:
    """Verify the exact immutable record and recompute the service configuration digest."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_SIMULATOR_BOOT_BYTES:
        raise SimulatorBootError("Simulator boot enrollment requires bounded nonempty bytes")
    try:
        data = decode_json_object(raw)
    except ConfigurationError as exc:
        raise SimulatorBootError("Simulator boot enrollment must be strict JSON") from exc
    if data.keys() != _FIELDS or type(data["version"]) is not int or data["version"] != _VERSION:
        raise SimulatorBootError("Unknown simulator boot enrollment version or fields")
    providers = data["providers"]
    if type(providers) is not dict or providers.keys() - _PROVIDERS or not all(map(_valid_digest, providers.values())):
        raise SimulatorBootError("Simulator boot enrollment contains invalid provider roles or SHA-256 pins")
    if not _valid_digest(data["configuration_sha256"]):
        raise SimulatorBootError("Simulator boot enrollment requires a lowercase configuration SHA-256 digest")
    try:
        world = validate_world(data["world"])
    except ConfigurationError as exc:
        raise SimulatorBootError("Simulator boot enrollment contains an invalid world") from exc
    pins = SimulatorProviderPins(dns_sha256=providers.get("dns"), http_sha256=providers.get("http"))
    enrollment = enroll_simulator_boot(world, pins)
    if enrollment.configuration_sha256 != data["configuration_sha256"]:
        raise SimulatorBootError("Simulator boot configuration digest differs from the compiled world")
    if enrollment.canonical_json != raw:
        raise SimulatorBootError("Simulator boot enrollment must match the exact canonical bytes")
    return enrollment
