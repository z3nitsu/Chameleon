# SPDX-License-Identifier: GPL-3.0-or-later
"""Immutable analysis-side enrollment for the paired network fixture."""

import json
import re
from dataclasses import asdict, dataclass, field
from hashlib import sha256
from typing import Literal

from .boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from .config import ConfigurationError, decode_json_object
from .simulator_link import SimulatorLinkPolicy, _MAC_ADDRESS


MAX_ANALYSIS_PEER_BYTES = 2048
MAX_SIMULATOR_NEIGHBOR_BYTES = MAX_ANALYSIS_PEER_BYTES
DNS_QDISC_SIMULATOR_NEIGHBOR_FILE = "dns-qdisc-simulator-neighbor.v1.json"
NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE = "network-smoke-simulator-neighbor.v1.json"
NETWORK_SMOKE_FIXTURE_SHA256 = "123c5139036b523dd4801eebf775ccafd42703a6519178bae40b5a9f4283091c"
NETWORK_SMOKE_FILES_FIXTURE_SHA256 = "c60e310bb9ba417181d3cdfd2b7ff9a3c613046f7c84767d5a84ee588522f6ac"
NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256 = "487b0e477c0972534c44755b7fccc59ae42594c8c585b7f958c99a5214bf1666"
# Previously enrolled images use the same receipt format and retain their original identity.
PREVIOUS_MEASUREMENT_FIXTURE_SHA256 = "d24db2fce2d2de9c6702eac7a9524b9379402672b4b2393e2d59a619711b89d8"
NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256 = "2ad6c010387c272fc72bc50ca7f9a0418a3222957d3db6de43c77593421214ed"
NETWORK_SMOKE_FIXTURE_DIGESTS = frozenset({NETWORK_SMOKE_FIXTURE_SHA256, NETWORK_SMOKE_FILES_FIXTURE_SHA256})
PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS = frozenset({
    NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256, PREVIOUS_MEASUREMENT_FIXTURE_SHA256, NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256,
})
PAIRED_NETWORK_SMOKE_FIXTURE_DIGESTS = NETWORK_SMOKE_FIXTURE_DIGESTS | PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS
_SHA256 = re.compile(r"[0-9a-f]{64}")
_FIELDS = {"version", "analysis_mac", "link_policy_sha256"}
_NEIGHBOR_FIELDS = {"version", "simulator_mac", "link_policy_sha256"}
_NEIGHBOR_DIGEST_FIELDS = ("dns_qdisc_simulator_neighbor_sha256", "simulator_neighbor_sha256")
_IMAGE_FIELDS = {
    "mode", "kernel_command_line", "busybox_sha256", "fixture_sha256", "init_sha256",
    "supervisor_sha256", "runtime_manifest_sha256", "runtime_files", "runtime_bytes",
    "archive_sha256", "archive_bytes", "peer_enrollment_sha256",
}


def _require_paired_measurement_capture(fixture_sha256: str, *, capture_dns: bool, capture_tcp: bool) -> None:
    if fixture_sha256 in PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS and (not capture_dns or capture_tcp):
        raise ConfigurationError("Paired DNS measurement requires --capture-dns without --capture-tcp.")


@dataclass(frozen=True, slots=True)
class NetworkSmokeBuildReceipt:
    """Pinned offline analysis image inputs available to host enrollment."""

    mode: Literal["zero-nic", "paired"]
    kernel_command_line: str
    busybox_sha256: str
    fixture_sha256: str
    init_sha256: str
    supervisor_sha256: str
    runtime_manifest_sha256: str
    runtime_files: int
    runtime_bytes: int
    archive_sha256: str
    archive_bytes: int
    peer_enrollment_sha256: str | None
    dns_qdisc_simulator_neighbor_sha256: str | None = None
    simulator_neighbor_sha256: str | None = None

    def __post_init__(self) -> None:
        if self.mode not in ("zero-nic", "paired") or (self.mode == "paired") != (self.peer_enrollment_sha256 is not None):
            raise ValueError("The analysis image mode differs from its peer enrollment")
        if type(self.kernel_command_line) is not str or not re.fullmatch(r"[ -~]{1,4096}", self.kernel_command_line):
            raise ValueError("The analysis image requires a bounded kernel command line")
        digests = (
            self.busybox_sha256, self.fixture_sha256, self.init_sha256, self.supervisor_sha256,
            self.runtime_manifest_sha256, self.archive_sha256,
        )
        if self.peer_enrollment_sha256 is not None:
            digests += (self.peer_enrollment_sha256,)
        neighbor = self.dns_qdisc_simulator_neighbor_sha256
        if neighbor is not None and (
            self.mode != "paired" or self.fixture_sha256 != NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256
            or type(neighbor) is not str or not _SHA256.fullmatch(neighbor)
        ):
            raise ValueError("A simulator neighbor digest requires a paired DNS qdisc image and a lowercase SHA-256 pin")
        if self.simulator_neighbor_sha256 is not None and (
            self.mode != "paired" or self.fixture_sha256 != NETWORK_SMOKE_FILES_FIXTURE_SHA256
            or type(self.simulator_neighbor_sha256) is not str or not _SHA256.fullmatch(self.simulator_neighbor_sha256)
        ):
            raise ValueError("The network smoke simulator neighbor requires a paired v2 image and a lowercase SHA-256 pin")
        fixture_digests = PAIRED_NETWORK_SMOKE_FIXTURE_DIGESTS if self.mode == "paired" else NETWORK_SMOKE_FIXTURE_DIGESTS
        if any(type(value) is not str or not _SHA256.fullmatch(value) for value in digests) or (
            self.fixture_sha256 not in fixture_digests
        ):
            raise ValueError("The analysis image requires reviewed fixture and artifact digests")
        if (
            type(self.runtime_files) is not int or not 0 < self.runtime_files <= 4096
            or type(self.runtime_bytes) is not int or not 0 < self.runtime_bytes <= MAX_BOOT_ARTIFACT_BYTES
            or type(self.archive_bytes) is not int or not 0 < self.archive_bytes < MAX_BOOT_ARTIFACT_BYTES
        ):
            raise ValueError("The analysis image extents exceed the reviewed profile")

    def to_dict(self) -> dict[str, object]:
        """Keep the original receipt fields when no simulator neighbor was enrolled."""
        result = asdict(self)
        for name in _NEIGHBOR_DIGEST_FIELDS:
            if result[name] is None:
                del result[name]
        return result


def decode_network_smoke_image_receipt(raw: bytes) -> NetworkSmokeBuildReceipt:
    """Load the offline builder's bounded, closed receipt schema."""
    if type(raw) is not bytes or not 0 < len(raw) <= 8192:
        raise ValueError("The analysis image receipt requires bounded bytes")
    try:
        data = decode_json_object(raw)
    except ConfigurationError as exc:
        raise ValueError("The analysis image receipt must be strict JSON") from exc
    optional = data.keys() - _IMAGE_FIELDS
    if not _IMAGE_FIELDS <= data.keys() or len(optional) > 1 or not optional.issubset(_NEIGHBOR_DIGEST_FIELDS):
        raise ValueError("Unknown analysis image receipt fields")
    if any(data[name] is None for name in optional):
        raise ValueError("An explicit simulator neighbor digest must be a nonnull SHA-256 pin")
    return NetworkSmokeBuildReceipt(**data)


def _valid_link_peer(mac: object, link: object) -> bool:
    return (
        type(mac) is str and _MAC_ADDRESS.fullmatch(mac) is not None and int(mac[:2], 16) & 3 == 2
        and type(link) is str and _SHA256.fullmatch(link) is not None
    )


@dataclass(frozen=True, slots=True)
class AnalysisPeerEnrollment:
    """Bind the reviewed analysis MAC to the exact paired link assignment."""

    analysis_mac: str
    link_policy_sha256: str
    canonical_json: bytes = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not _valid_link_peer(self.analysis_mac, self.link_policy_sha256):
            raise ValueError("Analysis peer enrollment requires a locally administered unicast MAC and link digest")
        record = {
            "version": 1, "analysis_mac": self.analysis_mac, "link_policy_sha256": self.link_policy_sha256,
        }
        object.__setattr__(self, "canonical_json", json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii"))

    @property
    def sha256(self) -> str:
        return sha256(self.canonical_json).hexdigest()


def enroll_analysis_peer(policy: SimulatorLinkPolicy) -> AnalysisPeerEnrollment:
    """Enroll the analysis endpoint from an operator-reviewed pair."""
    if type(policy) is not SimulatorLinkPolicy:
        raise ValueError("Analysis peer enrollment requires a typed simulator link policy")
    return AnalysisPeerEnrollment(policy.analysis.mac_address, policy.sha256)


def decode_analysis_peer(raw: bytes) -> AnalysisPeerEnrollment:
    """Validate the closed schema and canonical bytes of the paired sidecar."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_ANALYSIS_PEER_BYTES:
        raise ValueError("Analysis peer enrollment requires bounded bytes")
    try:
        data = decode_json_object(raw)
    except ConfigurationError as exc:
        raise ValueError("Analysis peer enrollment must be strict JSON") from exc
    if data.keys() != _FIELDS or type(data["version"]) is not int or data["version"] != 1:
        raise ValueError("Unknown analysis peer enrollment version or fields")
    peer = AnalysisPeerEnrollment(data["analysis_mac"], data["link_policy_sha256"])
    if peer.canonical_json != raw:
        raise ValueError("Analysis peer enrollment requires the exact canonical bytes")
    return peer


@dataclass(frozen=True, slots=True)
class SimulatorNeighborEnrollment:
    """Pin the simulator Ethernet neighbor independently of its world and boot image."""

    simulator_mac: str
    link_policy_sha256: str
    canonical_json: bytes = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if not _valid_link_peer(self.simulator_mac, self.link_policy_sha256):
            raise ValueError("Simulator neighbor enrollment requires a locally administered unicast MAC and link digest")
        record = {"version": 1, "simulator_mac": self.simulator_mac, "link_policy_sha256": self.link_policy_sha256}
        object.__setattr__(self, "canonical_json", json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii"))

    @property
    def sha256(self) -> str:
        return sha256(self.canonical_json).hexdigest()


def decode_simulator_neighbor(raw: bytes) -> SimulatorNeighborEnrollment:
    """Read the bounded canonical sidecar with only neighbor and link identity."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_SIMULATOR_NEIGHBOR_BYTES:
        raise ValueError("Simulator neighbor enrollment requires bounded bytes")
    try:
        data = decode_json_object(raw)
    except ConfigurationError as exc:
        raise ValueError("Simulator neighbor enrollment must be strict JSON") from exc
    if data.keys() != _NEIGHBOR_FIELDS or type(data["version"]) is not int or data["version"] != 1:
        raise ValueError("Unknown simulator neighbor enrollment version or fields")
    neighbor = SimulatorNeighborEnrollment(data["simulator_mac"], data["link_policy_sha256"])
    if neighbor.canonical_json != raw:
        raise ValueError("Simulator neighbor enrollment requires the exact canonical bytes")
    return neighbor
