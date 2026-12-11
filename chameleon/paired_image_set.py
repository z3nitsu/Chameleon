# SPDX-License-Identifier: GPL-3.0-or-later
"""Canonical manifest for a reviewed pair of offline boot images."""

from dataclasses import asdict, dataclass
from hashlib import sha256

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import EvidenceError, _SHA256, _fields, canonical_json
from .network_smoke_enrollment import (
    NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS,
    AnalysisPeerEnrollment, NetworkSmokeBuildReceipt, decode_network_smoke_image_receipt, enroll_analysis_peer,
)
from .paired_network_smoke_evidence import require_paired_dns_neighbor_mode
from .probe_profile import NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE
from .simulation import compile_simulation
from .simulator_boot import SimulatorBootEnrollment, SimulatorBootError, SimulatorImageReceipt, decode_simulator_boot
from .simulator_link import LinkBridge, LinkEndpoint, SimulatorLinkError, SimulatorLinkPolicy
from .simulator_peer_enrollment import SimulatorPeerEnrollment, enroll_simulator_peer
from .worlds import validate_connected_world_plan


MAX_PAIRED_IMAGE_LINK_BYTES = 8192
MAX_PAIRED_IMAGE_SET_BYTES = 32 * 1024
_SCOPE = "paired-network-smoke-images"
_MANIFEST_FIELDS = {"version", "scope", "link", "link_sha256", "simulator_boot", "analysis_image", "simulator_image"}
_ENDPOINT_FIELDS = {"domain_uuid", "tap_name", "mac_address", "pci_bus"}


class PairedImageSetError(ConfigurationError):
    """The selected offline image set differs from its reviewed contract."""


def _link_from_mapping(value: object) -> SimulatorLinkPolicy:
    link = _fields(value, "paired image link", {"analysis", "simulator", "bridge"})
    return SimulatorLinkPolicy(
        analysis=LinkEndpoint(**_fields(link["analysis"], "paired analysis endpoint", _ENDPOINT_FIELDS)),
        simulator=LinkEndpoint(**_fields(link["simulator"], "paired simulator endpoint", _ENDPOINT_FIELDS)),
        bridge=LinkBridge(**_fields(link["bridge"], "paired bridge", {"name", "ifindex"})),
    )


def decode_paired_image_link(data: bytes) -> SimulatorLinkPolicy:
    """Parse one bounded, closed link object for the offline builders."""
    if type(data) is not bytes or not 0 < len(data) <= MAX_PAIRED_IMAGE_LINK_BYTES:
        raise PairedImageSetError("The paired image link requires bounded JSON bytes")
    try:
        return _link_from_mapping(decode_json_object(data))
    except (ConfigurationError, EvidenceError, SimulatorLinkError) as exc:
        raise PairedImageSetError("The paired image link does not match the supported topology") from exc


@dataclass(frozen=True, slots=True)
class PairedImageSet:
    """Exact paired image build inputs and reciprocal sidecar commitments."""

    link: SimulatorLinkPolicy
    simulator_boot: SimulatorBootEnrollment
    analysis_image: NetworkSmokeBuildReceipt
    simulator_image: SimulatorImageReceipt

    def __post_init__(self) -> None:
        if (
            type(self.link) is not SimulatorLinkPolicy or type(self.simulator_boot) is not SimulatorBootEnrollment
            or type(self.analysis_image) is not NetworkSmokeBuildReceipt or type(self.simulator_image) is not SimulatorImageReceipt
        ):
            raise PairedImageSetError("Paired images require the typed link, boot and both image receipts")
        try:
            world = validate_connected_world_plan(self.simulator_boot.world)
            boot = decode_simulator_boot(self.simulator_boot.canonical_json)
        except (ConfigurationError, SimulatorBootError) as exc:
            raise PairedImageSetError("Paired images require a canonical connected world") from exc
        if boot != self.simulator_boot:
            raise PairedImageSetError("The paired simulator boot differs from its canonical enrollment")
        analysis, simulator = self.analysis_image, self.simulator_image
        analysis_peer, simulator_peer = self.analysis_peer, self.simulator_peer
        if (
            analysis.mode != "paired" or analysis.kernel_command_line != NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE
            or analysis.peer_enrollment_sha256 != analysis_peer.sha256
            or simulator.enrollment_sha256 != self.simulator_boot.sha256
            or simulator.peer_enrollment_sha256 != simulator_peer.sha256
            or analysis.archive_sha256 == simulator.archive_sha256
        ):
            raise PairedImageSetError("The distinct paired image receipts must bind the exact original link and boot enrollment")
        if analysis.fixture_sha256 in PAIRED_DNS_MEASUREMENT_FIXTURE_DIGESTS and self.simulator_boot.pins.dns_sha256 is None:
            raise PairedImageSetError("Paired DNS measurement images require the enrolled simulated DNS provider")
        queue_peer = analysis_peer.sha256 if analysis.fixture_sha256 == NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256 else None
        if simulator.dns_qdisc_analysis_peer_sha256 != queue_peer:
            raise PairedImageSetError("The paired DNS queue images must bind the same analysis peer and profile")
        try:
            require_paired_dns_neighbor_mode(analysis, simulator, simulator_peer)
        except EvidenceError as exc:
            raise PairedImageSetError(str(exc)) from exc
        if simulator.netem_module_sha256 is not None and compile_simulation(world).netem is None:
            raise PairedImageSetError("A staged netem module requires an enrolled shaped simulator world")
        if simulator.runtime_files > 2**31 - 1 or simulator.runtime_bytes > 2**63 - 1:
            raise PairedImageSetError("The paired simulator runtime receipt exceeds its supported extent")

    @property
    def analysis_peer(self) -> AnalysisPeerEnrollment:
        return enroll_analysis_peer(self.link)

    @property
    def simulator_peer(self) -> SimulatorPeerEnrollment:
        return enroll_simulator_peer(self.simulator_boot, self.link)

    def encoded(self) -> bytes:
        """Return canonical version 1 manifest bytes, including one LF."""
        return canonical_json({
            "version": 1, "scope": _SCOPE, "link": asdict(self.link), "link_sha256": self.link.sha256,
            "simulator_boot": decode_json_object(self.simulator_boot.canonical_json),
            "analysis_image": self.analysis_image.to_dict(), "simulator_image": self.simulator_image.to_dict(),
        }) + b"\n"

    @property
    def sha256(self) -> str:
        return sha256(self.encoded()).hexdigest()


def decode_paired_image_set(raw: bytes, *, expected_sha256: str) -> PairedImageSet:
    """Verify an independent complete marker pin before decoding its roster."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_PAIRED_IMAGE_SET_BYTES:
        raise PairedImageSetError("The paired image manifest requires bounded JSON bytes")
    if type(expected_sha256) is not str or _SHA256.fullmatch(expected_sha256) is None:
        raise PairedImageSetError("The paired image manifest requires a lowercase SHA-256 pin")
    if sha256(raw).hexdigest() != expected_sha256:
        raise PairedImageSetError("The paired image manifest differs from its recorded SHA-256")
    try:
        data = _fields(decode_json_object(raw), "paired image manifest", _MANIFEST_FIELDS)
        if type(data["version"]) is not int or data["version"] != 1 or data["scope"] != _SCOPE:
            raise PairedImageSetError("The paired image manifest requires the exact version and scope")
        link = _link_from_mapping(data["link"])
        if data["link_sha256"] != link.sha256:
            raise PairedImageSetError("The paired image manifest differs from its link digest")
        boot = decode_simulator_boot(canonical_json(data["simulator_boot"]))
        analysis = decode_network_smoke_image_receipt(canonical_json(data["analysis_image"]))
        if type(data["simulator_image"]) is not dict:
            raise PairedImageSetError("The paired simulator image receipt must be an object")
        simulator = SimulatorImageReceipt(**data["simulator_image"])
        result = PairedImageSet(link, boot, analysis, simulator)
        if result.encoded() != raw:
            raise PairedImageSetError("The paired image manifest must be canonical JSON followed by LF")
        return result
    except PairedImageSetError:
        raise
    except (ValueError, TypeError, RecursionError) as exc:
        raise PairedImageSetError("The paired image manifest contains an invalid link, boot or image receipt") from exc
