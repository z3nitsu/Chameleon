# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify enrolled network-smoke boot definitions and prepare their private console."""

import re
from dataclasses import dataclass
from hashlib import sha256
from pathlib import PurePosixPath
from xml.etree import ElementTree as ET

from .boot_artifacts import (
    BootArtifactReceipt, BootArtifactsPolicy, BootArtifactsReceipt, _canonical_path, inspect_boot_artifacts,
)
from .console_capture import ConsoleCaptureError, LogIdentity
from .network_smoke_enrollment import (
    NETWORK_SMOKE_FIXTURE_DIGESTS, PAIRED_NETWORK_SMOKE_FIXTURE_DIGESTS, AnalysisPeerEnrollment,
    NetworkSmokeBuildReceipt, enroll_analysis_peer,
)
from .probe_profile import (
    NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE, NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE,
    _check_paths_and_active_id, _validate_from_baseline,
)
from .simulator_link import LinkEndpointProjection, LinkRole, LinkView, SimulatorLinkPolicy, _inspect_endpoint, render_interface_xml
from .smoke_definition import _PreparedProbeDefinition, _direct_boot_xml, _reserve_smoke_console
from .virtualization import LabBinding, PreflightError, _MAX_XML_BYTES, _element, _parse_xml


class NetworkSmokeDefinitionError(PreflightError):
    """The network-smoke definition or its private console could not be verified."""


@dataclass(frozen=True, slots=True)
class NetworkSmokeDefinitionFacts:
    """Raw definition digests and, for paired mode, exact analysis NIC projections."""

    output_path: str
    inactive_sha256: str
    active_sha256: str | None
    active_id: int | None
    inactive: LinkEndpointProjection | None
    active: LinkEndpointProjection | None


@dataclass(frozen=True, slots=True)
class PreparedNetworkSmokeDefinition(_PreparedProbeDefinition):
    """Locally verified boot files, prepared XML, and the reserved console."""

    image: NetworkSmokeBuildReceipt


def network_smoke_console_path(boot_policy: BootArtifactsPolicy, run_id: str) -> str:
    """Derive the run console from its exact enrolled directory and canonical ID."""
    if type(boot_policy) is not BootArtifactsPolicy:
        raise NetworkSmokeDefinitionError("Network smoke requires an enrolled boot artifact policy")
    if type(run_id) is not str or not re.fullmatch(r"[0-9a-f]{32}", run_id):
        raise NetworkSmokeDefinitionError("The network smoke console requires a canonical run ID")
    path = f"{boot_policy.directory}/network-{run_id}.log"
    if not _canonical_path(path) or path in {boot_policy.kernel.path, boot_policy.initrd.path}:
        raise NetworkSmokeDefinitionError("The network smoke console path conflicts with the boot artifact policy")
    return path


def _enrolled_profile(
    binding: LabBinding, boot_policy: BootArtifactsPolicy, run_id: str, image: NetworkSmokeBuildReceipt,
    link_policy: SimulatorLinkPolicy | None, peer_enrollment: AnalysisPeerEnrollment | None,
) -> tuple[str, str]:
    if type(binding) is not LabBinding or type(image) is not NetworkSmokeBuildReceipt:
        raise NetworkSmokeDefinitionError("Network smoke requires typed domain and image enrollment")
    output = network_smoke_console_path(boot_policy, run_id)
    fixture_digests = PAIRED_NETWORK_SMOKE_FIXTURE_DIGESTS if image.mode == "paired" else NETWORK_SMOKE_FIXTURE_DIGESTS
    if image.fixture_sha256 not in fixture_digests or image.archive_sha256 != boot_policy.initrd.sha256:
        raise NetworkSmokeDefinitionError("The network smoke image differs from the enrolled fixture or initrd pin")
    if image.mode == "zero-nic":
        if link_policy is not None or peer_enrollment is not None or image.peer_enrollment_sha256 is not None:
            raise NetworkSmokeDefinitionError("The zero-NIC network smoke image requires an unpaired enrollment")
        command_line = NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE
    elif image.mode == "paired":
        if type(link_policy) is not SimulatorLinkPolicy or type(peer_enrollment) is not AnalysisPeerEnrollment:
            raise NetworkSmokeDefinitionError("Paired network smoke requires typed link and analysis peer enrollment")
        if binding.domain_uuid != link_policy.analysis.domain_uuid:
            raise NetworkSmokeDefinitionError("The bound domain UUID differs from the enrolled analysis role")
        if peer_enrollment != enroll_analysis_peer(link_policy) or image.peer_enrollment_sha256 != peer_enrollment.sha256:
            raise NetworkSmokeDefinitionError("The paired image or peer record differs from the enrolled analysis link")
        command_line = NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE
    else:
        raise NetworkSmokeDefinitionError("The network smoke image mode is outside the reviewed boot profiles")
    if image.kernel_command_line != command_line:
        raise NetworkSmokeDefinitionError("The network smoke image differs from the reviewed boot command line")
    return output, command_line


def _raw_xml_digest(raw: bytes) -> str:
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_XML_BYTES:
        raise NetworkSmokeDefinitionError("Network smoke definition XML must be bounded nonempty bytes")
    return sha256(raw).hexdigest()


def _validate_xml(
    binding: LabBinding, baseline_xml: bytes, snapshot_xml: bytes, paths: tuple[str, str, str], command_line: str,
    link_policy: SimulatorLinkPolicy | None, inactive_xml: bytes, inactive_sha256: str,
    active_xml: bytes | None = None, active_id: int | None = None,
) -> NetworkSmokeDefinitionFacts:
    if type(inactive_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", inactive_sha256):
        raise NetworkSmokeDefinitionError("The full inactive network smoke XML requires a canonical digest")
    if _raw_xml_digest(inactive_xml) != inactive_sha256:
        raise NetworkSmokeDefinitionError("The inactive network smoke XML differs from the reviewed digest")
    active_sha256 = None if active_xml is None else _raw_xml_digest(active_xml)
    projected_inactive, projected_active = inactive_xml, active_xml
    projected_sha256 = inactive_sha256
    inactive = active = None
    try:
        if link_policy is not None:
            _check_paths_and_active_id(binding, paths, active_xml, active_id)
            endpoint = link_policy.analysis
            inactive = _inspect_endpoint(inactive_xml, endpoint, LinkView.INACTIVE, None)
            projected_inactive = inactive.domain_without_interface
            projected_sha256 = sha256(projected_inactive).hexdigest()
            primary = _parse_xml(projected_inactive, "projected inactive analysis domain")
            port = _element(primary, f"devices/controller[@type='pci'][@index='{endpoint.pci_bus}']/target")
            if port.get("hotplug") != "off":
                raise NetworkSmokeDefinitionError("The enrolled analysis PCIe root port must explicitly disable hotplug")
            if active_xml is not None:
                active = _inspect_endpoint(active_xml, endpoint, LinkView.ACTIVE, active_id)
                projected_active = active.domain_without_interface
        _validate_from_baseline(
            binding, baseline_xml, snapshot_xml, projected_inactive, projected_sha256,
            paths, projected_active, active_id, command_line=command_line,
        )
    except NetworkSmokeDefinitionError:
        raise
    except PreflightError as exc:
        raise NetworkSmokeDefinitionError(str(exc)) from exc
    return NetworkSmokeDefinitionFacts(paths[2], inactive_sha256, active_sha256, active_id, inactive, active)


def build_network_smoke_definition(
    binding: LabBinding, *, baseline_xml: bytes, snapshot_xml: bytes, boot_policy: BootArtifactsPolicy, run_id: str,
    image: NetworkSmokeBuildReceipt, link_policy: SimulatorLinkPolicy | None = None,
    peer_enrollment: AnalysisPeerEnrollment | None = None,
) -> bytes:
    """Build the enrolled analysis definition from its original blank baseline."""
    output, command_line = _enrolled_profile(binding, boot_policy, run_id, image, link_policy, peer_enrollment)
    try:
        submitted = _direct_boot_xml(binding, baseline_xml, boot_policy, output, command_line)
        if link_policy is not None:
            domain = _parse_xml(submitted, "paired analysis template")
            _element(domain, "devices").append(ET.fromstring(render_interface_xml(link_policy, LinkRole.ANALYSIS)))
            submitted = ET.tostring(domain, encoding="utf-8")
    except PreflightError as exc:
        raise NetworkSmokeDefinitionError(str(exc)) from exc
    _validate_xml(
        binding, baseline_xml, snapshot_xml, (boot_policy.kernel.path, boot_policy.initrd.path, output),
        command_line, link_policy, submitted, _raw_xml_digest(submitted),
    )
    return submitted


def validate_network_smoke_definition(
    binding: LabBinding, *, baseline_xml: bytes, snapshot_xml: bytes, boot_policy: BootArtifactsPolicy, run_id: str,
    image: NetworkSmokeBuildReceipt, inactive_xml: bytes, inactive_sha256: str, active_xml: bytes | None = None,
    active_id: int | None = None, link_policy: SimulatorLinkPolicy | None = None,
    peer_enrollment: AnalysisPeerEnrollment | None = None,
) -> NetworkSmokeDefinitionFacts:
    """Check raw inactive XML against its pin and any separately observed active view.

    The result scopes configuration only. The caller checks runtime and storage,
    attributes the console and any TAP attachment, and handles admission.
    """
    output, command_line = _enrolled_profile(binding, boot_policy, run_id, image, link_policy, peer_enrollment)
    return _validate_xml(
        binding, baseline_xml, snapshot_xml, (boot_policy.kernel.path, boot_policy.initrd.path, output),
        command_line, link_policy, inactive_xml, inactive_sha256, active_xml, active_id,
    )


def verify_defined_network_smoke_xml(
    binding: LabBinding, *, baseline_xml: bytes, snapshot_xml: bytes, boot_policy: BootArtifactsPolicy, run_id: str,
    image: NetworkSmokeBuildReceipt, observed_xml: bytes, link_policy: SimulatorLinkPolicy | None = None,
    peer_enrollment: AnalysisPeerEnrollment | None = None,
) -> str:
    """Validate provider-normalized inactive XML and return its raw digest for enrollment."""
    digest = _raw_xml_digest(observed_xml)
    return validate_network_smoke_definition(
        binding, baseline_xml=baseline_xml, snapshot_xml=snapshot_xml, boot_policy=boot_policy, run_id=run_id,
        image=image, inactive_xml=observed_xml, inactive_sha256=digest, link_policy=link_policy,
        peer_enrollment=peer_enrollment,
    ).inactive_sha256


def prepare_network_smoke_definition(
    binding: LabBinding, *, baseline_xml: bytes, snapshot_xml: bytes, boot_policy: BootArtifactsPolicy, run_id: str,
    image: NetworkSmokeBuildReceipt, link_policy: SimulatorLinkPolicy | None = None,
    peer_enrollment: AnalysisPeerEnrollment | None = None,
) -> PreparedNetworkSmokeDefinition:
    """Verify boot files and reserve the fresh console under the caller's lab lease."""
    submitted = build_network_smoke_definition(
        binding, baseline_xml=baseline_xml, snapshot_xml=snapshot_xml, boot_policy=boot_policy, run_id=run_id,
        image=image, link_policy=link_policy, peer_enrollment=peer_enrollment,
    )
    output = network_smoke_console_path(boot_policy, run_id)
    try:
        boot = inspect_boot_artifacts(boot_policy)
    except (OSError, PreflightError) as exc:
        raise NetworkSmokeDefinitionError("The network smoke boot files could not be verified") from exc
    if (
        type(boot) is not BootArtifactsReceipt or type(boot.initrd) is not BootArtifactReceipt
        or boot.initrd.sha256 != image.archive_sha256 or boot.initrd.file_bytes != image.archive_bytes
    ):
        raise NetworkSmokeDefinitionError("The inspected initrd differs from the network smoke image receipt")
    try:
        directory = LogIdentity(boot.directory_filesystem_device, boot.directory_inode)
        identity = _reserve_smoke_console(boot_policy, PurePosixPath(output), directory)
    except (OSError, PreflightError, ConsoleCaptureError) as exc:
        raise NetworkSmokeDefinitionError("The network smoke console could not be enrolled") from exc
    return PreparedNetworkSmokeDefinition(run_id, output, identity, boot, submitted, sha256(submitted).hexdigest(), image)
