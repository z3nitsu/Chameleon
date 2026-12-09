# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the enrolled paired simulator XML and prepare its private console."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import PurePosixPath
from xml.etree import ElementTree as ET

from .boot_artifacts import BootArtifactReceipt, BootArtifactsPolicy, BootArtifactsReceipt, inspect_boot_artifacts
from .console_capture import ConsoleCaptureError, LogIdentity
from .probe_profile import SIMULATOR_PAIRED_KERNEL_COMMAND_LINE, _check_paths_and_active_id, _validate_from_baseline
from .simulator_boot import SimulatorBootEnrollment, SimulatorImageReceipt, _valid_digest
from .simulator_link import LinkEndpointProjection, LinkRole, LinkView, SimulatorLinkPolicy, _inspect_endpoint, render_interface_xml
from .simulator_peer_enrollment import SimulatorPeerEnrollment, enroll_simulator_peer
from .simulator_probe_definition import simulator_probe_console_path
from .smoke_definition import _PreparedProbeDefinition, _direct_boot_xml, _reserve_smoke_console
from .virtualization import LabBinding, PreflightError, _MAX_XML_BYTES, _element, _parse_pinned_xml, _parse_xml


class PairedSimulatorDefinitionError(PreflightError):
    """The simulator definition does not match its enrolled paired profile."""


@dataclass(frozen=True, slots=True)
class PairedSimulatorDefinitionFacts:
    """Run console and full XML digests with only the enrolled NIC projected out."""

    output_path: str
    inactive: LinkEndpointProjection
    active: LinkEndpointProjection | None


@dataclass(frozen=True, slots=True)
class PreparedPairedSimulatorDefinition(_PreparedProbeDefinition):
    """Locally verified boot files, prepared XML, and the enrolled console."""

    image: SimulatorImageReceipt


def _enrolled_output(
    binding: LabBinding, boot_policy: BootArtifactsPolicy, run_id: str, link_policy: SimulatorLinkPolicy,
    simulator_boot: SimulatorBootEnrollment, peer_enrollment: SimulatorPeerEnrollment, image: SimulatorImageReceipt,
) -> str:
    if (
        type(binding) is not LabBinding or type(boot_policy) is not BootArtifactsPolicy
        or type(link_policy) is not SimulatorLinkPolicy or type(simulator_boot) is not SimulatorBootEnrollment
        or type(peer_enrollment) is not SimulatorPeerEnrollment or type(image) is not SimulatorImageReceipt
    ):
        raise PairedSimulatorDefinitionError("The paired simulator requires typed domain, link, boot, peer and image enrollment")
    if binding.domain_uuid != link_policy.simulator.domain_uuid:
        raise PairedSimulatorDefinitionError("The bound domain UUID differs from the enrolled simulator role")
    if peer_enrollment != enroll_simulator_peer(simulator_boot, link_policy):
        raise PairedSimulatorDefinitionError("The simulator peer record differs from the enrolled link or boot record")
    if (
        image.enrollment_sha256 != simulator_boot.sha256 or image.peer_enrollment_sha256 != peer_enrollment.sha256
        or image.archive_sha256 != boot_policy.initrd.sha256
    ):
        raise PairedSimulatorDefinitionError("The paired image receipt differs from the enrolled boot, peer or initrd pin")
    try:
        return simulator_probe_console_path(boot_policy, run_id)
    except PreflightError as exc:
        raise PairedSimulatorDefinitionError(str(exc)) from exc


def _require_paired_archive(image: SimulatorImageReceipt, boot: BootArtifactsReceipt) -> None:
    if type(image) is not SimulatorImageReceipt or type(boot) is not BootArtifactsReceipt or (
        type(boot.initrd) is not BootArtifactReceipt
    ):
        raise PairedSimulatorDefinitionError("Paired archive verification requires typed image and initrd receipts")
    if boot.initrd.sha256 != image.archive_sha256 or boot.initrd.file_bytes != image.archive_bytes:
        raise PairedSimulatorDefinitionError("The inspected initrd differs from the paired simulator image receipt")


def _validate_xml(
    binding: LabBinding, baseline_xml: bytes, snapshot_xml: bytes, paths: tuple[str, str, str],
    link_policy: SimulatorLinkPolicy, inactive_xml: bytes, inactive_sha256: str,
    active_xml: bytes | None, active_id: int | None,
) -> PairedSimulatorDefinitionFacts:
    if type(inactive_xml) is not bytes or not 0 < len(inactive_xml) <= _MAX_XML_BYTES or not _valid_digest(inactive_sha256):
        raise PairedSimulatorDefinitionError("The full inactive simulator XML requires bounded bytes and a canonical digest")
    try:
        _check_paths_and_active_id(binding, paths, active_xml, active_id)
        primary = _parse_pinned_xml(inactive_xml, inactive_sha256, "inactive paired simulator domain")
        endpoint = link_policy.simulator
        inactive = _inspect_endpoint(inactive_xml, endpoint, LinkView.INACTIVE, None)
        port = _element(primary, f"devices/controller[@type='pci'][@index='{endpoint.pci_bus}']/target")
        if port.get("hotplug") != "off":
            raise PairedSimulatorDefinitionError("The enrolled simulator PCIe root port must explicitly disable hotplug")
        active = None if active_xml is None else _inspect_endpoint(active_xml, endpoint, LinkView.ACTIVE, active_id)
        projected_inactive = inactive.domain_without_interface
        projected_active = None if active is None else active.domain_without_interface
        _validate_from_baseline(
            binding, baseline_xml, snapshot_xml, projected_inactive, sha256(projected_inactive).hexdigest(),
            paths, projected_active, active_id, command_line=SIMULATOR_PAIRED_KERNEL_COMMAND_LINE,
        )
    except PairedSimulatorDefinitionError:
        raise
    except PreflightError as exc:
        raise PairedSimulatorDefinitionError(str(exc)) from exc
    return PairedSimulatorDefinitionFacts(paths[2], inactive, active)


def build_paired_simulator_definition(
    binding: LabBinding, *, baseline_xml: bytes, snapshot_xml: bytes, boot_policy: BootArtifactsPolicy, run_id: str,
    link_policy: SimulatorLinkPolicy, simulator_boot: SimulatorBootEnrollment, peer_enrollment: SimulatorPeerEnrollment,
    image: SimulatorImageReceipt,
) -> bytes:
    """Add the fixed paired boot, output console and enrolled simulator NIC to the pinned blank definition."""
    output = _enrolled_output(binding, boot_policy, run_id, link_policy, simulator_boot, peer_enrollment, image)
    try:
        boot_xml = _direct_boot_xml(binding, baseline_xml, boot_policy, output, SIMULATOR_PAIRED_KERNEL_COMMAND_LINE)
        domain = _parse_xml(boot_xml, "paired simulator template")
        _element(domain, "devices").append(ET.fromstring(render_interface_xml(link_policy, LinkRole.SIMULATOR)))
        submitted = ET.tostring(domain, encoding="utf-8")
    except PreflightError as exc:
        raise PairedSimulatorDefinitionError(str(exc)) from exc
    _validate_xml(
        binding, baseline_xml, snapshot_xml, (boot_policy.kernel.path, boot_policy.initrd.path, output),
        link_policy, submitted, sha256(submitted).hexdigest(), None, None,
    )
    return submitted


def validate_paired_simulator_definition(
    binding: LabBinding, *, baseline_xml: bytes, snapshot_xml: bytes, boot_policy: BootArtifactsPolicy, run_id: str,
    link_policy: SimulatorLinkPolicy, simulator_boot: SimulatorBootEnrollment, peer_enrollment: SimulatorPeerEnrollment,
    image: SimulatorImageReceipt, inactive_xml: bytes, inactive_sha256: str, active_xml: bytes | None = None,
    active_id: int | None = None,
) -> PairedSimulatorDefinitionFacts:
    """Check complete pinned inactive XML and any matching active provider view.

    The caller supplies the enrolled image receipt, raw inactive XML digest and
    independently observed active ID. Boot bytes, provider runtime, interface
    attachment and traffic containment require independent checks.
    """
    output = _enrolled_output(binding, boot_policy, run_id, link_policy, simulator_boot, peer_enrollment, image)
    return _validate_xml(
        binding, baseline_xml, snapshot_xml, (boot_policy.kernel.path, boot_policy.initrd.path, output),
        link_policy, inactive_xml, inactive_sha256, active_xml, active_id,
    )


def prepare_paired_simulator_definition(
    binding: LabBinding, *, baseline_xml: bytes, snapshot_xml: bytes, boot_policy: BootArtifactsPolicy, run_id: str,
    link_policy: SimulatorLinkPolicy, simulator_boot: SimulatorBootEnrollment, peer_enrollment: SimulatorPeerEnrollment,
    image: SimulatorImageReceipt,
) -> PreparedPairedSimulatorDefinition:
    """Verify pinned boot files and reserve a fresh console under the caller's lab lease.

    The caller holds the exclusive lease and records the returned file identity
    before submitting the definition to the provider.
    """
    submitted = build_paired_simulator_definition(
        binding, baseline_xml=baseline_xml, snapshot_xml=snapshot_xml, boot_policy=boot_policy, run_id=run_id,
        link_policy=link_policy, simulator_boot=simulator_boot, peer_enrollment=peer_enrollment, image=image,
    )
    output = simulator_probe_console_path(boot_policy, run_id)
    try:
        boot = inspect_boot_artifacts(boot_policy)
    except (OSError, PreflightError) as exc:
        raise PairedSimulatorDefinitionError("The paired simulator boot files could not be verified") from exc
    _require_paired_archive(image, boot)
    try:
        directory = LogIdentity(boot.directory_filesystem_device, boot.directory_inode)
        identity = _reserve_smoke_console(boot_policy, PurePosixPath(output), directory)
    except (OSError, PreflightError, ConsoleCaptureError) as exc:
        raise PairedSimulatorDefinitionError("The paired simulator console could not be enrolled") from exc
    return PreparedPairedSimulatorDefinition(run_id, output, identity, boot, submitted, sha256(submitted).hexdigest(), image)
