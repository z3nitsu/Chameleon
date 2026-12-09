# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare the fixed zero-NIC simulator probe boot definition and console."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import PurePosixPath
import re

from . import boot_artifacts
from .boot_artifacts import BootArtifactsPolicy, BootArtifactsReceipt, inspect_boot_artifacts
from .console_capture import ConsoleCaptureError, LogIdentity
from .probe_profile import SIMULATOR_PROBE_KERNEL_COMMAND_LINE, validate_simulator_probe_from_baseline
from .simulator_boot import SimulatorBootEnrollment, SimulatorImageReceipt
from .smoke_definition import _PreparedProbeDefinition, _direct_boot_xml, _reserve_smoke_console
from .virtualization import LabBinding, PreflightError, _MAX_XML_BYTES


class SimulatorProbeDefinitionError(PreflightError):
    """The simulator probe definition or private console could not be prepared."""


@dataclass(frozen=True, slots=True)
class PreparedSimulatorProbeDefinition(_PreparedProbeDefinition):
    image: SimulatorImageReceipt


def simulator_probe_console_path(boot_policy: BootArtifactsPolicy, run_id: str) -> str:
    """Derive the simulator's unique output file within the enrolled directory."""
    if not isinstance(boot_policy, BootArtifactsPolicy):
        raise SimulatorProbeDefinitionError("Simulator probe requires an enrolled boot artifact policy")
    if not isinstance(run_id, str) or not re.fullmatch(r"[0-9a-f]{32}", run_id):
        raise SimulatorProbeDefinitionError("Simulator probe console requires a canonical run ID")
    path = f"{boot_policy.directory}/simulator-{run_id}.log"
    if not boot_artifacts._canonical_path(path) or path in (boot_policy.kernel.path, boot_policy.initrd.path):
        raise SimulatorProbeDefinitionError("The derived simulator console conflicts with the enrolled boot artifacts")
    return path


def _require_image_enrollment(
    boot_policy: BootArtifactsPolicy, simulator_boot: SimulatorBootEnrollment, image: SimulatorImageReceipt,
    observed_boot: BootArtifactsReceipt | None = None,
) -> None:
    if (
        type(boot_policy) is not BootArtifactsPolicy or type(simulator_boot) is not SimulatorBootEnrollment
        or type(image) is not SimulatorImageReceipt
    ):
        raise SimulatorProbeDefinitionError("Simulator probe requires its reviewed image and boot enrollment")
    if image.peer_enrollment_sha256 is not None:
        raise SimulatorProbeDefinitionError("The zero-NIC simulator probe requires its loopback-only image receipt")
    if image.enrollment_sha256 != simulator_boot.sha256 or image.archive_sha256 != boot_policy.initrd.sha256:
        raise SimulatorProbeDefinitionError("The simulator image receipt differs from the boot enrollment or initrd pin")
    if observed_boot is not None and (
        observed_boot.initrd.sha256 != image.archive_sha256 or observed_boot.initrd.file_bytes != image.archive_bytes
    ):
        raise SimulatorProbeDefinitionError("The inspected initrd differs from the simulator image receipt")


def verify_defined_simulator_probe_xml(
    binding: LabBinding, *, baseline_xml: bytes, snapshot_xml: bytes, boot_policy: BootArtifactsPolicy,
    run_id: str, observed_xml: bytes,
) -> str:
    """Return the raw digest of provider XML after validating the simulator profile."""
    if not isinstance(binding, LabBinding):
        raise SimulatorProbeDefinitionError("Simulator probe verification requires an enrolled lab binding")
    if type(observed_xml) is not bytes or not 0 < len(observed_xml) <= _MAX_XML_BYTES:
        raise SimulatorProbeDefinitionError("Observed simulator probe XML must be bounded nonempty bytes")
    output = simulator_probe_console_path(boot_policy, run_id)
    digest = sha256(observed_xml).hexdigest()
    try:
        validate_simulator_probe_from_baseline(
            binding, baseline_xml=baseline_xml, snapshot_xml=snapshot_xml, inactive_xml=observed_xml,
            inactive_sha256=digest, kernel_path=boot_policy.kernel.path, initrd_path=boot_policy.initrd.path,
            output_path=output,
        )
    except PreflightError as exc:
        raise SimulatorProbeDefinitionError(str(exc)) from exc
    return digest


def build_simulator_probe_definition(
    binding: LabBinding, *, baseline_xml: bytes, snapshot_xml: bytes, boot_policy: BootArtifactsPolicy, run_id: str,
) -> bytes:
    """Build and verify the fixed boot definition without contacting libvirt."""
    if not isinstance(binding, LabBinding):
        raise SimulatorProbeDefinitionError("Simulator probe definition requires an enrolled lab binding")
    output = simulator_probe_console_path(boot_policy, run_id)
    try:
        submitted = _direct_boot_xml(binding, baseline_xml, boot_policy, output, SIMULATOR_PROBE_KERNEL_COMMAND_LINE)
    except PreflightError as exc:
        raise SimulatorProbeDefinitionError(str(exc)) from exc
    verify_defined_simulator_probe_xml(
        binding, baseline_xml=baseline_xml, snapshot_xml=snapshot_xml,
        boot_policy=boot_policy, run_id=run_id, observed_xml=submitted,
    )
    return submitted


def prepare_simulator_probe_definition(
    binding: LabBinding, *, baseline_xml: bytes, snapshot_xml: bytes, boot_policy: BootArtifactsPolicy, run_id: str,
    simulator_boot: SimulatorBootEnrollment, image: SimulatorImageReceipt,
) -> PreparedSimulatorProbeDefinition:
    """Verify boot bytes and reserve a fresh console under the caller's exclusive lab lease."""
    _require_image_enrollment(boot_policy, simulator_boot, image)
    submitted = build_simulator_probe_definition(
        binding, baseline_xml=baseline_xml, snapshot_xml=snapshot_xml, boot_policy=boot_policy, run_id=run_id,
    )
    output = simulator_probe_console_path(boot_policy, run_id)
    try:
        boot = inspect_boot_artifacts(boot_policy)
    except (OSError, PreflightError) as exc:
        raise SimulatorProbeDefinitionError("The simulator probe boot files could not be verified") from exc
    _require_image_enrollment(boot_policy, simulator_boot, image, boot)
    try:
        directory = LogIdentity(boot.directory_filesystem_device, boot.directory_inode)
        identity = _reserve_smoke_console(boot_policy, PurePosixPath(output), directory)
    except (OSError, PreflightError, ConsoleCaptureError) as exc:
        raise SimulatorProbeDefinitionError("The simulator probe console could not be enrolled") from exc
    return PreparedSimulatorProbeDefinition(run_id, output, identity, boot, submitted, sha256(submitted).hexdigest(), image)
