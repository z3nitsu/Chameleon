# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare the fixed Blackout smoke definition and its private console."""

from __future__ import annotations

import os
import re
import stat
from contextlib import ExitStack
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import PurePosixPath
from xml.etree import ElementTree as ET

from . import boot_artifacts, console_capture
from .boot_artifacts import BootArtifactsPolicy, BootArtifactsReceipt, inspect_boot_artifacts
from .console_capture import CaptureEnd, ConsoleCaptureError, ConsoleCaptureResult, LogIdentity, MAX_CONSOLE_BYTES
from .probe_profile import PROBE_KERNEL_COMMAND_LINE, validate_probe_from_baseline
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES
from .virtualization import LabBinding, PreflightError, _MAX_XML_BYTES, _element, _parse_pinned_xml


class SmokeDefinitionError(PreflightError):
    """The bound smoke definition or console could not be safely prepared or inspected."""


@dataclass(frozen=True, slots=True)
class _PreparedProbeDefinition:
    run_id: str
    output_path: str
    output_identity: LogIdentity
    boot: BootArtifactsReceipt
    submitted_xml: bytes
    submitted_sha256: str


@dataclass(frozen=True, slots=True)
class PreparedSmokeDefinition(_PreparedProbeDefinition):
    """Prepared XML and console identity for one Blackout smoke run."""


def smoke_console_path(boot_policy: BootArtifactsPolicy, run_id: str) -> str:
    """Derive the only output path for the controller's durable run identifier."""
    if not isinstance(boot_policy, BootArtifactsPolicy):
        raise SmokeDefinitionError("Smoke preparation requires an enrolled boot artifact policy")
    if not isinstance(run_id, str) or not re.fullmatch(r"[0-9a-f]{32}", run_id):
        raise SmokeDefinitionError("The smoke console requires a canonical controller run ID")
    path = f"{boot_policy.directory}/smoke-{run_id}.log"
    if not boot_artifacts._canonical_path(path) or path in {boot_policy.kernel.path, boot_policy.initrd.path}:
        raise SmokeDefinitionError("The derived smoke console is outside its enrolled directory or conflicts with a boot artifact")
    return path


def verify_defined_smoke_xml(
    binding: LabBinding, *, baseline_xml: bytes, snapshot_xml: bytes, boot_policy: BootArtifactsPolicy,
    run_id: str, observed_xml: bytes,
) -> str:
    """Review the observed inactive XML and return its exact provider digest.

    The probe verifier permits the reviewed generated serial model and matching
    console alias. Formatting and the placement of those projected additions may
    change on a provider round trip. The remaining definition must still match
    the pinned blank baseline. The caller persists the returned digest before
    admission and verifies the provider state independently.
    """
    output = smoke_console_path(boot_policy, run_id)
    if not isinstance(binding, LabBinding):
        raise SmokeDefinitionError("Smoke definition verification requires a reviewed lab binding")
    if not isinstance(observed_xml, bytes) or not 0 < len(observed_xml) <= _MAX_XML_BYTES:
        raise SmokeDefinitionError("Observed smoke XML must be bounded nonempty bytes")
    digest = sha256(observed_xml).hexdigest()
    try:
        validate_probe_from_baseline(
            binding, baseline_xml=baseline_xml, snapshot_xml=snapshot_xml,
            inactive_xml=observed_xml, inactive_sha256=digest, kernel_path=boot_policy.kernel.path,
            initrd_path=boot_policy.initrd.path, output_path=output,
        )
    except PreflightError as exc:
        raise SmokeDefinitionError(str(exc)) from exc
    return digest


def build_smoke_definition(
    binding: LabBinding, *, baseline_xml: bytes, snapshot_xml: bytes, boot_policy: BootArtifactsPolicy, run_id: str,
) -> bytes:
    """Build one deterministic direct-boot definition from the pinned blank XML."""
    if not isinstance(binding, LabBinding):
        raise SmokeDefinitionError("Smoke definition preparation requires a reviewed lab binding")
    output = smoke_console_path(boot_policy, run_id)
    submitted = _direct_boot_xml(binding, baseline_xml, boot_policy, output, PROBE_KERNEL_COMMAND_LINE)
    verify_defined_smoke_xml(
        binding, baseline_xml=baseline_xml, snapshot_xml=snapshot_xml,
        boot_policy=boot_policy, run_id=run_id, observed_xml=submitted,
    )
    return submitted


def _direct_boot_xml(
    binding: LabBinding, baseline_xml: bytes, boot_policy: BootArtifactsPolicy, output: str, command_line: str,
) -> bytes:
    if not isinstance(baseline_xml, bytes) or not 0 < len(baseline_xml) <= _MAX_XML_BYTES:
        raise SmokeDefinitionError("The blank baseline XML must be bounded nonempty bytes")
    try:
        definition = _parse_pinned_xml(baseline_xml, binding.domain_xml_sha256, "blank baseline domain")
        operating_system = _element(definition, "os")
        devices = _element(definition, "devices")
    except PreflightError as exc:
        raise SmokeDefinitionError(str(exc)) from exc
    for tag, value in (
        ("kernel", boot_policy.kernel.path), ("initrd", boot_policy.initrd.path), ("cmdline", command_line),
    ):
        ET.SubElement(operating_system, tag).text = value
    serial = ET.SubElement(devices, "serial", type="file")
    ET.SubElement(serial, "source", path=output, append="on")
    ET.SubElement(serial, "target", type="isa-serial", port="0")
    return ET.tostring(definition, encoding="utf-8")


def _private_console_directory(
    directory: PurePosixPath, boot_policy: BootArtifactsPolicy, directory_identity: LogIdentity,
    flags: int, stack: ExitStack,
) -> list[boot_artifacts._Directory]:
    chain = console_capture._pinned_console_directory(directory, directory_identity, boot_policy.directory_owner_uid, flags, stack)
    # The boot files can be traversable by QEMU. Restrict listing and new files
    # to the enrolled directory owner.
    if stat.S_IMODE(chain[-1].initial.st_mode) & (stat.S_IRGRP | stat.S_IROTH):
        raise SmokeDefinitionError("The smoke console directory is listable by other accounts")
    return chain


def inspect_smoke_console_directory(boot_policy: BootArtifactsPolicy, directory_identity: LogIdentity) -> None:
    """Verify the enrolled parent for a new serial file without opening that file."""
    flags, _ = boot_artifacts._linux_flags()
    try:
        with ExitStack() as stack:
            chain = _private_console_directory(PurePosixPath(boot_policy.directory), boot_policy, directory_identity, flags, stack)
            if not os.access(".", os.W_OK | os.X_OK, dir_fd=chain[-1].fd, effective_ids=True):
                raise SmokeDefinitionError("The controller cannot write and search the enrolled smoke console directory")
            boot_artifacts._check_chain(chain)
    except (NotImplementedError, OSError, ConsoleCaptureError) as exc:
        raise SmokeDefinitionError("The enrolled smoke console directory could not be verified") from exc


def _console_state(
    info: os.stat_result, *, owner_uid: int, directory_device: int,
) -> console_capture._FileState:
    state = console_capture._FileState.from_stat(info)
    if state.identity.device != directory_device or info.st_uid != owner_uid or stat.S_IMODE(info.st_mode) != 0o600:
        raise SmokeDefinitionError("The smoke console must have the enrolled filesystem, owner and mode 0600")
    return state


def _reserve_smoke_console(boot_policy: BootArtifactsPolicy, path: PurePosixPath, directory_identity: LogIdentity) -> LogIdentity:
    flags, file_flags = boot_artifacts._linux_flags()
    owner = boot_policy.directory_owner_uid
    if os.geteuid() != owner:
        raise SmokeDefinitionError("The smoke console must be reserved by the enrolled directory owner")
    with ExitStack() as stack:
        chain = _private_console_directory(path.parent, boot_policy, directory_identity, flags, stack)
        parent = chain[-1]
        boot_artifacts._check_chain(chain)
        console_capture._check_rollovers(path.name, parent.fd)
        try:
            fd = os.open(path.name, file_flags | os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent.fd)
        except FileExistsError as exc:
            raise SmokeDefinitionError("The run console already exists and requires its original durable enrollment") from exc
        stack.callback(os.close, fd)
        # Only change the mode of the inode created exclusively by this call.
        os.fchmod(fd, 0o600)
        initial = os.fstat(fd)
        state = _console_state(initial, owner_uid=owner, directory_device=directory_identity.device)
        if state.size != 0:
            raise SmokeDefinitionError("The newly reserved smoke console is not empty")
        os.fsync(fd)
        os.fsync(parent.fd)
        console_capture._check_rollovers(path.name, parent.fd)
        expected = boot_artifacts._state(initial, exact=True)
        if (
            boot_artifacts._state(os.fstat(fd), exact=True) != expected
            or boot_artifacts._state(boot_artifacts._entry_stat(path.name, parent.fd), exact=True) != expected
        ):
            raise SmokeDefinitionError("The smoke console changed during reservation")
        # Creation changes the private directory's timestamps. Recheck that the
        # same directory remains reachable through the unchanged anchor chain.
        updated = os.fstat(parent.fd)
        if boot_artifacts._identity(updated) != boot_artifacts._identity(parent.initial):
            raise SmokeDefinitionError("The smoke console directory changed during reservation")
        chain[-1] = replace(parent, initial=updated)
        boot_artifacts._check_chain(chain)
        return state.identity


def prepare_smoke_definition(
    binding: LabBinding, *, baseline_xml: bytes, snapshot_xml: bytes, boot_policy: BootArtifactsPolicy, run_id: str,
) -> PreparedSmokeDefinition:
    """Verify boot inputs and reserve a new console while the caller holds the lab lease.

    The caller durably records the returned file identity before issuing any
    definition mutation. A crash before that record leaves an ambiguous file.
    This function will refuse to adopt or overwrite it on a second reservation.
    """
    submitted = build_smoke_definition(
        binding, baseline_xml=baseline_xml, snapshot_xml=snapshot_xml, boot_policy=boot_policy, run_id=run_id,
    )
    output_path = smoke_console_path(boot_policy, run_id)
    try:
        boot = inspect_boot_artifacts(boot_policy)
        identity = _reserve_smoke_console(
            boot_policy, PurePosixPath(output_path), LogIdentity(boot.directory_filesystem_device, boot.directory_inode),
        )
    except (OSError, boot_artifacts.BootArtifactError, ConsoleCaptureError) as exc:
        raise SmokeDefinitionError("The new smoke console or its boot directory could not be safely enrolled") from exc
    return PreparedSmokeDefinition(run_id, output_path, identity, boot, submitted, sha256(submitted).hexdigest())


def recover_smoke_console(
    boot_policy: BootArtifactsPolicy, run_id: str, *, expected_identity: LogIdentity, directory_identity: LogIdentity,
    max_bytes: int = MAX_SMOKE_CONSOLE_BYTES,
) -> ConsoleCaptureResult:
    """Read bounded bytes after verified shutdown using the caller's durable enrollment."""
    return _recover_probe_console(
        boot_policy, PurePosixPath(smoke_console_path(boot_policy, run_id)),
        expected_identity=expected_identity, directory_identity=directory_identity, max_bytes=max_bytes,
    )


def _recover_probe_console(
    boot_policy: BootArtifactsPolicy, path: PurePosixPath, *, expected_identity: LogIdentity,
    directory_identity: LogIdentity, max_bytes: int,
) -> ConsoleCaptureResult:
    """Read a named, durably enrolled probe console after verified shutdown."""
    if (
        not isinstance(boot_policy, BootArtifactsPolicy) or not isinstance(path, PurePosixPath)
        or not boot_artifacts._canonical_path(str(path)) or path.parent != PurePosixPath(boot_policy.directory)
        or str(path) in (boot_policy.kernel.path, boot_policy.initrd.path)
    ):
        raise SmokeDefinitionError("Probe console recovery requires a distinct file in its enrolled boot directory")
    if (
        not isinstance(expected_identity, LogIdentity) or not isinstance(directory_identity, LogIdentity)
        or expected_identity.device != directory_identity.device
    ):
        raise SmokeDefinitionError("Smoke console recovery requires the original enrolled file and directory identities")
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_CONSOLE_BYTES:
        raise SmokeDefinitionError("Smoke console recovery requires a bounded positive byte limit")
    try:
        flags, file_flags = boot_artifacts._linux_flags()
        with ExitStack() as stack:
            chain = _private_console_directory(path.parent, boot_policy, directory_identity, flags, stack)
            parent = chain[-1]
            initial = boot_artifacts._entry_stat(path.name, parent.fd)
            state = _console_state(
                initial, owner_uid=boot_policy.directory_owner_uid, directory_device=directory_identity.device,
            )
            if state.identity != expected_identity:
                raise SmokeDefinitionError("The smoke console differs from its durable enrollment")
            console_capture._check_rollovers(path.name, parent.fd)
            fd = os.open(path.name, file_flags, dir_fd=parent.fd)
            stack.callback(os.close, fd)
            expected = boot_artifacts._state(initial, exact=True)
            if boot_artifacts._state(os.fstat(fd), exact=True) != expected:
                raise SmokeDefinitionError("The enrolled smoke console changed while opening")
            data = console_capture._read_prefix(fd, min(state.size, max_bytes))
            if (
                boot_artifacts._state(os.fstat(fd), exact=True) != expected
                or boot_artifacts._state(boot_artifacts._entry_stat(path.name, parent.fd), exact=True) != expected
            ):
                raise SmokeDefinitionError("The enrolled smoke console changed during recovery")
            console_capture._check_rollovers(path.name, parent.fd)
            boot_artifacts._check_chain(chain)
    except (OSError, boot_artifacts.BootArtifactError, ConsoleCaptureError) as exc:
        raise SmokeDefinitionError("The enrolled smoke console could not be safely recovered") from exc
    end = CaptureEnd.OVERFLOW if state.size > max_bytes else CaptureEnd.EOF
    return ConsoleCaptureResult(data, end, state.size, state.identity)
