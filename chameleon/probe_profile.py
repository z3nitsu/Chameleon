# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify direct boot and output-only serial additions for reviewed zero-NIC probes."""

from __future__ import annotations

import re
from xml.etree import ElementTree as ET

from .virtualization import (
    _IDENTIFIER,
    _MAX_XML_BYTES,
    LabBinding,
    PreflightError,
    _check_active_domain,
    _check_domain,
    _check_elements,
    _check_snapshot,
    _element,
    _parse_pinned_xml,
    _parse_xml,
    _text,
    _xml_shape,
)

PROBE_KERNEL_COMMAND_LINE = "console=ttyS0,115200 quiet loglevel=3 panic=0 rdinit=/init"
SIMULATOR_PROBE_KERNEL_COMMAND_LINE = PROBE_KERNEL_COMMAND_LINE + " chameleon.simulator=probe-v1"
SIMULATOR_PAIRED_KERNEL_COMMAND_LINE = PROBE_KERNEL_COMMAND_LINE + " net.ifnames=0 chameleon.simulator=paired-v1"
NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE = PROBE_KERNEL_COMMAND_LINE + " chameleon.analysis=zero-nic-v1"
NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE = PROBE_KERNEL_COMMAND_LINE + " net.ifnames=0 chameleon.analysis=paired-v1"
SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE = PROBE_KERNEL_COMMAND_LINE + " net.ifnames=0 chameleon.analysis=scoped-routes-v1"
UDP_PEER_PROBE_KERNEL_COMMAND_LINE = PROBE_KERNEL_COMMAND_LINE + " net.ifnames=0 chameleon.analysis=scoped-udp-v1"
SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE = PROBE_KERNEL_COMMAND_LINE + " net.ifnames=0 chameleon.analysis=scoped-dns-v1"
ISOLATION_PROBE_KERNEL_COMMAND_LINE = PROBE_KERNEL_COMMAND_LINE + " net.ifnames=0 chameleon.analysis=scoped-isolation-v1"
_LOCAL_PATH = re.compile(r"(?:/[A-Za-z0-9._-]+)+")
_PROBE_TEXT = {"": ("", True)}
_SERIAL_RULES = {
    "": ("type", False),
    "source": ("path append", False),
    "target": ("type port", False),
    "target/model": ("name", False),
    "alias": ("name", False),
}
_CONSOLE_RULES = {
    "": ("type", False),
    "source": ("path append", False),
    "target": ("type port", False),
    "alias": ("name", False),
}


def validate_probe_profile(
    binding: LabBinding,
    *,
    inactive_xml: bytes,
    snapshot_xml: bytes,
    kernel_path: str,
    initrd_path: str,
    output_path: str,
    active_xml: bytes | None = None,
    active_id: int | None = None,
) -> None:
    """Validate captured XML against the operator-enrolled disposable probe.

    The caller supplies reviewed artifacts and serial output paths and, for a paused
    check, a separately observed active domain ID. Verify the actual boot bytes,
    filesystem identities, output-only console, confinement, and pause state
    independently. This function performs no host operations or run admission.
    """
    paths = (kernel_path, initrd_path, output_path)
    _check_paths_and_active_id(binding, paths, active_xml, active_id)
    inactive = _pinned(inactive_xml, binding.domain_xml_sha256, "inactive probe domain")
    snapshot = _pinned(snapshot_xml, binding.snapshot_xml_sha256, "probe snapshot")
    name = _text(_element(inactive, "name"))
    if not _IDENTIFIER.fullmatch(name):
        raise PreflightError("The inactive probe domain has an unsupported name.")

    _strip_probe_extensions(inactive, *paths, active=False)
    _check_domain(inactive, binding, name)
    _strip_probe_extensions(_element(snapshot, "domain"), *paths, active=False)
    _check_snapshot(snapshot, binding, name, baseline=inactive)
    _check_probe_active(binding, inactive, paths, active_xml, active_id)


def validate_probe_from_baseline(
    binding: LabBinding,
    *,
    baseline_xml: bytes,
    snapshot_xml: bytes,
    inactive_xml: bytes,
    inactive_sha256: str,
    kernel_path: str,
    initrd_path: str,
    output_path: str,
    active_xml: bytes | None = None,
    active_id: int | None = None,
) -> None:
    """Validate a per-run direct-boot definition against the preserved blank baseline.

    The baseline binding pins the blank inactive XML and its original snapshot.
    The caller separately persists the reviewed run definition digest and
    verifies the boot bytes, pause state, process and console before execution.
    """
    _validate_from_baseline(
        binding, baseline_xml, snapshot_xml, inactive_xml, inactive_sha256,
        (kernel_path, initrd_path, output_path), active_xml, active_id, command_line=PROBE_KERNEL_COMMAND_LINE,
    )


def validate_simulator_probe_from_baseline(
    binding: LabBinding,
    *,
    baseline_xml: bytes,
    snapshot_xml: bytes,
    inactive_xml: bytes,
    inactive_sha256: str,
    kernel_path: str,
    initrd_path: str,
    output_path: str,
    active_xml: bytes | None = None,
    active_id: int | None = None,
) -> None:
    """Validate only the zero-NIC simulator probe against its pinned blank baseline.

    Use the exact simulator boot marker with the same narrow direct-boot and
    serial projection. The caller verifies execution state and admission.
    """
    _validate_from_baseline(
        binding, baseline_xml, snapshot_xml, inactive_xml, inactive_sha256,
        (kernel_path, initrd_path, output_path), active_xml, active_id,
        command_line=SIMULATOR_PROBE_KERNEL_COMMAND_LINE,
    )


def _validate_from_baseline(
    binding: LabBinding, baseline_xml: bytes, snapshot_xml: bytes, inactive_xml: bytes,
    inactive_sha256: str, paths: tuple[str, str, str], active_xml: bytes | None, active_id: int | None,
    *, command_line: str,
) -> None:
    _check_paths_and_active_id(binding, paths, active_xml, active_id)
    baseline = _pinned(baseline_xml, binding.domain_xml_sha256, "blank baseline domain")
    snapshot = _pinned(snapshot_xml, binding.snapshot_xml_sha256, "blank baseline snapshot")
    inactive = _pinned(inactive_xml, inactive_sha256, "inactive probe domain")
    name = _text(_element(baseline, "name"))
    if not _IDENTIFIER.fullmatch(name):
        raise PreflightError("The blank baseline domain has an unsupported name.")
    _check_domain(baseline, binding, name)
    _check_snapshot(snapshot, binding, name, baseline=baseline)
    _strip_probe_extensions(inactive, *paths, active=False, command_line=command_line)
    _check_domain(inactive, binding, name)
    if _xml_shape(inactive) != _xml_shape(baseline):
        raise PreflightError("The direct-boot domain differs from the blank baseline outside its boot settings.")
    _check_probe_active(binding, inactive, paths, active_xml, active_id, command_line=command_line)


def _check_paths_and_active_id(
    binding: LabBinding, paths: tuple[str, str, str], active_xml: bytes | None, active_id: int | None,
) -> None:
    for path in paths:
        if (
            not isinstance(path, str) or len(path) > 4096 or not _LOCAL_PATH.fullmatch(path)
            or any(component in {".", ".."} for component in path.split("/"))
        ):
            raise PreflightError("Probe artifact and console paths must be canonical absolute local paths.")
    if len({*paths, binding.disk_path}) != 4:
        raise PreflightError("The probe kernel, initrd, console and bound disk must use distinct paths.")
    if (active_xml is None) != (active_id is None) or (
        active_id is not None and (type(active_id) is not int or not 0 < active_id <= 2**31 - 1)
    ):
        raise PreflightError("Probe active XML requires a separately observed positive active domain ID.")


def _check_probe_active(
    binding: LabBinding, inactive: ET.Element, paths: tuple[str, str, str],
    active_xml: bytes | None, active_id: int | None,
    *, command_line: str = PROBE_KERNEL_COMMAND_LINE,
) -> None:
    if active_xml is None:
        return
    _check_xml_size(active_xml)
    active = _parse_xml(active_xml, "active probe domain")
    _strip_probe_extensions(active, *paths, active=True, command_line=command_line)
    _check_active_domain(active, inactive, binding.domain_uuid, str(active_id))


def _pinned(payload: bytes, digest: str, context: str) -> ET.Element:
    _check_xml_size(payload)
    return _parse_pinned_xml(payload, digest, context)


def _check_xml_size(payload: bytes) -> None:
    if not isinstance(payload, bytes) or not 0 < len(payload) <= _MAX_XML_BYTES:
        raise PreflightError("Probe XML must be a bounded, nonempty byte document.")


def _one(parent: ET.Element, tag: str) -> ET.Element:
    members = parent.findall(tag)
    if len(members) != 1:
        raise PreflightError(f"The probe profile requires exactly one {tag} element.")
    return members[0]


def _strip_probe_extensions(
    domain: ET.Element, kernel: str, initrd: str, output: str, *, active: bool,
    command_line: str = PROBE_KERNEL_COMMAND_LINE,
) -> None:
    boot = _element(domain, "os")
    for tag, exact in (("kernel", kernel), ("initrd", initrd), ("cmdline", command_line)):
        item = _one(boot, tag)
        _check_elements(item, _PROBE_TEXT)
        if item.text != exact:
            raise PreflightError(f"Probe {tag} differs from the reviewed direct-boot settings.")
        boot.remove(item)

    devices = _element(domain, "devices")
    serial = _one(devices, "serial")
    _check_elements(serial, _SERIAL_RULES)
    target = _output_target(serial, output, "isa-serial")
    model = target.find("model")
    if model is not None and model.attrib != {"name": "isa-serial"}:
        raise PreflightError("The probe serial model is outside the reviewed ISA profile.")
    _check_alias(serial, active=active, required=active)
    devices.remove(serial)

    consoles = devices.findall("console")
    if len(consoles) > 1:
        raise PreflightError("The probe profile allows at most one serial console alias.")
    if consoles:
        console = consoles[0]
        _check_elements(console, _CONSOLE_RULES)
        # An HVM console targeting serial port zero aliases the first serial
        # device. Accept it only with the same file sink and output settings.
        _output_target(console, output, "serial")
        _check_alias(console, active=active, required=False)
        devices.remove(console)


def _output_target(device: ET.Element, output: str, target_type: str) -> ET.Element:
    source = _element(device, "source")
    target = _element(device, "target")
    if (
        device.attrib != {"type": "file"}
        or source.attrib != {"path": output, "append": "on"}
        or target.attrib != {"type": target_type, "port": "0"}
    ):
        raise PreflightError("Probe serial and console must use only the reviewed output file and port zero.")
    return target


def _check_alias(device: ET.Element, *, active: bool, required: bool) -> None:
    alias = device.find("alias")
    if alias is None:
        if required:
            raise PreflightError("The active probe serial device lacks the expected serial0 alias.")
        return
    if not active or alias.attrib != {"name": "serial0"}:
        raise PreflightError("Probe serial or console alias differs from the reviewed active alias.")
