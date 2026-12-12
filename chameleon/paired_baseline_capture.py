# SPDX-License-Identifier: GPL-3.0-or-later
"""Derive a paired role binding from reviewed inactive XML captures."""

from hashlib import sha256
from xml.etree import ElementTree as ET

from .simulator_link import LinkEndpoint, _check_dedicated_bus
from .virtualization import (
    LabBinding, PreflightError, _IDENTIFIER, _MAX_XML_BYTES, _check_domain, _check_snapshot, _element, _parse_pinned_xml,
    _parse_xml, _text,
)


def require_paired_baseline_domain(endpoint: LinkEndpoint, binding: LabBinding, baseline_xml: bytes) -> str:
    """Check the exact pinned inactive domain and return its validated name."""
    name, _ = _paired_domain(endpoint, binding, baseline_xml)
    return name


def _paired_domain(endpoint: LinkEndpoint, binding: LabBinding, baseline_xml: bytes) -> tuple[str, ET.Element]:
    if type(endpoint) is not LinkEndpoint or type(binding) is not LabBinding or binding.domain_uuid != endpoint.domain_uuid:
        raise PreflightError("A paired baseline requires the exact reviewed endpoint and domain binding.")
    if type(baseline_xml) is not bytes or not 0 < len(baseline_xml) <= _MAX_XML_BYTES:
        raise PreflightError("The paired baseline requires bounded nonempty XML bytes.")
    baseline = _parse_pinned_xml(baseline_xml, binding.domain_xml_sha256, "paired blank baseline domain")
    name = _text(_element(baseline, "name"))
    if not _IDENTIFIER.fullmatch(name):
        raise PreflightError("The blank baseline domain has an unsupported name.")
    _check_domain(baseline, binding, name)

    devices = _element(baseline, "devices")
    _check_dedicated_bus(devices, None, endpoint.pci_bus)
    target = _element(devices, f"controller[@type='pci'][@index='{endpoint.pci_bus}']/target")
    if target.get("hotplug") != "off":
        raise PreflightError("The enrolled PCIe root port must explicitly disable hotplug.")
    return name, baseline


def bind_paired_baseline(
    endpoint: LinkEndpoint, *, disk_path: str, snapshot_name: str, baseline_xml: bytes, snapshot_xml: bytes,
) -> LabBinding:
    """Check both captures and pin their exact original bytes without querying a provider."""
    if type(endpoint) is not LinkEndpoint:
        raise PreflightError("A paired baseline requires one reviewed link endpoint.")
    if any(type(raw) is not bytes or not 0 < len(raw) <= _MAX_XML_BYTES for raw in (baseline_xml, snapshot_xml)):
        raise PreflightError("The paired baseline and snapshot require bounded nonempty XML bytes.")

    binding = LabBinding(
        domain_uuid=endpoint.domain_uuid,
        snapshot_name=snapshot_name,
        disk_path=disk_path,
        domain_xml_sha256=sha256(baseline_xml).hexdigest(),
        snapshot_xml_sha256=sha256(snapshot_xml).hexdigest(),
    )
    name, baseline = _paired_domain(endpoint, binding, baseline_xml)
    snapshot = _parse_xml(snapshot_xml, "paired blank baseline snapshot")
    _check_snapshot(snapshot, binding, name, baseline=baseline)
    return binding
