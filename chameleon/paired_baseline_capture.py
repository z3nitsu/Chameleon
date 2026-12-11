# SPDX-License-Identifier: GPL-3.0-or-later
"""Derive a paired role binding from reviewed inactive XML captures."""

from hashlib import sha256
from xml.etree import ElementTree as ET

from .simulator_link import LinkEndpoint, _check_dedicated_bus
from .virtualization import (
    LabBinding, PreflightError, _IDENTIFIER, _MAX_XML_BYTES, _check_domain, _check_snapshot, _element, _parse_xml, _text,
)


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
    baseline = _parse_xml(baseline_xml, "paired blank baseline domain")
    snapshot = _parse_xml(snapshot_xml, "paired blank baseline snapshot")
    name = _text(_element(baseline, "name"))
    if not _IDENTIFIER.fullmatch(name):
        raise PreflightError("The blank baseline domain has an unsupported name.")
    _check_domain(baseline, binding, name)
    _check_snapshot(snapshot, binding, name)

    devices = _element(baseline, "devices")
    # The occupancy check skips the candidate interface in this temporary tree.
    _check_dedicated_bus(devices, ET.SubElement(devices, "interface"), endpoint.pci_bus)
    target = _element(devices, f"controller[@type='pci'][@index='{endpoint.pci_bus}']/target")
    if target.get("hotplug") != "off":
        raise PreflightError("The enrolled PCIe root port must explicitly disable hotplug.")
    return binding
