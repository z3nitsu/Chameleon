# SPDX-License-Identifier: GPL-3.0-or-later
"""Pure libvirt XML checks for the enrolled analysis and simulator TAP pair."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from hashlib import sha256
from xml.etree import ElementTree as ET

from .virtualization import PreflightError, _MAX_XML_BYTES, _UUID, _parse_xml


_LINUX_LINK_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,14}")
_MAC_ADDRESS = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
_CONTROLLER_INDEX = re.compile(r"(?:0|[1-9][0-9]{0,2})")
_TAP_RESERVED_PREFIXES = ("vnet", "vif", "macvtap", "macvlan")
_MAX_XML_DEPTH = 64
_MAX_ID = 2**31 - 1
_ALTERNATE_DEVICES = {
    "hostdev", "redirdev", "filesystem", "channel", "vsock", "graphics", "shmem", "smartcard", "parallel", "tpm", "rng",
}


class SimulatorLinkError(PreflightError):
    """The XML or link enrollment is outside the supported connected profile."""


class LinkRole(StrEnum):
    ANALYSIS = "analysis"
    SIMULATOR = "simulator"


class LinkView(StrEnum):
    DECLARED = "declared"
    INACTIVE = "inactive"
    ACTIVE = "active"


def _link_name(name: object) -> bool:
    return isinstance(name, str) and name != "lo" and _LINUX_LINK_NAME.fullmatch(name) is not None


@dataclass(frozen=True, slots=True)
class LinkEndpoint:
    domain_uuid: str
    tap_name: str
    mac_address: str
    pci_bus: int

    def __post_init__(self) -> None:
        if (
            not isinstance(self.domain_uuid, str) or not _UUID.fullmatch(self.domain_uuid)
            or self.domain_uuid == "00000000-0000-0000-0000-000000000000"
        ):
            raise SimulatorLinkError("Each link role requires an enrolled canonical domain UUID")
        if not _link_name(self.tap_name) or self.tap_name.startswith(_TAP_RESERVED_PREFIXES):
            raise SimulatorLinkError("Each link role requires a dedicated, explicitly named TAP")
        if (
            not isinstance(self.mac_address, str) or not _MAC_ADDRESS.fullmatch(self.mac_address)
            or int(self.mac_address[:2], 16) & 3 != 2
        ):
            raise SimulatorLinkError("Each guest MAC must be a canonical locally administered unicast address")
        if type(self.pci_bus) is not int or not 1 <= self.pci_bus <= 255:
            raise SimulatorLinkError("Each link role requires an enrolled PCIe root-port bus from 1 to 255")


@dataclass(frozen=True, slots=True)
class LinkBridge:
    name: str
    ifindex: int

    def __post_init__(self) -> None:
        if not _link_name(self.name) or type(self.ifindex) is not int or not 0 < self.ifindex <= _MAX_ID:
            raise SimulatorLinkError("The dedicated bridge requires an enrolled Linux name and interface index")


@dataclass(frozen=True, slots=True)
class SimulatorLinkPolicy:
    analysis: LinkEndpoint
    simulator: LinkEndpoint
    bridge: LinkBridge

    def __post_init__(self) -> None:
        if (
            not isinstance(self.analysis, LinkEndpoint) or not isinstance(self.simulator, LinkEndpoint)
            or not isinstance(self.bridge, LinkBridge)
        ):
            raise SimulatorLinkError("The connected policy requires both endpoints and a dedicated bridge")
        if (
            self.analysis.domain_uuid == self.simulator.domain_uuid
            or self.analysis.mac_address == self.simulator.mac_address
            or len({self.analysis.tap_name, self.simulator.tap_name, self.bridge.name}) != 3
        ):
            raise SimulatorLinkError("The enrolled domains, guest MACs and link names must be distinct")

    @property
    def sha256(self) -> str:
        document = json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("ascii")
        return sha256(document).hexdigest()


@dataclass(frozen=True, slots=True)
class LinkEndpointProjection:
    domain_uuid: str
    tap_name: str
    mac_address: str
    domain_xml_sha256: str
    domain_without_interface: bytes
    active_id: int | None
    alias: str | None
    pci_address: tuple[int, int, int, int]


@dataclass(frozen=True, slots=True)
class SimulatorLinkProjection:
    """XML-only facts for both roles and enrolled metadata for later host inspection."""

    analysis: LinkEndpointProjection
    simulator: LinkEndpointProjection
    enrolled_bridge: LinkBridge
    link_policy_sha256: str
    view: LinkView
    scope: str = field(default="connected-link-xml", init=False)
    live_containment_verified: bool = field(default=False, init=False)


def _required_children(endpoint: LinkEndpoint) -> dict[str, dict[str, str]]:
    return {
        "mac": {"address": endpoint.mac_address},
        "target": {"dev": endpoint.tap_name, "managed": "no"},
        "model": {"type": "virtio"},
        "driver": {"name": "qemu"},
        "address": {"type": "pci", "domain": "0x0000", "bus": f"0x{endpoint.pci_bus:02x}", "slot": "0x00", "function": "0x0"},
    }


def render_interface_xml(policy: SimulatorLinkPolicy, role: LinkRole | str) -> bytes:
    """Render only the admitted XML shape for the requested enrolled role."""
    if not isinstance(policy, SimulatorLinkPolicy):
        raise SimulatorLinkError("Link XML requires an enrolled pair")
    try:
        role = LinkRole(role)
    except ValueError:
        raise SimulatorLinkError("Link XML requires the analysis or simulator role") from None
    endpoint = policy.analysis if role is LinkRole.ANALYSIS else policy.simulator
    interface = ET.Element("interface", type="ethernet")
    for tag, attributes in _required_children(endpoint).items():
        ET.SubElement(interface, tag, attributes)
    return ET.tostring(interface, encoding="utf-8")


def _parse_domain(raw: bytes, endpoint: LinkEndpoint, active_id: int | None) -> ET.Element:
    if not isinstance(raw, bytes) or not 0 < len(raw) <= _MAX_XML_BYTES:
        raise SimulatorLinkError("Connected domain XML must be bounded nonempty bytes")
    try:
        domain = _parse_xml(raw, "connected domain")
    except PreflightError as exc:
        raise SimulatorLinkError(str(exc)) from exc
    expected = {"type": "kvm"}
    if active_id is not None:
        expected["id"] = str(active_id)
    if domain.tag != "domain" or domain.attrib != expected:
        raise SimulatorLinkError("The connected XML envelope differs from the expected KVM domain view")
    uuid_nodes = domain.findall("uuid")
    if len(uuid_nodes) != 1 or uuid_nodes[0].attrib or len(uuid_nodes[0]) or uuid_nodes[0].text != endpoint.domain_uuid:
        raise SimulatorLinkError("The connected domain UUID does not match the enrolled role")
    pending = [(domain, 1)]
    while pending:
        node, depth = pending.pop()
        if depth > _MAX_XML_DEPTH:
            raise SimulatorLinkError("Connected domain XML exceeds its depth limit")
        if node.tag.startswith("{") or any(name.startswith("{") for name in node.attrib):
            raise SimulatorLinkError("Connected domain XML contains an unsupported namespace extension")
        pending.extend((child, depth + 1) for child in node)
    return domain


def _find_interface(domain: ET.Element) -> tuple[ET.Element, ET.Element]:
    devices = domain.findall("devices")
    if len(devices) != 1 or devices[0].attrib or (devices[0].text or "").strip():
        raise SimulatorLinkError("Connected domain XML requires one unambiguous devices element")
    members = list(domain.iter("interface"))
    interfaces = devices[0].findall("interface")
    if len(interfaces) != 1 or members != interfaces:
        raise SimulatorLinkError("Each connected domain must declare exactly one direct interface")
    for device in devices[0]:
        if device.tag in _ALTERNATE_DEVICES or (
            device.tag in {"disk", "serial", "console"} and device.get("type") != "file"
        ) or (device.tag == "audio" and device.get("type") != "none"):
            raise SimulatorLinkError("A connected domain declares an alternate host or guest communication device")
    return devices[0], interfaces[0]


def _check_children(interface: ET.Element) -> dict[str, ET.Element]:
    if interface.attrib != {"type": "ethernet"} or (interface.text or "").strip() or (interface.tail or "").strip():
        raise SimulatorLinkError("Connected interfaces require the reviewed native ethernet form")
    children: dict[str, ET.Element] = {}
    for child in interface:
        if child.tag in children or len(child) or (child.text or "").strip() or (child.tail or "").strip():
            raise SimulatorLinkError("The connected interface contains duplicate or nested fields, or unexpected text")
        children[child.tag] = child
    return children


def _pci_number(value: str) -> int:
    # Other devices may express the same PCI address in a different radix.
    if re.fullmatch(r"0[xX][0-9a-fA-F]{1,4}", value):
        return int(value, 16)
    if re.fullmatch(r"0[0-7]{0,5}", value):
        return int(value, 8)
    if re.fullmatch(r"[1-9][0-9]{0,4}", value):
        return int(value, 10)
    raise SimulatorLinkError("Another device declares an unsupported PCI domain or bus")


def _check_dedicated_bus(devices: ET.Element, interface: ET.Element | None, pci_bus: int) -> None:
    assigned = []
    for controller in devices.findall("controller[@type='pci']"):
        index = controller.get("index", "")
        if not _CONTROLLER_INDEX.fullmatch(index) or int(index) > 255:
            raise SimulatorLinkError("PCI controllers require canonical numeric indexes")
        if int(index) == pci_bus:
            assigned.append(controller)
    if len(assigned) != 1 or assigned[0].get("model") != "pcie-root-port":
        raise SimulatorLinkError("The enrolled PCI bus requires exactly one PCIe root port")
    for device in devices:
        if device is interface:
            continue
        for other in device.findall("address[@type='pci']"):
            domain = _pci_number(other.get("domain", "0"))
            bus = _pci_number(other.get("bus", "0"))
            if (domain, bus) == (0, pci_bus):
                raise SimulatorLinkError("Another device occupies the dedicated interface PCI bus")


def _inspect_endpoint(
    raw: bytes, endpoint: LinkEndpoint, view: LinkView, active_id: int | None,
) -> LinkEndpointProjection:
    domain = _parse_domain(raw, endpoint, active_id)
    devices, interface = _find_interface(domain)
    children = _check_children(interface)
    required = _required_children(endpoint)
    if view is LinkView.ACTIVE:
        required["alias"] = {"name": "net0"}
    if set(children) != set(required) or any(children[tag].attrib != attributes for tag, attributes in required.items()):
        raise SimulatorLinkError("Connected interface XML differs from the enrolled target, MAC, PCI address or native NIC profile")
    if view is LinkView.ACTIVE and any(
        alias is not children["alias"] and alias.get("name") == "net0" for alias in devices.findall("*/alias")
    ):
        raise SimulatorLinkError("The connected interface duplicates another device's alias")
    _check_dedicated_bus(devices, interface, endpoint.pci_bus)
    devices.remove(interface)
    return LinkEndpointProjection(
        endpoint.domain_uuid, endpoint.tap_name, endpoint.mac_address, sha256(raw).hexdigest(),
        ET.tostring(domain, encoding="utf-8"), active_id, "net0" if view is LinkView.ACTIVE else None,
        (0, endpoint.pci_bus, 0, 0),
    )


def inspect_simulator_link(
    policy: SimulatorLinkPolicy, *, analysis_xml: bytes, simulator_xml: bytes,
    view: LinkView | str = LinkView.DECLARED, analysis_active_id: int | None = None, simulator_active_id: int | None = None,
) -> SimulatorLinkProjection:
    """Validate the exact pair and project only their reviewed interface elements.

    Verify projected non-NIC XML against independently pinned domain policies.
    This inspection does not establish that a device exists, is a TAP, belongs
    to the enrolled bridge, matches a runtime FD, or carries isolated traffic.
    Every view must use the same enrolled PCIe root port and address. Libvirt's
    automatically assigned net0 alias is required only in the active view.
    """
    if not isinstance(policy, SimulatorLinkPolicy):
        raise SimulatorLinkError("Link inspection requires an enrolled pair")
    try:
        view = LinkView(view)
    except ValueError:
        raise SimulatorLinkError("Link inspection requires the declared, inactive or active XML view") from None
    ids = (analysis_active_id, simulator_active_id)
    if view is LinkView.ACTIVE:
        if any(type(item) is not int or not 0 < item <= _MAX_ID for item in ids) or ids[0] == ids[1]:
            raise SimulatorLinkError("Active link XML requires two distinct independently observed domain IDs")
    elif any(item is not None for item in ids):
        raise SimulatorLinkError("Only the active link XML view can use domain IDs")
    analysis = _inspect_endpoint(analysis_xml, policy.analysis, view, analysis_active_id)
    simulator = _inspect_endpoint(simulator_xml, policy.simulator, view, simulator_active_id)
    return SimulatorLinkProjection(analysis, simulator, policy.bridge, policy.sha256, view)
