# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared checks for a powered-off single-device control and its retained observations."""

from dataclasses import dataclass, field, replace
from hashlib import sha256
from itertools import combinations
from pathlib import PurePosixPath
from xml.etree import ElementTree as ET

from .controller import Budget
from .libvirt_control import CommandRunner, StorageInspector, _READ_VIRSH
from .paired_baseline_capture import _paired_domain
from .simulator_link import LinkEndpoint, _required_children
from .storage import StoragePolicy, StorageReceipt
from .virtualization import (
    LabBinding, PreflightError, _DIGEST, _MAX_INFO_BYTES, _MAX_XML_BYTES, _canonical_path, _check_domain,
    _check_domain_info, _check_elements, _check_snapshot, _element, _matches_current_snapshot, _parse_pinned_xml,
    _text, _xml_shape,
)


DEVICE_SOCKET = PurePosixPath("/run/libvirt/libvirt-sock-ro")
DEVICE_SEQUENCE = ("clean", "disabled-nic", "clean", "read-only-share", "clean")
REFUSAL_REASONS = (
    "The domain XML differs from the reviewed digest.",
    "The reviewed XML contains an element outside the Blackout profile.",
)
_ADDRESS = ("type domain bus slot function", False)


def render_device_definition(
    baseline: "DeviceControl", *, case: str, share_path: str | None = None,
) -> bytes:
    """Produce an offline review candidate from the clean enrollment, never a provider observation."""
    if (
        type(baseline) is not DeviceControl or baseline.case != "clean"
        or type(case) is not str or case not in DEVICE_SEQUENCE
        or (case == "read-only-share") != (share_path is not None)
        or share_path is not None and (type(share_path) is not str or not _canonical_path(share_path))
    ):
        raise PreflightError("Invalid clean enrollment or device selection")
    if case == "clean":
        return baseline.baseline_xml
    domain = _parse_pinned_xml(baseline.baseline_xml, baseline.domain_sha256, "blank baseline")
    devices = _element(domain, "devices")
    enrolled = _required_children(baseline.endpoint)
    if share_path is None:
        device = ET.SubElement(devices, "interface", type="ethernet")
        ET.SubElement(device, "mac", enrolled["mac"])
        ET.SubElement(device, "model", enrolled["model"])
        ET.SubElement(device, "link", state="down")
    else:
        device = ET.SubElement(devices, "filesystem", type="mount", accessmode="squash")
        ET.SubElement(device, "source", dir=share_path)
        ET.SubElement(device, "target", dir="chameleon-test")
        ET.SubElement(device, "readonly")
    ET.SubElement(device, "address", enrolled["address"])
    ET.indent(domain)
    raw = ET.tostring(domain, encoding="utf-8") + b"\n"
    if len(raw) > _MAX_XML_BYTES:
        raise PreflightError("Device definition exceeds the provider response limit")
    candidate = replace(baseline, case=case, share_path=share_path, domain_sha256=sha256(raw).hexdigest())
    candidate._check_change(
        _parse_pinned_xml(baseline.baseline_xml, baseline.domain_sha256, "blank baseline"),
        _parse_pinned_xml(raw, candidate.domain_sha256, "device candidate"),
    )
    return raw


@dataclass(frozen=True, slots=True, kw_only=True)
class DeviceControl:
    endpoint: LinkEndpoint
    binding: LabBinding
    policy: StoragePolicy
    baseline_xml: bytes
    case: str
    domain_sha256: str
    share_path: str | None
    domain_name: str = field(init=False)
    _domain_resources: tuple[tuple[str, str], ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if (
            self.case not in DEVICE_SEQUENCE or self.policy.lab_binding_sha256 != self.binding.sha256
            or type(self.domain_sha256) is not str or not _DIGEST.fullmatch(self.domain_sha256)
            or (self.case == "clean") != (self.domain_sha256 == self.binding.domain_xml_sha256)
            or (self.case == "read-only-share") != (self.share_path is not None)
            or self.share_path is not None and not _canonical_path(self.share_path)
        ):
            raise PreflightError("Invalid device control selection, share or baseline pins")
        paths = [DEVICE_SOCKET, PurePosixPath(self.binding.disk_path)]
        if self.share_path is not None:
            paths.append(PurePosixPath(self.share_path))
        if any(a.is_relative_to(b) or b.is_relative_to(a) for a, b in combinations(paths, 2)):
            raise PreflightError("The provider socket, disk and empty share require separate paths")
        name, baseline = _paired_domain(self.endpoint, self.binding, self.baseline_xml)
        object.__setattr__(self, "domain_name", name)
        vcpu = _element(baseline, "vcpu")
        object.__setattr__(self, "_domain_resources", (
            ("CPU(s)", str(int(vcpu.get("current", _text(vcpu))))),
            ("Max memory", f"{int(_text(_element(baseline, 'memory')))} KiB"),
            ("Used memory", f"{int(_text(_element(baseline, 'currentMemory')))} KiB"),
        ))

    def require_distinct_identities(self, socket_id: str, namespaces: dict[str, tuple[int, int]]) -> None:
        """Compare the observed device and inode pairs of the four simultaneous host objects."""
        disk = (self.policy.filesystem_device, self.policy.inode)
        socket = tuple(map(int, socket_id.split(":")))
        if len({disk, socket, namespaces["mnt"], namespaces["time"]}) != 4:
            raise PreflightError("The provider socket, disk and observer namespaces require distinct identities")

    def commands(self) -> dict[str, tuple[str, ...]]:
        domain = ("--domain", self.binding.domain_uuid)
        return {name: (*_READ_VIRSH, name, *args) for name, args in {
            "list": ("--all", "--uuid"), "dominfo": domain,
            "snapshot-current": (*domain, "--name"), "dumpxml": (*domain, "--inactive"),
            "snapshot-dumpxml": (*domain, "--snapshotname", self.binding.snapshot_name),
        }.items()}

    def require_response(self, argv: tuple[str, ...], raw: bytes, limit: int) -> str:
        command = argv[len(_READ_VIRSH)]
        if self.commands().get(command) != argv:
            raise PreflightError("Unexpected provider query in device control")
        bound = _MAX_XML_BYTES if command in ("dumpxml", "snapshot-dumpxml") else _MAX_INFO_BYTES
        if type(raw) is not bytes or not 0 < len(raw) <= min(limit, bound):
            raise PreflightError("Invalid device control response length")
        # A refusal may stop at the XML digest or the device allowlist before
        # the idle adapter can compare the observed domain with the definition.
        if command == "dominfo":
            name, _ = _check_domain_info(raw, self.binding.domain_uuid, state="shut off")
            if name != self.domain_name:
                raise PreflightError("Device observation changed the enrolled domain name")
            expected = dict(self._domain_resources)
            reported = {}
            # Use the same UTF-8 line boundaries as the state and identity checks.
            for line in raw.decode("utf-8").splitlines():
                label, _, value = line.partition(":")
                if label.strip() in expected:
                    if label != label.strip() or label in reported:
                        raise PreflightError("The inactive domain reports a malformed or duplicate resource field")
                    reported[label] = value.strip(" \t")
            if reported != expected:
                raise PreflightError("The inactive domain resources differ from the reviewed baseline")
        if command == "dumpxml" and sha256(raw).hexdigest() != self.domain_sha256:
            raise PreflightError("Unreviewed inactive XML")
        return command

    def _check_change(self, baseline: ET.Element, actual: ET.Element) -> None:
        # Remove only the reviewed device from a parsed copy of the captured bytes.
        devices = _element(actual, "devices")
        enrolled = _required_children(self.endpoint)
        if self.case == "disabled-nic":
            device = _element(devices, "interface")
            _check_elements(device, {
                "": ("type", False), "mac": ("address", False), "model": ("type", False),
                "link": ("state", False), "address": _ADDRESS,
            })
            if (
                device.attrib != {"type": "ethernet"} or _element(device, "model").attrib != {"type": "virtio"}
                or _element(device, "link").attrib != {"state": "down"} or _element(device, "mac").attrib != enrolled["mac"]
            ):
                raise PreflightError("The interface differs from the reviewed disabled NIC")
        else:
            device = _element(devices, "filesystem")
            _check_elements(device, {
                "": ("type accessmode", False), "source": ("dir", False), "target": ("dir", False),
                "readonly": ("", False), "address": _ADDRESS,
            })
            _element(device, "readonly")
            if (
                device.attrib != {"type": "mount", "accessmode": "squash"}
                or _element(device, "source").attrib != {"dir": self.share_path}
                or _element(device, "target").attrib != {"dir": "chameleon-test"}
            ):
                raise PreflightError("The filesystem differs from the reviewed read-only share")
        if _element(device, "address").attrib != enrolled["address"]:
            raise PreflightError("The device does not use the reserved PCIe port")
        devices.remove(device)
        if _xml_shape(actual) != _xml_shape(baseline):
            raise PreflightError("Other inactive domain fields changed")

    def observe(self, read: CommandRunner, inspect: StorageInspector, budget: Budget) -> StorageReceipt:
        """Verify the independent inventory, snapshot, definition and disk surrounding an admission check."""
        binding = self.binding
        commands = self.commands()
        baseline = _parse_pinned_xml(self.baseline_xml, binding.domain_xml_sha256, "blank baseline")
        if read(commands["list"], _MAX_INFO_BYTES, budget).split() != [binding.domain_uuid.encode("ascii")]:
            raise PreflightError("The device control requires a single enrolled domain")
        name, _ = _check_domain_info(read(commands["dominfo"], _MAX_INFO_BYTES, budget), binding.domain_uuid, state="shut off")
        if (
            not _matches_current_snapshot(binding, read(commands["snapshot-current"], _MAX_INFO_BYTES, budget))
            or name != _text(_element(baseline, "name"))
        ):
            raise PreflightError("Unexpected inactive domain identity or current snapshot")
        saved = _parse_pinned_xml(
            read(commands["snapshot-dumpxml"], _MAX_XML_BYTES, budget), binding.snapshot_xml_sha256, "snapshot",
        )
        _check_snapshot(saved, binding, name, baseline=baseline)
        actual = _parse_pinned_xml(read(commands["dumpxml"], _MAX_XML_BYTES, budget), self.domain_sha256, "controlled domain")
        if self.case != "clean":
            self._check_change(baseline, actual)
            _check_domain(actual, binding, name)
        disk = inspect(binding, self.policy)
        if not _matches_current_snapshot(binding, read(commands["snapshot-current"], _MAX_INFO_BYTES, budget)):
            raise PreflightError("The current snapshot changed during the device control")
        final, _ = _check_domain_info(read(commands["dominfo"], _MAX_INFO_BYTES, budget), binding.domain_uuid, state="shut off")
        if final != name:
            raise PreflightError("The powered-off domain changed during the device control")
        return disk
