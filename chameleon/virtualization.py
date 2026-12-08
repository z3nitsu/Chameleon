# SPDX-License-Identifier: GPL-3.0-or-later

"""Read-only inspection of the dedicated libvirt Blackout baseline."""

from __future__ import annotations

import json
import os
import re
import selectors
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from xml.etree import ElementTree as ET


class PreflightError(ValueError):
    """The read-only preflight could not establish the required static facts."""


_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_DISK_PATH = re.compile(r"(?:/[A-Za-z0-9._-]+)*/[A-Za-z0-9._-]+\.qcow2")
_VIRSH = (
    "/usr/bin/virsh", "--connect", "qemu:///system", "--readonly",
    "--no-pkttyagent", "--quiet",
)
_MAX_XML_BYTES = 256 * 1024
_MAX_INFO_BYTES = 8192
_VIRSH_TIMEOUT = 10
_QEMU_EMULATOR = "/usr/bin/qemu-system-x86_64"
_MAX_MEMORY_KIB = 3 * 1024 * 1024
_MAX_VCPUS = 2


@dataclass(frozen=True, slots=True)
class LabBinding:
    """Operator-reviewed policy for a single dedicated domain and baseline."""

    domain_uuid: str
    snapshot_name: str
    disk_path: str
    domain_xml_sha256: str
    snapshot_xml_sha256: str

    def __post_init__(self) -> None:
        for name, pattern in (
            ("domain_uuid", _UUID),
            ("snapshot_name", _IDENTIFIER),
            ("domain_xml_sha256", _DIGEST),
            ("snapshot_xml_sha256", _DIGEST),
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not pattern.fullmatch(value):
                raise PreflightError(f"Invalid lab binding field {name}.")
        if self.domain_uuid == "00000000-0000-0000-0000-000000000000":
            raise PreflightError("A nil domain UUID cannot identify a dedicated lab.")
        if (
            not isinstance(self.disk_path, str)
            or len(self.disk_path) > 4096
            or not _DISK_PATH.fullmatch(self.disk_path)
            or any(part in {".", ".."} for part in self.disk_path.split("/"))
        ):
            raise PreflightError("The lab disk path must be an absolute canonical POSIX .qcow2 path.")

    @classmethod
    def from_mapping(cls, data: Mapping[str, object]) -> LabBinding:
        names = (
            "domain_uuid", "snapshot_name", "disk_path", "domain_xml_sha256", "snapshot_xml_sha256",
        )
        if data.keys() != set(names):
            raise PreflightError("The lab binding must contain exactly the documented fields.")
        values: list[str] = []
        for name in names:
            value = data[name]
            if not isinstance(value, str):
                raise PreflightError(f"Invalid lab binding field {name}.")
            values.append(value)
        return cls(*values)

    @property
    def sha256(self) -> str:
        canonical = json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))
        return sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class PreflightReceipt:
    domain_uuid: str
    snapshot_name: str
    disk_path: str
    domain_xml_sha256: str
    snapshot_xml_sha256: str
    checked_at_utc: str
    scope: str = field(default="static-blackout", init=False)
    live_containment_verified: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


CommandRunner = Callable[[tuple[str, ...], int], bytes]


class StaticPreflight:
    """Check pinned configuration and reported idle state without admitting any run."""

    def __init__(self, runner: CommandRunner | None = None) -> None:
        self._runner = _run_virsh if runner is None else runner

    def check(self, binding: LabBinding) -> PreflightReceipt:
        domain_args = ("--domain", binding.domain_uuid)
        info = self._query(("dominfo", *domain_args), _MAX_INFO_BYTES)
        domain_name = _check_idle(info, binding.domain_uuid)

        domain_xml = self._query(("dumpxml", *domain_args, "--inactive"), _MAX_XML_BYTES)
        domain = _parse_pinned_xml(domain_xml, binding.domain_xml_sha256, "domain")
        _check_domain(domain, binding, domain_name)

        snapshot_xml = self._query(
            ("snapshot-dumpxml", *domain_args, "--snapshotname", binding.snapshot_name),
            _MAX_XML_BYTES,
        )
        snapshot = _parse_pinned_xml(snapshot_xml, binding.snapshot_xml_sha256, "snapshot")
        _check_snapshot(snapshot, binding, domain_name)

        info = self._query(("dominfo", *domain_args), _MAX_INFO_BYTES)
        if _check_idle(info, binding.domain_uuid) != domain_name:
            raise PreflightError("The lab domain name changed during preflight.")

        return PreflightReceipt(
            binding.domain_uuid,
            binding.snapshot_name,
            binding.disk_path,
            binding.domain_xml_sha256,
            binding.snapshot_xml_sha256,
            datetime.now(timezone.utc).isoformat(),
        )

    def _query(self, args: tuple[str, ...], limit: int) -> bytes:
        try:
            result = self._runner((*_VIRSH, *args), limit)
        except (OSError, subprocess.SubprocessError):
            raise PreflightError(f"Could not complete the read-only virsh {args[0]} query.") from None
        if not isinstance(result, bytes) or not 0 < len(result) <= limit:
            raise PreflightError(f"virsh {args[0]} returned empty or oversized output.")
        return result


def _run_virsh(argv: tuple[str, ...], limit: int) -> bytes:
    if sys.platform != "linux":
        raise PreflightError("The libvirt preflight requires the Linux lab host.")

    # Fixed environment prevents locale drift and inherited libvirt, loader, or shell overrides.
    with selectors.DefaultSelector() as selector, subprocess.Popen(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        cwd="/", env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
    ) as process:
        assert process.stdout is not None
        deadline = time.monotonic() + _VIRSH_TIMEOUT
        output = bytearray()
        try:
            selector.register(process.stdout, selectors.EVENT_READ)
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise PreflightError("A read-only virsh query timed out.")
                chunk = os.read(process.stdout.fileno(), min(8192, limit + 1 - len(output)))
                if not chunk:
                    break
                output.extend(chunk)
                if len(output) > limit:
                    raise PreflightError("A read-only virsh query exceeded its output limit.")
            if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
                raise PreflightError("A read-only virsh query failed. Check lab access and binding.")
        finally:
            if process.poll() is None:
                process.kill()
        return bytes(output)


def _check_idle(output: bytes, uuid: str) -> str:
    expected = {
        "Id": "-", "UUID": uuid, "State": "shut off", "Persistent": "yes",
        "Autostart": "disable", "Managed save": "no",
    }
    fields: dict[str, str] = {}
    try:
        lines = output.decode("utf-8").splitlines()
    except UnicodeError:
        raise PreflightError("virsh dominfo returned invalid text.") from None
    for line in lines:
        label, _, value = line.partition(":")
        if label not in expected and label not in {"Name", "Autostart Once"}:
            continue
        if label in fields:
            raise PreflightError("virsh dominfo returned duplicate state fields.")
        fields[label] = value.strip()
    for label, value in expected.items():
        if fields.get(label) != value:
            raise PreflightError(f"virsh dominfo did not confirm the required {label} value.")
    if fields.get("Autostart Once", "disable") != "disable":
        raise PreflightError("virsh dominfo reported unsafe one-time autostart state.")
    name = fields.get("Name", "")
    if not _IDENTIFIER.fullmatch(name):
        raise PreflightError("virsh dominfo did not confirm a supported lab domain name.")
    return name


def _parse_pinned_xml(raw: bytes, expected: str, source: str) -> ET.Element:
    if sha256(raw).hexdigest() != expected:
        raise PreflightError(f"The {source} XML differs from the reviewed digest.")
    try:
        xml = raw.decode("utf-8")
        if "<!" in xml or "\x00" in xml or "<?" in xml:
            raise PreflightError(f"The {source} XML contains unsupported declarations.")
        return ET.fromstring(xml)
    except (UnicodeError, ET.ParseError):
        raise PreflightError(f"The {source} XML is malformed or uses an unsupported encoding.") from None


# (Permitted attribute names, leaf text allowed). Unlisted paths and attributes are rejected.
_DOMAIN_XML_RULES = {
    "": ("type", False),
    "name": ("", True),
    "uuid": ("", True),
    "title": ("", True),
    "description": ("", True),
    "memory": ("unit", True),
    "currentMemory": ("unit", True),
    "vcpu": ("placement current", True),
    "os": ("", False),
    "os/type": ("arch machine", True),
    "os/boot": ("dev", False),
    "features": ("", False),
    "features/acpi": ("", False),
    "features/apic": ("", False),
    "features/vmport": ("state", False),
    "cpu": ("mode match check migratable", False),
    "cpu/model": ("fallback vendor_id", True),
    "cpu/topology": ("sockets dies clusters cores threads", False),
    "cpu/feature": ("policy name", False),
    "clock": ("offset", False),
    "clock/timer": ("name tickpolicy present", False),
    "on_poweroff": ("", True),
    "on_reboot": ("", True),
    "on_crash": ("", True),
    "pm": ("", False),
    "pm/suspend-to-mem": ("enabled", False),
    "pm/suspend-to-disk": ("enabled", False),
    "devices": ("", False),
    "devices/emulator": ("", True),
    "devices/disk": ("type device snapshot", False),
    "devices/disk/driver": ("name type cache io discard", False),
    "devices/disk/source": ("file", False),
    "devices/disk/target": ("dev bus", False),
    "devices/disk/backingStore": ("", False),
    "devices/controller": ("type index model ports", False),
    "devices/controller/model": ("name", False),
    "devices/controller/target": ("chassis chassisNr port busNr index hotplug", False),
    "devices/input": ("type bus", False),
    "devices/memballoon": ("model", False),
    "devices/audio": ("id type", False),
    "devices/video": ("", False),
    "devices/video/model": ("type", False),
    "seclabel": ("type model relabel", False),
}
for _address_parent in ("disk", "controller", "memballoon"):
    _DOMAIN_XML_RULES[f"devices/{_address_parent}/address"] = (
        "type domain bus slot function multifunction", False,
    )
_REPEATABLE_DOMAIN_PATHS = frozenset({
    "clock/timer", "cpu/feature", "devices/controller", "devices/input", "seclabel",
})


def _check_elements(
    root: ET.Element,
    rules: Mapping[str, tuple[str, bool]],
    repeatable: frozenset[str] = frozenset(),
) -> None:
    pending = [(root, "")]
    while pending:
        node, path = pending.pop()
        if path not in rules:
            raise PreflightError("The reviewed XML contains an element outside the Blackout profile.")
        attributes, allows_text = rules[path]
        if node.attrib.keys() - set(attributes.split()):
            raise PreflightError("The reviewed XML contains attributes outside the Blackout profile.")
        if ((node.text or "").strip() and not allows_text) or (node.tail or "").strip():
            raise PreflightError("The reviewed XML contains unexpected text in the Blackout profile.")
        seen = set()
        for child in node:
            child_path = f"{path}/{child.tag}" if path else child.tag
            if child_path in seen and child_path not in repeatable:
                raise PreflightError("The reviewed XML contains duplicate Blackout profile elements.")
            seen.add(child_path)
            pending.append((child, child_path))


def _element(root: ET.Element, path: str) -> ET.Element:
    element = root.find(path)
    if element is None:
        raise PreflightError(f"The reviewed XML is missing the required {path} element.")
    return element


def _text(element: ET.Element) -> str:
    return (element.text or "").strip()


def _number(element: ET.Element, maximum: int, value: str | None = None) -> int:
    text = _text(element) if value is None else value
    if not re.fullmatch(r"[0-9]{1,12}", text) or not 0 < int(text) <= maximum:
        raise PreflightError(f"The reviewed {element.tag} value exceeds the Blackout profile or is invalid.")
    return int(text)


def _check_domain(domain: ET.Element, binding: LabBinding, name: str) -> None:
    if domain.tag != "domain" or domain.attrib != {"type": "kvm"}:
        raise PreflightError("The Blackout profile requires inactive KVM domain XML.")
    _check_elements(domain, _DOMAIN_XML_RULES, _REPEATABLE_DOMAIN_PATHS)
    if _text(_element(domain, "uuid")) != binding.domain_uuid or _text(_element(domain, "name")) != name:
        raise PreflightError("The reviewed domain identity does not match the authorized binding.")

    memory = _element(domain, "memory")
    current = _element(domain, "currentMemory")
    if any(item.get("unit") != "KiB" for item in (memory, current)):
        raise PreflightError("The Blackout profile requires memory values in KiB.")
    _number(current, _number(memory, _MAX_MEMORY_KIB))
    vcpu = _element(domain, "vcpu")
    cpu_limit = _number(vcpu, _MAX_VCPUS)
    if "current" in vcpu.attrib:
        _number(vcpu, cpu_limit, vcpu.attrib["current"])

    os_type = _element(domain, "os/type")
    boot = _element(domain, "os/boot")
    machine = os_type.get("machine", "")
    if (
        _text(os_type) != "hvm" or os_type.get("arch") != "x86_64"
        or not re.fullmatch(r"pc-q35-[0-9]+\.[0-9]+(?:\.[0-9]+)?", machine)
        or boot.attrib != {"dev": "hd"}
    ):
        raise PreflightError("The Blackout profile requires a versioned x86_64 Q35 guest booting from disk.")
    if _text(_element(domain, "devices/emulator")) != _QEMU_EMULATOR:
        raise PreflightError("The Blackout profile requires the packaged QEMU emulator path.")

    disk = _element(domain, "devices/disk")
    driver = _element(disk, "driver")
    if (
        disk.get("type") != "file" or disk.get("device") != "disk"
        or disk.get("snapshot", "internal") != "internal"
        or driver.get("name") != "qemu" or driver.get("type") != "qcow2"
        or driver.get("cache") == "unsafe"
        or _element(disk, "source").attrib != {"file": binding.disk_path}
        or _element(disk, "target").attrib != {"dev": "vda", "bus": "virtio"}
    ):
        raise PreflightError("The Blackout profile requires the bound local QCOW2 virtio disk.")

    models = {"pci": {"pcie-root", "pcie-root-port"}, "sata": {None}, "usb": {"none"}}
    for controller in domain.findall("devices/controller"):
        if controller.get("model") not in models.get(controller.get("type", ""), set()):
            raise PreflightError("The reviewed domain declares an unsupported controller.")
    for device in domain.findall("devices/input"):
        if device.get("bus") != "ps2" or device.get("type") not in {"mouse", "keyboard"}:
            raise PreflightError("The reviewed domain declares an unsupported input device.")
    for path, values in (
        ("devices/audio", {"none"}), ("devices/video/model", {"none"}),
        ("devices/memballoon", {"none", "virtio"}),
    ):
        device = domain.find(path)
        attr = "model" if path == "devices/memballoon" else "type"
        if device is not None and device.get(attr) not in values:
            raise PreflightError("The reviewed domain declares an unsupported peripheral.")
    if domain.find("devices/video") is not None:
        _element(domain, "devices/video/model")
    for security_label in domain.findall("seclabel"):
        if (
            security_label.get("type") != "dynamic"
            or security_label.get("model") not in {"apparmor", "selinux", "dac"}
            or security_label.get("relabel") != "yes"
        ):
            raise PreflightError("The reviewed domain overrides the supported default security labeling.")
    for path in ("on_poweroff", "on_reboot", "on_crash"):
        if _text(_element(domain, path)) != "destroy":
            raise PreflightError("The Blackout profile requires guest lifecycle actions to power off.")
    for path in ("pm/suspend-to-mem", "pm/suspend-to-disk"):
        setting = domain.find(path)
        if setting is not None and setting.attrib != {"enabled": "no"}:
            raise PreflightError("The Blackout profile rejects explicit guest suspend support.")


_SNAPSHOT_XML_RULES = {
    "": ("", False),
    "name": ("", True),
    "description": ("", True),
    "state": ("", True),
    "creationTime": ("", True),
    "memory": ("snapshot", False),
    "disks": ("", False),
    "disks/disk": ("name snapshot", False),
}


def _check_snapshot(snapshot: ET.Element, binding: LabBinding, name: str) -> None:
    if snapshot.tag != "domainsnapshot":
        raise PreflightError("The baseline requires libvirt snapshot XML.")
    domain = _element(snapshot, "domain")
    snapshot.remove(domain)
    _check_elements(snapshot, _SNAPSHOT_XML_RULES)
    if (
        _text(_element(snapshot, "name")) != binding.snapshot_name
        or _text(_element(snapshot, "state")) != "shutoff"
        or _element(snapshot, "memory").attrib != {"snapshot": "no"}
        or _element(snapshot, "disks/disk").attrib != {"name": "vda", "snapshot": "internal"}
    ):
        raise PreflightError("The baseline must be the bound powered-off internal disk snapshot.")
    _check_domain(domain, binding, name)
