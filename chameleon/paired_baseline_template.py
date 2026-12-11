# SPDX-License-Identifier: GPL-3.0-or-later
"""Render one blank domain template for a reviewed paired link role."""

import re
from xml.etree import ElementTree as ET

from .simulator_link import LinkEndpoint
from .virtualization import (
    PreflightError, _DISK_PATH, _IDENTIFIER, _MAX_MEMORY_KIB, _MAX_VCPUS, _QEMU_EMULATOR, _canonical_path,
)


_MACHINE = re.compile(r"pc-q35-[0-9]+\.[0-9]+(?:\.[0-9]+)?")
_MIN_MEMORY_MIB = 128


class PairedBaselineTemplateError(PreflightError):
    """The requested template is outside the supported blank domain profile."""


def render_paired_baseline(
    endpoint: LinkEndpoint, *, name: str, disk_path: str, machine: str, memory_mib: int, vcpus: int,
) -> bytes:
    """Render inactive XML. Enroll the actual provider and snapshot XML after review."""
    if type(endpoint) is not LinkEndpoint or endpoint.pci_bus not in (1, 2):
        raise PairedBaselineTemplateError("The baseline template requires a paired endpoint on PCI bus 1 or 2")
    if type(name) is not str or not _IDENTIFIER.fullmatch(name):
        raise PairedBaselineTemplateError("The baseline template requires a bounded domain name")
    if type(disk_path) is not str or not _canonical_path(disk_path) or not _DISK_PATH.fullmatch(disk_path):
        raise PairedBaselineTemplateError("The baseline template requires a canonical absolute .qcow2 path")
    if type(machine) is not str or len(machine) > 64 or not _MACHINE.fullmatch(machine):
        raise PairedBaselineTemplateError("The baseline template requires a versioned x86-64 Q35 machine")
    if (
        type(memory_mib) is not int or not _MIN_MEMORY_MIB <= memory_mib <= _MAX_MEMORY_KIB // 1024
        or type(vcpus) is not int or not 1 <= vcpus <= _MAX_VCPUS
    ):
        raise PairedBaselineTemplateError("The baseline template requires bounded memory and vCPU settings")

    domain = ET.Element("domain", type="kvm")
    ET.SubElement(domain, "name").text = name
    ET.SubElement(domain, "uuid").text = endpoint.domain_uuid
    memory = str(memory_mib * 1024)
    ET.SubElement(domain, "memory", unit="KiB").text = memory
    ET.SubElement(domain, "currentMemory", unit="KiB").text = memory
    ET.SubElement(domain, "vcpu", placement="static").text = str(vcpus)
    os_element = ET.SubElement(domain, "os")
    ET.SubElement(os_element, "type", arch="x86_64", machine=machine).text = "hvm"
    ET.SubElement(os_element, "boot", dev="hd")
    features = ET.SubElement(domain, "features")
    ET.SubElement(features, "acpi")
    ET.SubElement(features, "apic")
    ET.SubElement(features, "vmport", state="off")
    ET.SubElement(domain, "cpu", mode="host-passthrough", check="none", migratable="on")
    ET.SubElement(domain, "clock", offset="utc")
    for event in ("poweroff", "reboot", "crash"):
        ET.SubElement(domain, f"on_{event}").text = "destroy"
    power = ET.SubElement(domain, "pm")
    ET.SubElement(power, "suspend-to-mem", enabled="no")
    ET.SubElement(power, "suspend-to-disk", enabled="no")

    devices = ET.SubElement(domain, "devices")
    ET.SubElement(devices, "emulator").text = _QEMU_EMULATOR
    disk = ET.SubElement(devices, "disk", type="file", device="disk", snapshot="internal")
    ET.SubElement(disk, "driver", name="qemu", type="qcow2", cache="none")
    ET.SubElement(disk, "source", file=disk_path)
    ET.SubElement(disk, "target", dev="vda", bus="virtio")
    disk_bus = 2 if endpoint.pci_bus == 1 else 1
    ET.SubElement(disk, "address", type="pci", domain="0x0000", bus=f"0x{disk_bus:02x}", slot="0x00", function="0x0")
    ET.SubElement(devices, "controller", type="usb", index="0", model="none")
    ET.SubElement(devices, "controller", type="pci", index="0", model="pcie-root")
    for index, port, slot in (("1", "0x10", "0x02"), ("2", "0x18", "0x03")):
        controller = ET.SubElement(devices, "controller", type="pci", index=index, model="pcie-root-port")
        ET.SubElement(controller, "model", name="pcie-root-port")
        ET.SubElement(controller, "target", chassis=index, port=port, hotplug="off")
        ET.SubElement(controller, "address", type="pci", domain="0x0000", bus="0x00", slot=slot, function="0x0")
    ET.SubElement(devices, "audio", id="1", type="none")
    ET.SubElement(ET.SubElement(devices, "video"), "model", type="none")
    ET.SubElement(devices, "watchdog", model="itco", action="poweroff")
    ET.SubElement(devices, "memballoon", model="none")
    ET.indent(domain)
    return ET.tostring(domain, encoding="utf-8") + b"\n"
