# SPDX-License-Identifier: GPL-3.0-or-later
"""Compile the fixed diskless direct QEMU launch for an owned lab guest."""

import json

from .network_frames import valid_unicast_mac
from .qemu_batch_journal import BatchOwner
from .qemu_runtime import _MAX_NUMBER
from .qemu_stream_launch import (
    NATIVE_QEMU_BIOS, QemuStreamLaunchError, QemuStreamLaunchProfile, _DEFAULT_NATIVE_QEMU_VERSION, _DISABLED_FEATURES,
    _NATIVE_BOOT_COMMAND_LINES, _NETDEV_ID, _NIC_ID, _PCI_BUS, _native_qemu_machine, _stream_binding_is_supported,
)
from .virtualization import _MAX_MEMORY_KIB, _MAX_VCPUS, _QEMU_EMULATOR


_SANDBOX = "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"


def build_direct_qemu_argv(
    owner: BatchOwner, profile: QemuStreamLaunchProfile, *, serial_fd: int, vcpus: int, memory_mib: int,
) -> tuple[str, ...]:
    """Return validated arguments for one durably owned, paused launch.

    The provider supplies the journal-issued owner, holds the deployment lease,
    and pins the executable and boot files. It owns the output-only serial
    descriptor and both private socket pairs, checks the live process, and
    bounds startup and cleanup separately.
    """
    if (
        type(owner) is not BatchOwner or type(profile) is not QemuStreamLaunchProfile
        or profile.active_id is not None or not _stream_binding_is_supported(profile.binding, None)
    ):
        raise QemuStreamLaunchError("Direct QEMU launch requires a durable owner and reviewed launch profile")
    name = f"chameleon-{owner.launch_id}"
    if profile.domain_name != name or profile.binding.domain_uuid != owner.member.domain_uuid:
        raise QemuStreamLaunchError("Direct QEMU launch profile differs from the durable owner")
    if type(profile.kernel_cmdline) is not str or profile.kernel_cmdline not in _NATIVE_BOOT_COMMAND_LINES:
        raise QemuStreamLaunchError("Direct QEMU launch requires a reviewed diskless guest boot command line")
    if profile.firmware_directory is None:
        raise QemuStreamLaunchError("Direct QEMU launch requires the enrolled firmware directory")
    version = _DEFAULT_NATIVE_QEMU_VERSION if profile.native_qemu_version is None else profile.native_qemu_version
    machine = _native_qemu_machine(version)
    if type(vcpus) is not int or not 1 <= vcpus <= _MAX_VCPUS:
        raise QemuStreamLaunchError("Direct QEMU launch requires one or two vCPUs")
    if type(memory_mib) is not int or not 128 <= memory_mib <= _MAX_MEMORY_KIB // 1024:
        raise QemuStreamLaunchError("Direct QEMU launch requires between 128 and 3072 MiB of memory")
    backend_fd, monitor_fd = profile.expected_backend_fd, profile.expected_monitor_fd
    descriptors = (serial_fd, backend_fd, monitor_fd)
    if any(type(fd) is not int or not 3 <= fd <= _MAX_NUMBER for fd in descriptors) or len(set(descriptors)) != 3:
        raise QemuStreamLaunchError("Direct QEMU launch requires distinct serial, Ethernet and monitor descriptors")
    if not valid_unicast_mac(profile.expected_mac) or type(profile.pci_slot) is not int or not 1 <= profile.pci_slot <= 30:
        raise QemuStreamLaunchError("Direct QEMU launch requires the enrolled guest MAC and Q35 PCI slot")

    backend = {
        "type": "stream", "id": _NETDEV_ID, "server": False,
        "addr": {"type": "fd", "str": str(backend_fd)}, "reconnect-ms": 0,
    }
    nic = {
        "driver": "virtio-net-pci", "id": _NIC_ID, "netdev": _NETDEV_ID, "mac": profile.expected_mac.hex(":"),
        "bus": _PCI_BUS, "addr": f"0x{profile.pci_slot:x}", "host_mtu": 1500, "romfile": "",
        **dict.fromkeys(_DISABLED_FEATURES, False),
    }
    serial = {"driver": "isa-serial", "id": "serial0", "chardev": "charserial0"}
    argv = (
        _QEMU_EMULATOR,
        "-S", "-nodefaults", "-no-user-config",
        "-display", "none",
        "-name", f"guest={name}",
        "-uuid", owner.member.domain_uuid,
        "-machine", f"{machine},usb=off,vmport=off,dump-guest-core=off,acpi=on",
        "-accel", "kvm",
        "-cpu", "host",
        "-m", f"size={memory_mib}M",
        "-smp", f"{vcpus},sockets=1,cores={vcpus},threads=1",
        "-sandbox", _SANDBOX,
        "-L", profile.firmware_directory,
        "-bios", NATIVE_QEMU_BIOS,
        "-kernel", profile.kernel_path,
        "-initrd", profile.initrd_path,
        "-append", profile.kernel_cmdline,
        "-add-fd", f"set=0,fd={serial_fd},opaque=serial0-source",
        "-chardev", "file,id=charserial0,path=/dev/fdset/0,append=on",
        "-device", json.dumps(serial, separators=(",", ":")),
        "-chardev", f"socket,id=charmonitor,fd={monitor_fd},server=off",
        "-mon", "chardev=charmonitor,id=monitor,mode=control",
        "-netdev", json.dumps(backend, separators=(",", ":")),
        "-device", json.dumps(nic, separators=(",", ":")),
    )
    try:
        raw = "\0".join((*argv, "")).encode("ascii")
    except (TypeError, UnicodeEncodeError) as exc:
        raise QemuStreamLaunchError("Direct QEMU launch arguments must be canonical ASCII") from exc
    profile.inspect(raw)
    return argv
