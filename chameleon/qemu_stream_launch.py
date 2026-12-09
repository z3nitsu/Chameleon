# SPDX-License-Identifier: GPL-3.0-or-later
"""Static launch metadata for the reviewed QEMU 11 inherited Unix stream NIC."""

from dataclasses import dataclass
from hashlib import sha256
import re

from .network_frames import valid_unicast_mac
from .probe_profile import _LOCAL_PATH
from .qemu_runtime import (
    QemuRuntimeError, _FLAGS, _MAX_ARGV, _MAX_NUMBER, _VALUE_OPTIONS, _bound_bytes, _check_argv,
    _integer, _json_option, _properties,
)
from .virtualization import LabBinding, _IDENTIFIER


_NETDEV_ID = "hostnet0"
_NIC_ID = "net0"
_PCI_BUS = "pcie.0"
_ROOT_PCI_ADDRESS = re.compile(r"(?:0x)?([0-9a-fA-F]{1,2})(?:\.(?:0x)?[0-7])?")
# QEMU v11.0.0, hw/net/virtio-net.c:virtio_net_properties. Pin these in
# both directions, including segmentation, receive metadata and tunnel GSO.
_DISABLED_FEATURES = (
    "csum", "guest_csum", "gso", "guest_tso4", "guest_tso6", "guest_ecn", "guest_ufo",
    "host_tso4", "host_tso6", "host_ecn", "host_ufo", "mrg_rxbuf", "ctrl_guest_offloads",
    "mq", "rss", "hash", "guest_rsc_ext", "guest_uso4", "guest_uso6", "host_uso",
    "host_tunnel", "host_tunnel_csum", "guest_tunnel", "guest_tunnel_csum",
)


class QemuStreamLaunchError(QemuRuntimeError):
    """QEMU arguments did not match the enrolled stream launch profile."""


@dataclass(frozen=True, slots=True)
class QemuStreamLaunchFacts:
    """Properties of the inspected argv, prior to any live provider checks."""

    domain_uuid: str
    active_id: int | None
    argv_sha256: str
    backend_fd: int
    guest_mac: bytes
    pci_slot: int
    monitor_fd: int | None = None


@dataclass(frozen=True, slots=True)
class QemuStreamLaunchProfile:
    """Enrolled inputs for checking the live or saved QEMU launch argv."""

    binding: LabBinding
    domain_name: str
    active_id: int | None
    kernel_path: str
    initrd_path: str
    kernel_cmdline: str
    expected_mac: bytes
    expected_backend_fd: int
    pci_slot: int
    expected_monitor_fd: int | None = None

    def inspect(self, argv: bytes) -> QemuStreamLaunchFacts:
        return inspect_qemu_stream_launch(
            argv=argv, binding=self.binding, domain_name=self.domain_name, active_id=self.active_id,
            kernel_path=self.kernel_path, initrd_path=self.initrd_path, kernel_cmdline=self.kernel_cmdline,
            expected_mac=self.expected_mac, expected_backend_fd=self.expected_backend_fd, pci_slot=self.pci_slot,
            expected_monitor_fd=self.expected_monitor_fd,
        )


def _check_other_device(props: dict[str, object], pci_slot: int) -> None:
    if props.get("id") in (_NIC_ID, _NETDEV_ID, _PCI_BUS) or any(
        props.get(name) in (_NIC_ID, _NETDEV_ID) for name in ("bus", "chardev", "drive")
    ):
        raise QemuStreamLaunchError("Another QEMU device uses the enrolled stream or NIC alias.")
    if props.get("bus", _PCI_BUS) != _PCI_BUS or "addr" not in props:
        return
    address = props["addr"]
    match = _ROOT_PCI_ADDRESS.fullmatch(address) if type(address) is str else None
    if match is None or int(match[1], 16) > 31:
        raise QemuStreamLaunchError("Another QEMU device has an unsupported root PCI address.")
    if int(match[1], 16) == pci_slot:
        raise QemuStreamLaunchError("Another QEMU device uses the enrolled stream NIC PCI slot.")


def _project_baseline(
    argv: bytes, guest_mac: bytes, backend_fd: int, pci_slot: int,
) -> tuple[bytes, int | None]:
    if type(argv) is not bytes:
        raise QemuStreamLaunchError("QEMU launch arguments must be saved bytes.")
    _bound_bytes(argv, _MAX_ARGV)
    if not argv.endswith(b"\0"):
        raise QemuStreamLaunchError("QEMU launch arguments are missing the terminal delimiter.")
    try:
        words = argv[:-1].decode("ascii").split("\0")
    except UnicodeError:
        raise QemuStreamLaunchError("QEMU launch arguments contain unsupported bytes.") from None
    if any(not word or not word.isprintable() for word in words):
        raise QemuStreamLaunchError("QEMU launch arguments contain an empty or malformed field.")

    backend = {
        "type": "stream", "id": _NETDEV_ID, "server": False,
        "addr": {"type": "fd", "str": str(backend_fd)}, "reconnect-ms": 0,
    }
    nic = {
        "driver": "virtio-net-pci", "id": _NIC_ID, "netdev": _NETDEV_ID,
        "mac": guest_mac.hex(":"), "bus": _PCI_BUS, "addr": f"0x{pci_slot:x}", "host_mtu": 1500,
        **dict.fromkeys(_DISABLED_FEATURES, False),
    }
    baseline = words[:1]
    backend_seen = False
    nic_seen = False
    monitor_fd = None
    required_options = {"-S", "-machine", "-sandbox"}
    remaining = iter(words[1:])
    for option in remaining:
        required_options.discard(option)
        if option in _FLAGS:
            baseline.append(option)
            continue
        if option == "-nic" or (option != "-netdev" and option not in _VALUE_OPTIONS):
            raise QemuStreamLaunchError("QEMU launch has an unsupported option or additional network backend.")
        value = next(remaining, "")
        if not value or value.startswith("-"):
            raise QemuStreamLaunchError("QEMU launch option is missing an unambiguous value.")
        if option == "-netdev":
            props = _json_option(value)
            if (
                backend_seen or props != backend or props["server"] is not False
                or type(props["reconnect-ms"]) is not int
            ):
                raise QemuStreamLaunchError("QEMU requires the exact inherited-FD stream backend with reconnect disabled.")
            backend_seen = True
            continue
        if option == "-device":
            props = _json_option(value)
            if props.get("driver") == "virtio-net-pci":
                if (
                    nic_seen or props != nic or type(props["host_mtu"]) is not int
                    or any(props[feature] is not False for feature in _DISABLED_FEATURES)
                ):
                    raise QemuStreamLaunchError("QEMU stream NIC differs from the enrolled MAC, slot or feature profile.")
                nic_seen = True
                continue
            _check_other_device(props, pci_slot)
        elif option == "-chardev" and value.startswith("socket,"):
            monitor = _properties(value.split(",")[1:])
            monitor_fd = _integer(monitor.get("fd", ""), minimum=3)
        baseline.extend((option, value))
    if required_options or not backend_seen or not nic_seen:
        raise QemuStreamLaunchError("QEMU launch is missing the reviewed startup flags, stream backend or NIC.")
    return "\0".join((*baseline, "")).encode("ascii"), monitor_fd


def inspect_qemu_stream_launch(
    *, argv: bytes, binding: LabBinding, domain_name: str, active_id: int | None, kernel_path: str,
    initrd_path: str, kernel_cmdline: str, expected_mac: bytes, expected_backend_fd: int, pci_slot: int,
    expected_monitor_fd: int | None = None,
) -> QemuStreamLaunchFacts:
    """Inspect bounded saved argv against one enrolled Q35 stream launch.

    The caller must independently establish the exact live process generation,
    paused state, device graph, descriptor ownership, and private Unix peer.
    An enrolled connected monitor uses its own inherited descriptor in client
    mode. Only that mode produces a monitor slot for reciprocal peer checks.
    """
    if (
        type(binding) is not LabBinding or type(domain_name) is not str or not _IDENTIFIER.fullmatch(domain_name)
        or (active_id is None and expected_monitor_fd is None)
        or (active_id is not None and (type(active_id) is not int or not 0 < active_id <= _MAX_NUMBER))
    ):
        raise QemuStreamLaunchError("QEMU stream launch requires the enrolled domain identity.")
    if any(
        type(path) is not str or len(path) > 4096 or not _LOCAL_PATH.fullmatch(path)
        or any(part in {".", ".."} for part in path.split("/"))
        for path in (kernel_path, initrd_path)
    ) or len({kernel_path, initrd_path, binding.disk_path}) != 3:
        raise QemuStreamLaunchError("QEMU stream launch requires distinct enrolled direct boot paths.")
    if type(kernel_cmdline) is not str or not 0 < len(kernel_cmdline) <= 4096 or not kernel_cmdline.isprintable():
        raise QemuStreamLaunchError("QEMU stream launch requires the enrolled direct boot command line.")
    # Q35 reserves slot zero for the host bridge and slot 31 for the southbridge.
    if (
        not valid_unicast_mac(expected_mac) or type(expected_backend_fd) is not int
        or not 3 <= expected_backend_fd <= _MAX_NUMBER or type(pci_slot) is not int or not 1 <= pci_slot <= 30
        or (expected_monitor_fd is not None and
            (type(expected_monitor_fd) is not int or not 3 <= expected_monitor_fd <= _MAX_NUMBER))
    ):
        raise QemuStreamLaunchError("QEMU stream launch requires the enrolled MAC, descriptor and root PCI slot.")

    try:
        projected, monitor_fd = _project_baseline(argv, expected_mac, expected_backend_fd, pci_slot)
        _, serial_fd = _check_argv(
            projected, binding, domain_name, active_id, kernel_path, initrd_path, kernel_cmdline,
            connected_monitor_fd=expected_monitor_fd,
        )
    except QemuStreamLaunchError:
        raise
    except QemuRuntimeError as exc:
        raise QemuStreamLaunchError(str(exc)) from exc
    if expected_backend_fd in (serial_fd, monitor_fd):
        raise QemuStreamLaunchError("QEMU stream backend shares the serial or provider monitor descriptor.")
    return QemuStreamLaunchFacts(
        binding.domain_uuid, active_id, sha256(argv).hexdigest(), expected_backend_fd, expected_mac, pci_slot,
        expected_monitor_fd,
    )
