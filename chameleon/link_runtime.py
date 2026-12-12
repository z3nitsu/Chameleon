# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect captured QEMU argv and TAP fdinfo for an enrolled connected endpoint."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from hashlib import sha256

from .probe_profile import (
    NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE, PROBE_KERNEL_COMMAND_LINE, SIMULATOR_PAIRED_KERNEL_COMMAND_LINE, _LOCAL_PATH,
)
from .qemu_runtime import (
    QemuRuntimeError, _FLAGS, _MAX_ARGV, _MAX_NUMBER, _VALUE_OPTIONS, _bound_bytes, _check_argv,
    _integer, _json_option, _properties,
)
from .simulator_link import LinkEndpoint, LinkEndpointProjection, SimulatorLinkError
from .virtualization import LabBinding, PreflightError, _IDENTIFIER, _MAX_XML_BYTES, _parse_xml


_MAX_FDINFO = 512
# Linux fcntl UAPI access bits for the reviewed x86-64 provider.
_LINUX_O_ACCMODE = 0o3
_LINUX_O_RDWR = 0o2
_SHA256 = re.compile(r"[0-9a-f]{64}")
_NIC_ALIAS = "net0"
_NETDEV_ALIAS = "hostnet0"


class LinkRuntimeError(PreflightError):
    """Captured data does not establish the supported connected QEMU invocation."""


@dataclass(frozen=True, slots=True)
class LinkRuntimeArguments:
    """Checked argv facts from the supplied bytes, usable to select the expected TAP fdinfo entry."""

    domain_uuid: str
    active_id: int
    domain_xml_sha256: str
    argv_sha256: str
    tap_name: str
    tap_fd: int
    nic_alias: str
    netdev_alias: str
    mac_address: str
    pci_address: tuple[int, int, int, int]


@dataclass(frozen=True, slots=True)
class LinkRuntimeFacts:
    """Matched saved invocation and descriptor data, without a process or link observation."""

    arguments: LinkRuntimeArguments
    fdinfo_sha256: str
    zero_position_sha256: str | None = field(default=None, kw_only=True)
    scope: str = field(default="connected-link-runtime-bytes", init=False)
    live_containment_verified: bool = field(default=False, init=False)

    @property
    def identity(self) -> tuple[LinkRuntimeArguments, str]:
        """Compare stable descriptor fields while retaining the exact sample digest."""
        return self.arguments, self.zero_position_sha256 or self.fdinfo_sha256


def _expected_port(endpoint: LinkEndpointProjection, domain_name: str, pci_bus: int) -> dict[str, object]:
    try:
        _bound_bytes(endpoint.domain_without_interface, _MAX_XML_BYTES)
        domain = _parse_xml(endpoint.domain_without_interface, "connected domain projection")
    except PreflightError as exc:
        raise LinkRuntimeError("Connected runtime inspection requires a bounded active XML projection") from exc
    if (
        domain.tag != "domain" or domain.attrib != {"type": "kvm", "id": str(endpoint.active_id)}
        or domain.findtext("uuid") != endpoint.domain_uuid or domain.findtext("name") != domain_name
    ):
        raise LinkRuntimeError("The connected runtime identity differs from its active XML projection")
    controllers = domain.findall(f"devices/controller[@type='pci'][@index='{pci_bus}']")
    if len(controllers) != 1 or controllers[0].get("model") != "pcie-root-port":
        raise LinkRuntimeError("Connected runtime inspection requires the enrolled PCIe root port in the projection")
    controller = controllers[0]
    targets = controller.findall("target")
    addresses = controller.findall("address")
    alias = f"pci.{pci_bus}"
    aliases = controller.findall("alias")
    if len(aliases) > 1 or (aliases and aliases[0].attrib != {"name": alias}):
        raise LinkRuntimeError("The projected PCIe root port uses an unsupported QEMU alias")
    models = controller.findall("model")
    if len(models) > 1 or (models and models[0].attrib != {"name": "pcie-root-port"}):
        raise LinkRuntimeError("The projected PCIe root port uses an unsupported QEMU device model")
    if len(targets) != 1 or len(addresses) != 1:
        raise LinkRuntimeError("The projected PCIe root port lacks its explicit target or upstream address")
    target = targets[0].attrib
    address = addresses[0].attrib
    port = target.get("port", "")
    if target.get("hotplug") != "off":
        raise LinkRuntimeError("The projected PCIe root port must explicitly disable hotplug")
    if (
        target.keys() != {"chassis", "port", "hotplug"} or not re.fullmatch(r"0x[0-9a-f]{1,2}", port)
        or address.keys() != {"type", "domain", "bus", "slot", "function"}
        or address["type"] != "pci" or address["domain"] != "0x0000" or address["bus"] != "0x00"
        or address["function"] != "0x0" or not re.fullmatch(r"0x(?:0[1-9a-f]|1[0-9a-f])", address["slot"])
    ):
        raise LinkRuntimeError("The projected PCIe root port uses an unsupported native target or upstream address")
    chassis = _integer(target["chassis"], minimum=1)
    if chassis > 255:
        raise LinkRuntimeError("The projected PCIe root port chassis is outside the reviewed profile")
    return {
        "driver": "pcie-root-port", "id": alias, "bus": "pcie.0", "addr": f"0x{int(address['slot'], 16):x}",
        "port": int(port, 16), "chassis": chassis, "hotplug": False,
    }


def _project_argv(
    raw: bytes, endpoint: LinkEndpointProjection, expected_port: dict[str, object],
) -> tuple[bytes, int, set[int]]:
    _bound_bytes(raw, _MAX_ARGV)
    if not raw.endswith(b"\0"):
        raise LinkRuntimeError("Connected QEMU arguments are missing their terminal delimiter")
    try:
        argv = raw[:-1].decode("ascii").split("\0")
    except UnicodeDecodeError:
        raise LinkRuntimeError("Connected QEMU arguments contain unsupported bytes") from None
    if any(not word or not word.isprintable() for word in argv):
        raise LinkRuntimeError("Connected QEMU arguments contain an empty or malformed field")
    projected = argv[:1]
    tap_fd: int | None = None
    device_seen = False
    port_seen = False
    sandbox_seen = False
    monitor_fds: set[int] = set()
    bus = expected_port["id"]
    nic = {
        "driver": "virtio-net-pci", "id": _NIC_ALIAS, "netdev": _NETDEV_ALIAS,
        "mac": endpoint.mac_address, "bus": bus, "addr": "0x0",
    }
    remaining = iter(argv[1:])
    for option in remaining:
        if option in _FLAGS:
            projected.append(option)
            continue
        if option == "-nic" or (option != "-netdev" and option not in _VALUE_OPTIONS):
            raise LinkRuntimeError("Connected QEMU arguments contain an unsupported option or network form")
        value = next(remaining, "")
        if not value or value.startswith("-"):
            raise LinkRuntimeError("Connected QEMU option is missing an unambiguous value")
        if option == "-netdev":
            props = _json_option(value)
            fd = props.get("fd")
            if (
                tap_fd is not None or props.keys() != {"type", "id", "fd"} or props["type"] != "tap"
                or props["id"] != _NETDEV_ALIAS or not isinstance(fd, str)
            ):
                raise LinkRuntimeError("Connected QEMU requires exactly one native one-FD TAP backend")
            tap_fd = _integer(fd, minimum=3)
            continue
        if option == "-device":
            props = _json_option(value)
            if props.get("driver") == "virtio-net-pci":
                if device_seen or props != nic:
                    raise LinkRuntimeError("The virtio-net device differs from the enrolled alias, MAC or PCI slot")
                device_seen = True
                continue
            if props.get("id") == bus:
                if (
                    port_seen or props != expected_port or type(props.get("port")) is not int
                    or type(props.get("chassis")) is not int or props.get("hotplug") is not False
                ):
                    raise LinkRuntimeError("The QEMU root port differs from the enrolled XML projection")
                port_seen = True
            elif props.get("bus") == bus or props.get("id") in (_NIC_ALIAS, _NETDEV_ALIAS):
                raise LinkRuntimeError("An extra QEMU device uses the dedicated PCI bus or connection alias")
        if option == "-chardev" and value.startswith("socket,"):
            monitor = _properties(value.split(",")[1:])
            monitor_fds.add(_integer(monitor.get("fd", ""), minimum=3))
        elif option == "-sandbox":
            # The shared argv check verifies the exact value and rejects duplicates.
            sandbox_seen = True
        projected.extend((option, value))
    if tap_fd is None or not device_seen or not port_seen:
        raise LinkRuntimeError("Connected QEMU arguments are missing the enrolled TAP, NIC or root port")
    if not sandbox_seen:
        raise LinkRuntimeError("Connected QEMU requires the explicit sandbox launch option")
    return "\0".join((*projected, "")).encode("ascii"), tap_fd, monitor_fds


def inspect_link_argv(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, argv: bytes, domain_name: str,
    kernel_path: str, initrd_path: str,
) -> LinkRuntimeArguments:
    """Check saved argv and identify the only fdinfo entry an anchored reader needs.

    The caller independently verifies the active projection, boot bytes, and
    process generation. The first profile accepts libvirt 12's native JSON forms
    and a Q35 PCIe root port on the root bus with explicitly disabled hotplug.
    The explicit reviewed QEMU sandbox launch option is required.
    Legacy syntax, additional TAP queues, vhost, host paths and scripts are
    outside this profile.
    """
    return _inspect_link_argv(
        endpoint, binding, argv=argv, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
        kernel_cmdline=PROBE_KERNEL_COMMAND_LINE,
    )


def inspect_paired_simulator_link_argv(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, argv: bytes, domain_name: str,
    kernel_path: str, initrd_path: str,
) -> LinkRuntimeArguments:
    """Check saved argv for the enrolled simulator and its exact paired boot line."""
    return _inspect_link_argv(
        endpoint, binding, argv=argv, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
        kernel_cmdline=SIMULATOR_PAIRED_KERNEL_COMMAND_LINE,
    )


def inspect_network_smoke_paired_link_argv(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, argv: bytes, domain_name: str,
    kernel_path: str, initrd_path: str,
) -> LinkRuntimeArguments:
    """Check saved argv for the caller's enrolled analysis projection and fixed paired boot."""
    return _inspect_link_argv(
        endpoint, binding, argv=argv, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
        kernel_cmdline=NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE,
    )


def _inspect_link_argv(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, argv: bytes, domain_name: str,
    kernel_path: str, initrd_path: str, kernel_cmdline: str,
) -> LinkRuntimeArguments:
    if (
        not isinstance(endpoint, LinkEndpointProjection) or not isinstance(binding, LabBinding)
        or endpoint.domain_uuid != binding.domain_uuid or endpoint.alias != _NIC_ALIAS
        or type(endpoint.active_id) is not int or not 0 < endpoint.active_id <= _MAX_NUMBER
        or not isinstance(endpoint.domain_xml_sha256, str) or not _SHA256.fullmatch(endpoint.domain_xml_sha256)
        or not isinstance(domain_name, str) or not _IDENTIFIER.fullmatch(domain_name)
    ):
        raise LinkRuntimeError("Connected QEMU inspection requires a bound active XML projection")
    pci = endpoint.pci_address
    if (
        not isinstance(pci, tuple) or len(pci) != 4 or any(type(part) is not int for part in pci)
        or (pci[0], pci[2], pci[3]) != (0, 0, 0)
    ):
        raise LinkRuntimeError("The active XML projection lacks the enrolled interface PCI tuple")
    if any(
        not isinstance(path, str) or len(path) > 4096 or not _LOCAL_PATH.fullmatch(path)
        or any(part in {".", ".."} for part in path.split("/"))
        for path in (kernel_path, initrd_path)
    ) or len({kernel_path, initrd_path, binding.disk_path}) != 3:
        raise LinkRuntimeError("Connected QEMU inspection requires distinct enrolled direct-boot paths")
    try:
        LinkEndpoint(endpoint.domain_uuid, endpoint.tap_name, endpoint.mac_address, pci_bus=pci[1])
        root_port = _expected_port(endpoint, domain_name, pci[1])
        projected, tap_fd, monitor_fds = _project_argv(argv, endpoint, root_port)
        _, serial_fd = _check_argv(
            projected, binding, domain_name, endpoint.active_id, kernel_path, initrd_path, kernel_cmdline,
        )
    except (QemuRuntimeError, SimulatorLinkError) as exc:
        raise LinkRuntimeError(str(exc)) from exc
    if tap_fd == serial_fd or tap_fd in monitor_fds:
        raise LinkRuntimeError("The TAP descriptor conflicts with the reviewed serial or monitor descriptor")
    return LinkRuntimeArguments(
        endpoint.domain_uuid, endpoint.active_id, endpoint.domain_xml_sha256, sha256(argv).hexdigest(),
        endpoint.tap_name, tap_fd, _NIC_ALIAS, _NETDEV_ALIAS, endpoint.mac_address, pci,
    )


def _check_fdinfo(raw: bytes, tap_name: str, *, after_resume: bool) -> str | None:
    if not isinstance(raw, bytes) or not 0 < len(raw) <= _MAX_FDINFO:
        raise LinkRuntimeError("TAP fdinfo must be bounded nonempty bytes")
    # Linux prints four generic headers before the tun driver's exact iff field.
    pattern = (
        rb"pos:\t(?P<position>0|[1-9][0-9]{0,9})\nflags:\t(?P<flags>0[0-7]{1,11})\n"
        rb"mnt_id:\t[0-9]{1,10}\nino:\t[0-9]{1,20}\niff:\t"
    )
    match = re.fullmatch(pattern + re.escape(tap_name.encode("ascii")) + rb"\n", raw)
    if match is None:
        raise LinkRuntimeError("The saved TAP fdinfo does not name the enrolled interface in the reviewed kernel format")
    if (int(match["flags"], 8) & _LINUX_O_ACCMODE) != _LINUX_O_RDWR:
        raise LinkRuntimeError("The saved TAP fdinfo must report read-write descriptor access")
    if match["position"] == b"0":
        return None
    # Linux tun_chr_read_iter records the last successful packet read length
    # in ki_pos. Only a resumed guest may have advanced this field.
    if after_resume is not True or int(match["position"]) > _MAX_NUMBER:
        raise LinkRuntimeError("The TAP position is outside the expected packet read profile")
    return sha256(b"pos:\t0" + raw[match.end("position"):]).hexdigest()


def inspect_link_runtime(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, argv: bytes, fdinfo_fd: int, fdinfo: bytes,
    domain_name: str, kernel_path: str, initrd_path: str,
) -> LinkRuntimeFacts:
    """Match saved descriptor bytes labelled by the caller to the exact argv FD.

    The tun fdinfo interface name does not identify TAP versus TUN or establish
    current bridge membership. The caller must check live FD and process
    lifetime, TAP kind, and the scoped host topology separately.
    """
    arguments = inspect_link_argv(
        endpoint, binding, argv=argv, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
    )
    return _match_link_fdinfo(arguments, fdinfo_fd=fdinfo_fd, fdinfo=fdinfo)


def inspect_paired_simulator_link_runtime(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, argv: bytes, fdinfo_fd: int, fdinfo: bytes,
    domain_name: str, kernel_path: str, initrd_path: str,
) -> LinkRuntimeFacts:
    """Match saved TAP fdinfo to the fixed paired simulator invocation."""
    arguments = inspect_paired_simulator_link_argv(
        endpoint, binding, argv=argv, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
    )
    return _match_link_fdinfo(arguments, fdinfo_fd=fdinfo_fd, fdinfo=fdinfo)


def inspect_network_smoke_paired_link_runtime(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, argv: bytes, fdinfo_fd: int, fdinfo: bytes,
    domain_name: str, kernel_path: str, initrd_path: str,
) -> LinkRuntimeFacts:
    """Match saved TAP fdinfo to the fixed paired analysis fixture invocation."""
    arguments = inspect_network_smoke_paired_link_argv(
        endpoint, binding, argv=argv, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
    )
    return _match_link_fdinfo(arguments, fdinfo_fd=fdinfo_fd, fdinfo=fdinfo)


def _match_link_fdinfo(
    arguments: LinkRuntimeArguments, *, fdinfo_fd: int, fdinfo: bytes, after_resume: bool = False,
) -> LinkRuntimeFacts:
    if type(fdinfo_fd) is not int or fdinfo_fd != arguments.tap_fd:
        raise LinkRuntimeError("The labelled fdinfo descriptor differs from the QEMU TAP argument")
    normalized = _check_fdinfo(fdinfo, arguments.tap_name, after_resume=after_resume)
    return LinkRuntimeFacts(arguments, sha256(fdinfo).hexdigest(), zero_position_sha256=normalized)
