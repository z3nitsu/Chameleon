# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode the operator's private enrollment for one native UDP probe pair."""

import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import cast

from .boot_artifacts import BootArtifactsPolicy, _canonical_path
from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .console_capture import LogIdentity
from .controller import ContainmentRejected
from .link_topology import NetworkNamespaceIdentity
from .network_attribution import NetworkAttributor, NetworkEnvironmentBindings
from .network_environment import NetworkEnvironmentPlan, validate_network_environment
from .probe_profile import UDP_PEER_PROBE_KERNEL_COMMAND_LINE
from .qemu_batch_journal import BatchMember
from .qemu_native_firmware import parse_native_qemu_firmware
from .qemu_native_launcher import NativeQemuGuest, NativeQemuLaunchPolicy
from .qemu_native_state import NativeQemuStateEnrollment
from .qemu_stream_launch import NativeQemuBinding
from .qemu_udp_peer_qualification import NativeUdpProbeGuest, _reviewed_udp_peer_inputs
from .qemu_udp_probe_consoles import NativeUdpProbeConsole
from .scoped_route_probe_receipt import ScopedRouteProbeReceipt
from .smoke_cli import _BOOT_FIELDS, _boot_pin, _fields, _read_operator_file
from .udp_peer_probe_trace import decode_udp_probe_port


_CONFIG_FIELDS = frozenset({"version", "topology_sha256", "state", "policy", "namespace", "sender", "receiver"})
_STATE_FIELDS = frozenset({"root", "uid", "device", "directory_inode", "journal_inode", "deployment_sha256"})
_POLICY_FIELDS = frozenset({
    "executable_sha256", "uid", "apparmor_profile", "serial_limit_bytes", "max_vcpus", "max_memory_mib",
    "qemu_version",
})
_NAMESPACE_FIELDS = frozenset({"boot_id", "device", "inode"})
_GUEST_FIELDS = frozenset({"port", "domain_uuid", "boot_artifacts", "image", "console", "vcpus", "memory_mib", "pci_slot"})
_IMAGE_FIELDS = frozenset({
    "kernel_command_line", "machine_id", "environment_sha256", "routes_sha256", "busybox_sha256",
    "runtime_manifest_sha256", "init_sha256", "archive_sha256", "archive_bytes", "udp_probe_sha256",
})
_CONSOLE_FIELDS = frozenset({"path", "identity", "directory_identity"})
_IDENTITY_FIELDS = frozenset({"device", "inode"})
_MAX_U64 = 2**64 - 1


@dataclass(frozen=True, slots=True)
class NativeUdpProbeConfiguration:
    """Static policy and exact role enrollments. Live checks belong to the runner."""

    state: NativeQemuStateEnrollment
    environment: NetworkEnvironmentBindings
    sender: NativeUdpProbeGuest
    receiver: NativeUdpProbeGuest
    policy: NativeQemuLaunchPolicy
    namespace: NetworkNamespaceIdentity


def _path(value: object, label: str) -> PurePosixPath:
    if type(value) is not str or not _canonical_path(value):
        raise ConfigurationError(f"The {label} must be a canonical absolute Linux path")
    return PurePosixPath(value)


def _identity(value: object, label: str) -> LogIdentity:
    data = _fields(value, _IDENTITY_FIELDS, label)
    device, inode = data["device"], data["inode"]
    if type(device) is not int or not 0 <= device <= _MAX_U64 or type(inode) is not int or not 0 < inode <= _MAX_U64:
        raise ConfigurationError(f"The {label} requires bounded device and inode numbers")
    return LogIdentity(device, inode)


def _guest(value: object, role: str) -> NativeUdpProbeGuest:
    data = _fields(value, _GUEST_FIELDS, f"UDP probe {role}")
    raw_boot = _fields(data["boot_artifacts"], _BOOT_FIELDS, "UDP probe boot artifacts")
    boot = BootArtifactsPolicy(
        cast(str, raw_boot["directory"]), cast(int, raw_boot["directory_owner_uid"]),
        _boot_pin(raw_boot["kernel"]), _boot_pin(raw_boot["initrd"]),
    )
    raw_console = _fields(data["console"], _CONSOLE_FIELDS, "UDP probe console")
    console = NativeUdpProbeConsole(
        _path(raw_console["path"], "UDP probe console path"),
        _identity(raw_console["identity"], "UDP probe console identity"),
        _identity(raw_console["directory_identity"], "UDP probe console directory identity"),
    )
    image = ScopedRouteProbeReceipt(**_fields(data["image"], _IMAGE_FIELDS, "UDP probe image receipt"))
    guest = NativeQemuGuest(
        NativeQemuBinding(cast(str, data["domain_uuid"])), decode_udp_probe_port(data["port"]), boot,
        UDP_PEER_PROBE_KERNEL_COMMAND_LINE, cast(int, data["vcpus"]), cast(int, data["memory_mib"]),
        cast(int, data["pci_slot"]),
    )
    return NativeUdpProbeGuest(guest, image, console)


def _environment(
    plan: NetworkEnvironmentPlan, sender: NativeUdpProbeGuest, receiver: NativeUdpProbeGuest,
) -> NetworkEnvironmentBindings:
    first, second = sender.guest.port, receiver.guest.port
    if first.instance_id != second.instance_id:
        raise ConfigurationError("The UDP probe pair must belong to one enrolled network instance")
    environment = NetworkEnvironmentBindings(first.instance_id, plan, (first.attachment, second.attachment))
    NetworkAttributor((environment,))
    _reviewed_udp_peer_inputs(environment, sender, receiver)
    if sender.image.archive_sha256 == receiver.image.archive_sha256:
        raise ConfigurationError("The UDP probe requires distinct reviewed images for its two roles")

    boot_pins = {}
    for role in (sender, receiver):
        boot = role.guest.boot_artifacts
        for pin in (boot.kernel, boot.initrd):
            if boot_pins.setdefault(pin.path, pin) != pin:
                raise ConfigurationError("The UDP probe repeats a boot path with a different pin")
    if (
        sender.console.identity == receiver.console.identity or sender.console.path == receiver.console.path
        or any(str(role.console.path) in boot_pins for role in (sender, receiver))
    ):
        raise ConfigurationError("The UDP probe requires distinct console files outside its boot artifact pins")
    return environment


def _state(value: object, members: tuple[BatchMember, ...]) -> NativeQemuStateEnrollment:
    data = _fields(value, _STATE_FIELDS, "native UDP probe state")
    return NativeQemuStateEnrollment(
        _path(data["root"], "UDP probe state root"), cast(int, data["uid"]), cast(int, data["device"]),
        cast(int, data["directory_inode"]), cast(int, data["journal_inode"]), cast(str, data["deployment_sha256"]),
        tuple(sorted(members)),
    )


def _launch_policy(value: object, *, require_firmware: bool = False) -> NativeQemuLaunchPolicy:
    fields = _POLICY_FIELDS
    if isinstance(value, dict):
        fields = fields | (value.keys() & {"firmware", "executable_path"})
    data = _fields(value, fields, "native UDP probe launch policy")
    version = data["qemu_version"]
    if type(version) is not list or len(version) != 3:
        raise ConfigurationError("The UDP probe requires an exact three-part QEMU version array")
    if "executable_path" in data and not _canonical_path(data["executable_path"]):
        raise ConfigurationError("The QEMU executable path must be a canonical absolute Linux path")
    if require_firmware and "firmware" not in data:
        raise ConfigurationError("Native QEMU enrollment requires a pinned firmware policy")
    firmware = parse_native_qemu_firmware(data["firmware"]) if "firmware" in data else None
    return NativeQemuLaunchPolicy(**{**data, "qemu_version": tuple(version), "firmware": firmware})


def _read_udp_probe_plan(topology: Path) -> NetworkEnvironmentPlan:
    return validate_network_environment(decode_json_object(
        _read_operator_file(topology, limit=MAX_CONFIG_BYTES, label="UDP probe topology"),
    ))


def _configuration(raw: dict[str, object], plan: NetworkEnvironmentPlan) -> NativeUdpProbeConfiguration:
    data = _fields(raw, _CONFIG_FIELDS, "native UDP probe enrollment")
    if type(data["version"]) is not int or data["version"] != 1:
        raise ConfigurationError("Only native UDP probe enrollment version 1 is supported")
    if type(data["topology_sha256"]) is not str or data["topology_sha256"] != plan.sha256:
        raise ConfigurationError("The UDP probe enrollment differs from the validated topology")
    sender = _guest(data["sender"], "sender")
    receiver = _guest(data["receiver"], "receiver")
    environment = _environment(plan, sender, receiver)
    guests = (sender.guest, receiver.guest)

    members = tuple(BatchMember(guest.port.instance_id, guest.port.attachment.machine_id, guest.binding.domain_uuid)
                    for guest in guests)
    state = _state(data["state"], members)
    policy = _launch_policy(data["policy"])
    if state.uid != policy.uid:
        raise ConfigurationError("The UDP probe state and launch policy require the same enrolled UID")
    if sum(guest.vcpus for guest in guests) > policy.max_vcpus or sum(guest.memory_mib for guest in guests) > policy.max_memory_mib:
        raise ConfigurationError("The UDP probe pair exceeds the enrolled aggregate CPU or memory limit")
    namespace = NetworkNamespaceIdentity(**_fields(data["namespace"], _NAMESPACE_FIELDS, "UDP probe namespace"))
    return NativeUdpProbeConfiguration(state, environment, sender, receiver, policy, namespace)


def load_native_udp_probe_config(topology: Path, lab: Path) -> NativeUdpProbeConfiguration:
    """Load two protected inputs without opening their enrolled resources."""
    if sys.platform != "linux":
        raise ConfigurationError("Native UDP probe enrollment requires the Linux lab host")
    if not isinstance(topology, Path) or not isinstance(lab, Path):
        raise ConfigurationError("Native UDP probe enrollment requires paths to the topology and operator files")
    try:
        plan = _read_udp_probe_plan(topology)
        data = decode_json_object(_read_operator_file(
            lab, limit=MAX_CONFIG_BYTES, label="native UDP probe enrollment",
        ))
        return _configuration(data, plan)
    except ConfigurationError:
        raise
    except (ContainmentRejected, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc
