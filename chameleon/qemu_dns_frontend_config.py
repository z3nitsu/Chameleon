# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the protected operator enrollment for a native shared DNS study."""

import sys
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from .boot_artifacts import BootArtifactsPolicy
from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .console_capture import LogIdentity
from .controller import ContainmentRejected
from .link_topology import NetworkNamespaceIdentity
from .network_attribution import NetworkEnvironmentBindings, _MAX_ENVIRONMENTS
from .network_environment import MAX_MACHINES, NetworkEnvironmentPlan, validate_network_environment
from .probe_profile import SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE
from .qemu_dns_frontend_study import NativeDnsFrontendClient, NativeDnsFrontendEnvironment, require_native_dns_frontend_layout
from .qemu_native_launcher import NativeQemuGuest, NativeQemuLaunchPolicy
from .qemu_native_state import NativeQemuStateEnrollment, _DATABASE
from .qemu_stream_launch import NativeQemuBinding
from .qemu_udp_probe_config import _CONSOLE_FIELDS, _GUEST_FIELDS, _NAMESPACE_FIELDS, _identity, _launch_policy, _path, _state
from .qemu_udp_probe_consoles import NativeUdpProbeConsole
from .scoped_route_probe_receipt import ScopedDnsFrontendProbeReceipt
from .smoke_cli import _BOOT_FIELDS, _boot_pin, _fields, _read_operator_file
from .udp_peer_probe_trace import decode_udp_probe_port


_MAX_STUDY_CONFIG_BYTES = _MAX_ENVIRONMENTS * MAX_CONFIG_BYTES
_CONFIG_FIELDS = frozenset({"version", "state", "policy", "namespace", "environments"})
_ENVIRONMENT_FIELDS = frozenset({"topology", "topology_sha256", "clients"})
_IMAGE_FIELDS = frozenset({
    "kernel_command_line", "machine_id", "environment_sha256", "routes_sha256", "busybox_sha256",
    "runtime_manifest_sha256", "init_sha256", "archive_sha256", "archive_bytes", "dns_probe_sha256",
})


@dataclass(frozen=True, slots=True)
class NativeDnsFrontendConfiguration:
    """Static study enrollment. Live prerequisites are checked separately."""

    state: NativeQemuStateEnrollment
    policy: NativeQemuLaunchPolicy
    namespace: NetworkNamespaceIdentity
    groups: tuple[NativeDnsFrontendEnvironment, ...]


def _environment_rows(value: object, *, fields: frozenset[str]) -> tuple[dict[str, object], ...]:
    if type(value) is not list or not 1 <= len(value) <= _MAX_ENVIRONMENTS:
        raise ConfigurationError(f"Native DNS study requires 1 to {_MAX_ENVIRONMENTS} environments")
    entries = tuple(_fields(item, fields, "native DNS study environment") for item in value)
    total = 0
    for entry in entries:
        clients = entry["clients"]
        if type(clients) is not list or len(clients) < 2:
            raise ConfigurationError("Each native DNS study environment requires at least two clients")
        total += len(clients)
        if total > MAX_MACHINES:
            raise ConfigurationError(f"The native DNS study supports at most {MAX_MACHINES} clients")
    return entries


def _topology(value: object, plans: dict[Path, NetworkEnvironmentPlan]) -> NetworkEnvironmentPlan:
    path = Path(_path(value, "DNS study topology path"))
    if path not in plans:
        plans[path] = validate_network_environment(decode_json_object(
            _read_operator_file(path, limit=MAX_CONFIG_BYTES, label="DNS study topology"),
        ))
    return plans[path]


def _client(value: object) -> NativeDnsFrontendClient:
    data = _fields(value, _GUEST_FIELDS, "native DNS study client")
    raw_boot = _fields(data["boot_artifacts"], _BOOT_FIELDS, "DNS client boot artifacts")
    boot = BootArtifactsPolicy(
        cast(str, raw_boot["directory"]), cast(int, raw_boot["directory_owner_uid"]),
        _boot_pin(raw_boot["kernel"]), _boot_pin(raw_boot["initrd"]),
    )
    raw_console = _fields(data["console"], _CONSOLE_FIELDS, "DNS client console")
    console = NativeUdpProbeConsole(
        _path(raw_console["path"], "DNS client console path"),
        _identity(raw_console["identity"], "DNS client console identity"),
        _identity(raw_console["directory_identity"], "DNS client console directory identity"),
    )
    image = ScopedDnsFrontendProbeReceipt(**_fields(data["image"], _IMAGE_FIELDS, "DNS client image receipt"))
    guest = NativeQemuGuest(
        NativeQemuBinding(cast(str, data["domain_uuid"])), decode_udp_probe_port(data["port"]), boot,
        SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE, cast(int, data["vcpus"]), cast(int, data["memory_mib"]),
        cast(int, data["pci_slot"]), initrd_bytes=image.archive_bytes,
    )
    return NativeDnsFrontendClient(guest, image, console)


def _group(entry: dict[str, object], plans: dict[Path, NetworkEnvironmentPlan]) -> NativeDnsFrontendEnvironment:
    plan = _topology(entry["topology"], plans)
    if type(entry["topology_sha256"]) is not str or entry["topology_sha256"] != plan.sha256:
        raise ConfigurationError("The DNS study environment differs from its validated topology")
    clients = tuple(_client(item) for item in cast(list[object], entry["clients"]))
    ports = tuple(client.guest.port for client in clients)
    return NativeDnsFrontendEnvironment(
        NetworkEnvironmentBindings(ports[0].instance_id, plan, tuple(port.attachment for port in ports)), clients,
    )


def _configuration(value: object, plans: dict[Path, NetworkEnvironmentPlan]) -> NativeDnsFrontendConfiguration:
    data = _fields(value, _CONFIG_FIELDS, "native DNS study enrollment")
    if type(data["version"]) is not int or data["version"] != 1:
        raise ConfigurationError("Only native DNS study enrollment version 1 is supported")
    entries = _environment_rows(data["environments"], fields=_ENVIRONMENT_FIELDS)
    policy = _launch_policy(data["policy"])
    namespace = NetworkNamespaceIdentity(**_fields(data["namespace"], _NAMESPACE_FIELDS, "DNS study namespace"))
    groups = tuple(_group(entry, plans) for entry in entries)
    state = _state(data["state"], tuple(client.member for group in groups for client in group.clients))
    clients = require_native_dns_frontend_layout(state, groups, policy)
    initrd_paths = {client.guest.boot_artifacts.initrd.path for client in clients}
    kernel_paths = {client.guest.boot_artifacts.kernel.path for client in clients}
    if len(initrd_paths) != len(clients) or initrd_paths & kernel_paths:
        raise ConfigurationError("The native DNS study requires distinct initrd paths outside its kernel pins")
    journal_paths = {state.root / (_DATABASE + suffix) for suffix in ("", "-journal", "-wal", "-shm")}
    journal_id = LogIdentity(state.device, state.journal_inode)
    if any(client.console.path in journal_paths or client.console.identity == journal_id for client in clients):
        raise ConfigurationError("The native DNS study console cannot alias its state journal")
    if {path.as_posix() for path in journal_paths} & (initrd_paths | kernel_paths):
        raise ConfigurationError("The native DNS study boot files cannot alias its state journal")
    return NativeDnsFrontendConfiguration(state, policy, namespace, groups)


def load_native_dns_frontend_config(lab: Path) -> NativeDnsFrontendConfiguration:
    """Load the approved configuration without opening native state, console or provider handles."""
    if sys.platform != "linux":
        raise ConfigurationError("Native DNS study enrollment requires the Linux lab host")
    if not isinstance(lab, Path):
        raise ConfigurationError("Native DNS study enrollment requires a protected operator path")
    try:
        value = decode_json_object(_read_operator_file(lab, limit=_MAX_STUDY_CONFIG_BYTES, label="native DNS study enrollment"))
        return _configuration(value, {})
    except ConfigurationError:
        raise
    except (ContainmentRejected, OSError, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc
