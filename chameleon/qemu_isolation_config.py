# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the protected enrollment for the fixed native UDP isolation study."""

from dataclasses import dataclass
from pathlib import Path, PurePosixPath
import sys
from typing import cast

from .boot_artifacts import BootArtifactsPolicy
from .broker_isolation_fixture import isolation_fixture
from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .console_capture import LogIdentity
from .controller import ContainmentRejected
from .evidence_manifest import _SHA256
from .isolation_probe_images import MAX_ISOLATION_PROBE_IMAGES_BYTES, IsolationProbeImage, decode_isolation_probe_images
from .link_topology import NetworkNamespaceIdentity
from .network_attribution import NetworkEnvironmentBindings
from .probe_profile import ISOLATION_PROBE_KERNEL_COMMAND_LINE
from .qemu_isolation_study import NativeIsolationEnvironment, NativeIsolationGuest, require_native_isolation_layout
from .qemu_native_launcher import NativeQemuGuest, NativeQemuLaunchPolicy
from .qemu_native_state import NativeQemuStateEnrollment, _DATABASE
from .qemu_stream_launch import NativeQemuBinding
from .qemu_udp_probe_config import _CONSOLE_FIELDS, _GUEST_FIELDS, _NAMESPACE_FIELDS, _identity, _launch_policy, _path, _state
from .qemu_udp_probe_consoles import NativeUdpProbeConsole
from .smoke_cli import _BOOT_FIELDS, _boot_pin, _fields, _read_operator_file
from .udp_peer_probe_trace import decode_udp_probe_port


_CONFIG_FIELDS = frozenset({"version", "state", "policy", "namespace", "images_manifest", "images_manifest_sha256", "guests"})
_ISOLATION_GUEST_FIELDS = _GUEST_FIELDS - {"image"}


@dataclass(frozen=True, slots=True)
class NativeIsolationConfiguration:
    """Reviewed isolation images and the exact enrolled native roles."""

    state: NativeQemuStateEnrollment
    policy: NativeQemuLaunchPolicy
    namespace: NetworkNamespaceIdentity
    groups: tuple[NativeIsolationEnvironment, ...]


def _guest(value: object, images: dict[str, dict[str, IsolationProbeImage]]) -> NativeIsolationGuest:
    data = _fields(value, _ISOLATION_GUEST_FIELDS, "native isolation study guest")
    port = decode_udp_probe_port(data["port"])
    image = images.get(port.instance_id, {}).get(port.attachment.machine_id)
    if image is None or (port.guest_mac, port.frontend_mac) != (image.guest_mac, image.frontend_mac):
        raise ConfigurationError("The isolation guest role and MACs differ from the pinned image manifest")

    raw_boot = _fields(data["boot_artifacts"], _BOOT_FIELDS, "isolation guest boot artifacts")
    boot = BootArtifactsPolicy(
        cast(str, raw_boot["directory"]), cast(int, raw_boot["directory_owner_uid"]),
        _boot_pin(raw_boot["kernel"]), _boot_pin(raw_boot["initrd"]),
    )
    if PurePosixPath(boot.initrd.path).name != image.initrd or boot.initrd.sha256 != image.image.archive_sha256:
        raise ConfigurationError("The isolation guest initrd name or SHA-256 differs from the pinned image manifest")
    raw_console = _fields(data["console"], _CONSOLE_FIELDS, "isolation guest console")
    console = NativeUdpProbeConsole(
        _path(raw_console["path"], "isolation guest console path"),
        _identity(raw_console["identity"], "isolation guest console identity"),
        _identity(raw_console["directory_identity"], "isolation guest console directory identity"),
    )
    guest = NativeQemuGuest(
        NativeQemuBinding(cast(str, data["domain_uuid"])), port, boot, ISOLATION_PROBE_KERNEL_COMMAND_LINE,
        cast(int, data["vcpus"]), cast(int, data["memory_mib"]), cast(int, data["pci_slot"]),
        initrd_bytes=image.image.archive_bytes,
    )
    return NativeIsolationGuest(guest, image.image, console)


def _configuration(value: object) -> NativeIsolationConfiguration:
    data = _fields(value, _CONFIG_FIELDS, "native isolation study enrollment")
    if type(data["version"]) is not int or data["version"] != 1:
        raise ConfigurationError("Only native isolation study enrollment version 1 is supported")
    fixtures = isolation_fixture()
    raw_guests = data["guests"]
    if type(raw_guests) is not list or len(raw_guests) != sum(len(group.ports) for group in fixtures):
        raise ConfigurationError("The isolation study requires all six fixed guests")
    policy = _launch_policy(data["policy"], require_firmware=True)
    namespace = NetworkNamespaceIdentity(**_fields(data["namespace"], _NAMESPACE_FIELDS, "isolation study namespace"))
    manifest = _path(data["images_manifest"], "isolation image manifest path")
    digest = data["images_manifest_sha256"]
    if type(digest) is not str or _SHA256.fullmatch(digest) is None:
        raise ConfigurationError("The isolation image manifest requires a lowercase SHA-256 pin")
    images = decode_isolation_probe_images(_read_operator_file(
        Path(manifest), limit=MAX_ISOLATION_PROBE_IMAGES_BYTES, label="isolation image manifest",
    ), expected_sha256=digest).environments
    guests = {}
    for value_guest in raw_guests:
        guest = _guest(value_guest, images)
        key = guest.member.instance_id, guest.member.machine_id
        if key in guests:
            raise ConfigurationError("The isolation study repeats a fixed guest role")
        guests[key] = guest

    groups = []
    for fixture in fixtures:
        instance = fixture.binding.instance_id
        roster = tuple(guests[instance, port.attachment.machine_id] for port in fixture.ports)
        environment = NetworkEnvironmentBindings(instance, fixture.binding.plan, tuple(guest.guest.port.attachment for guest in roster))
        groups.append(NativeIsolationEnvironment(environment, roster))
    enrolled = tuple(groups)
    state = _state(data["state"], tuple(guest.member for group in enrolled for guest in group.guests))
    clients = require_native_isolation_layout(state, enrolled, policy)

    journal_paths = {state.root / (_DATABASE + suffix) for suffix in ("", "-journal", "-wal", "-shm")}
    journal_identity = LogIdentity(state.device, state.journal_inode)
    forbidden_paths = journal_paths | {manifest}
    for client in clients:
        boot = client.guest.boot_artifacts
        if client.console.path in forbidden_paths or client.console.identity == journal_identity:
            raise ConfigurationError("An isolation console cannot alias the image manifest or state journal")
        if any(PurePosixPath(pin.path) in forbidden_paths for pin in (boot.kernel, boot.initrd)):
            raise ConfigurationError("An isolation boot artifact cannot alias the image manifest or state journal")
    return NativeIsolationConfiguration(state, policy, namespace, enrolled)


def load_native_isolation_config(lab: Path) -> NativeIsolationConfiguration:
    """Load the protected manifest and lab policy without opening live guest resources."""
    if sys.platform != "linux":
        raise ConfigurationError("Native isolation study enrollment requires the Linux lab host")
    if not isinstance(lab, Path):
        raise ConfigurationError("Native isolation study enrollment requires a protected operator path")
    try:
        return _configuration(decode_json_object(_read_operator_file(
            lab, limit=MAX_CONFIG_BYTES, label="native isolation study enrollment",
        )))
    except ConfigurationError:
        raise
    except (ContainmentRejected, OSError, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc
