# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate the private lab enrollment for a shared native UDP deployment."""

from dataclasses import asdict
from pathlib import Path
import sys
from time import monotonic
from uuid import uuid4

from .config import ConfigurationError, decode_json_object
from .console_capture import ConsoleCaptureError
from .controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from .evidence_manifest import _SHA256, canonical_json
from .host_link_identity import pin_network_namespace
from .network_attribution import _MAX_ENVIRONMENTS
from .network_environment import NetworkEnvironmentPlan
from .qemu_udp_peer_batch import _member
from .qemu_udp_probe_batch_config import _MAX_BATCH_CONFIG_BYTES, _batch_configuration, _batch_topology
from .qemu_udp_probe_config import _launch_policy, _state
from .qemu_udp_probe_lab import _ROLE_FIELDS, _ROLES, _idle_udp_enrollment, _observed_role, _recipe_member, _verify_udp_lab_files
from .route_netlink import require_loopback_only
from .smoke_cli import _BOOT_FIELDS, _PIN_FIELDS, _cancellation_signals, _fields, _read_operator_file
from .udp_peer_probe_enrollment import compile_udp_peer_probe
from .udp_peer_probe_trace import decode_udp_probe_port
from .udp_probe_batch_images import MAX_UDP_BATCH_IMAGES_BYTES, UdpProbeBatchImages, decode_udp_probe_batch_images
from .worlds import MAX_TIMEOUT_SECONDS


_RECIPE_FIELDS = frozenset({"version", "state", "policy", "pairs"})
_PAIR_RECIPE_FIELDS = frozenset({"topology", *_ROLES})


def _recipe_role(value: object, role: str, *, use_image_manifest: bool) -> dict[str, object]:
    fields = _ROLE_FIELDS
    if use_image_manifest and isinstance(value, dict) and "image" not in value:
        fields = fields - {"image"}
    return _fields(value, fields, f"UDP probe {role} recipe")


def _bind_pair_images(
    roles: dict[str, dict[str, object]], plan: NetworkEnvironmentPlan, images: UdpProbeBatchImages,
) -> tuple[str, dict[str, dict[str, object]]]:
    sender, receiver = (decode_udp_probe_port(roles[role]["port"]) for role in _ROLES)
    instance = sender.instance_id
    pins = images.pairs.get(instance)
    if receiver.instance_id != instance or pins is None:
        raise ConfigurationError("The UDP batch recipe must match the pinned image roster and instance IDs")
    if plan.sha256 != images.topology_sha256 or len(plan.settings()["machines"]) != len(_ROLES):
        raise ConfigurationError("The UDP batch recipe topology differs from the pinned image manifest")
    probes = compile_udp_peer_probe(
        plan, sender=sender.attachment.machine_id, receiver=receiver.attachment.machine_id,
        sender_mac=sender.guest_mac.hex(":"), receiver_mac=receiver.guest_mac.hex(":"), instance_id=instance,
    )
    if probes[0].traffic_tag_sha256 != pins.traffic_tag_sha256:
        raise ConfigurationError("The pinned UDP batch traffic tag differs from the enrolled instance and topology")

    bound = {}
    for role, port, probe, pin in zip(_ROLES, (sender, receiver), probes, (pins.sender, pins.receiver), strict=True):
        row = roles[role]
        image = pin.image
        if (
            pin.guest_mac != port.guest_mac or image.machine_id != port.attachment.machine_id
            or image.routes_sha256 != probe.routes_sha256 or image.udp_probe_sha256 != probe.sha256
        ):
            raise ConfigurationError(f"The UDP probe {role} machine, MAC or tagged image differs from the pinned receipt")
        receipt = image.to_dict()
        if "image" in row and canonical_json(row["image"]) != canonical_json(receipt):
            raise ConfigurationError(f"The UDP probe {role} recipe image differs from the pinned receipt")
        boot = _fields(row["boot_artifacts"], _BOOT_FIELDS, "UDP probe boot artifacts")
        initrd = boot["initrd"]
        fields = _PIN_FIELDS if isinstance(initrd, dict) and "sha256" in initrd else _PIN_FIELDS - {"sha256"}
        boot_pin = _fields(initrd, fields, "UDP probe initrd pin")
        if "sha256" in boot_pin and boot_pin["sha256"] != image.archive_sha256:
            raise ConfigurationError(f"The UDP probe {role} recipe initrd digest differs from the pinned receipt")
        bound[role] = {
            **row, "image": receipt,
            "boot_artifacts": {**boot, "initrd": {**boot_pin, "sha256": image.archive_sha256}},
        }
    return instance, bound


def _enroll_batch(recipe: Path, budget: Budget, images: UdpProbeBatchImages | None = None) -> dict[str, object]:
    budget.check()
    data = _fields(decode_json_object(_read_operator_file(
        recipe, limit=_MAX_BATCH_CONFIG_BYTES, label="native UDP probe batch recipe",
    )), _RECIPE_FIELDS, "native UDP probe batch recipe")
    if type(data["version"]) is not int or data["version"] != 1:
        raise ConfigurationError("Only native UDP probe batch recipe version 1 is supported")
    entries = data["pairs"]
    if type(entries) is not list or not 2 <= len(entries) <= _MAX_ENVIRONMENTS:
        raise ConfigurationError(f"Native UDP probe batch recipe requires 2 to {_MAX_ENVIRONMENTS} pairs")
    policy = _launch_policy(data["policy"])
    plans: dict[Path, NetworkEnvironmentPlan] = {}
    drafts = []
    members = []
    instances = set()
    for value in entries:
        budget.check()
        pair = _fields(value, _PAIR_RECIPE_FIELDS, "native UDP probe batch pair recipe")
        plan = _batch_topology(pair["topology"], plans)
        roles = {role: _recipe_role(pair[role], role, use_image_manifest=images is not None) for role in _ROLES}
        if images is not None:
            instance, roles = _bind_pair_images(roles, plan, images)
            if instance in instances:
                raise ConfigurationError("The UDP batch recipe repeats an instance in the pinned image roster")
            instances.add(instance)
        members.extend(_recipe_member(row) for row in roles.values())
        drafts.append((pair["topology"], plan.sha256, roles))
    if images is not None and instances != images.pairs.keys():
        raise ConfigurationError("The UDP batch recipe does not cover the exact pinned image roster")
    state = _state(data["state"], tuple(members))
    if state.uid != policy.uid:
        raise ConfigurationError("The UDP probe state and launch policy require the same enrolled UID")

    budget.check()
    with _idle_udp_enrollment(state) as lease, pin_network_namespace() as namespace:
        budget.check()
        require_loopback_only()
        namespace.recheck()
        enrolled = []
        for topology, digest, roles in drafts:
            pair_document: dict[str, object] = {"topology": topology, "topology_sha256": digest}
            for role, row in roles.items():
                budget.check()
                pair_document[role] = _observed_role(row, role, policy.uid)
            enrolled.append(pair_document)
        manifest = {**data, "namespace": asdict(namespace.identity), "pairs": enrolled}
        config = _batch_configuration(manifest, plans)
        guests = {_member(guest): guest for pair in config.pairs for guest in (pair.sender, pair.receiver)}
        _verify_udp_lab_files(guests, policy, namespace, lease, budget)
    return manifest


def enroll_udp_probe_batch_command(
    *, recipe: Path, operator_authorized: bool, timeout: int,
    images: Path | None = None, images_sha256: str | None = None,
) -> dict[str, object]:
    """Return existing v1 batch lab JSON after checking all original resources."""
    if operator_authorized is not True:
        raise ConfigurationError("Native UDP probe batch enrollment requires explicit operator authorization")
    if sys.platform != "linux":
        raise ConfigurationError("Native UDP probe batch enrollment requires the Linux lab host")
    if not isinstance(recipe, Path):
        raise ConfigurationError("Native UDP probe batch enrollment requires a protected recipe path")
    if (images is not None or images_sha256 is not None) and (
        not isinstance(images, Path) or type(images_sha256) is not str or not _SHA256.fullmatch(images_sha256)
    ):
        raise ConfigurationError("Native UDP batch image enrollment requires a protected manifest path and lowercase SHA-256 pin")
    if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT_SECONDS:
        raise ConfigurationError(f"Native UDP enrollment timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")
    try:
        with _cancellation_signals() as cancellation:
            budget = Budget(uuid4().hex, monotonic() + timeout, cancellation)
            image_manifest = None
            if images is not None and images_sha256 is not None:
                budget.check()
                image_manifest = decode_udp_probe_batch_images(_read_operator_file(
                    images, limit=MAX_UDP_BATCH_IMAGES_BYTES, label="native UDP batch image manifest",
                ), expected_sha256=images_sha256)
            return _enroll_batch(recipe, budget, image_manifest)
    except ConfigurationError:
        raise
    except (ConsoleCaptureError, ContainmentRejected, RecoveryRequired, RunCancelled, OSError, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc
