# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe and render an enrolled native DNS study without starting guests."""

import sys
from dataclasses import asdict
from pathlib import Path
from time import monotonic
from typing import cast
from uuid import uuid4

from .config import ConfigurationError, decode_json_object
from .console_capture import ConsoleCaptureError
from .controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from .dns_frontend_probe_enrollment import compile_dns_frontend_probe, require_shared_dns_study_service
from .dns_frontend_study_images import (
    MAX_DNS_STUDY_IMAGES_BYTES, DnsFrontendStudyImage, DnsFrontendStudyImages, decode_dns_frontend_study_images,
)
from .evidence_manifest import _SHA256
from .host_link_identity import pin_network_namespace
from .network_attribution import NetworkAttributor, NetworkEnvironmentBindings
from .network_environment import NetworkEnvironmentPlan
from .qemu_dns_frontend_config import _MAX_STUDY_CONFIG_BYTES, _configuration, _environment_rows, _topology
from .qemu_dns_frontend_study import NativeDnsFrontendActiveRun
from .qemu_native_state import open_native_qemu_state
from .qemu_udp_probe_config import _launch_policy, _path, _state
from .qemu_udp_probe_consoles import observe_empty_udp_probe_console
from .qemu_udp_probe_lab import _ROLE_FIELDS, _bind_recipe_image, _recipe_member, _verify_udp_lab_files
from .route_netlink import require_loopback_only
from .smoke_cli import _cancellation_signals, _fields, _read_operator_file
from .udp_peer_probe_trace import decode_udp_probe_port
from .worlds import MAX_TIMEOUT_SECONDS


_RECIPE_FIELDS = frozenset({"version", "state", "policy", "environments"})
_ENVIRONMENT_RECIPE_FIELDS = frozenset({"topology", "clients"})


def _recipe_client(value: object, *, use_image_manifest: bool) -> dict[str, object]:
    fields = _ROLE_FIELDS
    if use_image_manifest and isinstance(value, dict) and "image" not in value:
        fields = fields - {"image"}
    return _fields(value, fields, "DNS client recipe")


def _bind_environment_images(
    rows: tuple[dict[str, object], ...], plan: NetworkEnvironmentPlan, topology_sha256: str,
    remaining: dict[str, dict[str, DnsFrontendStudyImage]],
) -> tuple[NetworkEnvironmentBindings, tuple[dict[str, object], ...]]:
    if plan.sha256 != topology_sha256:
        raise ConfigurationError("The DNS study recipe topology differs from the pinned image manifest")
    ports = tuple(decode_udp_probe_port(row["port"]) for row in rows)
    instance = ports[0].instance_id
    pins = remaining.pop(instance, None)
    if (
        pins is None or any(port.instance_id != instance for port in ports)
        or len(ports) != len(pins) or {port.attachment.machine_id for port in ports} != pins.keys()
    ):
        raise ConfigurationError("The DNS study recipe must match the exact pinned client roster and instance IDs")
    bound = []
    probes = []
    for row, port in zip(rows, ports, strict=True):
        machine = port.attachment.machine_id
        pin = pins[machine]
        probe = compile_dns_frontend_probe(plan, machine, port.guest_mac.hex(":"), instance_id=instance)
        if (
            pin.guest_mac != port.guest_mac
            or (pin.image.routes_sha256, pin.image.dns_probe_sha256) != (probe.routes_sha256, probe.sha256)
        ):
            raise ConfigurationError("The DNS study recipe MAC, routes or local frontend probe differs from the pinned receipt")
        bound.append(_bind_recipe_image(row, pin.image, label="DNS client"))
        probes.append(probe)
    require_shared_dns_study_service(plan, tuple(probes))
    return NetworkEnvironmentBindings(instance, plan, tuple(port.attachment for port in ports)), tuple(bound)


def _observe_client(row: dict[str, object], uid: int) -> dict[str, object]:
    path = _path(row["console_path"], "DNS client console path")
    console = observe_empty_udp_probe_console(path, owner_uid=uid)
    return {
        **{key: value for key, value in row.items() if key != "console_path"},
        "console": {**asdict(console), "path": console.path.as_posix()},
    }


def _enroll_dns_study(recipe: Path, budget: Budget, images: DnsFrontendStudyImages | None = None) -> dict[str, object]:
    budget.check()
    data = _fields(decode_json_object(_read_operator_file(
        recipe, limit=_MAX_STUDY_CONFIG_BYTES, label="native DNS study recipe",
    )), _RECIPE_FIELDS, "native DNS study recipe")
    if type(data["version"]) is not int or data["version"] != 1:
        raise ConfigurationError("Only native DNS study recipe version 1 is supported")
    entries = _environment_rows(data["environments"], fields=_ENVIRONMENT_RECIPE_FIELDS)
    policy = _launch_policy(data["policy"], require_firmware=True)
    plans: dict[Path, NetworkEnvironmentPlan] = {}
    drafts = []
    members = []
    remaining = images.environments if images is not None else {}
    bindings = []
    for entry in entries:
        budget.check()
        plan = _topology(entry["topology"], plans)
        rows = tuple(_recipe_client(row, use_image_manifest=images is not None)
                     for row in cast(list[object], entry["clients"]))
        if images is not None:
            binding, rows = _bind_environment_images(rows, plan, images.topology_sha256, remaining)
            bindings.append(binding)
        members.extend(_recipe_member(row) for row in rows)
        drafts.append((entry["topology"], plan.sha256, rows))
    if images is not None:
        if remaining:
            raise ConfigurationError("The DNS study recipe does not cover the exact pinned image roster")
        NetworkAttributor(tuple(bindings))
    state = _state(data["state"], tuple(members))
    if state.uid != policy.uid:
        raise ConfigurationError("The native DNS study state and launch policy require the same enrolled UID")

    budget.check()
    with open_native_qemu_state(state, operator_authorized=True) as lease:
        active = lease.journal.active_run_id()
        if active is not None:
            raise NativeDnsFrontendActiveRun(active)
        lease.journal.require_idle_launch_storage()
        budget.check()
        with pin_network_namespace() as namespace:
            require_loopback_only()
            namespace.recheck()
            environments = []
            for topology, digest, rows in drafts:
                clients = []
                for row in rows:
                    budget.check()
                    clients.append(_observe_client(row, policy.uid))
                environments.append({"topology": topology, "topology_sha256": digest, "clients": clients})
            manifest = {**data, "namespace": asdict(namespace.identity), "environments": environments}
            config = _configuration(manifest, plans)
            clients_by_member = {client.member: client for group in config.groups for client in group.clients}
            _verify_udp_lab_files(clients_by_member, policy, namespace, lease, budget)
    return manifest


def enroll_dns_frontend_study_command(
    *, recipe: Path, operator_authorized: bool, timeout: int,
    images: Path | None = None, images_sha256: str | None = None,
) -> dict[str, object]:
    """Return the version 1 lab JSON only after the original native inputs were checked."""
    if operator_authorized is not True:
        raise ConfigurationError("Native DNS study enrollment requires explicit operator authorization")
    if sys.platform != "linux":
        raise ConfigurationError("Native DNS study enrollment requires the Linux lab host")
    if not isinstance(recipe, Path):
        raise ConfigurationError("Native DNS study enrollment requires a protected recipe path")
    if (images is not None or images_sha256 is not None) and (
        not isinstance(images, Path) or type(images_sha256) is not str or not _SHA256.fullmatch(images_sha256)
    ):
        raise ConfigurationError("Native DNS study image enrollment requires a protected manifest path and lowercase SHA-256 pin")
    if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT_SECONDS:
        raise ConfigurationError(f"Native DNS study enrollment timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")
    try:
        with _cancellation_signals() as cancellation:
            budget = Budget(uuid4().hex, monotonic() + timeout, cancellation)
            image_manifest = None
            if images is not None and images_sha256 is not None:
                budget.check()
                image_manifest = decode_dns_frontend_study_images(_read_operator_file(
                    images, limit=MAX_DNS_STUDY_IMAGES_BYTES, label="native DNS study image manifest",
                ), expected_sha256=images_sha256)
            return _enroll_dns_study(recipe, budget, image_manifest)
    except (ConfigurationError, NativeDnsFrontendActiveRun):
        raise
    except (ConsoleCaptureError, ContainmentRejected, RecoveryRequired, RunCancelled, OSError, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc
