# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate protected native isolation enrollment without issuing guest operations."""

from dataclasses import asdict
from pathlib import Path
import sys
from time import monotonic
from typing import cast
from uuid import uuid4

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .console_capture import ConsoleCaptureError
from .controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from .evidence_manifest import _SHA256
from .host_link_identity import pin_network_namespace
from .isolation_probe_images import MAX_ISOLATION_PROBE_IMAGES_BYTES, IsolationProbeImage, decode_isolation_probe_images
from .qemu_batch_journal import BatchMember
from .qemu_exec_guard import require_qemu_guard_preflight
from .qemu_guard_identity import require_current_qemu_guard_identity
from .qemu_isolation_config import _CONFIG_FIELDS, _ISOLATION_GUEST_FIELDS, _configuration
from .qemu_kvm import require_kvm_api
from .qemu_native_launcher import _require_native_launch
from .qemu_udp_probe_config import _launch_policy, _path, _state
from .qemu_udp_probe_lab import _idle_udp_enrollment, _observed_role, _verify_udp_lab_files
from .route_netlink import require_loopback_only
from .smoke_cli import _BOOT_FIELDS, _PIN_FIELDS, _cancellation_signals, _fields, _read_operator_file
from .udp_peer_probe_trace import decode_udp_probe_port
from .worlds import MAX_TIMEOUT_SECONDS


_RECIPE_FIELDS = _CONFIG_FIELDS - {"namespace"}
_GUEST_RECIPE_FIELDS = (_ISOLATION_GUEST_FIELDS - {"console"}) | {"console_path"}


def _bind_guest(value: object, images: dict[str, dict[str, IsolationProbeImage]]) -> tuple[BatchMember, dict[str, object]]:
    row = _fields(value, _GUEST_RECIPE_FIELDS, "isolation guest recipe")
    port = decode_udp_probe_port(row["port"])
    instance, role = port.instance_id, port.attachment.machine_id
    image = images.get(instance, {}).get(role)
    if image is None or (port.guest_mac, port.frontend_mac) != (image.guest_mac, image.frontend_mac):
        raise ConfigurationError("The isolation recipe guest role and MACs differ from the pinned image manifest")
    boot = _fields(row["boot_artifacts"], _BOOT_FIELDS, "isolation recipe boot artifacts")
    raw_pin = boot["initrd"]
    fields = _PIN_FIELDS if isinstance(raw_pin, dict) and "sha256" in raw_pin else _PIN_FIELDS - {"sha256"}
    pin = _fields(raw_pin, fields, "isolation recipe initrd pin")
    initrd_path = _path(pin["path"], "isolation recipe initrd path")
    digest = image.image.archive_sha256
    if initrd_path.name != image.initrd or ("sha256" in pin and pin["sha256"] != digest):
        raise ConfigurationError("The isolation recipe initrd name or SHA-256 differs from the pinned image manifest")
    _path(row["console_path"], "isolation recipe console path")
    return BatchMember(instance, role, cast(str, row["domain_uuid"])), {
        **row, "boot_artifacts": {**boot, "initrd": {**pin, "sha256": digest}},
    }


def _enroll_isolation_study(recipe: Path, budget: Budget) -> dict[str, object]:
    budget.check()
    data = _fields(decode_json_object(_read_operator_file(
        recipe, limit=MAX_CONFIG_BYTES, label="native isolation study recipe",
    )), _RECIPE_FIELDS, "native isolation study recipe")
    if type(data["version"]) is not int or data["version"] != 1:
        raise ConfigurationError("Only native isolation study recipe version 1 is supported")
    guests = data["guests"]
    if type(guests) is not list or len(guests) != 6:
        raise ConfigurationError("The isolation study recipe requires all six fixed guests")
    policy = _launch_policy(data["policy"], require_firmware=True)
    manifest = _path(data["images_manifest"], "isolation image manifest path")
    digest = data["images_manifest_sha256"]
    if type(digest) is not str or _SHA256.fullmatch(digest) is None:
        raise ConfigurationError("The isolation image manifest requires a lowercase SHA-256 pin")
    images = decode_isolation_probe_images(_read_operator_file(
        Path(manifest), limit=MAX_ISOLATION_PROBE_IMAGES_BYTES, label="isolation image manifest",
    ), expected_sha256=digest).environments
    drafts = tuple(_bind_guest(row, images) for row in guests)
    state = _state(data["state"], tuple(member for member, _ in drafts))
    if state.uid != policy.uid:
        raise ConfigurationError("The isolation study state and launch policy require the same enrolled UID")

    budget.check()
    with _idle_udp_enrollment(state) as lease, pin_network_namespace() as namespace:
        require_loopback_only(deadline=budget.deadline)
        namespace.recheck()
        require_qemu_guard_preflight(source_uid=policy.uid, serial_limit_bytes=policy.serial_limit_bytes)
        _require_native_launch(namespace, policy, budget)
        require_current_qemu_guard_identity(namespace, budget)
        require_kvm_api(namespace, uid=policy.uid, budget=budget)
        enrolled = []
        for member, row in drafts:
            budget.check()
            enrolled.append(_observed_role(row, member.machine_id, policy.uid))
        result = {**data, "namespace": asdict(namespace.identity), "guests": enrolled}
        config = _configuration(result)
        roles = {guest.member: guest for group in config.groups for guest in group.guests}
        _verify_udp_lab_files(roles, policy, namespace, lease, budget)
    return result


def enroll_isolation_study_command(*, recipe: Path, operator_authorized: bool, timeout: int) -> dict[str, object]:
    """Return a checked version 1 isolation enrollment without creating state or consoles."""
    if operator_authorized is not True:
        raise ConfigurationError("Native isolation study enrollment requires explicit operator authorization")
    if sys.platform != "linux":
        raise ConfigurationError("Native isolation study enrollment requires the Linux lab host")
    if not isinstance(recipe, Path):
        raise ConfigurationError("Native isolation study enrollment requires a protected recipe path")
    if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT_SECONDS:
        raise ConfigurationError(f"Native isolation study enrollment timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")
    try:
        with _cancellation_signals() as cancellation:
            return _enroll_isolation_study(recipe, Budget(uuid4().hex, monotonic() + timeout, cancellation))
    except ConfigurationError:
        raise
    except (ConsoleCaptureError, ContainmentRejected, RecoveryRequired, RunCancelled, OSError, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc
