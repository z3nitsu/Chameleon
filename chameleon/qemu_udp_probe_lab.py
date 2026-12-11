# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate private native UDP enrollment from reviewed inputs and live file pins."""

from collections.abc import Iterator, Mapping
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, replace
from pathlib import Path
import sys
from time import monotonic
from typing import TYPE_CHECKING, cast
from uuid import uuid4

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .console_capture import ConsoleCaptureError
from .controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from .evidence_manifest import canonical_json
from .host_link_identity import PinnedNetworkNamespace, pin_network_namespace
from .qemu_batch_journal import BatchMember
from .qemu_native_launcher import NativeQemuLaunchPolicy, _open_native_launch_inputs
from .qemu_native_state import NativeQemuStateEnrollment, NativeQemuStateLease, open_native_qemu_state
from .qemu_network_scope import require_qemu_network_scope
from .qemu_udp_peer_qualification import NativeUdpProbeGuest
from .qemu_udp_probe_config import _GUEST_FIELDS, _configuration, _launch_policy, _path, _read_udp_probe_plan, _state
from .qemu_udp_probe_consoles import observe_empty_udp_probe_console, open_native_udp_probe_console
from .route_netlink import require_loopback_only
from .scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES
from .smoke_cli import _BOOT_FIELDS, _PIN_FIELDS, _cancellation_signals, _fields, _read_operator_file
from .udp_peer_probe_trace import decode_udp_probe_port
from .worlds import MAX_TIMEOUT_SECONDS

if TYPE_CHECKING:
    from .qemu_dns_frontend_study import NativeDnsFrontendClient
    from .qemu_isolation_study import NativeIsolationGuest
    from .scoped_route_probe_receipt import ScopedDnsFrontendProbeReceipt, ScopedRouteProbeReceipt


_RECIPE_FIELDS = frozenset({"version", "state", "policy", "sender", "receiver"})
_ROLE_FIELDS = (_GUEST_FIELDS - {"console"}) | {"console_path"}
_ROLES = ("sender", "receiver")


@contextmanager
def _idle_udp_enrollment(state: NativeQemuStateEnrollment) -> Iterator[NativeQemuStateLease]:
    with open_native_qemu_state(state, operator_authorized=True) as lease:
        active = lease.journal.active_run_id()
        if active is not None:
            raise RecoveryRequired(f"Retire the existing native UDP probe run {active} before enrolling fresh consoles")
        lease.journal.require_idle_launch_storage()
        yield lease


def _recipe_member(row: dict[str, object]) -> BatchMember:
    port = decode_udp_probe_port(row["port"])
    return BatchMember(port.instance_id, port.attachment.machine_id, cast(str, row["domain_uuid"]))


def _bind_recipe_image(
    row: dict[str, object], image: "ScopedRouteProbeReceipt | ScopedDnsFrontendProbeReceipt", *, label: str,
) -> dict[str, object]:
    receipt = image.to_dict()
    if "image" in row and canonical_json(row["image"]) != canonical_json(receipt):
        raise ConfigurationError(f"The {label} recipe image differs from the pinned receipt")
    boot = _fields(row["boot_artifacts"], _BOOT_FIELDS, f"{label} boot artifacts")
    initrd = boot["initrd"]
    fields = _PIN_FIELDS if isinstance(initrd, dict) and "sha256" in initrd else _PIN_FIELDS - {"sha256"}
    pin = _fields(initrd, fields, f"{label} initrd pin")
    if "sha256" in pin and pin["sha256"] != image.archive_sha256:
        raise ConfigurationError(f"The {label} recipe initrd digest differs from the pinned receipt")
    return {
        **row, "image": receipt,
        "boot_artifacts": {**boot, "initrd": {**pin, "sha256": image.archive_sha256}},
    }


def _observed_role(row: dict[str, object], role: str, uid: int) -> dict[str, object]:
    console_path = _path(row["console_path"], f"UDP probe {role} console path")
    console = observe_empty_udp_probe_console(console_path, owner_uid=uid)
    return {
        **{key: value for key, value in row.items() if key != "console_path"},
        "console": {**asdict(console), "path": console.path.as_posix()},
    }


def _verify_udp_lab_files(
    roles: "Mapping[BatchMember, NativeUdpProbeGuest | NativeDnsFrontendClient | NativeIsolationGuest]", policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace,
    lease: NativeQemuStateLease, budget: Budget,
) -> None:
    roster = {member: replace(role.guest, initrd_bytes=role.image.archive_bytes) for member, role in roles.items()}
    with _open_native_launch_inputs(roster, policy, budget) as (executable, firmware, boot_inputs), ExitStack() as consoles:
        console_limit = min(policy.serial_limit_bytes, MAX_ROUTE_PROBE_CONSOLE_BYTES)
        sources = []
        for role in roles.values():
            budget.check()
            sources.append(consoles.enter_context(open_native_udp_probe_console(
                role.console, owner_uid=policy.uid, max_bytes=console_limit,
            )))
        executable.recheck()
        for boot in boot_inputs.values():
            budget.check()
            boot.recheck()
        for source in sources:
            budget.check()
            source.require_empty()
        firmware.recheck()
        require_loopback_only()
        namespace.recheck()
        lease.recheck()
        budget.check()


def _enroll(topology: Path, recipe: Path, budget: Budget) -> dict[str, object]:
    budget.check()
    plan = _read_udp_probe_plan(topology)
    if len(cast(list[object], plan.settings()["machines"])) != len(_ROLES):
        raise ConfigurationError("Native UDP probe enrollment requires exactly its two participating machines")
    require_qemu_network_scope(plan, scope="complete", peer_routing=True)
    data = _fields(decode_json_object(_read_operator_file(
        recipe, limit=MAX_CONFIG_BYTES, label="native UDP probe recipe",
    )), _RECIPE_FIELDS, "native UDP probe recipe")
    if type(data["version"]) is not int or data["version"] != 1:
        raise ConfigurationError("Only native UDP probe recipe version 1 is supported")
    rows = {role: _fields(data[role], _ROLE_FIELDS, f"UDP probe {role} recipe") for role in _ROLES}
    members = {role: _recipe_member(row) for role, row in rows.items()}
    state = _state(data["state"], tuple(members.values()))
    policy = _launch_policy(data["policy"], require_firmware=True)
    if state.uid != policy.uid:
        raise ConfigurationError("The UDP probe state and launch policy require the same enrolled UID")

    budget.check()
    with _idle_udp_enrollment(state) as lease:
        budget.check()
        with pin_network_namespace() as namespace:
            require_loopback_only()
            namespace.recheck()
            manifest = {**data, "topology_sha256": plan.sha256, "namespace": asdict(namespace.identity)}
            for role, row in rows.items():
                budget.check()
                manifest[role] = _observed_role(row, role, policy.uid)
            config = _configuration(manifest, plan)
            _verify_udp_lab_files(
                {members["sender"]: config.sender, members["receiver"]: config.receiver}, policy, namespace, lease, budget,
            )
    return manifest


def enroll_udp_probe_command(topology: Path, *, recipe: Path, operator_authorized: bool, timeout: int) -> dict[str, object]:
    """Return a completed v1 lab document without creating or changing lab state."""
    if operator_authorized is not True:
        raise ConfigurationError("Native UDP probe enrollment requires explicit operator authorization")
    if sys.platform != "linux":
        raise ConfigurationError("Native UDP probe enrollment requires the Linux lab host")
    if not isinstance(topology, Path) or not isinstance(recipe, Path):
        raise ConfigurationError("Native UDP probe enrollment requires paths to the topology and operator recipe")
    if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT_SECONDS:
        raise ConfigurationError(f"Native UDP enrollment timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")
    try:
        with _cancellation_signals() as cancellation:
            return _enroll(topology, recipe, Budget(uuid4().hex, monotonic() + timeout, cancellation))
    except ConfigurationError:
        raise
    except (ConsoleCaptureError, ContainmentRejected, RecoveryRequired, RunCancelled, OSError, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc
