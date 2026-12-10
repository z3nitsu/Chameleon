# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate private native UDP enrollment from reviewed inputs and live file pins."""

from contextlib import ExitStack
from dataclasses import asdict, replace
from pathlib import Path
import sys
from time import monotonic
from typing import cast
from uuid import uuid4

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .console_capture import ConsoleCaptureError
from .controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from .host_link_identity import pin_network_namespace
from .qemu_batch_journal import BatchMember
from .qemu_native_launcher import _open_native_launch_inputs
from .qemu_native_state import open_native_qemu_state
from .qemu_network_scope import require_qemu_network_scope
from .qemu_udp_probe_config import _GUEST_FIELDS, _configuration, _launch_policy, _path, _read_udp_probe_plan, _state
from .qemu_udp_probe_consoles import observe_empty_udp_probe_console, open_native_udp_probe_console
from .route_netlink import require_loopback_only
from .scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES
from .smoke_cli import _cancellation_signals, _fields, _read_operator_file
from .udp_peer_probe_trace import decode_udp_probe_port
from .worlds import MAX_TIMEOUT_SECONDS


_RECIPE_FIELDS = frozenset({"version", "state", "policy", "sender", "receiver"})
_ROLE_FIELDS = (_GUEST_FIELDS - {"console"}) | {"console_path"}
_ROLES = ("sender", "receiver")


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
    ports = {role: decode_udp_probe_port(row["port"]) for role, row in rows.items()}
    members = {
        role: BatchMember(port.instance_id, port.attachment.machine_id, cast(str, rows[role]["domain_uuid"]))
        for role, port in ports.items()
    }
    state = _state(data["state"], tuple(members.values()))
    policy = _launch_policy(data["policy"])
    if state.uid != policy.uid:
        raise ConfigurationError("The UDP probe state and launch policy require the same enrolled UID")

    budget.check()
    with open_native_qemu_state(state, operator_authorized=True) as lease:
        active = lease.journal.active_run_id()
        if active is not None:
            raise RecoveryRequired(f"Retire the existing native UDP probe run {active} before enrolling fresh consoles")
        lease.journal.require_idle_launch_storage()
        budget.check()
        with pin_network_namespace() as namespace:
            require_loopback_only()
            namespace.recheck()
            manifest = {**data, "topology_sha256": plan.sha256, "namespace": asdict(namespace.identity)}
            for role, row in rows.items():
                budget.check()
                console_path = _path(row["console_path"], f"UDP probe {role} console path")
                console = observe_empty_udp_probe_console(console_path, owner_uid=policy.uid)
                manifest[role] = {
                    **{key: value for key, value in row.items() if key != "console_path"},
                    "console": {**asdict(console), "path": console.path.as_posix()},
                }
            config = _configuration(manifest, plan)
            by_role = {"sender": config.sender, "receiver": config.receiver}
            roster = {members[role]: replace(guest.guest, initrd_bytes=guest.image.archive_bytes)
                      for role, guest in by_role.items()}
            with (
                _open_native_launch_inputs(roster, policy, budget) as (executable, boot_inputs),
                ExitStack() as consoles,
            ):
                console_limit = min(policy.serial_limit_bytes, MAX_ROUTE_PROBE_CONSOLE_BYTES)
                sources = []
                for guest in by_role.values():
                    budget.check()
                    sources.append(consoles.enter_context(open_native_udp_probe_console(
                        guest.console, owner_uid=policy.uid, max_bytes=console_limit,
                    )))
                executable.recheck()
                for boot in boot_inputs.values():
                    budget.check()
                    boot.recheck()
                for source in sources:
                    budget.check()
                    source.require_empty()
                require_loopback_only()
                namespace.recheck()
                lease.recheck()
                budget.check()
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
