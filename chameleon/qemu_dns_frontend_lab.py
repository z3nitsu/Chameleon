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
from .host_link_identity import pin_network_namespace
from .network_environment import NetworkEnvironmentPlan
from .qemu_dns_frontend_config import _MAX_STUDY_CONFIG_BYTES, _configuration, _environment_rows, _topology
from .qemu_dns_frontend_study import NativeDnsFrontendActiveRun
from .qemu_native_state import open_native_qemu_state
from .qemu_udp_probe_config import _launch_policy, _path, _state
from .qemu_udp_probe_consoles import observe_empty_udp_probe_console
from .qemu_udp_probe_lab import _ROLE_FIELDS, _recipe_member, _verify_udp_lab_files
from .route_netlink import require_loopback_only
from .smoke_cli import _cancellation_signals, _fields, _read_operator_file
from .worlds import MAX_TIMEOUT_SECONDS


_RECIPE_FIELDS = frozenset({"version", "state", "policy", "environments"})
_ENVIRONMENT_RECIPE_FIELDS = frozenset({"topology", "clients"})


def _observe_client(row: dict[str, object], uid: int) -> dict[str, object]:
    path = _path(row["console_path"], "DNS client console path")
    console = observe_empty_udp_probe_console(path, owner_uid=uid)
    return {
        **{key: value for key, value in row.items() if key != "console_path"},
        "console": {**asdict(console), "path": console.path.as_posix()},
    }


def _enroll_dns_study(recipe: Path, budget: Budget) -> dict[str, object]:
    budget.check()
    data = _fields(decode_json_object(_read_operator_file(
        recipe, limit=_MAX_STUDY_CONFIG_BYTES, label="native DNS study recipe",
    )), _RECIPE_FIELDS, "native DNS study recipe")
    if type(data["version"]) is not int or data["version"] != 1:
        raise ConfigurationError("Only native DNS study recipe version 1 is supported")
    entries = _environment_rows(data["environments"], fields=_ENVIRONMENT_RECIPE_FIELDS)
    policy = _launch_policy(data["policy"])
    plans: dict[Path, NetworkEnvironmentPlan] = {}
    drafts = []
    members = []
    for entry in entries:
        budget.check()
        plan = _topology(entry["topology"], plans)
        rows = tuple(_fields(row, _ROLE_FIELDS, "DNS client recipe") for row in cast(list[object], entry["clients"]))
        members.extend(_recipe_member(row) for row in rows)
        drafts.append((entry["topology"], plan.sha256, rows))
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


def enroll_dns_frontend_study_command(*, recipe: Path, operator_authorized: bool, timeout: int) -> dict[str, object]:
    """Return the version 1 lab JSON only after the original native inputs were checked."""
    if operator_authorized is not True:
        raise ConfigurationError("Native DNS study enrollment requires explicit operator authorization")
    if sys.platform != "linux":
        raise ConfigurationError("Native DNS study enrollment requires the Linux lab host")
    if not isinstance(recipe, Path):
        raise ConfigurationError("Native DNS study enrollment requires a protected recipe path")
    if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT_SECONDS:
        raise ConfigurationError(f"Native DNS study enrollment timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")
    try:
        with _cancellation_signals() as cancellation:
            return _enroll_dns_study(recipe, Budget(uuid4().hex, monotonic() + timeout, cancellation))
    except (ConfigurationError, NativeDnsFrontendActiveRun):
        raise
    except (ConsoleCaptureError, ContainmentRejected, RecoveryRequired, RunCancelled, OSError, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc
