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
from .host_link_identity import pin_network_namespace
from .network_attribution import _MAX_ENVIRONMENTS
from .network_environment import NetworkEnvironmentPlan
from .qemu_udp_peer_batch import _member
from .qemu_udp_probe_batch_config import _MAX_BATCH_CONFIG_BYTES, _batch_configuration, _batch_topology
from .qemu_udp_probe_config import _launch_policy, _state
from .qemu_udp_probe_lab import _ROLE_FIELDS, _ROLES, _idle_udp_enrollment, _observed_role, _recipe_member, _verify_udp_lab_files
from .route_netlink import require_loopback_only
from .smoke_cli import _cancellation_signals, _fields, _read_operator_file
from .worlds import MAX_TIMEOUT_SECONDS


_RECIPE_FIELDS = frozenset({"version", "state", "policy", "pairs"})
_PAIR_RECIPE_FIELDS = frozenset({"topology", *_ROLES})


def _enroll_batch(recipe: Path, budget: Budget) -> dict[str, object]:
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
    for value in entries:
        budget.check()
        pair = _fields(value, _PAIR_RECIPE_FIELDS, "native UDP probe batch pair recipe")
        plan = _batch_topology(pair["topology"], plans)
        roles = {role: _fields(pair[role], _ROLE_FIELDS, f"UDP probe {role} recipe") for role in _ROLES}
        members.extend(_recipe_member(row) for row in roles.values())
        drafts.append((pair["topology"], plan.sha256, roles))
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


def enroll_udp_probe_batch_command(*, recipe: Path, operator_authorized: bool, timeout: int) -> dict[str, object]:
    """Return existing v1 batch lab JSON after checking all original resources."""
    if operator_authorized is not True:
        raise ConfigurationError("Native UDP probe batch enrollment requires explicit operator authorization")
    if sys.platform != "linux":
        raise ConfigurationError("Native UDP probe batch enrollment requires the Linux lab host")
    if not isinstance(recipe, Path):
        raise ConfigurationError("Native UDP probe batch enrollment requires a protected recipe path")
    if type(timeout) is not int or not 1 <= timeout <= MAX_TIMEOUT_SECONDS:
        raise ConfigurationError(f"Native UDP enrollment timeout must be between 1 and {MAX_TIMEOUT_SECONDS} seconds")
    try:
        with _cancellation_signals() as cancellation:
            return _enroll_batch(recipe, Budget(uuid4().hex, monotonic() + timeout, cancellation))
    except ConfigurationError:
        raise
    except (ConsoleCaptureError, ContainmentRejected, RecoveryRequired, RunCancelled, OSError, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc
