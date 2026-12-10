# SPDX-License-Identifier: GPL-3.0-or-later
"""Read one protected deployment enrollment for concurrent native UDP probes."""

from dataclasses import dataclass
from pathlib import Path
import sys

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .controller import ContainmentRejected
from .link_topology import NetworkNamespaceIdentity
from .network_attribution import NetworkEnvironmentBindings, _MAX_ENVIRONMENTS
from .network_environment import NetworkEnvironmentPlan
from .qemu_batch_journal import BatchMember
from .qemu_native_launcher import NativeQemuLaunchPolicy
from .qemu_native_state import NativeQemuStateEnrollment
from .qemu_udp_peer_batch import NativeUdpProbePair, require_native_udp_probe_batch_layout
from .qemu_udp_probe_config import _NAMESPACE_FIELDS, _guest, _launch_policy, _path, _read_udp_probe_plan, _state
from .smoke_cli import _fields, _read_operator_file


_CONFIG_FIELDS = frozenset({"version", "state", "policy", "namespace", "pairs"})
_PAIR_FIELDS = frozenset({"topology", "topology_sha256", "sender", "receiver"})
_MAX_BATCH_CONFIG_BYTES = _MAX_ENVIRONMENTS * MAX_CONFIG_BYTES


@dataclass(frozen=True, slots=True)
class NativeUdpProbeBatchConfiguration:
    """Reviewed inputs for one batch. The runner verifies the live resources."""

    state: NativeQemuStateEnrollment
    policy: NativeQemuLaunchPolicy
    namespace: NetworkNamespaceIdentity
    pairs: tuple[NativeUdpProbePair, ...]


def _batch_topology(value: object, plans: dict[Path, NetworkEnvironmentPlan]) -> NetworkEnvironmentPlan:
    topology = Path(_path(value, "UDP probe topology path"))
    if topology not in plans:
        plans[topology] = _read_udp_probe_plan(topology)
    return plans[topology]


def _load_pair(value: object, plans: dict[Path, NetworkEnvironmentPlan]) -> NativeUdpProbePair:
    data = _fields(value, _PAIR_FIELDS, "native UDP probe batch pair")
    plan = _batch_topology(data["topology"], plans)
    if type(data["topology_sha256"]) is not str or data["topology_sha256"] != plan.sha256:
        raise ConfigurationError("The UDP probe batch pair differs from the validated topology")
    sender = _guest(data["sender"], "sender")
    receiver = _guest(data["receiver"], "receiver")
    first, second = sender.guest.port, receiver.guest.port
    environment = NetworkEnvironmentBindings(first.instance_id, plan, (first.attachment, second.attachment))
    return NativeUdpProbePair(environment, sender, receiver)


def _batch_configuration(value: object, plans: dict[Path, NetworkEnvironmentPlan]) -> NativeUdpProbeBatchConfiguration:
    data = _fields(value, _CONFIG_FIELDS, "native UDP probe batch enrollment")
    if type(data["version"]) is not int or data["version"] != 1:
        raise ConfigurationError("Only native UDP probe batch enrollment version 1 is supported")
    entries = data["pairs"]
    if type(entries) is not list or not 2 <= len(entries) <= _MAX_ENVIRONMENTS:
        raise ConfigurationError(f"Native UDP probe batch enrollment requires 2 to {_MAX_ENVIRONMENTS} pairs")
    policy = _launch_policy(data["policy"])
    namespace = NetworkNamespaceIdentity(**_fields(data["namespace"], _NAMESPACE_FIELDS, "UDP probe namespace"))
    pairs = tuple(_load_pair(entry, plans) for entry in entries)
    members = tuple(
        BatchMember(pair.environment.instance_id, guest.guest.port.attachment.machine_id, guest.guest.binding.domain_uuid)
        for pair in pairs for guest in (pair.sender, pair.receiver)
    )
    state = _state(data["state"], members)
    require_native_udp_probe_batch_layout(state, pairs, policy)
    return NativeUdpProbeBatchConfiguration(state, policy, namespace, pairs)


def load_native_udp_probe_batch_config(lab: Path) -> NativeUdpProbeBatchConfiguration:
    """Load protected operator inputs without opening consoles, state or providers."""
    if sys.platform != "linux":
        raise ConfigurationError("Native UDP probe batch enrollment requires the Linux lab host")
    if not isinstance(lab, Path):
        raise ConfigurationError("Native UDP probe batch enrollment requires an operator file path")
    try:
        data = decode_json_object(_read_operator_file(
            lab, limit=_MAX_BATCH_CONFIG_BYTES, label="native UDP probe batch enrollment",
        ))
        return _batch_configuration(data, {})
    except ConfigurationError:
        raise
    except (ContainmentRejected, OSError, ValueError) as exc:
        raise ConfigurationError(str(exc)) from exc
