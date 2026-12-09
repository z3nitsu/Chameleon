# SPDX-License-Identifier: GPL-3.0-or-later
"""Resolve trusted adapter attachment identities to planned machines."""

import re
from dataclasses import dataclass
from typing import cast

from .config import MAX_CONFIG_BYTES
from .network_environment import MAX_MACHINES, NetworkEnvironmentPlan, validate_network_environment

_LOGICAL_ID = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}", re.ASCII)
_ADAPTER_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}", re.ASCII)
_MAX_ENVIRONMENTS = 32


class NetworkAttributionError(ValueError):
    """An attachment identity or its enrollment could not be attributed."""


def _identifier(value: str, label: str, pattern: re.Pattern[str]) -> None:
    if type(value) is not str or pattern.fullmatch(value) is None:
        raise NetworkAttributionError(f"Invalid {label} for network attribution")


def _port_key(adapter_id: str, segment_id: str, port_id: str, generation: str) -> tuple[str, str, str]:
    _identifier(adapter_id, "adapter ID", _ADAPTER_TOKEN)
    _identifier(segment_id, "segment ID", _ADAPTER_TOKEN)
    _identifier(port_id, "port ID", _ADAPTER_TOKEN)
    _identifier(generation, "attachment generation", _ADAPTER_TOKEN)
    return adapter_id, segment_id, port_id


@dataclass(frozen=True, slots=True)
class NetworkAttachment:
    """An adapter-observed port and generation for an enrolled machine."""

    machine_id: str
    network_id: str
    adapter_id: str
    segment_id: str
    port_id: str
    generation: str

    def __post_init__(self) -> None:
        _identifier(self.machine_id, "machine ID", _LOGICAL_ID)
        _identifier(self.network_id, "network ID", _LOGICAL_ID)
        _port_key(self.adapter_id, self.segment_id, self.port_id, self.generation)


@dataclass(frozen=True, slots=True)
class NetworkEnvironmentBindings:
    """An environment instance with its full, immutable attachment inventory."""

    instance_id: str
    plan: NetworkEnvironmentPlan
    attachments: tuple[NetworkAttachment, ...]

    def __post_init__(self) -> None:
        _identifier(self.instance_id, "environment instance ID", _LOGICAL_ID)
        if type(self.plan) is not NetworkEnvironmentPlan:
            raise NetworkAttributionError("Network attribution requires a validated environment plan")
        if type(self.attachments) is not tuple or len(self.attachments) > MAX_MACHINES:
            raise NetworkAttributionError("Network attribution requires a bounded tuple of attachments")
        if any(type(attachment) is not NetworkAttachment for attachment in self.attachments):
            raise NetworkAttributionError("Network attribution requires typed attachments")


@dataclass(frozen=True, slots=True)
class AttributedNetworkAttachment:
    instance_id: str
    machine_id: str
    network_id: str
    address: str


def _planned_machines(plan: NetworkEnvironmentPlan) -> dict[str, tuple[str, str]]:
    if type(plan.canonical_json) is not bytes or not 0 < len(plan.canonical_json) <= MAX_CONFIG_BYTES:
        raise NetworkAttributionError("Network attribution requires a bounded environment plan")
    try:
        settings = plan.settings()
        canonical = validate_network_environment(settings)
    except (ValueError, RecursionError) as exc:
        raise NetworkAttributionError("Network attribution requires a valid environment plan") from exc
    if canonical != plan:
        raise NetworkAttributionError("Network attribution requires the canonical environment plan")
    machines = cast(list[dict[str, object]], settings["machines"])
    return {
        cast(str, machine["id"]): (cast(str, machine["network"]), cast(str, machine["address"]))
        for machine in machines if machine["network"] is not None
    }


class NetworkAttributor:
    """Read-only snapshot of explicitly enrolled concurrent attachments.

    The adapter supplies trusted port and generation observations and replaces
    this snapshot when they change. Attribution provides no isolation verdict
    and does not use any address claimed in packet bytes.
    """

    def __init__(self, environments: tuple[NetworkEnvironmentBindings, ...]) -> None:
        if type(environments) is not tuple or not 1 <= len(environments) <= _MAX_ENVIRONMENTS:
            raise NetworkAttributionError("Network attribution requires a bounded tuple of environment bindings")

        instances: set[str] = set()
        segment_owners: dict[tuple[str, str], tuple[str, str]] = {}
        ports: dict[tuple[str, str, str], tuple[str, AttributedNetworkAttachment]] = {}
        for environment in environments:
            if type(environment) is not NetworkEnvironmentBindings:
                raise NetworkAttributionError("Network attribution requires typed environment bindings")
            instance_id = environment.instance_id
            if instance_id in instances:
                raise NetworkAttributionError("An environment instance is enrolled more than once")
            instances.add(instance_id)
            pending = _planned_machines(environment.plan)
            network_segments: dict[str, tuple[str, str]] = {}
            for attachment in environment.attachments:
                planned = pending.pop(attachment.machine_id, None)
                if planned is None:
                    raise NetworkAttributionError("An attachment names an unknown, unattached or repeated machine")
                network_id, address = planned
                if attachment.network_id != network_id:
                    raise NetworkAttributionError("An attachment differs from its machine's planned network")

                segment = attachment.adapter_id, attachment.segment_id
                owner = instance_id, network_id
                if segment_owners.setdefault(segment, owner) != owner:
                    raise NetworkAttributionError("An adapter segment is shared by multiple networks or environments")
                if network_segments.setdefault(network_id, segment) != segment:
                    raise NetworkAttributionError("A logical network is split across multiple adapter segments")
                port = attachment.adapter_id, attachment.segment_id, attachment.port_id
                if port in ports:
                    raise NetworkAttributionError("An adapter segment has a repeated port identity")
                ports[port] = (
                    attachment.generation,
                    AttributedNetworkAttachment(instance_id, attachment.machine_id, network_id, address),
                )
            if pending:
                raise NetworkAttributionError("The environment is missing one or more planned attachments")
        self._ports = ports

    def attribute(
        self, instance_id: str, adapter_id: str, segment_id: str, port_id: str, generation: str,
    ) -> AttributedNetworkAttachment:
        """Resolve an observation against the exact enrolled port generation."""
        _identifier(instance_id, "environment instance ID", _LOGICAL_ID)
        key = _port_key(adapter_id, segment_id, port_id, generation)
        enrolled = self._ports.get(key)
        if enrolled is None or (generation, instance_id) != (enrolled[0], enrolled[1].instance_id):
            raise NetworkAttributionError("No current enrolled attachment matches the supplied identity")
        return enrolled[1]
