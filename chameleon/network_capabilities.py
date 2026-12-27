# SPDX-License-Identifier: GPL-3.0-or-later
"""Project the data-plane requirements of a canonical network environment."""

from dataclasses import dataclass
from enum import StrEnum
from typing import cast

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .network_environment import MAX_ALLOW_RULES, MachineAllowRule, NetworkEnvironmentPlan, validate_network_environment


class NetworkCapability(StrEnum):
    DNS_UDP = "dns-udp"
    DNS_TCP = "dns-tcp"
    HTTP_TCP = "http-tcp"
    HTTP_PROXY = "http-proxy"
    HTTP_OUTAGE = "http-outage"
    PEER_UDP = "peer-udp"
    PEER_TCP = "peer-tcp"
    LATENCY = "latency"
    SEEDED_LOSS = "seeded-loss"
    RATE_LIMIT = "rate-limit"


@dataclass(frozen=True, slots=True)
class NetworkRequirement:
    """One declared requirement for an attached machine or its directed peer flow."""

    capability: NetworkCapability
    machine_id: str
    service_id: str | None = None
    peer_id: str | None = None
    destination_port: int | None = None


def network_requirements(plan: NetworkEnvironmentPlan) -> tuple[NetworkRequirement, ...]:
    """List required capabilities in stable machine, capability and endpoint order."""
    if (
        type(plan) is not NetworkEnvironmentPlan or type(plan.canonical_json) is not bytes
        or not 0 < len(plan.canonical_json) <= MAX_CONFIG_BYTES
        or type(plan.rules) is not tuple or len(plan.rules) > MAX_ALLOW_RULES
        or any(
            type(rule) is not MachineAllowRule or type(rule.source) is not str or type(rule.destination) is not str
            or type(rule.protocol) is not str or type(rule.port) is not int
            for rule in plan.rules
        )
    ):
        raise ConfigurationError("Network requirements need a canonical typed environment plan")
    settings = decode_json_object(plan.canonical_json)
    if validate_network_environment(settings) != plan:
        raise ConfigurationError("Network requirements need a canonical typed environment plan")

    requirements = []
    for machine in cast(list[dict[str, object]], settings["machines"]):
        if machine["network"] is None:
            continue
        machine_id = cast(str, machine["id"])
        dns = cast(str | None, machine["dns"])
        if dns is not None:
            requirements.extend((
                NetworkRequirement(NetworkCapability.DNS_UDP, machine_id, service_id=dns),
                NetworkRequirement(NetworkCapability.DNS_TCP, machine_id, service_id=dns),
            ))
        http = cast(str | None, machine["http"])
        if http is not None:
            mode = NetworkCapability.HTTP_PROXY if machine.get("http_proxy") else NetworkCapability.HTTP_TCP
            requirements.append(NetworkRequirement(mode, machine_id, service_id=http))
            if machine.get("http_outage") is not None:
                requirements.append(NetworkRequirement(NetworkCapability.HTTP_OUTAGE, machine_id, service_id=http))

        world = cast(dict[str, object], machine["world"])
        network = cast(dict[str, object], world["network"])
        if network["latency_ms"]:
            requirements.append(NetworkRequirement(NetworkCapability.LATENCY, machine_id))
        if network["packet_loss_percent"]:
            requirements.append(NetworkRequirement(NetworkCapability.SEEDED_LOSS, machine_id))
        if machine.get("rate_bps") is not None:
            requirements.append(NetworkRequirement(NetworkCapability.RATE_LIMIT, machine_id))

    for rule in plan.rules:
        capability = NetworkCapability.PEER_UDP if rule.protocol == "udp" else NetworkCapability.PEER_TCP
        requirements.append(NetworkRequirement(capability, rule.source, peer_id=rule.destination, destination_port=rule.port))

    return tuple(sorted(requirements, key=lambda item: (
        item.machine_id, item.capability.value, item.service_id or "", item.peer_id or "", item.destination_port or 0,
    )))
