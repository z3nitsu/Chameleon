# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect a planned flow without opening sockets or admitting a deployment."""

from dataclasses import asdict
from ipaddress import IPv4Address
from typing import cast

from .config import ConfigurationError
from .network_attribution import NetworkAttachment, NetworkAttributionError, NetworkEnvironmentBindings, _planned_machines
from .network_environment import NetworkEnvironmentPlan, _fields, _identifier
from .network_policy import DnsService, HttpService, NetworkDecision, NetworkIngress, NetworkPolicy


_INSPECTION_INSTANCE = "configuration-inspection"


def _permitted_decision(actual: NetworkDecision) -> dict[str, object]:
    if actual.destination is not None:
        return {"kind": "peer", "destination": actual.destination.machine_id, "network_id": actual.destination.network_id}
    service = actual.service
    if isinstance(service, DnsService):
        return {"kind": "dns", "service": service.service_id, "response": service.response, "answer_address": service.answer_address}
    if isinstance(service, HttpService):
        return {"kind": "http-proxy" if service.proxy else "http", "service": service.service_id,
                "status_code": service.status_code, **({"http_outage": asdict(service.outage)} if service.outage else {})}
    raise ConfigurationError("The configured network policy returned an unsupported flow decision")


def inspect_network_flow(plan: NetworkEnvironmentPlan, flow: object) -> dict[str, object]:
    """Apply the configured policy for one proposed new flow in a single environment."""
    query = _fields(flow, {"source", "destination_address", "protocol", "port"}, "Network flow")
    source = _identifier(query["source"], "Flow source machine")
    destination, protocol, port = query["destination_address"], query["protocol"], query["port"]
    if type(destination) is not str or not 1 <= len(destination) <= 15:
        raise ConfigurationError("Flow destination must be a canonical IPv4 address")
    try:
        if str(IPv4Address(destination)) != destination:
            raise ValueError
    except ValueError:
        raise ConfigurationError("Flow destination must be a canonical IPv4 address") from None
    if type(protocol) is not str or protocol not in ("tcp", "udp"):
        raise ConfigurationError("Flow protocol must be tcp or udp")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ConfigurationError("Flow destination port must be an integer from 1 to 65535")
    if type(plan) is not NetworkEnvironmentPlan:
        raise ConfigurationError("Flow inspection requires a validated network environment plan")

    try:
        planned = _planned_machines(plan)
    except NetworkAttributionError as exc:
        raise ConfigurationError("Flow inspection requires a canonical network environment plan") from exc
    actual = None
    origin = planned.get(source)
    if origin is None:
        machines = cast(list[dict[str, object]], plan.settings()["machines"])
        if not any(machine["id"] == source for machine in machines):
            raise ConfigurationError("Flow source must name a configured machine")
        network, address = None, None
        reason = "detached-source"
    else:
        network, address = origin
        reason = "no-matching-policy"
        # The tokens bind logical fixture identities only within this inspection.
        attachments = {
            machine: NetworkAttachment(machine, segment, "configuration-only", segment, machine, "inspection")
            for machine, (segment, _) in planned.items()
        }
        binding = NetworkEnvironmentBindings(_INSPECTION_INSTANCE, plan, tuple(attachments.values()))
        attachment = attachments[source]
        actual = NetworkPolicy((binding,)).decide(NetworkIngress(
            binding.instance_id, attachment.adapter_id, attachment.segment_id, attachment.port_id, attachment.generation,
            address, destination, protocol, port,
        ))

    shaping = asdict(actual.shaping) if actual is not None else None
    if shaping is not None and shaping["rate_bps"] is None:
        del shaping["rate_bps"]
    return {
        "scope": "configured-network-policy", "environment_sha256": plan.sha256,
        "flow": {"source": source, "destination_address": destination, "protocol": protocol, "port": port},
        "source": {"network_id": network, "address": address},
        "decision": {"kind": "denied", "reason": reason} if actual is None else _permitted_decision(actual),
        "shaping": shaping,
    }
