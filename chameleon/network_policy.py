# SPDX-License-Identifier: GPL-3.0-or-later
"""Decide bounded simulator ingress against a trusted attachment snapshot.

An adapter supplies the observed interface identity and replaces its enrollment
when attachments change. These decisions neither forward traffic nor verify
that the adapter can enforce isolation, service dispatch, or impairment.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, cast

from .network_attribution import (
    AttributedNetworkAttachment, NetworkAttachment, NetworkAttributionError, NetworkAttributor,
    NetworkEnvironmentBindings,
)
from .network_environment import NetworkEnvironmentPlan
from .simulation import DNS_PORT, HTTP_PORT, HTTP_PROXY_PORT
from .worlds import HttpOutage, validate_world


@dataclass(frozen=True, slots=True)
class NetworkIngress:
    """A trusted attachment observation and untrusted parsed packet fields."""

    instance_id: str
    adapter_id: str
    segment_id: str
    port_id: str
    generation: str
    source_address: str
    destination_address: str
    protocol: str
    destination_port: int


@dataclass(frozen=True, slots=True)
class DnsService:
    service_id: str
    frontend_address: str
    response: Literal["address", "nxdomain"]
    answer_address: str | None


@dataclass(frozen=True, slots=True)
class HttpService:
    service_id: str
    frontend_address: str
    status_code: Literal[200, 503]
    proxy: bool = False
    outage: HttpOutage | None = None

    @property
    def port(self) -> int:
        return HTTP_PROXY_PORT if self.proxy else HTTP_PORT


@dataclass(frozen=True, slots=True)
class NetworkImpairment:
    """The machine's requested shaping parameters, before adapter admission."""

    delay_ms: int
    packet_loss_percent: int
    loss_seed: int | None
    rate_bps: int | None = None

    @property
    def active(self) -> bool:
        return bool(self.delay_ms or self.packet_loss_percent or self.rate_bps is not None)

    def minimum_wait_ns(self, frame_bytes: int) -> int:
        """Add the serialization time of one delivered Ethernet frame, rounded up."""
        wait = self.delay_ms * 1_000_000
        if self.rate_bps is None:
            return wait
        return wait + (frame_bytes * 8_000_000_000 + self.rate_bps - 1) // self.rate_bps


@dataclass(frozen=True, slots=True)
class NetworkDecision:
    source: AttributedNetworkAttachment
    destination: NetworkAttachment | None
    service: DnsService | HttpService | None
    environment_sha256: str
    world_sha256: str
    shaping: NetworkImpairment


@dataclass(frozen=True, slots=True)
class _MachinePolicy:
    world_sha256: str
    shaping: NetworkImpairment
    dns: DnsService | None
    http: HttpService | None


@dataclass(frozen=True, slots=True)
class _InstancePolicy:
    plan: NetworkEnvironmentPlan
    environment_sha256: str
    machines: dict[str, _MachinePolicy]
    destinations: dict[str, NetworkAttachment]
    udp_neighbors: frozenset[tuple[str, str]]
    tcp_neighbors: frozenset[tuple[str, str]]


def _instance(environment: NetworkEnvironmentBindings) -> _InstancePolicy:
    settings = environment.plan.settings()
    machines = cast(list[dict[str, object]], settings["machines"])
    services = cast(list[dict[str, object]], settings["services"])
    frontends = {
        (cast(str, service["id"]), frontend["network"]): frontend["address"]
        for service in services for frontend in cast(list[dict[str, str]], service["frontends"])
    }
    attachments = {attachment.machine_id: attachment for attachment in environment.attachments}
    policies: dict[str, _MachinePolicy] = {}
    destinations: dict[str, NetworkAttachment] = {}
    for machine in machines:
        machine_id = cast(str, machine["id"])
        attachment = attachments.get(machine_id)
        if attachment is None:
            continue  # The attributor already checked that only Blackout is detached.
        destinations[cast(str, machine["address"])] = attachment
        world = validate_world(machine["world"])
        network = cast(dict[str, object], world.settings()["network"])
        shaping = NetworkImpairment(
            cast(int, network["latency_ms"]), cast(int, network["packet_loss_percent"]),
            cast(int | None, network.get("loss_seed")), cast(int | None, machine.get("rate_bps")),
        )
        http = None
        http_id = cast(str | None, machine["http"])
        if http_id is not None:
            http_options = cast(dict[str, object], network["http"])
            http = HttpService(
                http_id, frontends[http_id, attachment.network_id], cast(Literal[200, 503], http_options["status_code"]),
                proxy=machine.get("http_proxy") is True,
                outage=HttpOutage.parse(machine["http_outage"]) if machine.get("http_outage") is not None else None,
            )
        dns = None
        dns_id = cast(str | None, machine["dns"])
        if dns_id is not None:
            frontend = frontends[dns_id, attachment.network_id]
            dns_options = cast(dict[str, object], network["dns"])
            response = cast(Literal["address", "nxdomain"], dns_options["response"])
            address = http.frontend_address if http is not None else frontend
            dns = DnsService(dns_id, frontend, response, address if response == "address" else None)
        policies[machine_id] = _MachinePolicy(world.sha256, shaping, dns, http)
    udp_neighbors = frozenset((rule.source, rule.destination) for rule in environment.plan.rules if rule.protocol == "udp")
    tcp_neighbors = frozenset(
        pair for rule in environment.plan.rules if rule.protocol == "tcp"
        for pair in ((rule.source, rule.destination), (rule.destination, rule.source))
    )
    return _InstancePolicy(environment.plan, environment.plan.sha256, policies, destinations, udp_neighbors, tcp_neighbors)


class NetworkPolicy:
    """Default-deny policy over one immutable snapshot of enrolled environments."""

    def __init__(self, environments: tuple[NetworkEnvironmentBindings, ...]) -> None:
        self._attributor = NetworkAttributor(environments)
        self._instances = {environment.instance_id: _instance(environment) for environment in environments}

    def environment_plan(self, instance_id: str) -> NetworkEnvironmentPlan | None:
        """Return the immutable plan behind an enrolled environment's policy."""
        instance = self._instances.get(instance_id) if type(instance_id) is str else None
        return instance.plan if instance is not None else None

    def has_attachment(self, instance_id: str, attachment: NetworkAttachment) -> bool:
        """Check the logical and observed identity of a port before reading ingress."""
        if type(attachment) is not NetworkAttachment:
            return False
        try:
            source = self._attributor.attribute(
                instance_id, attachment.adapter_id, attachment.segment_id, attachment.port_id, attachment.generation,
            )
        except NetworkAttributionError:
            return False
        return (source.machine_id, source.network_id) == (attachment.machine_id, attachment.network_id)

    def impairment_at_attachment(self, instance_id: str, attachment: NetworkAttachment) -> NetworkImpairment | None:
        """Read the requested shaping for the exact currently enrolled port."""
        if not self.has_attachment(instance_id, attachment):
            return None
        return self._instances[instance_id].machines[attachment.machine_id].shaping

    def _verified_source(self, ingress: NetworkIngress) -> AttributedNetworkAttachment | None:
        if any(type(value) is not str or not 1 <= len(value) <= 15 for value in (
            ingress.source_address, ingress.destination_address,
        )):
            return None
        try:
            source = self._attributor.attribute(
                ingress.instance_id, ingress.adapter_id, ingress.segment_id, ingress.port_id, ingress.generation,
            )
        except NetworkAttributionError:
            return None
        return source if source.address == ingress.source_address else None

    def has_ingress_source(self, ingress: NetworkIngress) -> bool:
        """Check source attribution before holding a stateful data-path resource."""
        return type(ingress) is NetworkIngress and self._verified_source(ingress) is not None

    def decide(self, ingress: NetworkIngress) -> NetworkDecision | None:
        """Decide a local service request or a new directed machine flow within one instance."""
        if (
            type(ingress) is not NetworkIngress
            or type(ingress.protocol) is not str or ingress.protocol not in ("tcp", "udp")
            or type(ingress.destination_port) is not int or not 1 <= ingress.destination_port <= 65535
        ):
            return None
        source = self._verified_source(ingress)
        if source is None:
            return None
        instance = self._instances[source.instance_id]
        policy = instance.machines[source.machine_id]
        destination = instance.destinations.get(ingress.destination_address)
        service = None
        if destination is not None:
            if not instance.plan.allows_machine_flow(
                source.machine_id, destination.machine_id, ingress.protocol, ingress.destination_port,
            ):
                return None
        elif policy.dns is not None and (
            ingress.destination_address, ingress.destination_port,
        ) == (policy.dns.frontend_address, DNS_PORT):
            service = policy.dns
        elif policy.http is not None and (
            ingress.destination_address, ingress.protocol, ingress.destination_port,
        ) == (policy.http.frontend_address, "tcp", policy.http.port):
            service = policy.http
        else:
            return None
        return NetworkDecision(
            source=source, destination=destination, service=service, environment_sha256=instance.environment_sha256,
            world_sha256=policy.world_sha256, shaping=policy.shaping,
        )

    def decide_udp_peer_neighbor(self, ingress: NetworkIngress) -> NetworkDecision | None:
        """Match neighbor discovery to an enrolled peer with a directed UDP grant.

        Port zero identifies a lookup before the UDP port is known. A later
        datagram still needs an exact port decision and adapter route checks.
        """
        return self._peer_neighbor(ingress, "udp")

    def decide_tcp_peer_neighbor(self, ingress: NetworkIngress) -> NetworkDecision | None:
        """Resolve a TCP peer's next hop for setup or an authorized flow's return path."""
        return self._peer_neighbor(ingress, "tcp")

    def _peer_neighbor(self, ingress: NetworkIngress, protocol: str) -> NetworkDecision | None:
        if (
            type(ingress) is not NetworkIngress or type(ingress.protocol) is not str or ingress.protocol != protocol
            or type(ingress.destination_port) is not int or ingress.destination_port != 0
        ):
            return None
        source = self._verified_source(ingress)
        if source is None:
            return None
        instance = self._instances[source.instance_id]
        destination = instance.destinations.get(ingress.destination_address)
        neighbors = instance.udp_neighbors if protocol == "udp" else instance.tcp_neighbors
        if destination is None or (source.machine_id, destination.machine_id) not in neighbors:
            return None
        policy = instance.machines[source.machine_id]
        return NetworkDecision(
            source=source, destination=destination, service=None, environment_sha256=instance.environment_sha256,
            world_sha256=policy.world_sha256, shaping=policy.shaping,
        )

    def decide_tcp_peer_reply(self, ingress: NetworkIngress, initiated: NetworkIngress) -> NetworkDecision | None:
        """Recheck the reverse attachments for a flow proved by the TCP adapter."""
        if (
            type(initiated) is not NetworkIngress or initiated.protocol != "tcp"
            or type(ingress) is not NetworkIngress or ingress.protocol != "tcp"
            or type(ingress.destination_port) is not int or not 1 <= ingress.destination_port <= 65535
            or (ingress.instance_id, ingress.source_address, ingress.destination_address) != (
                initiated.instance_id, initiated.destination_address, initiated.source_address,
            )
        ):
            return None
        grant = self.decide(initiated)
        source = self._verified_source(ingress)
        if (
            grant is None or grant.destination is None or source is None
            or (source.machine_id, source.network_id) != (grant.destination.machine_id, grant.destination.network_id)
        ):
            return None
        instance = self._instances[source.instance_id]
        policy = instance.machines[source.machine_id]
        return NetworkDecision(
            source=source, destination=instance.destinations[initiated.source_address], service=None,
            environment_sha256=instance.environment_sha256, world_sha256=policy.world_sha256, shaping=policy.shaping,
        )
