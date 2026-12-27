# SPDX-License-Identifier: GPL-3.0-or-later
"""Compile the reviewed enterprise demonstration and its fixed wire exchanges."""

from dataclasses import dataclass
from typing import Literal, cast

from .config import ConfigurationError
from .network_attribution import (
    NetworkAttachment, NetworkAttributionError, NetworkEnvironmentBindings, _MAX_ENVIRONMENTS, _planned_machines,
)
from .network_environment import MAX_MACHINES, NetworkEnvironmentPlan
from .network_ethernet import EthernetPort
from .network_frames import (
    MAX_ETHERNET_FRAME_BYTES, TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN, TcpFrame, UdpFrame, _encode_udp_frame,
    encode_tcp_reply, encode_udp_reply,
)
from .network_policy import DnsService, HttpService, NetworkImpairment, NetworkPolicy
from .network_service_wire import PROXY_REQUEST, dns_reply, http_reply, proxy_response_bytes
from .paired_dns_measurement_protocol import build_query
from .simulation import DNS_PORT, FIXTURE_ZONE, HTTP_PORT, HTTP_PROXY_PORT, HTTP_TARGET


ENTERPRISE_SCOPE = "local-enterprise-network-demo"
ENTERPRISE_PEER_PORT = 8443
ENTERPRISE_STAGE_SECONDS = 10
_CLIENTS = ("workstation-a", "workstation-b")
_SERVER = "application-server"
_ROLES = (*_CLIENTS, _SERVER)
MAX_ENTERPRISE_INSTANCES = min(_MAX_ENVIRONMENTS, MAX_MACHINES // len(_ROLES))
_SEQUENCE_MASK = 2**32 - 1
_UNSHAPED = NetworkImpairment(0, 0, None)
_REQUEST = f"GET {HTTP_TARGET} HTTP/1.1\r\nHost: {FIXTURE_ZONE}:{HTTP_PORT}\r\nConnection: close\r\n\r\n".encode("ascii")


def _server_next(server_isn: int) -> int:
    if type(server_isn) is not int or not 0 <= server_isn <= _SEQUENCE_MASK:
        raise ValueError("The enterprise HTTP fixture requires an unsigned TCP initial sequence")
    return (server_isn + 1) & _SEQUENCE_MASK


@dataclass(frozen=True, slots=True)
class EnterpriseDemoClient:
    """One enrolled workstation and its distinct synthetic transport markers."""

    port: EthernetPort
    address: str
    dns_frontend: str
    http_frontend: str
    dns_answer: str | None
    http_status: Literal[200, 503]
    dns_source_port: int
    dns_transaction_id: int
    http_source_port: int
    http_isn: int
    peer_source_port: int
    peer_isn: int
    _server_address: str
    proxy: bool = False

    @property
    def http_port(self) -> int:
        return HTTP_PROXY_PORT if self.proxy else HTTP_PORT

    @property
    def _request(self) -> bytes:
        return PROXY_REQUEST if self.proxy else _REQUEST

    def _dns_datagram(self) -> UdpFrame:
        return UdpFrame(
            self.port.guest_mac, self.port.frontend_mac, self.address, self.dns_frontend,
            self.dns_source_port, DNS_PORT, build_query(self.dns_transaction_id),
        )

    def dns_query(self) -> bytes:
        return _encode_udp_frame(self._dns_datagram())

    def expected_dns_reply(self) -> bytes:
        query = self._dns_datagram()
        payload = dns_reply(
            query.payload, response="address" if self.dns_answer is not None else "nxdomain", answer_address=self.dns_answer,
        )
        if payload is None:
            raise ValueError("The enterprise DNS fixture could not encode its reviewed response")
        return encode_udp_reply(query, payload, frontend_mac=self.port.frontend_mac)

    def _tcp_segment(
        self, address: str, source_port: int, destination_port: int, *, sequence: int,
        acknowledgment: int, flags: int, payload: bytes = b"",
    ) -> bytes:
        # Invert the tuple for the reviewed reply encoder to construct client ingress.
        inverse = TcpFrame(
            self.port.frontend_mac, self.port.guest_mac, address, self.address, destination_port, source_port, 0, 0, 0, b"",
        )
        return encode_tcp_reply(
            inverse, frontend_mac=self.port.guest_mac, sequence=sequence, acknowledgment=acknowledgment,
            flags=flags, payload=payload, window=65535,
        )

    def http_syn(self) -> bytes:
        return self._tcp_segment(
            self.http_frontend, self.http_source_port, self.http_port, sequence=self.http_isn, acknowledgment=0, flags=TCP_SYN,
        )

    def http_request(self, server_isn: int) -> bytes:
        return self._tcp_segment(
            self.http_frontend, self.http_source_port, self.http_port, sequence=self.http_isn + 1,
            acknowledgment=_server_next(server_isn), flags=TCP_ACK | TCP_PSH | TCP_FIN, payload=self._request,
        )

    def http_final_ack(self, server_isn: int, response_length: int) -> bytes:
        if type(response_length) is not int or not 0 < response_length <= MAX_ETHERNET_FRAME_BYTES:
            raise ValueError("The enterprise HTTP fixture requires a bounded response length")
        return self._tcp_segment(
            self.http_frontend, self.http_source_port, self.http_port, sequence=self.http_isn + 1 + len(self._request) + 1,
            acknowledgment=(_server_next(server_isn) + response_length + 1) & _SEQUENCE_MASK, flags=TCP_ACK,
        )

    def _http_reply(self, *, sequence: int, acknowledgment: int, flags: int, payload: bytes = b"") -> bytes:
        request = TcpFrame(
            self.port.guest_mac, self.port.frontend_mac, self.address, self.http_frontend,
            self.http_source_port, self.http_port, self.http_isn, 0, TCP_SYN, b"",
        )
        return encode_tcp_reply(
            request, frontend_mac=self.port.frontend_mac, sequence=sequence, acknowledgment=acknowledgment,
            flags=flags, payload=payload,
        )

    def expected_http_syn_ack(self, server_isn: int) -> bytes:
        return self._http_reply(sequence=server_isn, acknowledgment=self.http_isn + 1, flags=TCP_SYN | TCP_ACK)

    def expected_http_response(self, server_isn: int) -> bytes:
        if self.proxy:
            payload = proxy_response_bytes(self.http_status)
        else:
            payload = http_reply(self._request, status_code=self.http_status, frontend_address=self.http_frontend)
        if payload is None:
            raise ValueError("The enterprise HTTP fixture could not encode its reviewed response")
        return self._http_reply(
            sequence=_server_next(server_isn), acknowledgment=self.http_isn + 1 + len(self._request) + 1,
            flags=TCP_ACK | TCP_PSH | TCP_FIN, payload=payload,
        )

    def peer_syn(self, server_address: str) -> bytes:
        if type(server_address) is not str or server_address != self._server_address:
            raise ValueError("The enterprise peer fixture requires the enrolled application server address")
        return self._tcp_segment(
            server_address, self.peer_source_port, ENTERPRISE_PEER_PORT, sequence=self.peer_isn, acknowledgment=0, flags=TCP_SYN,
        )


@dataclass(frozen=True, slots=True)
class EnterpriseDemoGroup:
    """Three local broker ports of one independent enterprise environment."""

    environment: NetworkEnvironmentBindings
    clients: tuple[EnterpriseDemoClient, EnterpriseDemoClient]
    server: EthernetPort
    server_address: str

    @property
    def packet_version(self) -> int:
        return 2 if any(client.proxy for client in self.clients) else 1

    @property
    def ports(self) -> tuple[EthernetPort, EthernetPort, EthernetPort]:
        return self.clients[0].port, self.clients[1].port, self.server


def compile_enterprise_demo(plan: NetworkEnvironmentPlan, *, instances: int) -> tuple[EnterpriseDemoGroup, ...]:
    """Bind deterministic reviewed exchanges to the enterprise plan without I/O."""
    if type(instances) is not int or not 2 <= instances <= MAX_ENTERPRISE_INSTANCES:
        raise ConfigurationError(f"The enterprise demo requires 2 to {MAX_ENTERPRISE_INSTANCES} environments")
    if type(plan) is not NetworkEnvironmentPlan:
        raise ConfigurationError("The enterprise demo requires a validated environment plan")
    try:
        planned = _planned_machines(plan)
    except NetworkAttributionError as exc:
        raise ConfigurationError("The enterprise demo requires a canonical environment plan") from exc
    settings = plan.settings()
    if settings["version"] == 4:
        raise ConfigurationError("The enterprise demo performs one HTTP request and cannot exercise scheduled outages")
    machines = {machine["id"]: machine for machine in cast(list[dict[str, object]], settings["machines"])}
    if set(planned) != set(_ROLES) or set(machines) - set(_ROLES) not in (set(), {"offline-control"}):
        raise ConfigurationError("The enterprise demo requires its two workstations and application server")
    staff, server_network = planned[_CLIENTS[0]][0], planned[_SERVER][0]
    if planned[_CLIENTS[1]][0] != staff or staff == server_network:
        raise ConfigurationError("The enterprise demo requires a shared workstation segment and a separate server segment")
    server_address = planned[_SERVER][1]

    if machines[_SERVER].get("http_proxy"):
        raise ConfigurationError("Only workstations issue HTTP requests in the enterprise demo")
    first, second = (machines[role] for role in _CLIENTS)
    dns_id, http_id = first["dns"], first["http"]
    if type(dns_id) is not str or type(http_id) is not str or (dns_id, http_id) != (second["dns"], second["http"]):
        raise ConfigurationError("The enterprise workstations require shared local DNS and HTTP services")
    frontends = {
        service["id"]: entry["address"]
        for service in cast(list[dict[str, object]], settings["services"])
        for entry in cast(list[dict[str, str]], service["frontends"]) if entry["network"] == staff
    }
    dns_frontend, http_frontend = frontends[dns_id], frontends[http_id]
    groups: list[EnterpriseDemoGroup] = []
    for index in range(1, instances + 1):
        instance = f"instance-{index:02d}"
        attachments = tuple(NetworkAttachment(
            role, planned[role][0], "local-stream", f"{instance}-{1 if role == _SERVER else 0}", role, "enterprise-v1",
        ) for role in _ROLES)
        binding = NetworkEnvironmentBindings(instance, plan, attachments)
        first_port, second_port, server_port = (EthernetPort(
            instance, attachment, bytes((2, 0, 0, 0, 0, code)), bytes((2, 0, 0, 0, 1, code)),
        ) for code, attachment in enumerate(attachments, 1))
        first_marker = 2 * index - 1
        clients = (
            _client(first_port, planned[_CLIENTS[0]][1], dns_frontend, http_frontend,
                    http_frontend, 200, first_marker, server_address, proxy=first.get("http_proxy") is True),
            _client(second_port, planned[_CLIENTS[1]][1], dns_frontend, http_frontend,
                    None, 503, first_marker + 1, server_address, proxy=second.get("http_proxy") is True),
        )
        groups.append(EnterpriseDemoGroup(binding, clients, server_port, server_address))
    policy = NetworkPolicy(tuple(group.environment for group in groups))
    for group in groups:
        _require_policy(group, policy, dns_id, http_id)
    return tuple(groups)


def _client(
    port: EthernetPort, address: str, dns: str, http: str, answer: str | None,
    status: Literal[200, 503], marker: int, server_address: str, *, proxy: bool,
) -> EnterpriseDemoClient:
    return EnterpriseDemoClient(
        port, address, dns, http, answer, status,
        dns_source_port=41000 + marker, dns_transaction_id=0xD100 + marker,
        http_source_port=42000 + marker, http_isn=0x12340000 + marker,
        peer_source_port=43000 + marker, peer_isn=0x25670000 + marker, _server_address=server_address, proxy=proxy,
    )


def _require_policy(group: EnterpriseDemoGroup, policy: NetworkPolicy, dns_id: str, http_id: str) -> None:
    for client in group.clients:
        dns = policy.decide(client.port.ingress(client.address, client.dns_frontend, protocol="udp", destination_port=DNS_PORT))
        http = policy.decide(client.port.ingress(
            client.address, client.http_frontend, protocol="tcp", destination_port=client.http_port,
        ))
        mode = "address" if client.dns_answer is not None else "nxdomain"
        expected_dns = DnsService(dns_id, client.dns_frontend, mode, client.dns_answer)
        expected_http = HttpService(http_id, client.http_frontend, client.http_status, proxy=client.proxy)
        if (
            dns is None or dns.service != expected_dns or dns.shaping != _UNSHAPED
            or http is None or http.service != expected_http or http.shaping != _UNSHAPED
        ):
            raise ConfigurationError("The enterprise demo requires the reviewed unshaped workstation responses")
    first, second = (policy.decide(client.port.ingress(
        client.address, group.server_address, protocol="tcp", destination_port=ENTERPRISE_PEER_PORT,
    )) for client in group.clients)
    if first is None or first.destination != group.server.attachment or second is not None:
        raise ConfigurationError("The enterprise demo requires the application TCP grant only for workstation-a")
