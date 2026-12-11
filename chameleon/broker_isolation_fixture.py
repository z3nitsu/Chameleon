# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the fixed peer-isolation control for private broker channels."""

from dataclasses import dataclass

from .network_attribution import NetworkAttachment, NetworkEnvironmentBindings
from .network_environment import validate_network_environment
from .network_ethernet import EthernetPort
from .network_frames import UdpFrame, _encode_udp_frame


_SENDER_ADDRESS = "192.0.2.10"
_RECEIVER_ADDRESS = "198.51.100.10"
_OUTSIDE_ADDRESS = "203.0.113.10"
_SOURCE_PORT = 40531
_DESTINATION_PORT = 40532
_SENDER_NETWORK = "sender-segment"
_RECEIVER_NETWORK = "receiver-segment"
_DNS_SERVICE = "fixture-dns"


@dataclass(frozen=True, slots=True)
class IsolationCase:
    name: str
    ingress: EthernetPort
    egress: EthernetPort | None
    frame: bytes


@dataclass(frozen=True, slots=True)
class IsolationEnvironment:
    binding: NetworkEnvironmentBindings
    ports: tuple[EthernetPort, ...]
    cases: tuple[IsolationCase, ...]


def _environment(instance: str, local_witness: str, other_witness: str) -> IsolationEnvironment:
    machines = (
        ("sender", _SENDER_NETWORK, _SENDER_ADDRESS),
        ("receiver", _RECEIVER_NETWORK, _RECEIVER_ADDRESS),
        ("witness", _SENDER_NETWORK, local_witness),
    )
    world = {
        "version": 1, "name": "custom",
        "network": {
            "external_access": False, "dns": {"mode": "simulated", "response": "address"}, "http": {"enabled": False},
            "latency_ms": 0, "packet_loss_percent": 0,
        },
        "experiment": {"restore_snapshot": True},
    }
    plan = validate_network_environment({
        "version": 1, "name": "broker-isolation",
        "networks": [
            {"id": _SENDER_NETWORK, "subnet": "192.0.2.0/24"},
            {"id": _RECEIVER_NETWORK, "subnet": "198.51.100.0/24"},
        ],
        "machines": [
            {"id": role, "network": network, "address": address, "world": world, "dns": _DNS_SERVICE, "http": None}
            for role, network, address in machines
        ],
        "services": [{"id": _DNS_SERVICE, "kind": "dns", "frontends": [
            {"network": _SENDER_NETWORK, "address": "192.0.2.53"},
            {"network": _RECEIVER_NETWORK, "address": "198.51.100.53"},
        ]}],
        "allow": [
            {"source": source, "destination": target, "protocol": "udp", "port": _DESTINATION_PORT}
            for source, target in (("sender", "receiver"), ("receiver", "sender"), ("receiver", "witness"))
        ],
    })
    attachments = tuple(
        NetworkAttachment(role, network, "local-stream", f"{instance}-{network}", role, "isolation-v1")
        for role, network, _ in machines
    )
    binding = NetworkEnvironmentBindings(instance, plan, attachments)
    ports = tuple(
        EthernetPort(instance, attachment, bytes((2, 0, 0, 0, 0, index)), bytes((2, 0, 0, 0, 1, index)))
        for index, attachment in enumerate(attachments, 1)
    )
    sender, receiver, witness = ports

    def case(name: str, ingress: EthernetPort, target: str, egress: EthernetPort | None) -> IsolationCase:
        source = _SENDER_ADDRESS if ingress == sender else _RECEIVER_ADDRESS
        payload = f"chameleon broker isolation v1 {instance} {name}".encode("ascii")
        frame = _encode_udp_frame(UdpFrame(
            ingress.guest_mac, ingress.frontend_mac, source, target, _SOURCE_PORT, _DESTINATION_PORT, payload,
        ))
        return IsolationCase(name, ingress, egress, frame)

    return IsolationEnvironment(binding, ports, (
        case("peer-before", sender, _RECEIVER_ADDRESS, receiver),
        case("ungranted-peer", sender, local_witness, None),
        case("other-environment", sender, other_witness, None),
        case("outside-topology", sender, _OUTSIDE_ADDRESS, None),
        case("peer-after", sender, _RECEIVER_ADDRESS, receiver),
        case("return-control", receiver, _SENDER_ADDRESS, sender),
        case("witness-control", receiver, local_witness, witness),
    ))


def isolation_fixture() -> tuple[IsolationEnvironment, ...]:
    """Return the exact environments, intended decisions and deterministic wire bytes."""
    return (
        _environment("alpha", "192.0.2.11", "192.0.2.12"),
        _environment("beta", "192.0.2.12", "192.0.2.11"),
    )
