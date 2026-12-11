# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the fixed peer-isolation control for private broker channels."""

from dataclasses import dataclass, replace

from .config import ConfigurationError
from .network_attribution import NetworkAttachment, NetworkAttributionError, NetworkAttributor, NetworkEnvironmentBindings
from .network_environment import validate_network_environment
from .network_ethernet import EthernetPort
from .network_frames import UdpFrame, _encode_udp_frame, decode_network_frame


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


def _rebind_environment(
    fixture: IsolationEnvironment, binding: NetworkEnvironmentBindings, ports: dict[str, EthernetPort],
) -> IsolationEnvironment:
    cases = []
    for case in fixture.cases:
        ingress = ports[case.ingress.attachment.machine_id]
        egress = None if case.egress is None else ports[case.egress.attachment.machine_id]
        original = decode_network_frame(case.frame)
        assert isinstance(original, UdpFrame)
        frame = _encode_udp_frame(replace(original, source_mac=ingress.guest_mac, destination_mac=ingress.frontend_mac))
        cases.append(IsolationCase(case.name, ingress, egress, frame))
    return IsolationEnvironment(binding, tuple(ports[port.attachment.machine_id] for port in fixture.ports), tuple(cases))


def bind_isolation_fixture(
    groups: tuple[tuple[NetworkEnvironmentBindings, tuple[EthernetPort, ...]], ...],
) -> tuple[IsolationEnvironment, ...]:
    """Associate the fixed alpha/beta controls with the complete enrolled port inventory."""
    fixtures = isolation_fixture()
    templates = {fixture.binding.instance_id: fixture for fixture in fixtures}
    if type(groups) is not tuple or len(groups) != len(fixtures):
        raise ConfigurationError("The broker isolation fixture requires its two enrolled environments")
    bindings: dict[str, NetworkEnvironmentBindings] = {}
    enrolled: dict[str, dict[str, EthernetPort]] = {}
    for group in groups:
        if type(group) is not tuple or len(group) != 2 or type(group[0]) is not NetworkEnvironmentBindings:
            raise ConfigurationError("The broker isolation fixture requires typed environment and port enrollments")
        binding, ports = group
        instance_id = binding.instance_id
        fixture = templates.get(instance_id)
        if fixture is None or instance_id in bindings or binding.plan != fixture.binding.plan:
            raise ConfigurationError("The broker isolation environment differs from the fixed fixture plan")
        if (
            type(ports) is not tuple or len(ports) != len(fixture.ports)
            or any(type(port) is not EthernetPort or port.instance_id != instance_id for port in ports)
            or {port.attachment for port in ports} != set(binding.attachments)
            or {port.attachment.machine_id for port in ports} != {port.attachment.machine_id for port in fixture.ports}
        ):
            raise ConfigurationError("The broker isolation fixture requires its exact enrolled port roster")
        bindings[instance_id] = binding
        enrolled[instance_id] = {port.attachment.machine_id: port for port in ports}
    try:
        NetworkAttributor(tuple(bindings.values()))
    except NetworkAttributionError as exc:
        raise ConfigurationError("The broker isolation fixture requires independent enrolled environment attachments") from exc
    return tuple(
        _rebind_environment(fixture, bindings[instance_id], enrolled[instance_id])
        for instance_id, fixture in templates.items()
    )
