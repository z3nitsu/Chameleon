# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate a declarative, private IPv4 environment without acting on any host.

Machine world settings specify each attachment's simulation. A service can
share a frontend across machines with different worlds. An adapter must bind
such behavior to trusted source attachments before it can admit execution.
Machine rules are directional declarations. They do not create routes or
imply permissions for any other source, destination, or protocol.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
from typing import Literal, cast

from .config import MAX_CONFIG_BYTES, ConfigurationError
from .evidence_manifest import canonical_json
from .network_ipv4 import APPROVED_IPV4_SUBNETS
from .worlds import HttpOutage, validate_world

MAX_NETWORKS = 32
MAX_MACHINES = 128
MAX_SERVICES = 64
MAX_SERVICE_FRONTENDS = 32
MAX_ALLOW_RULES = 512
MIN_RATE_BPS = 8_000
MAX_RATE_BPS = 1_000_000_000

_IDENTIFIER = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


@dataclass(frozen=True, slots=True, order=True)
class MachineAllowRule:
    """One explicit machine-to-machine grant on a destination port."""

    source: str
    destination: str
    protocol: Literal["tcp", "udp"]
    port: int


@dataclass(frozen=True, slots=True)
class NetworkEnvironmentPlan:
    """Canonical validated settings and their ordered machine rules."""

    canonical_json: bytes
    rules: tuple[MachineAllowRule, ...]

    @property
    def sha256(self) -> str:
        return sha256(self.canonical_json).hexdigest()

    def settings(self) -> dict[str, object]:
        return json.loads(self.canonical_json)

    def allows_machine_flow(self, source: str, destination: str, protocol: str, port: int) -> bool:
        """Match one exact directed grant in the validated plan."""
        if type(source) is not str or type(destination) is not str or type(protocol) is not str or type(port) is not int:
            return False
        return any(
            (rule.source, rule.destination, rule.protocol, rule.port) == (source, destination, protocol, port)
            for rule in self.rules
        )


@dataclass(frozen=True, slots=True)
class _Service:
    kind: Literal["dns", "http"]
    frontends: dict[str, str]


def _fields(value: object, fields: set[str], label: str) -> dict[str, object]:
    if type(value) is not dict or value.keys() != fields:
        raise ConfigurationError(f"{label} must contain exactly the fields for its schema")
    return value


def _items(value: object, maximum: int, label: str, *, minimum: int = 0) -> list[object]:
    if type(value) is not list or not minimum <= len(value) <= maximum:
        raise ConfigurationError(f"{label} must be a list with {minimum} to {maximum} entries")
    return value


def _identifier(value: object, label: str) -> str:
    if type(value) is not str or _IDENTIFIER.fullmatch(value) is None:
        raise ConfigurationError(f"{label} must be a bounded lowercase identifier")
    return value


def _networks(items: list[object]) -> dict[str, IPv4Network]:
    networks: dict[str, IPv4Network] = {}
    for item in items:
        data = _fields(item, {"id", "subnet"}, "Network")
        name = _identifier(data["id"], "Network ID")
        if name in networks:
            raise ConfigurationError("Network IDs must be unique")
        text = data["subnet"]
        if type(text) is not str or len(text) > 18:
            raise ConfigurationError("Network subnet must be a canonical IPv4 CIDR")
        try:
            subnet = IPv4Network(text, strict=True)
        except ValueError:
            raise ConfigurationError("Network subnet must be a canonical IPv4 CIDR") from None
        if str(subnet) != text:
            raise ConfigurationError("Network subnet must be a canonical IPv4 CIDR")
        if subnet.prefixlen > 30 or not any(subnet.subnet_of(approved) for approved in APPROVED_IPV4_SUBNETS):
            raise ConfigurationError("Network subnet must be inside RFC1918 or TEST-NET and have usable host addresses")
        if any(subnet.overlaps(existing) for existing in networks.values()):
            raise ConfigurationError("Network subnets must be disjoint")
        networks[name] = subnet
    return networks


def _endpoint(
    network: object, address: object, networks: dict[str, IPv4Network], used: set[IPv4Address],
) -> tuple[str, str]:
    segment = _identifier(network, "Endpoint network")
    subnet = networks.get(segment)
    if subnet is None:
        raise ConfigurationError("Endpoint must reference a declared network")
    if type(address) is not str or len(address) > 15:
        raise ConfigurationError("Endpoint address must be a canonical IPv4 address")
    try:
        host = IPv4Address(address)
    except ValueError:
        raise ConfigurationError("Endpoint address must be a canonical IPv4 address") from None
    if str(host) != address:
        raise ConfigurationError("Endpoint address must be a canonical IPv4 address")
    if host not in subnet or host in (subnet.network_address, subnet.broadcast_address):
        raise ConfigurationError("Endpoint address must be usable within its declared network")
    if host in used:
        raise ConfigurationError("Endpoint addresses must be unique within each network")
    used.add(host)
    return segment, address


def _services(
    items: list[object], networks: dict[str, IPv4Network], used: set[IPv4Address],
) -> dict[str, _Service]:
    services: dict[str, _Service] = {}
    for item in items:
        data = _fields(item, {"id", "kind", "frontends"}, "Service")
        name = _identifier(data["id"], "Service ID")
        if name in services:
            raise ConfigurationError("Service IDs must be unique")
        kind = data["kind"]
        if type(kind) is not str or kind not in ("dns", "http"):
            raise ConfigurationError("Service kind must be dns or http")
        frontends: dict[str, str] = {}
        for item_frontend in _items(data["frontends"], MAX_SERVICE_FRONTENDS, "Service frontends", minimum=1):
            frontend = _fields(item_frontend, {"network", "address"}, "Service frontend")
            network, address = _endpoint(frontend["network"], frontend["address"], networks, used)
            if network in frontends:
                raise ConfigurationError("Each service may have only one frontend per network")
            frontends[network] = address
        services[name] = _Service(cast(Literal["dns", "http"], kind), frontends)
    return services


def _service_selection(
    value: object, kind: Literal["dns", "http"], enabled: bool, network: str, services: dict[str, _Service],
) -> str | None:
    if not enabled:
        if value is not None:
            raise ConfigurationError(f"A disabled world {kind} service requires a null selection")
        return None
    name = _identifier(value, f"Machine {kind} service selection")
    service = services.get(name)
    if service is None or service.kind != kind or network not in service.frontends:
        raise ConfigurationError(f"Machine {kind} selection requires a matching service frontend on its network")
    return name


def _machines(
    items: list[object], networks: dict[str, IPv4Network], services: dict[str, _Service], used: set[IPv4Address],
    version: int,
) -> dict[str, dict[str, object]]:
    machines: dict[str, dict[str, object]] = {}
    fields = {"id", "network", "address", "world", "dns", "http"}
    if version >= 2:
        fields.add("rate_bps")
    if version >= 3:
        fields.add("http_proxy")
    if version == 4:
        fields.add("http_outage")
    for item in items:
        data = _fields(item, fields, "Machine")
        proxy = data.get("http_proxy", False)
        if type(proxy) is not bool or (proxy and data["http"] is None):
            raise ConfigurationError("Machine http_proxy must be boolean and requires an HTTP frontend when enabled")
        outage = data.get("http_outage")
        if outage is not None:
            HttpOutage.parse(outage)
            if data["http"] is None:
                raise ConfigurationError("Machine http_outage requires an HTTP frontend")
        rate = data.get("rate_bps")
        if rate is not None and (type(rate) is not int or not MIN_RATE_BPS <= rate <= MAX_RATE_BPS):
            raise ConfigurationError(f"Machine rate_bps must be null or an integer from {MIN_RATE_BPS} to {MAX_RATE_BPS}")
        name = _identifier(data["id"], "Machine ID")
        if name in machines:
            raise ConfigurationError("Machine IDs must be unique")
        world = validate_world(data["world"]).settings()
        if world["name"] == "blackout":
            if rate is not None:
                raise ConfigurationError("A detached machine cannot have a link rate")
            if any(data[field] is not None for field in ("network", "address", "dns", "http")):
                raise ConfigurationError("Blackout machines require null network, address, DNS and HTTP fields")
            machines[name] = {**data, "world": world}
            continue
        network, address = _endpoint(data["network"], data["address"], networks, used)
        options = cast(dict[str, object], world["network"])
        dns_options = cast(dict[str, object], options["dns"])
        http_options = cast(dict[str, object], options["http"])
        dns = _service_selection(data["dns"], "dns", dns_options["mode"] == "simulated", network, services)
        http = _service_selection(data["http"], "http", http_options["enabled"] is True, network, services)
        machines[name] = {"id": name, "network": network, "address": address, "world": world, "dns": dns, "http": http}
        if version >= 2:
            machines[name]["rate_bps"] = rate
        if version >= 3:
            machines[name]["http_proxy"] = proxy
        if version == 4:
            if outage is not None and http_options.get("status_code") != 200:
                raise ConfigurationError("Machine http_outage requires an HTTP 200 baseline")
            machines[name]["http_outage"] = outage
    if version == 4 and all(m["http_outage"] is None for m in machines.values()):
        raise ConfigurationError("Network environment version 4 requires an HTTP outage")
    if version == 3 and not any(m["http_proxy"] for m in machines.values()):
        raise ConfigurationError("Network environment version 3 requires an HTTP proxy selection")
    if version == 2 and all(m["rate_bps"] is None for m in machines.values()):
        raise ConfigurationError("Network environment version 2 requires at least one capped link")
    return machines


def _rules(items: list[object], machines: dict[str, dict[str, object]]) -> tuple[MachineAllowRule, ...]:
    rules: set[MachineAllowRule] = set()
    for item in items:
        data = _fields(item, {"source", "destination", "protocol", "port"}, "Machine allow rule")
        source = _identifier(data["source"], "Rule source")
        destination = _identifier(data["destination"], "Rule destination")
        first, second = machines.get(source), machines.get(destination)
        if source == destination or first is None or second is None:
            raise ConfigurationError("Machine allow rules require two distinct declared machines")
        if first["network"] is None or second["network"] is None:
            raise ConfigurationError("Machine allow rules cannot involve a Blackout machine")
        protocol, port = data["protocol"], data["port"]
        if type(protocol) is not str or protocol not in ("tcp", "udp") or type(port) is not int or not 1 <= port <= 65535:
            raise ConfigurationError("Machine allow rules require tcp or udp and an integer port from 1 to 65535")
        rule = MachineAllowRule(source, destination, cast(Literal["tcp", "udp"], protocol), port)
        if rule in rules:
            raise ConfigurationError("Machine allow rules must be unique")
        rules.add(rule)
    return tuple(sorted(rules))


def validate_network_environment(value: object) -> NetworkEnvironmentPlan:
    """Compile the bounded network environment into canonical settings."""
    data = _fields(value, {"version", "name", "networks", "machines", "services", "allow"}, "Network environment")
    version = data["version"]
    if type(version) is not int or version not in (1, 2, 3, 4):
        raise ConfigurationError("Expected network environment version 1, 2, 3 or 4")
    name = _identifier(data["name"], "Environment name")
    networks = _networks(_items(data["networks"], MAX_NETWORKS, "Networks"))
    used: set[IPv4Address] = set()
    services = _services(_items(data["services"], MAX_SERVICES, "Services"), networks, used)
    machines = _machines(_items(data["machines"], MAX_MACHINES, "Machines", minimum=1), networks, services, used, version)
    rules = _rules(_items(data["allow"], MAX_ALLOW_RULES, "Machine allow rules"), machines)
    encoded = canonical_json({
        "version": version,
        "name": name,
        "networks": [{"id": key, "subnet": str(subnet)} for key, subnet in sorted(networks.items())],
        "machines": [machines[key] for key in sorted(machines)],
        "services": [
            {"id": key, "kind": service.kind, "frontends": [
                {"network": network, "address": address} for network, address in sorted(service.frontends.items())
            ]} for key, service in sorted(services.items())
        ],
        "allow": [asdict(rule) for rule in rules],
    })
    if len(encoded) > MAX_CONFIG_BYTES:
        raise ConfigurationError("Canonical network environment exceeds the configuration byte limit")
    return NetworkEnvironmentPlan(encoded, rules)
