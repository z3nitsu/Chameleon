# SPDX-License-Identifier: GPL-3.0-or-later
"""Render and inspect saved nftables JSON for the dedicated simulator link.

The structural check requires a full, fresh ruleset captured in the enrolled
network namespace through a separately trusted reader. Bytes alone cannot
establish this provenance or whether the policy is still active. Admission
also needs the actual hook inventory, compatible bridge kernel configuration
(including br_netfilter), and checks of topology, host packet access, traffic
control, legacy filters, offload and alternate paths. A netdev ingress drop
precedes the bridge receive handler but can still follow host packet taps.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from hashlib import sha256

from .config import ConfigurationError, decode_json_object
from .simulation import ANALYSIS_ADDRESS, SIMULATOR_ADDRESS
from .simulator_link import LinkEndpoint, SimulatorLinkPolicy


MAX_FIREWALL_JSON_BYTES = 256 * 1024
_MAX_OBJECTS = 2048
_TABLE_NAME = "chameleon_link"
_BRIDGE_PRIORITY = -200
_INGRESS_PRIORITY = -500
_BROADCAST = "ff:ff:ff:ff:ff:ff"
_ZERO_MAC = "00:00:00:00:00:00"
_IP_HOOKS = ("prerouting", "input", "forward", "output", "postrouting")
_FAMILIES = ("bridge", "netdev", "inet", "ip", "ip6", "arp")
_OBJECTS = (
    "table", "chain", "rule", "set", "map", "element", "flowtable", "counter",
    "quota", "limit", "ct helper", "ct timeout", "ct expectation", "secmark",
    "synproxy", "tunnel", "meter",
)

_Object = dict[str, object]


class LinkFirewallError(ValueError):
    """Saved firewall data is malformed or differs from the reviewed profile."""


@dataclass(frozen=True, slots=True)
class LinkFirewallFacts:
    """Bridge filter and pre-bridge per-TAP guard matched in supplied bytes."""

    link_policy_sha256: str
    rendered_policy_sha256: str
    ruleset_sha256: str
    nftables_version: str
    bridge_name: str
    ingress_taps: tuple[str, str]
    scope: str = field(default="connected-link-firewall-json", init=False)
    live_containment_verified: bool = field(default=False, init=False)


def _json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _meta(key: str, value: str) -> _Object:
    return {"match": {"op": "==", "left": {"meta": {"key": key}}, "right": value}}


def _payload(protocol: str, field_name: str, value: str | int) -> _Object:
    return {"match": {"op": "==", "left": {"payload": {"protocol": protocol, "field": field_name}}, "right": value}}


def _chain(family: str, name: str, hook: str, priority: int, policy: str, *, device: str | None = None) -> _Object:
    properties: _Object = {
        "family": family, "table": _TABLE_NAME, "name": name, "type": "filter",
        "hook": hook, "prio": priority, "policy": policy,
    }
    if device is not None:
        properties["dev"] = device
    return {"chain": properties}


def _rule(family: str, chain: str, matches: list[_Object], verdict: str) -> _Object:
    return {"rule": {
        "family": family, "table": _TABLE_NAME, "chain": chain, "expr": [*matches, {verdict: None}],
    }}


def _allowed_frames(source: LinkEndpoint, peer: LinkEndpoint, source_ip: str, peer_ip: str) -> tuple[list[_Object], ...]:
    # Use skb protocol to establish decoding context. Keep the explicit outer
    # EtherType last so nft cannot elide it as a dependency of a later load.
    ipv4 = [
        _payload("ether", "daddr", peer.mac_address), _payload("ether", "saddr", source.mac_address),
        _meta("protocol", "ip"), _payload("ip", "version", 4),
        _payload("ip", "saddr", source_ip), _payload("ip", "daddr", peer_ip),
        _payload("ether", "type", "ip"),
    ]
    arp = [
        _payload("ether", "saddr", source.mac_address),
        _meta("protocol", "arp"), _payload("arp", "htype", 1),
        _payload("arp", "ptype", "ip"), _payload("arp", "hlen", 6), _payload("arp", "plen", 4),
        _payload("arp", "saddr ether", source.mac_address), _payload("arp", "saddr ip", source_ip),
        _payload("arp", "daddr ip", peer_ip),
    ]
    # Linux can send a peer-directed request when reproving a stale neighbor.
    # Initial resolution uses a broadcast request with an empty target MAC.
    def arp_frame(destination: str, operation: str, target: str) -> list[_Object]:
        return [
            _payload("ether", "daddr", destination), *arp,
            _payload("arp", "operation", operation), _payload("arp", "daddr ether", target),
            _payload("ether", "type", "arp"),
        ]

    return (ipv4, arp_frame(_BROADCAST, "request", _ZERO_MAC),
            arp_frame(peer.mac_address, "request", _ZERO_MAC),
            arp_frame(peer.mac_address, "reply", peer.mac_address))


def _policy_objects(policy: SimulatorLinkPolicy) -> list[_Object]:
    if not isinstance(policy, SimulatorLinkPolicy):
        raise LinkFirewallError("Firewall policy requires the enrolled simulator link")
    roles = (
        (policy.analysis, policy.simulator, ANALYSIS_ADDRESS, SIMULATOR_ADDRESS, "analysis_ingress"),
        (policy.simulator, policy.analysis, SIMULATOR_ADDRESS, ANALYSIS_ADDRESS, "simulator_ingress"),
    )
    objects: list[_Object] = [
        {"table": {"family": "bridge", "name": _TABLE_NAME}},
        *(_chain("bridge", hook, hook, _BRIDGE_PRIORITY, "accept") for hook in ("input", "output", "forward")),
    ]
    ingress_rules: list[_Object] = []
    forward_drops: list[_Object] = []
    for endpoint, peer, source_ip, peer_ip, ingress_name in roles:
        iif = _meta("iifname", endpoint.tap_name)
        oif = _meta("oifname", endpoint.tap_name)
        bridge_match = [
            iif, _meta("oifname", peer.tap_name),
            _meta("ibrname", policy.bridge.name), _meta("obrname", policy.bridge.name),
        ]
        objects.extend((_rule("bridge", "input", [iif], "drop"), _rule("bridge", "output", [oif], "drop")))
        forward_drops.extend((_rule("bridge", "forward", [iif], "drop"), _rule("bridge", "forward", [oif], "drop")))
        for frame in _allowed_frames(endpoint, peer, source_ip, peer_ip):
            objects.append(_rule("bridge", "forward", [*bridge_match, *frame], "accept"))
            ingress_rules.append(_rule("netdev", ingress_name, [_meta("iiftype", "ether"), *frame], "accept"))
    objects.extend(forward_drops)
    objects.append({"table": {"family": "netdev", "name": _TABLE_NAME}})
    objects.extend(
        _chain("netdev", name, "ingress", _INGRESS_PRIORITY, "drop", device=endpoint.tap_name)
        for endpoint, _, _, _, name in roles
    )
    objects.extend(ingress_rules)
    return objects


def render_link_firewall(policy: SimulatorLinkPolicy) -> bytes:
    """Render native JSON creating two private tables with no changes to other tables."""
    commands = [
        {"add" if "rule" in entry else "create": entry}
        for entry in _policy_objects(policy)
    ]
    return _json({"nftables": commands}) + b"\n"


def _read_entries(raw: bytes) -> tuple[str, list[object]]:
    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_FIREWALL_JSON_BYTES:
        raise LinkFirewallError("Saved nftables JSON must be bounded and nonempty")
    try:
        document = decode_json_object(raw)
    except ConfigurationError:
        raise LinkFirewallError("Saved ruleset must be strict UTF-8 JSON") from None
    entries = document.get("nftables")
    if set(document) != {"nftables"} or not isinstance(entries, list) or not 1 < len(entries) <= _MAX_OBJECTS:
        raise LinkFirewallError("Saved ruleset must be a bounded native nftables listing")
    first = entries[0]
    metadata = first.get("metainfo") if isinstance(first, dict) and set(first) == {"metainfo"} else None
    if not isinstance(metadata, dict) or set(metadata) != {"version", "release_name", "json_schema_version"}:
        raise LinkFirewallError("Saved ruleset lacks native nftables metadata")
    version = metadata["version"]
    release = metadata["release_name"]
    schema = metadata["json_schema_version"]
    if (
        type(schema) is not int or schema != 1
        or not isinstance(version, str) or not 0 < len(version) <= 64 or not version.isascii() or not version.isprintable()
        or not isinstance(release, str) or not 0 < len(release) <= 128 or not release.isascii() or not release.isprintable()
    ):
        raise LinkFirewallError("Saved ruleset uses unsupported nftables metadata")
    return version, entries[1:]


def _object(entry: object) -> tuple[str, _Object, tuple[str, str]]:
    if not isinstance(entry, dict) or len(entry) != 1:
        raise LinkFirewallError("Saved ruleset contains a malformed native object")
    kind, properties = next(iter(entry.items()))
    if kind not in _OBJECTS or not isinstance(properties, dict):
        raise LinkFirewallError("Saved ruleset contains an unsupported native object")
    family = properties.get("family")
    name = properties.get("name" if kind == "table" else "table")
    if family not in _FAMILIES or not isinstance(name, str) or not name or len(name) > 255:
        raise LinkFirewallError("Saved ruleset contains an invalid family or table reference")
    return kind, properties, (family, name)


def _reject_other_hook(kind: str, properties: _Object, family: str) -> None:
    if kind == "flowtable":
        raise LinkFirewallError("Saved ruleset contains an unsupported flowtable")
    if kind != "chain":
        return
    hook = properties.get("hook")
    if "hook" not in properties:
        if any(key in properties for key in ("dev", "devices", "prio", "policy", "type")):
            raise LinkFirewallError("Saved ruleset contains an incomplete base chain")
        return
    # Do not attempt to infer disjointness from another chain's rule bodies,
    # device wildcard syntax, priority, or table name.
    if (
        family in {"bridge", "netdev"} or hook not in _IP_HOOKS
        or "dev" in properties or "devices" in properties
    ):
        raise LinkFirewallError("Saved ruleset contains another potentially interacting nftables hook")
    priority = properties.get("prio")
    if (
        type(priority) is not int or not -(2**31) <= priority < 2**31
        or properties.get("policy") not in ("accept", "drop")
        or properties.get("type") not in ("filter", "route", "nat")
    ):
        raise LinkFirewallError("Saved ruleset contains an incomplete IP-family base chain")


def _scope_entries(entries: list[object]) -> list[tuple[str, _Object]]:
    tables: set[tuple[str, str]] = set()
    handles: set[tuple[tuple[str, str], str, int]] = set()
    scoped: list[tuple[str, _Object]] = []
    for entry in entries:
        kind, properties, table = _object(entry)
        if kind == "table":
            if table in tables:
                raise LinkFirewallError("Saved ruleset repeats a table")
            tables.add(table)
        elif table not in tables:
            raise LinkFirewallError("Saved ruleset object references an undeclared table")
        if table not in {("bridge", _TABLE_NAME), ("netdev", _TABLE_NAME)}:
            _reject_other_hook(kind, properties, table[0])
            continue
        handle = properties.get("handle")
        if type(handle) is not int or not 0 < handle <= 2**63 - 1:
            raise LinkFirewallError("Enrolled nftables objects require a kernel handle")
        identity = (table, kind, handle)
        if identity in handles:
            raise LinkFirewallError("Saved ruleset repeats an enrolled object handle")
        handles.add(identity)
        scoped.append((kind, {key: value for key, value in properties.items() if key != "handle"}))
    return scoped


def _normalize_rule(properties: _Object) -> _Object:
    expressions = properties.get("expr")
    if not isinstance(expressions, list) or len(expressions) < 5 or expressions[-1] != {"accept": None}:
        return properties
    # nftables can omit generated decode dependencies and reorder adjacent
    # payload comparisons when reconstructing an expression from kernel data.
    # Normalize equality conjunctions while retaining the final outer EtherType.
    predicates = expressions[:-1]
    if properties.get("family") == "netdev" and predicates[0] == _meta("iiftype", "ether"):
        predicates = predicates[1:]
    for protocol in ("ip", "arp"):
        if predicates[-1] == _payload("ether", "type", protocol):
            dependency_index = 6 if properties.get("family") == "bridge" else 2
            if predicates[dependency_index:dependency_index + 1] == [_meta("protocol", protocol)]:
                del predicates[dependency_index]
            matches = predicates[:-1]
            if all(
                isinstance(term, dict) and set(term) == {"match"}
                and isinstance(term["match"], dict) and term["match"].get("op") == "=="
                for term in matches
            ):
                predicates = [*sorted(matches, key=_json), predicates[-1]]
    return {**properties, "expr": [*predicates, expressions[-1]]}


def _group_objects(objects: list[tuple[str, _Object]]) -> dict[tuple[object, ...], list[bytes]]:
    groups: dict[tuple[object, ...], list[bytes]] = {}
    for kind, properties in objects:
        # For rules, only order within the same chain determines semantics.
        identifier = properties.get("chain" if kind == "rule" else "name")
        if not isinstance(identifier, str):
            raise LinkFirewallError("Enrolled nftables object has an invalid name")
        table_name = identifier if kind == "table" else properties["table"]
        group = (kind, properties["family"], table_name, identifier)
        try:
            serialized = _json(_normalize_rule(properties) if kind == "rule" else properties)
        except RecursionError:
            raise LinkFirewallError("Saved nftables expression nesting exceeds the supported profile") from None
        groups.setdefault(group, []).append(serialized)
    return groups


def inspect_link_firewall(
    policy: SimulatorLinkPolicy, *, ruleset_json: bytes, exclusive: bool = False,
) -> LinkFirewallFacts:
    """Verify exact bridge and netdev rule semantics in a saved full ruleset.

    Supply native `nft --json --handle list ruleset` output with the standard
    symbolic protocol names and all objects, from the enrolled namespace.
    Kernel handles and object ordering across chains are immaterial. Other
    bridge or device hooks and all flowtables are rejected from the listing.
    Ordinary IP-family hooks still require independent review. In a dedicated
    fixture namespace, exclusive inspection refuses all unrelated tables.
    """
    if type(exclusive) is not bool:
        raise LinkFirewallError("The firewall scope must be an explicit boolean")
    expected = _policy_objects(policy)
    version, entries = _read_entries(ruleset_json)
    actual = _scope_entries(entries)
    if exclusive and len(actual) != len(entries):
        raise LinkFirewallError("The dedicated fixture contains unrelated nftables objects")
    wanted = [next(iter(entry.items())) for entry in expected]
    if _group_objects(actual) != _group_objects(wanted):
        raise LinkFirewallError("Saved bridge or per-TAP ingress rules differ from the enrolled policy")
    return LinkFirewallFacts(
        policy.sha256, sha256(render_link_firewall(policy)).hexdigest(), sha256(ruleset_json).hexdigest(),
        version, policy.bridge.name, (policy.analysis.tap_name, policy.simulator.tap_name),
    )
