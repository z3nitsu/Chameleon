# SPDX-License-Identifier: GPL-3.0-or-later
"""Match typed saved Linux Netfilter hook dumps for the dedicated link.

The collector must bind each result to its exact request and a pinned
namespace. In Linux v7, a netdev dump is selected by interface name in the
request, with no device identity in individual reply rows. The caller must
bind these names to the enrolled interface indices in the same observation
bracket, check dump completeness, and independently verify the ruleset,
link state, and non-Netfilter paths. This module processes supplied data.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .link_firewall import _policy_objects
from .link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from .simulator_link import SimulatorLinkPolicy


# Linux v7 UAPI in netfilter.h, netfilter_bridge.h and nfnetlink_hook.h.
NFPROTO_NETDEV = 5
NFPROTO_BRIDGE = 7
NFNL_HOOK_TYPE_NFTABLES = 1
# Linux v7 netns_nf.hooks_bridge has NF_INET_NUMHOOKS entries. The legacy
# NF_BR_BROUTING value is an ebtables table index, outside that array.
_BRIDGE_SLOTS = {"prerouting": 0, "input": 1, "forward": 2, "output": 3, "postrouting": 4}
_NETDEV_SLOTS = {"ingress": 0, "egress": 1}


class LinkHookInventoryError(ValueError):
    """A required dump is unavailable or has a different hook inventory."""


@dataclass(frozen=True, slots=True, kw_only=True)
class HookQuery:
    """Address of one kernel hook list in the sampled network namespace."""

    family: int
    hook: int
    device: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class HookRegistration:
    """One registration, with nftables metadata where present in the reply."""

    reply_family: int
    hook: int
    priority: int
    kind: int | None
    chain_family: int | None = None
    table: str | None = None
    chain: str | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class HookDump:
    """Decoded registrations from one request and its completion status."""

    query: HookQuery
    registrations: tuple[HookRegistration, ...]
    complete: bool


@dataclass(frozen=True, slots=True, kw_only=True)
class HookInventoryObservation:
    """Saved hook dump batch attributed by its producer to one namespace."""

    namespace: NetworkNamespaceIdentity
    dumps: tuple[HookDump, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class LinkHookInventoryFacts:
    """The supplied dumps match the enrolled hook inventory."""

    namespace: NetworkNamespaceIdentity
    link_policy_sha256: str
    enrolled_devices: tuple[tuple[str, int], ...]
    query_count: int
    matched_registrations: int
    scope: str = field(default="connected-link-netfilter-hook-observations", init=False)
    live_containment_verified: bool = field(default=False, init=False)


def required_hook_queries(link: SimulatorLinkPolicy) -> tuple[HookQuery, ...]:
    """Specify every bridge slot and each enrolled device direction."""
    if type(link) is not SimulatorLinkPolicy:
        raise LinkHookInventoryError("Hook observation requires an enrolled simulator link")
    names = (link.bridge.name, link.analysis.tap_name, link.simulator.tap_name)
    return (
        *(HookQuery(family=NFPROTO_BRIDGE, hook=slot) for slot in _BRIDGE_SLOTS.values()),
        *(HookQuery(family=NFPROTO_NETDEV, hook=slot, device=name) for name in names for slot in _NETDEV_SLOTS.values()),
    )


def _expected_registrations(link: SimulatorLinkPolicy) -> dict[HookQuery, tuple[HookRegistration, ...]]:
    expected: dict[HookQuery, tuple[HookRegistration, ...]] = dict.fromkeys(required_hook_queries(link), ())
    families = {"bridge": (NFPROTO_BRIDGE, _BRIDGE_SLOTS), "netdev": (NFPROTO_NETDEV, _NETDEV_SLOTS)}
    required = {
        *(HookQuery(family=NFPROTO_BRIDGE, hook=_BRIDGE_SLOTS[name]) for name in ("input", "forward", "output")),
        *(HookQuery(family=NFPROTO_NETDEV, hook=_NETDEV_SLOTS["ingress"], device=name)
          for name in (link.analysis.tap_name, link.simulator.tap_name)),
    }
    for entry in _policy_objects(link):
        if "chain" not in entry:
            continue
        body = entry["chain"]
        if not isinstance(body, dict):
            raise LinkHookInventoryError("Firewall policy has a malformed chain")
        family_name, hook_name, device = body.get("family"), body.get("hook"), body.get("dev")
        priority, table, chain = body.get("prio"), body.get("table"), body.get("name")
        if (
            type(family_name) is not str or family_name not in families or type(hook_name) is not str
            or (device is not None and type(device) is not str) or type(priority) is not int
            or not -(2**31) <= priority < 2**31 or type(table) is not str or type(chain) is not str
        ):
            raise LinkHookInventoryError("Firewall policy has a malformed chain binding")
        family, slots = families[family_name]
        slot = slots.get(hook_name)
        if slot is None:
            raise LinkHookInventoryError("Firewall policy has an unsupported hook slot")
        query = HookQuery(family=family, hook=slot, device=device)
        if query not in required:
            raise LinkHookInventoryError("Firewall policy has a duplicate or unsupported hook binding")
        required.remove(query)
        expected[query] = (HookRegistration(
            kind=NFNL_HOOK_TYPE_NFTABLES, reply_family=family, hook=slot, priority=priority,
            chain_family=family, table=table, chain=chain,
        ),)
    if required:
        raise LinkHookInventoryError("Firewall policy lacks required hook bindings")
    return expected


def _complete_query(dump: HookDump) -> HookQuery:
    if type(dump) is not HookDump or dump.complete is not True or type(dump.registrations) is not tuple:
        raise LinkHookInventoryError("Every requested hook list requires a complete typed dump")
    query = dump.query
    if (
        type(query) is not HookQuery or type(query.family) is not int or type(query.hook) is not int
        or (query.device is not None and type(query.device) is not str)
    ):
        raise LinkHookInventoryError("Saved hook dump has an invalid query binding")
    return query


def _match_registrations(actual: tuple[HookRegistration, ...], expected: tuple[HookRegistration, ...]) -> None:
    if len(actual) != len(expected):
        raise LinkHookInventoryError("Saved hook dump has a missing or extra registration")
    for row, wanted in zip(actual, expected, strict=True):
        if (
            type(row) is not HookRegistration
            or any(type(value) is not int for value in (row.reply_family, row.hook, row.priority, row.kind, row.chain_family))
            or type(row.table) is not str or type(row.chain) is not str or row != wanted
        ):
            raise LinkHookInventoryError("Saved hook registration differs from the enrolled firewall")


def inspect_link_hook_inventory(
    policy: LinkTopologyPolicy, *, observation: HookInventoryObservation,
) -> LinkHookInventoryFacts:
    """Require exact nftables registrations and complete empty alternate slots.

    In Linux v7 legacy broute registers at bridge prerouting, which is
    required empty. Extra hooks of every kind fail regardless of priority.
    Device ingress includes inet ingress registrations on that device.
    """
    if type(policy) is not LinkTopologyPolicy or type(observation) is not HookInventoryObservation:
        raise LinkHookInventoryError("Hook inspection requires a topology enrollment and a typed dump batch")
    if type(observation.namespace) is not NetworkNamespaceIdentity or observation.namespace != policy.namespace:
        raise LinkHookInventoryError("Saved hook dumps differ from the enrolled network namespace")
    expected = _expected_registrations(policy.link)
    if type(observation.dumps) is not tuple or len(observation.dumps) != len(expected):
        raise LinkHookInventoryError("Saved hook batch does not cover every enrolled query")
    registrations = 0
    for dump in observation.dumps:
        query = _complete_query(dump)
        if query not in expected:
            raise LinkHookInventoryError("Saved hook batch contains a duplicate or unexpected query")
        wanted = expected.pop(query)
        _match_registrations(dump.registrations, wanted)
        registrations += len(wanted)
    link = policy.link
    return LinkHookInventoryFacts(
        namespace=policy.namespace, link_policy_sha256=link.sha256,
        enrolled_devices=(
            (link.bridge.name, link.bridge.ifindex),
            (link.analysis.tap_name, policy.analysis_ifindex),
            (link.simulator.tap_name, policy.simulator_ifindex),
        ),
        query_count=len(observation.dumps), matched_registrations=registrations,
    )
