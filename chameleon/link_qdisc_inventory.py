# SPDX-License-Identifier: GPL-3.0-or-later
"""Check saved classic qdisc observations for the three enrolled links.

The trusted collector must read a complete, non-terse Linux v7 RTM_GETQDISC
namespace dump with TCA_DUMP_INVISIBLE, authenticate the response, and retain
every row for the three enrolled indices. It must bind the dump and separate
RTM_GETLINK identities to the same pinned namespace and observation bracket
under exclusive control of link and traffic-control changes. This matcher
checks the resulting typed observations. TCX, XDP, and other paths require
independent checks.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from .route_netlink import LinkIdentity


# Linux v7 UAPI in pkt_sched.h and rtnetlink.h.
_TC_H_ROOT = 0xFFFFFFFF
_MAX_ROOT_HANDLE = 0xFFFE0000
_TC_H_MIN_MASK = 0xFFFF
_TCA_PAD = 9
_QDISC_REQUIRED_ATTRIBUTES = frozenset({1, 3, 7, 12})  # KIND, STATS, STATS2, HW_OFFLOAD.


class LinkQdiscInventoryError(ValueError):
    """Classic qdisc data is incomplete or outside the enrolled profile."""


@dataclass(frozen=True, slots=True, kw_only=True)
class QdiscRegistration:
    """One decoded RTM_NEWQDISC row including every top-level attribute type.

    The collector validates attribute framing and flags and reads offload
    directly from TCA_HW_OFFLOAD. Attribute types preserve duplicates.
    """

    ifindex: int
    kind: str
    parent: int
    handle: int
    hardware_offloaded: bool
    attribute_types: tuple[int, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class QdiscInventoryObservation:
    """A completed full dump projected to the enrolled indices by its producer."""

    namespace: NetworkNamespaceIdentity
    complete: bool
    included_invisible: bool
    interfaces: tuple[LinkIdentity, ...]
    registrations: tuple[QdiscRegistration, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class LinkQdiscInventoryFacts:
    """The supplied classic qdisc inventory matches the classless profile."""

    namespace: NetworkNamespaceIdentity
    link_policy_sha256: str
    enrolled_devices: tuple[tuple[str, int], ...]
    root_handles: tuple[int, ...]
    scope: str = field(default="connected-link-classic-qdisc-observations", init=False)
    live_containment_verified: bool = field(default=False, init=False)


def _check_interface(
    link: LinkIdentity, expected: dict[int, tuple[str, str, int | None, str | None]],
) -> int:
    if type(link) is not LinkIdentity:
        raise LinkQdiscInventoryError("Each enrolled interface requires a typed link observation")
    if (
        type(link.ifindex) is not int or type(link.name) is not str or type(link.kind) is not str
        or (link.master_ifindex is not None and type(link.master_ifindex) is not int)
        or (link.tun_mode is not None and type(link.tun_mode) is not str)
        or expected.get(link.ifindex) != (link.name, link.kind, link.master_ifindex, link.tun_mode)
    ):
        raise LinkQdiscInventoryError("A qdisc interface differs from its enrolled index, name, kind, or master")
    if link.admin_up is not True or type(link.num_tx_queues) is not int or link.num_tx_queues != 1:
        raise LinkQdiscInventoryError("Each enrolled interface must be up with one explicitly observed TX queue")
    return link.ifindex


def _check_registration(row: QdiscRegistration, expected: set[int]) -> None:
    if (
        type(row) is not QdiscRegistration or type(row.ifindex) is not int or row.ifindex not in expected
        or type(row.parent) is not int or row.parent != _TC_H_ROOT
        or type(row.kind) is not str or row.kind != "noqueue"
        or type(row.handle) is not int or not 0 <= row.handle <= _MAX_ROOT_HANDLE or row.handle & _TC_H_MIN_MASK
    ):
        raise LinkQdiscInventoryError("Each enrolled interface requires an explicitly observed noqueue root")
    if row.hardware_offloaded is not False:
        raise LinkQdiscInventoryError("Each qdisc must explicitly report software-only operation")
    attrs = row.attribute_types
    # The kernel emits both stats containers. Top-level padding may appear
    # before them. qdisc options, size tables and shared blocks are excluded.
    if (
        type(attrs) is not tuple or not 4 <= len(attrs) <= 6
        or any(type(attr) is not int for attr in attrs)
        or frozenset(attrs) - {_TCA_PAD} != _QDISC_REQUIRED_ATTRIBUTES
        or any(attrs.count(attr) != 1 for attr in _QDISC_REQUIRED_ATTRIBUTES)
    ):
        raise LinkQdiscInventoryError("The qdisc carries missing, duplicate, or unexpected attributes")


def inspect_link_qdisc_inventory(
    policy: LinkTopologyPolicy, *, observation: QdiscInventoryObservation,
) -> LinkQdiscInventoryFacts:
    """Require one explicit software noqueue root and no extra qdiscs per link.

    An omitted root is inconclusive. Linux omits TCQ_F_BUILTIN singletons
    even when TCA_DUMP_INVISIBLE is set. The allocated classless noqueue
    root is distinguishable by an explicit row. Neither these roots nor an
    empty ingress qdisc list establish the state of the separate TCX hooks.
    """
    if type(policy) is not LinkTopologyPolicy or type(observation) is not QdiscInventoryObservation:
        raise LinkQdiscInventoryError("Qdisc inspection requires a topology enrollment and a typed dump")
    if type(observation.namespace) is not NetworkNamespaceIdentity or observation.namespace != policy.namespace:
        raise LinkQdiscInventoryError("The qdisc dump differs from the enrolled network namespace")
    if observation.complete is not True or observation.included_invisible is not True:
        raise LinkQdiscInventoryError("A complete qdisc dump including invisible entries is required")
    bridge = policy.link.bridge
    expected = {
        bridge.ifindex: (bridge.name, "bridge", None, None),
        policy.analysis_ifindex: (policy.link.analysis.tap_name, "tun", bridge.ifindex, "tap"),
        policy.simulator_ifindex: (policy.link.simulator.tap_name, "tun", bridge.ifindex, "tap"),
    }
    if type(observation.interfaces) is not tuple or len(observation.interfaces) != len(expected):
        raise LinkQdiscInventoryError("Exactly three enrolled interface observations are required")
    if {_check_interface(interface, expected) for interface in observation.interfaces} != expected.keys():
        raise LinkQdiscInventoryError("The interface observations repeat an enrolled index")
    rows = observation.registrations
    if type(rows) is not tuple or len(rows) != len(expected):
        raise LinkQdiscInventoryError("Each enrolled interface requires exactly one qdisc registration")
    handles: dict[int, int] = {}
    indices = set(expected)
    for row in rows:
        _check_registration(row, indices)
        if row.ifindex in handles:
            raise LinkQdiscInventoryError("The qdisc registrations repeat an enrolled index")
        handles[row.ifindex] = row.handle
    return LinkQdiscInventoryFacts(
        namespace=observation.namespace, link_policy_sha256=policy.link.sha256,
        enrolled_devices=tuple((identity[0], index) for index, identity in expected.items()),
        root_handles=tuple(handles[index] for index in expected),
    )
