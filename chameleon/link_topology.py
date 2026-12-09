# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate typed observations of the enrolled Linux simulator link offline.

The caller supplies complete, attributable snapshots from a future trusted
collector. This module cannot establish their provenance, freshness, or
atomicity, or detect changes between samples. Firewall behavior, kernel
hooks, guest QEMU/TAP ownership, and execution admission are separate checks.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from uuid import UUID

from .simulator_link import SimulatorLinkError, SimulatorLinkPolicy

_MAX_IFINDEX = 2**31 - 1
_MAX_U64 = 2**64 - 1


class LinkTopologyError(SimulatorLinkError):
    """Link topology observations are invalid or outside the enrolled profile."""


def _ifindex(value: object) -> bool:
    return type(value) is int and 1 <= value <= _MAX_IFINDEX


def _integer(value: object, minimum: int, maximum: int) -> bool:
    return type(value) is int and minimum <= value <= maximum


@dataclass(frozen=True, slots=True, kw_only=True)
class NetworkNamespaceIdentity:
    """Host boot UUID and device/inode of the inspected network namespace."""

    boot_id: str
    device: int
    inode: int

    def __post_init__(self) -> None:
        try:
            if type(self.boot_id) is not str or len(self.boot_id) != 36:
                raise ValueError
            boot = UUID(self.boot_id)
            if str(boot) != self.boot_id or boot.int == 0:
                raise ValueError
        except ValueError:
            raise LinkTopologyError("A canonical nonzero Linux boot UUID is required") from None
        if not _integer(self.device, 1, _MAX_U64) or not _integer(self.inode, 1, _MAX_U64):
            raise LinkTopologyError("A bounded network namespace device and inode are required")


@dataclass(frozen=True, slots=True, kw_only=True)
class LinkTopologyPolicy:
    """Operator enrollment of the XML link and its three host interfaces."""

    link: SimulatorLinkPolicy
    namespace: NetworkNamespaceIdentity
    analysis_ifindex: int
    simulator_ifindex: int

    def __post_init__(self) -> None:
        if type(self.link) is not SimulatorLinkPolicy or type(self.namespace) is not NetworkNamespaceIdentity:
            raise LinkTopologyError("An enrolled simulator link and Linux namespace identity are required")
        if not _ifindex(self.analysis_ifindex) or not _ifindex(self.simulator_ifindex):
            raise LinkTopologyError("Both TAPs require enrolled Linux interface indices")
        if len({self.link.bridge.ifindex, self.analysis_ifindex, self.simulator_ifindex}) != 3:
            raise LinkTopologyError("The dedicated bridge and TAP indices must be distinct")


@dataclass(frozen=True, slots=True, kw_only=True)
class InterfaceObservation:
    """Normalized link state and counts from complete per-interface dumps.

    Address counts include all scopes, including IPv6 link-local. Count both
    IP families, all proxy neighbor entries, and every route referencing the
    interface in any routing table, including via resolved nexthops. VLAN
    entries include implicit PVID membership. Upper indices include the master.
    Missing or incomplete dumps cannot be normalized to zero or empty tuples.
    """

    name: str
    kind: str
    ifindex: int
    master_ifindex: int | None
    upper_ifindices: tuple[int, ...]
    admin_up: bool
    ipv6_disabled: bool
    proxy_arp: bool
    proxy_arp_pvlan: bool
    proxy_ndp: bool
    ipv4_address_count: int
    ipv6_address_count: int
    route_count: int
    proxy_neighbor_count: int
    vlan_count: int


@dataclass(frozen=True, slots=True, kw_only=True)
class BridgeObservation:
    interface: InterfaceObservation
    member_ifindices: tuple[int, ...]
    stp_enabled: bool
    vlan_filtering: bool
    vlan_default_pvid: int
    group_forward_mask: int


@dataclass(frozen=True, slots=True, kw_only=True)
class TapObservation:
    interface: InterfaceObservation
    mode: str
    persistent: bool
    hairpin: bool
    isolated: bool
    vlan_tunnel: bool
    backup_ifindex: int | None
    group_forward_mask: int


@dataclass(frozen=True, slots=True, kw_only=True)
class LinkTopologyObservation:
    """One typed snapshot attributed to the host monotonic clock and namespace."""

    namespace: NetworkNamespaceIdentity
    observed_at_ns: int
    bridge: BridgeObservation
    analysis: TapObservation
    simulator: TapObservation


@dataclass(frozen=True, slots=True)
class LinkTopologyProjection:
    """Accepted structural identities observed at both ends of the bracket."""

    namespace: NetworkNamespaceIdentity
    link_policy_sha256: str
    bridge_ifindex: int
    analysis_ifindex: int
    simulator_ifindex: int
    before_ns: int
    after_ns: int
    scope: str = field(default="connected-link-topology", init=False)
    live_containment_verified: bool = field(default=False, init=False)


def _indices(observed: object, expected: set[int]) -> bool:
    if (
        type(observed) is not tuple or len(observed) != len(expected)
        or any(not _ifindex(value) for value in observed)
    ):
        return False
    return set(observed) == expected


def _zero(value: object) -> bool:
    return type(value) is int and value == 0


def _validate_interface(
    observed: InterfaceObservation, name: str, ifindex: int, kind: str, master: int | None,
) -> None:
    if (
        type(observed) is not InterfaceObservation or type(observed.name) is not str or observed.name != name
        or type(observed.kind) is not str or observed.kind != kind
        or not _ifindex(observed.ifindex) or observed.ifindex != ifindex
    ):
        raise LinkTopologyError("A host interface does not match its enrolled name, kind, or index")
    if master is None:
        valid_master = observed.master_ifindex is None
        expected_uppers: set[int] = set()
    else:
        valid_master = _ifindex(observed.master_ifindex) and observed.master_ifindex == master
        expected_uppers = {master}
    if not valid_master or not _indices(observed.upper_ifindices, expected_uppers):
        raise LinkTopologyError("Unexpected interface master or upper interface")
    if observed.admin_up is not True or observed.ipv6_disabled is not True:
        raise LinkTopologyError("The dedicated link must be administratively up with IPv6 disabled")
    if observed.proxy_arp is not False or observed.proxy_arp_pvlan is not False or observed.proxy_ndp is not False:
        raise LinkTopologyError("The dedicated link must have automatic proxying disabled")
    if not all(_zero(count) for count in (
        observed.ipv4_address_count, observed.ipv6_address_count, observed.route_count, observed.proxy_neighbor_count,
    )):
        raise LinkTopologyError("The dedicated link must have no host addresses, routes, or proxy neighbor entries")
    if not _zero(observed.vlan_count):
        raise LinkTopologyError("The dedicated link must have no VLAN membership")


def _validate_tap(observed: TapObservation, name: str, ifindex: int, bridge: int) -> None:
    if (
        type(observed) is not TapObservation or type(observed.mode) is not str
        or observed.mode != "tap" or observed.persistent is not True
    ):
        raise LinkTopologyError("Both enrolled endpoints must be persistent TAP devices")
    _validate_interface(observed.interface, name, ifindex, "tun", bridge)
    if (
        observed.hairpin is not False or observed.isolated is not False or observed.vlan_tunnel is not False
        or observed.backup_ifindex is not None or not _zero(observed.group_forward_mask)
    ):
        raise LinkTopologyError("Unexpected TAP bridge-port mode or forwarding option")


def _validate_observation(policy: LinkTopologyPolicy, observed: LinkTopologyObservation) -> None:
    if type(observed) is not LinkTopologyObservation or type(observed.namespace) is not NetworkNamespaceIdentity:
        raise LinkTopologyError("A typed link observation and namespace identity are required")
    if observed.namespace != policy.namespace:
        raise LinkTopologyError("The observed host boot or network namespace differs from enrollment")
    if not _integer(observed.observed_at_ns, 0, _MAX_U64):
        raise LinkTopologyError("A bounded host monotonic observation time is required")
    bridge = observed.bridge
    if type(bridge) is not BridgeObservation:
        raise LinkTopologyError("A typed bridge observation is required")
    enrolled = policy.link.bridge
    _validate_interface(bridge.interface, enrolled.name, enrolled.ifindex, "bridge", None)
    if not _indices(bridge.member_ifindices, {policy.analysis_ifindex, policy.simulator_ifindex}):
        raise LinkTopologyError("The dedicated bridge must have exactly its two enrolled TAP ports")
    if (
        bridge.stp_enabled is not False or bridge.vlan_filtering is not False
        or not _zero(bridge.vlan_default_pvid) or not _zero(bridge.group_forward_mask)
    ):
        raise LinkTopologyError("Unexpected bridge STP, VLAN, or link-local forwarding configuration")
    _validate_tap(observed.analysis, policy.link.analysis.tap_name, policy.analysis_ifindex, enrolled.ifindex)
    _validate_tap(observed.simulator, policy.link.simulator.tap_name, policy.simulator_ifindex, enrolled.ifindex)


def validate_link_topology(
    policy: LinkTopologyPolicy, before: LinkTopologyObservation, after: LinkTopologyObservation,
) -> LinkTopologyProjection:
    """Require the enrolled topology in two ordered snapshots of the same namespace."""
    if type(policy) is not LinkTopologyPolicy:
        raise LinkTopologyError("An enrolled link topology policy is required")
    _validate_observation(policy, before)
    _validate_observation(policy, after)
    if after.observed_at_ns <= before.observed_at_ns:
        raise LinkTopologyError("The topology observations must bracket an increasing monotonic interval")
    return LinkTopologyProjection(
        namespace=policy.namespace,
        link_policy_sha256=policy.link.sha256,
        bridge_ifindex=policy.link.bridge.ifindex,
        analysis_ifindex=policy.analysis_ifindex,
        simulator_ifindex=policy.simulator_ifindex,
        before_ns=before.observed_at_ns,
        after_ns=after.observed_at_ns,
    )
