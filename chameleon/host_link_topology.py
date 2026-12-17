# SPDX-License-Identifier: GPL-3.0-or-later
"""Collect and validate the enrolled simulator host topology on Linux."""

from __future__ import annotations

from dataclasses import dataclass
from time import monotonic_ns

from .host_link_identity import PinnedNetworkNamespace, inspect_link_sysctls, pin_network_namespace
from .link_bridge_state import BridgePortState, read_bridge_link_state
from .link_network_state import read_link_network_counts
from .link_topology import (
    BridgeObservation, InterfaceObservation, LinkTopologyError, LinkTopologyObservation,
    LinkTopologyPolicy, LinkTopologyProjection, TapObservation, validate_link_topology,
)
from .link_upper_state import SysfsNetworkView, inspect_link_uppers
from .route_netlink import require_paired_link_inventory
from .tap_channels import TapChannelPair, require_tap_channels


_MAX_BRACKET_NS = 5_000_000_000


@dataclass(frozen=True, slots=True)
class _HostLinkSnapshot:
    topology: LinkTopologyObservation
    channels: TapChannelPair


def _snapshot(
    pinned: PinnedNetworkNamespace, policy: LinkTopologyPolicy, view: SysfsNetworkView, *,
    taps_attached: bool, deadline: float | None = None,
) -> _HostLinkSnapshot:
    bridge = read_bridge_link_state(policy, deadline=deadline)
    links = (bridge.bridge, bridge.analysis.link, bridge.simulator.link)
    channels = TapChannelPair(
        require_tap_channels(bridge.analysis.link, attached=taps_attached),
        require_tap_channels(bridge.simulator.link, attached=taps_attached),
    )
    indices = tuple(link.ifindex for link in links)
    network = read_link_network_counts(indices, deadline=deadline)
    uppers = inspect_link_uppers(pinned, policy, view)
    interfaces: dict[int, InterfaceObservation] = {}
    for link in links:
        controls = inspect_link_sysctls(pinned, link.ifindex, expected_name=link.name, paired=True, deadline=deadline)
        if controls.link != link or controls.namespace != pinned.identity or link.kind is None:
            raise LinkTopologyError("An enrolled interface changed during topology collection")
        values = network[link.ifindex]
        interfaces[link.ifindex] = InterfaceObservation(
            name=link.name, kind=link.kind, ifindex=link.ifindex, master_ifindex=link.master_ifindex,
            upper_ifindices=uppers[link.ifindex], admin_up=link.admin_up, ipv6_disabled=controls.ipv6_disabled,
            proxy_arp=controls.proxy_arp, proxy_arp_pvlan=controls.proxy_arp_pvlan, proxy_ndp=controls.proxy_ndp,
            ipv4_address_count=values.ipv4_addresses, ipv6_address_count=values.ipv6_addresses,
            route_count=values.routes, proxy_neighbor_count=values.proxy_neighbors, vlan_count=0,
        )

    def tap(port: BridgePortState) -> TapObservation:
        link = port.link
        if link.tun_mode is None or link.persistent is None:
            raise LinkTopologyError("The enrolled TAP mode or persistence observation is unavailable")
        return TapObservation(interface=interfaces[link.ifindex], mode=link.tun_mode, persistent=link.persistent,
                              hairpin=port.hairpin, isolated=port.isolated, vlan_tunnel=port.vlan_tunnel,
                              backup_ifindex=port.backup_ifindex, group_forward_mask=port.group_forward_mask)

    pinned.recheck()
    require_paired_link_inventory(links, deadline=deadline)
    pinned.recheck()
    topology = LinkTopologyObservation(
        namespace=pinned.identity, observed_at_ns=monotonic_ns(),
        bridge=BridgeObservation(interface=interfaces[bridge.bridge.ifindex], member_ifindices=indices[1:],
                                 stp_enabled=bridge.stp_enabled, vlan_filtering=bridge.vlan_filtering,
                                 vlan_default_pvid=bridge.vlan_default_pvid, group_forward_mask=bridge.group_forward_mask),
        analysis=tap(bridge.analysis), simulator=tap(bridge.simulator),
    )
    return _HostLinkSnapshot(topology, channels)


def inspect_host_link_topology(policy: LinkTopologyPolicy, view: SysfsNetworkView) -> LinkTopologyProjection:
    """Read two complete idle link observations inside a bounded namespace bracket.

    The trusted operator enrolls the sysfs view for this namespace. The result
    covers the complete visible link inventory at both observation times. Firewall rules,
    cross-namespace attachment controls, and TAP/process ownership are separate.
    """
    if type(policy) is not LinkTopologyPolicy or type(view) is not SysfsNetworkView or view.namespace != policy.namespace:
        raise LinkTopologyError("A topology policy and its enrolled sysfs namespace view are required")
    started = monotonic_ns()
    deadline = (started + _MAX_BRACKET_NS) / 1_000_000_000
    with pin_network_namespace(expected=policy.namespace) as pinned:
        before = _snapshot(pinned, policy, view, taps_attached=False, deadline=deadline)
        after = _snapshot(pinned, policy, view, taps_attached=False, deadline=deadline)
        pinned.recheck()
    if monotonic_ns() - started >= _MAX_BRACKET_NS:
        raise LinkTopologyError("The host topology observation exceeded its bracket deadline")
    return validate_link_topology(policy, before.topology, after.topology)
