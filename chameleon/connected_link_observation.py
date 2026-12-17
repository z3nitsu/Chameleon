# SPDX-License-Identifier: GPL-3.0-or-later
"""Join the host checks for the enrolled connected simulator link."""

from __future__ import annotations

import math
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from functools import partial

from .controller import Budget
from .host_link_identity import PinnedNetworkNamespace, pin_network_namespace
from .host_link_topology import _snapshot
from .link_firewall_observation import LinkFirewallObservation, read_link_firewall_observation
from .link_hook_inventory import LinkHookInventoryFacts, inspect_link_hook_inventory
from .link_qdisc_inventory import LinkQdiscInventoryFacts
from .link_qdisc_reader import inspect_link_qdiscs
from .link_topology import (
    LinkTopologyError, LinkTopologyPolicy, LinkTopologyProjection, _validate_observation, validate_link_topology,
)
from .link_upper_state import SysfsNetworkView
from .netfilter_hook_reader import read_link_hook_inventory
from .nftables_generation import read_nftables_generation
from .packet_socket_observation import (
    PacketSocketAbsence, PacketSocketExclusivity, PacketSocketIdentity, inspect_packet_socket_absence, inspect_packet_socket_exclusive,
)
from .tap_channels import TapChannelBracket, TapChannelPair, TapChannelReading, validate_channel_report
from .tcx_observation import TCXObservation, read_tcx_observation


@dataclass(frozen=True, slots=True)
class _ConnectedLinkFacts[SocketFacts]:
    run_id: str
    view: SysfsNetworkView
    topology: LinkTopologyProjection
    firewall: LinkFirewallObservation
    ruleset_generation: int
    hooks: LinkHookInventoryFacts
    qdiscs: LinkQdiscInventoryFacts
    tcx: TCXObservation
    packet_sockets_before: SocketFacts
    packet_sockets_after: SocketFacts
    tap_channels: TapChannelBracket
    live_containment_verified: bool = field(default=False, init=False)


@dataclass(frozen=True, slots=True)
class ConnectedLinkPreCaptureFacts(_ConnectedLinkFacts[PacketSocketAbsence]):
    """Host link observations collected with an empty AF_PACKET table."""


@dataclass(frozen=True, slots=True)
class ConnectedLinkDuringCaptureFacts(_ConnectedLinkFacts[PacketSocketExclusivity]):
    """The same checks with exactly the attributed analysis TAP socket active."""


def require_link_channels(
    facts: ConnectedLinkPreCaptureFacts | ConnectedLinkDuringCaptureFacts,
    policy: LinkTopologyPolicy, *, attached: bool,
) -> None:
    """Keep both port readings in their original topology and socket interval."""
    channels = facts.tap_channels
    if (
        type(channels) is not TapChannelBracket
        or (channels.before_ns, channels.after_ns) != (facts.topology.before_ns, facts.topology.after_ns)
        or any(
            type(pair) is not TapChannelPair or type(pair.analysis) is not TapChannelReading
            or type(pair.simulator) is not TapChannelReading
            for pair in (channels.before, channels.after)
        )
    ):
        raise LinkTopologyError("TAP channels do not belong to this topology observation")
    validate_channel_report(asdict(channels), policy, attached=attached)
    if channels.after.analysis.observed_at_ns < facts.packet_sockets_after.after_ns:
        raise LinkTopologyError("The final TAP observations precede the last packet socket inspection")


def inspect_connected_link_before_capture(
    policy: LinkTopologyPolicy, view: SysfsNetworkView, budget: Budget, *, taps_attached: bool, operator_authorized: bool,
) -> ConnectedLinkPreCaptureFacts:
    """Collect matching observations under one pinned calling namespace.

    The caller holds the deployment lease and excludes competing topology,
    attachment, firewall and packet-socket writers. Authorization covers the
    dedicated namespace's whole ruleset and qdisc queries, the hook and TCX
    queries, and possible kernel module activation. The stage deadline is
    cooperative. A kernel call may need an external watchdog.

    Both TAPs must be idle during preparation and cleanup, and attached once
    both domains have started. These queue counts supply no provider
    TAP descriptor ownership, collector readiness, or execution authorization.
    """
    return _inspect_link(
        policy, view, budget, operator_authorized=operator_authorized,
        taps_attached=taps_attached,
        observe_sockets=lambda pin: inspect_packet_socket_absence(pin, expected=policy.namespace),
        construct=ConnectedLinkPreCaptureFacts,
    )


def inspect_connected_link_during_capture(
    policy: LinkTopologyPolicy, view: SysfsNetworkView, budget: Budget, *,
    socket_identity: PacketSocketIdentity, operator_authorized: bool,
) -> ConnectedLinkDuringCaptureFacts:
    """Repeat the full link checks with one already attributed collector socket.

    The caller holds the deployment lease and the live, locked collector
    descriptor. The table observations require its exact inode, interface and
    UID. This function opens no packet socket and grants no resume authority.
    """
    if type(policy) is not LinkTopologyPolicy or (
        type(socket_identity) is not PacketSocketIdentity or socket_identity.ifindex != policy.analysis_ifindex
    ):
        raise LinkTopologyError("Live packet observation requires the attributed analysis TAP socket")
    return _inspect_link(
        policy, view, budget, operator_authorized=operator_authorized,
        taps_attached=True,
        observe_sockets=partial(inspect_packet_socket_exclusive, expected=policy.namespace, identity=socket_identity),
        construct=ConnectedLinkDuringCaptureFacts,
    )


def _inspect_link[SocketFacts, LinkFacts](
    policy: LinkTopologyPolicy, view: SysfsNetworkView, budget: Budget, *, operator_authorized: bool,
    taps_attached: bool,
    observe_sockets: Callable[[PinnedNetworkNamespace], SocketFacts], construct: Callable[..., LinkFacts],
) -> LinkFacts:
    if operator_authorized is not True:
        raise LinkTopologyError("Explicit operator authorization is required for connected link inspection")
    if type(policy) is not LinkTopologyPolicy or type(view) is not SysfsNetworkView or view.namespace != policy.namespace:
        raise LinkTopologyError("A topology policy and its enrolled sysfs namespace view are required")
    if type(taps_attached) is not bool:
        raise LinkTopologyError("Connected link inspection requires an explicit TAP attachment state")
    if type(budget) is not Budget or not math.isfinite(budget.deadline):
        raise LinkTopologyError("Connected link inspection requires a finite stage deadline")
    budget.check()

    with pin_network_namespace(expected=policy.namespace) as namespace:
        before = _snapshot(namespace, policy, view, taps_attached=taps_attached, deadline=budget.deadline)
        _validate_observation(policy, before.topology)
        budget.check()
        sockets_before = observe_sockets(namespace)
        budget.check()
        generation = read_nftables_generation(policy, namespace=namespace, operator_authorized=True, deadline=budget.deadline)
        budget.check()
        firewall = read_link_firewall_observation(policy, namespace=namespace, operator_authorized=True, deadline=budget.deadline)
        budget.check()
        observed_hooks = read_link_hook_inventory(policy, namespace=namespace, operator_authorized=True, deadline=budget.deadline)
        hooks = inspect_link_hook_inventory(policy, observation=observed_hooks)
        budget.check()
        qdiscs = inspect_link_qdiscs(policy, namespace=namespace, operator_authorized=True, deadline=budget.deadline)
        budget.check()
        tcx = read_tcx_observation(policy, namespace=namespace, operator_authorized=True)
        if any(slot.program_count for slot in tcx.slots):
            raise LinkTopologyError("An enrolled interface has attached TCX programs")
        budget.check()
        last_firewall = read_link_firewall_observation(policy, namespace=namespace, operator_authorized=True, deadline=budget.deadline)
        budget.check()
        if firewall != last_firewall:
            raise LinkTopologyError("The enrolled firewall changed during connected link inspection")
        sockets_after = observe_sockets(namespace)
        budget.check()
        after = _snapshot(namespace, policy, view, taps_attached=taps_attached, deadline=budget.deadline)
        budget.check()
        if read_nftables_generation(policy, namespace=namespace, operator_authorized=True, deadline=budget.deadline) != generation:
            raise LinkTopologyError("The nftables generation changed during connected link inspection")
    budget.check()
    topology = validate_link_topology(policy, before.topology, after.topology)
    channels = TapChannelBracket(topology.before_ns, topology.after_ns, before.channels, after.channels)
    facts = construct(
        run_id=budget.run_id, view=view, topology=topology, firewall=firewall, ruleset_generation=generation, hooks=hooks, qdiscs=qdiscs,
        tcx=tcx, packet_sockets_before=sockets_before, packet_sockets_after=sockets_after, tap_channels=channels,
    )
    require_link_channels(facts, policy, attached=taps_attached)
    return facts
