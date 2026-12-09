# SPDX-License-Identifier: GPL-3.0-or-later
"""Join the pre-capture host checks for the enrolled connected simulator link."""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from .controller import Budget
from .host_link_identity import pin_network_namespace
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
from .packet_socket_observation import PacketSocketAbsence, inspect_packet_socket_absence
from .tcx_observation import TCXObservation, read_tcx_observation


@dataclass(frozen=True, slots=True)
class ConnectedLinkPreCaptureFacts:
    """Host link observations collected before any packet collector starts."""

    run_id: str
    view: SysfsNetworkView
    topology: LinkTopologyProjection
    firewall: LinkFirewallObservation
    ruleset_generation: int
    hooks: LinkHookInventoryFacts
    qdiscs: LinkQdiscInventoryFacts
    tcx: TCXObservation
    packet_sockets_before: PacketSocketAbsence
    packet_sockets_after: PacketSocketAbsence
    live_containment_verified: bool = field(default=False, init=False)


def inspect_connected_link_before_capture(
    policy: LinkTopologyPolicy, view: SysfsNetworkView, budget: Budget, *, operator_authorized: bool,
) -> ConnectedLinkPreCaptureFacts:
    """Collect matching observations under one pinned calling namespace.

    The caller holds the deployment lease and excludes competing topology,
    attachment, firewall and packet-socket writers. Authorization covers the
    dedicated namespace's whole ruleset and qdisc queries, the hook and TCX
    queries, and possible kernel module activation. The stage deadline is
    cooperative. A kernel call may need an external watchdog.

    These checks precede packet collector startup. They supply no provider
    TAP descriptor ownership, collector readiness, or execution authorization.
    """
    if operator_authorized is not True:
        raise LinkTopologyError("Explicit operator authorization is required for connected link inspection")
    if type(policy) is not LinkTopologyPolicy or type(view) is not SysfsNetworkView or view.namespace != policy.namespace:
        raise LinkTopologyError("A topology policy and its enrolled sysfs namespace view are required")
    if type(budget) is not Budget or not math.isfinite(budget.deadline):
        raise LinkTopologyError("Connected link inspection requires a finite stage deadline")
    budget.check()

    with pin_network_namespace(expected=policy.namespace) as namespace:
        before = _snapshot(namespace, policy, view)
        _validate_observation(policy, before)
        budget.check()
        sockets_before = inspect_packet_socket_absence(namespace, expected=policy.namespace)
        budget.check()
        generation = read_nftables_generation(policy, namespace=namespace, operator_authorized=True)
        budget.check()
        firewall = read_link_firewall_observation(policy, namespace=namespace, operator_authorized=True)
        budget.check()
        observed_hooks = read_link_hook_inventory(policy, namespace=namespace, operator_authorized=True)
        hooks = inspect_link_hook_inventory(policy, observation=observed_hooks)
        budget.check()
        qdiscs = inspect_link_qdiscs(policy, namespace=namespace, operator_authorized=True)
        budget.check()
        tcx = read_tcx_observation(policy, namespace=namespace, operator_authorized=True)
        if any(slot.program_count for slot in tcx.slots):
            raise LinkTopologyError("An enrolled interface has attached TCX programs")
        budget.check()
        last_firewall = read_link_firewall_observation(policy, namespace=namespace, operator_authorized=True)
        budget.check()
        if firewall != last_firewall:
            raise LinkTopologyError("The enrolled firewall changed during connected link inspection")
        sockets_after = inspect_packet_socket_absence(namespace, expected=policy.namespace)
        budget.check()
        after = _snapshot(namespace, policy, view)
        budget.check()
        if read_nftables_generation(policy, namespace=namespace, operator_authorized=True) != generation:
            raise LinkTopologyError("The nftables generation changed during connected link inspection")
    budget.check()
    topology = validate_link_topology(policy, before, after)
    return ConnectedLinkPreCaptureFacts(
        run_id=budget.run_id, view=view, topology=topology, firewall=firewall, ruleset_generation=generation, hooks=hooks, qdiscs=qdiscs,
        tcx=tcx, packet_sockets_before=sockets_before, packet_sockets_after=sockets_after,
    )
