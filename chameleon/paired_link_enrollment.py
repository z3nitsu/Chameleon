# SPDX-License-Identifier: GPL-3.0-or-later
"""Collect enrollment pins for a dedicated, operator-prepared Linux link."""

import socket

from .controller import Budget
from .host_link_identity import pin_network_namespace
from .host_link_topology import inspect_host_link_topology
from .link_topology import LinkTopologyError, LinkTopologyPolicy
from .link_upper_state import SysfsNetworkView, observe_sysfs_network_view
from .simulator_link import LinkBridge, LinkEndpoint, SimulatorLinkPolicy, _link_name


def observe_paired_link(
    bridge_name: str, analysis: LinkEndpoint, simulator: LinkEndpoint, budget: Budget,
) -> tuple[LinkTopologyPolicy, SysfsNetworkView]:
    """Resolve reviewed names, then require both complete topology observations."""
    if not _link_name(bridge_name) or type(analysis) is not LinkEndpoint or type(simulator) is not LinkEndpoint:
        raise LinkTopologyError("Paired link preparation requires a dedicated bridge and both reviewed endpoints")
    budget.check()
    with pin_network_namespace() as pinned:
        try:
            bridge = LinkBridge(bridge_name, socket.if_nametoindex(bridge_name))
            analysis_ifindex = socket.if_nametoindex(analysis.tap_name)
            simulator_ifindex = socket.if_nametoindex(simulator.tap_name)
        except OSError as exc:
            raise LinkTopologyError("Could not resolve the reviewed bridge and TAP names in the current namespace") from exc
        topology = LinkTopologyPolicy(
            link=SimulatorLinkPolicy(analysis, simulator, bridge), namespace=pinned.identity,
            analysis_ifindex=analysis_ifindex, simulator_ifindex=simulator_ifindex,
        )
        view = observe_sysfs_network_view(pinned)
        budget.check()
        inspect_host_link_topology(topology, view)
        pinned.recheck()
    budget.check()
    return topology, view
