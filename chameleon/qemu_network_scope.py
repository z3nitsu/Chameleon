# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the selected scope of the private QEMU Ethernet data path."""

from typing import Literal

from .config import ConfigurationError
from .network_capabilities import NetworkCapability, NetworkRequirement, network_requirements
from .network_environment import NetworkEnvironmentPlan
from .qemu_stream_network import QemuFrameStreamError


QemuNetworkScope = Literal["complete", "udp-qualification-v1", "tcp-peer-qualification-v1"]


def unsupported_qemu_network_requirements(
    plan: NetworkEnvironmentPlan, *, peer_routing: bool,
) -> tuple[NetworkRequirement, ...]:
    """List declared operations the selected private QEMU data path cannot perform."""
    supported = {NetworkCapability.DNS_UDP}
    if peer_routing:
        supported.update((NetworkCapability.PEER_UDP, NetworkCapability.PEER_TCP, NetworkCapability.DNS_TCP,
                          NetworkCapability.HTTP_TCP, NetworkCapability.HTTP_PROXY, NetworkCapability.HTTP_OUTAGE,
                          NetworkCapability.LATENCY, NetworkCapability.SEEDED_LOSS, NetworkCapability.RATE_LIMIT))
    return tuple(requirement for requirement in network_requirements(plan) if requirement.capability not in supported)


def require_qemu_network_scope(
    plan: NetworkEnvironmentPlan, *, scope: QemuNetworkScope, peer_routing: bool, source_machine_id: str | None = None,
) -> None:
    """Refuse incomplete execution or unsupported impairment in a qualification scope."""
    if type(scope) is not str or scope not in ("complete", "udp-qualification-v1", "tcp-peer-qualification-v1"):
        raise QemuFrameStreamError("Unknown QEMU network admission scope")
    if scope == "tcp-peer-qualification-v1" and not peer_routing:
        raise QemuFrameStreamError("TCP peer qualification requires the private Ethernet peer router")
    try:
        if scope == "complete":
            unsupported = unsupported_qemu_network_requirements(plan, peer_routing=peer_routing)
        else:
            unsupported = tuple(
                requirement for requirement in network_requirements(plan)
                if requirement.capability in (
                    NetworkCapability.LATENCY, NetworkCapability.SEEDED_LOSS, NetworkCapability.RATE_LIMIT,
                    NetworkCapability.HTTP_PROXY, NetworkCapability.HTTP_OUTAGE,
                )
                and (source_machine_id is None or requirement.machine_id == source_machine_id)
            )
    except ConfigurationError as exc:
        raise QemuFrameStreamError("QEMU network admission requires a canonical topology") from exc
    if unsupported:
        first = unsupported[0]
        raise QemuFrameStreamError(f"QEMU {scope} cannot enforce {first.capability} for {first.machine_id}")
