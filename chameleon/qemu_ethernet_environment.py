# SPDX-License-Identifier: GPL-3.0-or-later
"""Admit QEMU Ethernet attachments to the private broker runtime."""

from collections.abc import Iterator
from contextlib import contextmanager

from .controller import Budget
from .ethernet_broker_runtime import (
    EthernetDelivery as EthernetDelivery,
    EthernetExchange as EthernetExchange,
    _EthernetEnvironment,
)
from .host_link_identity import PinnedNetworkNamespace
from .network_attribution import NetworkEnvironmentBindings
from .network_dns_port import DnsEthernetSession
from .qemu_dns_environment import (
    QemuDnsPortCandidate, _FrameGroup, _open_enrolled_qemu_frame_groups, _open_enrolled_qemu_frame_ports,
)
from .qemu_network_scope import QemuNetworkScope
from .qemu_stream_attachment import QemuStreamAttachment


class _QemuEthernetEnvironment(_EthernetEnvironment):
    """Retain the verified provider attachment for every native stream."""

    def __init__(
        self, environment: NetworkEnvironmentBindings, admitted: tuple[tuple[DnsEthernetSession, QemuStreamAttachment], ...],
        *, service_batch: object | None = None, service_batch_size: int = 1,
        tcp_peers: bool = False, tcp_services: bool = False, shaping: bool = False,
    ) -> None:
        super().__init__(
            environment, tuple(session for session, _ in admitted), service_batch=service_batch,
            service_batch_size=service_batch_size, tcp_peers=tcp_peers, tcp_services=tcp_services, shaping=shaping,
        )
        self._attachments = tuple(attachment for _, attachment in admitted)

    @property
    def attachments(self) -> tuple[QemuStreamAttachment, ...]:
        return self._attachments


@contextmanager
def open_enrolled_qemu_ethernet_environment(
    environment: NetworkEnvironmentBindings, ports: tuple[QemuDnsPortCandidate, ...], *,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool, scope: QemuNetworkScope = "complete",
) -> Iterator[_QemuEthernetEnvironment]:
    """Open the verified private ports under the caller's environment lease.

    The provider holds each VM paused through verification and supplies its
    reviewed guest routes. The admitted frame streams support independent read
    and write deadlines, with verification and revocation under the lease.
    """
    with _open_enrolled_qemu_frame_ports(
        environment, ports, namespace=namespace, budget=budget, operator_authorized=operator_authorized,
        duplex=True, scope=scope,
    ) as admitted:
        runtime = _QemuEthernetEnvironment(
            environment, admitted, tcp_peers=scope != "udp-qualification-v1", tcp_services=scope == "complete",
            shaping=scope == "complete",
        )
        try:
            yield runtime
        finally:
            runtime._revoke()


@contextmanager
def open_enrolled_qemu_ethernet_environments(
    groups: tuple[_FrameGroup, ...], *,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool, scope: QemuNetworkScope = "complete",
) -> Iterator[tuple[_QemuEthernetEnvironment, ...]]:
    """Admit a supervisor's full concurrent inventory under its held leases.

    The provider supplies disjoint resources and holds the enrolled guests
    paused during admission. All claimed domains, processes, adapter segments,
    and private stream endpoints are checked before activating any environment.
    Each runtime handles frames within its own environment.
    """
    with _open_enrolled_qemu_frame_groups(
        groups, namespace=namespace, budget=budget, operator_authorized=operator_authorized, duplex=True, scope=scope,
    ) as admitted:
        batch = object()
        runtimes = tuple(
            _QemuEthernetEnvironment(
                environment, sessions, service_batch=batch, service_batch_size=len(groups),
                tcp_peers=scope != "udp-qualification-v1",
                tcp_services=scope == "complete", shaping=scope == "complete",
            )
            for (environment, _), sessions in zip(groups, admitted, strict=True)
        )
        try:
            yield runtimes
        finally:
            for runtime in runtimes:
                runtime._revoke()
