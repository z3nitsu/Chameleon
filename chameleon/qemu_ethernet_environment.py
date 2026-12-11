# SPDX-License-Identifier: GPL-3.0-or-later
"""Serve local DNS and peer traffic over verified private QEMU ports."""

from _thread import LockType
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from threading import Event, Lock
from typing import Literal

from .controller import Budget
from .host_link_identity import PinnedNetworkNamespace
from .network_attribution import NetworkEnvironmentBindings
from .network_dns_port import DnsEthernetReply, DnsEthernetSession, respond_to_dns_frame
from .network_ethernet import EthernetPort
from .network_ethernet_shaping import EthernetEgressShaper, ImpairmentObservation, SimulatedPacketLoss
from .network_peer_port import EthernetPeerRouter, PeerEthernetDelivery
from .network_policy import NetworkDecision, NetworkPolicy
from .network_tcp_peer import TcpPeerRouter
from .network_tcp_service import TcpServicePort
from .qemu_dns_environment import (
    QemuDnsPortCandidate, _FrameGroup, _open_enrolled_qemu_frame_groups, _open_enrolled_qemu_frame_ports,
)
from .qemu_network_scope import QemuNetworkScope
from .qemu_stream_attachment import QemuStreamAttachment
from .qemu_stream_network import QemuFrameStreamError


@dataclass(frozen=True, slots=True)
class EthernetDelivery:
    """An attributed frame written to one private broker channel."""

    ingress: EthernetPort
    egress: EthernetPort
    decision: NetworkDecision
    kind: Literal["arp", "dns", "udp", "tcp", "tcp-service"]
    frame: bytes


@dataclass(frozen=True, slots=True)
class EthernetExchange:
    """One consumed ingress frame and its completed delivery, when allowed."""

    ingress: EthernetPort
    ingress_frame: bytes
    delivery: EthernetDelivery | None
    impairment: ImpairmentObservation | None = None


@dataclass(frozen=True, slots=True)
class _PortWorker:
    session: DnsEthernetSession
    tcp_service: TcpServicePort | None = None
    shaper: EthernetEgressShaper | None = None
    active: LockType = field(default_factory=Lock)


class _EthernetEnvironment:
    """Frame exchanges over the adapter's admitted streams."""

    def __init__(
        self, environment: NetworkEnvironmentBindings, sessions: tuple[DnsEthernetSession, ...],
        *, service_batch: object | None = None, service_batch_size: int = 1,
        tcp_peers: bool = False, tcp_services: bool = False, shaping: bool = False,
    ) -> None:
        self._instance_id = environment.instance_id
        self._environment_sha256 = environment.plan.sha256
        self._ports = tuple(session.port for session in sessions)
        self._router = EthernetPeerRouter(environment, self._ports, tcp_peers=tcp_peers, apply_shaping=shaping)
        self._policy = NetworkPolicy((environment,))
        self._workers: dict[EthernetPort, _PortWorker] = {}
        for session in sessions:
            port = session.port
            shaper = None
            if shaping:
                profile = self._policy.impairment_at_attachment(port.instance_id, port.attachment)
                if profile is None:
                    raise ValueError("Ethernet shaping requires an enrolled source profile")
                if profile.delay_ms or profile.packet_loss_percent:
                    shaper = EthernetEgressShaper(port.attachment.machine_id, profile)
            endpoint = TcpServicePort(self._policy, port, apply_shaping=shaping) if tcp_services else None
            self._workers[port] = _PortWorker(session, endpoint, shaper)
        self._tcp = TcpPeerRouter(self._policy, self._ports, apply_shaping=shaping) if tcp_peers else None
        self._revoked = Event()
        self._lifecycle = Lock()
        self._service_reserved = False
        self._service_batch = object() if service_batch is None else service_batch
        self._service_batch_size = service_batch_size

    @property
    def instance_id(self) -> str:
        return self._instance_id

    @property
    def environment_sha256(self) -> str:
        return self._environment_sha256

    @property
    def ports(self) -> tuple[EthernetPort, ...]:
        return self._ports

    def close(self) -> None:
        """Retire this environment's frame channels."""
        self._revoke()
        with ExitStack() as stack:
            for worker in self._workers.values():
                stack.callback(worker.session.stream.close)

    def _revoke(self) -> None:
        with self._lifecycle:
            self._revoked.set()

    def _claim_service(self) -> None:
        with self._lifecycle:
            if self._revoked.is_set():
                raise QemuFrameStreamError("The Ethernet environment is closed")
            if self._service_reserved:
                raise QemuFrameStreamError("The Ethernet environment already has a service reservation")
            if any(worker.active.locked() for worker in self._workers.values()):
                raise QemuFrameStreamError("The Ethernet environment has an active direct exchange")
            self._service_reserved = True

    def _release_service(self) -> None:
        with self._lifecycle:
            if not self._service_reserved:
                raise QemuFrameStreamError("The Ethernet environment has no service reservation to release")
            if any(worker.active.locked() for worker in self._workers.values()):
                raise QemuFrameStreamError("The Ethernet service still has an active exchange")
            self._service_reserved = False

    def serve_frame(self, ingress: EthernetPort, *, deadline: float) -> EthernetDelivery | None:
        """Read one selected ingress and write any eligible egress within one deadline."""
        exchange = self.observe_frame(ingress, deadline=deadline)
        return exchange.delivery if exchange is not None else None

    def observe_frame(self, ingress: EthernetPort, *, deadline: float) -> EthernetExchange | None:
        """Return the consumed frame and outcome, or None at clean ingress EOF."""
        return self._observe_frame(ingress, deadline=deadline, service=False)

    def _observe_service_frame(self, ingress: EthernetPort, *, deadline: float) -> EthernetExchange | None:
        return self._observe_frame(ingress, deadline=deadline, service=True)

    def _write_frame(self, egress: EthernetPort, frame: bytes, deadline: float) -> None:
        if self._revoked.is_set():
            raise QemuFrameStreamError("The Ethernet environment is closed")
        self._workers[egress].session.stream.write_frame(frame, deadline=deadline)

    def _dispatch_frame(
        self, ingress: EthernetPort, worker: _PortWorker, frame: bytes, deadline: float,
        write: Callable[[EthernetPort, bytes, float], None],
    ) -> EthernetDelivery | None:
        peer = self._router.route(ingress, frame)
        if peer is None and self._tcp is not None:
            forwarded = self._tcp.forward(ingress, frame, deadline=deadline, write=write)
            if forwarded is not None:
                return EthernetDelivery(ingress, forwarded.egress, forwarded.decision, "tcp", forwarded.frame)
        reply: PeerEthernetDelivery | DnsEthernetReply | None
        if peer is not None:
            egress, reply = peer.egress, peer
        else:
            egress = ingress
            reply = respond_to_dns_frame(self._policy, ingress, frame, apply_shaping=worker.shaper is not None)
            if reply is None and worker.tcp_service is not None:
                service_reply = worker.tcp_service.forward(frame, deadline=deadline, write=write)
                if service_reply is not None:
                    return EthernetDelivery(ingress, ingress, service_reply.decision, service_reply.kind, service_reply.frame)
        if self._revoked.is_set():
            raise QemuFrameStreamError("The Ethernet environment is closed")
        if reply is None:
            return None
        write(egress, reply.frame, deadline)
        return EthernetDelivery(ingress, egress, reply.decision, reply.kind, reply.frame)

    def _observe_frame(self, ingress: EthernetPort, *, deadline: float, service: bool) -> EthernetExchange | None:
        with self._lifecycle:
            if self._revoked.is_set():
                raise QemuFrameStreamError("The Ethernet environment is closed")
            if service and not self._service_reserved:
                raise QemuFrameStreamError("The Ethernet environment requires a service reservation")
            if not service and self._service_reserved:
                raise QemuFrameStreamError("The Ethernet environment is reserved for service")
            worker = self._workers.get(ingress) if type(ingress) is EthernetPort else None
            if worker is None:
                raise QemuFrameStreamError("The Ethernet ingress is outside the admitted environment")
            if not worker.active.acquire(blocking=False):
                raise QemuFrameStreamError("The Ethernet ingress already has an active exchange")
        try:
            frame = worker.session.stream.read_frame(deadline=deadline)
            if frame is None:
                return None
            impairment: ImpairmentObservation | None = None
            shaper = worker.shaper

            def write(egress: EthernetPort, payload: bytes, write_deadline: float) -> None:
                nonlocal impairment
                if shaper is None:
                    self._write_frame(egress, payload, write_deadline)
                else:
                    impairment = shaper.transmit(
                        egress, payload, deadline=write_deadline, revoked=self._revoked, write=self._write_frame,
                    )

            try:
                delivery = self._dispatch_frame(ingress, worker, frame, deadline, write)
            except SimulatedPacketLoss as loss:
                return EthernetExchange(ingress, frame, None, loss.observation)
            except InterruptedError as exc:
                if self._revoked.is_set():
                    raise QemuFrameStreamError("The Ethernet environment is closed") from exc
                raise
            return EthernetExchange(ingress, frame, delivery, impairment)
        finally:
            worker.active.release()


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
