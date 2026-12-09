# SPDX-License-Identifier: GPL-3.0-or-later
"""Admit a complete environment of separately enrolled QEMU DNS ports."""

import socket
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from math import inf

from .controller import Budget
from .host_link_identity import PinnedNetworkNamespace
from .network_attribution import NetworkAttributionError, NetworkEnvironmentBindings
from .network_dns_port import DnsEthernetSession
from .network_policy import NetworkPolicy
from .qemu_dns_session import QemuDnsPortEnrollment, _inspect_enrolled_qemu_dns_port, _open_verified_dns_session
from .qemu_executable import QemuExecutableFacts
from .qemu_stream_attachment import QemuStreamAttachment
from .qemu_stream_launch import QemuStreamLaunchProfile
from .qemu_stream_network import QemuFrameStreamError


@dataclass(frozen=True, slots=True)
class QemuDnsPortCandidate:
    """Caller-held resources and the reviewed launch for one assigned port."""

    enrollment: QemuDnsPortEnrollment
    broker: socket.socket
    process_dir: int
    profile: QemuStreamLaunchProfile
    pid: int
    start_ticks: int
    executable: QemuExecutableFacts


def _check_inventory(environment: NetworkEnvironmentBindings, ports: tuple[QemuDnsPortCandidate, ...]) -> None:
    if (
        type(environment) is not NetworkEnvironmentBindings or type(ports) is not tuple
        or not ports or len(ports) != len(environment.attachments)
        or any(
            type(candidate) is not QemuDnsPortCandidate or type(candidate.enrollment) is not QemuDnsPortEnrollment
            or candidate.enrollment.port.instance_id != environment.instance_id
            or not isinstance(candidate.broker, socket.socket) or type(candidate.pid) is not int or candidate.pid <= 0
            for candidate in ports
        )
    ):
        raise QemuFrameStreamError("DNS environment admission requires the complete enrolled port inventory")
    if {candidate.enrollment.port.attachment for candidate in ports} != set(environment.attachments):
        raise QemuFrameStreamError("DNS environment candidates do not match the enrolled attachments")
    if (
        len({candidate.enrollment.domain_uuid for candidate in ports}) != len(ports)
        or len({candidate.pid for candidate in ports}) != len(ports)
    ):
        raise QemuFrameStreamError("DNS environment candidates reuse a domain or process")
    descriptors = {candidate.broker.fileno() for candidate in ports}
    if len(descriptors) != len(ports) or min(descriptors) < 0:
        raise QemuFrameStreamError("DNS environment candidates require distinct open broker descriptors")


@contextmanager
def open_enrolled_qemu_dns_environment(
    environment: NetworkEnvironmentBindings, ports: tuple[QemuDnsPortCandidate, ...], *,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
) -> Iterator[tuple[tuple[DnsEthernetSession, QemuStreamAttachment], ...]]:
    """Admit every assigned port before exposing any DNS sessions.

    The caller holds the environment lease and independently verifies each
    participant's paused provider state and containment. A failed observation
    leaves all brokers with their caller. After every observation succeeds,
    port contexts transfer ownership as they open. On exit, including a
    partial activation failure, those contexts retire their brokers. The
    controller coordinates enrollment across environments.
    """
    with _open_enrolled_qemu_frame_ports(
        environment, ports, namespace=namespace, budget=budget, operator_authorized=operator_authorized, duplex=False,
    ) as admitted:
        yield admitted


@contextmanager
def _open_enrolled_qemu_frame_ports(
    environment: NetworkEnvironmentBindings, ports: tuple[QemuDnsPortCandidate, ...], *,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool, duplex: bool,
) -> Iterator[tuple[tuple[DnsEthernetSession, QemuStreamAttachment], ...]]:
    if (
        operator_authorized is not True or type(namespace) is not PinnedNetworkNamespace or type(budget) is not Budget
        or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf
    ):
        raise QemuFrameStreamError("DNS environment admission requires authorization, a pinned namespace and a budget")
    budget.check()
    _check_inventory(environment, ports)
    try:
        policy = NetworkPolicy((environment,))
    except NetworkAttributionError as exc:
        raise QemuFrameStreamError("DNS environment admission requires a valid attachment inventory") from exc

    receipts = []
    endpoint_cookies: set[int] = set()
    for candidate in ports:
        budget.check()
        receipt = _inspect_enrolled_qemu_dns_port(
            candidate.broker, policy=policy, enrollment=candidate.enrollment, process_dir=candidate.process_dir,
            profile=candidate.profile, pid=candidate.pid, start_ticks=candidate.start_ticks,
            executable=candidate.executable, namespace=namespace, budget=budget, operator_authorized=True,
        )
        cookies = {receipt.pair.broker.cookie, receipt.pair.peer.cookie}
        if len(cookies) != 2 or not endpoint_cookies.isdisjoint(cookies):
            raise QemuFrameStreamError("DNS environment candidates reuse a private Unix endpoint")
        endpoint_cookies.update(cookies)
        receipts.append(receipt)

    with ExitStack() as stack:
        admitted = tuple(
            stack.enter_context(_open_verified_dns_session(
                candidate.broker, policy=policy, enrollment=candidate.enrollment, attachment=receipt,
                namespace=namespace, budget=budget, duplex=duplex,
            ))
            for candidate, receipt in zip(ports, receipts, strict=True)
        )
        namespace.recheck()
        budget.check()
        yield admitted
