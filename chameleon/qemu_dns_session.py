# SPDX-License-Identifier: GPL-3.0-or-later
"""Connect one independently enrolled QEMU port to the DNS qualification worker."""

import socket
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from uuid import UUID

from .controller import Budget
from .host_link_identity import PinnedNetworkNamespace
from .network_dns_port import DnsEthernetPort, DnsEthernetSession
from .network_policy import NetworkPolicy
from .qemu_executable import QemuExecutableFacts
from .qemu_network_scope import QemuNetworkScope, require_qemu_network_scope
from .qemu_stream_attachment import QemuStreamAttachment, inspect_pinned_qemu_stream
from .qemu_stream_launch import QemuStreamLaunchProfile, _stream_binding_is_supported
from .qemu_stream_network import QemuFrameStream, QemuFrameStreamError
from .unix_stream_peer import _observe_stream


@dataclass(frozen=True, slots=True)
class QemuDnsPortEnrollment:
    """The operator's domain-to-port assignment for this attachment generation."""

    domain_uuid: str
    port: DnsEthernetPort

    def __post_init__(self) -> None:
        if type(self.port) is not DnsEthernetPort or type(self.domain_uuid) is not str or len(self.domain_uuid) != 36:
            raise ValueError("QEMU DNS qualification requires an enrolled port and domain UUID")
        identifier = UUID(self.domain_uuid)
        if not identifier.int or str(identifier) != self.domain_uuid:
            raise ValueError("QEMU DNS qualification requires a canonical non-nil domain UUID")


def _inspect_enrolled_qemu_dns_port(
    broker: socket.socket, *, policy: NetworkPolicy, enrollment: QemuDnsPortEnrollment,
    process_dir: int, profile: QemuStreamLaunchProfile, pid: int, start_ticks: int,
    executable: QemuExecutableFacts, namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
) -> QemuStreamAttachment:
    if (
        type(policy) is not NetworkPolicy or type(enrollment) is not QemuDnsPortEnrollment
        or type(profile) is not QemuStreamLaunchProfile or not _stream_binding_is_supported(profile.binding, profile.active_id)
        or profile.binding.domain_uuid != enrollment.domain_uuid or profile.expected_mac != enrollment.port.guest_mac
        or not policy.has_attachment(enrollment.port.instance_id, enrollment.port.attachment)
    ):
        raise QemuFrameStreamError("QEMU launch does not match the enrolled DNS port")
    return inspect_pinned_qemu_stream(
        broker=broker, process_dir=process_dir, profile=profile, pid=pid, start_ticks=start_ticks,
        executable=executable, namespace=namespace, budget=budget, operator_authorized=operator_authorized,
    )


@contextmanager
def _open_verified_dns_session(
    broker: socket.socket, *, policy: NetworkPolicy, enrollment: QemuDnsPortEnrollment,
    attachment: QemuStreamAttachment, namespace: PinnedNetworkNamespace, budget: Budget, duplex: bool = False,
) -> Iterator[tuple[DnsEthernetSession, QemuStreamAttachment]]:
    budget.check()
    namespace.recheck()
    broker_now = _observe_stream(broker)
    if (
        attachment.pair.namespace != namespace.identity
        or broker_now.identity != attachment.pair.broker
        or broker_now.namespace_cookie != attachment.pair.namespace_cookie
    ):
        raise QemuFrameStreamError("The enrolled broker socket changed during DNS admission")
    budget.check()
    with QemuFrameStream(broker, duplex=duplex) as stream:
        yield DnsEthernetSession(policy, enrollment.port, stream), attachment


@contextmanager
def open_enrolled_qemu_dns_session(
    broker: socket.socket, *, policy: NetworkPolicy, enrollment: QemuDnsPortEnrollment,
    process_dir: int, profile: QemuStreamLaunchProfile, pid: int, start_ticks: int,
    executable: QemuExecutableFacts, namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
    scope: QemuNetworkScope = "complete",
) -> Iterator[tuple[DnsEthernetSession, QemuStreamAttachment]]:
    """Open one DNS qualification port and transfer broker ownership on admission.

    The provider holds the exclusive deployment lease, verifies the paused VM
    and containment, and supplies its independent domain assignment and process
    enrollment. It revokes the session before a change of attachment generation.
    Failed admission leaves the broker with the caller.
    """
    if type(policy) is not NetworkPolicy or type(enrollment) is not QemuDnsPortEnrollment:
        raise QemuFrameStreamError("QEMU DNS admission requires an enrolled network policy and port")
    plan = policy.environment_plan(enrollment.port.instance_id)
    if plan is None or not policy.has_attachment(enrollment.port.instance_id, enrollment.port.attachment):
        raise QemuFrameStreamError("QEMU launch does not match the enrolled DNS port")
    require_qemu_network_scope(plan, scope=scope, peer_routing=False, source_machine_id=enrollment.port.attachment.machine_id)
    attachment = _inspect_enrolled_qemu_dns_port(
        broker, policy=policy, enrollment=enrollment, process_dir=process_dir, profile=profile,
        pid=pid, start_ticks=start_ticks, executable=executable, namespace=namespace, budget=budget,
        operator_authorized=operator_authorized,
    )
    with _open_verified_dns_session(
        broker, policy=policy, enrollment=enrollment, attachment=attachment, namespace=namespace, budget=budget,
    ) as admitted:
        yield admitted
