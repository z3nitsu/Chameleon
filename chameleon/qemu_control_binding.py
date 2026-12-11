# SPDX-License-Identifier: GPL-3.0-or-later
"""Apply journaled QEMU lifecycle operations to separately proven private channels."""

from collections.abc import Iterator
from contextlib import contextmanager
from socket import socket

from .controller import Budget, ContainmentRejected, RecoveryRequired
from .host_link_identity import PinnedNetworkNamespace
from .link_topology import LinkTopologyError
from .network_ethernet import EthernetPort
from .qemu_batch_journal import (
    BatchGeneration, BatchIntent, BatchMemberState, BatchOperation, BatchOwner, BatchPhase, QemuBatchJournal,
)
from .qemu_dns_environment import QemuDnsPortCandidate
from .qemu_dns_session import QemuDnsPortEnrollment
from .qemu_monitor import QmpMonitorError, QmpStatus, _QmpMonitor, open_qmp_monitor
from .qemu_process_pin import QemuProcessPin, open_qemu_process_pin
from .qemu_stream_attachment import QemuMonitorAttachment, QemuStreamAttachment, inspect_pinned_qemu_monitor
from .qemu_stream_launch import (
    NativeQemuBinding, QemuStreamLaunchProfile, _DEFAULT_NATIVE_QEMU_VERSION, _stream_binding_is_supported,
)
from .unix_stream_peer import _observe_stream
from .virtualization import PreflightError


def _current_member(journal: QemuBatchJournal, owner: BatchOwner, budget: Budget) -> BatchMemberState:
    budget.check()
    if budget.run_id != owner.run_id:
        raise RecoveryRequired("QEMU control requires the original batch run budget")
    for state in journal.states(owner.run_id):
        if state.owner == owner:
            return state
    raise RecoveryRequired("QEMU control requires the exact durable launch owner")


def _pending_operation(
    journal: QemuBatchJournal, owner: BatchOwner, intent: BatchIntent, operation: BatchOperation, budget: Budget,
) -> None:
    if (
        type(intent) is not BatchIntent or intent.owner != owner or intent.operation is not operation
        or _current_member(journal, owner, budget).pending != intent
    ):
        raise RecoveryRequired("QEMU control requires the exact durable mutation intent")


def _observe_monitor(
    candidate: QemuDnsPortCandidate, monitor: socket, generation: BatchGeneration,
    namespace: PinnedNetworkNamespace, budget: Budget, *, backend_may_be_absent: bool = False,
) -> QemuMonitorAttachment:
    receipt = inspect_pinned_qemu_monitor(
        monitor=monitor, process_dir=candidate.process_dir, profile=candidate.profile, pid=generation.pid,
        start_ticks=generation.start_ticks, executable=candidate.executable, namespace=namespace,
        budget=budget, operator_authorized=True, backend_may_be_absent=backend_may_be_absent,
    )
    if (
        type(receipt) is not QemuMonitorAttachment
        or (receipt.pid, receipt.start_ticks, receipt.argv_sha256, receipt.monitor_fd)
        != (generation.pid, generation.start_ticks, generation.argv_sha256, candidate.profile.expected_monitor_fd)
        or receipt.pair.namespace != namespace.identity
    ):
        raise ContainmentRejected("The private QEMU monitor differs from the enrolled process and slot")
    observed = _observe_stream(monitor)
    if observed.identity != receipt.pair.broker or observed.namespace_cookie != receipt.pair.namespace_cookie:
        raise ContainmentRejected("The private QEMU monitor socket changed during admission")
    namespace.recheck()
    budget.check()
    return receipt


def _is_paused(status: QmpStatus) -> bool:
    return not status.running and status.status in ("prelaunch", "paused")


class QemuGuestControl:
    """Own a private QMP session and a pidfd for the same journaled guest."""

    def __init__(
        self, journal: QemuBatchJournal, owner: BatchOwner, generation: BatchGeneration,
        candidate: QemuDnsPortCandidate, monitor: socket, namespace: PinnedNetworkNamespace,
        process: QemuProcessPin, receipt: QemuMonitorAttachment, qmp: _QmpMonitor,
    ) -> None:
        self._journal = journal
        self._owner = owner
        self._generation = generation
        self._candidate = candidate
        self._monitor = monitor
        self._namespace = namespace
        self._process = process
        self._receipt = receipt
        self._qmp = qmp
        self._resume_attempted = False

    def _require_current_monitor(self, budget: Budget, *, backend_may_be_absent: bool = False) -> None:
        self._process.verify_live(budget)
        current = _observe_monitor(
            self._candidate, self._monitor, self._generation, self._namespace, budget,
            backend_may_be_absent=backend_may_be_absent,
        )
        if current != self._receipt:
            raise ContainmentRejected("The private QEMU monitor no longer matches the admitted endpoint pair")

    def verify_paused(self, port: EthernetPort, attachment: QemuStreamAttachment, budget: Budget) -> bool:
        """Check the exact Ethernet peer, paused generation and current journal state."""
        state = _current_member(self._journal, self._owner, budget)
        if (
            state.pending is not None or state.phase is not BatchPhase.PAUSED or state.generation != self._generation
            or type(port) is not EthernetPort or port != self._candidate.enrollment.port
            or type(attachment) is not QemuStreamAttachment
            or (attachment.pid, attachment.start_ticks, attachment.argv_sha256, attachment.backend_fd)
            != (self._generation.pid, self._generation.start_ticks, self._generation.argv_sha256,
                self._candidate.profile.expected_backend_fd)
            or attachment.pair.namespace != self._receipt.pair.namespace
            or attachment.pair.namespace_cookie != self._receipt.pair.namespace_cookie
        ):
            return False
        monitor_cookies = {self._receipt.pair.broker.cookie, self._receipt.pair.peer.cookie}
        if not monitor_cookies.isdisjoint((attachment.pair.broker.cookie, attachment.pair.peer.cookie)):
            return False
        self._require_current_monitor(budget)
        return _is_paused(self._qmp.query_status(budget))

    def resume(self, intent: BatchIntent, budget: Budget) -> bool:
        """Issue one resume only to the exact process under its durable intent."""
        _pending_operation(self._journal, self._owner, intent, BatchOperation.RESUME, budget)
        if intent.generation != self._generation:
            raise RecoveryRequired("QEMU resume intent belongs to a different process generation")
        if self._resume_attempted:
            raise RecoveryRequired("QEMU resume has already been attempted for this launch")
        self._require_current_monitor(budget)
        _pending_operation(self._journal, self._owner, intent, BatchOperation.RESUME, budget)
        self._resume_attempted = True
        self._qmp.resume_paused(budget)
        return True

    def stop_verified(self, intent: BatchIntent, budget: Budget) -> bool:
        """Request termination if needed and independently witness the exact exit."""
        _pending_operation(self._journal, self._owner, intent, BatchOperation.STOP, budget)
        if intent.generation != self._generation:
            raise RecoveryRequired("QEMU stop intent belongs to a different process generation")
        if self._process.exited(budget):
            return True
        try:
            self._require_current_monitor(
                budget, backend_may_be_absent=type(self._candidate.profile.binding) is NativeQemuBinding,
            )
        except TimeoutError:
            raise
        except (ContainmentRejected, PreflightError, LinkTopologyError, OSError):
            if self._process.exited(budget):
                return True
            raise
        _pending_operation(self._journal, self._owner, intent, BatchOperation.STOP, budget)
        reply_failure = None
        try:
            self._qmp.request_quit(budget)
        except QmpMonitorError as exc:
            # QEMU can terminate before sending quit's reply.
            reply_failure = exc
        try:
            self._process.wait_for_exit(budget)
        except TimeoutError as exc:
            raise RecoveryRequired("The exact QEMU process did not confirm exit") from (reply_failure or exc)
        return True

    def prove_retired(self, state: BatchMemberState, budget: Budget) -> bool:
        """Check the retained pidfd for an exact launch without issuing a mutation."""
        return (
            type(state) is BatchMemberState and state.owner == self._owner
            and (state.generation is None or state.generation == self._generation)
            and _current_member(self._journal, self._owner, budget) == state and self._process.exited(budget)
        )


@contextmanager
def open_journaled_qemu_control(
    journal: QemuBatchJournal, *, start_intent: BatchIntent, generation: BatchGeneration,
    candidate: QemuDnsPortCandidate, monitor: socket, namespace: PinnedNetworkNamespace,
    expected_version: tuple[int, int, int], budget: Budget, operator_authorized: bool,
) -> Iterator[QemuGuestControl]:
    """Bind one started, contained, operator-owned guest under the deployment lease.

    Observe the independent process and monitor identity before negotiation. The
    caller owns launch, reaping, and enforcing boot and device confinement.
    """
    if (
        operator_authorized is not True or type(start_intent) is not BatchIntent or type(generation) is not BatchGeneration
        or type(candidate) is not QemuDnsPortCandidate or type(namespace) is not PinnedNetworkNamespace
        or not isinstance(monitor, socket) or monitor is candidate.broker
    ):
        raise ContainmentRejected("QEMU control requires an authorized batch launch and separate monitor socket")
    owner, enrollment, profile = start_intent.owner, candidate.enrollment, candidate.profile
    member = owner.member
    if (
        owner.boot_id != namespace.identity.boot_id
        or type(enrollment) is not QemuDnsPortEnrollment or type(profile) is not QemuStreamLaunchProfile
        or not _stream_binding_is_supported(profile.binding, profile.active_id) or profile.binding.domain_uuid != member.domain_uuid
        or enrollment.domain_uuid != member.domain_uuid
        or (enrollment.port.instance_id, enrollment.port.attachment.machine_id) != (member.instance_id, member.machine_id)
        or (candidate.pid, candidate.start_ticks) != (generation.pid, generation.start_ticks)
    ):
        raise ContainmentRejected("QEMU control inputs differ from the enrolled host or guest identity")
    if type(profile.binding) is NativeQemuBinding:
        native_version = _DEFAULT_NATIVE_QEMU_VERSION if profile.native_qemu_version is None else profile.native_qemu_version
        if expected_version != native_version:
            raise ContainmentRejected("QMP version differs from the enrolled native QEMU launch profile")
    _pending_operation(journal, owner, start_intent, BatchOperation.START_PAUSED, budget)
    with open_qemu_process_pin(
        generation=generation, process_dir=candidate.process_dir, executable=candidate.executable,
        namespace=namespace, budget=budget, operator_authorized=True,
    ) as process:
        receipt = _observe_monitor(candidate, monitor, generation, namespace, budget)
        with open_qmp_monitor(
            monitor, expected_version=expected_version, budget=budget, operator_authorized=True,
        ) as qmp:
            if not _is_paused(qmp.query_status(budget)):
                raise ContainmentRejected("The enrolled QEMU process did not start paused")
            process.verify_live(budget)
            _pending_operation(journal, owner, start_intent, BatchOperation.START_PAUSED, budget)
            yield QemuGuestControl(journal, owner, generation, candidate, monitor, namespace, process, receipt, qmp)
