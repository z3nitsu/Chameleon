# SPDX-License-Identifier: GPL-3.0-or-later
"""Provider operations for a managed Ethernet batch with private QMP channels."""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from dataclasses import dataclass
from socket import socket

from .controller import Budget, ContainmentRejected, RecoveryRequired
from .host_link_identity import PinnedNetworkNamespace
from .network_ethernet import EthernetPort
from .qemu_batch_journal import BatchGeneration, BatchIntent, BatchMemberState, BatchOperation, BatchOwner, BatchPhase, QemuBatchJournal
from .qemu_control_binding import QemuGuestControl, _current_member, open_journaled_qemu_control
from .qemu_dns_environment import QemuDnsPortCandidate
from .qemu_guard_retirement import prove_qemu_guard_absent
from .qemu_managed_batch import QemuPausedStartFailure, QemuPausedStartStage, StartedBatchPort, _close_unclaimed_socket
from .qemu_stream_attachment import QemuStreamAttachment


@dataclass(frozen=True, slots=True)
class QemuLaunchedGuest:
    """The anchored candidate and private QMP socket from an owned paused launch."""

    started: StartedBatchPort
    monitor: socket


class _QmpEthernetBatchProvider:
    """Serve managed batch mutations with per-member QMP and pidfd observations."""

    def __init__(
        self, journal: QemuBatchJournal, namespace: PinnedNetworkNamespace,
        launch: Callable[[BatchIntent, Budget], AbstractContextManager[QemuLaunchedGuest]],
        expected_version: tuple[int, int, int], handles: ExitStack, *, native_guard_required: bool,
        defer_native_dispatch: bool,
    ) -> None:
        self._journal = journal
        self._namespace = namespace
        self._launch = launch
        self._version = expected_version
        self._handles = handles
        self._native_guard_required = native_guard_required
        self._defer_native_dispatch = defer_native_dispatch
        self._guests: dict[BatchOwner, tuple[BatchGeneration, QemuGuestControl]] = {}
        self._open = True

    def _require_open(self) -> None:
        if not self._open:
            raise RecoveryRequired("The QEMU batch provider has released its owned handles")

    def _control(self, owner: BatchOwner) -> QemuGuestControl:
        self._require_open()
        entry = self._guests.get(owner)
        if entry is None:
            raise RecoveryRequired("No live QEMU control is held for the original launch owner")
        return entry[1]

    def read_boot_id(self, budget: Budget) -> str:
        self._require_open()
        budget.check()
        self._namespace.recheck()
        return self._namespace.identity.boot_id

    def start_paused(self, intent: BatchIntent, budget: Budget) -> StartedBatchPort:
        self._require_open()
        if type(intent) is not BatchIntent:
            raise RecoveryRequired("QEMU start requires a durable batch intent")
        if intent.operation is not BatchOperation.START_PAUSED or budget.run_id != intent.owner.run_id:
            raise RecoveryRequired("QEMU start requires the original batch launch intent and budget")
        if intent.owner.boot_id != self.read_boot_id(budget):
            raise RecoveryRequired("QEMU start requires the original host boot")
        budget.check()
        if not self._defer_native_dispatch:
            self._journal.claim_start_dispatch(
                intent, native_guard_required=self._native_guard_required,
                native_namespace=self._namespace.identity if self._native_guard_required else None,
            )
        with ExitStack() as guest_handles, ExitStack() as unclaimed:
            guest = guest_handles.enter_context(self._launch(intent, budget))
            if type(guest) is not QemuLaunchedGuest or type(guest.started) is not StartedBatchPort:
                raise ContainmentRejected("The QEMU launcher did not return a controlled paused candidate")
            started = guest.started
            if isinstance(guest.monitor, socket):
                unclaimed.callback(_close_unclaimed_socket, guest.monitor)
            if type(started.candidate) is not QemuDnsPortCandidate or not isinstance(started.candidate.broker, socket):
                raise ContainmentRejected("The QEMU launcher did not return an owned Ethernet broker")
            unclaimed.callback(_close_unclaimed_socket, started.candidate.broker)
            if self._defer_native_dispatch:
                guard = self._journal.native_guard_dispatch(intent.owner)
                if (
                    guard is None or guard.identity is None or guard.argv_sha256 is None
                    or type(started.generation) is not BatchGeneration
                    or started.generation != BatchGeneration(guard.identity.pid, guard.identity.start_ticks, guard.argv_sha256)
                ):
                    raise RecoveryRequired("Native QEMU handoff requires the exact durable guard receipt")
            try:
                control = guest_handles.enter_context(open_journaled_qemu_control(
                    self._journal, start_intent=intent, generation=started.generation, candidate=started.candidate,
                    monitor=guest.monitor, namespace=self._namespace, expected_version=self._version,
                    budget=budget, operator_authorized=True,
                ))
            except Exception as exc:
                if self._defer_native_dispatch:
                    raise QemuPausedStartFailure(QemuPausedStartStage.QMP_ADMISSION) from exc
                raise
            unclaimed.pop_all()
            # Keep per-guest handles for service only after the private monitor is admitted.
            self._handles.push(guest_handles.pop_all())
        self._guests[intent.owner] = started.generation, control
        return started

    def verify_paused(
        self, owner: BatchOwner, generation: BatchGeneration, port: EthernetPort,
        attachment: QemuStreamAttachment, budget: Budget,
    ) -> bool:
        self._require_open()
        entry = self._guests.get(owner)
        return entry is not None and entry[0] == generation and entry[1].verify_paused(port, attachment, budget)

    def resume(self, intent: BatchIntent, budget: Budget) -> bool:
        return self._control(intent.owner).resume(intent, budget)

    def stop_verified(self, intent: BatchIntent, budget: Budget) -> bool:
        self._require_open()
        if type(intent) is not BatchIntent or intent.operation is not BatchOperation.STOP:
            raise RecoveryRequired("QEMU retirement requires the exact durable stop intent")
        if not self._native_guard_required or intent.owner in self._guests:
            return self._control(intent.owner).stop_verified(intent, budget)
        state = _current_member(self._journal, intent.owner, budget)
        if state.pending != intent:
            raise RecoveryRequired("Native QEMU retirement differs from the durable stop intent")
        return self._prove_native_absence(state, budget)

    def _prove_native_absence(self, state: BatchMemberState, budget: Budget) -> bool:
        if self.read_boot_id(budget) != state.owner.boot_id:
            return False
        guard = self._journal.native_guard_dispatch(state.owner)
        if guard is None or guard.identity is None or prove_qemu_guard_absent(guard.identity, budget) is not True:
            return False
        return (
            self.read_boot_id(budget) == state.owner.boot_id
            and _current_member(self._journal, state.owner, budget) == state
            and self._journal.native_guard_dispatch(state.owner) == guard
        )

    def prove_retired(self, state: BatchMemberState, budget: Budget) -> bool:
        self._require_open()
        entry = self._guests.get(state.owner)
        if entry is not None:
            return entry[1].prove_retired(state, budget)
        # A reserved member without a start intent had no authorized dispatch.
        if state.phase is BatchPhase.RESERVED and state.pending is None and state.generation is None:
            return _current_member(self._journal, state.owner, budget) == state
        return (
            self._native_guard_required
            and _current_member(self._journal, state.owner, budget) == state
            and self._prove_native_absence(state, budget)
        )


@contextmanager
def open_qmp_ethernet_batch_provider(
    journal: QemuBatchJournal, *, namespace: PinnedNetworkNamespace,
    launch: Callable[[BatchIntent, Budget], AbstractContextManager[QemuLaunchedGuest]],
    expected_version: tuple[int, int, int], operator_authorized: bool,
    native_guard_required: bool = False, defer_native_dispatch: bool = False,
) -> Iterator[_QmpEthernetBatchProvider]:
    """Hold the trusted launcher's anchors through batch service and cleanup.

    The authorized launcher owns all launch resources until handoff and
    retains its process anchor, boot and resource pins for the scope. It reaps
    its exact children. The journal authorizes one launcher dispatch per
    launch ID. With deferred native dispatch, the trusted direct launcher
    claims at guard spawn and the provider checks the durable receipt before
    opening QMP. The caller holds the exclusive deployment lease.
    """
    if (
        operator_authorized is not True or type(namespace) is not PinnedNetworkNamespace
        or not callable(launch) or type(native_guard_required) is not bool
        or type(defer_native_dispatch) is not bool or (defer_native_dispatch and not native_guard_required)
    ):
        raise ContainmentRejected("QMP batch control requires an authorized private launcher and namespace")
    if (
        type(expected_version) is not tuple or len(expected_version) != 3
        or any(type(part) is not int or not 0 <= part < 2**63 for part in expected_version)
    ):
        raise ContainmentRejected("QMP batch control requires an exact enrolled QEMU version")
    with ExitStack() as handles:
        provider = _QmpEthernetBatchProvider(
            journal, namespace, launch, expected_version, handles, native_guard_required=native_guard_required,
            defer_native_dispatch=defer_native_dispatch,
        )
        try:
            yield provider
        finally:
            provider._open = False
