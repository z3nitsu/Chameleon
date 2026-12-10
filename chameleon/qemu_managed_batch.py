# SPDX-License-Identifier: GPL-3.0-or-later
"""Journaled start, admission, and retirement for provider-owned QEMU guests."""

from contextlib import AbstractContextManager, ExitStack, nullcontext
from dataclasses import dataclass
from math import inf
from socket import socket
from typing import Protocol, cast

from .controller import Budget, ContainmentRejected, RecoveryRequired
from .host_link_identity import PinnedNetworkNamespace
from .network_attribution import NetworkAttributor, NetworkEnvironmentBindings
from .network_ethernet import EthernetPort
from .qemu_batch_journal import (
    BatchGeneration, BatchIntent, BatchMemberState, BatchOperation, BatchOwner, BatchPhase, QemuBatchJournal,
    _require_uuid,
)
from .qemu_dns_environment import QemuDnsPortCandidate
from .qemu_dns_session import QemuDnsPortEnrollment
from .qemu_ethernet_batch import QemuBatchStartup, serve_paused_qemu_ethernet_batch
from .qemu_ethernet_environment import open_enrolled_qemu_ethernet_environments
from .qemu_ethernet_service import EthernetServiceResult, require_ethernet_service_budget
from .qemu_network_scope import require_qemu_network_scope
from .qemu_stream_attachment import QemuStreamAttachment


@dataclass(frozen=True, slots=True)
class StartedBatchPort:
    """A verified paused start from the provider and its candidate private port."""

    candidate: QemuDnsPortCandidate
    generation: BatchGeneration


class QemuEthernetBatchProvider(Protocol):
    """Operations confined to one exact member under the held deployment lease."""

    def read_boot_id(self, budget: Budget) -> str:
        """Observe the boot hosting the enrolled provider resources."""
        ...

    def start_paused(self, intent: BatchIntent, budget: Budget) -> StartedBatchPort:
        """Start the enrolled guest paused under the durable launch ID.

        Check the intent's host boot and domain before launch. Verify the
        returned generation and keep its proc anchor and provider handles
        live. Transfer the candidate broker to the caller.
        """
        ...

    def verify_paused(
        self, owner: BatchOwner, generation: BatchGeneration, port: EthernetPort,
        attachment: QemuStreamAttachment, budget: Budget,
    ) -> bool:
        """Independently verify paused state and containment for this exact port."""
        ...

    def resume(self, intent: BatchIntent, budget: Budget) -> bool:
        """Apply resume to the exact current generation and report acknowledgement."""
        ...

    def stop_verified(self, intent: BatchIntent, budget: Budget) -> bool:
        """Stop this generation or confirm its natural exit, then verify retirement."""
        ...

    def prove_retired(self, state: BatchMemberState, budget: Budget) -> bool:
        """Prove the owned launch retired and any outstanding effect cannot arrive.

        Challenge durable launch ownership across restarts. A bare idle report
        is insufficient when an earlier request could still execute.
        """
        ...


class _ManagedPausedControl:
    def __init__(
        self, journal: QemuBatchJournal, provider: QemuEthernetBatchProvider,
        ports: dict[EthernetPort, tuple[BatchOwner, BatchGeneration]],
    ) -> None:
        self._journal, self._provider, self._ports = journal, provider, ports

    def verify_paused(self, port: EthernetPort, attachment: QemuStreamAttachment, budget: Budget) -> bool:
        owner, generation = self._ports[port]
        return (
            (attachment.pid, attachment.start_ticks, attachment.argv_sha256)
            == (generation.pid, generation.start_ticks, generation.argv_sha256)
            and self._provider.verify_paused(owner, generation, port, attachment, budget) is True
        )

    def resume_journaled(self, port: EthernetPort, attachment: QemuStreamAttachment, budget: Budget) -> bool:
        owner, generation = self._ports[port]
        intent = self._journal.begin(owner, BatchOperation.RESUME)
        if intent.generation != generation or self._provider.resume(intent, budget) is not True:
            return False
        self._journal.acknowledge(intent)
        return True


def _close_unclaimed_socket(channel: socket) -> None:
    if channel.fileno() != -1:
        channel.close()


class ManagedQemuEthernetBatch:
    """Compose the private broker with durable provider claims and cleanup.

    The caller holds the exclusive deployment lease and has verified the
    baseline and collection prerequisites. Serve retires its broker channels
    on exit. Clean up a reserved run under a fresh budget even if serve raises.
    After a crash, reopen its existing journal under the same lease.
    """

    def __init__(
        self, journal: QemuBatchJournal, provider: QemuEthernetBatchProvider,
        environments: tuple[NetworkEnvironmentBindings, ...], *, recovery_only: bool = False,
    ) -> None:
        if type(recovery_only) is not bool:
            raise ValueError("Managed Ethernet requires an explicit recovery mode")
        NetworkAttributor(environments)
        attachments = {}
        for environment in environments:
            require_qemu_network_scope(environment.plan, scope="complete", peer_routing=True)
            machines = cast(list[object], environment.plan.settings()["machines"])
            if len(machines) != len(environment.attachments):
                raise ContainmentRejected("A managed Ethernet batch requires a private port for every guest")
            attachments.update({
                (environment.instance_id, attachment.machine_id): attachment
                for attachment in environment.attachments
            })
        if attachments.keys() != {(member.instance_id, member.machine_id) for member in journal.members}:
            raise ContainmentRejected("Managed Ethernet environments do not match the durable guest roster")
        self._journal, self._provider = journal, provider
        self._environments, self._attachments = environments, attachments
        self._recovery_only = recovery_only

    def _prepare_launch(self, namespace: PinnedNetworkNamespace, budget: Budget) -> AbstractContextManager[None]:
        """Open provider-specific launch prerequisites before reserving a run."""
        return nullcontext()

    def serve(
        self, namespace: PinnedNetworkNamespace, *, budget: Budget, max_ports: int, max_frames_per_port: int,
        operator_authorized: bool, startup: QemuBatchStartup | None = None,
    ) -> tuple[EthernetServiceResult, ...]:
        """Start a fresh batch paused, admit its entire roster, then run the broker."""
        if operator_authorized is not True or type(namespace) is not PinnedNetworkNamespace:
            raise ContainmentRejected("Managed Ethernet launch requires an authorized pinned network namespace")
        if self._recovery_only:
            raise RecoveryRequired("Open the enrolled native state for a new run after recovery")
        startup_ports: dict[tuple[str, str], EthernetPort] = {}
        if startup is not None:
            if type(startup) is not QemuBatchStartup:
                raise ContainmentRejected("Ethernet startup requires a typed startup plan")
            startup_ports = {(port.instance_id, port.attachment.machine_id): port for port in startup.order}
            if (
                len(startup_ports) != len(startup.order)
                or {role: port.attachment for role, port in startup_ports.items()} != self._attachments
            ):
                raise ContainmentRejected("Ethernet startup order differs from the enrolled attachments")
        require_ethernet_service_budget(
            budget, port_count=len(self._attachments), max_ports=max_ports, max_frames_per_port=max_frames_per_port,
        )
        budget.check()
        if self._journal.active_run_id() is not None:
            raise RecoveryRequired("Retire the existing QEMU Ethernet batch before launching another")
        namespace.recheck()
        boot_id = self._provider.read_boot_id(budget)
        if boot_id != namespace.identity.boot_id:
            raise ContainmentRejected("QEMU provider and private network namespace have different host boots")
        candidates = {}
        ports = {}
        with self._prepare_launch(namespace, budget), ExitStack() as brokers:
            budget.check()
            owners = self._journal.reserve(budget.run_id, boot_id)
            for owner in owners:
                budget.check()
                namespace.recheck()
                intent = self._journal.begin(owner, BatchOperation.START_PAUSED)
                try:
                    started = self._provider.start_paused(intent, budget)
                    if type(started) is not StartedBatchPort or type(started.candidate) is not QemuDnsPortCandidate:
                        raise ContainmentRejected("QEMU start returned a different private-port candidate")
                    candidate = started.candidate
                    if not isinstance(candidate.broker, socket):
                        raise ContainmentRejected("QEMU start did not return an owned broker socket")
                    brokers.callback(_close_unclaimed_socket, candidate.broker)
                    self._record_start(intent, started, candidates, ports)
                except RecoveryRequired:
                    raise
                except Exception as exc:
                    raise RecoveryRequired("An enrolled QEMU guest has an unacknowledged paused start") from exc
                if startup is not None:
                    role = owner.member.instance_id, owner.member.machine_id
                    if startup_ports[role] != candidate.enrollment.port:
                        raise ContainmentRejected("Ethernet startup port differs from the acknowledged paused guest")
            groups = tuple(
                (environment, tuple(candidates[environment.instance_id, entry.machine_id] for entry in environment.attachments))
                for environment in self._environments
            )
            control = _ManagedPausedControl(self._journal, self._provider, ports)
            with open_enrolled_qemu_ethernet_environments(
                groups, namespace=namespace, budget=budget, operator_authorized=True,
            ) as runtimes:
                return serve_paused_qemu_ethernet_batch(
                    runtimes, control=control, budget=budget, max_ports=max_ports, max_frames_per_port=max_frames_per_port,
                    startup=startup,
                )

    def _record_start(
        self, intent: BatchIntent, started: StartedBatchPort,
        candidates: dict[tuple[str, str], QemuDnsPortCandidate],
        ports: dict[EthernetPort, tuple[BatchOwner, BatchGeneration]],
    ) -> None:
        candidate, generation = started.candidate, started.generation
        member = intent.owner.member
        role = member.instance_id, member.machine_id
        enrollment = candidate.enrollment
        if (
            type(enrollment) is not QemuDnsPortEnrollment or enrollment.domain_uuid != member.domain_uuid
            or (enrollment.port.instance_id, enrollment.port.attachment) != (member.instance_id, self._attachments[role])
            or type(generation) is not BatchGeneration or (candidate.pid, candidate.start_ticks) != (generation.pid, generation.start_ticks)
        ):
            raise ContainmentRejected("QEMU paused start differs from the enrolled member or process generation")
        self._journal.acknowledge(intent, generation=generation)
        candidates[role] = candidate
        ports[enrollment.port] = intent.owner, generation

    def stop(self, *, budget: Budget) -> None:
        """Retire independently pinned guests and keep unresolved claims active."""
        if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf:
            raise ValueError("QEMU Ethernet cleanup requires a finite budget")
        budget.check()
        active = self._journal.active_run_id()
        if active is None:
            if any(state.phase is not BatchPhase.RETIRED for state in self._journal.states(budget.run_id)):
                raise RecoveryRequired("QEMU Ethernet cleanup requires the original enrolled run")
            return
        if active != budget.run_id:
            raise RecoveryRequired("Recovery requires the original QEMU Ethernet batch run ID")
        boot_id = self._provider.read_boot_id(budget)
        _require_uuid(boot_id, "current host boot ID")
        failures = []
        for state in reversed(self._journal.states(active)):
            if state.phase is BatchPhase.RETIRED:
                continue
            try:
                budget.check()
                if state.pending is None and state.generation is not None and state.owner.boot_id == boot_id:
                    intent = self._journal.begin(state.owner, BatchOperation.STOP)
                    if self._provider.stop_verified(intent, budget) is not True:
                        raise RecoveryRequired("An enrolled QEMU guest did not confirm retirement")
                    self._journal.acknowledge(intent)
                elif self._provider.prove_retired(state, budget) is True:
                    self._journal.mark_retired(state)
                else:
                    raise RecoveryRequired("An enrolled QEMU guest remains unresolved")
            except Exception as exc:
                failures.append(exc)
        if failures:
            raise RecoveryRequired("QEMU Ethernet batch cleanup remains unresolved") from failures[0]
        self._journal.finish(active)
