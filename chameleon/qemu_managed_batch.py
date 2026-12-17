# SPDX-License-Identifier: GPL-3.0-or-later
"""Journaled start, admission, and retirement for provider-owned QEMU guests."""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
from enum import StrEnum
from math import inf
from socket import socket
from time import monotonic
from typing import Protocol, cast

from .controller import Budget, ContainmentRejected, RecoveryRequired
from .host_link_identity import PinnedNetworkNamespace
from .link_topology import NetworkNamespaceIdentity
from .network_attribution import NetworkAttributor, NetworkEnvironmentBindings
from .network_ethernet import EthernetPort
from .paused_report import _SHA256, encode_paused_report
from .qemu_batch_journal import (
    NATIVE_PAUSED_REPORT_SCOPE, BatchGeneration, BatchIntent, BatchMemberState, BatchOperation,
    BatchOwner, BatchPhase, QemuBatchJournal,
    _require_uuid,
)
from .qemu_dns_environment import QemuDnsPortCandidate
from .qemu_dns_session import QemuDnsPortEnrollment
from .qemu_ethernet_batch import QemuBatchStartup, serve_paused_qemu_ethernet_batch, verify_paused_qemu_ethernet_batch
from .qemu_ethernet_environment import _QemuEthernetEnvironment, open_enrolled_qemu_ethernet_environments
from .qemu_ethernet_service import EthernetServiceResult, require_ethernet_service_budget
from .qemu_network_scope import QemuNetworkScope, require_qemu_network_scope
from .qemu_stream_attachment import QemuStreamAttachment
from .worlds import MAX_TIMEOUT_SECONDS


class QemuPausedStartStage(StrEnum):
    """Bounded diagnostic labels for a failed native paused start."""

    LAUNCH_PREPARATION = "launch-preparation"
    GUARD_STARTUP = "guard-startup"
    QEMU_STARTUP = "qemu-startup"
    QMP_ADMISSION = "qmp-admission"


class QemuPausedStartFailure(RecoveryRequired):
    """Report where startup stopped without interpreting the recovery state."""

    def __init__(self, stage: QemuPausedStartStage) -> None:
        super().__init__("An enrolled QEMU guest has an unacknowledged paused start")
        self.stage = stage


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


class _ManagedResumeControl(_ManagedPausedControl):
    def __init__(
        self, journal: QemuBatchJournal, provider: QemuEthernetBatchProvider,
        ports: dict[EthernetPort, tuple[BatchOwner, BatchGeneration]], *,
        native_namespace: NetworkNamespaceIdentity | None,
    ) -> None:
        super().__init__(journal, provider, ports)
        self._native_namespace = native_namespace

    def resume_journaled(self, port: EthernetPort, attachment: QemuStreamAttachment, budget: Budget) -> bool:
        owner, generation = self._ports[port]
        intent = self._journal.begin(owner, BatchOperation.RESUME, native_namespace=self._native_namespace)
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
        native_guard_required: bool = False,
    ) -> None:
        if type(recovery_only) is not bool or type(native_guard_required) is not bool:
            raise ValueError("Managed Ethernet requires explicit recovery and native guard modes")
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
        self._native_guard_required = native_guard_required

    def _prepare_launch(self, namespace: PinnedNetworkNamespace, budget: Budget) -> AbstractContextManager[None]:
        """Open provider-specific launch prerequisites before reserving a run."""
        return nullcontext()

    def _require_launch_scope(self, namespace: PinnedNetworkNamespace, operator_authorized: bool) -> None:
        if operator_authorized is not True or type(namespace) is not PinnedNetworkNamespace:
            raise ContainmentRejected("Managed Ethernet launch requires an authorized pinned network namespace")
        if self._recovery_only:
            raise RecoveryRequired("Open the enrolled native state for a new run after recovery")

    def serve(
        self, namespace: PinnedNetworkNamespace, *, budget: Budget, max_ports: int, max_frames_per_port: int,
        operator_authorized: bool, startup: QemuBatchStartup | None = None, scope: QemuNetworkScope = "complete",
    ) -> tuple[EthernetServiceResult, ...]:
        """Start a fresh batch paused, admit its entire roster, then run the broker."""
        self._require_launch_scope(namespace, operator_authorized)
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
        with self._admit_paused(namespace, budget, scope=scope, startup_ports=startup_ports) as (runtimes, ports):
            control = _ManagedResumeControl(
                self._journal, self._provider, ports,
                native_namespace=namespace.identity if self._native_guard_required else None,
            )
            return serve_paused_qemu_ethernet_batch(
                runtimes, control=control, budget=budget,
                max_ports=max_ports, max_frames_per_port=max_frames_per_port, startup=startup,
            )

    def qualify_paused(
        self, namespace: PinnedNetworkNamespace, *, budget: Budget, cleanup_seconds: float, operator_authorized: bool,
        scope: QemuNetworkScope = "complete", enrollment_sha256: str | None = None,
    ) -> tuple[dict[str, object], str]:
        """Verify the paused roster and retain its report after verified retirement."""
        self._require_launch_scope(namespace, operator_authorized)
        if enrollment_sha256 is None:
            if self._native_guard_required:
                raise ContainmentRejected("Native paused qualification requires an exact enrollment digest")
        elif type(enrollment_sha256) is not str or _SHA256.fullmatch(enrollment_sha256) is None:
            raise ContainmentRejected("Paused qualification requires a canonical enrollment SHA-256")
        if type(cleanup_seconds) not in (int, float) or not 0 < cleanup_seconds <= MAX_TIMEOUT_SECONDS:
            raise ValueError("Paused Ethernet qualification requires a bounded cleanup timeout")
        require_ethernet_service_budget(
            budget, port_count=len(self._attachments), max_ports=len(self._attachments), max_frames_per_port=1,
        )

        encoded: tuple[bytes, str] | None = None

        def retire(observed: bool) -> None:
            self._retire(
                budget=Budget(budget.run_id, monotonic() + cleanup_seconds), paused_report=encoded if observed else None,
            )

        with self._admit_paused(
            namespace, budget, scope=scope, retire=retire, enrollment_sha256=enrollment_sha256,
        ) as (runtimes, ports):
            control = _ManagedPausedControl(self._journal, self._provider, ports)
            observed_ports = verify_paused_qemu_ethernet_batch(runtimes, verify_paused=control.verify_paused, budget=budget)
            if set(observed_ports) != ports.keys():
                raise ContainmentRejected("The paused Ethernet observation differs from the exact journaled roster")
            report: dict[str, object] = {
                "version": 1 if enrollment_sha256 is None else 2,
                "scope": NATIVE_PAUSED_REPORT_SCOPE, "run_id": budget.run_id,
                "deployment_sha256": self._journal.deployment_sha256,
                "instances": [
                    {
                        "instance_id": environment.instance_id,
                        "environment_sha256": environment.plan.sha256,
                        "machine_ids": sorted(attachment.machine_id for attachment in environment.attachments),
                    }
                    for environment in sorted(self._environments, key=lambda value: value.instance_id)
                ],
            }
            if enrollment_sha256 is not None:
                report["enrollment_sha256"] = enrollment_sha256
            encoded = encode_paused_report(report)
        return report, encoded[1]

    @contextmanager
    def _admit_paused(
        self, namespace: PinnedNetworkNamespace, budget: Budget, *, scope: QemuNetworkScope,
        startup_ports: dict[tuple[str, str], EthernetPort] | None = None, retire: Callable[[bool], None] | None = None,
        enrollment_sha256: str | None = None,
    ) -> Iterator[tuple[tuple[_QemuEthernetEnvironment, ...], dict[EthernetPort, tuple[BatchOwner, BatchGeneration]]]]:
        budget.check()
        if self._journal.active_run_id() is not None:
            raise RecoveryRequired("Retire the existing QEMU Ethernet batch before launching another")
        for environment in self._environments:
            budget.check()
            require_qemu_network_scope(environment.plan, scope=scope, peer_routing=True)
        namespace.recheck()
        boot_id = self._provider.read_boot_id(budget)
        if boot_id != namespace.identity.boot_id:
            raise ContainmentRejected("QEMU provider and private network namespace have different host boots")
        candidates = {}
        ports = {}
        with self._prepare_launch(namespace, budget), ExitStack() as brokers:
            budget.check()
            owners = self._journal.reserve(
                budget.run_id, boot_id, paused_only=retire is not None, native_guard_required=self._native_guard_required,
                enrollment_sha256=enrollment_sha256,
                native_namespace=namespace.identity if self._native_guard_required else None,
            )
            complete = False
            try:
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
                    if startup_ports:
                        role = owner.member.instance_id, owner.member.machine_id
                        if startup_ports[role] != candidate.enrollment.port:
                            raise ContainmentRejected("Ethernet startup port differs from the acknowledged paused guest")
                if self._native_guard_required:
                    self._journal.require_native_admission(
                        budget.run_id, tuple(ports.values()), native_namespace=namespace.identity,
                    )
                groups = tuple(
                    (environment, tuple(candidates[environment.instance_id, entry.machine_id] for entry in environment.attachments))
                    for environment in self._environments
                )
                # Verified retirement still inspects each original Ethernet attachment.
                runtimes = brokers.enter_context(open_enrolled_qemu_ethernet_environments(
                    groups, namespace=namespace, budget=budget, operator_authorized=True, scope=scope,
                ))
                yield runtimes, ports
                if retire is not None:
                    budget.check()
                complete = True
            finally:
                if retire is not None:
                    retire(complete)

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
        self._retire(budget=budget)

    def _verify_finished_run(self, budget: Budget) -> None:
        self._journal.require_finished_run(budget.run_id)

    def _verify_retired_environment(self, budget: Budget) -> NetworkNamespaceIdentity | None:
        """Check provider-specific containment after all guest retirement is acknowledged."""
        return None

    def _retire(self, *, budget: Budget, paused_report: tuple[bytes, str] | None = None) -> None:
        if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf:
            raise ValueError("QEMU Ethernet cleanup requires a finite budget")
        budget.check()
        active = self._journal.active_run_id()
        if active is None:
            if paused_report is not None:
                raise RecoveryRequired("QEMU Ethernet cleanup requires the original enrolled run")
            self._verify_finished_run(budget)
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
                elif (
                    self._native_guard_required and state.owner.boot_id == boot_id
                    and state.pending is not None and state.pending.operation is BatchOperation.START_PAUSED
                    and self._journal.retire_undispatched_native_start(state.pending)
                ):
                    continue
                elif self._provider.prove_retired(state, budget) is True:
                    self._journal.mark_retired(state)
                else:
                    raise RecoveryRequired("An enrolled QEMU guest remains unresolved")
            except Exception as exc:
                failures.append(exc)
        if failures:
            raise RecoveryRequired("QEMU Ethernet batch cleanup remains unresolved") from failures[0]
        namespace = self._verify_retired_environment(budget)
        self._journal.finish(active, paused_report=paused_report, native_namespace=namespace)
