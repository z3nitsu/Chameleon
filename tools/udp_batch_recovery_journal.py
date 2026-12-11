# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe and verify an exact native UDP resume cut under the deployment lease."""

from dataclasses import asdict, dataclass
from hashlib import sha256

from chameleon.controller import RecoveryRequired
from chameleon.evidence_manifest import _SHA256, canonical_json
from chameleon.network_environment import MAX_MACHINES
from chameleon.qemu_batch_journal import (
    BatchGeneration, BatchIntent, BatchMember, BatchMemberState, BatchOperation, BatchOwner, BatchPhase, QemuBatchJournal,
)
from chameleon.qemu_guard_identity import QemuGuardIdentity


@dataclass(frozen=True, slots=True, kw_only=True)
class UdpBatchResumeMember:
    owner: BatchOwner
    generation: BatchGeneration
    guard: QemuGuardIdentity

    def __post_init__(self) -> None:
        if (
            type(self.owner) is not BatchOwner or type(self.generation) is not BatchGeneration
            or type(self.guard) is not QemuGuardIdentity
            or (self.guard.boot_id, self.guard.pid, self.guard.start_ticks)
            != (self.owner.boot_id, self.generation.pid, self.generation.start_ticks)
        ):
            raise RecoveryRequired("The UDP resume cut requires the original native guard and generation")


@dataclass(frozen=True, slots=True, kw_only=True)
class UdpBatchResumeCut:
    run_id: str
    boot_id: str
    deployment_sha256: str
    first_receiver: BatchMember
    members: tuple[UdpBatchResumeMember, ...]
    acknowledged: bool = False

    def __post_init__(self) -> None:
        if (
            type(self.members) is not tuple or not 1 <= len(self.members) <= MAX_MACHINES
            or any(type(entry) is not UdpBatchResumeMember for entry in self.members)
            or type(self.run_id) is not str or type(self.boot_id) is not str
            or type(self.deployment_sha256) is not str or _SHA256.fullmatch(self.deployment_sha256) is None
            or type(self.first_receiver) is not BatchMember
            or type(self.acknowledged) is not bool
        ):
            raise RecoveryRequired("The UDP resume cut requires a bounded enrolled batch")
        roster = tuple(entry.owner.member for entry in self.members)
        if (
            any((entry.owner.run_id, entry.owner.boot_id) != (self.run_id, self.boot_id) for entry in self.members)
            or roster != tuple(sorted(set(roster))) or self.first_receiver not in roster
            or len({member.domain_uuid for member in roster}) != len(roster)
            or len({entry.owner.launch_id for entry in self.members}) != len(roster)
            or len({entry.generation.pid for entry in self.members}) != len(roster)
        ):
            raise RecoveryRequired("The UDP resume cut differs from the native batch run, boot or roster")

    @property
    def sha256(self) -> str:
        """Commit to the ordered native owners and full guard receipts for this cut."""
        document = {"schema_version": 1, "scope": "native-udp-batch-resume-cut", **asdict(self)}
        if not self.acknowledged:
            # Keep the original pending-resume encoding.
            del document["acknowledged"]
        return sha256(canonical_json(document)).hexdigest()


def observe_resume_cut(
    journal: QemuBatchJournal, *, run_id: str, boot_id: str, first_receiver: BatchMember,
    acknowledged: bool = False,
) -> UdpBatchResumeCut:
    """Read the pending or acknowledged first-receiver resume under the caller's lease."""
    if type(acknowledged) is not bool:
        raise RecoveryRequired("The UDP resume cut requires an explicit acknowledgement mode")
    if type(first_receiver) is not BatchMember or first_receiver not in journal.members:
        raise RecoveryRequired("The UDP resume cut requires an enrolled first receiver")
    if type(run_id) is not str or journal.active_run_id() != run_id:
        raise RecoveryRequired("The UDP resume cut requires the exact active native batch run")
    # The journal validates the enrolled roster and rejects RESUME in a paused-only run.
    states = journal.states(run_id)
    members = []
    for state in states:
        owner, generation = state.owner, state.generation
        if owner.boot_id != boot_id or generation is None:
            raise RecoveryRequired("The UDP resume cut requires every original generation on the same boot")
        receiver = owner.member == first_receiver
        phase = BatchPhase.RUNNING if receiver and acknowledged else BatchPhase.PAUSED
        if state.phase is not phase:
            raise RecoveryRequired("The UDP resume cut requires the expected first receiver phase and every sibling recorded paused")
        expected = BatchIntent(owner, BatchOperation.RESUME, generation) if receiver and not acknowledged else None
        if state.pending != expected:
            if acknowledged:
                raise RecoveryRequired("The acknowledged UDP resume cut requires all members settled with no pending mutation")
            raise RecoveryRequired("The UDP resume cut requires only the first receiver to have a pending RESUME")
        dispatch = journal.native_guard_dispatch(owner)
        if dispatch is None or dispatch.identity is None or dispatch.argv_sha256 != generation.argv_sha256:
            raise RecoveryRequired("The UDP resume cut lacks a complete original native guard receipt")
        members.append(UdpBatchResumeMember(owner=owner, generation=generation, guard=dispatch.identity))
    return UdpBatchResumeCut(
        run_id=run_id, boot_id=boot_id, deployment_sha256=journal.deployment_sha256,
        first_receiver=first_receiver, members=tuple(members), acknowledged=acknowledged,
    )


def verify_retired_resume_cut(journal: QemuBatchJournal, cut: UdpBatchResumeCut) -> None:
    """Check the original run's durable settlement under the caller's deployment lease."""
    if type(cut) is not UdpBatchResumeCut or journal.deployment_sha256 != cut.deployment_sha256:
        raise RecoveryRequired("The recovered UDP batch differs from the original deployment")
    if journal.active_run_id() is not None:
        raise RecoveryRequired("The recovered UDP batch still has an active run")
    expected = tuple(BatchMemberState(entry.owner, entry.generation, None, BatchPhase.RETIRED) for entry in cut.members)
    if journal.states(cut.run_id) != expected:
        raise RecoveryRequired("The recovered UDP batch differs from the original retired owners and generations")
    # The public lookup requires a finished original run. This run was never a paused-only qualification.
    if journal.paused_report(cut.run_id) is not None:
        raise RecoveryRequired("A recovered UDP resume cut cannot have a paused qualification report")
