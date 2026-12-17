# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe and verify an exact native UDP resume cut under the deployment lease."""

from dataclasses import asdict, dataclass, fields
from hashlib import sha256

from chameleon.config import decode_json_object
from chameleon.controller import RecoveryRequired
from chameleon.evidence_manifest import _SHA256, _fields, canonical_json
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.network_environment import MAX_MACHINES
from chameleon.qemu_batch_journal import (
    BatchGeneration, BatchIntent, BatchMember, BatchMemberState, BatchOperation, BatchOwner, BatchPhase,
    NativeGuardDispatch, QemuBatchJournal, common_native_scope, distinct_native_arguments, native_starts_in_order,
)
from chameleon.qemu_guard_identity import QemuGuardIdentity


MAX_RESUME_CUT_BYTES = 256 * 1024
_SCOPE = "native-udp-batch-resume-cut"
_MEMBER_FIELDS = {field.name for field in fields(BatchMember)}
_GENERATION_FIELDS = {field.name for field in fields(BatchGeneration)}
_OWNER_FIELDS = {field.name for field in fields(BatchOwner)}
_GUARD_FIELDS = {field.name for field in fields(QemuGuardIdentity)}
_NAMESPACE_FIELDS = {field.name for field in fields(NetworkNamespaceIdentity)}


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
    namespace: NetworkNamespaceIdentity | None
    enrollment_sha256: str | None
    acknowledged: bool = False

    def __post_init__(self) -> None:
        if (
            type(self.members) is not tuple or not 1 <= len(self.members) <= MAX_MACHINES
            or any(type(entry) is not UdpBatchResumeMember for entry in self.members)
            or type(self.run_id) is not str or type(self.boot_id) is not str
            or type(self.deployment_sha256) is not str or _SHA256.fullmatch(self.deployment_sha256) is None
            or type(self.first_receiver) is not BatchMember
            or (self.namespace is None) != (self.enrollment_sha256 is None)
            or (self.namespace is not None and (
                type(self.namespace) is not NetworkNamespaceIdentity or self.namespace.boot_id != self.boot_id
                or type(self.enrollment_sha256) is not str or _SHA256.fullmatch(self.enrollment_sha256) is None
            ))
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
            or not common_native_scope((entry.guard for entry in self.members), self.namespace)
            or not distinct_native_arguments(entry.generation for entry in self.members)
            or not native_starts_in_order((entry.owner.member, entry.generation) for entry in self.members)
        ):
            raise RecoveryRequired("The UDP resume cut differs from the native batch run, boot or roster")

    def to_dict(self) -> dict[str, object]:
        """Return the exact private report object hashed for this cut."""
        data = asdict(self)
        version = 1 if self.namespace is None else 2
        if version == 1:
            del data["namespace"], data["enrollment_sha256"]
        document = {"schema_version": version, "scope": _SCOPE, **data, "members": list(data["members"])}
        if not self.acknowledged:
            # Keep the original pending-resume encoding.
            del document["acknowledged"]
        return document

    @property
    def sha256(self) -> str:
        """Commit to the ordered native owners and full guard receipts for this cut."""
        return sha256(canonical_json(self.to_dict())).hexdigest()


def _decode_cut_member(value: object) -> UdpBatchResumeMember:
    member = _fields(value, "resume cut member", {"owner", "generation", "guard"})
    owner = _fields(member["owner"], "resume cut owner", _OWNER_FIELDS)
    return UdpBatchResumeMember(
        owner=BatchOwner(**(owner | {"member": BatchMember(**_fields(owner["member"], "batch member", _MEMBER_FIELDS))})),
        generation=BatchGeneration(**_fields(member["generation"], "resume cut generation", _GENERATION_FIELDS)),
        guard=QemuGuardIdentity(**_fields(member["guard"], "resume cut guard", _GUARD_FIELDS)),
    )


def decode_resume_cut(raw: bytes, *, expected_sha256: str) -> UdpBatchResumeCut:
    """Decode canonical_json(report['resume_cut']) with its original digest.

    This verifies the retained observation's integrity and structure. Kernel
    process absence was observed separately during the qualification.
    """
    if (
        type(raw) is not bytes or not 0 < len(raw) <= MAX_RESUME_CUT_BYTES
        or type(expected_sha256) is not str or _SHA256.fullmatch(expected_sha256) is None
    ):
        raise RecoveryRequired("A retained UDP resume cut requires bounded bytes and an exact SHA-256 pin")
    if sha256(raw).hexdigest() != expected_sha256:
        raise RecoveryRequired("The retained UDP resume cut differs from its pinned SHA-256")
    try:
        value = decode_json_object(raw)
        version = value.get("schema_version")
        if type(version) is not int or version not in (1, 2) or value.get("scope") != _SCOPE:
            raise ValueError("Invalid UDP resume cut scope or schema version")
        keys = {"schema_version", "scope", "run_id", "boot_id", "deployment_sha256", "first_receiver", "members"}
        if version == 2:
            keys.update(("namespace", "enrollment_sha256"))
        if "acknowledged" in value:
            keys.add("acknowledged")
            if value["acknowledged"] is not True:
                raise ValueError("Invalid UDP resume cut acknowledgement")
        _fields(value, "UDP resume cut", keys)
        namespace = None
        if version == 2:
            namespace = NetworkNamespaceIdentity(**_fields(value["namespace"], "network namespace", _NAMESPACE_FIELDS))
        members = value["members"]
        if type(members) is not list or not 1 <= len(members) <= MAX_MACHINES:
            raise ValueError("Invalid UDP resume cut roster size")
        cut = UdpBatchResumeCut(
            run_id=value["run_id"], boot_id=value["boot_id"], deployment_sha256=value["deployment_sha256"], namespace=namespace,
            enrollment_sha256=value.get("enrollment_sha256"),
            first_receiver=BatchMember(**_fields(value["first_receiver"], "first receiver", _MEMBER_FIELDS)),
            members=tuple(_decode_cut_member(member) for member in members), acknowledged="acknowledged" in value,
        )
    except (ValueError, RecoveryRequired) as exc:
        raise RecoveryRequired("The retained UDP resume cut has an invalid schema or roster") from exc
    if canonical_json(cut.to_dict()) != raw:
        raise RecoveryRequired("The retained UDP resume cut is not canonical JSON")
    return cut


def observe_resume_cut(
    journal: QemuBatchJournal, *, run_id: str, namespace: NetworkNamespaceIdentity, first_receiver: BatchMember,
    enrollment_sha256: str, acknowledged: bool = False,
) -> UdpBatchResumeCut:
    """Read the pending or acknowledged first-receiver resume under the caller's lease."""
    if type(acknowledged) is not bool:
        raise RecoveryRequired("The UDP resume cut requires an explicit acknowledgement mode")
    if type(first_receiver) is not BatchMember or first_receiver not in journal.members:
        raise RecoveryRequired("The UDP resume cut requires an enrolled first receiver")
    if type(namespace) is not NetworkNamespaceIdentity:
        raise RecoveryRequired("The UDP resume cut requires an enrolled network namespace")
    # The journal validates the enrolled roster and rejects RESUME in a paused-only run.
    try:
        snapshot = journal.native_run_snapshot(run_id)
    except ValueError as exc:
        raise RecoveryRequired("The UDP resume cut requires a valid run ID") from exc
    if snapshot.run.active_run_id != run_id:
        raise RecoveryRequired("The UDP resume cut requires the exact active native batch run")
    members = []
    for state, dispatch in zip(snapshot.run.members, snapshot.dispatches, strict=True):
        owner, generation = state.owner, state.generation
        if owner.boot_id != namespace.boot_id or generation is None:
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
        if dispatch is None or dispatch.identity is None or dispatch.argv_sha256 != generation.argv_sha256:
            raise RecoveryRequired("The UDP resume cut lacks a complete original native guard receipt")
        members.append(UdpBatchResumeMember(owner=owner, generation=generation, guard=dispatch.identity))
    if snapshot.namespace != namespace:
        raise RecoveryRequired("The UDP resume cut requires the original reserved network namespace")
    return UdpBatchResumeCut(
        run_id=run_id, boot_id=namespace.boot_id, namespace=namespace, deployment_sha256=journal.deployment_sha256,
        first_receiver=first_receiver, members=tuple(members), enrollment_sha256=enrollment_sha256, acknowledged=acknowledged,
    )


def verify_retired_resume_cut(
    journal: QemuBatchJournal, cut: UdpBatchResumeCut, *, namespace: NetworkNamespaceIdentity | None = None,
    enrollment_sha256: str | None = None,
) -> None:
    """Check the original run's durable settlement under the caller's deployment lease."""
    if type(cut) is not UdpBatchResumeCut or journal.deployment_sha256 != cut.deployment_sha256:
        raise RecoveryRequired("The recovered UDP batch differs from the original deployment")
    if namespace != cut.namespace or (namespace is not None and type(namespace) is not NetworkNamespaceIdentity):
        raise RecoveryRequired("The recovered UDP batch differs from the enrolled network namespace")
    if enrollment_sha256 != cut.enrollment_sha256 or (enrollment_sha256 is not None and type(enrollment_sha256) is not str):
        raise RecoveryRequired("The recovered UDP batch differs from the original enrollment")
    retained = journal.native_run_snapshot(cut.run_id)
    snapshot = retained.run
    if not snapshot.finished or snapshot.active_run_id is not None:
        raise RecoveryRequired("The recovered UDP batch still has an active run")
    expected = tuple(BatchMemberState(entry.owner, entry.generation, None, BatchPhase.RETIRED) for entry in cut.members)
    if snapshot.members != expected:
        raise RecoveryRequired("The recovered UDP batch differs from the original retired owners and generations")
    if snapshot.paused_only:
        raise RecoveryRequired("A recovered UDP resume cut cannot belong to a paused-only run")
    expected_dispatches = tuple(NativeGuardDispatch(entry.guard, entry.generation.argv_sha256) for entry in cut.members)
    if retained.dispatches != expected_dispatches:
        raise RecoveryRequired("The recovered UDP batch differs from the original native guard receipts")
    # Legacy observations have no independent namespace pin. Check any stored network for scope conflicts.
    if cut.namespace is None:
        if not common_native_scope((entry.guard for entry in cut.members), retained.namespace):
            raise RecoveryRequired("The legacy UDP resume cut conflicts with the recorded network namespace")
    elif retained.namespace != cut.namespace:
        raise RecoveryRequired("The recovered UDP batch differs from the original reserved network namespace")
