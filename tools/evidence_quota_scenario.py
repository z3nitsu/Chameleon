# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise real managed publication with a scripted Blackout VM lifecycle.

The caller owns the two private directories and is responsible for attesting
independent filesystem capacity. This module neither provisions storage nor
starts a guest. All fixture observations are explicitly synthetic.
"""

from __future__ import annotations

import errno
import os
import stat
from base64 import b64encode
from collections.abc import Callable
from contextlib import AbstractContextManager, ExitStack
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path
from typing import Literal

from chameleon.console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from chameleon.controller import (
    STORAGE_CAPACITY_EXHAUSTED, Budget, CleanupStatus, ContainmentReceipt, Controller,
    EvidenceStatus, Outcome, Phase, RunRecord, RunSpec,
)
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import canonical_json, experiment_id
from chameleon.evidence_storage import EvidenceStorageBinding, EvidenceStoragePolicy, _CLAIM_DIRECTORY
from chameleon.events import RawReference
from chameleon.managed_evidence import PUBLICATION_DIRECTORY
from chameleon.smoke_evidence import FIXTURE_SHA256, SmokeEvidenceStore, _bounded_file
from chameleon.worlds import WorldPlan, load_world


_LAB_ID = "scripted-quota-blackout"
_DEPLOYMENT = sha256(b"Chameleon scripted Blackout storage qualification v1").hexdigest()
_BASELINE = sha256(b"Chameleon scripted blank storage qualification baseline v1").hexdigest()
_VM_UUID = "136b7198-971c-4918-a044-249e3bacc618"
_WORLD = Path(__file__).resolve().parents[1] / "examples" / "blackout.v1.json"
_JOURNAL = "controller.sqlite3"
_SPOOL = ".blackout-smoke"
_MAX_SCRIPTED_BYTES = 32 * 1024
_MAX_IDENTITY = 2**64 - 1


class QuotaScenarioError(ValueError):
    """The scripted qualification did not establish its expected state."""


def _digest(value: object) -> str:
    if type(value) is not str or len(value) != 64 or any(char not in "0123456789abcdef" for char in value):
        raise QuotaScenarioError("Invalid quota scenario SHA-256")
    return value


def _decode_identity(value: object) -> LogIdentity:
    if type(value) is not dict or value.keys() != {"device", "inode"} or any(
        type(number) is not int or not 0 < number <= _MAX_IDENTITY for number in value.values()
    ):
        raise QuotaScenarioError("Invalid quota scenario directory identity")
    return LogIdentity(value["device"], value["inode"])


@dataclass(frozen=True, slots=True, kw_only=True)
class QuotaInterruptionReceipt:
    """Bounded evidence references for a separate existing-state recovery process."""

    state_identity: LogIdentity
    evidence_identity: LogIdentity
    baseline_run_id: str
    pending_run_id: str
    baseline_manifest_sha256: str
    baseline_console_sha256: str
    pending_capture_sha256: str
    publication_errno: int

    def to_dict(self) -> dict[str, object]:
        return {"schema_version": 1, **asdict(self)}

    @classmethod
    def from_mapping(cls, value: object) -> QuotaInterruptionReceipt:
        fields = {
            "schema_version", "state_identity", "evidence_identity", "baseline_run_id", "pending_run_id",
            "baseline_manifest_sha256", "baseline_console_sha256", "pending_capture_sha256", "publication_errno",
        }
        if type(value) is not dict or value.keys() != fields or type(value["schema_version"]) is not int or value["schema_version"] != 1:
            raise QuotaScenarioError("Invalid quota scenario receipt schema")
        baseline = experiment_id(value["baseline_run_id"])
        pending = experiment_id(value["pending_run_id"])
        if baseline == pending:
            raise QuotaScenarioError("Quota scenario receipt requires two distinct runs")
        if type(value["publication_errno"]) is not int or value["publication_errno"] != errno.ENOSPC:
            raise QuotaScenarioError("Quota scenario receipt requires the observed ENOSPC publisher failure")
        return cls(
            state_identity=_decode_identity(value["state_identity"]), evidence_identity=_decode_identity(value["evidence_identity"]),
            baseline_run_id=baseline, pending_run_id=pending,
            baseline_manifest_sha256=_digest(value["baseline_manifest_sha256"]),
            baseline_console_sha256=_digest(value["baseline_console_sha256"]),
            pending_capture_sha256=_digest(value["pending_capture_sha256"]),
            publication_errno=value["publication_errno"],
        )


def _private_directory(path: Path) -> LogIdentity:
    if not isinstance(path, Path) or not path.is_absolute() or path.resolve(strict=True) != path:
        raise QuotaScenarioError("Quota scenario requires an existing canonical directory")
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or (
        os.name == "posix" and (stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid())
    ):
        raise QuotaScenarioError("Quota scenario requires private operator-owned directories")
    return LogIdentity(info.st_dev, info.st_ino)


def _roots(state: Path, evidence: Path) -> tuple[LogIdentity, LogIdentity]:
    identities = _private_directory(state), _private_directory(evidence)
    if state.is_relative_to(evidence) or evidence.is_relative_to(state) or identities[0] == identities[1]:
        raise QuotaScenarioError("Quota scenario state and evidence directories must be disjoint")
    return identities


def _require_empty(path: Path) -> None:
    with os.scandir(path) as entries:
        if next(entries, None) is not None:
            raise QuotaScenarioError("Starting a quota scenario requires empty state and evidence directories")


def _open_journal(state: Path, expected: LogIdentity) -> Path:
    if _private_directory(state) != expected:
        raise QuotaScenarioError("Quota scenario state identity changed")
    for name in (_JOURNAL, f"{_JOURNAL}.lease"):
        for suffix in ("", "-journal", "-wal", "-shm"):
            try:
                info = (state / (name + suffix)).lstat()
            except FileNotFoundError:
                if not suffix and name == _JOURNAL:
                    raise QuotaScenarioError("Quota scenario recovery requires the original controller journal") from None
                continue
            if (
                not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_dev != expected.device
                or (os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o022))
            ):
                raise QuotaScenarioError("Quota scenario journal or sidecar is outside its private state")
    return state / _JOURNAL


def _console() -> ConsoleCaptureResult:
    fixture_path = '"/tmp/chameleon-blackout-abcd1234/activity.txt"'
    annotation = f"<{fixture_path[1:-1]}>"
    execution = 'execve("/usr/bin/python3.14", ["/usr/bin/python3.14", "-I", "-S", "-B", "/fixture/blackout_smoke.py"'
    trace = (
        (10, f"{execution}], NULL) = 0"),
        (10, f"openat(AT_FDCWD, {fixture_path}, O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0666) = 3{annotation}"),
        (10, f'write(3{annotation}, "created\\n", 8) = 8'),
        (10, f'write(3{annotation}, "updated\\n", 8) = 8'),
        (10, "vfork( <unfinished ...>"),
        (11, f'{execution}, "--child"], NULL) = 0'),
        (10, "<... vfork resumed>) = 11"),
        (11, "+++ exited with 0 +++"),
        (10, f"unlink({fixture_path}) = 0"),
        (10, "+++ exited with 0 +++"),
    )
    receipts = (
        ("file_created", {"name": "activity.txt"}), ("file_modified", {"name": "activity.txt"}),
        ("child_completed", {}), ("child_exited", {"exit_code": 0}), ("file_deleted", {"name": "activity.txt"}),
        ("parent_completed", {"exit_code": 0}),
    )
    stdout = b"".join(canonical_json({
        "schema_version": 1, "source": "fixture", "fixture_id": "blackout-smoke", "event": event, **details,
    }) + b"\n" for event, details in receipts)
    raw_trace = b"".join(f"{pid:<5} 1796742000.{index:06} {body}\n".encode("ascii")
                         for index, (pid, body) in enumerate(trace))
    wait = canonical_json({
        "schema_version": 1, "wrapper": "strace", "outcome": "exited", "returncode": 0,
        "stderr_base64": "", "stderr_omission": None,
    })
    prefix = b"CHAMELEON_BLACKOUT_SMOKE_V1 "
    frames = b"".join(prefix + name + b" " + sha256(raw).hexdigest().encode("ascii") + b" " + b64encode(raw) + b"\n"
                      for name, raw in ((b"STDOUT", stdout), (b"TRACE", raw_trace), (b"WAIT", wait)))
    data = b"Scripted fixture evidence for storage qualification only.\n" + prefix + b"BEGIN\n" + frames + prefix + b"END\n"
    return ConsoleCaptureResult(data, CaptureEnd.EOF, len(data), LogIdentity(1, 1))


class _ScriptedBackend:
    def __init__(self, world: WorldPlan, store: SmokeEvidenceStore, *, recovery: bool = False) -> None:
        self.world = world
        self.store = store
        self.spec = RunSpec("blackout-smoke", FIXTURE_SHA256, world.sha256, world.timeout_seconds)
        self.recovery = recovery
        self.calls: list[Phase] = []

    def _step(self, phase: Phase, budget: Budget, spec: RunSpec | None = None) -> None:
        self.calls.append(phase)
        if self.recovery or (spec is not None and spec != self.spec):
            raise QuotaScenarioError("Unexpected lifecycle call in the scripted storage qualification")
        budget.check()

    def validate(self, spec: RunSpec, budget: Budget) -> None:
        self._step(Phase.VALIDATE, budget, spec)

    def verify_idle(self, budget: Budget) -> bool:
        self._step(Phase.VERIFY_IDLE, budget)
        return True

    def restore(self, spec: RunSpec, budget: Budget) -> None:
        self._step(Phase.RESTORE, budget, spec)

    def apply_world(self, spec: RunSpec, budget: Budget) -> None:
        self._step(Phase.APPLY_WORLD, budget, spec)

    def prepare_collection(self, spec: RunSpec, budget: Budget) -> None:
        self._step(Phase.PREPARE_COLLECTION, budget, spec)
        self.store.reserve(
            budget.run_id, spec=spec, world=self.world, lab_binding_sha256=_DEPLOYMENT,
            vm_uuid=_VM_UUID, snapshot_name="scripted-blank", baseline_sha256=_BASELINE,
        )

    def prepare_start(self, spec: RunSpec, budget: Budget) -> ContainmentReceipt:
        self._step(Phase.VERIFY_LIVE, budget, spec)
        return ContainmentReceipt(budget.run_id, _LAB_ID, _DEPLOYMENT, spec.fixture_sha256, spec.world_sha256, True)

    def observe(self, spec: RunSpec, receipt: ContainmentReceipt, budget: Budget) -> int:
        self._step(Phase.EXECUTE, budget, spec)
        return 0

    def stop(self, spec: RunSpec, budget: Budget) -> None:
        self._step(Phase.STOP, budget, spec)

    def finalize(self, spec: RunSpec, budget: Budget, *, interrupted: bool) -> EvidenceStatus:
        self._step(Phase.FINALIZE, budget, spec)
        return self.store.stage_capture(budget.run_id, _console(), interrupted=interrupted).evidence_status

    def reset(self, spec: RunSpec, budget: Budget) -> None:
        self._step(Phase.RESET, budget, spec)


def _require_terminal(record: RunRecord | None, *, pending: bool) -> RunRecord:
    if record is None or (
        record.lab_id != _LAB_ID or record.lab_binding_sha256 != _DEPLOYMENT or record.end_utc is None
        or record.outcome is not Outcome.COMPLETED or record.exit_code != 0
        or record.cleanup is not CleanupStatus.VERIFIED or record.evidence is not EvidenceStatus.COMPLETE
        or record.pending is not pending or record.publication_pending is not pending
        or record.storage_capacity_failure is not (Phase.PUBLISH if pending else None)
    ):
        raise QuotaScenarioError("The quota scenario controller did not reach the expected publication state")
    return record


def _bundle_hashes(evidence: Path, run_id: str) -> tuple[str, str]:
    bundle = EvidenceBundle.open(evidence, run_id)
    manifest = bundle.manifest
    sources = {artifact.artifact_id: artifact for artifact in manifest.artifacts}
    if (
        manifest.run.to_dict()["lab"] != {
            "binding_sha256": _DEPLOYMENT, "vm_uuid": _VM_UUID,
            "snapshot_name": "scripted-blank", "baseline_sha256": _BASELINE,
        }
        or manifest.outcome is not Outcome.COMPLETED or manifest.exit_code != 0
        or manifest.cleanup is not CleanupStatus.VERIFIED or manifest.evidence_status is not EvidenceStatus.COMPLETE
        or set(sources) != {"smoke-console", "smoke-trace", "smoke-wait", "fixture-stdout"}
        or manifest.event_count > 16 or manifest.events.size_bytes > _MAX_SCRIPTED_BYTES
        or sum(source.size_bytes for source in sources.values()) > _MAX_SCRIPTED_BYTES
    ):
        raise QuotaScenarioError("Sealed quota scenario evidence differs from the scripted profile")
    bundle.verify()
    console = sources["smoke-console"]
    raw = bundle.inspect(RawReference(console.artifact_id, 0, console.size_bytes))
    if raw != _console().data:
        raise QuotaScenarioError("Sealed quota scenario console differs from the scripted bytes")
    manifest_bytes = _bounded_file(evidence / run_id / "manifest.json", _MAX_SCRIPTED_BYTES)
    if manifest_bytes != canonical_json(manifest.to_dict()) + b"\n":
        raise QuotaScenarioError("Sealed quota scenario manifest bytes differ from the canonical record")
    return sha256(manifest_bytes).hexdigest(), sha256(raw).hexdigest()


def _capture_hash(evidence: Path, run_id: str) -> str:
    spool = evidence / _SPOOL
    directory = spool / run_id
    device = evidence.lstat().st_dev
    if any(_private_directory(path).device != device for path in (spool, directory)):
        raise QuotaScenarioError("Quota scenario staged evidence is outside its original filesystem")
    return sha256(_bounded_file(directory / "console.stage", _MAX_SCRIPTED_BYTES)).hexdigest()


def _absent(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def _require_unpublished(evidence: Path, run_id: str, *, recovered: bool = False) -> None:
    candidate = evidence / _SPOOL / PUBLICATION_DIRECTORY / run_id
    if recovered:
        if not _absent(candidate):
            raise QuotaScenarioError("Recovered quota scenario retained a duplicate publication candidate")
    elif not _absent(evidence / run_id) or not _absent(candidate / "manifest.json"):
        raise QuotaScenarioError("Evidence quota did not block the second run before its bundle was sealed")


def _store(
    state: Path, evidence: Path, identities: tuple[LogIdentity, LogIdentity], policy: EvidenceStoragePolicy | None,
    *, allow_new: bool,
) -> SmokeEvidenceStore:
    if policy is not None:
        binding = EvidenceStorageBinding(policy, state, identities[0], _DEPLOYMENT)
        if binding.root != evidence or policy.directory_identity != identities[1]:
            raise QuotaScenarioError("Evidence policy does not match the quota scenario directory")
        if allow_new:
            binding.bind(allow_new=True)
        return SmokeEvidenceStore(evidence, verify_root=binding.verify)
    if not _absent(evidence / _CLAIM_DIRECTORY):
        raise QuotaScenarioError("Quota recovery requires the original dedicated evidence policy")

    def verify() -> None:
        if _roots(state, evidence) != identities:
            raise QuotaScenarioError("Quota scenario directory identities changed")

    return SmokeEvidenceStore(evidence, verify_root=verify)


def _publisher_errno(error: Exception) -> int | None:
    current: BaseException | None = error
    for _ in range(8):
        if isinstance(current, OSError) and type(current.errno) is int and current.errno == errno.ENOSPC:
            return errno.ENOSPC
        if current is None:
            break
        current = current.__cause__
    return None


def block_publication(
    state: Path, evidence: Path, *, exhaust: Callable[[], AbstractContextManager[None]],
    policy: EvidenceStoragePolicy | None = None,
) -> QuotaInterruptionReceipt:
    """Seal a baseline, then keep caller-supplied pressure active until checks finish."""
    identities = _roots(state, evidence)
    _require_empty(state)
    _require_empty(evidence)
    store = _store(state, evidence, identities, policy, allow_new=True)
    backend = _ScriptedBackend(load_world(_WORLD), store)
    baseline_controller = Controller(
        state / _JOURNAL, _LAB_ID, backend, lab_binding_sha256=_DEPLOYMENT, publisher=store,
    )
    baseline = _require_terminal(baseline_controller.run(backend.spec), pending=False)
    baseline_hashes = _bundle_hashes(evidence, baseline.run_id)
    backend.calls.clear()

    capture_sha256 = None
    publication_errno = None
    with ExitStack() as pressure:
        class _PressuredPublisher:
            def publish_terminal(self, record: RunRecord, budget: Budget) -> Literal[EvidenceStatus.PARTIAL] | None:
                nonlocal capture_sha256, publication_errno
                if (
                    backend.calls[-4:] != [Phase.STOP, Phase.FINALIZE, Phase.RESET, Phase.VERIFY_IDLE]
                    or record.cleanup is not CleanupStatus.VERIFIED or record.evidence is not EvidenceStatus.COMPLETE
                    or not store.has_capture(record.run_id)
                ):
                    raise QuotaScenarioError("Quota pressure must start after durable capture and verified cleanup")
                capture_sha256 = _capture_hash(evidence, record.run_id)
                pressure.enter_context(exhaust())
                try:
                    return store.publish_terminal(record, budget)
                except Exception as error:
                    publication_errno = _publisher_errno(error)
                    raise

        controller = Controller(
            state / _JOURNAL, _LAB_ID, backend, lab_binding_sha256=_DEPLOYMENT, publisher=_PressuredPublisher(),
        )
        blocked = _require_terminal(controller.run(backend.spec), pending=True)
        if publication_errno != errno.ENOSPC or capture_sha256 is None:
            raise QuotaScenarioError("The real evidence publisher did not report ENOSPC")
        if controller.get(blocked.run_id) != blocked:
            raise QuotaScenarioError("The quota failure was not durably recorded with its pending publication")
        _require_unpublished(evidence, blocked.run_id)
        if _bundle_hashes(evidence, baseline.run_id) != baseline_hashes or _capture_hash(evidence, blocked.run_id) != capture_sha256:
            raise QuotaScenarioError("Publication failure changed the prior bundle or the durable capture")
        return QuotaInterruptionReceipt(
            state_identity=identities[0], evidence_identity=identities[1], baseline_run_id=baseline.run_id,
            pending_run_id=blocked.run_id, baseline_manifest_sha256=baseline_hashes[0],
            baseline_console_sha256=baseline_hashes[1], pending_capture_sha256=capture_sha256,
            publication_errno=publication_errno,
        )


def recover_publication(
    state: Path, evidence: Path, receipt: QuotaInterruptionReceipt, *, policy: EvidenceStoragePolicy | None = None,
) -> dict[str, object]:
    """Reopen the exact pending run and seal retained evidence after pressure ends."""
    if type(receipt) is not QuotaInterruptionReceipt:
        raise QuotaScenarioError("Quota recovery requires its interruption receipt")
    receipt = QuotaInterruptionReceipt.from_mapping(receipt.to_dict())
    identities = _roots(state, evidence)
    if identities != (receipt.state_identity, receipt.evidence_identity):
        raise QuotaScenarioError("Quota recovery requires the original state and evidence directories")
    path = _open_journal(state, identities[0])
    store = _store(state, evidence, identities, policy, allow_new=False)
    baseline_hashes = receipt.baseline_manifest_sha256, receipt.baseline_console_sha256

    def verify_sources() -> None:
        if (
            _roots(state, evidence) != identities
            or _bundle_hashes(evidence, receipt.baseline_run_id) != baseline_hashes
            or _capture_hash(evidence, receipt.pending_run_id) != receipt.pending_capture_sha256
        ):
            raise QuotaScenarioError("Retained quota evidence differs from the interruption receipt")
        _require_unpublished(evidence, receipt.pending_run_id)

    verify_sources()
    backend = _ScriptedBackend(load_world(_WORLD), store, recovery=True)
    controller = Controller(path, _LAB_ID, backend, lab_binding_sha256=_DEPLOYMENT, publisher=store)
    prior = _require_terminal(controller.get(receipt.pending_run_id), pending=True)
    recovered = _require_terminal(
        controller.recover(
            expected_spec=backend.spec, expected_run_id=receipt.pending_run_id, expected_publication=prior,
            verify_publication=verify_sources,
        ),
        pending=False,
    )
    if backend.calls or recovered.run_id != prior.run_id or recovered.end_utc != prior.end_utc:
        raise QuotaScenarioError("Recovery changed the terminal run or repeated scripted VM calls")
    manifest_hash, console_hash = _bundle_hashes(evidence, recovered.run_id)
    _require_unpublished(evidence, recovered.run_id, recovered=True)
    if (
        _bundle_hashes(evidence, receipt.baseline_run_id) != baseline_hashes or console_hash != receipt.baseline_console_sha256
        or _capture_hash(evidence, recovered.run_id) != receipt.pending_capture_sha256
    ):
        raise QuotaScenarioError("Recovery changed previously sealed or staged evidence")
    return {
        "scenario": "scripted-blackout", "baseline_run_id": receipt.baseline_run_id, "recovered_run_id": recovered.run_id,
        "baseline_manifest_sha256": baseline_hashes[0], "baseline_console_sha256": baseline_hashes[1],
        "recovered_manifest_sha256": manifest_hash, "pending_capture_sha256": receipt.pending_capture_sha256,
        "publication_errno": receipt.publication_errno, "cleanup": recovered.cleanup.value,
        "publication_pending": recovered.publication_pending, "vm_calls_during_recovery": len(backend.calls),
    }
