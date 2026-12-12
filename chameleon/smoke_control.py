# SPDX-License-Identifier: GPL-3.0-or-later
"""Bound libvirt lifecycle for reviewed zero-NIC direct-boot guests."""

from abc import ABC, abstractmethod
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import asdict, dataclass
from functools import partial
from hashlib import sha256
import json
import os
import re
import sys
from time import monotonic, sleep
from typing import Protocol

from .blackout_profile import BLACKOUT_QUIET_FIXTURE_ID, BLACKOUT_SMOKE_FIXTURE_ID
from .boot_artifacts import BootArtifactsPolicy
from .connected_qemu_runtime import ConnectedQemuRuntimeFacts
from .console_capture import ConsoleCaptureResult, LogIdentity
from .controller import Budget, ContainmentRejected, RecoveryRequired
from .evidence_storage import EvidenceStoragePolicy
from .host_link_identity import HostLinkIdentityError, read_host_boot_id
from .libvirt_control import BoundLibvirtControl, CommandRunner, _READ_VIRSH, _VIRSH, _run_virsh
from .probe_profile import validate_probe_from_baseline
from .qemu_executable import PinnedQemuExecutable, QemuExecutableError, QemuExecutableFacts, open_libvirt_qemu_executable
from .qemu_runtime import QemuProcessPolicy, QemuRuntimeFacts, inspect_qemu_runtime
from .smoke_admission import PausedSmokeAdmission, PausedSmokeFacts, SmokeEnrollment, _PausedProbeFacts, _ProbeEnrollment
from .smoke_definition import (
    _PreparedProbeDefinition, prepare_smoke_definition, recover_smoke_console, smoke_console_path, verify_defined_smoke_xml,
)
from .smoke_journal import Mutation, MutationIntent, ProcessGeneration, SmokeJournal, SmokeRunIdentity
from .storage import StoragePolicy, StorageReceipt
from .virtlogd import VirtlogdFacts, VirtlogdPolicy, inspect_virtlogd
from .virtualization import (
    LabBinding, PreflightError, _MAX_INFO_BYTES, _MAX_XML_BYTES, _check_domain_info, _parse_pinned_xml,
)


@dataclass(frozen=True, slots=True)
class _DirectBootLab[LogPolicyT]:
    """Physical domain, storage, and boot policy shared by zero-NIC profiles."""

    lab_id: str
    binding: LabBinding
    storage: StoragePolicy
    baseline_xml: bytes
    boot: BootArtifactsPolicy
    qemu: QemuProcessPolicy
    log: LogPolicyT

    def __post_init__(self) -> None:
        if not isinstance(self.lab_id, str) or not re.fullmatch("[a-z0-9][a-z0-9_-]{0,63}", self.lab_id):
            raise ValueError("Blackout lab requires a stable identifier")
        if self.storage.lab_binding_sha256 != self.binding.sha256:
            raise PreflightError("Storage policy belongs to another blank baseline")
        if not isinstance(self.baseline_xml, bytes) or not 0 < len(self.baseline_xml) <= _MAX_XML_BYTES:
            raise PreflightError("The pinned blank XML must be bounded nonempty bytes")
        _parse_pinned_xml(self.baseline_xml, self.binding.domain_xml_sha256, "blank baseline")

    def _policy_document(self) -> dict[str, object]:
        return {
            "lab_id": self.lab_id,
            "binding": asdict(self.binding),
            "storage": asdict(self.storage),
            "boot": asdict(self.boot),
            "qemu": asdict(self.qemu),
            "log": asdict(self.log),
        }


@dataclass(frozen=True, slots=True)
class SmokeLab(_DirectBootLab[VirtlogdPolicy]):
    """Operator-pinned deployment for one reviewed Blackout fixture."""

    evidence_storage: EvidenceStoragePolicy | None = None
    fixture_id: str = BLACKOUT_SMOKE_FIXTURE_ID

    def __post_init__(self) -> None:
        _DirectBootLab.__post_init__(self)
        if self.evidence_storage is not None and type(self.evidence_storage) is not EvidenceStoragePolicy:
            raise PreflightError("Blackout evidence storage requires the exact enrolled policy")
        if type(self.fixture_id) is not str or self.fixture_id not in (BLACKOUT_SMOKE_FIXTURE_ID, BLACKOUT_QUIET_FIXTURE_ID):
            raise PreflightError("The Blackout lab requires a reviewed fixture ID")

    @property
    def sha256(self) -> str:
        payload = {"profile": f"{self.fixture_id}-v1", **self._policy_document()}
        if self.evidence_storage is not None:
            payload["evidence_storage"] = asdict(self.evidence_storage)
        return sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


def _define_xml(payload: bytes, budget: Budget, *, connection_uri: str = _VIRSH[2]) -> bytes:
    """Pass the exact submitted bytes through a sealed, inherited Linux file."""
    if sys.platform != "linux" or not hasattr(os, "memfd_create"):
        raise PreflightError("Blackout definition requires Linux sealed-file support")
    import fcntl

    budget.check()
    fd = os.memfd_create("chameleon-domain", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    with os.fdopen(fd, "wb", closefd=True) as stream:
        stream.write(payload)
        stream.flush()
        os.lseek(fd, 0, os.SEEK_SET)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE)
        endpoint = (*_VIRSH[:2], connection_uri, *_VIRSH[3:])
        return _run_virsh((*endpoint, "define", f"/proc/self/fd/{fd}"), _MAX_INFO_BYTES, budget, pass_fds=(fd,))


def _generation(runtime: QemuRuntimeFacts | ConnectedQemuRuntimeFacts) -> ProcessGeneration:
    active_id = runtime.link.arguments.active_id if isinstance(runtime, ConnectedQemuRuntimeFacts) else runtime.active_id
    return ProcessGeneration(active_id, runtime.pid, runtime.start_ticks)


def _same_runtime(first: QemuRuntimeFacts | ConnectedQemuRuntimeFacts, last: QemuRuntimeFacts | ConnectedQemuRuntimeFacts) -> bool:
    if isinstance(first, ConnectedQemuRuntimeFacts):
        return isinstance(last, ConnectedQemuRuntimeFacts) and first.same_runtime(last)
    return first == last


class _DirectBootPaused(Protocol):
    @property
    def run_id(self) -> str: ...

    @property
    def qemu(self) -> QemuRuntimeFacts | ConnectedQemuRuntimeFacts: ...


class _DirectBootLibvirtControl[LabT: _DirectBootLab, EnrollmentT: _ProbeEnrollment, FactsT: _DirectBootPaused](ABC):
    """Operate one enrolled direct-boot domain while the caller holds its lease."""

    _definition_operation: Mutation

    def __init__(
        self,
        lab: LabT,
        journal: SmokeJournal,
        *,
        deployment_sha256: str,
        runner: CommandRunner = _run_virsh,
        define: Callable[[bytes, Budget], bytes] = _define_xml,
        qemu_sha256: str | None = None,
    ) -> None:
        if journal.deployment_sha256 != deployment_sha256:
            raise ValueError("The mutation journal does not match the direct-boot lab policy")
        self.lab = lab
        self._journal = journal
        self._runner = runner
        self._define = define
        self._qemu_sha256 = qemu_sha256
        self._started_qemu: QemuExecutableFacts | None = None
        self._prepared: tuple[EnrollmentT, FactsT] | None = None

    def _read(self, args: tuple[str, ...], budget: Budget, limit: int = _MAX_INFO_BYTES) -> bytes:
        budget.check()
        result = self._runner((*_READ_VIRSH, *args), limit, budget)
        budget.check()
        if not isinstance(result, bytes) or not 0 < len(result) <= limit:
            raise PreflightError("Invalid response from bound read-only libvirt query")
        return result

    def _domain(self, args: tuple[str, ...], budget: Budget, limit: int = _MAX_INFO_BYTES) -> bytes:
        return self._read((args[0], "--domain", self.lab.binding.domain_uuid, *args[1:]), budget, limit)

    def _before_mutation(self, budget: Budget) -> None:
        budget.check()

    def _begin_mutation(
        self, operation: Mutation, budget: Budget, *, recheck: Callable[[], None] | None = None,
    ) -> MutationIntent:
        self._before_mutation(budget)
        if recheck is not None:
            recheck()
            budget.check()
        return self._journal.begin(budget.run_id, operation)

    def _change(
        self, operation: Mutation, budget: Budget, call: Callable[[], bytes], *, recheck: Callable[[], None] | None = None,
    ) -> bytes:
        intent = self._begin_mutation(operation, budget, recheck=recheck)
        result = call()
        self._journal.acknowledge(intent)
        budget.check()
        return result

    def _baseline(self) -> BoundLibvirtControl:
        def read(argv: tuple[str, ...], limit: int, budget: Budget) -> bytes:
            if argv[:len(_READ_VIRSH)] != _READ_VIRSH:
                raise ContainmentRejected("The direct-boot baseline observation permits only read-only queries")
            return self._runner(argv, limit, budget)

        return BoundLibvirtControl(self.lab.binding, self.lab.storage, runner=read)

    def _restore_baseline(
        self, operation: Mutation, budget: Budget, *, expected_storage: StorageReceipt | None = None,
    ) -> None:
        expected = (*_VIRSH, "snapshot-revert", self.lab.binding.domain_uuid, self.lab.binding.snapshot_name)
        intent: MutationIntent | None = None

        def run(argv: tuple[str, ...], limit: int, current_budget: Budget) -> bytes:
            nonlocal intent
            if argv[:len(_READ_VIRSH)] == _READ_VIRSH:
                return self._runner(argv, limit, current_budget)
            if operation not in (Mutation.RESTORE, Mutation.RESET) or argv != expected or intent is not None:
                raise ContainmentRejected("Unexpected libvirt call from the direct-boot baseline adapter")
            intent = self._begin_mutation(operation, current_budget)
            return self._runner(argv, limit, current_budget)

        control = BoundLibvirtControl(self.lab.binding, self.lab.storage, runner=run)
        control.restore_offline(budget, expected_qcow2=None if expected_storage is None else expected_storage.qcow2)
        if intent is None:
            raise ContainmentRejected("The direct-boot baseline restore has no durable intent")
        self._journal.acknowledge(intent)
        budget.check()

    def verify_idle(self, budget: Budget) -> bool:
        self._journal.require_settled()
        self._baseline()._offline_storage(budget)
        return True

    def restore(self, budget: Budget) -> None:
        self._prepared = None
        self._started_qemu = None
        self._journal.require_settled()
        self._restore_baseline(Mutation.RESTORE, budget)

    def _snapshot(self, budget: Budget) -> bytes:
        binding = self.lab.binding
        current = self._domain(("snapshot-current", "--name"), budget)
        expected = binding.snapshot_name.encode("ascii")
        if current not in (expected, expected + b"\n"):
            raise ContainmentRejected("The original direct-boot snapshot is no longer current")
        return self._domain(("snapshot-dumpxml", "--snapshotname", binding.snapshot_name), budget, _MAX_XML_BYTES)

    def _inactive(self, budget: Budget) -> bytes:
        return self._domain(("dumpxml", "--inactive"), budget, _MAX_XML_BYTES)

    def _status(self, budget: Budget) -> tuple[bytes, str, int | None]:
        reason = self._domain(("domstate", "--reason"), budget).strip()
        info = self._domain(("dominfo",), budget)
        state = next((state for state in ("shut off", "paused", "running") if reason.startswith(
            state.encode("ascii") + b" ("
        ) and reason.endswith(b")")), None)
        if state is None:
            raise ContainmentRejected("The dedicated domain reported an unsupported runtime state")
        name, active = _check_domain_info(info, self.lab.binding.domain_uuid, state=state)
        return reason, name, None if state == "shut off" else int(active)

    @abstractmethod
    def _digest_definition(self, budget: Budget, inactive: bytes, snapshot: bytes) -> str:
        raise NotImplementedError

    @abstractmethod
    def _prepare_definition(self, budget: Budget, snapshot: bytes) -> _PreparedProbeDefinition:
        raise NotImplementedError

    @abstractmethod
    def _enroll(
        self, budget: Budget, prepared: _PreparedProbeDefinition, digest: str, logger: object,
    ) -> EnrollmentT:
        raise NotImplementedError

    def prepare_start(self, budget: Budget) -> FactsT:
        self._prepared = None
        self._started_qemu = None
        self._journal.require_settled()
        if not self._journal.acknowledged(budget.run_id, Mutation.RESTORE):
            raise ContainmentRejected("Paused start requires the same run's restored baseline")
        digest = self._qemu_sha256
        try:
            pin = nullcontext() if digest is None else open_libvirt_qemu_executable(digest, budget)
            with pin as executable:
                return self._prepare_start(budget, executable)
        except QemuExecutableError as exc:
            raise ContainmentRejected("The installed QEMU executable failed startup verification") from exc
        finally:
            if self._prepared is None:
                self._started_qemu = None

    def _prepare_start(self, budget: Budget, executable: PinnedQemuExecutable | None) -> FactsT:
        recheck = None if executable is None else executable.recheck
        blank = self._baseline()
        before = blank._offline_storage(budget)
        snapshot = self._snapshot(budget)
        logger = self._inspect_logger(budget)
        prepared = self._prepare_definition(budget, snapshot)
        directory = LogIdentity(prepared.boot.directory_filesystem_device, prepared.boot.directory_inode)
        self._journal.enroll(budget.run_id, output=prepared.output_identity, directory=directory)
        self._same_storage(before, blank._offline_storage(budget))
        self._change(self._definition_operation, budget, lambda: self._define(prepared.submitted_xml, budget), recheck=recheck)
        reason, _, active = self._status(budget)
        if active is not None or not reason.startswith(b"shut off ("):
            raise ContainmentRejected("The direct-boot definition did not preserve cold startup")
        snapshot = self._snapshot(budget)
        digest = self._digest_definition(budget, self._inactive(budget), snapshot)
        self._journal.pin_definition(budget.run_id, digest)
        self._same_storage(before, blank._inspect_storage(self.lab.binding, self.lab.storage))
        enrolled = self._enroll(budget, prepared, digest, logger)
        self._change(
            Mutation.START_PAUSED, budget, lambda: self._runner(
                (*_VIRSH, "start", "--domain", self.lab.binding.domain_uuid, "--paused"), _MAX_INFO_BYTES, budget,
            ), recheck=recheck,
        )
        if executable is not None:
            executable.recheck()
            self._started_qemu = executable.facts
        facts = self._admission(enrolled, budget)
        if executable is not None:
            executable.recheck()
            budget.check()
        self._journal.pin_process(budget.run_id, _generation(facts.qemu))
        self._prepared = enrolled, facts
        return facts

    def _require_started_qemu(self, actual: QemuExecutableFacts) -> None:
        if self._started_qemu is None or actual != self._started_qemu:
            raise ContainmentRejected("The mapped QEMU executable differs from the installed file verified before startup")

    @staticmethod
    def _same_storage(before: StorageReceipt, after: StorageReceipt) -> None:
        if (after.qcow2, after.filesystem_device, after.inode, after.owner_uid) != (
            before.qcow2, before.filesystem_device, before.inode, before.owner_uid
        ):
            raise ContainmentRejected("Offline storage changed during direct-boot transition")

    def _inspect_logger(self, budget: Budget) -> object:
        """Sample stable provider logging facts for the concrete lab profile."""
        budget.check()
        if not isinstance(self.lab.log, VirtlogdPolicy):
            raise PreflightError("The enrolled logging policy requires its qualified observer")
        return inspect_virtlogd(self.lab.log)

    @abstractmethod
    def _observe_paused(self, enrolled: EnrollmentT, budget: Budget) -> FactsT:
        raise NotImplementedError

    def _admission(self, enrolled: EnrollmentT, budget: Budget) -> FactsT:
        try:
            return self._observe_paused(enrolled, budget)
        except PreflightError as exc:
            budget.check()
            raise ContainmentRejected("The paused direct-boot admission check failed") from exc

    def _paused_admission_changed(self, previous: FactsT, current: FactsT) -> ContainmentRejected:
        return ContainmentRejected("Paused smoke admission changed before resume")

    def _resume(
        self, budget: Budget, facts: FactsT, *, authorize: Callable[[FactsT, Budget], None] | None = None,
    ) -> tuple[EnrollmentT, FactsT]:
        prepared, self._prepared = self._prepared, None
        self._journal.require_settled()
        if prepared is None or prepared[1] != facts or facts.run_id != budget.run_id:
            raise ContainmentRejected("Resume requires the fresh same-run paused admission record")
        current = self._admission(prepared[0], budget)
        if current != facts:
            raise self._paused_admission_changed(facts, current)
        if authorize is not None:
            authorize(current, budget)
        self._change(Mutation.RESUME, budget, lambda: self._runner(
            (*_VIRSH, "resume", self.lab.binding.domain_uuid), _MAX_INFO_BYTES, budget,
        ))
        return prepared

    def resume(self, budget: Budget, facts: FactsT) -> None:
        self._resume(budget, facts)

    def wait_for_shutdown(
        self, budget: Budget, *, on_running: Callable[[ProcessGeneration], None] | None = None,
    ) -> bool:
        """Poll the acknowledged run and optionally observe its confirmed running generation."""
        self._journal.require_settled()
        identity = self._journal.identity(budget.run_id)
        if identity is None or identity.process is None or not self._journal.acknowledged(budget.run_id, Mutation.RESUME):
            raise ContainmentRejected("Shutdown observation requires an acknowledged same-run resume")
        while True:
            try:
                reason, _, active = self._status(budget)
            except PreflightError:
                # The guest can power off between domstate and dominfo.
                reason, _, active = self._status(budget)
            if active is None:
                return reason == b"shut off (shutdown)"
            if active != identity.process.active_id or not (
                reason.startswith(b"running (") or reason == b"paused (shutting down)"
            ):
                raise ContainmentRejected("The observed direct-boot run changed identity or stopped running")
            budget.check()
            if on_running is not None and reason.startswith(b"running ("):
                on_running(identity.process)
                budget.check()
            sleep(min(0.1, max(0, budget.deadline - monotonic())))

    def _check_owned_profile(
        self, budget: Budget, identity: SmokeRunIdentity, inactive: bytes, *, active: int | None = None,
    ) -> None:
        snapshot = self._snapshot(budget)
        digest = self._digest_definition(budget, inactive, snapshot)
        if identity.definition_sha256 is not None and digest != identity.definition_sha256:
            raise ContainmentRejected("The run-specific inactive direct-boot definition changed")
        if active is not None:
            self._verify_active_definition(
                budget, inactive, snapshot, digest, self._domain(("dumpxml",), budget, _MAX_XML_BYTES), active,
            )

    @abstractmethod
    def _verify_active_definition(
        self, budget: Budget, inactive: bytes, snapshot: bytes, digest: str, active_xml: bytes, active_id: int,
    ) -> None:
        raise NotImplementedError

    def _verify_stopped_probe(self, budget: Budget, identity: SmokeRunIdentity) -> None:
        self._require_off(budget)
        self._check_owned_profile(budget, identity, self._inactive(budget))
        self._baseline()._inspect_storage(self.lab.binding, self.lab.storage)
        self._require_off(budget)
        self._check_owned_profile(budget, identity, self._inactive(budget))

    def stop(self, budget: Budget) -> None:
        self._prepared = None
        self._started_qemu = None
        self._journal.require_settled()
        try:
            reason, name, active = self._status(budget)
        except PreflightError:
            # The state and domain-info calls can straddle a natural shutdown.
            reason, name, active = self._status(budget)
            if active is not None:
                raise
        inactive = self._inactive(budget)
        if active is None and sha256(inactive).hexdigest() == self.lab.binding.domain_xml_sha256:
            self.verify_idle(budget)
            return
        identity = self._journal.identity(budget.run_id)
        if identity is None or not self._journal.acknowledged(budget.run_id, self._definition_operation):
            raise RecoveryRequired("The observed domain has no acknowledged same-run probe definition")
        if active is None:
            self._verify_stopped_probe(budget, identity)
            return
        if not self._journal.acknowledged(budget.run_id, Mutation.START_PAUSED):
            raise RecoveryRequired("The active domain has no acknowledged same-run startup")
        if identity.process is None and (
            reason != b"paused (user)" or self._journal.acknowledged(budget.run_id, Mutation.RESUME)
        ):
            raise RecoveryRequired("An unpinned probe process may be stopped only while initially paused")
        try:
            self._check_owned_profile(budget, identity, inactive, active=active)
            runtime = self._active_runtime(name, active, budget)
            process = _generation(runtime)
            if identity.process is not None and process != identity.process:
                raise RecoveryRequired("The active QEMU generation differs from the enrolled run")
            final, last_name, last_active = self._status(budget)
            if last_active is not None and (
                (final, last_name, last_active) != (reason, name, active)
                or not _same_runtime(runtime, self._active_runtime(name, active, budget))
            ):
                raise RecoveryRequired("The probe domain changed during stop verification")
        except PreflightError:
            # Natural shutdown can remove the active XML or QEMU during a read.
            _, _, last_active = self._status(budget)
            if last_active is not None:
                raise
        if last_active is None:
            self._verify_stopped_probe(budget, identity)
            return
        if identity.process is None:
            self._journal.pin_process(budget.run_id, process)
        self._change(Mutation.STOP, budget, lambda: self._runner(
            (*_VIRSH, "destroy", self.lab.binding.domain_uuid), _MAX_INFO_BYTES, budget,
        ))
        self._verify_stopped_probe(budget, identity)

    def _require_off(self, budget: Budget) -> None:
        if self._status(budget)[2] is not None:
            raise RecoveryRequired("Direct-boot cleanup requires a powered-off owned domain")

    @abstractmethod
    def _active_runtime(self, name: str, active: int, budget: Budget) -> QemuRuntimeFacts | ConnectedQemuRuntimeFacts:
        raise NotImplementedError

    @abstractmethod
    def _recover_console(self, budget: Budget, identity: SmokeRunIdentity) -> ConsoleCaptureResult:
        raise NotImplementedError

    def capture(self, budget: Budget, *, expected_log: object | None = None) -> ConsoleCaptureResult | None:
        self._journal.require_settled()
        identity = self._journal.identity(budget.run_id)
        if identity is None:
            return None
        self._require_off(budget)
        label = "Virtlogd" if isinstance(self.lab.log, VirtlogdPolicy) else "Logging provider"
        if expected_log is not None and self._inspect_logger(budget) != expected_log:
            raise ContainmentRejected(f"{label} identity changed before console capture")
        capture = self._recover_console(budget, identity)
        self._require_off(budget)
        if expected_log is not None and self._inspect_logger(budget) != expected_log:
            raise ContainmentRejected(f"{label} identity changed during console capture")
        return capture

    def reset(self, budget: Budget) -> None:
        self._journal.require_settled()
        self._require_off(budget)
        inactive = self._inactive(budget)
        blank = self._baseline()
        before = None
        if sha256(inactive).hexdigest() != self.lab.binding.domain_xml_sha256:
            identity = self._journal.identity(budget.run_id)
            if identity is None or not self._journal.acknowledged(budget.run_id, self._definition_operation):
                raise RecoveryRequired("Reset requires the owned probe definition or the pinned blank baseline")
            self._check_owned_profile(budget, identity, inactive)
            before = blank._inspect_storage(self.lab.binding, self.lab.storage)
            self._change(Mutation.DEFINE_BLANK, budget, lambda: self._define(self.lab.baseline_xml, budget))
        self._restore_baseline(Mutation.RESET, budget, expected_storage=before)


class SmokeLibvirtControl(_DirectBootLibvirtControl[SmokeLab, SmokeEnrollment, PausedSmokeFacts]):
    """Operate the fixed Blackout smoke profile under the controller lease."""

    _definition_operation = Mutation.DEFINE_SMOKE

    def __init__(
        self, lab: SmokeLab, journal: SmokeJournal, *, runner: CommandRunner = _run_virsh,
        define: Callable[[bytes, Budget], bytes] = _define_xml,
    ) -> None:
        super().__init__(lab, journal, deployment_sha256=lab.sha256, runner=runner, define=define)
        self._console_admission: PausedSmokeFacts | None = None

    @staticmethod
    def _read_host_boot(budget: Budget) -> str:
        budget.check()
        try:
            return read_host_boot_id()
        except (OSError, HostLinkIdentityError) as exc:
            raise RecoveryRequired("The Blackout host boot identity is unavailable") from exc

    def _require_current_boot(self, budget: Budget) -> None:
        self._journal.require_settled()
        self._journal.require_host_boot(budget.run_id, self._read_host_boot(budget))
        budget.check()

    def _before_mutation(self, budget: Budget) -> None:
        self._require_current_boot(budget)

    def restore(self, budget: Budget) -> None:
        self._prepared = self._console_admission = None
        self._journal.require_settled()
        if self._journal.acknowledged_operations(budget.run_id) or self._journal.identity(budget.run_id) is not None:
            raise RecoveryRequired("Blackout baseline restore requires a fresh run")
        self._journal.bind_host_boot(budget.run_id, self._read_host_boot(budget))
        super().restore(budget)

    def prepare_start(self, budget: Budget) -> PausedSmokeFacts:
        self._prepared = None
        self._require_current_boot(budget)
        return super().prepare_start(budget)

    def resume(self, budget: Budget, facts: PausedSmokeFacts) -> None:
        def retain_admission(current: PausedSmokeFacts, _budget: Budget) -> None:
            self._console_admission = current

        try:
            self._require_current_boot(budget)
            self._resume(budget, facts, authorize=retain_admission)
        finally:
            self._prepared = None

    def wait_for_shutdown(
        self, budget: Budget, *, on_running: Callable[[ProcessGeneration], None] | None = None,
    ) -> bool:
        self._require_current_boot(budget)
        graceful = super().wait_for_shutdown(budget, on_running=on_running)
        self._require_current_boot(budget)
        return graceful

    def stop(self, budget: Budget) -> None:
        self._prepared = None
        if not self._cleanup_untouched_run(budget):
            self._require_current_boot(budget)
            super().stop(budget)

    def capture(self, budget: Budget, *, expected_log: object | None = None) -> ConsoleCaptureResult | None:
        """Read guest output while the same controller still holds its admission facts."""
        self._journal.require_settled()
        facts = self._console_admission
        if facts is None or facts.run_id != budget.run_id or not self._journal.acknowledged(budget.run_id, Mutation.RESUME):
            return None
        self._require_current_boot(budget)
        identity = self._journal.identity(budget.run_id)
        directory = LogIdentity(facts.boot.directory_filesystem_device, facts.boot.directory_inode)
        if (
            identity is None or (identity.output, identity.directory, identity.process) != (
                facts.output_identity, directory, _generation(facts.qemu),
            ) or (expected_log is not None and expected_log != facts.log)
        ):
            raise ContainmentRejected("Blackout console facts differ from the admitted run")
        self._verify_stopped_probe(budget, identity)
        captured = super().capture(budget, expected_log=facts.log)
        self._verify_stopped_probe(budget, identity)
        self._require_current_boot(budget)
        if captured is None or captured.identity != identity.output:
            raise ContainmentRejected("Blackout console capture differs from its enrolled inode")
        return captured

    def reset(self, budget: Budget) -> None:
        self._prepared = self._console_admission = None
        if not self._cleanup_untouched_run(budget):
            self._require_current_boot(budget)
            super().reset(budget)

    def _cleanup_untouched_run(self, budget: Budget) -> bool:
        budget.check()
        self._journal.require_settled()
        if self._journal.acknowledged_operations(budget.run_id) or self._journal.identity(budget.run_id) is not None:
            return False
        # A controller can record a cleanup obligation before the first provider call.
        try:
            self._baseline().inspect_idle(budget)
        except PreflightError as exc:
            raise RecoveryRequired("An untouched Blackout run requires the verified idle baseline") from exc
        return True

    def _digest_definition(self, budget: Budget, inactive: bytes, snapshot: bytes) -> str:
        return verify_defined_smoke_xml(
            self.lab.binding, baseline_xml=self.lab.baseline_xml, snapshot_xml=snapshot,
            boot_policy=self.lab.boot, run_id=budget.run_id, observed_xml=inactive,
        )

    def _prepare_definition(self, budget: Budget, snapshot: bytes) -> _PreparedProbeDefinition:
        return prepare_smoke_definition(
            self.lab.binding, baseline_xml=self.lab.baseline_xml, snapshot_xml=snapshot,
            boot_policy=self.lab.boot, run_id=budget.run_id,
        )

    def _enroll(
        self, budget: Budget, prepared: _PreparedProbeDefinition, digest: str, logger: VirtlogdFacts,
    ) -> SmokeEnrollment:
        return SmokeEnrollment(
            budget.run_id, self.lab.binding, self.lab.baseline_xml, digest, self.lab.boot, prepared.boot,
            self.lab.qemu, self.lab.log, logger, prepared.output_path, prepared.output_identity,
        )

    def _observe_paused(self, enrolled: SmokeEnrollment, budget: Budget) -> PausedSmokeFacts:
        return PausedSmokeAdmission(partial(self._runner, budget=budget)).check(enrolled, budget)

    def _verify_active_definition(
        self, budget: Budget, inactive: bytes, snapshot: bytes, digest: str, active_xml: bytes, active_id: int,
    ) -> None:
        validate_probe_from_baseline(
            self.lab.binding, baseline_xml=self.lab.baseline_xml, snapshot_xml=snapshot,
            inactive_xml=inactive, inactive_sha256=digest, kernel_path=self.lab.boot.kernel.path,
            initrd_path=self.lab.boot.initrd.path, output_path=smoke_console_path(self.lab.boot, budget.run_id),
            active_xml=active_xml, active_id=active_id,
        )

    def _active_runtime(self, name: str, active: int, budget: Budget) -> QemuRuntimeFacts:
        budget.check()
        return inspect_qemu_runtime(
            self.lab.binding, domain_name=name, active_id=active,
            kernel_path=self.lab.boot.kernel.path, initrd_path=self.lab.boot.initrd.path, policy=self.lab.qemu,
        )

    def _recover_console(self, budget: Budget, identity: SmokeRunIdentity) -> ConsoleCaptureResult:
        return recover_smoke_console(
            self.lab.boot, budget.run_id, expected_identity=identity.output, directory_identity=identity.directory,
        )
