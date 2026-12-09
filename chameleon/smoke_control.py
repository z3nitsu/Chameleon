# SPDX-License-Identifier: GPL-3.0-or-later
"""Bound libvirt lifecycle for the reviewed, zero-NIC Blackout smoke guest."""

from collections.abc import Callable
from dataclasses import asdict, dataclass
from functools import partial
from hashlib import sha256
import json
import os
import re
import sys
from time import monotonic, sleep

from .boot_artifacts import BootArtifactsPolicy
from .console_capture import ConsoleCaptureResult, LogIdentity
from .controller import Budget, ContainmentRejected, RecoveryRequired
from .libvirt_control import BoundLibvirtControl, CommandRunner, _READ_VIRSH, _VIRSH, _run_virsh
from .probe_profile import validate_probe_from_baseline
from .qemu_runtime import QemuProcessPolicy, QemuRuntimeFacts, inspect_qemu_runtime
from .smoke_admission import PausedSmokeAdmission, PausedSmokeFacts, SmokeEnrollment
from .smoke_definition import (
    prepare_smoke_definition, recover_smoke_console, smoke_console_path, verify_defined_smoke_xml,
)
from .smoke_journal import Mutation, ProcessGeneration, SmokeJournal, SmokeRunIdentity
from .storage import StoragePolicy, StorageReceipt
from .virtlogd import VirtlogdFacts, VirtlogdPolicy, inspect_virtlogd
from .virtualization import (
    LabBinding, PreflightError, _MAX_INFO_BYTES, _MAX_XML_BYTES, _check_domain_info, _parse_pinned_xml,
)


@dataclass(frozen=True, slots=True)
class SmokeLab:
    """Operator-pinned deployment used for the fixed Blackout smoke profile."""

    lab_id: str
    binding: LabBinding
    storage: StoragePolicy
    baseline_xml: bytes
    boot: BootArtifactsPolicy
    qemu: QemuProcessPolicy
    log: VirtlogdPolicy

    def __post_init__(self) -> None:
        if not isinstance(self.lab_id, str) or not re.fullmatch("[a-z0-9][a-z0-9_-]{0,63}", self.lab_id):
            raise ValueError("Blackout lab requires a stable identifier")
        if self.storage.lab_binding_sha256 != self.binding.sha256:
            raise PreflightError("Storage policy belongs to another blank baseline")
        if not isinstance(self.baseline_xml, bytes) or not 0 < len(self.baseline_xml) <= _MAX_XML_BYTES:
            raise PreflightError("The pinned blank XML must be bounded nonempty bytes")
        _parse_pinned_xml(self.baseline_xml, self.binding.domain_xml_sha256, "blank baseline")

    @property
    def sha256(self) -> str:
        payload = {
            "profile": "blackout-smoke-v1",
            "lab_id": self.lab_id,
            "binding": asdict(self.binding),
            "storage": asdict(self.storage),
            "boot": asdict(self.boot),
            "qemu": asdict(self.qemu),
            "log": asdict(self.log),
        }
        return sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


def _define_xml(payload: bytes, budget: Budget) -> bytes:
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
        return _run_virsh((*_VIRSH, "define", f"/proc/self/fd/{fd}"), _MAX_INFO_BYTES, budget, pass_fds=(fd,))


def _generation(runtime: QemuRuntimeFacts) -> ProcessGeneration:
    return ProcessGeneration(runtime.active_id, runtime.pid, runtime.start_ticks)


class SmokeLibvirtControl:
    """Operate one enrolled domain while the caller holds the controller lease."""

    def __init__(
        self,
        lab: SmokeLab,
        journal: SmokeJournal,
        *,
        runner: CommandRunner = _run_virsh,
        define: Callable[[bytes, Budget], bytes] = _define_xml,
    ) -> None:
        if journal.deployment_sha256 != lab.sha256:
            raise ValueError("Blackout mutation journal does not match the lab policy")
        self.lab = lab
        self._journal = journal
        self._runner = runner
        self._define = define
        self._prepared: tuple[SmokeEnrollment, PausedSmokeFacts] | None = None

    def _read(self, args: tuple[str, ...], budget: Budget, limit: int = _MAX_INFO_BYTES) -> bytes:
        budget.check()
        result = self._runner((*_READ_VIRSH, *args), limit, budget)
        budget.check()
        if not isinstance(result, bytes) or not 0 < len(result) <= limit:
            raise PreflightError("Invalid response from bound read-only libvirt query")
        return result

    def _domain(self, args: tuple[str, ...], budget: Budget, limit: int = _MAX_INFO_BYTES) -> bytes:
        return self._read((args[0], "--domain", self.lab.binding.domain_uuid, *args[1:]), budget, limit)

    def _change(self, operation: Mutation, budget: Budget, call: Callable[[], bytes]) -> bytes:
        budget.check()
        intent = self._journal.begin(budget.run_id, operation)
        result = call()
        self._journal.acknowledge(intent)
        budget.check()
        return result

    def _baseline(self, operation: Mutation | None = None) -> BoundLibvirtControl:
        expected = (*_VIRSH, "snapshot-revert", self.lab.binding.domain_uuid, self.lab.binding.snapshot_name)

        def run(argv: tuple[str, ...], limit: int, budget: Budget) -> bytes:
            if argv[:len(_READ_VIRSH)] == _READ_VIRSH:
                return self._runner(argv, limit, budget)
            if operation in (Mutation.RESTORE, Mutation.RESET) and argv == expected:
                return self._change(operation, budget, lambda: self._runner(argv, limit, budget))
            raise ContainmentRejected("Unexpected libvirt call from the Blackout baseline adapter")

        return BoundLibvirtControl(self.lab.binding, self.lab.storage, runner=run)

    def verify_idle(self, budget: Budget) -> bool:
        self._journal.require_settled()
        self._baseline()._offline_storage(budget)
        return True

    def restore(self, budget: Budget) -> None:
        self._prepared = None
        self._journal.require_settled()
        self._baseline(Mutation.RESTORE).restore_offline(budget)

    def _snapshot(self, budget: Budget) -> bytes:
        binding = self.lab.binding
        current = self._domain(("snapshot-current", "--name"), budget)
        expected = binding.snapshot_name.encode("ascii")
        if current not in (expected, expected + b"\n"):
            raise ContainmentRejected("The original Blackout snapshot is no longer current")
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

    def _digest_definition(self, budget: Budget, inactive: bytes, snapshot: bytes) -> str:
        return verify_defined_smoke_xml(
            self.lab.binding, baseline_xml=self.lab.baseline_xml, snapshot_xml=snapshot,
            boot_policy=self.lab.boot, run_id=budget.run_id, observed_xml=inactive,
        )

    def prepare_start(self, budget: Budget) -> PausedSmokeFacts:
        self._prepared = None
        self._journal.require_settled()
        if not self._journal.acknowledged(budget.run_id, Mutation.RESTORE):
            raise ContainmentRejected("Paused start requires the same run's restored baseline")
        blank = self._baseline()
        before = blank._offline_storage(budget)
        snapshot = self._snapshot(budget)
        logger = self._inspect_logger(budget)
        prepared = prepare_smoke_definition(
            self.lab.binding, baseline_xml=self.lab.baseline_xml, snapshot_xml=snapshot,
            boot_policy=self.lab.boot, run_id=budget.run_id,
        )
        directory = LogIdentity(prepared.boot.directory_filesystem_device, prepared.boot.directory_inode)
        self._journal.enroll(budget.run_id, output=prepared.output_identity, directory=directory)
        self._same_storage(before, blank._offline_storage(budget))
        self._change(Mutation.DEFINE_SMOKE, budget, lambda: self._define(prepared.submitted_xml, budget))
        reason, _, active = self._status(budget)
        if active is not None or not reason.startswith(b"shut off ("):
            raise ContainmentRejected("The direct-boot definition did not preserve cold startup")
        snapshot = self._snapshot(budget)
        digest = self._digest_definition(budget, self._inactive(budget), snapshot)
        self._journal.pin_definition(budget.run_id, digest)
        self._same_storage(before, blank._inspect_storage(self.lab.binding, self.lab.storage))
        enrolled = SmokeEnrollment(
            budget.run_id, self.lab.binding, self.lab.baseline_xml, digest, self.lab.boot, prepared.boot,
            self.lab.qemu, self.lab.log, logger, prepared.output_path, prepared.output_identity,
        )
        self._change(Mutation.START_PAUSED, budget, lambda: self._runner(
            (*_VIRSH, "start", "--domain", self.lab.binding.domain_uuid, "--paused"), _MAX_INFO_BYTES, budget,
        ))
        facts = self._admission(enrolled, budget)
        self._journal.pin_process(budget.run_id, _generation(facts.qemu))
        self._prepared = enrolled, facts
        return facts

    @staticmethod
    def _same_storage(before: StorageReceipt, after: StorageReceipt) -> None:
        if (after.qcow2, after.filesystem_device, after.inode, after.owner_uid) != (
            before.qcow2, before.filesystem_device, before.inode, before.owner_uid
        ):
            raise ContainmentRejected("Offline Blackout storage changed during direct-boot preparation")

    def _inspect_logger(self, budget: Budget) -> VirtlogdFacts:
        budget.check()
        return inspect_virtlogd(self.lab.log)

    def _admission(self, enrolled: SmokeEnrollment, budget: Budget) -> PausedSmokeFacts:
        try:
            return PausedSmokeAdmission(partial(self._runner, budget=budget)).check(enrolled, budget)
        except PreflightError as exc:
            budget.check()
            raise ContainmentRejected("The paused Blackout smoke admission check failed") from exc

    def resume(self, budget: Budget, facts: PausedSmokeFacts) -> None:
        prepared, self._prepared = self._prepared, None
        self._journal.require_settled()
        if prepared is None or prepared[1] != facts or facts.run_id != budget.run_id:
            raise ContainmentRejected("Resume requires the fresh same-run paused admission record")
        if self._admission(prepared[0], budget) != facts:
            raise ContainmentRejected("Paused smoke admission changed before resume")
        self._change(Mutation.RESUME, budget, lambda: self._runner(
            (*_VIRSH, "resume", self.lab.binding.domain_uuid), _MAX_INFO_BYTES, budget,
        ))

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
                raise ContainmentRejected("The observed smoke run changed identity or stopped running")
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
            raise ContainmentRejected("The run-specific inactive Blackout definition changed")
        if active is not None:
            validate_probe_from_baseline(
                self.lab.binding, baseline_xml=self.lab.baseline_xml, snapshot_xml=snapshot,
                inactive_xml=inactive, inactive_sha256=digest, kernel_path=self.lab.boot.kernel.path,
                initrd_path=self.lab.boot.initrd.path, output_path=smoke_console_path(self.lab.boot, budget.run_id),
                active_xml=self._domain(("dumpxml",), budget, _MAX_XML_BYTES), active_id=active,
            )

    def stop(self, budget: Budget) -> None:
        self._prepared = None
        self._journal.require_settled()
        reason, name, active = self._status(budget)
        inactive = self._inactive(budget)
        if active is None and sha256(inactive).hexdigest() == self.lab.binding.domain_xml_sha256:
            self.verify_idle(budget)
            return
        identity = self._journal.identity(budget.run_id)
        if identity is None or not self._journal.acknowledged(budget.run_id, Mutation.DEFINE_SMOKE):
            raise RecoveryRequired("The observed domain has no acknowledged same-run smoke definition")
        self._check_owned_profile(budget, identity, inactive, active=active)
        if active is None:
            return
        if not self._journal.acknowledged(budget.run_id, Mutation.START_PAUSED):
            raise RecoveryRequired("The active domain has no acknowledged same-run startup")
        if identity.process is None and (
            reason != b"paused (user)" or self._journal.acknowledged(budget.run_id, Mutation.RESUME)
        ):
            raise RecoveryRequired("An unpinned Blackout process may be stopped only while initially paused")
        runtime = self._active_runtime(name, active, budget)
        process = _generation(runtime)
        if identity.process is not None and process != identity.process:
            raise RecoveryRequired("The active QEMU generation differs from the enrolled run")
        final, last_name, last_active = self._status(budget)
        if last_active is None:
            self._check_owned_profile(budget, identity, self._inactive(budget))
            return
        if (final, last_name, last_active) != (reason, name, active) or self._active_runtime(name, active, budget) != runtime:
            raise RecoveryRequired("The smoke domain changed during stop verification")
        if identity.process is None:
            self._journal.pin_process(budget.run_id, process)
        self._change(Mutation.STOP, budget, lambda: self._runner(
            (*_VIRSH, "destroy", self.lab.binding.domain_uuid), _MAX_INFO_BYTES, budget,
        ))
        self._require_off(budget)
        self._check_owned_profile(budget, identity, self._inactive(budget))

    def _require_off(self, budget: Budget) -> None:
        if self._status(budget)[2] is not None:
            raise RecoveryRequired("Blackout cleanup requires a powered-off owned domain")

    def _active_runtime(self, name: str, active: int, budget: Budget) -> QemuRuntimeFacts:
        budget.check()
        return inspect_qemu_runtime(
            self.lab.binding, domain_name=name, active_id=active,
            kernel_path=self.lab.boot.kernel.path, initrd_path=self.lab.boot.initrd.path, policy=self.lab.qemu,
        )

    def capture(self, budget: Budget, *, expected_log: VirtlogdFacts | None = None) -> ConsoleCaptureResult | None:
        self._journal.require_settled()
        identity = self._journal.identity(budget.run_id)
        if identity is None:
            return None
        self._require_off(budget)
        if expected_log is not None and self._inspect_logger(budget) != expected_log:
            raise ContainmentRejected("Virtlogd identity changed before console capture")
        capture = recover_smoke_console(
            self.lab.boot, budget.run_id, expected_identity=identity.output, directory_identity=identity.directory,
        )
        self._require_off(budget)
        if expected_log is not None and self._inspect_logger(budget) != expected_log:
            raise ContainmentRejected("Virtlogd identity changed during console capture")
        return capture

    def reset(self, budget: Budget) -> None:
        self._journal.require_settled()
        self._require_off(budget)
        inactive = self._inactive(budget)
        blank = self._baseline(Mutation.RESET)
        if sha256(inactive).hexdigest() != self.lab.binding.domain_xml_sha256:
            identity = self._journal.identity(budget.run_id)
            if identity is None or not self._journal.acknowledged(budget.run_id, Mutation.DEFINE_SMOKE):
                raise RecoveryRequired("Reset requires the owned smoke definition or the pinned blank baseline")
            self._check_owned_profile(budget, identity, inactive)
            blank._inspect_storage(self.lab.binding, self.lab.storage)
            self._change(Mutation.DEFINE_BLANK, budget, lambda: self._define(self.lab.baseline_xml, budget))
        blank.restore_offline(budget)
