# SPDX-License-Identifier: GPL-3.0-or-later
"""Manage one reviewed zero-NIC simulator probe under the lab lease."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from functools import partial
from hashlib import sha256
from math import isfinite
from pathlib import PurePosixPath
import sys
from time import monotonic, sleep

from .console_capture import ConsoleCaptureResult
from .controller import Budget, ContainmentRejected
from .evidence_manifest import canonical_json
from .host_link_identity import _boot_id, _open_directory, _require_procfs
from .libvirt_control import CommandRunner, _run_virsh
from .probe_profile import validate_simulator_probe_from_baseline
from .qemu_runtime import QemuRuntimeFacts, inspect_simulator_probe_runtime
from .simulator_boot import SimulatorBootEnrollment, SimulatorImageReceipt
from .simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from .simulator_probe_admission import (
    PausedSimulatorProbeAdmission, PausedSimulatorProbeFacts, SimulatorProbeEnrollment, SimulatorProbeStartup,
    SimulatorProbeStartupPoll,
)
from .simulator_probe_definition import (
    _require_image_enrollment, prepare_simulator_probe_definition, simulator_probe_console_path,
    verify_defined_simulator_probe_xml,
)
from .smoke_control import _DirectBootLab, _DirectBootLibvirtControl, _define_xml, _generation
from .smoke_definition import _PreparedProbeDefinition, _recover_probe_console
from .smoke_journal import Mutation, SmokeJournal, SmokeRunIdentity
from .virtlogd import VirtlogdFacts
from .virtualization import PreflightError


_BEFORE_RESUME = (Mutation.RESTORE, Mutation.DEFINE_SIMULATOR_PROBE, Mutation.START_PAUSED)
_AFTER_RESUME = (*_BEFORE_RESUME, Mutation.RESUME)


def _read_host_boot_id() -> str:
    if sys.platform != "linux":
        raise PreflightError("Managed simulator probes require the enrolled Linux host")
    with ExitStack() as stack:
        proc = _open_directory(stack, "/proc")
        _require_procfs(proc)
        return _boot_id(proc)


@dataclass(frozen=True, slots=True)
class SimulatorProbeLab(_DirectBootLab):
    """Operator-enrolled simulator domain and its reviewed image."""

    simulator_boot: SimulatorBootEnrollment
    image: SimulatorImageReceipt

    def __post_init__(self) -> None:
        _DirectBootLab.__post_init__(self)
        _require_image_enrollment(self.boot, self.simulator_boot, self.image)

    @property
    def sha256(self) -> str:
        # Preserve the digest of existing zero-NIC enrollments.
        image = {key: value for key, value in asdict(self.image).items() if value is not None}
        return sha256(canonical_json({
            "profile": "zero-nic-simulator-probe-v1",
            **self._policy_document(),
            "boot_enrollment_sha256": self.simulator_boot.sha256,
            "image": image,
        })).hexdigest()


@dataclass(frozen=True, slots=True)
class SimulatorProbeQualification:
    """Verified local startup, retained shutdown console, and restored baseline."""

    startup: SimulatorProbeStartupPoll
    console: ConsoleCaptureResult


class SimulatorProbeLibvirtControl(
    _DirectBootLibvirtControl[SimulatorProbeLab, SimulatorProbeEnrollment, PausedSimulatorProbeFacts],
):
    """Operate only the approved simulator probe using the exclusive domain lease."""

    _definition_operation = Mutation.DEFINE_SIMULATOR_PROBE

    def __init__(
        self, lab: SimulatorProbeLab, journal: SmokeJournal, *, operator_authorized: bool,
        runner: CommandRunner = _run_virsh, define: Callable[[bytes, Budget], bytes] = _define_xml,
    ) -> None:
        if operator_authorized is not True or type(lab) is not SimulatorProbeLab:
            raise ContainmentRejected("Simulator probe requires explicit authorization and its enrolled deployment")
        super().__init__(lab, journal, deployment_sha256=lab.sha256, runner=runner, define=define)
        self._running: tuple[SimulatorProbeEnrollment, PausedSimulatorProbeFacts] | None = None
        self._startup: SimulatorProbeStartupPoll | None = None

    def _require_current_boot(self, budget: Budget) -> None:
        if type(budget) is not Budget or not isfinite(budget.deadline):
            raise ContainmentRejected("Simulator probe requires a finite deadline for its current run")
        budget.check()
        self._journal.require_settled()
        self._journal.require_host_boot(budget.run_id, _read_host_boot_id())

    def _before_mutation(self, budget: Budget) -> None:
        self._require_current_boot(budget)

    def restore(self, budget: Budget) -> None:
        self._prepared = self._running = self._startup = None
        if type(budget) is not Budget or not isfinite(budget.deadline):
            raise ContainmentRejected("Simulator probe requires a finite deadline for its current run")
        budget.check()
        self._journal.require_settled()
        if self._journal.acknowledged_operations(budget.run_id):
            raise ContainmentRejected("Simulator probe restore requires a fresh run")
        self._journal.bind_host_boot(budget.run_id, _read_host_boot_id())
        super().restore(budget)

    def prepare_start(self, budget: Budget) -> PausedSimulatorProbeFacts:
        self._require_current_boot(budget)
        if self._journal.acknowledged_operations(budget.run_id) != (Mutation.RESTORE,):
            raise ContainmentRejected("Simulator probe start requires its acknowledged same-run blank restore")
        return super().prepare_start(budget)

    def resume(self, budget: Budget, facts: PausedSimulatorProbeFacts) -> None:
        self._running = self._startup = None
        try:
            self._require_current_boot(budget)
            if self._journal.acknowledged_operations(budget.run_id) != _BEFORE_RESUME:
                raise ContainmentRejected("Simulator probe resume requires its acknowledged paused startup")
            self._running = self._resume(budget, facts)
        finally:
            self._prepared = None

    def poll_startup(
        self, budget: Budget, *, previous: SimulatorProbeStartupPoll | None = None,
    ) -> SimulatorProbeStartupPoll:
        self._require_current_boot(budget)
        running = self._running
        identity = self._journal.identity(budget.run_id)
        if (
            running is None or running[0].run_id != budget.run_id or identity is None
            or identity.process != _generation(running[1].qemu)
            or self._journal.acknowledged_operations(budget.run_id) != _AFTER_RESUME
        ):
            raise ContainmentRejected("Simulator startup requires its acknowledged same-run resume and generation")
        if previous is not None and previous != self._startup:
            raise ContainmentRejected("Simulator startup requires the most recent retained console prefix")

        enrolled, paused = running
        try:
            observed = SimulatorProbeStartup(partial(self._runner, budget=budget)).poll(
                enrolled, paused, budget, previous=self._startup,
            )
        except PreflightError as exc:
            budget.check()
            raise ContainmentRejected("The live simulator startup observation failed") from exc

        self._require_current_boot(budget)
        ready = observed.console.ready
        if ready is not None and (self._startup is None or self._startup.console.ready is None):
            self._journal.record_simulator_ready(
                budget.run_id, boot_enrollment_sha256=paused.enrollment_sha256, world_sha256=paused.world_sha256,
                prefix=observed.console.prefix.data, offset=ready.offset, length=ready.length,
            )
        self._startup = observed
        return observed

    def wait_for_startup(self, budget: Budget) -> SimulatorProbeStartupPoll:
        """Wait for the first verified readiness prefix within the startup deadline."""
        while True:
            observed = self.poll_startup(budget)
            if observed.console.ready is not None:
                return observed
            budget.check()
            sleep(min(0.1, max(0, budget.deadline - monotonic())))

    def stop(self, budget: Budget) -> None:
        self._running = self._startup = None
        self._require_current_boot(budget)
        super().stop(budget)

    def reset(self, budget: Budget) -> None:
        self._prepared = self._running = self._startup = None
        self._require_current_boot(budget)
        super().reset(budget)

    def capture(self, budget: Budget, *, expected_log: VirtlogdFacts | None = None) -> ConsoleCaptureResult | None:
        self._require_current_boot(budget)
        captured = super().capture(budget, expected_log=expected_log)
        ready = self._journal.simulator_ready(budget.run_id)
        if ready is not None and (
            captured is None or not captured.data.startswith(ready.prefix)
        ):
            raise ContainmentRejected("The shutdown console does not retain the accepted startup prefix")
        return captured

    def qualify(self, budget: Budget, *, cleanup_timeout_seconds: float = 30) -> SimulatorProbeQualification:
        """Run one probe while the caller holds the uniquely registered domain lease."""
        if type(cleanup_timeout_seconds) not in (int, float) or not 0 < cleanup_timeout_seconds <= 3600:
            raise ValueError("Simulator probe cleanup budget must be between 0 and 3600 seconds")
        if type(budget) is not Budget or not isfinite(budget.deadline):
            raise ContainmentRejected("Simulator probe qualification requires a finite run deadline")
        budget.check()
        if self._journal.acknowledged_operations(budget.run_id):
            raise ContainmentRejected("Simulator probe qualification requires a fresh run")
        self.verify_idle(budget)
        paused = None
        captured = None
        try:
            self.restore(budget)
            paused = self.prepare_start(budget)
            self.resume(budget, paused)
            startup = self.wait_for_startup(budget)
        finally:
            self._journal.require_settled()
            if self._journal.acknowledged(budget.run_id, Mutation.RESTORE):
                cleanup = Budget(budget.run_id, monotonic() + cleanup_timeout_seconds)
                self.stop(cleanup)
                try:
                    captured = self.capture(cleanup, expected_log=None if paused is None else paused.log)
                finally:
                    self.reset(cleanup)
        if captured is None:
            raise ContainmentRejected("Simulator probe qualification has no retained shutdown console")
        return SimulatorProbeQualification(startup, captured)

    def _prepare_definition(self, budget: Budget, snapshot: bytes) -> _PreparedProbeDefinition:
        return prepare_simulator_probe_definition(
            self.lab.binding, baseline_xml=self.lab.baseline_xml, snapshot_xml=snapshot,
            boot_policy=self.lab.boot, run_id=budget.run_id, simulator_boot=self.lab.simulator_boot, image=self.lab.image,
        )

    def _digest_definition(self, budget: Budget, inactive: bytes, snapshot: bytes) -> str:
        return verify_defined_simulator_probe_xml(
            self.lab.binding, baseline_xml=self.lab.baseline_xml, snapshot_xml=snapshot,
            boot_policy=self.lab.boot, run_id=budget.run_id, observed_xml=inactive,
        )

    def _enroll(
        self, budget: Budget, prepared: _PreparedProbeDefinition, digest: str, logger: VirtlogdFacts,
    ) -> SimulatorProbeEnrollment:
        return SimulatorProbeEnrollment(
            budget.run_id, self.lab.binding, self.lab.baseline_xml, digest, self.lab.boot, prepared.boot,
            self.lab.qemu, self.lab.log, logger, prepared.output_path, prepared.output_identity,
            self.lab.simulator_boot, self.lab.image,
        )

    def _observe_paused(self, enrolled: SimulatorProbeEnrollment, budget: Budget) -> PausedSimulatorProbeFacts:
        return PausedSimulatorProbeAdmission(partial(self._runner, budget=budget)).check(enrolled, budget)

    def _verify_active_definition(
        self, budget: Budget, inactive: bytes, snapshot: bytes, digest: str, active_xml: bytes, active_id: int,
    ) -> None:
        validate_simulator_probe_from_baseline(
            self.lab.binding, baseline_xml=self.lab.baseline_xml, snapshot_xml=snapshot,
            inactive_xml=inactive, inactive_sha256=digest, kernel_path=self.lab.boot.kernel.path,
            initrd_path=self.lab.boot.initrd.path, output_path=simulator_probe_console_path(self.lab.boot, budget.run_id),
            active_xml=active_xml, active_id=active_id,
        )

    def _active_runtime(self, name: str, active: int, budget: Budget) -> QemuRuntimeFacts:
        budget.check()
        return inspect_simulator_probe_runtime(
            self.lab.binding, domain_name=name, active_id=active,
            kernel_path=self.lab.boot.kernel.path, initrd_path=self.lab.boot.initrd.path, policy=self.lab.qemu,
        )

    def _recover_console(self, budget: Budget, identity: SmokeRunIdentity) -> ConsoleCaptureResult:
        return _recover_probe_console(
            self.lab.boot, PurePosixPath(simulator_probe_console_path(self.lab.boot, budget.run_id)),
            expected_identity=identity.output, directory_identity=identity.directory,
            max_bytes=MAX_SIMULATOR_STARTUP_BYTES,
        )
