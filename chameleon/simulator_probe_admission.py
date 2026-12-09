# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only paused and startup observations of the enrolled simulator probe."""

from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from pathlib import Path

from .boot_artifacts import BootArtifactsReceipt
from .console_capture import LogIdentity
from .controller import Budget
from .probe_profile import validate_simulator_probe_from_baseline
from .qemu_runtime import inspect_simulator_probe_runtime
from .simulator_boot import SimulatorBootEnrollment, SimulatorImageReceipt
from .simulator_console import SimulatorConsoleError, SimulatorConsolePoll, poll_simulator_readiness
from .simulator_probe_definition import _require_image_enrollment, simulator_probe_console_path
from .smoke_admission import _PausedProbeFacts, _ProbeEnrollment, _ProbeObserver
from .virtlogd import inspect_virtlogd
from .virtualization import PreflightError


@dataclass(frozen=True, slots=True)
class SimulatorProbeEnrollment(_ProbeEnrollment):
    """Reviewed same-run host policy and simulator boot enrollment."""

    simulator_boot: SimulatorBootEnrollment
    image: SimulatorImageReceipt


@dataclass(frozen=True, slots=True)
class PausedSimulatorProbeFacts(_PausedProbeFacts):
    """Bound observations for a paused simulator before any resume decision."""

    enrollment_sha256: str
    world_sha256: str
    configuration_sha256: str
    inactive_xml_sha256: str


def _require_enrollment(enrolled: SimulatorProbeEnrollment, budget: Budget) -> None:
    if (
        type(enrolled) is not SimulatorProbeEnrollment or type(enrolled.simulator_boot) is not SimulatorBootEnrollment
        or type(enrolled.boot) is not BootArtifactsReceipt
    ):
        raise PreflightError("Simulator probe requires its reviewed boot enrollment and file receipt")
    _require_image_enrollment(enrolled.boot_policy, enrolled.simulator_boot, enrolled.image, enrolled.boot)
    if type(budget) is not Budget or not isfinite(budget.deadline):
        raise PreflightError("Simulator probe requires a finite stage deadline")
    if (
        budget.run_id != enrolled.run_id
        or enrolled.output_path != simulator_probe_console_path(enrolled.boot_policy, enrolled.run_id)
    ):
        raise PreflightError("Simulator probe requires the current durable run and private console")
    budget.check()


class PausedSimulatorProbeAdmission(_ProbeObserver):
    """Verify the exact simulator probe and observe its fresh private console."""

    def check(self, enrolled: SimulatorProbeEnrollment, budget: Budget) -> PausedSimulatorProbeFacts:
        _require_enrollment(enrolled, budget)
        observed = self._check(
            enrolled, budget, validate_profile=validate_simulator_probe_from_baseline,
            inspect_runtime=inspect_simulator_probe_runtime,
        )
        simulator_boot = enrolled.simulator_boot
        return PausedSimulatorProbeFacts(
            observed.run_id, observed.binding_sha256, observed.active_xml_sha256,
            observed.qemu, observed.boot, observed.log, observed.output_identity,
            simulator_boot.sha256, simulator_boot.world.sha256, simulator_boot.configuration_sha256,
            enrolled.inactive_sha256,
        )


@dataclass(frozen=True, slots=True)
class SimulatorProbeStartupPoll:
    """Retained startup bytes and the paused observation that identifies their run."""

    paused: PausedSimulatorProbeFacts
    console: SimulatorConsolePoll


class SimulatorProbeStartup(_ProbeObserver):
    """Observe local readiness inside the same running zero-NIC probe generation."""

    def poll(
        self, enrolled: SimulatorProbeEnrollment, paused: PausedSimulatorProbeFacts, budget: Budget, *,
        previous: SimulatorProbeStartupPoll | None = None,
    ) -> SimulatorProbeStartupPoll:
        """Poll after the caller has acknowledged resume and while it holds the lab lease."""
        _require_enrollment(enrolled, budget)
        simulator_boot = enrolled.simulator_boot
        if (
            type(paused) is not PausedSimulatorProbeFacts or type(paused.boot) is not BootArtifactsReceipt
            or paused.run_id != enrolled.run_id or paused.binding_sha256 != enrolled.binding.sha256
            or paused.enrollment_sha256 != simulator_boot.sha256 or paused.world_sha256 != simulator_boot.world.sha256
            or paused.configuration_sha256 != simulator_boot.configuration_sha256
            or paused.inactive_xml_sha256 != enrolled.inactive_sha256
            or paused.output_identity != enrolled.output_identity or paused.log != enrolled.log
        ):
            raise PreflightError("Simulator startup requires the same-run paused observation and enrollment")
        _require_image_enrollment(enrolled.boot_policy, simulator_boot, enrolled.image, paused.boot)
        if previous is not None and (type(previous) is not SimulatorProbeStartupPoll or previous.paused != paused):
            raise PreflightError("The previous simulator startup poll belongs to another paused generation")

        self._require_running(enrolled, paused, budget)
        try:
            console = poll_simulator_readiness(
                Path(enrolled.output_path), run_id=enrolled.run_id, world=simulator_boot.world,
                expected_identity=paused.output_identity,
                directory_identity=LogIdentity(paused.boot.directory_filesystem_device, paused.boot.directory_inode),
                owner_uid=enrolled.boot_policy.directory_owner_uid, budget=budget,
                previous=None if previous is None else previous.console,
            )
        except SimulatorConsoleError as exc:
            raise PreflightError("The enrolled simulator startup console could not be verified") from exc
        self._require_running(enrolled, paused, budget)
        return SimulatorProbeStartupPoll(paused, console)

    def _require_running(self, enrolled: SimulatorProbeEnrollment, paused: PausedSimulatorProbeFacts, budget: Budget) -> None:
        domain = self._probe_domain(enrolled.binding, budget, state="running", reason=b"running (unpaused)")
        if sha256(domain.active).hexdigest() != paused.active_xml_sha256:
            raise PreflightError("The active simulator definition changed after paused admission")
        validate_simulator_probe_from_baseline(
            enrolled.binding, baseline_xml=enrolled.baseline_xml, snapshot_xml=domain.snapshot,
            inactive_xml=domain.inactive, inactive_sha256=paused.inactive_xml_sha256,
            kernel_path=enrolled.boot_policy.kernel.path, initrd_path=enrolled.boot_policy.initrd.path,
            output_path=enrolled.output_path, active_xml=domain.active, active_id=domain.active_id,
        )
        if self._qemu(enrolled, domain, budget, inspect_simulator_probe_runtime) != paused.qemu:
            raise PreflightError("The running simulator QEMU generation differs from paused admission")
        budget.check()
        if inspect_virtlogd(enrolled.log_policy) != paused.log:
            raise PreflightError("Virtlogd identity changed during simulator startup")
        budget.check()
