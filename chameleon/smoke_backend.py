# SPDX-License-Identifier: GPL-3.0-or-later
"""Controller backend for the reviewed Blackout fixtures."""

from time import monotonic_ns

from .blackout_profile import BLACKOUT_FIXTURE_DIGESTS, BLACKOUT_SMOKE_FIXTURE_ID
from .controller import Budget, ContainmentReceipt, ContainmentRejected, EvidenceStatus, RunSpec
from .evidence_manifest import validate_replay_source_manifest
from .qemu_resource_capture import (
    MAX_QEMU_RESOURCE_SAMPLES, QemuResourceCaptureError, encode_qemu_resource_capture,
)
from .qemu_resources import QemuResourceError, QemuResourceObservation, inspect_qemu_resources
from .replay import ReplayError, ReplayLab, ReplayPlan
from .smoke_admission import PausedSmokeFacts
from .smoke_control import SmokeLab, SmokeLibvirtControl
from .smoke_evidence import (
    SmokeEvidenceStore, SmokeResourceWriteError, smoke_collector_profiles, smoke_required_coverage,
)
from .smoke_journal import ProcessGeneration
from .worlds import WorldPlan, validate_world


_RESOURCE_SAMPLE_INTERVAL_NS = 1_000_000_000


def smoke_run_spec(world: WorldPlan, *, fixture_id: str = BLACKOUT_SMOKE_FIXTURE_ID) -> RunSpec:
    """Authorize the reviewed fixture and a strictly validated Blackout world."""
    if not isinstance(world, WorldPlan):
        raise ContainmentRejected("Blackout requires a validated world")
    effective = world.settings()
    if validate_world(effective) != world or effective["name"] != "blackout":
        raise ContainmentRejected("Blackout requires the canonical zero-NIC world")
    if not isinstance(fixture_id, str) or fixture_id not in BLACKOUT_FIXTURE_DIGESTS:
        raise ContainmentRejected("Blackout requires a reviewed fixture ID")
    return RunSpec(fixture_id, BLACKOUT_FIXTURE_DIGESTS[fixture_id], world.sha256, world.timeout_seconds)


def smoke_replay_spec(plan: ReplayPlan, lab: SmokeLab) -> RunSpec:
    """Verify that the deployed smoke backend can reproduce the recorded inputs."""
    expected_lab = ReplayLab(
        lab.sha256, lab.binding.domain_uuid, lab.binding.snapshot_name, lab.binding.snapshot_xml_sha256,
    )
    if plan.lab != expected_lab:
        raise ReplayError("The source experiment requires a different Blackout deployment or baseline")
    try:
        approved = smoke_run_spec(plan.world, fixture_id=lab.fixture_id)
    except (ContainmentRejected, ValueError) as exc:
        raise ReplayError("The source world is unavailable in the enrolled Blackout backend") from exc
    if (plan.fixture_id, plan.fixture_sha256) != (approved.fixture_id, approved.fixture_sha256):
        raise ReplayError("The source fixture differs from the reviewed fixture enrolled for Blackout")
    _replay_capture_policy(plan)
    return approved


def _replay_capture_policy(plan: ReplayPlan) -> tuple[bool, bool]:
    if not isinstance(plan.fixture_id, str) or plan.fixture_id not in BLACKOUT_FIXTURE_DIGESTS:
        raise ReplayError("The source fixture is unavailable in the enrolled Blackout backend")
    profiles = smoke_collector_profiles(plan.fixture_id)
    if plan.required_coverage != tuple(sorted(smoke_required_coverage(plan.fixture_id))) or plan.collectors not in profiles:
        raise ReplayError("The source collector versions or coverage policy differ from the current deployment")
    return profiles[plan.collectors]


def smoke_replay_resources(plan: ReplayPlan) -> bool:
    """Preserve the source run's QEMU resource capture policy."""
    return _replay_capture_policy(plan)[0]


def smoke_replay_lifecycle(plan: ReplayPlan) -> bool:
    """Preserve the source run's controller lifecycle capture policy."""
    return _replay_capture_policy(plan)[1]


class SmokeBackend:
    """Join the native libvirt profile and evidence spool under a controller lease."""

    def __init__(
        self, control: SmokeLibvirtControl, evidence: SmokeEvidenceStore, world: WorldPlan, *,
        replay_of: str | None = None, replay_source_manifest_sha256: str | None = None,
        resource_capture: bool = False, lifecycle_capture: bool = False,
    ) -> None:
        if type(resource_capture) is not bool or type(lifecycle_capture) is not bool:
            raise ValueError("Managed Blackout capture policies must use explicit Boolean values")
        validate_replay_source_manifest(replay_of, replay_source_manifest_sha256)
        self._control = control
        self._evidence = evidence
        self._world = world
        self._spec = smoke_run_spec(world, fixture_id=control.lab.fixture_id)
        self._replay_of = replay_of
        self._replay_source_manifest_sha256 = replay_source_manifest_sha256
        self._resource_capture = resource_capture
        self._lifecycle_capture = lifecycle_capture
        self._paused: PausedSmokeFacts | None = None

    def validate(self, spec: RunSpec, budget: Budget) -> None:
        budget.check()
        if spec != self._spec:
            raise ContainmentRejected("Requested fixture or world differs from the reviewed Blackout run")

    def verify_idle(self, budget: Budget) -> bool:
        return self._control.verify_idle(budget)

    def restore(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        self._paused = None
        self._control.restore(budget)

    def apply_world(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        self._control.verify_idle(budget)

    def prepare_collection(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        lab = self._control.lab
        self._evidence.reserve(
            budget.run_id, spec=spec, world=self._world, lab_binding_sha256=lab.sha256,
            vm_uuid=lab.binding.domain_uuid, snapshot_name=lab.binding.snapshot_name,
            baseline_sha256=lab.binding.snapshot_xml_sha256, replay_of=self._replay_of,
            replay_source_manifest_sha256=self._replay_source_manifest_sha256,
            resource_capture=self._resource_capture, lifecycle_capture=self._lifecycle_capture,
        )

    def _receipt(self, spec: RunSpec, facts: PausedSmokeFacts) -> ContainmentReceipt:
        lab = self._control.lab
        if facts.binding_sha256 != lab.binding.sha256:
            raise ContainmentRejected("Paused Blackout facts belong to a different baseline")
        return ContainmentReceipt(facts.run_id, lab.lab_id, lab.sha256, spec.fixture_sha256, spec.world_sha256, True)

    def prepare_start(self, spec: RunSpec, budget: Budget) -> ContainmentReceipt:
        self.validate(spec, budget)
        facts = self._control.prepare_start(budget)
        self._paused = facts
        return self._receipt(spec, facts)

    def _wait_and_sample(self, budget: Budget) -> bool:
        samples: list[tuple[int, QemuResourceObservation]] = []
        next_sample_ns: int | None = 0

        def sample(process: ProcessGeneration) -> None:
            nonlocal next_sample_ns
            if next_sample_ns is None or len(samples) >= MAX_QEMU_RESOURCE_SAMPLES:
                return
            now = monotonic_ns()
            if now < next_sample_ns:
                return
            next_sample_ns = now + _RESOURCE_SAMPLE_INTERVAL_NS
            try:
                observation = inspect_qemu_resources(pid=process.pid, start_ticks=process.start_ticks)
                entry = (monotonic_ns(), observation)
                if (observation.pid, observation.start_ticks) != (process.pid, process.start_ticks):
                    raise QemuResourceError("Resource observation differs from the admitted process generation")
                capture = encode_qemu_resource_capture((*samples, entry), experiment_id=budget.run_id)
            except (QemuResourceError, QemuResourceCaptureError):
                # Optional resource coverage describes only successfully retained samples.
                return
            budget.check()
            try:
                self._evidence.stage_resources(budget.run_id, capture)
            except SmokeResourceWriteError:
                # A replace may have committed despite losing its acknowledgement.
                next_sample_ns = None
                return
            samples.append(entry)

        return self._control.wait_for_shutdown(budget, on_running=sample)

    def observe(self, spec: RunSpec, receipt: ContainmentReceipt, budget: Budget) -> int:
        self.validate(spec, budget)
        facts, self._paused = self._paused, None
        if facts is None or receipt != self._receipt(spec, facts) or facts.run_id != budget.run_id:
            raise ContainmentRejected("Execution requires the current same-run Blackout receipt")
        self._control.resume(budget, facts)
        graceful = self._wait_and_sample(budget) if self._resource_capture else self._control.wait_for_shutdown(budget)
        capture = self._control.capture(budget, expected_log=facts.log)
        if capture is None:
            raise RuntimeError("The enrolled Blackout console is unavailable after shutdown")
        observation = self._evidence.stage_capture(budget.run_id, capture, interrupted=not graceful)
        if not graceful or observation.exit_code is None:
            raise RuntimeError("Blackout fixture exit could not be confirmed after guest shutdown")
        return observation.exit_code

    def stop(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        self._paused = None
        self._control.stop(budget)

    def finalize(self, spec: RunSpec, budget: Budget, *, interrupted: bool) -> EvidenceStatus:
        self.validate(spec, budget)
        if self._evidence.has_capture(budget.run_id):
            return self._evidence.observation(budget.run_id, interrupted=interrupted).evidence_status
        capture = self._control.capture(budget)
        if capture is None:
            return self._evidence.observation(budget.run_id, interrupted=interrupted).evidence_status
        return self._evidence.stage_capture(budget.run_id, capture, interrupted=True).evidence_status

    def reset(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        self._control.reset(budget)
