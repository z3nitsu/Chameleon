# SPDX-License-Identifier: GPL-3.0-or-later
"""Controller backend for the fixed, reviewed Blackout smoke experiment."""

from .controller import Budget, ContainmentReceipt, ContainmentRejected, EvidenceStatus, RunSpec
from .fixture_receipts import FixtureId
from .replay import ReplayError, ReplayLab, ReplayPlan
from .smoke_admission import PausedSmokeFacts
from .smoke_control import SmokeLab, SmokeLibvirtControl
from .smoke_evidence import FIXTURE_SHA256, SMOKE_COLLECTORS, SMOKE_REQUIRED_COVERAGE, SmokeEvidenceStore
from .worlds import WorldPlan, validate_world


def smoke_run_spec(world: WorldPlan) -> RunSpec:
    """Authorize the reviewed fixture and a strictly validated Blackout world."""
    if not isinstance(world, WorldPlan):
        raise ContainmentRejected("Blackout smoke requires a validated world")
    effective = world.settings()
    if validate_world(effective) != world or effective["name"] != "blackout":
        raise ContainmentRejected("Blackout smoke accepts the canonical zero-NIC world only")
    return RunSpec(FixtureId.BLACKOUT, FIXTURE_SHA256, world.sha256, world.timeout_seconds)


def smoke_replay_spec(plan: ReplayPlan, lab: SmokeLab) -> RunSpec:
    """Verify that the deployed smoke backend can reproduce the recorded inputs."""
    expected_lab = ReplayLab(
        lab.sha256, lab.binding.domain_uuid, lab.binding.snapshot_name, lab.binding.snapshot_xml_sha256,
    )
    if plan.lab != expected_lab:
        raise ReplayError("The source experiment requires a different Blackout deployment or baseline")
    try:
        approved = smoke_run_spec(plan.world)
    except (ContainmentRejected, ValueError) as exc:
        raise ReplayError("The source world is unavailable in the enrolled Blackout backend") from exc
    if plan.run_spec() != approved:
        raise ReplayError("The source fixture differs from the reviewed Blackout smoke fixture")
    collectors = tuple(sorted((collector.id, collector.version) for collector in SMOKE_COLLECTORS))
    if plan.collectors != collectors or plan.required_coverage != tuple(sorted(SMOKE_REQUIRED_COVERAGE)):
        raise ReplayError("The source collector versions or coverage policy differ from the current deployment")
    return approved


class SmokeBackend:
    """Join the native libvirt profile and evidence spool under a controller lease."""

    def __init__(
        self, control: SmokeLibvirtControl, evidence: SmokeEvidenceStore, world: WorldPlan, *,
        replay_of: str | None = None,
    ) -> None:
        self._control = control
        self._evidence = evidence
        self._world = world
        self._spec = smoke_run_spec(world)
        self._replay_of = replay_of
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

    def observe(self, spec: RunSpec, receipt: ContainmentReceipt, budget: Budget) -> int:
        self.validate(spec, budget)
        facts, self._paused = self._paused, None
        if facts is None or receipt != self._receipt(spec, facts) or facts.run_id != budget.run_id:
            raise ContainmentRejected("Execution requires the current same-run Blackout receipt")
        self._control.resume(budget, facts)
        graceful = self._control.wait_for_shutdown(budget)
        capture = self._control.capture(budget, expected_log=facts.log)
        if capture is None:
            raise RuntimeError("The enrolled Blackout console is unavailable after shutdown")
        observation = self._evidence.stage_capture(budget.run_id, capture, interrupted=not graceful)
        if not graceful or observation.exit_code is None:
            raise RuntimeError("Blackout smoke exit could not be confirmed after guest shutdown")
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
            return EvidenceStatus.UNAVAILABLE
        return self._evidence.stage_capture(budget.run_id, capture, interrupted=True).evidence_status

    def reset(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        self._control.reset(budget)
