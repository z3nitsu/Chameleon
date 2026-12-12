# SPDX-License-Identifier: GPL-3.0-or-later
"""Controller backend for the reviewed zero-NIC network smoke fixture."""

from .controller import Budget, ContainmentReceipt, ContainmentRejected, EvidenceStatus, RunSpec
from .fixture_receipts import FixtureId
from .network_smoke_control import NetworkSmokeLibvirtControl, PausedNetworkSmokeFacts
from .network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_DIGESTS, NETWORK_SMOKE_FIXTURE_SHA256
from .network_smoke_evidence import network_smoke_collection_profile
from .network_smoke_resources import zero_nic_collector_profiles
from .network_smoke_store import NetworkSmokeEvidenceStore
from .replay import ReplayError, ReplayLab, ReplayPlan
from .smoke_control import _generation
from .smoke_resource_sampling import resource_sampler
from .worlds import WorldPlan, validate_world


def network_smoke_run_spec(world: WorldPlan, *, fixture_sha256: str = NETWORK_SMOKE_FIXTURE_SHA256) -> RunSpec:
    """Authorize the pinned network fixture in a canonical Blackout world."""
    if not isinstance(world, WorldPlan):
        raise ContainmentRejected("Zero-NIC network smoke requires a validated world")
    effective = world.settings()
    if validate_world(effective) != world or effective["name"] != "blackout":
        raise ContainmentRejected("Zero-NIC network smoke requires the canonical Blackout profile")
    if type(fixture_sha256) is not str or fixture_sha256 not in NETWORK_SMOKE_FIXTURE_DIGESTS:
        raise ContainmentRejected("Network smoke requires an exact reviewed fixture digest")
    return RunSpec(FixtureId.NETWORK, fixture_sha256, world.sha256, world.timeout_seconds)


def network_smoke_replay_spec(
    plan: ReplayPlan, lab: ReplayLab, *, fixture_sha256: str = NETWORK_SMOKE_FIXTURE_SHA256,
) -> RunSpec:
    """Check a verified source against the enrolled deployment and collection policy."""
    if plan.lab != lab:
        raise ReplayError("The source experiment requires a different network smoke deployment or baseline")
    try:
        spec = network_smoke_run_spec(plan.world, fixture_sha256=fixture_sha256)
    except (ContainmentRejected, ValueError) as exc:
        raise ReplayError("The source world is unavailable in the zero-NIC network smoke profile") from exc
    if plan.run_spec() != spec:
        raise ReplayError("The source fixture differs from the pinned network smoke fixture")
    profile = network_smoke_collection_profile(fixture_sha256)
    profiles = zero_nic_collector_profiles(fixture_sha256)
    if plan.collectors not in profiles or plan.required_coverage != profile.required_coverage:
        raise ReplayError("The source collectors or coverage differ from the network smoke policy")
    return spec


class NetworkSmokeBackend:
    """Connect explicit run admission, attributed console capture, and terminal evidence."""

    def __init__(
        self, control: NetworkSmokeLibvirtControl, evidence: NetworkSmokeEvidenceStore, world: WorldPlan,
        *, replay_of: str | None = None, replay_source_manifest_sha256: str | None = None,
        capture_resources: bool = False,
    ) -> None:
        if type(capture_resources) is not bool:
            raise ValueError("Network smoke resource capture requires an explicit Boolean setting")
        self._control = control
        self._evidence = evidence
        self._world = world
        self._spec = network_smoke_run_spec(world, fixture_sha256=control.lab.image.fixture_sha256)
        self._replay_of = replay_of
        self._replay_source_manifest_sha256 = replay_source_manifest_sha256
        self._capture_resources = capture_resources
        self._paused: PausedNetworkSmokeFacts | None = None
        self._resumed: PausedNetworkSmokeFacts | None = None

    def validate(self, spec: RunSpec, budget: Budget) -> None:
        budget.check()
        if spec != self._spec:
            raise ContainmentRejected("Requested fixture or world differs from the reviewed zero-NIC network run")

    def verify_idle(self, budget: Budget) -> bool:
        return self._control.verify_idle(budget)

    def restore(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        self._paused = self._resumed = None
        self._control.restore(budget)

    def apply_world(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        if self._control.verify_idle(budget) is not True:
            raise ContainmentRejected("The zero-NIC world requires the verified blank baseline")

    def prepare_collection(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        lab = self._control.lab
        self._evidence.reserve(
            budget.run_id, spec=spec, world=self._world, lab_binding_sha256=lab.sha256,
            vm_uuid=lab.binding.domain_uuid, snapshot_name=lab.binding.snapshot_name,
            baseline_sha256=lab.binding.snapshot_xml_sha256, replay_of=self._replay_of,
            replay_source_manifest_sha256=self._replay_source_manifest_sha256, capture_resources=self._capture_resources,
        )

    def _receipt(self, spec: RunSpec, facts: PausedNetworkSmokeFacts) -> ContainmentReceipt:
        lab = self._control.lab
        if facts.binding_sha256 != lab.binding.sha256:
            raise ContainmentRejected("Paused network smoke facts belong to a different baseline")
        return ContainmentReceipt(facts.run_id, lab.lab_id, lab.sha256, spec.fixture_sha256, spec.world_sha256, True)

    def prepare_start(self, spec: RunSpec, budget: Budget) -> ContainmentReceipt:
        self.validate(spec, budget)
        facts = self._control.prepare_start(budget)
        receipt = self._receipt(spec, facts)
        if receipt.run_id != budget.run_id:
            raise ContainmentRejected("Paused network smoke facts belong to a different run")
        if self._capture_resources:
            self._evidence.stage_zero_nic_admission(budget.run_id, _generation(facts.qemu))
        self._paused = facts
        return receipt

    def observe(self, spec: RunSpec, receipt: ContainmentReceipt, budget: Budget) -> int:
        self.validate(spec, budget)
        facts, self._paused = self._paused, None
        if facts is None or receipt != self._receipt(spec, facts) or facts.run_id != budget.run_id:
            raise ContainmentRejected("Resume requires the current same-run network smoke receipt")
        sample = None
        if self._capture_resources:
            sample = resource_sampler(budget, self._evidence.stage_zero_nic_resources, expected=_generation(facts.qemu))
        self._control.resume(budget, facts)
        self._resumed = facts
        graceful = self._control.wait_for_shutdown(budget, on_running=sample)
        capture = self._control.capture_admitted(budget, facts)
        observation = self._evidence.stage_capture(budget.run_id, capture, interrupted=not graceful)
        if not graceful or observation.exit_code is None:
            raise RuntimeError("Network smoke exit could not be confirmed after guest shutdown")
        return observation.exit_code

    def stop(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        self._paused = None
        self._control.stop(budget)

    def finalize(self, spec: RunSpec, budget: Budget, *, interrupted: bool) -> EvidenceStatus:
        self.validate(spec, budget)
        if self._evidence.has_capture(budget.run_id):
            return self._evidence.observation(budget.run_id, interrupted=interrupted).evidence_status
        facts = self._resumed
        if facts is None or facts.run_id != budget.run_id:
            # Recovery can publish committed observations without re-attributing an old console.
            return EvidenceStatus.UNAVAILABLE
        capture = self._control.capture_admitted(budget, facts)
        return self._evidence.stage_capture(budget.run_id, capture, interrupted=True).evidence_status

    def reset(self, spec: RunSpec, budget: Budget) -> None:
        self.validate(spec, budget)
        self._control.reset(budget)
        self._resumed = None
