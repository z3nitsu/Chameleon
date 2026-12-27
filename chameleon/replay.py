# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare immutable replay requirements from verified local evidence."""

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import cast

from .blackout_observation_evidence import BlackoutObservationEvidenceError
from .controller import SYNTHETIC_COMPARISON_FIXTURE, CleanupStatus, EvidenceStatus, Outcome, RunSpec
from .ethernet_broker_inventory import verify_ethernet_broker_observations
from .events import EventType
from .evidence import EvidenceBundle, EvidenceError
from .evidence_manifest import _SHA256
from .network_environment import NetworkEnvironmentPlan
from .network_smoke_analysis_evidence import (
    verify_completed_network_smoke_analysis, verify_ordinary_network_smoke_analysis,
)
from .observation_verification import verify_recorded_collectors
from .paired_dns_measurement_evidence import claims_paired_dns_measurement, verify_paired_dns_measurement_evidence
from .worlds import WorldPlan, validate_recorded_world


class ReplayError(EvidenceError):
    """A source experiment is ineligible for replay preparation."""


@dataclass(frozen=True, slots=True)
class ReplayLab:
    """The exact lab identity a later replay admission must verify."""

    binding_sha256: str
    vm_uuid: str
    snapshot_name: str
    baseline_sha256: str


@dataclass(frozen=True, slots=True)
class ReplayPlan:
    """Recorded replay inputs for subsequent controller admission."""

    source_experiment_id: str
    source_manifest_sha256: str
    fixture_id: str
    fixture_sha256: str
    world: WorldPlan
    lab: ReplayLab
    collectors: tuple[tuple[str, str], ...]
    required_coverage: tuple[tuple[str, EventType], ...]
    network_environments: tuple[tuple[str, NetworkEnvironmentPlan], ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Return a portable description available for admission review."""
        document: dict[str, object] = {
            "schema_version": 2 if self.network_environments else 1,
            "scope": "preparation-only",
            "source_experiment_id": self.source_experiment_id,
            "source_manifest_sha256": self.source_manifest_sha256,
            "fixture": {"id": self.fixture_id, "sha256": self.fixture_sha256},
            "world": self.world.settings(),
            "world_sha256": self.world.sha256,
            "lab": asdict(self.lab),
            "collectors": [{"id": identifier, "version": version} for identifier, version in self.collectors],
            "required_coverage": [
                {"collector_id": identifier, "event_type": kind.value} for identifier, kind in self.required_coverage
            ],
        }
        if self.network_environments:
            plans = {plan.sha256: plan for _, plan in self.network_environments}
            document["network_environments"] = self.network_environment_references()
            document["network_plans"] = [
                {"plan_sha256": digest, "plan": plan.settings()} for digest, plan in sorted(plans.items())
            ]
        return document

    def network_environment_references(self) -> list[dict[str, str]]:
        """Return the instance-to-plan bindings without repeating the plan definitions."""
        return [{"instance_id": instance, "plan_sha256": plan.sha256} for instance, plan in self.network_environments]

    def run_spec(self) -> RunSpec:
        """Return the fixture and world inputs used by the controller."""
        return RunSpec(self.fixture_id, self.fixture_sha256, self.world.sha256, self.world.timeout_seconds)


def prepare_replay(root: Path, source_experiment_id: str, *, manifest_sha256: str | None = None) -> ReplayPlan:
    """Check the source bundle and freeze its fixture, world, and lab requirements."""
    return prepare_bundle_replay(EvidenceBundle.open(root, source_experiment_id), manifest_sha256=manifest_sha256)


def prepare_bundle_replay(
    bundle: EvidenceBundle, *, manifest_sha256: str | None = None, require_network_smoke_analysis: bool = False,
) -> ReplayPlan:
    """Freeze replay inputs, with analysis readback when required by a managed caller."""
    manifest = bundle.manifest
    source_manifest = manifest.sha256
    if manifest_sha256 is not None:
        if type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None:
            raise ReplayError("Replay requires a lowercase source manifest SHA-256")
        if manifest_sha256 != source_manifest:
            raise ReplayError("The replay source manifest does not match the selected SHA-256")
    if manifest.run.fixture_id == SYNTHETIC_COMPARISON_FIXTURE:
        raise ReplayError("Synthetic comparison examples cannot be replayed")
    if manifest.outcome is not Outcome.COMPLETED:
        raise ReplayError("Replay requires a completed source experiment")
    if (
        manifest.evidence_status is not EvidenceStatus.COMPLETE
        or manifest.cleanup is not CleanupStatus.VERIFIED
        or manifest.exit_code is None
    ):
        raise ReplayError("Replay requires complete evidence, verified cleanup, and an observed fixture exit code")
    run = manifest.run
    events = bundle.verify()
    inventory = verify_ethernet_broker_observations(bundle, events)
    if claims_paired_dns_measurement(run):
        try:
            verify_paired_dns_measurement_evidence(bundle, events)
        except EvidenceError as exc:
            raise ReplayError("Replay source paired DNS measurement evidence failed verification") from exc
    elif require_network_smoke_analysis:
        try:
            verify_completed_network_smoke_analysis(bundle, events)
        except EvidenceError as exc:
            raise ReplayError("Replay source zero-NIC analysis evidence failed verification") from exc
    else:
        try:
            verify_ordinary_network_smoke_analysis(bundle, events)
        except EvidenceError as exc:
            raise ReplayError("Replay source zero-NIC or paired analysis evidence failed verification") from exc
    try:
        verify_recorded_collectors(bundle, events, for_replay=True)
    except BlackoutObservationEvidenceError as exc:
        raise ReplayError("Replay source Blackout observations failed verification") from exc
    except EvidenceError as exc:
        raise ReplayError(str(exc)) from exc

    metadata = run.to_dict()
    fixture = cast(dict[str, str], metadata["fixture"])
    lab = cast(dict[str, str], metadata["lab"])
    return ReplayPlan(
        source_experiment_id=run.experiment_id,
        source_manifest_sha256=source_manifest,
        fixture_id=run.fixture_id,
        fixture_sha256=fixture["sha256"],
        world=validate_recorded_world(metadata["world"]),
        lab=ReplayLab(
            binding_sha256=lab["binding_sha256"],
            vm_uuid=lab["vm_uuid"],
            snapshot_name=lab["snapshot_name"],
            baseline_sha256=lab["baseline_sha256"],
        ),
        collectors=run.collectors,
        required_coverage=run.required_coverage,
        network_environments=tuple(sorted(inventory.plans.items())) if inventory is not None else (),
    )
