# SPDX-License-Identifier: GPL-3.0-or-later
"""Rebuild the completed analysis capture of a reviewed network smoke fixture."""

from .controller import CleanupStatus, EvidenceStatus, Outcome
from .evidence import EvidenceBundle, EvidenceError
from .events import Event
from .fixture_receipts import FixtureId
from .network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_DIGESTS
from .network_smoke_evidence import (
    _CAPTURE_INCOMPLETE_LIMITATION, _CONSOLE_ID, _EXIT_UNVERIFIED_LIMITATION, _INTERRUPTED_LIMITATION, _STDOUT_ID,
    _assess_network_smoke_console, network_smoke_collection_profile,
)
from .network_smoke_store import _claims_paired_run, _retained_bytes
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES


class NetworkSmokeAnalysisEvidenceError(EvidenceError):
    """The sealed analysis observations disagree with the reviewed capture."""


def verify_completed_network_smoke_analysis(bundle: EvidenceBundle, events: tuple[Event, ...]) -> bytes:
    """Verify the full analysis projection and return the original framed stdout."""
    manifest = bundle.manifest
    run = manifest.run
    fixture_sha256 = run.to_dict()["fixture"]["sha256"]
    profile = network_smoke_collection_profile(fixture_sha256)
    if (
        run.fixture_id != FixtureId.NETWORK or run.required_coverage != profile.required_coverage
        or not {(collector.id, collector.version) for collector in profile.collectors}.issubset(run.collectors)
    ):
        raise NetworkSmokeAnalysisEvidenceError("The retained bundle lacks the reviewed network smoke analysis profile")
    if (
        manifest.outcome is not Outcome.COMPLETED or manifest.cleanup is not CleanupStatus.VERIFIED
        or manifest.evidence_status is not EvidenceStatus.COMPLETE or manifest.exit_code not in (0, 1)
        or {_CAPTURE_INCOMPLETE_LIMITATION, _EXIT_UNVERIFIED_LIMITATION, _INTERRUPTED_LIMITATION}.intersection(manifest.limitations)
    ):
        raise NetworkSmokeAnalysisEvidenceError("Analysis readback requires completed observations and verified cleanup")

    console = _retained_bytes(bundle, _CONSOLE_ID, MAX_SMOKE_CONSOLE_BYTES)
    # Use the sealed extent and require agreement with every derived observation below.
    observed = _assess_network_smoke_console(
        run.experiment_id, console, console_eof=True, interrupted=False, fixture_sha256=fixture_sha256,
    )
    observation = observed.observation
    if observation.evidence is not EvidenceStatus.COMPLETE or observation.exit_code != manifest.exit_code:
        raise NetworkSmokeAnalysisEvidenceError("The original analysis console disagrees with the recorded exit or coverage")
    if profile.measurement and (
        observation.measurement is None or not set(observation.limitations).issubset(manifest.limitations)
    ):
        raise NetworkSmokeAnalysisEvidenceError("The original analysis console disagrees with the DNS measurement observations")

    sources = {collector.id for collector in profile.collectors}
    expected = {name: (collector, raw) for name, collector, raw in observed.artifacts}
    retained = {record.artifact_id: record for record in manifest.artifacts
                if record.collector_id in sources or record.artifact_id in expected}
    if retained.keys() != expected.keys() or any(
        retained[name].collector_id != collector or retained[name].size_bytes != len(raw)
        or (name != _CONSOLE_ID and _retained_bytes(bundle, name, len(raw)) != raw)
        for name, (collector, raw) in expected.items()
    ):
        raise NetworkSmokeAnalysisEvidenceError("The sealed analysis streams differ from their original console frames")
    if tuple(event for event in events if event.collector.id in sources) != observed.events or (
        {item for item in manifest.coverage if item.collector_id in sources} != set(observation.coverage)
    ):
        raise NetworkSmokeAnalysisEvidenceError("The sealed analysis events or coverage differ from their original observations")
    return expected[_STDOUT_ID][1]


def verify_ordinary_paired_replay_analysis(bundle: EvidenceBundle, events: tuple[Event, ...]) -> None:
    """Check replay-eligible analysis for the ordinary paired v1 and files profiles."""
    manifest = bundle.manifest
    run = manifest.run
    digest = run.to_dict()["fixture"]["sha256"]
    if digest in NETWORK_SMOKE_FIXTURE_DIGESTS and _claims_paired_run(
        dict(run.collectors), {record.artifact_id for record in manifest.artifacts},
    ):
        verify_completed_network_smoke_analysis(bundle, events)
