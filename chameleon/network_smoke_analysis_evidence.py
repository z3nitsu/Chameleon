# SPDX-License-Identifier: GPL-3.0-or-later
"""Rebuild the analysis capture of a reviewed network smoke fixture."""

from .controller import CleanupStatus, EvidenceStatus, Outcome
from .evidence import EvidenceBundle, EvidenceError
from .events import Event
from .fixture_receipts import FixtureId
from .network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_DIGESTS
from .network_smoke_evidence import (
    _CAPTURE_INCOMPLETE_LIMITATION, _CONSOLE_ID, _EXIT_UNVERIFIED_LIMITATION, _INTERRUPTED_LIMITATION,
    _NO_CONSOLE_LIMITATION, _STDOUT_ID, _TRACE_ID, _WAIT_ID,
    NETWORK_SMOKE_CONSOLE_COLLECTOR, _assess_network_smoke_console, network_smoke_collection_profile,
)
from .network_smoke_resources import ZERO_NIC_ADMISSION, read_zero_nic_resource_events
from .network_smoke_store import _claims_paired_run, _retained_bytes, claims_zero_nic_resource_evidence, has_paired_provenance
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES


class NetworkSmokeAnalysisEvidenceError(EvidenceError):
    """The sealed analysis observations disagree with the reviewed capture."""


def _verify_optional_samples(bundle: EvidenceBundle, events: tuple[Event, ...]) -> None:
    if claims_zero_nic_resource_evidence(bundle):
        read_zero_nic_resource_events(bundle, verified_events=events)


def verify_completed_network_smoke_analysis(bundle: EvidenceBundle, events: tuple[Event, ...]) -> bytes:
    """Verify the full analysis projection and return the original framed stdout."""
    _verify_optional_samples(bundle, events)
    streams = _verified_analysis_streams(bundle, events, require_completed=True)
    return streams[_STDOUT_ID][1]


def verify_retained_network_smoke_analysis(bundle: EvidenceBundle, events: tuple[Event, ...]) -> None:
    """Check a selected analysis profile without requiring an interrupted run to have finished."""
    _verified_analysis_streams(bundle, events, require_completed=bundle.manifest.outcome is Outcome.COMPLETED)


def _verified_analysis_streams(
    bundle: EvidenceBundle, events: tuple[Event, ...], *, require_completed: bool,
) -> dict[str, tuple[str, bytes]]:
    manifest = bundle.manifest
    run = manifest.run
    fixture_sha256 = run.to_dict()["fixture"]["sha256"]
    profile = network_smoke_collection_profile(fixture_sha256)
    if (
        run.fixture_id != FixtureId.NETWORK or run.required_coverage != profile.required_coverage
        or not {(collector.id, collector.version) for collector in profile.collectors}.issubset(run.collectors)
    ):
        raise NetworkSmokeAnalysisEvidenceError("The retained bundle lacks the reviewed network smoke analysis profile")
    if require_completed and (
        manifest.outcome is not Outcome.COMPLETED or manifest.cleanup is not CleanupStatus.VERIFIED
        or manifest.evidence_status is not EvidenceStatus.COMPLETE or manifest.exit_code not in (0, 1)
        or {_CAPTURE_INCOMPLETE_LIMITATION, _EXIT_UNVERIFIED_LIMITATION, _INTERRUPTED_LIMITATION}.intersection(manifest.limitations)
    ):
        raise NetworkSmokeAnalysisEvidenceError("Analysis readback requires completed observations and verified cleanup")

    console = None
    if require_completed or any(item.artifact_id == _CONSOLE_ID for item in manifest.artifacts):
        console = _retained_bytes(bundle, _CONSOLE_ID, MAX_SMOKE_CONSOLE_BYTES)
    if (console is None) != (_NO_CONSOLE_LIMITATION in manifest.limitations):
        raise NetworkSmokeAnalysisEvidenceError("The retained analysis console disagrees with its capture limitation")
    # A retained prefix can contain a full set of frames. Preserve the original
    # capture disposition when reconstructing a noncompleted experiment.
    observed = _assess_network_smoke_console(
        run.experiment_id, console,
        console_eof=console is not None and _CAPTURE_INCOMPLETE_LIMITATION not in manifest.limitations,
        interrupted=_INTERRUPTED_LIMITATION in manifest.limitations, fixture_sha256=fixture_sha256,
    )
    observation = observed.observation
    if (
        (require_completed and observation.evidence is not EvidenceStatus.COMPLETE)
        or (manifest.exit_code is not None and observation.exit_code != manifest.exit_code)
        or (observation.exit_code is not None and _EXIT_UNVERIFIED_LIMITATION in manifest.limitations)
    ):
        raise NetworkSmokeAnalysisEvidenceError("The original analysis console disagrees with the recorded exit or coverage")
    if profile.measurement and (
        (require_completed and observation.measurement is None)
        or not set(observation.limitations).issubset(manifest.limitations)
    ):
        raise NetworkSmokeAnalysisEvidenceError("The original analysis console disagrees with the DNS measurement observations")

    sources = {collector.id for collector in profile.collectors}
    expected = {name: (collector, raw) for name, collector, raw in observed.artifacts}
    stream_names = {_CONSOLE_ID, _STDOUT_ID, _TRACE_ID, _WAIT_ID}
    retained = {record.artifact_id: record for record in manifest.artifacts
                if record.collector_id in sources or record.artifact_id in stream_names}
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
    return expected


def verify_ordinary_network_smoke_analysis(bundle: EvidenceBundle, events: tuple[Event, ...]) -> None:
    """Check the ordinary v1 and files profiles for both zero-NIC and paired runs."""
    manifest = bundle.manifest
    run = manifest.run
    digest = run.to_dict()["fixture"]["sha256"]
    if digest not in NETWORK_SMOKE_FIXTURE_DIGESTS:
        return
    _verify_optional_samples(bundle, events)
    names = {record.artifact_id for record in manifest.artifacts}
    collectors = dict(run.collectors)
    complete = manifest.outcome is Outcome.COMPLETED or manifest.evidence_status is EvidenceStatus.COMPLETE
    if _CONSOLE_ID not in names and complete and (
        NETWORK_SMOKE_CONSOLE_COLLECTOR.id in collectors or _claims_paired_run(collectors, names)
    ):
        raise NetworkSmokeAnalysisEvidenceError("A complete managed analysis requires its original console")
    # Partial standalone trace and receipt imports can declare the same collectors.
    # Managed runs also retain admission records, coverage or a capture disposition.
    sources = {item.id for item in network_smoke_collection_profile(digest).collectors}
    if (
        _CONSOLE_ID in names or ZERO_NIC_ADMISSION in names or has_paired_provenance(names)
        or _NO_CONSOLE_LIMITATION in manifest.limitations
        or any(scope.collector_id in sources for scope in manifest.coverage)
    ):
        verify_retained_network_smoke_analysis(bundle, events)
