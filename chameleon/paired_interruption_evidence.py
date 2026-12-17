# SPDX-License-Identifier: GPL-3.0-or-later
"""Corroborate the two sealed runs used in a paired interruption qualification."""

from hashlib import sha256
from pathlib import Path

from .config import ConfigurationError
from .controller import CleanupStatus, EvidenceStatus, Outcome, Phase, RunRecord
from .controller_status import ControllerStatus, _controller_database, _read_database, inspect_controller_status
from .evidence import EvidenceBundle
from .evidence_manifest import CoverageStatus
from .events import EventType
from .network_smoke_analysis_evidence import verify_ordinary_network_smoke_analysis
from .network_smoke_evidence import _CONSOLE_ID, _INTERRUPTED_LIMITATION, network_smoke_collection_profile
from .network_smoke_store import read_paired_packet_prefix, read_paired_packet_sample
from .paired_dns_capture_evidence import PairedPacketPrefix
from .paired_idle_preflight import PairedIdlePreflight
from .paired_interruption_prefix import require_interruption_profile, verify_interrupted_exchange, verify_reference_exchange
from .paired_network_smoke_backend import PairedNetworkSmokeLab
from .paired_network_smoke_evidence import PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_COLLECTOR
from .paired_launch import PairedQualification
from .paired_startup_journals import verify_paired_startup_journals
from .paired_state import _ANALYSIS_DB, _SIMULATOR_DB
from .pcap import PCAP_COLLECTOR
from .replay import ReplayError, prepare_bundle_replay
from .replay_verification import replay_source_pin, verify_replay_bundles
from .smoke_journal import Mutation, _UNSIGNED_TEXT, _digest
from .world_repeatability_observations import assess_world_repeatability_run


_DNS_TYPES = {EventType.DNS_QUERY, EventType.DNS_RESPONSE}
_GUEST_TYPES = {
    EventType.PROCESS_START, EventType.PROCESS_EXIT, EventType.FIXTURE_EXIT,
    EventType.FILE_CREATE, EventType.FILE_MODIFY, EventType.FILE_DELETE,
}
_PHASES = (
    Phase.VALIDATE, Phase.VERIFY_IDLE, Phase.RESTORE, Phase.APPLY_WORLD, Phase.PREPARE_COLLECTION,
    Phase.VERIFY_LIVE, Phase.EXECUTE, Phase.EXECUTE, Phase.STOP, Phase.FINALIZE, Phase.RESET,
    Phase.VERIFY_IDLE, Phase.FINISH, Phase.PUBLISH,
)


def verify_interruption_order(
    state: Path, reference: str, run_id: str,
) -> tuple[ControllerStatus, ControllerStatus]:
    """Compare the two runs independently in the controller and both role journals."""
    baseline = inspect_controller_status(state, run_id=reference, include_history=True)
    current = inspect_controller_status(state, run_id=run_id, include_history=True)
    if (
        not baseline.history or not current.history or baseline.record is None or current.record is None
        or baseline.record.pending or current.record.pending
        or baseline.record.publication_pending or current.record.publication_pending
        or baseline.history[-1].sequence >= current.history[0].sequence
    ):
        raise ConfigurationError("The settled reference must precede the interruption in the controller journal")
    definitions: set[str] = set()
    generations: set[tuple[int, int]] = set()
    starts: dict[str, list[int]] = {reference: [], run_id: []}
    for name in (_ANALYSIS_DB, _SIMULATOR_DB):
        with (
            _controller_database(state.absolute(), name=name, max_file_bytes=None) as path,
            _read_database(path) as db,
        ):
            # The reference ends with reset, and the interruption starts with restore.
            # Other runs can occupy any gap between those two operations.
            last, first = db.execute(
                "SELECT (SELECT MAX(sequence) FROM mutations WHERE run_id = ?), "
                "(SELECT MIN(sequence) FROM mutations WHERE run_id = ?)",
                (reference, run_id),
            ).fetchone()
            if type(last) is not int or type(first) is not int or not 0 < last < first:
                raise ConfigurationError("The reference must precede the interruption in both role journals")
            rows = db.execute(
                "SELECT run_id, definition_sha256, pid, start_ticks FROM enrollments WHERE run_id IN (?, ?) LIMIT 3",
                (reference, run_id),
            ).fetchall()
            if len(rows) != 2 or {row[0] for row in rows} != {reference, run_id}:
                raise ConfigurationError("Both interruption controls require one enrollment per role")
            try:
                definitions.update(_digest(row[1]) for row in rows)
            except ValueError as exc:
                raise ConfigurationError("Invalid paired fixture definition digest") from exc
            # The individual startup checks validate canonical ticks and the same enrolled boot.
            # A libvirt active ID can change without establishing a new host process.
            for experiment, _, pid, ticks in rows:
                if (
                    type(pid) is not int or not 1 < pid < 2**31
                    or type(ticks) is not str or not _UNSIGNED_TEXT.fullmatch(ticks) or not 0 < int(ticks) < 2**64
                ):
                    raise ConfigurationError("Invalid paired QEMU generation")
                start = int(ticks)
                generations.add((pid, start))
                starts[experiment].append(start)
    # Each inactive XML includes a console path specific to both the role and the run ID.
    if len(definitions) != 4:
        raise ConfigurationError("The reference and interruption require distinct fixture definitions across both roles")
    if len(generations) != 4:
        raise ConfigurationError("The reference and interruption require distinct QEMU generations across both roles")
    if max(starts[reference]) > min(starts[run_id]):
        raise ConfigurationError("QEMU start ticks contradict the reference and interruption journal order")
    return baseline, current


def _require_natural_analysis_shutdown(startup: dict[str, object]) -> None:
    # The checkpoint runs only after wait_for_shutdown confirmed the analysis guest was off.
    # The simulator can still be active and need a provider stop during cleanup.
    if Mutation.STOP in startup["roles"]["analysis"]["acknowledged_operations"]:
        raise ConfigurationError("Both interruption controls require natural analysis shutdown")


def verify_interruption_run(
    state: Path, root: Path, lab: PairedNetworkSmokeLab, record: RunRecord, checkpoint: PairedPacketPrefix,
    *, expected_idle: PairedIdlePreflight | None = None, reference_startup: dict[str, object] | None = None,
) -> dict[str, object]:
    """Compare the sealed bytes to the exact triggering batch and both role journals."""
    if (
        record.pending or record.publication_pending or record.storage_capacity_failure is not None
        or record.outcome is not Outcome.CANCELLED or record.cleanup is not CleanupStatus.VERIFIED
        or record.exit_code is not None or record.evidence is not EvidenceStatus.PARTIAL
        or (record.lab_id, record.lab_binding_sha256, record.spec) != (lab.lab_id, lab.sha256, lab.run_spec)
    ):
        raise ConfigurationError("Interruption requires settled cancellation and partial evidence from this pair")
    verify_interrupted_exchange(checkpoint, lab=lab, run_id=record.run_id)
    status = inspect_controller_status(state, run_id=record.run_id, include_history=True)
    if status.record != record or tuple(row.event.phase for row in status.history or ()) != _PHASES:
        raise ConfigurationError("Interruption requires the original execution and a single settled cleanup")
    bundle = EvidenceBundle.open(root, record.run_id)
    manifest = bundle.manifest
    # The interrupted command enables only DNS in addition to the paired fixture.
    # A selected collector can be absent from events when its first read failed.
    expected = (
        *network_smoke_collection_profile(record.spec.fixture_sha256).collectors,
        PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_COLLECTOR, PCAP_COLLECTOR,
    )
    if set(manifest.run.collectors) != {(collector.id, collector.version) for collector in expected}:
        raise ConfigurationError("Interruption requires the original DNS-only paired collector selection")
    startup = verify_paired_startup_journals(
        state, lab, run_id=record.run_id, manifest_sha256=manifest.sha256, evidence_root=root,
        expected_idle=expected_idle,
    )
    _require_natural_analysis_shutdown(startup)
    if reference_startup is not None and "qualification" in reference_startup:
        if "qualification" not in startup:
            raise ConfigurationError("An interruption after a qualified reference requires a qualified startup")
        baseline = reference_startup["qualification"]["record"]
        current = startup["qualification"]["record"]
        if baseline["finished"]["clock"] != current["finished"]["clock"]:
            raise ConfigurationError("The interruption differs from the reference link clock")
        if baseline["link_started_ns"] >= current["link_started_ns"]:
            raise ConfigurationError("The interruption must follow the reference link inspection")
        if reference_startup["interruption_reference"]["closed_after_ns"] > current["link_started_ns"]:
            raise ConfigurationError("The interruption began before the reference capture closed")
    if (
        manifest.run.to_dict()["replay_of"] is not None
        or [(row["phase"], row["error"]) for row in startup["diagnostics"]] != [(Phase.EXECUTE, "RunCancelled")]
        or not all(
            startup["roles"][role]["resume_acknowledged"]
            and startup["roles"][role]["acknowledged_operations"][-1:] == ["reset"]
            for role in ("analysis", "simulator")
        )
    ):
        raise ConfigurationError("Interruption requires both resumes and resets and only execution cancellation")
    topology = lab.analysis.topology
    retained = read_paired_packet_prefix(bundle, expected_scope=(topology.namespace, topology.analysis_ifindex))
    if retained != checkpoint:
        raise ConfigurationError("The retained packet prefix differs from the triggering batch")
    events = bundle.verify()
    # Standalone partial imports may omit the console. A managed interruption must
    # reconstruct its guest events from the original interrupted console frames.
    if _INTERRUPTED_LIMITATION not in manifest.limitations or not any(
        item.artifact_id == _CONSOLE_ID for item in manifest.artifacts
    ):
        raise ConfigurationError("Interruption requires the original analysis console and interruption marker")
    verify_ordinary_network_smoke_analysis(bundle, events)
    scopes = [item for item in manifest.coverage if item.collector_id == PCAP_COLLECTOR.id]
    if (
        any(event.collector.id == PCAP_COLLECTOR.id for event in events)
        or {event.event_type for event in events} != _GUEST_TYPES
        or {item.event_type for item in scopes} != _DNS_TYPES
        or {item.status for item in scopes} != {CoverageStatus.UNAVAILABLE}
    ):
        raise ConfigurationError("Interruption requires guest observations and unavailable packet coverage")
    try:
        prepare_bundle_replay(bundle, manifest_sha256=manifest.sha256)
    except ReplayError:
        pass
    else:
        raise ConfigurationError("An interrupted run unexpectedly qualified for replay")
    return {
        "run_id": record.run_id, "manifest_sha256": manifest.sha256, "packet_records": retained.packet_records,
        "pcap_sha256": sha256(retained.pcap).hexdigest(), "metadata_sha256": sha256(retained.metadata_bytes).hexdigest(),
        "packet_coverage": CoverageStatus.UNAVAILABLE, "packet_events": 0, "replay_refused": True,
        "guest_events": len(events), "cleanup": record.cleanup, "outcome": record.outcome, "evidence": record.evidence,
    }


def verify_interruption_reference(
    state: Path, root: Path | None, lab: PairedNetworkSmokeLab, run_id: str, pin: str, *,
    qualification: PairedQualification | None = None,
) -> dict[str, object]:
    """Apply the live reference checks to a quiescent copy without contacting a provider."""
    require_interruption_profile(lab)
    startup = verify_paired_startup_journals(
        state, lab, run_id=run_id, manifest_sha256=pin, evidence_root=root, qualification=qualification,
    )
    _require_natural_analysis_shutdown(startup)
    # Startup verification already rejected an omitted root for separate storage.
    evidence = state.absolute() / "evidence" if root is None else root.absolute()
    try:
        details = _reference_exchange(evidence, lab, run_id, pin)
    except ConfigurationError:
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        raise ConfigurationError("Could not verify the original interruption reference evidence") from exc
    return {**startup, "interruption_reference": details, "live_provider_checked": False}


def _reference_exchange(root: Path, lab: PairedNetworkSmokeLab, run_id: str, pin: str) -> dict[str, object]:
    bundle = EvidenceBundle.open(root, run_id)
    prepare_bundle_replay(bundle, manifest_sha256=pin, require_network_smoke_analysis=True)
    if bundle.manifest.run.to_dict()["replay_of"] is not None:
        source, _ = replay_source_pin(bundle, manifest_sha256=pin)
        verify_replay_bundles(EvidenceBundle.open(root, source), bundle)
    topology = lab.analysis.topology
    scope = topology.namespace, topology.analysis_ifindex
    observation = assess_world_repeatability_run(bundle, world=lab.world, manifest_sha256=pin, dns_scope=scope)
    if bundle.manifest.exit_code != 0 or observation["dns"]["status"] != "corroborated":
        raise ConfigurationError("The reference lacks a successful fixture and corroborated enrolled DNS answer")
    capture = read_paired_packet_sample(bundle, expected_scope=scope)
    verify_reference_exchange(capture, lab)
    return {
        "dns": "corroborated", "include_tcp": capture.include_tcp, "pcap_sha256": capture.pcap_sha256,
        "packet_records": capture.packet_records, "kernel_packets": capture.kernel_packets,
        "kernel_drops": capture.kernel_drops, "closed_after_ns": capture.closed.after_ns,
    }


def interruption_report(
    lab: PairedNetworkSmokeLab, reference: str, reference_manifest_sha256: str, result: dict[str, object],
) -> dict[str, object]:
    """Assemble the original qualification report from validated run and optional TAP observations."""
    return {
        "schema_version": 2 if "tap_features" in result else 1, "scope": "paired-packet-interruption", "ok": True,
        "deployment_sha256": lab.sha256, "fixture_sha256": lab.run_spec.fixture_sha256,
        "world_sha256": lab.world.sha256, "reference": reference, "reference_manifest_sha256": reference_manifest_sha256,
        "reference_verified_after_cleanup": True, "idle_verified_after_cleanup": True, **result,
    }
