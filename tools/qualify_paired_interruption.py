# SPDX-License-Identifier: GPL-3.0-or-later
"""Interrupt one enrolled network-smoke collection before final packet statistics."""

import argparse
import json
from pathlib import Path
import sys
from threading import Event
from time import monotonic
from uuid import uuid4

from chameleon.config import ConfigurationError
from chameleon.controller import Budget, RunCancelled
from chameleon.controller_status import inspect_controller_status
from chameleon.evidence_manifest import experiment_id, validate_replay_source_manifest
from chameleon.paired_dns_capture_evidence import PairedPacketPrefix
from chameleon.paired_idle_preflight import PairedIdlePreflight, inspect_idle_paired_lab
from chameleon.paired_interruption_evidence import (
    interruption_report, verify_interruption_reference as _verify_reference, verify_interruption_run as _verify_run,
)
from chameleon.paired_interruption_prefix import require_interruption_profile, verify_interrupted_exchange
from chameleon.paired_lab_config import load_paired_lab
from chameleon.paired_network_smoke_backend import PairedNetworkSmokeLab
from chameleon.paired_network_smoke_session import PairedNetworkSmokeSession
from chameleon.paired_tap_features import (
    TAP_FEATURE_NAMES, LiveTapSample, PairedTapFeatures, TapFeatures, inspect_paired_tap_features,
)
from chameleon.run_cancellation import cancellation_signals


class _InterruptAfterExchange:
    """Request cancellation once, only on the execution budget that owns this checkpoint."""

    def __init__(self, lab: PairedNetworkSmokeLab, cancellation: Event) -> None:
        self._lab = lab
        self._cancellation = cancellation
        self.prefix: PairedPacketPrefix | None = None

    def __call__(self, prefix: PairedPacketPrefix, budget: Budget) -> None:
        if self.prefix is not None or budget.cancellation is not self._cancellation or budget.cancellation is None:
            raise ConfigurationError("The packet trigger needs its original execution budget exactly once")
        budget.check()
        verify_interrupted_exchange(prefix, lab=self._lab, run_id=budget.run_id)
        budget.check()
        self.prefix = prefix
        # Leave the signal handler's Event independent. Reentering its set()
        # lock from a simultaneous SIGTERM could block cleanup.
        raise RunCancelled("The verified DNS exchange reached the packet interruption point")


def _require_settled(state: Path) -> None:
    status = inspect_controller_status(state)
    if status.status != "no-pending-run" or status.lease != "not-observed" or status.record is not None:
        raise ConfigurationError("The paired controller must have no pending work or observed lease")


def _idle(lab: PairedNetworkSmokeLab) -> PairedIdlePreflight:
    return inspect_idle_paired_lab(lab, Budget(uuid4().hex, monotonic() + 60), operator_authorized=True)


def _check_restored(initial: PairedIdlePreflight, final: PairedIdlePreflight, lab: PairedNetworkSmokeLab) -> None:
    if initial.deployment_sha256 != lab.sha256 or final.deployment_sha256 != lab.sha256 or initial.provider != final.provider:
        raise ConfigurationError("The paired provider or deployment changed during qualification")
    # Allocation and observation time may change following a snapshot cycle.
    for before, after in (
        (initial.analysis_storage, final.analysis_storage), (initial.simulator_storage, final.simulator_storage),
    ):
        if (
            before.filesystem_device, before.inode, before.owner_uid, before.qcow2
        ) != (after.filesystem_device, after.inode, after.owner_uid, after.qcow2):
            raise ConfigurationError("A paired disk or its original snapshot changed during qualification")


def _idle_features(lab: PairedNetworkSmokeLab) -> PairedTapFeatures:
    return inspect_paired_tap_features(lab.analysis.topology, Budget(uuid4().hex, monotonic() + 5))


def _tap_report(
    lab: PairedNetworkSmokeLab, prefix: PairedPacketPrefix, before: PairedTapFeatures,
    samples: list[LiveTapSample], after: PairedTapFeatures,
) -> dict[str, object]:
    topology = lab.analysis.topology

    def device(row: TapFeatures) -> dict[str, object]:
        return {
            "ifindex": row.ifindex, "active": row.active, "available": row.available,
            "requested": row.requested, "never_changed": row.fixed,
        }

    def pair(reading: PairedTapFeatures) -> dict[str, object]:
        if (reading.namespace, reading.analysis.ifindex, reading.simulator.ifindex) != (
            topology.namespace, topology.analysis_ifindex, topology.simulator_ifindex,
        ):
            raise ConfigurationError("TAP feature samples require the enrolled namespace and both device indices")
        return {"analysis": device(reading.analysis), "simulator": device(reading.simulator)}

    if not 1 <= len(samples) <= 2 or (len(samples) == 2 and samples[0].drained_records != 0):
        raise ConfigurationError("Expected a running TAP observation and at most one later traffic observation")
    live = []
    previous_end = prefix.before.after_ns
    for index, row in enumerate(samples):
        if (
            row.run_id != prefix.run_id or not previous_end <= row.before_ns < row.after_ns
            or type(row.drained_records) is not int or not index <= row.drained_records <= prefix.packet_records
            or (row.drained_records < prefix.packet_records and row.after_ns > prefix.after.before_ns)
            or (row.drained_records == prefix.packet_records and row.before_ns < prefix.after.after_ns)
        ):
            raise ConfigurationError("TAP sample order or scope differs from the interrupted packet collection")
        live.append({
            "before_ns": row.before_ns, "after_ns": row.after_ns, "drained_records": row.drained_records,
            **pair(row.features),
        })
        previous_end = row.after_ns
    return {
        "scope": "host-tap-features", "selected_names": TAP_FEATURE_NAMES, "clock": "monotonic_ns",
        "idle_before": pair(before), "live": live, "idle_after": pair(after),
    }


def qualify(
    lab_path: Path, state: Path, *, reference: str, manifest_sha256: str, operator_authorized: bool,
    observe_tap_features: bool = False,
) -> dict[str, object]:
    """Run at most one new experiment. Never retry or recover automatically."""
    if operator_authorized is not True or sys.platform != "linux":
        raise ConfigurationError("Paired packet interruption requires explicit authorization on Linux")
    if type(observe_tap_features) is not bool:
        raise ConfigurationError("TAP feature observation requires an explicit Boolean selection")
    reference = experiment_id(reference)
    if manifest_sha256 is None:
        raise ConfigurationError("The original reference manifest digest is required")
    validate_replay_source_manifest(reference, manifest_sha256)
    lab = load_paired_lab(lab_path)
    require_interruption_profile(lab)
    session = PairedNetworkSmokeSession(lab, state, operator_authorized=True, capture_dns=True)
    location = session.existing_evidence()
    _require_settled(state)
    _verify_reference(state, location.root, lab, reference, manifest_sha256)
    before = _idle(lab)
    idle_features = _idle_features(lab) if observe_tap_features else None
    samples: list[LiveTapSample] = []
    if before.deployment_sha256 != lab.sha256 or session.existing_evidence() != location:
        raise ConfigurationError("The deployment or evidence enrollment changed before dispatch")
    _require_settled(state)
    with cancellation_signals() as cancellation:
        observer = _InterruptAfterExchange(lab, cancellation)
        if observe_tap_features:
            record = session.run(cancellation=cancellation, on_packet_checkpoint=observer, on_tap_sample=samples.append)
        else:
            record = session.run(cancellation=cancellation, on_packet_checkpoint=observer)
    try:
        _require_settled(state)
        _check_restored(before, _idle(lab), lab)
        if session.existing_evidence() != location:
            raise ConfigurationError("The paired evidence enrollment changed after dispatch")
        _verify_reference(state, location.root, lab, reference, manifest_sha256)
        if observer.prefix is None or cancellation.is_set() or record.run_id == reference:
            raise ConfigurationError("The run did not reach an independent interruption point")
        report = _verify_run(state, location.root, lab, record, observer.prefix)
        if idle_features is not None:
            report["tap_features"] = _tap_report(lab, observer.prefix, idle_features, samples, _idle_features(lab))
        if session.existing_evidence() != location:
            raise ConfigurationError("The paired evidence enrollment changed during readback")
        _require_settled(state)
    except Exception as exc:
        raise _ReadbackFailure(record.run_id, type(exc).__name__) from exc
    return interruption_report(lab, reference, manifest_sha256, report)


class _ReadbackFailure(RuntimeError):
    def __init__(self, run_id: str, cause: str) -> None:
        super().__init__("The paired interruption readback failed")
        self.run_id = run_id
        self.cause = cause


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--lab", type=Path, required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--reference", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--authorize-packet-interruption", action="store_true", required=True)
    parser.add_argument("--observe-tap-features", action="store_true", help="Read host TAP features before, during and after execution")
    args = parser.parse_args(argv)
    try:
        report = qualify(
            args.lab, args.state, reference=args.reference, manifest_sha256=args.manifest_sha256,
            operator_authorized=args.authorize_packet_interruption,
            observe_tap_features=args.observe_tap_features,
        )
    except _ReadbackFailure as exc:
        report = {"ok": False, "run_id": exc.run_id, "error": exc.cause, "stage": "readback"}
    except Exception as exc:
        # Provider errors can contain paths, device details or untrusted output.
        report = {"ok": False, "error": type(exc).__name__, "stage": "admission-or-execution"}
    print(json.dumps(report, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
