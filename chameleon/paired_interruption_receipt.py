# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a pinned interruption receipt against retained evidence and lifecycle journals."""

from contextlib import ExitStack
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import stat
import sys

from .config import ConfigurationError, decode_json_object
from .controller_status import _controller_database, _identity, _operator_path, inspect_controller_status
from .evidence import EvidenceBundle, _read_regular
from .evidence_manifest import experiment_id
from .network_smoke_store import read_paired_packet_prefix
from .paired_interruption_evidence import (
    interruption_report, verify_interruption_reference, verify_interruption_order, verify_interruption_run,
)
from .paired_interruption_prefix import require_interruption_profile
from .paired_interruption_taps import verify_tap_report
from .paired_network_smoke_backend import PairedNetworkSmokeLab
from .paired_state import _ANALYSIS_DB, _PAIRED_RUN_DB, _SIMULATOR_DB
from .smoke_cli import _read_operator_file
from .smoke_journal import _digest


_LIMIT = 16 * 1024


def _revision(path: Path) -> tuple[int, ...]:
    info = path.lstat()
    return (*_identity(info), info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _protected_directory(path: Path) -> tuple[int, ...]:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or not _operator_path(info) or path.resolve(strict=True) != path:
        raise ConfigurationError("Interruption verification requires protected state and evidence directories")
    return _identity(info)


def _receipt_bytes(path: Path, pin: str) -> bytes:
    _digest(pin)
    if sys.platform == "linux":
        raw = _read_operator_file(path, limit=_LIMIT, label="interruption receipt")
    else:
        if not _operator_path(path.lstat()) or path.resolve(strict=True) != path:
            raise ConfigurationError("Expected an ordinary interruption receipt")
        with _read_regular(path, _LIMIT) as stream:
            raw = stream.read(_LIMIT + 1)
    if len(raw) > _LIMIT or sha256(raw).hexdigest() != pin:
        raise ConfigurationError("The interruption receipt differs from the supplied digest")
    return raw


def _frame(report: dict[str, object]) -> bytes:
    # Preserve the qualification tool's original stdout framing, including its LF.
    return (json.dumps(report, sort_keys=True, allow_nan=False) + "\n").encode("ascii")


def _parse(raw: bytes, lab: PairedNetworkSmokeLab) -> dict[str, object]:
    try:
        report = decode_json_object(raw)
    except ConfigurationError:
        raise ConfigurationError("Invalid interruption receipt JSON") from None
    version = report.get("schema_version")
    if (
        type(version) is not int or version not in (1, 2) or (version == 2) != ("tap_features" in report)
        or report.get("scope") != "paired-packet-interruption" or report.get("ok") is not True
        or report.get("deployment_sha256") != lab.sha256 or report.get("fixture_sha256") != lab.run_spec.fixture_sha256
        or report.get("world_sha256") != lab.world.sha256 or report.get("reference_verified_after_cleanup") is not True
        or report.get("idle_verified_after_cleanup") is not True or _frame(report) != raw
    ):
        raise ConfigurationError("Expected the original successful interruption receipt from this deployment")
    if (
        experiment_id(report.get("reference")) == experiment_id(report.get("run_id"))
        or _digest(report.get("reference_manifest_sha256")) == _digest(report.get("manifest_sha256"))
    ):
        raise ConfigurationError("The reference and interrupted experiment must have different IDs and manifests")
    return report


def _pinned_bundle(root: Path, run_id: str, pin: str) -> EvidenceBundle:
    bundle = EvidenceBundle.open(root, run_id)
    if bundle.manifest.sha256 != pin:
        raise ConfigurationError("The retained manifest differs from the interruption receipt")
    return bundle


def _corroborate(
    state: Path, root: Path, lab: PairedNetworkSmokeLab, report: dict[str, object], raw: bytes,
) -> dict[str, object]:
    reference, run_id = report["reference"], report["run_id"]
    ref_pin, pin = report["reference_manifest_sha256"], report["manifest_sha256"]

    baseline, current = verify_interruption_order(state, reference, run_id)
    reference_startup = verify_interruption_reference(state, root, lab, reference, ref_pin)
    bundle = _pinned_bundle(root, run_id, pin)
    topology = lab.analysis.topology
    prefix = read_paired_packet_prefix(bundle, expected_scope=(topology.namespace, topology.analysis_ifindex))
    facts = verify_interruption_run(state, root, lab, current.record, prefix, reference_startup=reference_startup)
    if "tap_features" in report:
        facts["tap_features"] = verify_tap_report(report["tap_features"], lab, prefix)
    if _frame(interruption_report(lab, reference, ref_pin, facts)) != raw:
        raise ConfigurationError("The interruption receipt differs from the corroborated observations")
    histories = tuple(inspect_controller_status(state, run_id=key, include_history=True) for key in (reference, run_id))
    if histories != (baseline, current):
        raise ConfigurationError("The controller records changed during interruption verification")
    for key, digest in ((reference, ref_pin), (run_id, pin)):
        _pinned_bundle(root, key, digest).verify()
    return {
        "ok": True, "scope": "paired-interruption-journals", "schema_version": 1,
        "reference": reference, "reference_manifest_sha256": ref_pin, "deployment_sha256": lab.sha256,
        "reference_last_sequence": baseline.history[-1].sequence, "interruption_first_sequence": current.history[0].sequence,
        "live_provider_checked": False, "tap_features_recorded": "tap_features" in report, **facts,
    }


def verify_paired_interruption(
    state: Path, lab: PairedNetworkSmokeLab, *, receipt: Path, receipt_sha256: str, evidence_root: Path | None = None,
    require_tap_features: bool = False,
) -> dict[str, object]:
    """Verify a quiescent copy. The trusted receipt remains the source for live host observations."""
    if type(require_tap_features) is not bool:
        raise ConfigurationError("The TAP observation requirement must be a boolean")
    require_interruption_profile(lab)
    try:
        receipt = receipt.absolute()
        initial = _revision(receipt)
        raw = _receipt_bytes(receipt, receipt_sha256)
        report = _parse(raw, lab)
        if require_tap_features and "tap_features" not in report:
            raise ConfigurationError("The interruption receipt lacks required TAP observations")
        state = state.absolute()
        if evidence_root is None and lab.evidence_storage is not None:
            raise ConfigurationError("Select the separately retained evidence with --evidence-root")
        root = (state / "evidence" if evidence_root is None else evidence_root.absolute())
        directories = _protected_directory(state), _protected_directory(root)
        # Individual SQLite readers take independent snapshots. Bracket both runs
        # to detect replacement and in-place updates across those inspections.
        with ExitStack() as stack:
            paths = [stack.enter_context(_controller_database(state))]
            for name in (_PAIRED_RUN_DB, _ANALYSIS_DB, _SIMULATOR_DB):
                paths.append(stack.enter_context(_controller_database(state, name=name, max_file_bytes=None)))
            revisions = tuple(map(_revision, paths))
            result = _corroborate(state, root, lab, report, raw)
            if _receipt_bytes(receipt, receipt_sha256) != raw or _revision(receipt) != initial:
                raise ConfigurationError("The interruption receipt changed during verification")
            if directories != (_protected_directory(state), _protected_directory(root)) or tuple(map(_revision, paths)) != revisions:
                raise ConfigurationError("The retained directories or journals changed during interruption verification")
        if require_tap_features:
            result["tap_features_required"] = True
        return {**result, "receipt_sha256": receipt_sha256}
    except ConfigurationError:
        raise
    except (OSError, sqlite3.Error, RuntimeError, ValueError) as exc:
        raise ConfigurationError("Could not verify the paired interruption receipt, evidence and journals") from exc
