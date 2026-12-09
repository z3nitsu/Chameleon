# SPDX-License-Identifier: GPL-3.0-or-later
"""Recompute saved comparison reports against explicitly supplied evidence roots."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import os
from pathlib import Path
import stat
from typing import Literal

from .comparison import MAX_REPORT_BYTES, MAX_RUNS_PER_COHORT, ComparisonError, ComparisonLimitError, compare_bundles
from .config import ConfigurationError, decode_json_object
from .events import EventValidationError
from .evidence import EvidenceBundle, _read_regular
from .evidence_manifest import EvidenceError, _SHA256, canonical_json, experiment_id
from .fixture_profile_report import report_fixture_profiles
from .normalization import NORMALIZATION_VERSION, NormalizationError
from .research_api import ResearchAPIError, _EvidenceRoot

_MAX_SAVED_BYTES = MAX_REPORT_BYTES + len(b',"ok":true\r\n')


class ReportVerificationError(ValueError):
    """A saved report or the evidence needed to reproduce it failed verification."""


@dataclass(frozen=True, slots=True)
class ReportRunPin:
    experiment_id: str
    manifest_sha256: str


@dataclass(frozen=True, slots=True)
class ReportVerification:
    report_sha256: str
    kind: Literal["strict", "fixture-profiles"]
    baseline: tuple[ReportRunPin, ...]
    candidate: tuple[ReportRunPin, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "report_sha256": self.report_sha256,
            "kind": self.kind,
            "baseline": [asdict(run) for run in self.baseline],
            "candidate": [asdict(run) for run in self.candidate],
        }


def _file_state(info: os.stat_result, *, exact: bool) -> tuple[int, ...]:
    identity = (info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode), info.st_nlink, info.st_size)
    if exact:
        attributes = getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        return (*identity, info.st_mode, info.st_mtime_ns, info.st_ctime_ns, attributes)
    return identity


def _read_report(path: Path) -> tuple[bytes, dict[str, object]]:
    try:
        initial = path.lstat()
        if getattr(initial, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ReportVerificationError("Saved report must be a bounded regular, unlinked file.")
        if initial.st_size > _MAX_SAVED_BYTES:
            raise ReportVerificationError("Saved report exceeds the comparison byte limit.")
        with _read_regular(path, _MAX_SAVED_BYTES) as stream:
            opened = os.fstat(stream.fileno())
            if _file_state(opened, exact=False) != _file_state(initial, exact=False):
                raise ReportVerificationError("Saved report changed while opening.")
            raw = stream.read(_MAX_SAVED_BYTES + 1)
            # Windows path and descriptor timestamps need separate brackets.
            if (
                len(raw) != initial.st_size
                or _file_state(os.fstat(stream.fileno()), exact=True) != _file_state(opened, exact=True)
                or _file_state(path.lstat(), exact=True) != _file_state(initial, exact=True)
            ):
                raise ReportVerificationError("Saved report changed during reading.")
    except ReportVerificationError:
        raise
    except (OSError, ValueError):
        raise ReportVerificationError("Saved report must be a bounded regular, unlinked file.") from None
    try:
        report = decode_json_object(raw)
    except ConfigurationError:
        raise ReportVerificationError("Saved report must be a strict UTF-8 JSON object.") from None
    if "ok" in report and report.pop("ok") is not True:
        raise ReportVerificationError("Saved CLI report must have a successful envelope.")
    return raw, report


def _report_kind(report: dict[str, object]) -> Literal["strict", "fixture-profiles"]:
    schema_version = report.get("schema_version")
    if type(schema_version) is not int or schema_version != 1:
        raise ReportVerificationError("Saved report must use comparison schema version 1.")
    normalization = report.get("normalization_version")
    if (
        "scope" not in report and type(normalization) is type(NORMALIZATION_VERSION)
        and normalization == NORMALIZATION_VERSION
    ):
        return "strict"
    if "normalization_version" not in report and report.get("scope") == "descriptive-fixture-profiles":
        return "fixture-profiles"
    raise ReportVerificationError("Saved report has an unsupported comparison kind or normalization version.")


def _cohort(report: dict[str, object], label: Literal["baseline", "candidate"]) -> tuple[ReportRunPin, ...]:
    group = report.get(label)
    runs = group.get("runs") if isinstance(group, dict) else None
    if not isinstance(runs, list) or not 1 <= len(runs) <= MAX_RUNS_PER_COHORT:
        raise ReportVerificationError(f"Saved report {label} must contain between one and {MAX_RUNS_PER_COHORT} runs.")
    pins: list[ReportRunPin] = []
    for run in runs:
        if not isinstance(run, dict):
            raise ReportVerificationError(f"Saved report {label} contains an invalid run.")
        try:
            run_id = experiment_id(run.get("experiment_id"))
        except EvidenceError:
            raise ReportVerificationError(f"Saved report {label} contains an invalid experiment ID.") from None
        digest = run.get("manifest_sha256")
        if type(digest) is not str or _SHA256.fullmatch(digest) is None:
            raise ReportVerificationError(f"Saved report {label} contains an invalid manifest SHA-256.")
        if pins and run_id <= pins[-1].experiment_id:
            raise ReportVerificationError(f"Saved report {label} requires distinct runs in comparison order.")
        pins.append(ReportRunPin(run_id, digest))
    return tuple(pins)


def _open_pinned(root: _EvidenceRoot, runs: tuple[ReportRunPin, ...]) -> tuple[EvidenceBundle, ...]:
    bundles = []
    for pin in runs:
        bundle = root.open(pin.experiment_id)
        if bundle.manifest.sha256 != pin.manifest_sha256:
            raise ReportVerificationError(f"Sealed manifest SHA-256 changed for experiment {pin.experiment_id}.")
        bundles.append(bundle)
    return tuple(bundles)


def verify_comparison_report(path: Path, root: Path, *, candidate_root: Path | None = None) -> ReportVerification:
    """Confirm the pinned manifests and recompute a supported saved comparison."""
    raw, report = _read_report(path)
    kind = _report_kind(report)
    baseline, candidate = _cohort(report, "baseline"), _cohort(report, "candidate")
    if {run.experiment_id for run in baseline}.intersection(run.experiment_id for run in candidate):
        raise ReportVerificationError("Saved report requires distinct experiment IDs across both cohorts.")
    try:
        saved = canonical_json(report)
    except (ValueError, RecursionError):
        raise ReportVerificationError("Saved report could not be represented as canonical JSON.") from None
    if len(saved) > MAX_REPORT_BYTES:
        raise ReportVerificationError("Saved report exceeds the comparison byte limit.")

    try:
        primary = _EvidenceRoot(root)
        secondary = primary if candidate_root is None else _EvidenceRoot(candidate_root)
        before = _open_pinned(primary, baseline)
        after = _open_pinned(secondary, candidate)
        if kind == "strict":
            expected = compare_bundles(before, after).to_dict()
        else:
            expected = report_fixture_profiles(before, after)
        primary.check()
        secondary.check()
    except ResearchAPIError as exc:
        raise ReportVerificationError(str(exc)) from None
    except ComparisonLimitError:
        raise ReportVerificationError("Recomputing the report exceeds the comparison limits.") from None
    except (EvidenceError, EventValidationError):
        raise ReportVerificationError("Evidence required by the report failed verification.") from None
    except ComparisonError as exc:
        if isinstance(exc.__cause__, (EvidenceError, EventValidationError, NormalizationError)):
            raise ReportVerificationError("Evidence required by the report failed verification.") from None
        raise ReportVerificationError("The supplied evidence is incompatible with the saved comparison.") from None
    if saved != canonical_json(expected):
        raise ReportVerificationError("Saved report differs from the recomputed comparison.")
    return ReportVerification(sha256(raw).hexdigest(), kind, baseline, candidate)
