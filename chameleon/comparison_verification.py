# SPDX-License-Identifier: GPL-3.0-or-later
"""Recompute saved comparison reports against explicitly supplied evidence roots."""

from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from pathlib import Path
from typing import TYPE_CHECKING, Literal, cast

from .comparison import (
    MAX_REPORT_BYTES, MAX_RUNS_PER_COHORT, ComparisonError, ComparisonLimitError,
    _repeated_sysmon_selection, _reproduce_strict,
)
from .config import ConfigurationError, decode_json_object
from .events import EventValidationError
from .evidence import EvidenceBundle
from .evidence_manifest import EvidenceError, _SHA256, canonical_json, experiment_id
from .fixture_profile_report import report_fixture_profiles
from .normalization import BLACKOUT_NORMALIZATION_VERSION, NORMALIZATION_VERSION, NormalizationError
from .platform_observations import _reproduce_platform_observations
from .saved_report import SavedReportTooLarge, read_saved_report
if TYPE_CHECKING:
    from .research_api import _EvidenceRoot

MAX_SAVED_REPORT_BYTES = MAX_REPORT_BYTES + len(b',"ok":true\r\n')
ReportKind = Literal["strict", "fixture-profiles", "platform-observations"]
_REPEATED = "This report counts a Windows computer and process GUID pair more than once. Rebuild it with distinct selections."


class ReportVerificationError(ValueError):
    """A saved report or the evidence needed to reproduce it failed verification."""

    def __init__(self, message: str, *, reason: Literal["format", "limit", "evidence"] = "format") -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class ReportRunPin:
    experiment_id: str
    manifest_sha256: str


@dataclass(frozen=True, slots=True)
class ReportVerification:
    report_sha256: str
    kind: ReportKind
    baseline: tuple[ReportRunPin, ...]
    candidate: tuple[ReportRunPin, ...]
    repeated_sysmon_selection: bool | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "report_sha256": self.report_sha256,
            "kind": self.kind,
            "baseline": [asdict(run) for run in self.baseline],
            "candidate": [asdict(run) for run in self.candidate],
            **({"repeated_sysmon_selection": True, "warning": _REPEATED} if self.repeated_sysmon_selection else {}),
        }


@dataclass(frozen=True, slots=True)
class _SavedComparison:
    verification: ReportVerification
    canonical: bytes
    schema_version: int
    normalization_version: int | None


def _read_report(path: Path) -> bytes:
    try:
        return read_saved_report(path, MAX_SAVED_REPORT_BYTES)
    except SavedReportTooLarge:
        raise ReportVerificationError("Saved report exceeds the comparison byte limit.", reason="limit") from None
    except EvidenceError as exc:
        raise ReportVerificationError(str(exc)) from None


def _parse_saved_report(raw: bytes) -> _SavedComparison:
    if type(raw) is not bytes:
        raise ReportVerificationError("Saved report must be a strict UTF-8 JSON object.")
    if len(raw) > MAX_SAVED_REPORT_BYTES:
        raise ReportVerificationError("Saved report exceeds the comparison byte limit.", reason="limit")
    try:
        report = decode_json_object(raw)
    except ConfigurationError:
        raise ReportVerificationError("Saved report must be a strict UTF-8 JSON object.") from None
    if "ok" in report and report.pop("ok") is not True:
        raise ReportVerificationError("Saved CLI report must have a successful envelope.")
    kind = _report_kind(report)
    baseline, candidate = _cohort(report, "baseline"), _cohort(report, "candidate")
    if {run.experiment_id for run in baseline}.intersection(run.experiment_id for run in candidate):
        raise ReportVerificationError("Saved report requires distinct experiment IDs across both cohorts.")
    try:
        saved = canonical_json(report)
    except (ValueError, RecursionError):
        raise ReportVerificationError("Saved report could not be represented as canonical JSON.") from None
    if len(saved) > MAX_REPORT_BYTES:
        raise ReportVerificationError("Saved report exceeds the comparison byte limit.", reason="limit")
    return _SavedComparison(
        ReportVerification(sha256(raw).hexdigest(), kind, baseline, candidate), saved,
        cast(int, report["schema_version"]), cast(int | None, report.get("normalization_version")),
    )


def _report_kind(report: dict[str, object]) -> ReportKind:
    schema_version = report.get("schema_version")
    if type(schema_version) is not int or schema_version not in (1, 2):
        raise ReportVerificationError("Saved report has an unsupported comparison schema version.")
    normalization = report.get("normalization_version")
    if (
        "scope" not in report and type(normalization) is int
        and normalization in (NORMALIZATION_VERSION, BLACKOUT_NORMALIZATION_VERSION)
    ):
        return "strict"
    if "normalization_version" not in report:
        if schema_version == 1 and report.get("scope") == "descriptive-fixture-profiles":
            return "fixture-profiles"
        if report.get("scope") == "descriptive-platform-observations":
            return "platform-observations"
    raise ReportVerificationError("Saved report has an unsupported comparison kind or normalization version.")


def _cohort(report: dict[str, object], label: Literal["baseline", "candidate"]) -> tuple[ReportRunPin, ...]:
    group = report.get(label)
    runs = group.get("runs") if isinstance(group, dict) else None
    if not isinstance(runs, list) or not 1 <= len(runs) <= MAX_RUNS_PER_COHORT:
        raise ReportVerificationError(
            f"Saved report {label} must contain between one and {MAX_RUNS_PER_COHORT} runs.",
            reason="limit" if isinstance(runs, list) and len(runs) > MAX_RUNS_PER_COHORT else "format",
        )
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


def _open_pinned(root: "_EvidenceRoot", runs: tuple[ReportRunPin, ...]) -> tuple[EvidenceBundle, ...]:
    from .research_api import ResearchAPIError, ResearchProblem

    bundles = []
    for pin in runs:
        try:
            bundle = root.open(pin.experiment_id, manifest_sha256=pin.manifest_sha256)
        except ResearchAPIError as exc:
            if exc.problem is ResearchProblem.INCOMPATIBLE:
                raise ReportVerificationError(
                    f"Sealed manifest SHA-256 changed for experiment {pin.experiment_id}.", reason="evidence",
                ) from None
            raise
        bundles.append(bundle)
    return tuple(bundles)


@dataclass(frozen=True, slots=True)
class _Reproduction:
    _report: dict[str, object]
    service_sequences: dict | None = None
    repeated_sysmon_selection: bool = False

    def for_analysis(self) -> dict[str, object]:
        # Historical descriptive platform reports remain viewable with their
        # v1 warning. Strict reports feed statistics and exports.
        if self.repeated_sysmon_selection and "normalization_version" in self._report:
            raise ReportVerificationError(_REPEATED, reason="evidence")
        return self._report


def _recompute_saved_report(
    saved: _SavedComparison, primary: "_EvidenceRoot", secondary: "_EvidenceRoot", *, include_sequences: bool = False,
) -> _Reproduction:
    from .research_api import ResearchAPIError

    selection = saved.verification
    try:
        before = _open_pinned(primary, selection.baseline)
        after = _open_pinned(secondary, selection.candidate)
        repeated = False
        if selection.kind == "strict":
            strict, repeated = _reproduce_strict(
                before, after, report_schema_version=saved.schema_version, normalization_version=saved.normalization_version,
            )
            expected = strict.to_dict()
        elif selection.kind == "platform-observations":
            expected = _reproduce_platform_observations(before, after, schema_version=saved.schema_version)
            if saved.schema_version == 1:
                repeated = _repeated_sysmon_selection(after)
        else:
            expected = report_fixture_profiles(before, after)
        if saved.canonical != canonical_json(expected):
            raise ReportVerificationError("Saved report differs from the recomputed comparison.", reason="evidence")
        sequences = None
        if include_sequences and before[0].manifest.run.fixture_id == "application-guest":
            from .application_sequences import service_sequences

            sequences = service_sequences(before, after)
        primary.check()
        secondary.check()
    except ResearchAPIError as exc:
        raise ReportVerificationError(str(exc), reason="evidence") from None
    except ComparisonLimitError:
        raise ReportVerificationError("Recomputing the report exceeds the comparison limits.", reason="limit") from None
    except (EvidenceError, EventValidationError):
        raise ReportVerificationError("Evidence required by the report failed verification.", reason="evidence") from None
    except ComparisonError as exc:
        if isinstance(exc.__cause__, (EvidenceError, EventValidationError, NormalizationError)):
            raise ReportVerificationError("Evidence required by the report failed verification.", reason="evidence") from None
        raise ReportVerificationError("The supplied evidence is incompatible with the saved comparison.", reason="evidence") from None
    return _Reproduction(expected, sequences, repeated)


def _reproduce(saved: _SavedComparison, root: Path, candidate_root: Path | None, *,
               include_sequences: bool = False) -> _Reproduction:
    from .research_api import ResearchAPIError, _EvidenceRoot

    try:
        primary = _EvidenceRoot(root)
        secondary = primary if candidate_root is None else _EvidenceRoot(candidate_root)
    except ResearchAPIError as exc:
        raise ReportVerificationError(str(exc), reason="evidence") from None
    return _recompute_saved_report(saved, primary, secondary, include_sequences=include_sequences)


def verify_comparison_report(path: Path, root: Path, *, candidate_root: Path | None = None) -> ReportVerification:
    """Confirm the pinned manifests and recompute a supported saved comparison."""
    saved = _parse_saved_report(_read_report(path))
    verified = _reproduce(saved, root, candidate_root)
    return replace(saved.verification, repeated_sysmon_selection=verified.repeated_sysmon_selection)


def summarize_report(path: Path, root: Path, *, report_sha256: str, candidate_root: Path | None = None) -> dict:
    """Derive repetition statistics only from the verified comparison selected by the operator."""
    from .application_sequences import compare_service_order
    from .finding_variability import finding_variability

    if type(report_sha256) is not str or not _SHA256.fullmatch(report_sha256):
        raise ReportVerificationError("Supply the report SHA-256 as 64 lowercase hexadecimal characters.")
    saved = _parse_saved_report(_read_report(path))
    if saved.verification.report_sha256 != report_sha256:
        raise ReportVerificationError("The saved report differs from the supplied SHA-256.")
    if saved.verification.kind != "strict":
        raise ReportVerificationError("Finding summaries require a strict comparison.")
    verified = _reproduce(saved, root, candidate_root, include_sequences=True)
    report = verified.for_analysis()
    return {
        **saved.verification.to_dict(),
        "baseline_world_sha256": cast(dict, report["baseline"])["world_sha256"],
        "candidate_world_sha256": cast(dict, report["candidate"])["world_sha256"],
        "normalization_version": report["normalization_version"],
        "limitations": report["limitations"],
        "variability": finding_variability(report),
        **({"service_sequences": verified.service_sequences,
            "service_order": compare_service_order(verified.service_sequences)}
           if verified.service_sequences is not None else {}),
    }
