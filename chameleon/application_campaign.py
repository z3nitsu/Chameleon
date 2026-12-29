# SPDX-License-Identifier: GPL-3.0-or-later
"""Review and execute sequential cohorts using one immutable application image."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
import sys

from . import boot_artifacts as boot
from .application_capacity import check_capacity
from .application_guest import GuestImage, prepare_guest, with_world
from .application_leases import GuestReservations
from .application_recovery import lock_root
from .application_run import _run_prepared
from .application_storage import journal_capacity
from .application_trace import _artifact_bytes, _export_locked, _validate_plan
from .application_worlds import APPLICATION_WORLDS, SERVICE_COLLECTOR
from .comparison import MAX_RUNS_PER_COHORT, compare_bundles
from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .evidence import EvidenceBundle, _read_regular
from .evidence_manifest import canonical_json
from .html_report import _render
from .linux_file_publication import private_receipt_output
from .operator_files import private_path, read_operator_file
from .run_cancellation import cancellation_signals

_ERRORS = (OSError, ValueError, TypeError, KeyError, IndexError, RecursionError, OverflowError)
_ATTEMPT_FIELDS = ("run_id", "plan_sha256", "outcome", "cleanup")


def _digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def _schedule(worlds: tuple[str, ...], repeat: int) -> None:
    if (type(worlds) is not tuple or not 2 <= len(worlds) <= len(APPLICATION_WORLDS)
            or any(type(w) is not str or w not in APPLICATION_WORLDS for w in worlds)
            or len(set(worlds)) != len(worlds)
            or type(repeat) is not int or not 2 <= repeat <= MAX_RUNS_PER_COHORT):
        raise ConfigurationError(f"Choose distinct application worlds, a baseline first, and 2–{MAX_RUNS_PER_COHORT} repeats")


def _plan(first: dict, worlds: tuple[str, ...], repeat: int) -> dict:
    if first["collector"] != SERVICE_COLLECTOR or first["world"] != worlds[0]:
        raise ConfigurationError("Expected an explicit standalone application world")
    return {
        "schema_version": 1, "worlds": list(worlds), "repeat": repeat,
        "guests": [with_world(first, world) for world in worlds],
    }


def _prepare(profile: Path, store: Path, pin: str, worlds: tuple[str, ...], repeat: int) -> tuple[GuestImage, dict]:
    _schedule(worlds, repeat)
    image = prepare_guest(profile, store, pin, world=worlds[0])
    return image, _plan(_validate_plan(image.manifest), worlds, repeat)


def plan_campaign(profile: Path, store: Path, pin: str, *, worlds: tuple[str, ...], repeat: int) -> dict:
    """Bind world order, repetitions and all guest plans without reserving or launching guests."""
    _, plan = _prepare(profile, store, pin, worlds, repeat)
    return {"ok": True, "execution_allowed": False, "plan": plan, "plan_sha256": _digest(canonical_json(plan))}


def _write(path: Path, data: bytes) -> None:
    with private_receipt_output(path) as publish:
        publish(data)


def _read(path: Path, limit: int = MAX_CONFIG_BYTES) -> bytes:
    # The read-only research workspace can inspect protected copies on other
    # systems. Publication and controller operations still require Linux.
    if sys.platform != "linux":
        before = path.lstat()
        if getattr(before, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ConfigurationError("Campaign records cannot be reparse points")
        with _read_regular(path, limit) as stream:
            opened = os.fstat(stream.fileno())
            raw = stream.read(limit + 1)
            if (not raw or len(raw) != before.st_size or len(raw) > limit
                    or not os.path.samestat(opened, before)
                    or boot._state(opened, exact=True) != boot._state(os.fstat(stream.fileno()), exact=True)
                    or boot._state(before, exact=True) != boot._state(path.lstat(), exact=True)):
                raise ConfigurationError("Campaign record changed during verification")
            return raw
    return read_operator_file(path, limit=limit, label="campaign record", private=True)


def _distinct(chains: list[list[boot._Directory]]) -> None:
    leaves = {(c[-1].initial.st_dev, c[-1].initial.st_ino) for c in chains}
    if len(leaves) != len(chains) or any(
        (item.initial.st_dev, item.initial.st_ino) in leaves for chain in chains for item in chain[:-1]
    ):
        raise ConfigurationError("Campaign storage roots must be separate and cannot overlap")


def _inventory(fd: int | Path, expected: set[str]) -> None:
    remaining = expected.copy()
    with os.scandir(fd) as entries:
        for item in entries:
            if item.name not in remaining:
                raise ConfigurationError("Unexpected entry in a dedicated campaign directory")
            remaining.remove(item.name)
    if remaining:
        raise ConfigurationError("Campaign records are incomplete")


def _destinations(stack: ExitStack, output: Path, evidence: Path, *sources: Path) -> list[list[boot._Directory]]:
    # Both empty destinations stay leased until the index is committed.
    # Individual runs still take their own journal lease.
    reports, flags, _ = lock_root(stack, output)
    bundles, _, _ = lock_root(stack, evidence)
    chains = [reports, bundles, *(boot._directory_chain(str(root), os.geteuid(), flags, stack)
                                  for root in sources)]
    _distinct(chains)
    _inventory(bundles[-1].fd, set())
    _inventory(reports[-1].fd, set())
    return chains


def _check_roots(chains: list[list[boot._Directory]]) -> None:
    for chain in chains:
        boot._check_chain(chain, exact_private=False)


def _prepare_receipt(stack: ExitStack, chains: list[list[boot._Directory]],
                     target: Path | None) -> Callable[[bytes], None] | None:
    """Reserve a separate private location before any guest is admitted."""
    if target is None:
        return None
    path = private_path(target, "campaign receipt")
    parent, _, _ = lock_root(stack, path.parent)
    _distinct([*chains, parent])
    return stack.enter_context(private_receipt_output(path, expected_parent=parent[-1].initial))


def records_digest(plan_sha256: str, rows: list[dict], *, shared: bool) -> str:
    """Bind the ordered verified exports without depending on report publication."""
    return _digest(canonical_json({
        "schema_version": 1, "plan_sha256": plan_sha256, "sessions" if shared else "runs": rows,
    }))


def _seal_exports(stopped: dict, publish: Callable[[bytes], None] | None) -> None:
    shared = "sessions" in stopped
    pin = stopped["plan_sha256"]
    digest = records_digest(pin, stopped["sessions" if shared else "runs"], shared=shared)
    stopped["records_sha256"] = digest
    if publish is not None:
        publish(canonical_json({
            "schema_version": 1, "kind": "shared" if shared else "standalone",
            "plan_sha256": pin, "records_sha256": digest,
        }))


def _attempt(receipt: dict, world: str, pin: str) -> dict:
    return {
        **{k: receipt[k] for k in _ATTEMPT_FIELDS}, "world": world,
        "run_ok": receipt["ok"], "receipt_sha256": pin,
    }


def load_attempt(evidence: Path, guest: dict, raw: bytes, seen: set[str]) -> tuple[dict, EvidenceBundle]:
    """Check one checkpoint against its own receipt and reviewed guest."""
    world = guest["world"]
    run_id = decode_json_object(raw)["run_id"]
    if not re.fullmatch("[0-9a-f]{32}", run_id) or run_id in seen:
        raise ConfigurationError("Each campaign attempt requires a distinct run")
    seen.add(run_id)
    bundle = EvidenceBundle.open(evidence, run_id)
    artifacts = {a.artifact_id: a for a in bundle.manifest.artifacts}
    receipt = _artifact_bytes(bundle, artifacts["application-receipt"])
    expected = _attempt(decode_json_object(receipt), world, _digest(receipt))
    if (canonical_json(expected) != raw or expected["cleanup"] != "retired"
            or expected["plan_sha256"] != _digest(canonical_json(guest))
            or artifacts["application-plan"].sha256 != expected["plan_sha256"]):
        raise ConfigurationError("Campaign evidence differs from the planned guest or receipt")
    return expected, bundle


def _records(output: Path, evidence: Path, plan: dict,
             checkpoint: Callable[[Path], bytes]) -> tuple[list[dict], dict[str, list[EvidenceBundle]]]:
    cohorts = {world: [] for world in plan["worlds"]}
    runs = []
    seen = set()
    for guest in plan["guests"]:
        world = guest["world"]
        for _ in range(plan["repeat"]):
            raw = checkpoint(output / f"attempt-{len(runs) + 1:02}.json")
            expected, bundle = load_attempt(evidence, guest, raw, seen)
            cohorts[world].append(bundle)
            runs.append({**expected, "manifest_sha256": bundle.manifest.sha256})
    return runs, cohorts


ReportSink = Callable[[Path, bytes], None]
ComparisonObserver = Callable[[str, dict, list[EvidenceBundle], list[EvidenceBundle]], None]


def _verify_report(path: Path, content: bytes) -> None:
    if _read(path, len(content)) != content:
        raise ConfigurationError("Campaign report differs from the retained evidence")


def _publish_report(path: Path, content: bytes) -> None:
    _write(path, content)
    _verify_report(path, content)


def _comparison(path: Path, baseline: list[EvidenceBundle], candidate: list[EvidenceBundle], *, emit: ReportSink,
                observe: ComparisonObserver | None = None) -> dict:
    """Strict comparison replays the application trace verifier for every bundle."""
    report = compare_bundles(baseline, candidate).to_dict()
    data = canonical_json(report)
    digest = _digest(data)
    html = _render(report, digest)
    emit(path.with_suffix(".json"), data)
    emit(path.with_suffix(".html"), html)
    if observe is not None:
        observe(digest, report, baseline, candidate)
    return {"report_sha256": digest, "html_sha256": _digest(html)}


def _reports(output: Path, cohorts: dict[str, list[EvidenceBundle]], emit: ReportSink) -> list[dict]:
    baseline, *candidates = cohorts
    comparisons = []
    for world in candidates:
        pins = _comparison(output / f"comparison-{world}", cohorts[baseline], cohorts[world], emit=emit)
        comparisons.append({"baseline": baseline, "candidate": world, **pins})
    return comparisons


def assemble_standalone(output: Path, evidence: Path, bundles: int | Path, plan: dict, emit: ReportSink,
                        *, published_runs: list | None = None,
                        read_checkpoint: Callable[[Path], bytes] = _read) -> tuple[dict, set[str]]:
    plan_raw = canonical_json(plan)
    if _read(output / "plan.json") != plan_raw:
        raise ConfigurationError("Campaign plan changed")
    runs, cohorts = _records(output, evidence, plan, read_checkpoint)
    if published_runs is not None and canonical_json(runs) != canonical_json(published_runs):
        raise ConfigurationError("Evidence changed after campaign export")
    _inventory(bundles, {run["run_id"] for run in runs})
    comparisons = _reports(output, cohorts, emit)
    files = {"plan.json", *(f"attempt-{i + 1:02}.json" for i in range(len(runs)))}
    files.update(f"comparison-{pair['candidate']}.{suffix}" for pair in comparisons for suffix in ("json", "html"))
    return {"schema_version": 1, "plan_sha256": _digest(plan_raw), "runs": runs, "comparisons": comparisons}, files


def _index(output: Path, evidence: Path, reports: int | Path, bundles: int | Path, plan: dict,
           *, published_runs: list | None) -> dict:
    emit = _verify_report if published_runs is None else _publish_report
    index, files = assemble_standalone(output, evidence, bundles, plan, emit, published_runs=published_runs)
    if published_runs is None:
        files.add("campaign.json")
    _inventory(reports, files)
    return index


def _execute(image: GuestImage, plan: dict, store: Path, output: Path, evidence: Path, stopped: dict,
             records_receipt: Path | None, reservations: GuestReservations) -> dict:
    runs, recovered = stopped["runs"], stopped["recovered"]
    with cancellation_signals() as cancel, ExitStack() as stack:
        chains = _destinations(stack, output, evidence, image.runs, store)
        publish = _prepare_receipt(stack, chains, records_receipt)
        _write(output / "plan.json", canonical_json(plan))
        for guest in plan["guests"]:
            current = replace(image, world=guest["world"], manifest=canonical_json(guest))
            for _ in range(plan["repeat"]):
                stopped["admission_check"] = "storage-roots"
                _check_roots(chains)
                stopped["admission_check"] = "guest-capacity"
                reserved = reservations.other_guests()
                check_capacity(1 + reserved)
                stopped["admission_check"] = "journal-capacity"
                if not journal_capacity([image.runs], reserved)["fits"]:
                    raise ConfigurationError("Insufficient campaign journal space or inodes")
                del stopped["admission_check"]
                if cancel.is_set():
                    return {**stopped, "reason": "cancelled"}
                result = _run_prepared(current, store, cancel)
                if "provider_hint" in result:
                    stopped["provider_hint"] = result["provider_hint"]
                if result["recovered"]:
                    recovered.append(result["recovered"])
                attempt = _attempt(result, current.world, result["receipt_sha256"])
                runs.append(attempt)
                _check_roots(chains)
                _write(output / f"attempt-{len(runs):02}.json", canonical_json(attempt))
                if cancel.is_set():
                    return {**stopped, "reason": "cancelled"}
                if result["cleanup"] != "retired" or result["outcome"] not in ("completed", "guest-nonzero", "guest-signal"):
                    return {**stopped, "reason": "incomplete-run"}
                trace = _export_locked(image.runs / result["run_id"], evidence, result["receipt_sha256"], chains[1])
                attempt["manifest_sha256"] = trace["manifest_sha256"]
                if cancel.is_set():
                    return {**stopped, "reason": "cancelled"}

        _check_roots(chains)
        _seal_exports(stopped, publish)
        index = _index(output, evidence, chains[0][-1].fd, chains[1][-1].fd, plan, published_runs=runs)
        raw = canonical_json(index)
        _check_roots(chains)
        if cancel.is_set():
            return {**stopped, "reason": "cancelled"}
        _write(output / "campaign.json", raw)
        _check_roots(chains)
        return {"ok": True, **index, "campaign_sha256": _digest(raw), "records_sha256": stopped["records_sha256"],
                "recovered": recovered}


def run_campaign(profile: Path, store: Path, pin: str, *, worlds: tuple[str, ...], repeat: int, output: Path,
                 evidence: Path, plan_sha256: str, authorized: bool, records_receipt: Path | None = None) -> dict:
    if authorized is not True or sys.platform != "linux" or not os.geteuid():
        raise ConfigurationError("Explicit authorization and an unprivileged Linux operator are required")
    stopped = {"ok": False, "runs": [], "recovered": [], "comparisons": [], "plan_sha256": plan_sha256}
    try:
        with ExitStack() as owner:
            reservations = GuestReservations()
            reservations.claim(owner, 1)
            image, plan = _prepare(profile, store, pin, worlds, repeat)
            if plan_sha256 != _digest(canonical_json(plan)):
                raise ConfigurationError("The reviewed campaign plan does not match")
            return _execute(image, plan, private_path(store, "store"), private_path(output, "reports"),
                            private_path(evidence, "evidence"), stopped, records_receipt, reservations)
    except _ERRORS as exc:
        if stopped["runs"]:
            return {**stopped, "reason": "campaign-error"}
        if isinstance(exc, ConfigurationError):
            raise
        raise ConfigurationError("Campaign stopped. Preserve the run, evidence and report directories") from exc


def reviewed_plan(saved: dict) -> dict:
    """Recompute the full standalone schedule from one validated boot plan."""
    worlds, repeat = tuple(saved["worlds"]), saved["repeat"]
    _schedule(worlds, repeat)
    first = _validate_plan(canonical_json(saved["guests"][0]))
    return _plan(first, worlds, repeat)


def verify_campaign(output: Path, evidence: Path, campaign_sha256: str) -> dict:
    """Rebuild the index from the schedule, attempt pins and independently verified bundles."""
    if sys.platform != "linux" or not os.geteuid():
        raise ConfigurationError("Campaign verification requires an unprivileged Linux operator")
    output, evidence = private_path(output, "reports"), private_path(evidence, "evidence")
    try:
        with ExitStack() as stack:
            reports, _, _ = lock_root(stack, output)
            bundles, _, _ = lock_root(stack, evidence)
            _distinct([reports, bundles])
            raw = _read(output / "campaign.json")
            if _digest(raw) != campaign_sha256:
                raise ConfigurationError("Campaign digest mismatch")
            saved = decode_json_object(_read(output / "plan.json"))
            plan = reviewed_plan(saved)
            index = _index(output, evidence, reports[-1].fd, bundles[-1].fd, plan, published_runs=None)
            _check_roots([reports, bundles])
            if canonical_json(index) != raw:
                raise ConfigurationError("Campaign index differs from verified results")
            return {"ok": True, **index, "campaign_sha256": campaign_sha256}
    except _ERRORS as exc:
        raise ConfigurationError("Campaign verification failed. Check the retained digest, records and evidence") from exc
