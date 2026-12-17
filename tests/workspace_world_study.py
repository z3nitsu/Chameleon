# SPDX-License-Identifier: GPL-3.0-or-later
"""Seed two browser evidence roots with overlapping, sealed five-world studies."""

from hashlib import sha256
import os
from pathlib import Path
import shutil
import sys

if __name__ == "__main__":
    # Isolated Python omits the script directory, including sibling fixtures.
    fixtures = Path(__file__).resolve().parent
    sys.path[:0] = [str(fixtures.parent), str(fixtures)]

from chameleon.evidence_manifest import canonical_json
from chameleon.world_repeatability import verify_world_repeatability
from chameleon.world_repeatability_plan import decode_world_repeatability_plan
from test_qemu_resource_capture import observation
import test_world_repeatability_integration as integration


def _samples(pid):
    return (
        (100_000_000, observation(pid=pid, start=pid + 100, rss=900)),
        (1_400_000_000, observation(pid=pid, start=pid + 100, user=39, rss=320)),
    )


class _WorkspaceStudy(integration.WorldRepeatabilityIntegrationTests):
    def seal(self, name, index, **options):
        # Custom needs explicit host admission because it has no DNS capture scope.
        samples = None
        if name == "blackout":
            samples = _samples(100)
        elif name == "ghost-internet" and options.get("dns_answers") == ():
            # Zero counters still represent a measured interval. The simulator has no samples.
            zero = observation(pid=100, start=200, rss=0)
            samples = (((100_000_000, zero), (1_400_000_000, zero)), ())
        elif options.get("interrupted"):
            # Exercise an interior peak above JavaScript's safe integer range and a single read.
            first, last = _samples(100)
            peak = (700_000_000, observation(pid=100, start=200, rss=(1 << 41) + 1))
            samples = ((first, peak, last), _samples(101)[:1])
        elif name != "custom" or options.get("retain_host_admission"):
            samples = (_samples(100), _samples(101))
        start = 4 * (index - 1)
        return super().seal(
            name, 0x1000 + index, retain_dns_scope=True, resource_samples=samples,
            started_at=f"2026-12-08T00:00:{start:02d}Z", ended_at=f"2026-12-08T00:00:{start + 2:02d}Z",
            **options,
        )


def _report_digest(plan, roots, *, expected, require_intervals=False):
    report = verify_world_repeatability(
        plan, roots, include_timing=True, include_resources=True, require_resource_intervals=require_intervals,
    )
    if report["recorded_outcomes_met"] is not expected or (require_intervals and not report["resource_intervals_met"]):
        raise ValueError("Unexpected synthetic study outcome")
    return sha256(canonical_json({"ok": expected, **report}) + b"\n").hexdigest()


def seed_studies(primary: Path, candidate: Path):
    if not all(root.is_absolute() and root.is_dir() for root in (primary, candidate)) or primary.samefile(candidate):
        raise ValueError("Expected two distinct existing absolute evidence directories")
    study = _WorkspaceStudy()
    try:
        study.setUp()
        plan = decode_world_repeatability_plan(study.plan())
        original = study.bundles["custom"]
        study.bundles["custom"] = [study.seal("custom", 11, retain_host_admission=True)]
        measured = decode_world_repeatability_plan(study.plan())
        study.bundles["custom"] = original
        study.bundles["slow-internet"] = [study.seal("slow-internet", 8, dns_timeout=True, dns_timestamps=(123,))]
        unmet = decode_world_repeatability_plan(study.plan())
        study.bundles["ghost-internet"] = [study.seal("ghost-internet", 9, dns_answers=())]
        study.bundles["slow-internet"] = [study.seal("slow-internet", 10, interrupted=True)]
        partial = decode_world_repeatability_plan(study.plan())
        roots = {name: primary if name == "blackout" else candidate for name in study.roots}
        bundles = {
            run.experiment_id: world.name
            for selection in (plan, unmet, partial, measured) for world in selection.worlds for run in world.runs
        }
        for identifier in bundles:
            for root in (primary, candidate):
                if os.path.lexists(root / identifier):
                    raise FileExistsError(root / identifier)
        for identifier, name in bundles.items():
            shutil.copytree(study.roots[name] / identifier, roots[name] / identifier)
        return {
            "measured_plan": measured.to_dict(), "measured_plan_sha256": measured.sha256,
            "plan": plan.to_dict(), "plan_sha256": plan.sha256,
            "unmet_plan": unmet.to_dict(), "unmet_plan_sha256": unmet.sha256,
            "partial_plan": partial.to_dict(), "partial_plan_sha256": partial.sha256,
            "measured_report_sha256": _report_digest(measured, roots, expected=True, require_intervals=True),
            "partial_report_sha256": _report_digest(partial, roots, expected=False),
            "report_sha256": _report_digest(plan, roots, expected=True),
            "unmet_report_sha256": _report_digest(unmet, roots, expected=False),
        }
    finally:
        study.doCleanups()


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: workspace_world_study.py PRIMARY_ROOT CANDIDATE_ROOT")
    sys.stdout.buffer.write(canonical_json(seed_studies(Path(sys.argv[1]), Path(sys.argv[2]))) + b"\n")
