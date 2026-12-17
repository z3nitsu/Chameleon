# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise world repeatability against sealed synthetic observations for every world."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from hashlib import sha256
from io import BytesIO, StringIO
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import shutil
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import world_repeatability as repeatability
from chameleon.__main__ import main
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome, RunRecord, RunSpec
from chameleon.evidence import EvidenceBundle, EvidenceWriter, _raw_path
from chameleon.evidence_manifest import canonical_json
from chameleon.events import EventType, RawReference
from chameleon.fixture_receipts import FixtureId
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256
from chameleon.network_smoke_store import NetworkSmokeEvidenceStore
from chameleon.packet_capture_pcap import PacketCapturePcap
from chameleon.paired_http_console import encode_http_console_row
from chameleon.paired_http_evidence import PairedHttpEvidence
from chameleon.paired_network_smoke_evidence import PAIRED_ENROLLMENT_ARTIFACT, read_paired_network_smoke_provenance
from chameleon.paired_resource_evidence import PairedResourceCapture
from chameleon.qemu_resource_capture import encode_qemu_resource_capture
from chameleon.resource_qualification import verify_qemu_resources
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.simulation import SIMULATOR_ADDRESS
from chameleon.smoke_journal import ProcessGeneration
from chameleon.world_repeatability_plan import decode_world_repeatability_plan
from chameleon.worlds import WORLD_NAMES, validate_world
from fixtures import blackout_smoke_supervisor as supervisor
from test_fixture_network_corroboration import exchange
from test_fixture_receipts import network
from test_http_log import line
from test_network_smoke_files_evidence import _transcript
from test_network_smoke_store import BASELINE, DEPLOYMENT, SNAPSHOT, VM, result
from test_paired_dns_capture_evidence import envelope
from test_paired_dns_capture_store import _SCOPE
from test_pcap import A_RECORD
from test_qemu_resource_capture import frame, observation
from test_simulator_boot import BOTH
import test_fixture_profile_report as profile_fixture
import test_paired_network_smoke_store as startup_fixture
import test_paired_world_evidence as paired_world


_EXPECTED = {
    "blackout": (None, None),
    "ghost-internet": (0, 200),
    "broken-internet": (3, 503),
    "slow-internet": (0, 200),
    "custom": (None, 503),
}
_WRONG_DNS_ADDRESS = "203.0.113.10"
_WRONG_A_RECORD = A_RECORD[:-4] + IPv4Address(_WRONG_DNS_ADDRESS).packed


def _storage_totals(directories, *, include_spool=False):
    components = {}
    for kind, pattern in (
        ("manifest", "manifest.json"), ("run_metadata", "run.json"), ("normalized_events", "events.jsonl"),
        ("raw_artifacts", "artifact-*.raw"), ("artifact_indexes", "artifact-*.json"),
    ):
        stats = [path.stat() for directory in directories for path in directory.glob(pattern)]
        components[kind] = {
            "files": len(stats), "logical_bytes": sum(item.st_size for item in stats),
            "allocated_bytes": sum(item.st_blocks for item in stats) * 512,
        }
    spools = []
    if include_spool:
        spools = [path.parent / ".network-smoke" / path.name for path in directories]
        stats = [stage.stat() for spool in spools for stage in spool.iterdir()]
        components["spool"] = {
            "files": len(stats), "logical_bytes": sum(item.st_size for item in stats),
            "allocated_bytes": sum(item.st_blocks for item in stats) * 512,
        }
    directory_bytes = sum(directory.stat().st_blocks for directory in (*directories, *spools)) * 512
    return {
        "bundles": len(directories),
        "files": sum(row["files"] for row in components.values()),
        "logical_bytes": sum(row["logical_bytes"] for row in components.values()),
        "allocated_bytes": sum(row["allocated_bytes"] for row in components.values()) + directory_bytes,
        "directory_allocated_bytes": directory_bytes,
        "components": components,
    }


def fixture_capture(dns_code, http_code, directory, *, dns_error="socket-error"):
    exit_code = int(dns_code is None or http_code is None)
    _, trace, _, _ = _transcript(exit_code, directory=directory)
    dns = (network("dns_reply", outcome="observed", rcode=dns_code) if dns_code is not None else
           network("dns_reply", outcome="unavailable", error=dns_error))
    http = (network("http_reply", outcome="observed", status_code=http_code) if http_code is not None else
            network("http_reply", outcome="unavailable", error="socket-error"))
    recorded = supervisor._Capture(outcome="exited", returncode=exit_code)
    recorded.trace.append(trace)
    recorded.stdout.append(dns + http + network("fixture_completed", exit_code=exit_code))
    output = BytesIO()
    supervisor._emit(output, recorded, prefix=supervisor._NETWORK_PREFIX)
    return exit_code, result(output.getvalue())


class WorldRepeatabilityIntegrationTests(unittest.TestCase):
    def setUp(self):
        # Keep nested paired resource spool filenames within the Windows path limit.
        windows_base = Path(__file__).resolve().parents[1] if os.name == "nt" else None
        self.root = Path(self.enterContext(TemporaryDirectory(prefix=".evidence-test-", dir=windows_base))).resolve()
        self.plan_path = self.root / "repeatability.json"
        self.roots = {name: self.root / name for name in WORLD_NAMES}
        for root in self.roots.values():
            root.mkdir()
        self.worlds = {name: paired_world._world(name) for name in WORLD_NAMES}
        custom = self.worlds["custom"].settings()
        custom["network"]["latency_ms"] = 0
        self.worlds["custom"] = validate_world(custom)
        self.paired_fixture = paired_world.PairedWorldEvidenceTests()
        self.addCleanup(self.paired_fixture.doCleanups)
        self.paired_fixture.setUp()
        self.bundles = {name: [] for name in WORLD_NAMES}
        for index, name in enumerate(("blackout", "blackout", *WORLD_NAMES), 1):
            self.bundles[name].append(self.seal(name, index))

    def seal(
        self, name, index, *, baseline=BASELINE, crossed_dns=False, dns_timeout=False,
        dns_timestamps=(123, 246), dns_answers=None, kernel_drops=0, interrupted=False, simulator_archive_sha256=None,
        retain_dns_scope=False, retain_host_admission=False, resource_samples=None, socket_window_ns=None,
        generations=startup_fixture.DEFAULT_GENERATIONS,
        started_at="2026-12-08T00:00:00Z", ended_at="2026-12-08T00:00:02Z",
    ):
        world = self.worlds[name]
        root = self.roots[name]
        run_id = f"{index:032x}"
        store = NetworkSmokeEvidenceStore(root)
        spec = RunSpec(FixtureId.NETWORK, NETWORK_SMOKE_FILES_FIXTURE_SHA256, world.sha256, world.timeout_seconds)
        dns_code, http_code = _EXPECTED[name]
        dns_scope = _SCOPE if dns_code is not None else None
        paired = None
        deployment, vm, snapshot = DEPLOYMENT, VM, SNAPSHOT
        if name != "blackout":
            pins = BOTH if dns_code is not None else SimulatorProviderPins(dns_sha256=None, http_sha256=BOTH.http_sha256)
            original = self.paired_fixture._paired(world, pins)
            deployment = sha256(f"synthetic {name} deployment".encode()).hexdigest()
            paired = replace(
                original, deployment_sha256=deployment,
                analysis_image=replace(
                    original.analysis_image, fixture_sha256=NETWORK_SMOKE_FILES_FIXTURE_SHA256,
                    archive_sha256=sha256(b"synthetic paired v2 analysis image").hexdigest(),
                ),
            )
            if simulator_archive_sha256 is not None:
                paired = replace(paired, simulator_image=replace(paired.simulator_image, archive_sha256=simulator_archive_sha256))
            vm, snapshot, baseline = paired.analysis.vm_uuid, paired.analysis.snapshot_name, paired.analysis.baseline_sha256
        store.reserve(
            run_id, spec=spec, world=world, lab_binding_sha256=deployment, vm_uuid=vm, snapshot_name=snapshot,
            baseline_sha256=baseline, paired=paired, dns_scope=dns_scope, capture_http=http_code is not None,
            capture_resources=resource_samples is not None,
        )
        if paired is not None:
            qdisc = paired_world._SLOW_QDISC if name == "slow-internet" else paired_world.BASELINE
            prefix = paired_world._prefix(paired, qdisc=qdisc, capture_http=True)
            admission = None
            if retain_host_admission or (retain_dns_scope and dns_scope is not None):
                startup = startup_fixture.PairedNetworkSmokeStoreTests()
                startup.world, startup.provenance, startup.prefix = world, paired, prefix
                admission = replace(startup._host_admission(
                    run_id=run_id, deployment_sha256=deployment, host_boot_id=_SCOPE[0].boot_id,
                    retain_role_identities=resource_samples is not None, generations=generations,
                ), capture_scope=dns_scope)
            store.stage_simulator_readiness(run_id, prefix, host_admission=admission)
            if resource_samples is not None:
                capture = PairedResourceCapture(run_id, deployment, *generations, *resource_samples)
                store.stage_resources(run_id, capture)
                store.verify_resource_generations(run_id, generations=(capture.analysis_generation, capture.simulator_generation))
            if dns_code is not None:
                frames = exchange(rcode=3 if crossed_dns else dns_code, answers=dns_answers)
                pcap = PacketCapturePcap()
                for frame, timestamp in zip(frames[:len(dns_timestamps)], dns_timestamps, strict=True):
                    pcap.append(frame, seconds=100, nanoseconds=timestamp)
                sample = envelope(
                    pcap, run_id=run_id, kernel_packets=pcap.record_count + kernel_drops, kernel_drops=kernel_drops,
                )
                if socket_window_ns is not None:
                    end = sample.before.before_ns + socket_window_ns
                    sample = replace(sample, closed=replace(sample.closed, before_ns=end - 1, after_ns=end))
                store.stage_dns_capture(run_id, sample)
            assert http_code is not None
            console = prefix + encode_http_console_row(line(status=str(http_code)), offset=0)
            store.stage_http_capture(run_id, PairedHttpEvidence.from_capture(
                run_id=run_id, provenance=paired, startup_prefix=prefix, capture=result(console),
            ))
        elif resource_samples is not None:
            store.stage_zero_nic_admission(run_id, ProcessGeneration(1, *generations[0]))
            if resource_samples:
                store.stage_zero_nic_resources(run_id, encode_qemu_resource_capture(resource_samples, experiment_id=run_id))

        exit_code, observed = fixture_capture(
            None if dns_timeout else dns_code, http_code, f"{index:08x}".encode("ascii"),
            dns_error="timeout" if dns_timeout else "socket-error",
        )
        staged = store.stage_capture(run_id, observed, interrupted=interrupted)
        expected_status = EvidenceStatus.PARTIAL if interrupted else EvidenceStatus.COMPLETE
        self.assertEqual((staged.exit_code, staged.evidence_status), (exit_code, expected_status))
        store.publish(RunRecord(
            run_id, "synthetic-repeatability-lab", deployment, spec, started_at, ended_at,
            Outcome.INTERRUPTED if interrupted else Outcome.COMPLETED, exit_code, expected_status, CleanupStatus.VERIFIED, True, True,
        ))
        return EvidenceBundle.open(root, run_id)

    def plan(self):
        namespace, ifindex = _SCOPE
        return {"version": 1, "worlds": {
            name: {"world_sha256": self.worlds[name].sha256, "runs": [
                {"experiment_id": bundle.manifest.run.experiment_id, "manifest_sha256": bundle.manifest.sha256,
                 "dns_scope": {**asdict(namespace), "analysis_ifindex": ifindex} if _EXPECTED[name][0] is not None else None}
                for bundle in self.bundles[name]
            ]}
            for name in WORLD_NAMES
        }}

    def invoke(self, plan):
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        return self._verify_prepared(self.roots)

    @staticmethod
    def _root_args(roots):
        return [arg for name, path in roots.items() for arg in ("--root", name, str(path))]

    def _selection_args(self):
        return [arg for name, bundles in self.bundles.items() for bundle in bundles
                for arg in ("--run", name, bundle.manifest.run.experiment_id)]

    def _verify_prepared(self, roots, *options):
        return self._cli("verify-world-repeatability", str(self.plan_path), *self._root_args(roots), *options)

    @staticmethod
    def _cli(operation, *args):
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main(["evidence", operation, *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def _assert_world_resources(self, previous, world):
        self.assertNotIn("resource_summary", previous)
        name = world["name"]
        summary = world["resource_summary"]
        self.assertEqual(set(summary["roles"]), set() if name == "blackout" else {"analysis", "simulator"})
        totals = {"raw_artifacts": 0, "normalized_events": 0}
        for before, run, bundle in zip(previous["runs"], world["runs"], self.bundles[name], strict=True):
            self.assertNotIn("qemu_resources", before)
            self.assertEqual({k: v for k, v in run.items() if k != "qemu_resources"}, before)
            measured = run["qemu_resources"]
            manifest = bundle.manifest
            self.assertEqual(measured["manifest_sha256"], manifest.sha256)
            self.assertEqual(measured["experiment_id"], manifest.run.experiment_id)
            sizes = {
                "raw_artifacts": sum(item.size_bytes for item in manifest.artifacts),
                "normalized_events": manifest.events.size_bytes,
            }
            self.assertEqual(measured["retained_bytes"], sizes)
            for field, count in sizes.items():
                totals[field] += count
            if name == "blackout":
                self.assertEqual(measured["scope"], "unpaired-network-smoke")
                self.assertEqual(measured["resources"], {})
            else:
                self.assertEqual(measured, verify_qemu_resources(bundle, manifest_sha256=manifest.sha256))
        self.assertEqual(summary["retained_bytes"], totals)

    def test_plan_pin_precedes_run_access_and_rejects_changed_selection_or_repeated_pins(self):
        plan = self.plan()
        expected = decode_world_repeatability_plan(plan).sha256
        code, out, err = self.invoke(plan)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(self._verify_prepared(self.roots, "--plan-sha256", expected), (code, out, err))
        plan["worlds"]["blackout"]["runs"][0]["manifest_sha256"] = "a" * 64
        replacement = decode_world_repeatability_plan(plan).sha256
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8")
        with patch.object(EvidenceBundle, "open", side_effect=AssertionError("Opened an unpinned selection")):
            for args, message in (
                (("--plan-sha256", expected), "pinned SHA-256"),
                (("--plan-sha256", ""), "lowercase SHA-256"),
                (("--plan-sha256", expected, "--plan-sha256", replacement), "only once"),
            ):
                with self.subTest(args=args):
                    code, out, err = self._verify_prepared(self.roots, *args, "--include-timing", "--include-storage")
                    self.assertEqual((code, out), (1, ""))
                    self.assertIn(message, json.loads(err)["error"])

    def test_timing_preserves_pinned_timestamps_and_keeps_run_order_separate_from_chronology(self):
        self.bundles["blackout"] = [
            self.seal(
                "blackout", 8, started_at="2026-12-08T00:00:22.125+00:00", ended_at="2026-12-08T00:00:24.125023Z",
            ),
            self.seal("blackout", 9, started_at="2026-12-08T00:00:12Z", ended_at="2026-12-08T00:00:15+00:00"),
            self.seal("blackout", 10, started_at="2026-12-08T00:00:05Z", ended_at="2026-12-08T00:00:07Z"),
        ]
        plan = self.plan()
        code, out, err = self.invoke(plan)
        self.assertEqual((code, err), (0, ""))
        original = json.loads(out)
        code, out, err = self._verify_prepared(self.roots, "--include-timing")
        self.assertEqual((code, err), (0, ""))
        self.assertNotIn(self.root.name, out)
        report = json.loads(out)
        typed = decode_world_repeatability_plan(plan)
        review = repeatability.verify_world_repeatability(typed, self.roots, include_timing=True)
        self.assertEqual(report, {**review, "ok": True})
        self.assertEqual((original.pop("schema_version"), report.pop("schema_version")), (1, 6))
        limits = original.pop("limitations")
        self.assertEqual(report.pop("limitations")[:len(limits)], limits)

        study = report.pop("timing_summary")
        self.assertEqual((study["run_count"], study["peak_active"]), (7, 4))
        self.assertIs(study["strictly_separated"], False)
        self.assertEqual([pair["same_deployment"] for pair in study["overlapping_pairs"]], [False] * 6)
        for world in report["worlds"]:
            name = world["name"]
            bundles = self.bundles[name]
            summary = world.pop("timing_summary")
            self.assertEqual(summary["run_count"], len(bundles))
            self.assertIs(summary["strictly_separated"], True)
            if name == "blackout":
                expected = [bundle.manifest.run.experiment_id for bundle in reversed(bundles)]
                self.assertEqual(summary["chronological_experiment_ids"], expected)
                self.assertEqual(study["chronological_experiment_ids"][-3:], expected)
            durations = [2_000_023, 3_000_000, 2_000_000] if name == "blackout" else [2_000_000]
            for run, bundle, duration in zip(world["runs"], bundles, durations, strict=True):
                self.assertEqual(run["experiment_id"], bundle.manifest.run.experiment_id)
                self.assertEqual(run.pop("timing"), {
                    "started_at": bundle.manifest.run.started_at, "ended_at": bundle.manifest.ended_at,
                    "recorded_wall_duration_us": duration,
                })
        self.assertEqual(report, original)

    def test_timing_with_resource_and_storage_reviews_keeps_mismatches_and_interrupted_runs(self):
        self.bundles["ghost-internet"] = [self.seal("ghost-internet", 8, crossed_dns=True)]
        self.bundles["slow-internet"] = [self.seal("slow-internet", 9, interrupted=True)]
        self.plan_path.write_text(json.dumps(self.plan()), encoding="utf-8")
        options = ["--include-resources"]
        if sys.platform == "linux":
            options.extend(("--include-storage", "--include-spool"))
        for option in options:
            with self.subTest(option=option):
                code, out, err = self._verify_prepared(self.roots, option, "--include-timing")
                self.assertEqual((code, err), (1, ""))
                report = json.loads(out)
                self.assertEqual(report["schema_version"], 6)
                self.assertIs(report["recorded_outcomes_met"], False)
                self.assertEqual(report["timing_summary"]["run_count"], 7)
                if option != "--include-resources":
                    self.assertEqual(report["storage_summary"]["bundles"], 7)
                for world in report["worlds"]:
                    self.assertIn("resource_summary", world)
                    expected = [bundle.manifest.run.experiment_id for bundle in self.bundles[world["name"]]]
                    self.assertEqual(world["timing_summary"]["chronological_experiment_ids"], expected)
                    for run in world["runs"]:
                        self.assertEqual(run["timing"]["recorded_wall_duration_us"], 2_000_000)
                        self.assertIn("qemu_resources", run)
                        if option == "--include-spool":
                            self.assertEqual(run["storage"]["spool"]["kind"], "network-smoke")

    def test_paired_overlap_requires_two_admitted_sample_intervals_in_the_same_run(self):
        def samples(pid, *timestamps):
            return tuple((ns, observation(pid=pid, start=pid + 100, rss=300)) for ns in timestamps)

        name = "ghost-internet"
        analysis = samples(100, 100, 500)
        self.bundles[name] = [
            self.seal(name, i, retain_dns_scope=True, resource_samples=(analysis, samples(101, *times)))
            for i, times in enumerate(((125, 600), (500, 700), (501, 800), (200,), ()), 8)
        ]
        self.bundles["broken-internet"] = [
            self.seal("broken-internet", 13, resource_samples=(analysis, samples(101, 200, 300))),
        ]
        self.plan_path.write_text(json.dumps(self.plan()), encoding="utf-8")
        code, out, err = self._verify_prepared(self.roots, "--include-resources", "--include-timing")
        self.assertEqual((code, err), (0, ""))
        worlds = {world["name"]: world["runs"] for world in json.loads(out)["worlds"]}
        self.assertEqual([run["paired_sample_overlap_ns"] for run in worlds[name]], [375, 0, 0, None, None])
        self.assertEqual(worlds["broken-internet"][0]["qemu_resources"]["paired_generation_verification"], "legacy-unbound")
        for other in set(WORLD_NAMES) - {name}:
            for run in worlds[other]:
                self.assertIsNone(run["paired_sample_overlap_ns"])
        for run, bundle in zip(worlds[name], self.bundles[name], strict=True):
            self.assertEqual(run["qemu_resources"], verify_qemu_resources(bundle, manifest_sha256=bundle.manifest.sha256))

    def test_optional_resource_review_keeps_tied_peaks_and_per_role_sample_windows(self):
        name = "ghost-internet"
        peak = (100_000_000, observation(pid=100, start=200, rss=900))
        last = (1_400_000_000, observation(pid=100, start=200, user=39, rss=320))
        simulator = (115_000_000, observation(pid=101, start=201, rss=188))
        self.bundles[name] = [
            self.seal(name, 8, retain_dns_scope=True, resource_samples=((peak, last), (simulator,))),
            self.seal(name, 9, retain_dns_scope=True, resource_samples=((peak,), ())),
        ]
        code, out, err = self.invoke(self.plan())
        self.assertEqual((code, err), (0, ""))
        original = json.loads(out)
        code, out, err = self._cli(
            "verify-world-repeatability", str(self.plan_path), *self._root_args(self.roots), "--include-resources",
        )
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        self.assertEqual((original["schema_version"], report["schema_version"]), (1, 2))
        self.assertIn(
            "The unpaired network fixture has no QEMU resource collector. An empty set of roles supplies no measurement.",
            report["limitations"],
        )
        for review in (original, report):
            self.assertNotIn("storage_summary", review)
            for world in review["worlds"]:
                self.assertNotIn("storage_summary", world)
                for run in world["runs"]:
                    self.assertNotIn("storage", run)
        self.assertEqual(report["plan_sha256"], original["plan_sha256"])
        worlds = {world["name"]: world for world in report["worlds"]}
        for previous in original["worlds"]:
            with self.subTest(world=previous["name"]):
                self._assert_world_resources(previous, worlds[previous["name"]])

        for run, bundle in zip(worlds[name]["runs"], self.bundles[name], strict=True):
            measured = run["qemu_resources"]
            self.assertEqual(measured["paired_generation_verification"], "admission-bound")
            locator = measured["resources"]["analysis"]["peak_rss_sample"]
            self.assertEqual(bundle.inspect(RawReference.from_mapping(locator["raw_ref"])), frame(*peak))
        for role in worlds["broken-internet"]["resource_summary"]["roles"].values():
            self.assertEqual(role["status_counts"], {"sampled": 0, "unavailable": 0, "not-selected": 1})
            self.assertEqual((role["peak_sampled_rss_bytes"], role["peak_rss_runs"]), (None, []))
        summary = worlds[name]["resource_summary"]
        self.assertEqual(summary["generation_verification_counts"], {"admission-bound": 2, "legacy-unbound": 0})
        run_ids = [bundle.manifest.run.experiment_id for bundle in self.bundles[name]]
        for role, count, intervals, rss, peaks, missing in (
            ("analysis", 3, 1, 900, run_ids, 0), ("simulator", 1, 0, 188, run_ids[:1], 1),
        ):
            with self.subTest(role=role):
                row = summary["roles"][role]
                self.assertEqual(row["status_counts"], {"sampled": 2 - missing, "unavailable": missing, "not-selected": 0})
                self.assertEqual((row["sample_count"], row["interval_runs"]), (count, intervals))
                self.assertEqual((row["peak_sampled_rss_bytes"], row["peak_rss_runs"]), (rss * 4096, peaks))

    def test_blackout_resource_study_preserves_empty_windows_and_exact_sample_references(self):
        peak = (100_000_000, observation(pid=100, start=200, rss=900))
        last = (1_400_000_000, observation(pid=100, start=200, user=39, rss=320))
        self.bundles["blackout"] = [
            self.seal("blackout", index, resource_samples=samples)
            for index, samples in enumerate(((peak, last), (peak,), ()), 8)
        ]
        self.plan_path.write_text(json.dumps(self.plan()), encoding="utf-8")
        options = ("--include-resources", "--include-storage") if sys.platform == "linux" else ("--include-resources",)
        for option in options:
            with self.subTest(option=option):
                code, out, err = self._verify_prepared(self.roots, option)
                self.assertEqual((code, err), (0, ""))
                report = json.loads(out)
                self.assertTrue(report["recorded_outcomes_met"])
                self.assertFalse(any("has no QEMU resource collector" in item for item in report["limitations"]))
                world = next(item for item in report["worlds"] if item["name"] == "blackout")
                summary = world["resource_summary"]
                self.assertEqual(summary["generation_verification_counts"], {"admission-bound": 2, "legacy-unbound": 0})
                self.assertEqual(set(summary["roles"]), {"analysis"})
                self.assertEqual(summary["roles"]["analysis"], {
                    "status_counts": {"sampled": 2, "unavailable": 1, "not-selected": 0},
                    "sample_count": 3, "interval_runs": 1, "peak_sampled_rss_bytes": 900 * 4096,
                    "peak_rss_runs": [bundle.manifest.run.experiment_id for bundle in self.bundles["blackout"][:2]],
                })
                for run, bundle in zip(world["runs"], self.bundles["blackout"], strict=True):
                    measured = run["qemu_resources"]
                    self.assertEqual(measured, verify_qemu_resources(bundle, manifest_sha256=bundle.manifest.sha256))
                    sample = measured["resources"]["analysis"]["peak_rss_sample"]
                    if sample is not None:
                        self.assertEqual(bundle.inspect(RawReference.from_mapping(sample["raw_ref"])), frame(*peak))

    def test_blackout_cohort_rejects_a_mixture_of_selected_and_unselected_collectors(self):
        self.bundles["blackout"][0] = self.seal("blackout", 8, resource_samples=())
        code, out, err = self.invoke(self.plan())
        self.assertEqual((code, out), (1, ""))
        self.assertIn("matching collectors", json.loads(err)["error"])

    @unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation counters")
    def test_storage_uses_selected_sealed_files_and_directories_including_unmet_outcomes(self):
        name = "ghost-internet"
        # Leave the original passing run on disk, outside the new selection.
        self.bundles[name] = [self.seal(name, 8, crossed_dns=True)]
        self.plan_path.write_text(json.dumps(self.plan()), encoding="utf-8")
        code, out, err = self._verify_prepared(self.roots, "--include-storage")
        self.assertEqual((code, err), (1, ""))
        report = json.loads(out)
        self.assertEqual(report["schema_version"], 3)
        self.assertIs(report["recorded_outcomes_met"], False)
        self.assertEqual(report["plan_sha256"], decode_world_repeatability_plan(self.plan()).sha256)
        all_directories = []
        for world in report["worlds"]:
            name = world["name"]
            self.assertIn("resource_summary", world)
            directories = []
            for run, bundle in zip(world["runs"], self.bundles[name], strict=True):
                self.assertIn("qemu_resources", run)
                directory = self.roots[name] / bundle.manifest.run.experiment_id
                directories.append(directory)
                storage = run["storage"]
                self.assertEqual(storage["scope"], "sealed-evidence-filesystem-allocation")
                self.assertEqual((storage["schema_version"], storage["stat_block_bytes"]), (1, 512))
                self.assertIn("checked_at_utc", storage)
                self.assertEqual(storage["experiment_id"], directory.name)
                self.assertEqual(storage["manifest_sha256"], bundle.manifest.sha256)
                manifest_digest = sha256((directory / "manifest.json").read_bytes()).hexdigest()
                self.assertEqual(storage["manifest_file_sha256"], manifest_digest)
                expected = _storage_totals([directory])
                self.assertEqual(storage["components"], expected["components"])
                self.assertEqual(storage["directory_allocated_bytes"], expected["directory_allocated_bytes"])
                self.assertEqual(storage["total_allocated_bytes"], expected["allocated_bytes"])
            self.assertEqual(world["storage_summary"], _storage_totals(directories))
            all_directories.extend(directories)
        self.assertEqual(len(all_directories), 7)
        self.assertEqual(report["storage_summary"], _storage_totals(all_directories))

    @unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation counters")
    def test_storage_refuses_unrecognized_member_without_partial_totals(self):
        self.plan_path.write_text(json.dumps(self.plan()), encoding="utf-8")
        options = ("--include-resources", "--include-storage")
        code, out, err = self._verify_prepared(self.roots, *options)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out)["storage_summary"]["bundles"], 7)
        last = self.bundles["custom"][0].manifest.run.experiment_id
        (self.roots["custom"] / last / "unexpected").write_bytes(b"untracked")
        code, out, err = self._verify_prepared(self.roots, *options)
        self.assertEqual((code, out), (1, ""))
        self.assertIs(json.loads(err)["ok"], False)
        self.assertIn("unrecognized", json.loads(err)["error"])

    @unittest.skipIf(sys.platform == "linux", "requires a platform without Linux allocation counters")
    def test_storage_refuses_an_unsupported_platform_without_returning_a_resource_report(self):
        self.plan_path.write_text(json.dumps(self.plan()), encoding="utf-8")
        code, out, err = self._verify_prepared(self.roots, "--include-storage")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("Linux", json.loads(err)["error"])

    @unittest.skipUnless(sys.platform == "linux", "requires Linux directory descriptors")
    def test_storage_refuses_an_identical_copy_substituted_after_plan_checks(self):
        self.plan_path.write_text(json.dumps(self.plan()), encoding="utf-8")
        check_budget = repeatability._study_timeout
        root = self.roots["blackout"]
        run = root / self.bundles["blackout"][0].manifest.run.experiment_id

        def replace_checked_bundle(cohorts):
            timeout = check_budget(cohorts)
            saved = run.rename(self.root / "saved")
            shutil.copytree(saved, run)
            return timeout

        with patch.object(repeatability, "_study_timeout", side_effect=replace_checked_bundle):
            code, out, err = self._verify_prepared(self.roots, "--include-storage")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("changed before allocation", json.loads(err)["error"])

    @unittest.skipUnless(sys.platform == "linux", "requires Linux directory descriptors")
    def test_storage_rechecks_early_world_files_after_assessing_the_last_world(self):
        self.plan_path.write_text(json.dumps(self.plan()), encoding="utf-8")
        review = repeatability._review_world
        run = self.bundles[WORLD_NAMES[0]][0].manifest.run.experiment_id
        manifest = self.roots[WORLD_NAMES[0]] / run / "manifest.json"

        def change_measured_file(cohort, **kwargs):
            result = review(cohort, **kwargs)
            if cohort.selection.name == WORLD_NAMES[-1]:
                manifest.write_bytes(manifest.read_bytes() + b"\n")
            return result

        with patch.object(repeatability, "_review_world", side_effect=change_measured_file):
            code, out, err = self._verify_prepared(self.roots, "--include-storage")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("bundle member changed", json.loads(err)["error"])

    @unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation counters")
    def test_measures_only_selected_spools_including_unmet_protocol_outcomes(self):
        analysis = (100_000_000, observation(pid=100, start=200))
        simulator = (115_000_000, observation(pid=101, start=201))
        self.bundles["ghost-internet"] = [
            self.seal("ghost-internet", 8, retain_dns_scope=True, resource_samples=((analysis,), (simulator,))),
            self.seal("ghost-internet", 9, retain_dns_scope=True, resource_samples=((analysis,), ())),
        ]
        self.bundles["slow-internet"] = [self.seal("slow-internet", 10, crossed_dns=True)]
        self.plan_path.write_text(json.dumps(self.plan()), encoding="utf-8")
        code, out, err = self._verify_prepared(self.roots, "--include-spool")
        self.assertEqual((code, err), (1, ""))
        self.assertNotIn(self.root.name, out)
        report = json.loads(out)
        self.assertEqual(report["schema_version"], 5)
        self.assertIs(report["recorded_outcomes_met"], False)
        self.assertFalse(any("exclude spools" in text for text in report["limitations"]))
        selected = []
        for world in report["worlds"]:
            name = world["name"]
            self.assertIn("resource_summary", world)
            directories = [self.roots[name] / b.manifest.run.experiment_id for b in self.bundles[name]]
            for row, directory in zip(world["runs"], directories, strict=True):
                storage = row["storage"]
                self.assertEqual(storage["manifest_sha256"], row["qemu_resources"]["manifest_sha256"])
                self.assertEqual(storage["components"], _storage_totals([directory], include_spool=True)["components"])
                self.assertEqual(storage["spool"]["kind"], "network-smoke")
                if name == "ghost-internet":
                    self.assertIn("paired-qemu-resources.stage", storage["spool"]["files"])
            self.assertEqual(world["storage_summary"], _storage_totals(directories, include_spool=True))
            selected.extend(directories)
        self.assertEqual(report["storage_summary"], _storage_totals(selected, include_spool=True))
        self.assertEqual(report["storage_summary"]["bundles"], 8)

    @unittest.skipUnless(sys.platform == "linux", "requires Linux directory descriptors")
    def test_spool_replacement_after_selection_rejects_an_identical_copy(self):
        self.plan_path.write_text(json.dumps(self.plan()), encoding="utf-8")
        run = self.bundles["custom"][0].manifest.run.experiment_id
        spool = self.roots["custom"] / ".network-smoke" / run
        check_budget = repeatability._study_timeout

        def replace_checked_spool(cohorts):
            timeout = check_budget(cohorts)
            saved = spool.rename(self.root / "previous")
            shutil.copytree(saved, spool)
            return timeout

        with patch.object(repeatability, "_study_timeout", side_effect=replace_checked_spool):
            code, out, err = self._verify_prepared(self.roots, "--include-spool")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("spool changed", json.loads(err)["error"])

    @unittest.skipUnless(sys.platform == "linux", "requires Linux directory descriptors")
    def test_last_world_cannot_change_an_earlier_spool_or_leave_partial_totals(self):
        self.plan_path.write_text(json.dumps(self.plan()), encoding="utf-8")
        run = self.bundles[WORLD_NAMES[0]][0].manifest.run.experiment_id
        stage = self.roots[WORLD_NAMES[0]] / ".network-smoke" / run / "console.stage"
        review = repeatability._review_world

        def change_measured_spool(cohort, **kwargs):
            result = review(cohort, **kwargs)
            if cohort.selection.name == WORLD_NAMES[-1]:
                stage.write_bytes(stage.read_bytes() + b"x")
            return result

        with patch.object(repeatability, "_review_world", side_effect=change_measured_spool):
            code, out, err = self._verify_prepared(self.roots, "--include-storage", "--include-spool")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("spool file changed", json.loads(err)["error"])
        code, out, err = self._verify_prepared(self.roots, "--include-storage")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out)["schema_version"], 3)

    def test_resealed_rss_disagreement_refuses_the_whole_resource_report(self):
        name = "ghost-internet"
        sample = (100_000_000, observation(pid=100, start=200, rss=900))
        original = self.seal(name, 8, retain_dns_scope=True, resource_samples=((sample,), ()))
        manifest = original.manifest
        root = self.root / "resealed"
        root.mkdir()
        writer = EvidenceWriter(root, manifest.run.to_dict())
        for artifact in manifest.artifacts:
            with original.open_artifact(artifact.artifact_id) as stream:
                writer.add_artifact(artifact.artifact_id, artifact.collector_id, stream)
        for event in original.verify():
            row = event.to_dict()
            if event.event_type is EventType.RESOURCE_SAMPLE:
                row["payload"]["memory_bytes"] += 4096
            writer.add_event(row)
        writer.seal(
            ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code,
            cleanup=manifest.cleanup.value, coverage=[scope.to_dict() for scope in manifest.coverage],
            limitations=list(manifest.limitations),
        )
        resealed = EvidenceBundle.open(root, manifest.run.experiment_id)
        resealed.verify()
        self.assertNotEqual(resealed.manifest.sha256, manifest.sha256)
        self.roots[name] = root
        self.bundles[name] = [resealed]
        self.plan_path.write_text(json.dumps(self.plan()), encoding="utf-8")
        code, out, err = self._cli(
            "verify-world-repeatability", str(self.plan_path), *self._root_args(self.roots), "--include-resources",
        )
        self.assertEqual((code, out), (1, ""))
        self.assertIn("resource observations", json.loads(err)["error"])
        code, out, err = self._verify_prepared(self.roots, "--include-resources", "--include-timing")
        self.assertEqual((code, out), (1, ""))
        self.assertIn("resource observations", json.loads(err)["error"])

    def test_cli_prepares_exact_portable_plan_for_sealed_scope_and_relocated_roots(self):
        for index, name in enumerate(("ghost-internet", "broken-internet", "slow-internet"), 8):
            self.bundles[name] = [self.seal(name, index, retain_dns_scope=True)]
        expected = self.plan()
        for cohort in expected["worlds"].values():
            for row in cohort["runs"]:
                row["dns_scope"] = None
        roots = dict(reversed(tuple(self.roots.items())))
        selections = self._selection_args()
        shuffled = [arg for index in reversed(range(0, len(selections), 3)) for arg in selections[index:index + 3]]
        with (
            patch.object(EvidenceBundle, "verify", side_effect=AssertionError("Prepared a plan by assessing outcomes")),
            patch.object(EvidenceBundle, "events", side_effect=AssertionError("Prepared a plan by reading event rows")),
            patch.object(EvidenceBundle, "open_artifact", side_effect=AssertionError("Prepared a plan by reading artifacts")),
            patch.object(EvidenceBundle, "inspect", side_effect=AssertionError("Prepared a plan by inspecting raw bytes")),
        ):
            code, stdout, stderr = self._cli("prepare-world-repeatability", *self._root_args(roots), *shuffled)
        self.assertEqual((code, stderr), (0, ""))
        exact = canonical_json(expected) + b"\n"
        self.assertEqual(stdout.encode("utf-8"), exact)
        self.plan_path.write_bytes(stdout.encode("utf-8"))

        code, verified, stderr = self._verify_prepared(self.roots)
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(verified)["plan_sha256"], sha256(exact).hexdigest())
        moved = self.root / "relocated"
        moved.mkdir()
        self.roots = {name: path.rename(moved / name) for name, path in self.roots.items()}
        self.assertEqual(self._verify_prepared(self.roots), (code, verified, stderr))

        # Supply another valid sealed bundle under the exact original run ID.
        name = "ghost-internet"
        original, = self.bundles[name]
        run_id = original.manifest.run.experiment_id
        root = self.roots[name]
        fresh = self.root / "replacement"
        fresh.mkdir()
        self.roots[name] = fresh
        replacement = self.seal(name, int(run_id, 16), crossed_dns=True, retain_dns_scope=True)
        self.roots[name] = root
        self.assertNotEqual(replacement.manifest.sha256, original.manifest.sha256)
        (root / run_id).rename(moved / "original-ghost")
        (fresh / run_id).rename(root / run_id)
        code, stdout, stderr = self._verify_prepared(self.roots)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("pinned manifest", json.loads(stderr)["error"])

        code, prepared, stderr = self._cli("prepare-world-repeatability", *self._root_args(self.roots), *shuffled)
        self.assertEqual((code, stderr), (0, ""))
        expected["worlds"][name]["runs"][0]["manifest_sha256"] = replacement.manifest.sha256
        self.assertEqual(prepared.encode("utf-8"), canonical_json(expected) + b"\n")
        self.plan_path.write_bytes(prepared.encode("utf-8"))
        code, stdout, stderr = self._verify_prepared(self.roots)
        self.assertEqual((code, stderr), (1, ""))
        self.assertIs(json.loads(stdout)["recorded_outcomes_met"], False)

    def test_cli_prepares_legacy_explicit_scope_and_rejects_invalid_selection(self):
        namespace, ifindex = _SCOPE

        def scope_args(run_id):
            return ("--dns-scope", run_id, namespace.boot_id, str(namespace.device), str(namespace.inode), str(ifindex))

        selections = self._selection_args()
        roots = self._root_args(self.roots)
        legacy = [arg for name, bundles in self.bundles.items() if _EXPECTED[name][0] is not None
                  for bundle in bundles for arg in scope_args(bundle.manifest.run.experiment_id)]
        code, stdout, stderr = self._cli("prepare-world-repeatability", *roots, *selections, *legacy)
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(stdout.encode("utf-8"), canonical_json(self.plan()) + b"\n")
        self.plan_path.write_bytes(stdout.encode("utf-8"))
        code, stdout, stderr = self._verify_prepared(self.roots)
        self.assertEqual((code, stderr), (0, ""))
        self.assertIs(json.loads(stdout)["recorded_outcomes_met"], True)

        for reason, options in (
            ("missing world roster", [*roots, *selections[:-3]]),
            ("duplicate run pin", [*roots, *selections, *selections[:3]]),
            ("unselected scope", [*roots, *selections, *scope_args("f" * 32)]),
            ("Blackout scope", [*roots, *selections, *scope_args(selections[2])]),
        ):
            with self.subTest(reason=reason):
                code, stdout, stderr = self._cli("prepare-world-repeatability", *options)
                self.assertEqual((code, stdout), (1, ""))
                self.assertIs(json.loads(stderr)["ok"], False)

    def test_cli_preparation_rejects_wrong_fixture_mixed_baseline_and_unaligned_timeout(self):
        original = self.bundles["blackout"][-1]
        legacy = profile_fixture.FixtureProfileReportTests()
        legacy.root = self.roots["blackout"]
        self.bundles["blackout"][-1] = legacy.bundle(fixture_exit=1, run_id=f"{10:032x}")
        code, stdout, stderr = self._cli("prepare-world-repeatability", *self._root_args(self.roots), *self._selection_args())
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("v2", json.loads(stderr)["error"])

        self.bundles["blackout"][-1] = self.seal("blackout", 8, baseline="9" * 64)
        code, stdout, stderr = self._cli("prepare-world-repeatability", *self._root_args(self.roots), *self._selection_args())
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("blackout", json.loads(stderr)["error"])

        self.bundles["blackout"][-1] = original
        changed = self.worlds["custom"].settings()
        changed["experiment"]["timeout_seconds"] += 1
        self.worlds["custom"] = validate_world(changed)
        self.bundles["custom"] = [self.seal("custom", 9)]
        code, stdout, stderr = self._cli("prepare-world-repeatability", *self._root_args(self.roots), *self._selection_args())
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("timeout", json.loads(stderr)["error"])

    def test_canonical_output_preserves_success_unmet_and_integrity_failure(self):
        for expected in (0, 1):
            if expected:
                self.bundles["ghost-internet"] = [self.seal("ghost-internet", 8, crossed_dns=True)]
            plan = decode_world_repeatability_plan(self.plan())
            self.plan_path.write_bytes(canonical_json(plan.to_dict()))
            options = ("--include-resources", "--include-timing", "--plan-sha256", plan.sha256)
            code, pretty, errors = self._verify_prepared(self.roots, *options)
            self.assertEqual((code, errors), (expected, ""))
            report = json.loads(pretty)
            self.assertEqual(pretty, json.dumps(report, indent=2, sort_keys=True) + "\n")
            code, compact, errors = self._verify_prepared(self.roots, *options, "--canonical")
            self.assertEqual((code, errors), (expected, ""))
            self.assertEqual(compact.encode(), canonical_json(report) + b"\n")
            self.assertIs(report["ok"], expected == 0)

        code, stdout, errors = self._verify_prepared(self.roots, "--canonical", "--plan-sha256", "0" * 64)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(errors)["ok"], False)

    def test_seven_v2_bundles_meet_recorded_outcomes_and_crossed_dns_is_a_reported_mismatch(self):
        self.assertEqual(sum(map(len, self.bundles.values())), 7)
        selection = self.plan()
        code, stdout, stderr = self.invoke(selection)
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertIs(report["recorded_outcomes_met"], True)
        self.assertEqual(report["plan_sha256"], sha256(canonical_json(selection) + b"\n").hexdigest())
        self.assertEqual(report["fixture"], {"id": "network-smoke", "sha256": NETWORK_SMOKE_FILES_FIXTURE_SHA256})
        self.assertEqual(tuple(cohort["name"] for cohort in report["worlds"]), WORLD_NAMES)
        for cohort in report["worlds"]:
            name = cohort["name"]
            with self.subTest(world=name):
                self.assertEqual(cohort["world_sha256"], self.worlds[name].sha256)
                self.assertEqual(len(cohort["runs"]), len(self.bundles[name]))
                timed = _EXPECTED[name][0] is not None
                self.assertEqual(cohort["dns_tap"], {
                    "timestamp_pairs": int(timed), "minimum_timestamp_delta_ns": 123 if timed else None,
                    "maximum_timestamp_delta_ns": 123 if timed else None, "completed_fixture_runs": len(self.bundles[name]),
                    "fixture_timeouts": 0, "timeouts_with_retained_query": 0, "timeouts_with_retained_reply": 0,
                })
                for protocol, expected_code in zip(("dns", "http"), _EXPECTED[name], strict=True):
                    observation = cohort["protocols"][protocol]
                    self.assertEqual(observation["expected_code"], expected_code)
                    kind = "corroborated" if expected_code is not None else "expected-unavailable"
                    self.assertEqual(observation["counts"][kind], len(self.bundles[name]))

        self.bundles["ghost-internet"] = [self.seal("ghost-internet", 10, crossed_dns=True)]
        code, stdout, stderr = self.invoke(self.plan())
        self.assertEqual((code, stderr), (1, ""))
        report = json.loads(stdout)
        self.assertIs(report["recorded_outcomes_met"], False)
        ghost = next(cohort for cohort in report["worlds"] if cohort["name"] == "ghost-internet")
        self.assertEqual(ghost["protocols"]["dns"]["counts"]["not-met"], 1)
        self.assertEqual(ghost["protocols"]["http"]["counts"]["corroborated"], 1)
        self.assertEqual(ghost["dns_tap"]["timestamp_pairs"], 0)

    def test_completed_packet_window_must_fit_the_selected_world_even_with_matching_dns(self):
        name = "ghost-internet"

        limit = self.worlds[name].timeout_seconds * 1_000_000_000
        self.bundles[name].append(self.seal(name, 8, socket_window_ns=limit))
        code, stdout, stderr = self.invoke(self.plan())
        self.assertEqual((code, stderr), (0, ""))
        self.assertIs(json.loads(stdout)["recorded_outcomes_met"], True)

        self.bundles[name].append(self.seal(name, 9, socket_window_ns=limit + 1))
        code, stdout, stderr = self.invoke(self.plan())
        self.assertEqual((code, bool(stdout)), (1, False))
        self.assertIn("DNS evidence failed verification", json.loads(stderr)["error"])

    def test_address_world_requires_exactly_one_enrolled_a_answer_from_retained_pcap(self):
        name = "ghost-internet"
        cases = (((), []), ((_WRONG_A_RECORD,), [_WRONG_DNS_ADDRESS]),
                 ((A_RECORD, A_RECORD), [SIMULATOR_ADDRESS, SIMULATOR_ADDRESS]))
        samples = [self.seal(name, index, dns_answers=answers) for index, (answers, _) in enumerate(cases, 8)]
        self.bundles[name].extend(samples)

        code, stdout, stderr = self.invoke(self.plan())
        self.assertEqual((code, stderr), (1, ""))
        report = json.loads(stdout)
        self.assertIs(report["recorded_outcomes_met"], False)
        worlds = {cohort["name"]: cohort for cohort in report["worlds"]}
        ghost = worlds[name]
        accepted, *refused = ghost["runs"]
        self.assertEqual(accepted["dns"]["status"], "corroborated")
        self.assertEqual(accepted["dns"]["independent"]["pairs"][0]["answers"], [SIMULATOR_ADDRESS])
        self.assertEqual(ghost["dns_tap"]["timestamp_pairs"], 1)
        for run, bundle, (answers, addresses) in zip(refused, samples, cases, strict=True):
            with self.subTest(addresses=addresses):
                self.assertEqual(run["dns"]["status"], "not-met")
                self.assertEqual(run["dns"]["corroboration_status"], "corroborated")
                self.assertIn("dns-observation-not-met", run["issues"])
                pair, = run["dns"]["independent"]["pairs"]
                self.assertEqual(pair["answers"], addresses)
                locator = RawReference.from_mapping(pair["response"]["raw_ref"])
                self.assertEqual(bundle.inspect(locator)[16:], exchange(answers=answers)[1])

        broken, = worlds["broken-internet"]["runs"]
        self.assertEqual(broken["dns"]["status"], "corroborated")
        self.assertEqual(broken["dns"]["independent"]["pairs"][0]["answers"], [])

    def test_shaped_timeout_with_linked_reply_requires_the_enrolled_a_answer(self):
        name = "slow-internet"
        self.bundles[name].extend((
            self.seal(name, 8, dns_timeout=True),
            self.seal(name, 9, dns_timeout=True, dns_answers=()),
            self.seal(name, 10, dns_timeout=True, dns_answers=(_WRONG_A_RECORD,)),
        ))
        code, stdout, stderr = self.invoke(self.plan())
        self.assertEqual((code, stderr), (1, ""))
        report = json.loads(stdout)
        cohort = next(item for item in report["worlds"] if item["name"] == name)
        self.assertEqual([run["dns"]["status"] for run in cohort["runs"]],
                         ["corroborated", "recorded-timeout", "not-met", "not-met"])
        for run in cohort["runs"][1:]:
            self.assertEqual(run["dns"]["fixture_receipt"]["error"], "timeout")
            self.assertEqual(run["dns"]["independent"]["status"], "matched")
            self.assertIsNotNone(run["dns"]["tap_observation"]["response"])

    def test_tap_aggregation_keeps_native_packet_time_separate_from_fixture_timeouts(self):
        slow = "slow-internet"
        self.bundles[slow].extend((
            self.seal(slow, 8, dns_timestamps=(333, 150_000_372)),
            self.seal(slow, 9, dns_timeout=True, dns_timestamps=(123,)),
            self.seal(slow, 10, dns_timeout=True, dns_timestamps=()),
            self.seal(slow, 11, dns_timestamps=(123, 400_000_031), kernel_drops=1),
            self.seal(slow, 12, dns_timeout=True, dns_timestamps=(123, 500_000_013)),
        ))
        code, stdout, stderr = self.invoke(self.plan())
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        cohorts = {cohort["name"]: cohort for cohort in report["worlds"]}
        self.assertIs(report["recorded_outcomes_met"], True)
        self.assertEqual(cohorts[slow]["dns_tap"], {
            "timestamp_pairs": 2, "minimum_timestamp_delta_ns": 123, "maximum_timestamp_delta_ns": 150_000_039,
            "completed_fixture_runs": 6, "fixture_timeouts": 3, "timeouts_with_retained_query": 2, "timeouts_with_retained_reply": 1,
        })
        self.assertEqual(cohorts["ghost-internet"]["dns_tap"]["maximum_timestamp_delta_ns"], 123)
        self.assertEqual(cohorts["blackout"]["dns_tap"]["fixture_timeouts"], 0)

        self.bundles[slow].append(self.seal(slow, 13, dns_timeout=True, dns_timestamps=(123,), interrupted=True))
        code, stdout, stderr = self.invoke(self.plan())
        self.assertEqual((code, stderr), (1, ""))
        after = next(cohort for cohort in json.loads(stdout)["worlds"] if cohort["name"] == slow)
        self.assertEqual(after["dns_tap"], cohorts[slow]["dns_tap"])
        self.assertEqual(after["runs"][-1]["dns"]["fixture_receipt"]["error"], "timeout")
        self.assertIsNone(after["runs"][-1]["supervisor_wait"])

    def test_wrong_pin_changed_bytes_and_a_mixed_blackout_baseline_are_hard_refusals(self):
        plan = self.plan()
        plan["worlds"]["blackout"]["runs"][0]["manifest_sha256"] = "0" * 64
        code, stdout, stderr = self.invoke(plan)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)
        self.assertIn("pinned manifest", json.loads(stderr)["error"])
        code, stdout, stderr = self._verify_prepared(self.roots, "--include-timing")
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("pinned manifest", json.loads(stderr)["error"])

        original = self.bundles["blackout"][-1]
        self.bundles["blackout"][-1] = self.seal("blackout", 8, baseline="9" * 64)
        code, stdout, stderr = self.invoke(self.plan())
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)
        self.assertIn("blackout runs are incompatible", json.loads(stderr)["error"])
        self.bundles["blackout"][-1] = original

        raw = _raw_path(self.roots["blackout"] / original.manifest.run.experiment_id, "fixture-stdout")
        data = raw.read_bytes()
        raw.write_bytes(b"!" + data[1:])
        code, stdout, stderr = self.invoke(self.plan())
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)

    def test_repeatability_rejects_different_paired_images_within_one_claimed_deployment(self):
        name = "ghost-internet"
        original, = self.bundles[name]
        coherent_alternative = self.seal(name, 8, simulator_archive_sha256=sha256(b"another synthetic initramfs").hexdigest())
        same_enrollment = self.seal(name, 9)

        original_enrollment = read_paired_network_smoke_provenance(original)
        alternative = read_paired_network_smoke_provenance(coherent_alternative)
        self.assertEqual(read_paired_network_smoke_provenance(same_enrollment), original_enrollment)
        self.assertNotEqual(alternative.simulator_image.archive_sha256, original_enrollment.simulator_image.archive_sha256)
        self.assertEqual(replace(alternative, simulator_image=original_enrollment.simulator_image), original_enrollment)
        self.assertEqual(coherent_alternative.manifest.run.to_dict()["lab"], original.manifest.run.to_dict()["lab"])
        coherent_alternative.verify()

        # Each enrollment is valid on its own. Separate runs with the original enrollment also agree.
        for runs in ([coherent_alternative], [original, same_enrollment]):
            with self.subTest(runs=len(runs)):
                self.bundles[name] = runs
                code, stdout, stderr = self.invoke(self.plan())
                self.assertEqual((code, stderr), (0, ""))
                report = json.loads(stdout)
                self.assertIs(report["recorded_outcomes_met"], True)
                reports = {world["name"]: world["runs"] for world in report["worlds"]}
                self.assertEqual(
                    {item["experiment_id"]: item["paired_enrollment_artifact_sha256"] for item in reports[name]},
                    {bundle.manifest.run.experiment_id: next(
                        artifact.sha256 for artifact in bundle.manifest.artifacts
                        if artifact.artifact_id == PAIRED_ENROLLMENT_ARTIFACT
                    ) for bundle in runs},
                )
                self.assertTrue(all(row["paired_enrollment_artifact_sha256"] is None for row in reports["blackout"]))

        self.bundles[name] = [original, coherent_alternative]
        code, stdout, stderr = self.invoke(self.plan())
        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        error = json.loads(stderr)
        self.assertIs(error["ok"], False)
        self.assertIn("runs require matching sealed paired enrollment", error["error"])

    def test_python_api_refuses_an_incomplete_or_rehashed_plan_before_opening_evidence(self):
        typed = decode_world_repeatability_plan(self.plan())
        with patch.object(EvidenceBundle, "open", side_effect=AssertionError("Opened evidence before plan validation")) as opened:
            with self.assertRaisesRegex(repeatability.WorldRepeatabilityError, "boolean"):
                repeatability.verify_world_repeatability(typed, self.roots, include_resources="yes")
            with self.assertRaisesRegex(repeatability.WorldRepeatabilityError, "boolean"):
                repeatability.verify_world_repeatability(typed, self.roots, include_storage=1)
            with self.assertRaisesRegex(repeatability.WorldRepeatabilityError, "boolean"):
                repeatability.verify_world_repeatability(typed, self.roots, include_spool=1)
            with self.assertRaisesRegex(repeatability.WorldRepeatabilityError, "boolean"):
                repeatability.verify_world_repeatability(typed, self.roots, include_timing=1)
            with self.assertRaisesRegex(repeatability.WorldRepeatabilityError, "boolean"):
                repeatability.verify_world_repeatability(typed, self.roots, require_separated_commands=1)
            with self.assertRaisesRegex(repeatability.WorldRepeatabilityError, "boolean"):
                repeatability.verify_world_repeatability(typed, self.roots, require_resource_intervals=1)
            with self.assertRaisesRegex(repeatability.WorldRepeatabilityError, "controller report"):
                repeatability.verify_world_repeatability(typed, self.roots, require_separated_commands=True)
            for forged in (replace(typed, worlds=typed.worlds[:1]), replace(typed, sha256="0" * 64)):
                with self.subTest(worlds=len(forged.worlds)), self.assertRaises(repeatability.WorldRepeatabilityError):
                    repeatability.verify_world_repeatability(forged, self.roots)
            opened.assert_not_called()

    def test_combined_manifest_budget_precedes_any_raw_or_event_verification(self):
        typed = decode_world_repeatability_plan(self.plan())
        individual = max(bundle.manifest.event_count for bundles in self.bundles.values() for bundle in bundles)
        with (
            patch.object(repeatability, "MAX_COMPARISON_EVENTS", individual),
            patch.object(
                EvidenceBundle, "verify", side_effect=AssertionError("Read evidence before checking the study budget"),
            ) as verified,
            patch.object(
                repeatability, "_hold_evidence_allocation", side_effect=AssertionError("Measured before budget check"),
            ) as measured,
        ):
            options_to_check = [{}, {"include_storage": True}]
            if sys.platform == "linux":
                options_to_check.append({"include_spool": True})
            for options in options_to_check:
                with self.subTest(options=options), self.assertRaisesRegex(
                    repeatability.WorldRepeatabilityError, "combined evidence verification budget",
                ):
                    repeatability.verify_world_repeatability(typed, self.roots, **options)
            verified.assert_not_called()
            measured.assert_not_called()


if __name__ == "__main__":
    unittest.main()
