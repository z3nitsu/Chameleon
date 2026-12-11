# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise world repeatability against sealed synthetic observations for every world."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import world_repeatability as repeatability
from chameleon.__main__ import main
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome, RunRecord, RunSpec
from chameleon.evidence import EvidenceBundle, _raw_path
from chameleon.evidence_manifest import canonical_json
from chameleon.fixture_receipts import FixtureId
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256
from chameleon.network_smoke_store import NetworkSmokeEvidenceStore
from chameleon.paired_http_console import encode_http_console_row
from chameleon.paired_http_evidence import PairedHttpEvidence
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.world_repeatability_plan import decode_world_repeatability_plan
from chameleon.worlds import WORLD_NAMES, validate_world
from fixtures import blackout_smoke_supervisor as supervisor
from test_fixture_network_corroboration import exchange
from test_fixture_receipts import network
from test_http_log import line
from test_network_smoke_files_evidence import _transcript
from test_network_smoke_store import BASELINE, DEPLOYMENT, SNAPSHOT, VM, result
from test_paired_dns_capture_evidence import capture, envelope
from test_paired_dns_capture_store import _SCOPE
from test_simulator_boot import BOTH
import test_paired_world_evidence as paired_world


_EXPECTED = {
    "blackout": (None, None),
    "ghost-internet": (0, 200),
    "broken-internet": (3, 503),
    "slow-internet": (0, 200),
    "custom": (None, 503),
}


def fixture_capture(dns_code, http_code, directory):
    exit_code = int(dns_code is None or http_code is None)
    _, trace, _, _ = _transcript(exit_code, directory=directory)
    dns = (network("dns_reply", outcome="observed", rcode=dns_code) if dns_code is not None else
           network("dns_reply", outcome="unavailable", error="socket-error"))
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
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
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

    def seal(self, name, index, *, baseline=BASELINE, crossed_dns=False):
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
            vm, snapshot, baseline = paired.analysis.vm_uuid, paired.analysis.snapshot_name, paired.analysis.baseline_sha256
        store.reserve(
            run_id, spec=spec, world=world, lab_binding_sha256=deployment, vm_uuid=vm, snapshot_name=snapshot,
            baseline_sha256=baseline, paired=paired, dns_scope=dns_scope, capture_http=http_code is not None,
        )
        if paired is not None:
            qdisc = paired_world._SLOW_QDISC if name == "slow-internet" else paired_world.BASELINE
            prefix = paired_world._prefix(paired, qdisc=qdisc, capture_http=True)
            store.stage_simulator_readiness(run_id, prefix)
            if dns_code is not None:
                frames = exchange(rcode=3 if crossed_dns else dns_code)
                store.stage_dns_capture(run_id, envelope(capture(*frames), run_id=run_id))
            assert http_code is not None
            console = prefix + encode_http_console_row(line(status=str(http_code)), offset=0)
            store.stage_http_capture(run_id, PairedHttpEvidence.from_capture(
                run_id=run_id, provenance=paired, startup_prefix=prefix, capture=result(console),
            ))

        exit_code, observed = fixture_capture(dns_code, http_code, f"{index:08x}".encode("ascii"))
        staged = store.stage_capture(run_id, observed)
        self.assertEqual((staged.exit_code, staged.evidence_status), (exit_code, EvidenceStatus.COMPLETE))
        store.publish(RunRecord(
            run_id, "synthetic-repeatability-lab", deployment, spec, "2026-12-08T00:00:00Z", "2026-12-08T00:00:02Z",
            Outcome.COMPLETED, exit_code, EvidenceStatus.COMPLETE, CleanupStatus.VERIFIED, True, True,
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
        argv = ["evidence", "verify-world-repeatability", str(self.plan_path)]
        for name in WORLD_NAMES:
            argv.extend(("--root", name, str(self.roots[name])))
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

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

    def test_wrong_pin_changed_bytes_and_a_mixed_blackout_baseline_are_hard_refusals(self):
        plan = self.plan()
        plan["worlds"]["blackout"]["runs"][0]["manifest_sha256"] = "0" * 64
        code, stdout, stderr = self.invoke(plan)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)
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

    def test_python_api_refuses_an_incomplete_or_rehashed_plan_before_opening_evidence(self):
        typed = decode_world_repeatability_plan(self.plan())
        with patch.object(EvidenceBundle, "open", side_effect=AssertionError("Opened evidence before plan validation")) as opened:
            for forged in (replace(typed, worlds=typed.worlds[:1]), replace(typed, sha256="0" * 64)):
                with self.subTest(worlds=len(forged.worlds)), self.assertRaises(repeatability.WorldRepeatabilityError):
                    repeatability.verify_world_repeatability(forged, self.roots)
            opened.assert_not_called()

    def test_combined_manifest_budget_precedes_any_raw_or_event_verification(self):
        typed = decode_world_repeatability_plan(self.plan())
        individual = max(bundle.manifest.event_count for bundles in self.bundles.values() for bundle in bundles)
        with patch.object(repeatability, "MAX_COMPARISON_EVENTS", individual), patch.object(
            EvidenceBundle, "verify", side_effect=AssertionError("Read evidence before checking the study budget"),
        ) as verified:
            with self.assertRaisesRegex(repeatability.WorldRepeatabilityError, "combined evidence verification budget"):
                repeatability.verify_world_repeatability(typed, self.roots)
            verified.assert_not_called()


if __name__ == "__main__":
    unittest.main()
