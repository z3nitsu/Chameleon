# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify CLI resource reports against the sealed network fixture evidence store."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
import unittest

from chameleon.__main__ import main
from chameleon.evidence import _raw_path
from chameleon.events import RawReference
from chameleon.network_smoke_store import PAIRED_RESOURCE_ARTIFACTS
from chameleon.qemu_resource_capture import encode_qemu_resource_capture
from chameleon.smoke_journal import ProcessGeneration
from test_network_smoke_evidence import result
import test_network_smoke_store as network_fixture
import test_paired_resource_store as paired_fixture


RUN = network_fixture.RUN


class ResourceQualificationCliTests(unittest.TestCase):
    def setUp(self):
        self.fixture = paired_fixture.PairedResourceStoreTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.root = self.fixture.fixture.root

    def seal(self, *, selected=True):
        self.fixture._prepare(capture_resources=selected)
        if selected:
            capture = replace(self.fixture.resource_capture, simulator_samples=())
            self.fixture.store.stage_resources(RUN, capture)
        return self.fixture.store.publish(self.fixture.fixture._terminal())

    def invoke(self, digest):
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main(["evidence", "verify-qemu-resources", str(self.root), RUN, "--manifest-sha256", digest])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_report_preserves_sample_metrics_and_unavailable_role_with_exact_locator(self):
        bundle = self.seal()
        code, stdout, stderr = self.invoke(bundle.manifest.sha256)
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertEqual((report["ok"], report["scope"], report["experiment_id"], report["manifest_sha256"]),
                         (True, "retained-qemu-resource-samples", RUN, bundle.manifest.sha256))
        self.assertEqual(report["retained_bytes"], {
            "raw_artifacts": sum(item.size_bytes for item in bundle.manifest.artifacts),
            "normalized_events": bundle.manifest.events.size_bytes,
        })
        analysis, simulator = (report["resources"][role] for role in ("analysis", "simulator"))
        self.assertEqual((analysis["status"], analysis["sample_count"], analysis["sample_interval_ns"]), ("sampled", 2, 30))
        first, last = (sample for _, sample in self.fixture.analysis_samples)
        self.assertEqual(analysis["cpu_counter_delta_ns"],
                         (last.user_ticks - first.user_ticks) * 1_000_000_000 // last.clock_ticks_per_second)
        self.assertEqual(analysis["peak_sampled_rss_bytes"], last.rss_bytes)
        peak = analysis["peak_rss_sample"]
        self.assertEqual(peak, analysis["last_sample"])
        self.assertNotEqual(peak, analysis["first_sample"])
        self.assertTrue(bundle.inspect(RawReference.from_mapping(peak["raw_ref"])).endswith(last.raw_stat))
        self.assertEqual((simulator["status"], simulator["sample_count"], simulator["cpu_counter_delta_ns"], simulator["last_sample"]),
                         ("unavailable", 0, None, None))

    def test_verified_legacy_profile_can_report_unselected_resources(self):
        bundle = self.seal(selected=False)
        code, stdout, stderr = self.invoke(bundle.manifest.sha256)
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertIs(report["ok"], True)
        self.assertEqual({role: value["status"] for role, value in report["resources"].items()},
                         {"analysis": "not-selected", "simulator": "not-selected"})

    def test_stale_invalid_pin_and_changed_original_sample_are_cli_errors(self):
        bundle = self.seal()
        for pin in ("0" * 64, "wrong-format"):
            with self.subTest(pin=pin):
                code, stdout, stderr = self.invoke(pin)
                self.assertEqual((code, stdout), (1, ""))
                self.assertIs(json.loads(stderr)["ok"], False)
        raw = _raw_path(self.root / RUN, PAIRED_RESOURCE_ARTIFACTS[0])
        data = raw.read_bytes()
        raw.write_bytes(data[:-1] + bytes((data[-1] ^ 1,)))
        code, stdout, stderr = self.invoke(bundle.manifest.sha256)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)

    def test_selected_zero_nic_profile_checks_the_manifest_and_original_stat_record(self):
        lab = network_fixture.NetworkSmokeStoreTests()
        self.addCleanup(lab.doCleanups)
        lab.setUp()
        self.root = lab.root
        samples = self.fixture.analysis_samples
        last = samples[-1][1]
        lab.store.reserve(RUN, **lab.reservation, capture_resources=True)
        lab.store.stage_zero_nic_admission(RUN, ProcessGeneration(1, last.pid, last.start_ticks))
        lab.store.stage_zero_nic_resources(RUN, encode_qemu_resource_capture(samples, experiment_id=RUN))
        lab.store.stage_capture(RUN, result(lab.raw))
        bundle = lab.store.publish(lab.terminal())
        code, stdout, stderr = self.invoke(bundle.manifest.sha256)
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertEqual(report["zero_nic_generation_verification"], "admission-bound")
        self.assertEqual(set(report["resources"]), {"analysis"})
        peak = report["resources"]["analysis"]["peak_rss_sample"]
        self.assertTrue(bundle.inspect(RawReference.from_mapping(peak["raw_ref"])).endswith(last.raw_stat))
        self.assertEqual(self.invoke("0" * 64)[:2], (1, ""))

    def test_unselected_zero_nic_network_fixture_is_outside_the_resource_profile(self):
        zero_nic = network_fixture.NetworkSmokeStoreTests()
        self.addCleanup(zero_nic.doCleanups)
        zero_nic.setUp()
        self.root = zero_nic.root
        zero_nic.prepare()
        bundle = zero_nic.store.publish(zero_nic.terminal())
        code, stdout, stderr = self.invoke(bundle.manifest.sha256)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)


if __name__ == "__main__":
    unittest.main()
