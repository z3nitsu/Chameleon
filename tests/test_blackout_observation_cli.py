# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the Blackout observation command against locally sealed synthetic bundles."""

from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import unittest

from chameleon.__main__ import main
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.evidence import _raw_path
import test_smoke_evidence as fixture


class BlackoutObservationCliTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture.SmokeEvidenceTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.fixture.store.reserve(fixture.RUN, **self.fixture.args)

    def seal(self, *, captured=True, interrupted=False):
        store = self.fixture.store
        if captured:
            store.stage_capture(fixture.RUN, fixture.capture(fixture.console()), interrupted=interrupted)
        if interrupted:
            status = EvidenceStatus.PARTIAL if captured else EvidenceStatus.UNAVAILABLE
            record = self.fixture.terminal(outcome=Outcome.INTERRUPTED, evidence=status, exit_code=None)
        else:
            record = self.fixture.terminal()
        return store.publish(record)

    def invoke(self, digest):
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main([
                "evidence", "verify-blackout-observations", str(self.fixture.root), fixture.RUN,
                "--manifest-sha256", digest,
            ])
        return code, stdout.getvalue(), stderr.getvalue()

    def assert_report(self, bundle):
        manifest = bundle.manifest
        expected_counts = Counter(event.event_type.value for event in bundle.verify())
        code, stdout, stderr = self.invoke(manifest.sha256)
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertEqual(report, {
            "ok": True, "scope": "retained-blackout-observations", "schema_version": 1,
            "experiment_id": fixture.RUN, "manifest_sha256": manifest.sha256,
            "evidence_status": manifest.evidence_status.value, "exit_code": manifest.exit_code,
            "event_counts": dict(expected_counts), "coverage": [scope.to_dict() for scope in manifest.coverage],
            "sources": {artifact.artifact_id: {"sha256": artifact.sha256, "size_bytes": artifact.size_bytes}
                        for artifact in manifest.artifacts},
        })
        return report

    def test_complete_report_preserves_counts_raw_sources_and_recorded_exit(self):
        report = self.assert_report(self.seal())
        self.assertEqual((report["evidence_status"], report["exit_code"]), ("complete", 0))
        self.assertEqual(sum(report["event_counts"].values()), 8)
        self.assertEqual(report["sources"]["smoke-console"]["size_bytes"], len(fixture.console()))

    def test_partial_report_preserves_positive_events_without_complete_coverage(self):
        report = self.assert_report(self.seal(interrupted=True))
        self.assertEqual((report["evidence_status"], report["exit_code"]), ("partial", None))
        self.assertGreater(sum(report["event_counts"].values()), 0)
        self.assertEqual({scope["status"] for scope in report["coverage"]}, {"partial"})

    def test_unavailable_report_retains_status_without_inventing_events(self):
        report = self.assert_report(self.seal(captured=False, interrupted=True))
        self.assertEqual((report["evidence_status"], report["exit_code"]), ("unavailable", None))
        self.assertEqual((report["event_counts"], report["sources"]), ({}, {}))
        self.assertEqual({scope["status"] for scope in report["coverage"]}, {"unavailable"})

    def test_stale_invalid_pin_and_changed_raw_bytes_are_cli_errors(self):
        bundle = self.seal()
        for pin in ("0" * 64, "wrong-format"):
            with self.subTest(pin=pin):
                code, stdout, stderr = self.invoke(pin)
                self.assertEqual((code, stdout), (1, ""))
                self.assertIs(json.loads(stderr)["ok"], False)

        raw = _raw_path(self.fixture.root / fixture.RUN, "smoke-trace")
        original = raw.read_bytes()
        raw.write_bytes(original[:-1] + bytes((original[-1] ^ 1,)))
        code, stdout, stderr = self.invoke(bundle.manifest.sha256)
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)


if __name__ == "__main__":
    unittest.main()
