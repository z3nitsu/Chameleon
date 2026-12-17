# SPDX-License-Identifier: GPL-3.0-or-later
"""Test the file boundary for the paired host link qualification."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.paired_link_controls import MAX_CONTROL_REPORT_BYTES, verify_control_files
from test_paired_link_controls import control_report


class PairedLinkControlFileTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.enrollment, self.listing, self.report = (root / key for key in ("link", "nft", "controls"))
        self.document, self.policy, _, self.original = control_report()
        self.enrollment.write_bytes(canonical_json(self.document["enrollment"]))
        self.listing.write_bytes(self.original)
        self.raw = json.dumps(self.document, indent=2, sort_keys=True).encode() + b"\n"
        self.report.write_bytes(self.raw)
        self.enterContext(patch(
            "chameleon.paired_cli.inspect_connected_link_before_capture", side_effect=AssertionError("offline")
        ))

    def invoke(self, digest=None, *, success=False, strict=False):
        stdout, stderr = StringIO(), StringIO()
        if digest is None:
            digest = sha256(self.report.read_bytes()).hexdigest()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main([
                "paired", "verify-link-controls", "--enrollment", str(self.enrollment), "--ruleset", str(self.listing),
                "--report", str(self.report), "--report-sha256", digest,
                *(["--require-transfer-clock"] if strict else []),
            ])
        self.assertEqual(status, 0 if success else 1, stderr.getvalue())
        if success:
            self.assertEqual(stderr.getvalue(), "")
            return json.loads(stdout.getvalue())
        self.assertEqual(stdout.getvalue(), "")
        self.assertFalse(json.loads(stderr.getvalue())["ok"])

    def verify(self, digest, **options):
        return verify_control_files(
            self.enrollment, ruleset=self.listing, report=self.report, report_sha256=digest, **options,
        )

    def retain(self, document):
        raw = canonical_json(document)
        self.report.write_bytes(raw)
        return sha256(raw).hexdigest()

    def test_historical_controls_remain_readable_but_cannot_supply_a_transfer_clock(self):
        for version in (1, 2):
            with self.subTest(version=version):
                document, *_ = control_report(version=version)
                if version == 1:
                    document.pop("idle_counters")
                digest = self.retain(document)
                summary = self.invoke(digest, success=True)
                self.assertEqual(summary, self.verify(digest))
                self.assertEqual(set(summary), {
                    "ok", "schema_version", "scope", "run_id", "link_policy_sha256", "host_policy_sha256",
                    "ruleset_sha256", "ruleset_generation", "host_macs", "vnet_header_bytes", "started_ns", "finished_ns", "delivered",
                    "not_delivered", "idle_counters_verified", "live_containment_verified", "report_sha256",
                })
                self.assertIs(summary["idle_counters_verified"], version == 2)
                self.invoke(digest, strict=True)
                with self.assertRaises(ConfigurationError):
                    self.verify(digest, require_transfer_clock=True)

    def test_required_transfer_clock_preserves_the_verified_summary_and_checks_both_samples(self):
        document, *_ = control_report(version=3)
        digest = self.retain(document)
        summary = self.invoke(digest, success=True)
        self.assertEqual(self.invoke(digest, success=True, strict=True), summary)
        self.assertEqual(self.verify(digest, require_transfer_clock=True), summary)
        self.assertEqual(summary["clock"], document["clock_before"]["clock"])
        self.assertEqual(summary["started_ns"], document["clock_before"]["observed_at_ns"])
        self.assertEqual(summary["finished_ns"], document["clock_after"]["observed_at_ns"])
        self.assertEqual(summary["report_sha256"], digest)
        self.assertIs(summary["live_containment_verified"], False)
        self.invoke(sha256(self.raw).hexdigest(), strict=True)

        document["clock_after"]["clock"]["time_namespace_inode"] += 1
        changed = self.retain(document)
        self.invoke(changed, strict=True)
        with self.assertRaises(ConfigurationError):
            self.verify(changed, require_transfer_clock=True)

    def test_transfer_clock_requirement_must_be_an_explicit_boolean(self):
        document, *_ = control_report(version=3)
        digest = self.retain(document)
        self.assertEqual(self.verify(digest, require_transfer_clock=False), self.verify(digest))
        for invalid in (0, 1, None, "false", []):
            with self.subTest(invalid=invalid), self.assertRaises(ConfigurationError):
                self.verify(digest, require_transfer_clock=invalid)

    def test_offline_reconstruction_uses_the_original_file_bytes(self):
        result = self.invoke(success=True)
        self.assertEqual(result["report_sha256"], sha256(self.raw).hexdigest())
        self.assertEqual(result["ruleset_sha256"], sha256(self.original).hexdigest())
        self.assertEqual(result["link_policy_sha256"], self.policy.link.sha256)
        self.assertEqual((result["delivered"], result["not_delivered"]), (4, 12))
        self.assertFalse(result["live_containment_verified"])
        self.assertEqual(self.report.read_bytes(), self.raw)
        self.assertLess(len(self.raw), MAX_CONTROL_REPORT_BYTES)
        for digest in ("a" * 64, "Y", sha256(self.raw.rstrip()).hexdigest()):
            with self.subTest(digest=digest):
                self.invoke(digest)

    def test_missing_or_replaced_independent_inputs(self):
        self.listing.write_bytes(self.original + b"\n")
        self.invoke()
        self.listing.write_bytes(b'{"nftables":[]}')
        self.invoke()
        self.listing.write_bytes(self.original)
        enrollment = self.document["enrollment"]
        enrollment["sysfs_view"]["mount_id"] += 1
        self.enrollment.write_bytes(canonical_json(enrollment))
        self.invoke()

    def test_refuses_duplicate_keys_oversize_and_changed_control_even_with_fresh_pin(self):
        changed = self.document
        changed["controls"][1]["received"] = changed["controls"][1]["sent"]
        for raw in (
            b'{"ok":true,' + self.raw[1:], self.raw[:-3], canonical_json(changed),
            self.raw.ljust(MAX_CONTROL_REPORT_BYTES + 1),
        ):
            with self.subTest(size=len(raw)):
                self.report.write_bytes(raw)
                self.invoke()
