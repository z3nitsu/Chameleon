# SPDX-License-Identifier: GPL-3.0-or-later
"""Stopped-campaign inspection must not mutate the controller or recovery state."""

from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from chameleon.__main__ import _campaign, parse_arguments
from chameleon.application_recovery import lock_root
from chameleon.application_storage import ReadOnlyJournal
from chameleon.campaign_diagnosis import diagnose_campaign
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.shared_campaign_records import group_preview
import test_campaign_journals
from test_application_roster import save
from test_campaign_research import _snapshot, shared_fixture, standalone_fixture


class DiagnosticArguments(unittest.TestCase):
    def test_read_only_options(self):
        args = ["campaign", "diagnose", "--output", "output", "--evidence", "evidence", "--plan-sha256", "a" * 64]
        with patch("chameleon.campaign_diagnosis.diagnose_campaign") as inspect:
            _campaign(parse_arguments(args + ["--timeout", "12", "--journal", "alpha", "alpha-runs"]))
            inspect.assert_called_once_with(Path("output"), Path("evidence"), "a" * 64,
                                            journals=[["alpha", "alpha-runs"]], timeout=12)
        with self.assertRaises(ConfigurationError):
            _campaign(parse_arguments(args + ["--timeout", "3", "--timeout", "5"]))
        for extra in (["--plan-sha256", "b" * 64], ["--authorize-guests"], ["--private-key", "secret"]):
            with self.assertRaises(SystemExit), patch("sys.stderr"):
                parse_arguments(args + extra)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "Unprivileged Linux journal and campaign leases")
class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.reports, self.evidence = self.root / "output", self.root / "evidence"
        for path in (self.reports, self.evidence):
            path.mkdir(mode=0o700)

    def inspect(self, pin, **options):
        before = _snapshot(self.root)
        try:
            result = diagnose_campaign(self.reports, self.evidence, pin, **options)
        finally:
            self.assertEqual(before, _snapshot(self.root))
        self.assertFalse(result["campaign_verified"])
        self.assertFalse(result["execution_allowed"])
        self.assertNotIn(str(self.root), json.dumps(result))
        return result

    def test_standalone_distinguishes_checkpoint_export_and_index(self):
        pin, _ = standalone_fixture(self.evidence, self.reports)
        result = self.inspect(pin)
        self.assertEqual(result["issues"], [])
        self.assertIsNone(result["journals"])
        self.assertIsNone(result["journal_capacity"])
        self.assertEqual([s["evidence"] for s in result["sessions"]], ["matched"] * 4)
        (self.reports / "campaign.json").unlink()
        self.assertEqual(self.inspect(pin)["issues"], ["index-absent"])
        latest = self.reports / "attempt-04.json"
        run = json.loads(latest.read_bytes())["run_id"]
        (self.evidence / run).rename(self.root / run)
        result = self.inspect(pin)
        self.assertEqual(result["sessions"][-1]["missing_machines"], ["application"])
        self.assertIsNone(result["first_unrecorded"])
        latest.unlink()
        self.assertEqual(self.inspect(pin)["first_unrecorded"], {"number": 4, "group": 2})

    def test_partial_roster_never_counts_as_matched(self):
        pin, _ = shared_fixture(self.evidence, self.reports)
        (self.reports / "campaign.json").unlink()
        group = self.reports / "group-02.json"
        group.write_bytes(b"{}")
        row = json.loads((self.reports / "session-04.json").read_bytes())
        run = row["machines"]["beta"]["run_id"]
        (self.evidence / run).rename(self.root / run)
        result = self.inspect(pin)
        self.assertEqual(result["groups"][1]["preview"], "mismatch")
        self.assertEqual(result["sessions"][-1]["evidence"], "partial")
        self.assertEqual(result["sessions"][-1]["missing_machines"], ["beta"])
        group.unlink()
        self.assertEqual(self.inspect(pin)["groups"][1]["preview"], "missing")

    def test_damaged_bundle_isolated_to_its_checkpoint(self):
        pin, _ = standalone_fixture(self.evidence, self.reports)
        run = json.loads((self.reports / "attempt-01.json").read_bytes())["run_id"]
        (self.evidence / run / "artifact-application-console.raw").write_bytes(b"untrusted")
        result = self.inspect(pin)
        self.assertEqual([s["evidence"] for s in result["sessions"]], ["unverifiable"] + ["matched"] * 3)
        self.assertIn("evidence-incomplete", result["issues"])

    def test_complete_evidence_is_independent_of_journal_writability(self):
        pin, _ = standalone_fixture(self.evidence, self.reports)
        root = self.root / "journals"
        root.mkdir(mode=0o700)
        roots = [("application", str(root))]
        with patch("chameleon.application_storage._available", side_effect=ReadOnlyJournal("private")):
            readonly = self.inspect(pin, journals=roots)
        self.assertEqual(readonly["journal_capacity"], {"fits": None, "reason": "read-only"})
        self.assertEqual(readonly["issues"], ["journal-capacity-unavailable"])
        self.assertTrue(all(row["evidence"] == "matched" for row in readonly["sessions"]))
        (root / ".quarantine.json").write_bytes(b"preserve")
        quarantined = self.inspect(pin, journals=roots)
        self.assertEqual(quarantined["journal_capacity"], {"fits": None, "reason": "quarantined"})
        self.assertEqual(quarantined["sessions"], readonly["sessions"])

    def test_wrong_review_busy_and_unexpected_entries(self):
        pin, _ = standalone_fixture(self.evidence, self.reports)
        with self.assertRaises(ConfigurationError):
            self.inspect("0" * 64)
        with ExitStack() as stack:
            lock_root(stack, self.reports)
            with self.assertRaisesRegex(ConfigurationError, "busy"):
                self.inspect(pin)
        (self.reports / "attempt-99.json").write_bytes(b"{}")
        with self.assertRaises(ConfigurationError):
            self.inspect(pin)

    def test_uncheckpointed_active_session_remains_unattributed(self):
        fixture = test_campaign_journals.CampaignJournalTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.root, self.reports, self.evidence = fixture.root, fixture.output, fixture.evidence
        raw = canonical_json(fixture.plan)
        pin = sha256(raw).hexdigest()
        save(self.reports / "plan.json", raw)
        for i, group in enumerate(fixture.plan["groups"], 1):
            save(self.reports / f"group-{i:02}.json", group_preview(group))
        fixture.install("alpha", group=1, count=4)
        roots = [(name, str(path)) for name, path in fixture.roots.items()]
        result = self.inspect(pin, journals=roots)
        self.assertEqual(result["recorded_sessions"], 0)
        self.assertEqual(result["first_unrecorded"], {"number": 1, "group": 1})
        self.assertIn("active-journal", result["issues"])
        self.assertTrue(result["journal_capacity"]["fits"])
        with patch("chameleon.application_storage._available", return_value=(2**30, 150, 4096)):
            shortage = self.inspect(pin, journals=roots)
            self.assertIn("insufficient-journal-capacity", shortage["issues"])
            device, = shortage["journal_capacity"]["filesystems"]
            self.assertEqual((device["free_inodes"], device["required_inodes"]), (150, 256))
        with patch("chameleon.campaign_diagnosis.journal_capacity", side_effect=ConfigurationError("private")):
            unavailable = self.inspect(pin, journals=roots)
            self.assertEqual(unavailable["journal_capacity"], {"fits": None})
            self.assertIn("journal-capacity-unavailable", unavailable["issues"])
        self.assertEqual(result["journals"][0]["stage"], "resumed")
        self.assertIsNone(result["journals"][0]["checkpoint"])
        self.assertFalse(result["journals"][1]["active"])
        for invalid in (roots[:1], roots * 2):
            with self.assertRaises(ConfigurationError):
                self.inspect(pin, journals=invalid)
        failed = dict(run_id="a" * 32, receipt_sha256="f" * 64, run_ok=False,
                      outcome="provider-error", cleanup="unconfirmed", service_complete=False)
        skipped = dict(run_id=None, receipt_sha256=None, run_ok=False,
                       outcome="cancelled", cleanup="not-started", service_complete=None)
        checkpoint = dict(session="c" * 32, plan_sha256=result["groups"][0]["group_sha256"],
                          machines={"alpha": failed, "beta": skipped})
        path = self.reports / "session-01.json"
        save(path, canonical_json(checkpoint))
        updated = self.inspect(pin, journals=roots)
        self.assertEqual(updated["journals"][0]["checkpoint"], 1)
        self.assertIn("guest-or-service-incomplete", updated["issues"])
        self.assertEqual(updated["sessions"][0]["members"][0]["cleanup"], "unconfirmed")
        for contradiction in (dict(failed, run_id="e" * 32), dict(failed, cleanup="retired"),
                              dict(failed, cleanup="not-started"), skipped):
            with self.subTest(member=contradiction):
                checkpoint["machines"]["alpha"] = contradiction
                save(path, canonical_json(checkpoint))
                with self.assertRaises(ConfigurationError):
                    self.inspect(pin, journals=roots)
        checkpoint["machines"]["alpha"] = dict(skipped, outcome="unresolved", cleanup="unconfirmed")
        save(path, canonical_json(checkpoint))
        self.assertIsNone(self.inspect(pin, journals=roots)["journals"][0]["checkpoint"])

    def test_only_dispatched_unconfirmed_journals_can_match_a_run(self):
        from chameleon.campaign_diagnosis import _correlate

        row = dict(machine="application", active=True, run_id="a" * 32, session=None, group=1)
        member = dict(machine="application", run_id=row["run_id"], cleanup="unconfirmed")
        session = dict(number=1, session=None, group=1, members=[member])
        for stage in ("start", "retired"):
            with self.subTest(stage=stage), self.assertRaises(ConfigurationError):
                _correlate([dict(row, stage=stage)], [session])
        _correlate([dict(row, stage="dispatch")], [session])

    def test_changed_checkpoint_during_bundle_verification_is_refused(self):
        pin, _ = standalone_fixture(self.evidence, self.reports)
        from chameleon.campaign_diagnosis import _exports

        def replace_checkpoint(*args):
            path = self.reports / "attempt-02.json"
            value = json.loads(path.read_bytes())
            save(path, canonical_json(dict(value, receipt_sha256="0" * 64)))
            return _exports(*args)

        with patch("chameleon.campaign_diagnosis._exports", side_effect=replace_checkpoint):
            with self.assertRaises(ConfigurationError):
                diagnose_campaign(self.reports, self.evidence, pin)

    def test_storage_deadline_covers_first_lookup(self):
        def stall(*args):
            time.sleep(30)

        with patch("chameleon.campaign_diagnosis.lock_root", side_effect=stall):
            start = time.monotonic()
            with self.assertRaisesRegex(ConfigurationError, "timed out"):
                self.inspect("a" * 64, timeout=1)
            self.assertLess(time.monotonic() - start, 6)
