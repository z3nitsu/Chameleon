# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only campaign inspection against synthetic application evidence."""

import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.application_campaign import _attempt, _digest, _plan
from chameleon.application_guest import MEMORY_MIB, plan_settings
from chameleon.application_services import ServicePolicy
from chameleon.comparison import compare_bundles
from chameleon.evidence_manifest import canonical_json
from chameleon.html_report import _render
from chameleon.research_api import ResearchAPI, ResearchAPIError
from chameleon.shared_campaign_records import campaign_plan, group_preview
from test_application_roster import save
from test_application_trace import journal, write_bundle
from test_application_worlds import world_console
import test_shared_campaign


def standalone_fixture(primary: Path, output: Path) -> tuple[str, str]:
    """Populate empty test roots without dispatch or Linux publication locks. Return plan and index pins."""
    def publish(name, data):
        with (output / name).open("xb") as stream:
            stream.write(data)
        (output / name).chmod(0o600)
        return _digest(data)

    worlds = ("ghost-internet", "broken-internet")
    first = journal(b"", run_id="a" * 32, **plan_settings(worlds[0]))
    plan = _plan(json.loads(first["plan.json"]), worlds, 2)
    pin = publish("plan.json", canonical_json(plan))
    runs, cohorts = [], []
    for world in worlds:
        settings = plan_settings(world)
        raw = world_console(world)
        cohort = []
        for _ in range(plan["repeat"]):
            bundle = write_bundle(primary, raw, **settings)
            cohort.append(bundle)
            run = bundle.manifest.run.experiment_id
            receipt = journal(raw, run_id=run, **settings)["receipt.json"]
            attempt = _attempt(json.loads(receipt), world, _digest(receipt))
            publish(f"attempt-{len(runs) + 1:02}.json", canonical_json(attempt))
            runs.append({**attempt, "manifest_sha256": bundle.manifest.sha256})
        cohorts.append(cohort)
    report = compare_bundles(*cohorts).to_dict()
    stem = f"comparison-{worlds[1]}"
    digest = publish(stem + ".json", canonical_json(report))
    html = publish(stem + ".html", _render(report, digest))
    comparison = {"baseline": worlds[0], "candidate": worlds[1], "report_sha256": digest, "html_sha256": html}
    index = {"schema_version": 1, "plan_sha256": pin, "runs": runs, "comparisons": [comparison]}
    return pin, publish("campaign.json", canonical_json(index))


def _snapshot(root):
    return {path.relative_to(root): (path.stat().st_mtime_ns, _digest(path.read_bytes()) if path.is_file() else None)
            for path in root.rglob("*")}


class CampaignResearchTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.primary, self.output = self.root / "evidence", self.root / "reports"
        for directory in (self.primary, self.output):
            directory.mkdir(mode=0o700)

    def api(self, pin):
        return ResearchAPI(self.primary, campaign_root=self.output, campaign_plan_sha256=pin)

    def test_optional_enrollment_requires_separate_root_and_plan_pin(self):
        api = ResearchAPI(self.primary)
        self.assertEqual(api.campaign_status(), {"configured": False})
        with self.assertRaises(ResearchAPIError):
            api.verify_campaign("1" * 64)
        for options in (dict(campaign_root=self.output), dict(campaign_plan_sha256="1" * 64),
                        dict(campaign_root=self.primary, campaign_plan_sha256="1" * 64),
                        dict(campaign_root=self.output, campaign_plan_sha256="../plan.json")):
            with self.subTest(options=options), self.assertRaises(ResearchAPIError):
                ResearchAPI(self.primary, **options)

    def test_live_checkpoints_do_not_imply_verified_evidence(self):
        worlds = ("ghost-internet", "broken-internet")
        records = journal(b"", run_id="a" * 32, **plan_settings(worlds[0]))
        plan = canonical_json(_plan(json.loads(records["plan.json"]), worlds, 2))
        api = self.api(_digest(plan))
        self.assertEqual(api.campaign_status(), {"configured": True, "phase": "waiting", "plan_sha256": _digest(plan)})
        path = self.output / "plan.json"
        save(path, plan)
        # Copies can retain an older modification time than the local creation time.
        os.utime(path, (1700000000, 1700000000))
        self.assertEqual(api.campaign_status()["sessions"], [])
        receipt = records["receipt.json"]
        attempt = _attempt(json.loads(receipt), worlds[0], _digest(receipt))
        first = self.output / "attempt-01.json"
        save(first, canonical_json(attempt))
        status = api.campaign_status()
        self.assertEqual(status["phase"], "partial")
        session, = status["sessions"]
        member, = session["members"]
        self.assertEqual(member["run_id"], attempt["run_id"])
        self.assertFalse(status["comparisons"])
        with self.assertRaises(ResearchAPIError):
            api.verify_campaign("0" * 64)
        second = self.output / "attempt-02.json"
        save(second, canonical_json(dict(attempt, run_id="b" * 32, outcome="deadline", run_ok=False)))
        status = api.campaign_status()
        self.assertEqual((status["phase"], len(status["sessions"])), ("attention", 2))
        second.write_bytes(first.read_bytes())
        with self.assertRaises(ResearchAPIError):
            api.campaign_status()

    def test_matching_pin_does_not_authorize_unknown_plan_fields(self):
        worlds = ("ghost-internet", "broken-internet")
        first = journal(b"", run_id="a" * 32, **plan_settings(worlds[0]))
        plan = _plan(json.loads(first["plan.json"]), worlds, 2)
        raw = canonical_json(dict(plan, key=str(self.root / "private-key")))
        save(self.output / "plan.json", raw)
        with self.assertRaises(ResearchAPIError) as raised:
            self.api(_digest(raw)).campaign_status()
        self.assertNotIn(self.root.name, str(raised.exception))
        self.assertNotIn("private-key", str(raised.exception))

    def test_partial_checkpoint_sequence_and_completion_must_be_consistent(self):
        pin, _ = standalone_fixture(self.primary, self.output)
        api = self.api(pin)
        (self.output / "campaign.json").unlink()
        path = self.output / "attempt-02.json"
        attempt = json.loads(path.read_bytes())
        path.rename(self.root / "missing")
        with self.assertRaises(ResearchAPIError):
            api.campaign_status()
        save(path, canonical_json(dict(attempt, run_ok=False)))
        with self.assertRaises(ResearchAPIError):
            api.campaign_status()

    def test_retry_only_provisional_reads_during_concurrent_publication(self):
        from chameleon.campaign_research import _read

        pin, digest = standalone_fixture(self.primary, self.output)
        api = self.api(pin)
        calls = []

        def changing_directory(path, *args):
            calls.append(path)
            if len(calls) == 1:
                before = self.output.stat().st_mtime_ns
                os.utime(self.output, ns=(before, before + 2_000_000_000))
                raise ValueError
            return _read(path, *args)

        with patch("chameleon.campaign_research._read", side_effect=changing_directory):
            self.assertEqual(api.campaign_status()["phase"], "published")
            calls.clear()
            with self.assertRaises(ResearchAPIError):
                api.verify_campaign(digest)
            self.assertEqual(len(calls), 1)
        with patch("chameleon.campaign_research._read", side_effect=ValueError) as invalid:
            with self.assertRaises(ResearchAPIError):
                api.campaign_status()
            invalid.assert_called_once()

    def test_published_requires_separate_verification_and_rechecks_every_read(self):
        pin, digest = standalone_fixture(self.primary, self.output)
        api = self.api(pin)
        before = _snapshot(self.root)
        with (patch("chameleon.application_run.provision") as provider,
              patch("chameleon.application_campaign._write") as write):
            status = api.campaign_status()
            self.assertEqual((status["kind"], status["phase"]), ("standalone", "published"))
            self.assertEqual(len(status["sessions"]), 4)
            with self.assertRaises(ResearchAPIError):
                self.api("0" * 64).campaign_status()
            for invalid in ("0" * 64, "../campaign.json", None):
                with self.subTest(pin=invalid), self.assertRaises(ResearchAPIError):
                    api.verify_campaign(invalid)
            verified = api.verify_campaign(digest)
            self.assertTrue(verified["configured"])
            self.assertEqual(verified["phase"], "verified")
            self.assertEqual(len(verified["comparisons"]), 1)
            self.assertNotIn(self.root.name, json.dumps([status, verified]))
            self.assertEqual(api.campaign_status()["phase"], "published")
            provider.assert_not_called()
            write.assert_not_called()
        self.assertEqual(before, _snapshot(self.root))
        for target in (self.output / "plan.json", self.output / "attempt-01.json", self.output / "campaign.json",
                       self.output / "comparison-broken-internet.html",
                       self.output / "comparison-broken-internet.json",
                       next(self.primary.glob("*/artifact-application-console.raw"))):
            original = target.read_bytes()
            target.write_bytes(original + b"private-test-value")
            with self.subTest(name=target.name):
                with self.assertRaises(ResearchAPIError) as raised:
                    api.verify_campaign(digest)
                self.assertNotIn(self.root.name, str(raised.exception))
                self.assertNotIn("private-test-value", str(raised.exception))
            target.write_bytes(original)

    def test_root_replacement_invalidates_enrollment(self):
        api = self.api("a" * 64)
        self.output.rename(self.root / "original")
        self.output.mkdir(mode=0o700)
        with self.assertRaises(ResearchAPIError):
            api.campaign_status()

    def test_linked_root_and_record_refused_even_with_correct_bytes(self):
        link = self.root / "alias"
        try:
            link.symlink_to(self.output, target_is_directory=True)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f"Native symlinks unavailable ({type(exc).__name__}).")
        pin, digest = standalone_fixture(self.primary, self.output)
        with self.assertRaises(ResearchAPIError):
            ResearchAPI(self.primary, campaign_root=link, campaign_plan_sha256=pin)
        api = self.api(pin)
        path = self.output / "attempt-01.json"
        outside = path.rename(self.root / "outside")
        path.symlink_to(outside)
        with self.assertRaises(ResearchAPIError):
            api.campaign_status()
        with self.assertRaises(ResearchAPIError):
            api.verify_campaign(digest)

    def test_shared_incomplete_service_and_mismatched_group(self):
        groups = []
        for number, delay in enumerate((0, 25), 1):
            policy = ServicePolicy("team", "alpha", "a" * 64, delay, 0, 1, False)
            raw = journal(b"", run_id="b" * 32, **plan_settings(None, policy))["plan.json"]
            machines = {"alpha": {"plan": json.loads(raw), "plan_sha256": _digest(raw)}}
            groups.append(dict(version=1, environment="team", enrollment_sha256=str(number) * 64,
                               guest_memory_mib=MEMORY_MIB, machines=machines))
            save(self.output / f"group-{number:02}.json", group_preview(groups[-1]))
        plan = canonical_json(campaign_plan(groups, 2))
        save(self.output / "plan.json", plan)
        member = dict(run_id="b" * 32, receipt_sha256="c" * 64, run_ok=True, outcome="completed",
                      cleanup="retired", service_complete=False)
        checkpoint = dict(session="d" * 32, machines={"alpha": member}, plan_sha256=_digest(canonical_json(groups[0])))
        path = self.output / "session-01.json"
        save(path, canonical_json(checkpoint))
        api = self.api(_digest(plan))
        status = api.campaign_status()
        self.assertEqual((status["kind"], status["phase"]), ("shared", "attention"))
        self.assertFalse(status["sessions"][0]["members"][0]["service_complete"])
        checkpoint["plan_sha256"] = _digest(canonical_json(groups[1]))
        save(path, canonical_json(checkpoint))
        with self.assertRaises(ResearchAPIError):
            api.campaign_status()

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "Unprivileged Linux shared guest journals")
    def test_shared_sessions_visible_before_publication_and_verified_without_key(self):
        fixture = test_shared_campaign.SharedCampaignTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        pin = fixture.preview()["plan_sha256"]
        api = ResearchAPI(fixture.evidence, campaign_root=fixture.output, campaign_plan_sha256=pin)
        progress = []

        def observe(*args, **kwargs):
            progress.append(api.campaign_status())
            return test_shared_campaign._dispatch(*args, **kwargs)

        fixture.dispatch.side_effect = observe
        result = fixture.start(plan_sha256=pin)
        self.assertTrue(result["ok"], result)
        self.assertEqual([len(item["sessions"]) for item in progress], [0, 1, 2, 3])
        self.assertEqual(progress[1]["phase"], "partial")
        fixture.key.unlink()
        status = api.campaign_status()
        self.assertEqual((status["kind"], status["phase"]), ("shared", "published"))
        digest = result["campaign_sha256"]
        verified = api.verify_campaign(digest)
        self.assertEqual(verified["phase"], "verified")
        self.assertEqual(len(verified["sessions"]), 4)
        self.assertEqual({item["machine"] for item in verified["comparisons"]}, {"alpha", "beta"})
        exposed = json.dumps([progress, status, verified])
        for value in (fixture.output.parent.name, "synthetic key", "synthetic certificate"):
            self.assertNotIn(value, exposed)
        self.assertEqual(fixture.dispatch.call_count, 4)
        self.assertEqual(fixture.provider.call_count, 8)
        next(fixture.output.glob("*.html")).write_bytes(b"modified")
        with self.assertRaises(ResearchAPIError):
            api.verify_campaign(digest)
