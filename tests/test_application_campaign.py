# SPDX-License-Identifier: GPL-3.0-or-later
"""Campaign orchestration with synthetic guest output and real private evidence."""

from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.application_campaign import _write, plan_campaign, run_campaign, verify_campaign
from chameleon.application_guest import plan_settings
from chameleon.application_leases import GuestReservations
from chameleon.application_recovery import lock_root
from chameleon.application_run import verify_run
from chameleon.campaign_rebuild import rebuild_campaign
from chameleon.comparison import MAX_RUNS_PER_COHORT
from chameleon.comparison_verification import verify_comparison_report
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.html_report import _verified_html
from chameleon.qemu_native_firmware import QemuNativeFirmwareError
from test_application_run import image, stage_facts
from test_application_trace import journal
from test_application_worlds import world_console


_WORLDS = ("ghost-internet", "broken-internet", "blackout")


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "unprivileged Linux journals and report publication")
class CampaignTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.store, self.runs = self.root / "store", self.root / "runs"
        self.evidence, self.output = self.root / "evidence", self.root / "reports"
        for directory in (self.store, self.runs, self.evidence, self.output):
            directory.mkdir(mode=0o700)
        self.inputs = self.root / "profile", self.store, "1" * 64
        self.settings = {"worlds": _WORLDS, "repeat": 2}
        self.profile_sha256 = "3" * 64
        self.runtime = None
        self.started = []
        pool = Path(self.enterContext(TemporaryDirectory(dir="/tmp")))
        self.enterContext(patch("chameleon.application_leases.pool_path", return_value=pool))
        self.capacity = {"estimated_max_guests": 16}
        self.enterContext(patch("chameleon.application_capacity.shared_capacity", return_value=self.capacity))
        self.enterContext(patch("chameleon.application_campaign.prepare_guest", self.prepare))
        self.provider = self.enterContext(patch("chameleon.application_run.provision", side_effect=self.provision))

    def tearDown(self):
        self.assertEqual(GuestReservations().other_guests(), 0)

    def prepare(self, profile, store, pin, *, world):
        settings = plan_settings(world)
        if self.runtime is not None:
            settings.update(schema_version=2, runtime=self.runtime)
        plan = journal(b"", run_id="a" * 32, application_sha256=pin, profile_sha256=self.profile_sha256,
                       **settings)["plan.json"]
        return replace(image(self.runs), manifest=plan, world=world)

    def provision(self, guest, serial, budget, record):
        self.started.append((guest.world, budget.run_id))
        for stage, facts in stage_facts().items():
            if stage == "retired":
                os.write(serial, self.console(guest.world))
            record(stage, facts)

    def console(self, world):
        return world_console(world)

    def preview(self, **changes):
        return plan_campaign(*self.inputs, **(self.settings | changes))

    def start(self, **changes):
        options = {**self.settings, "authorized": True, "output": self.output, "evidence": self.evidence}
        if "plan_sha256" not in changes:
            options["plan_sha256"] = self.preview()["plan_sha256"]
        return run_campaign(*self.inputs, **(options | changes))

    def test_review_binds_order_repetition_and_exact_guest_inputs(self):
        preview = self.preview()
        self.assertTrue(preview["ok"])
        self.assertIs(preview["execution_allowed"], False)
        self.assertEqual(preview["plan"]["worlds"], list(_WORLDS))
        self.assertEqual(preview["plan"]["repeat"], 2)
        pin = preview["plan_sha256"]
        self.assertEqual(pin, sha256(canonical_json(preview["plan"])).hexdigest())
        for changes in ({"authorized": False}, {"authorized": 1}, {"plan_sha256": "0" * 64},
                        {"worlds": _WORLDS[::-1]}, {"repeat": 3}):
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                self.start(**({"plan_sha256": pin} | changes))
        self.profile_sha256 = "4" * 64
        with self.assertRaises(ConfigurationError):
            self.start(plan_sha256=pin)
        self.provider.assert_not_called()
        for directory in (self.output, self.evidence, self.runs):
            self.assertEqual(list(directory.iterdir()), [])

    def test_invalid_cohorts_never_launch(self):
        for worlds in ((), ("ghost-internet",), ("blackout", "blackout"), ("blackout", "custom")):
            with self.subTest(worlds=worlds), self.assertRaises(ConfigurationError):
                self.preview(worlds=worlds)
        for repeat in (True, 1, 2.0, MAX_RUNS_PER_COHORT + 1):
            with self.subTest(repeat=repeat), self.assertRaises(ConfigurationError):
                self.preview(repeat=repeat)
        self.provider.assert_not_called()

    def test_reserve_before_preparing_and_recheck_peer_cost_before_each_guest(self):
        observer = GuestReservations()
        prepared = []

        def prepare(*args, **kwargs):
            prepared.append(observer.other_guests())
            return self.prepare(*args, **kwargs)

        def provision(*args):
            self.assertEqual(observer.other_guests(), 2)
            self.provision(*args)
            self.capacity["estimated_max_guests"] = 1

        self.provider.side_effect = provision
        with ExitStack() as peer, patch("chameleon.application_campaign.prepare_guest", side_effect=prepare):
            GuestReservations().claim(peer, 1)
            with patch.object(GuestReservations, "claim") as claim:
                pin = self.preview()["plan_sha256"]
                claim.assert_not_called()
            self.assertEqual(prepared, [1])
            self.capacity["estimated_max_guests"] = 1
            with self.assertRaises(ConfigurationError):
                self.start(plan_sha256=pin)
            self.assertEqual(prepared, [1])
            self.capacity["estimated_max_guests"] = 2
            result = self.start(plan_sha256=pin)
            self.assertEqual(prepared, [1, 2])
            self.assertEqual(observer.other_guests(), 1)
        self.assertFalse(result["ok"])
        self.assertEqual(result["admission_check"], "guest-capacity")
        self.assertEqual(self.provider.call_count, 1)
        self.assertIn("manifest_sha256", result["runs"][0])
        self.assertFalse((self.output / "campaign.json").exists())

    def test_image_preparation_error_releases_slot(self):
        pin = self.preview()["plan_sha256"]

        def prepare(*args, **kwargs):
            self.assertEqual(GuestReservations().other_guests(), 1)
            raise ConfigurationError("bad image")

        with patch("chameleon.application_campaign.prepare_guest", side_effect=prepare):
            with self.assertRaisesRegex(ConfigurationError, "bad image"):
                self.start(plan_sha256=pin)
        self.provider.assert_not_called()

    def test_reject_overlapping_or_used_destinations_before_dispatch(self):
        for changes in ({"output": self.evidence}, {"output": self.store}, {"evidence": self.runs}):
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                self.start(**changes)
        for directory in (self.evidence, self.output):
            prior = directory / "prior"
            prior.write_bytes(b"retained")
            with self.subTest(directory=directory), self.assertRaises(ConfigurationError):
                self.start()
            self.assertEqual(prior.read_bytes(), b"retained")
            prior.unlink()
        self.provider.assert_not_called()

    def test_each_report_uses_the_same_repeated_baseline_and_its_own_candidate(self):
        self.runtime = {"loader_sha256": "a" * 64, "libc_sha256": "b" * 64}
        result = self.start()
        self.assertTrue(result["ok"])
        self.assertEqual(len(result["runs"]), 6)
        self.assertEqual(len(result["comparisons"]), 2)
        self.assertEqual([w for w, _ in self.started], [w for w in _WORLDS for _ in range(2)])
        self.assertEqual(len({run for _, run in self.started}), 6)
        for world, run in self.started:
            plan = json.loads((self.runs / run / "plan.json").read_bytes())
            self.assertEqual((plan["world"], plan["schema_version"], plan["runtime"]), (world, 2, self.runtime))
        cohorts = {w: {run for name, run in self.started if name == w} for w in _WORLDS}
        for world in _WORLDS[1:]:
            path = self.output / f"comparison-{world}.json"
            verified = verify_comparison_report(path, self.evidence)
            self.assertEqual(verified.kind, "strict")
            self.assertEqual({item.experiment_id for item in verified.baseline}, cohorts[_WORLDS[0]])
            self.assertEqual({item.experiment_id for item in verified.candidate}, cohorts[world])
            _, html = _verified_html(path, self.evidence, None)
            self.assertEqual(path.with_suffix(".html").read_bytes(), html)
            dns, http = json.loads(path.read_bytes())["application_responses"]
            if world == "broken-internet":
                self.assertEqual([row["candidate"][0]["code"] for row in (dns, http)], [3, 503])
                self.assertTrue(all(row["observed_codes_differ"] for row in (dns, http)))
            else:
                for row in (dns, http):
                    self.assertIsNone(row["observed_codes_differ"])
        self.assertTrue(verify_campaign(self.output, self.evidence, result["campaign_sha256"])["ok"])
        self.assertEqual(self.provider.call_count, 6)

    def test_both_destination_leases_span_guest_execution(self):
        def contested(guest, serial, budget, record):
            for root in (self.output, self.evidence):
                with ExitStack() as stack, self.assertRaises(BlockingIOError):
                    lock_root(stack, root)
            self.provision(guest, serial, budget, record)

        self.provider.side_effect = contested
        self.assertTrue(self.start()["ok"])

    def test_records_receipt_precedes_report_publication(self):
        receipts = self.root / "receipts"
        receipts.mkdir(mode=0o700)
        path = receipts / "export.json"

        def stop(target, data):
            if target.suffix == ".html":
                self.assertTrue(path.is_file())
                raise OSError("storage full")
            _write(target, data)

        with patch("chameleon.application_campaign._write", side_effect=stop):
            result = self.start(records_receipt=path)
        self.assertFalse(result["ok"])
        self.assertFalse((self.output / "campaign.json").exists())
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        sealed = {"schema_version": 1, "plan_sha256": result["plan_sha256"], "runs": result["runs"]}
        digest = sha256(canonical_json(sealed)).hexdigest()
        self.assertEqual(result["records_sha256"], digest)
        self.assertEqual(json.loads(path.read_bytes()), {
            "schema_version": 1, "kind": "standalone", "plan_sha256": result["plan_sha256"], "records_sha256": digest,
        })
        dest = self.root / "rebuilt"
        dest.mkdir(mode=0o700)
        rebuilt = rebuild_campaign(self.output, self.evidence, dest, result["plan_sha256"], records_sha256=digest)
        self.assertTrue(verify_campaign(dest, self.evidence, rebuilt["campaign_sha256"])["ok"])
        self.assertFalse((self.output / "campaign.json").exists())

    def test_receipt_conflicts_refuse_before_dispatch(self):
        receipts = self.root / "receipts"
        receipts.mkdir(mode=0o700)
        saved = receipts / "saved"
        saved.write_bytes(b"preserve")
        for path in (self.output / "receipt", self.runs / "receipt", self.root / "receipt", saved):
            with self.subTest(path=path), self.assertRaises(ConfigurationError):
                self.start(records_receipt=path)
        self.provider.assert_not_called()
        self.assertEqual(saved.read_bytes(), b"preserve")

    def test_failed_attempt_publication_returns_receipt_and_stops(self):
        def full(path, data):
            if path.name == "attempt-02.json":
                raise OSError("private error")
            _write(path, data)

        with patch("chameleon.application_campaign._write", full):
            result = self.start()
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "campaign-error")
        self.assertNotIn("private error", json.dumps(result))
        self.assertEqual(len(self.started), 2)
        self.assertFalse((self.output / "campaign.json").exists())
        for attempt in result["runs"]:
            verified = verify_run(self.runs / attempt["run_id"], attempt["receipt_sha256"])
            self.assertTrue(verified["ok"])

    def test_export_failure_and_lost_headroom_stop_after_one_retired_run(self):
        with patch("chameleon.application_campaign._export_locked", side_effect=ConfigurationError("unavailable")):
            result = self.start()
        self.assertFalse(result["ok"])
        self.assertEqual(len(self.started), 1)
        self.assertNotIn("manifest_sha256", result["runs"][0])
        self.assertNotIn("records_sha256", result)
        self.assertNotIn("admission_check", result)
        self.assertFalse((self.output / "campaign.json").exists())
        self.output = self.root / "retry"
        self.output.mkdir(mode=0o700)
        with patch("chameleon.application_campaign.journal_capacity", side_effect=[{"fits": True}, {"fits": False}]):
            result = self.start()
        self.assertFalse(result["ok"])
        self.assertEqual(result["admission_check"], "journal-capacity")
        self.assertEqual(len(self.started), 2)
        self.assertIn("manifest_sha256", result["runs"][0])
        self.assertFalse((self.output / "campaign.json").exists())

    def test_duplicate_attempts_changed_plan_and_extra_files_fail_even_with_an_index_pin(self):
        pin = self.start()["campaign_sha256"]
        first = self.output / "attempt-01.json"
        second = self.output / "attempt-02.json"
        original = second.read_bytes()
        second.write_bytes(first.read_bytes())
        with self.assertRaises(ConfigurationError):
            verify_campaign(self.output, self.evidence, pin)
        second.write_bytes(original)
        plan = self.output / "plan.json"
        original = plan.read_bytes()
        plan.write_bytes(canonical_json(json.loads(original) | {"repeat": True}))
        with self.assertRaises(ConfigurationError):
            verify_campaign(self.output, self.evidence, pin)
        plan.write_bytes(original)
        for root in (self.output, self.evidence):
            extra = root / "extra"
            extra.touch()
            with self.assertRaises(ConfigurationError):
                verify_campaign(self.output, self.evidence, pin)
            extra.unlink()
        self.assertTrue(verify_campaign(self.output, self.evidence, pin)["ok"])

    def test_verification_refuses_changed_index_reports_and_raw_console(self):
        digest = self.start()["campaign_sha256"]
        with self.assertRaises(ConfigurationError):
            verify_campaign(self.output, self.evidence, "0" * 64)
        for target in (self.output / "campaign.json", self.output / "comparison-blackout.html",
                       self.output / "comparison-broken-internet.json",
                       self.evidence / self.started[0][1] / "artifact-application-console.raw"):
            original = target.read_bytes()
            target.write_bytes(original + b" ")
            with self.subTest(file=target.name), self.assertRaises(ConfigurationError):
                verify_campaign(self.output, self.evidence, digest)
            target.write_bytes(original)
        self.assertTrue(verify_campaign(self.output, self.evidence, digest)["ok"])
        (self.evidence / ("0" * 32)).mkdir(mode=0o700)
        with self.assertRaises(ConfigurationError):
            verify_campaign(self.output, self.evidence, digest)
        self.assertEqual(self.provider.call_count, 6)

    def test_nonzero_exit_is_still_comparable(self):
        def console(world):
            raw = world_console(world)
            return raw.replace(b"RESULT exit 0", b"RESULT exit 7") if world == "blackout" else raw

        with patch.object(self, "console", console):
            self.start()
        report = json.loads((self.output / "comparison-blackout.json").read_bytes())
        self.assertEqual([run["exit_code"] for run in report["candidate"]["runs"]], [7, 7])
        self.assertEqual([run["outcome"] for run in report["candidate"]["runs"]], ["failed", "failed"])

    def test_firmware_failure_hint_is_sanitized_and_excluded_from_checkpoint(self):
        self.provider.side_effect = QemuNativeFirmwareError("cannot read /private-roms/secret.bin")
        result = self.start()
        self.provider.assert_called_once()
        self.assertFalse(result["ok"])
        self.assertEqual(result["reason"], "incomplete-run")
        self.assertRegex(result["provider_hint"], "(?i)firmware")
        self.assertIn("0444", result["provider_hint"])
        self.assertNotIn("private-roms", json.dumps(result))
        self.assertNotIn("secret.bin", json.dumps(result))
        attempt = json.loads((self.output / "attempt-01.json").read_bytes())
        self.assertEqual(result["runs"], [attempt])
        self.assertEqual(set(attempt), {
            "run_id", "plan_sha256", "outcome", "cleanup", "world", "run_ok", "receipt_sha256",
        })
        self.assertFalse(attempt["run_ok"])
        self.assertEqual((attempt["outcome"], attempt["cleanup"]), ("provider-error", "not-started"))
        verified = verify_run(self.runs / attempt["run_id"], attempt["receipt_sha256"])
        self.assertEqual((verified["outcome"], verified["cleanup"]), ("provider-error", "not-started"))

    def test_invalid_console_stops_campaign_and_preserves_the_failed_journal(self):
        with patch.object(self, "console", side_effect=[world_console(), b"incomplete"]):
            result = self.start()
        self.assertFalse(result["ok"])
        self.assertNotIn("provider_hint", result)
        self.assertEqual(len(result["runs"]), 2)
        self.assertEqual(self.provider.call_count, 2)
        self.assertFalse((self.output / "campaign.json").exists())
        self.assertEqual({path.name for path in self.evidence.iterdir()}, {self.started[0][1]})
        directory = self.runs / self.started[1][1]
        self.assertEqual((directory / "console.raw").read_bytes(), b"incomplete")
        pin = sha256((directory / "receipt.json").read_bytes()).hexdigest()
        self.assertEqual(verify_run(directory, pin)["outcome"], "invalid-console")

    def test_cancelled_guest_is_retired_without_starting_the_next_guest(self):
        def cancel(guest, serial, budget, record):
            self.provision(guest, serial, budget, record)
            budget.cancellation.set()

        self.provider.side_effect = cancel
        result = self.start()
        self.assertFalse(result["ok"])
        self.assertEqual(len(result["runs"]), 1)
        self.assertEqual(self.provider.call_count, 1)
        self.assertFalse((self.output / "campaign.json").exists())
        self.assertEqual(list(self.evidence.iterdir()), [])
        receipt = json.loads((self.runs / self.started[0][1] / "receipt.json").read_bytes())
        self.assertEqual((receipt["outcome"], receipt["cleanup"]), ("cancelled", "retired"))
