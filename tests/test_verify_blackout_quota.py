# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify copied Blackout evidence against the registered SQLite journals."""

from contextlib import closing, nullcontext
from dataclasses import replace
from datetime import datetime, timedelta
from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.controller import Phase
from chameleon.evidence_manifest import canonical_json
from chameleon.smoke_control import SmokeLibvirtControl
from chameleon.smoke_evidence import _StagedCapture
import test_blackout_quota_integration as scripted
from tools import blackout_recovery_journal as journal, verify_blackout_quota


def _frame(report):
    return (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("ascii")


def prepare_trial(test, *, separate_volume=True):
    case = scripted.BlackoutQuotaIntegrationTests()
    test.addCleanup(case.doCleanups)
    identity = scripted._identity

    def temporary_volume(path):
        # The scripted tmpfs shares the test runner's physical filesystem.
        # Model only its enrolled device number. Inspect real archive metadata.
        location = identity(path)
        return replace(location, device=location.device + 1)

    mapping = patch.object(scripted, "_identity", temporary_volume) if separate_volume else nullcontext()
    with mapping:
        case.setUp()
        return case, case._qualify()


class QuotaArchiveVolumeTests(unittest.TestCase):
    def test_blank_definition_in_control_prevents_dispatch_of_the_second_run(self):
        case = scripted.BlackoutQuotaIntegrationTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        db = case.scenario.case
        db._write(db.mutations_path, "UPDATE enrollments SET definition_sha256=? WHERE run_id=?",
                  case.lab.binding.domain_xml_sha256, case.first)
        with patch.object(scripted.quota, "run_blackout_command") as dispatch:
            with self.assertRaisesRegex(journal.BlackoutJournalError, "blank domain"):
                case._qualify()
            dispatch.assert_not_called()
        case.volume.require_staging_space.assert_not_called()

    def test_legacy_trial_with_one_generation_cannot_prove_two_boots(self):
        # Recreate a formerly accepted trial with internally consistent samples,
        # manifest pins and journal digest. Restore the check before archive readback.
        with (
            patch("test_smoke_control._ScriptedProvider.next_generation"),
            patch.object(journal.BlackoutQuotaFacts, "distinct_generation_from", return_value=True),
        ):
            case, report = prepare_trial(self)
        self.assertTrue(report["ok"])
        raw = _frame(report)
        copy = case.root.parent / "archive"
        copytree(case.root, copy)
        with self.assertRaisesRegex(journal.BlackoutJournalError, "distinct QEMU generations"):
            verify_blackout_quota.verify_archive(
                case.job.state, copy, case.lab, case.policy, raw,
                receipt_sha256=sha256(raw).hexdigest(), baseline_manifest_sha256=case.pin,
            )

    def test_rejects_original_directory_and_separate_copy_on_original_device(self):
        case, report = prepare_trial(self, separate_volume=False)
        raw = _frame(report)
        copy = case.root.parent / "another-copy"
        copytree(case.root, copy)
        for archive in (case.root, copy):
            with self.subTest(archive=archive.name), self.assertRaisesRegex(ValueError, "independent archive"):
                verify_blackout_quota.verify_archive(
                    case.job.state, archive, case.lab, case.policy, raw,
                    receipt_sha256=sha256(raw).hexdigest(), baseline_manifest_sha256=case.pin,
                )


class BlackoutQuotaArchiveTests(unittest.TestCase):
    def setUp(self):
        self.case, self.report = prepare_trial(self)
        case = self.case
        self.raw = _frame(self.report)
        self.recovered = case.pending.run_id
        self.journals = case.scenario.case
        self.archive = Path(self.enterContext(TemporaryDirectory())).resolve() / "archive"
        copytree(case.root, self.archive)
        self.enterContext(patch.object(SmokeLibvirtControl, "__init__", side_effect=AssertionError("live provider")))

    def verify(self, raw=None, **pins):
        raw = self.raw if raw is None else raw
        return verify_blackout_quota.verify_archive(
            self.case.job.state, self.archive, self.case.lab, self.case.policy, raw,
            receipt_sha256=pins.get("receipt_sha256", sha256(raw).hexdigest()),
            baseline_manifest_sha256=pins.get("baseline_manifest_sha256", self.case.pin),
        )

    def test_copy_verifies_without_original_volume_provider_or_writes(self):
        # Change the source after export. Readback must use the archived copy.
        self.case._replace_capture()
        db_files = (self.journals.registry, self.journals.controller_path, self.journals.mutations_path)

        def snapshot():
            return {p: sha256(p.read_bytes()).digest() for p in (*db_files, *self.archive.rglob("*")) if p.is_file()}

        original = snapshot()
        verified = self.verify()
        self.assertIs(verified["ok"], True)
        self.assertEqual(verified["scope"], "verified-blackout-quota-archive")
        self.assertIs(verified["live_containment_verified"], False)
        self.assertEqual((verified["baseline_run_id"], verified["recovered_run_id"]), (self.case.first, self.recovered))
        self.assertEqual(snapshot(), original)
        self.assertEqual(self.case.provider_calls, (tuple(self.case.provider.writes), tuple(self.case.provider.read_calls)))

    def test_requires_both_independent_pins_and_original_receipt_framing(self):
        for pin in ("receipt_sha256", "baseline_manifest_sha256"):
            for invalid in ("0" * 64, "A" * 64, None, 1):
                with self.subTest(pin=pin, invalid=invalid), self.assertRaises(ValueError):
                    self.verify(**{pin: invalid})
        for raw in (
            _frame({key: value for key, value in self.report.items() if key != "schema_version"}),
            b"", b"\xff", b"[]", b'{"ok":false,"ok":true}', self.raw[:-1], self.raw + b"\n",
            self.raw.replace(b'"ok": true', b'"ok": true, "ok": true'),
        ):
            with self.subTest(length=len(raw)), self.assertRaises(ValueError):
                self.verify(raw)

    def test_repinned_report_must_match_both_original_runs_and_pressure_measurements(self):
        self.assertNotEqual(self.report["baseline_inputs"], self.report["inputs"])
        for field, value in (
            ("ok", 1), ("schema_version", 3.0), ("schema_version", 2), ("extra", 0), ("scope", "other"),
            ("baseline_run_id", self.recovered), ("recovered_run_id", "../other"),
            ("baseline_manifest_sha256", self.report["recovered_manifest_sha256"]),
            ("recovered_manifest_sha256", self.case.pin), ("deployment_sha256", "0" * 64),
            ("mount_policy_sha256", "0" * 64), ("journal_sha256", "0" * 64),
            ("snapshot_xml_sha256", "0" * 64), ("world_sha256", "0" * 64), ("fixture_sha256", "0" * 64),
            ("inputs", self.report["baseline_inputs"]), ("baseline_inputs", self.report["inputs"]),
            ("publication_pending", True), ("publication_pending", 0), ("provider_mutations_during_recovery", False),
            ("publication_errno", 0), ("outcome", "failed"), ("cleanup", "failed"),
            ("filesystem", self.report["filesystem"] | {"retained_growth_bytes": 0}),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                self.verify(_frame(self.report | {field: value}))

    def test_repinned_journals_reject_blank_and_reused_fixture_definitions(self):
        state, lab = self.case.job.state, self.case.lab
        records = tuple(journal.verify_quota_journals(
            state, lab, self.report[stage + "_run_id"], spec=self.journals.spec,
            host_boot_id=self.case.policy.host_boot_id, stage=stage,
        ) for stage in ("baseline", "recovered"))
        history = journal._quota_history(state, lab, records)
        self.assertEqual(sha256(canonical_json(history)).hexdigest(), self.report["journal_sha256"])
        first, second = (record.identity.definition_sha256 for record in records)
        self.assertEqual(len({first, second, lab.binding.domain_xml_sha256}), 3)
        for digest, reason in ((first, "distinct fixture definitions"), (lab.binding.domain_xml_sha256, "blank domain")):
            with self.subTest(reason=reason):
                self.journals._write(self.journals.mutations_path,
                                     "UPDATE enrollments SET definition_sha256=? WHERE run_id=?", digest, self.recovered)
                history["recovered"]["identity"]["definition_sha256"] = digest
                changed = self.report | {"journal_sha256": sha256(canonical_json(history)).hexdigest()}
                with self.assertRaisesRegex(journal.BlackoutJournalError, reason):
                    self.verify(_frame(changed))

    def test_cannot_reconstruct_the_filler_charge_from_a_five_sample_receipt(self):
        report = json.loads(self.raw)
        del report["filesystem"]["samples"]["filled"]
        del report["filesystem"]["filler_inode_charge"]
        for version in (2, 3):
            with self.subTest(version=version), self.assertRaises(ValueError):
                self.verify(_frame(report | {"schema_version": version}))

    def test_repinned_report_must_account_for_inode_release_under_pressure(self):
        report = json.loads(self.raw)
        report["filesystem"]["samples"]["full"]["available_inodes"] = 4
        with self.assertRaisesRegex(ValueError, "released filler"):
            self.verify(_frame(report))

    def test_consistent_totals_must_cover_the_retained_data_at_each_phase(self):
        for phase in ("baseline", "staged", "recovered"):
            report = json.loads(self.raw)
            measurement = report["filesystem"]
            samples = measurement["samples"]
            block = samples["baseline"]["block_bytes"]
            if phase == "baseline":
                samples["baseline"]["available_bytes"] = measurement["capacity_bytes"] - block
            elif phase == "staged":
                samples["baseline"]["available_bytes"] = samples["staged"]["available_bytes"] + block
            else:
                samples["recovered"]["available_bytes"] = samples["released"]["available_bytes"] - block
            measurement["retained_growth_bytes"] = (
                samples["baseline"]["available_bytes"] - samples["recovered"]["available_bytes"]
            )
            with self.subTest(phase=phase), self.assertRaisesRegex(ValueError, "exceeds its measured"):
                self.verify(_frame(report))

    def test_rejects_changed_staged_inputs_and_sealed_bytes_for_either_run(self):
        for run_id in (self.case.first, self.recovered):
            stage = self.archive / ".blackout-smoke" / run_id / "console.stage"
            saved = stage.read_bytes()
            original = _StagedCapture.decode(saved)
            updated = b"other boot\n" + original.capture.data
            changed = replace(original.capture, data=updated, size_bytes=len(updated))
            stage.write_bytes(replace(original, capture=changed).encoded())
            with self.subTest(run_id=run_id, file=stage.name), self.assertRaises(ValueError):
                self.verify()
            stage.write_bytes(saved)
            for name in ("artifact-smoke-console.raw", "events.jsonl", "run.json", "manifest.json"):
                path = self.archive / run_id / name
                original_bytes = path.read_bytes()
                path.write_bytes(original_bytes + b"\n")
                with self.subTest(run_id=run_id, file=name), self.assertRaises(ValueError):
                    self.verify()
                path.write_bytes(original_bytes)
        self.assertTrue(self.verify()["ok"])

    def test_baseline_must_have_enough_occupied_inodes_for_the_control(self):
        report = json.loads(self.raw)
        measurement = report["filesystem"]
        samples = measurement["samples"]
        # The archive starts at evidence/. The original tmpfs also held its own root.
        entries = [p for p in self.archive.rglob("*") if self.recovered not in p.parts]
        baseline_count = 2 + len(entries)
        self.assertEqual(baseline_count, 26)
        for occupied in (1, baseline_count - 1, baseline_count):
            samples["baseline"]["available_inodes"] = measurement["inode_capacity"] - occupied
            measurement["retained_growth_inodes"] = (
                samples["baseline"]["available_inodes"] - samples["recovered"]["available_inodes"]
            )
            with self.subTest(occupied=occupied):
                if occupied == baseline_count:
                    self.assertIs(self.verify(_frame(report))["ok"], True)
                else:
                    with self.assertRaisesRegex(ValueError, "control exceeds its measured capacity"):
                        self.verify(_frame(report))

    def test_rejects_a_different_mount_or_evidence_claim(self):
        with patch.object(self.case, "policy", replace(self.case.policy, mount_id=self.case.policy.mount_id + 1)):
            with self.assertRaises(ValueError):
                self.verify()
        claims = self.archive / ".chameleon-evidence"
        marker, = claims.iterdir()
        marker.rename(claims / ("0" * 64))
        with self.assertRaises(ValueError):
            self.verify()

    def test_rechecks_archived_evidence_after_reading_the_two_bundles(self):
        read = verify_blackout_quota.verify_inputs
        source = self.archive / self.case.first / "events.jsonl"
        original = source.read_bytes()
        changed = []

        def alter_after_read(*args, **kwargs):
            result = read(*args, **kwargs)
            if not changed and result[1] == self.case.pin:
                source.write_bytes(original + b"\n")
                changed.append(source)
            return result

        with patch.object(verify_blackout_quota, "verify_inputs", side_effect=alter_after_read):
            with self.assertRaises(ValueError):
                self.verify()
        self.assertEqual(changed, [source])

    def test_rejects_changed_retry_timestamp_beyond_the_sealed_lifecycle(self):
        with closing(sqlite3.connect(self.journals.controller_path)) as db, db:
            sequence, phase, stamp = db.execute(
                "SELECT sequence,phase,timestamp_utc FROM events WHERE run_id=? ORDER BY sequence DESC LIMIT 1",
                (self.recovered,),
            ).fetchone()
            self.assertEqual(phase, Phase.PUBLISH)
            later = (datetime.fromisoformat(stamp) + timedelta(seconds=1)).isoformat()
            db.execute("UPDATE events SET timestamp_utc=? WHERE sequence=?", (later, sequence))
        with self.assertRaises(ValueError):
            self.verify()


if __name__ == "__main__":
    unittest.main()
