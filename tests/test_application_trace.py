# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic journals exercise evidence projection without starting a VM."""

from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch
from uuid import uuid4

from chameleon.application_guest import PLAN_SETTINGS, plan_settings
from chameleon.application_recovery import STAGES
from chameleon.application_run import _run_prepared
from chameleon.application_trace import _ARTIFACTS, _project, export_trace
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.comparison_verification import verify_comparison_report
from chameleon.config import ConfigurationError
from chameleon.evidence import EvidenceBundle, EvidenceError, EvidenceWriter
from chameleon.evidence_manifest import canonical_json
from chameleon.html_report import _verified_html
from chameleon.qemu_native_firmware import NATIVE_QEMU_FIRMWARE_FILES
from chameleon.qemu_stream_launch import _native_qemu_machine
from test_application_console_v2 import console
from test_application_run import image, stage_facts
from test_application_worlds import world_console


def journal(raw, *, run_id, boot_id="6840b104-2af1-4c25-8f53-bfea46f7876f", signal=False, **settings):
    plan = canonical_json({
        **PLAN_SETTINGS, "application_sha256": "1" * 64, "init_sha256": "2" * 64, "profile_sha256": "3" * 64,
        "initramfs_sha256": "4" * 64, "kernel_sha256": "5" * 64, "qemu_sha256": "6" * 64,
        "firmware_sha256": dict.fromkeys(NATIVE_QEMU_FIRMWARE_FILES, "7" * 64),
        "qemu_version": [10, 2, 1], "machine": _native_qemu_machine((10, 2, 1)), **settings,
    })
    facts = stage_facts(boot_id)
    ns = 1700000000000000000
    stages = {
        name: {"run_id": run_id, "stage": name, "time_ns": ns + i, "facts": facts[name]}
        for i, name in enumerate(STAGES)
    }
    common = {"run_id": run_id, "plan_sha256": sha256(plan).hexdigest(), "console_lease": {"device": 8, "inode": 42}}
    receipt = {
        **common, "schema_version": 2, "stages": stages, "started_ns": ns, "finished_ns": ns + 10**9,
        "cleanup": "retired", "ok": not signal, "outcome": "guest-signal" if signal else "completed",
        "result": {"kind": "signal" if signal else "exit", "code": 9 if signal else 0, "output_hex": ""},
        "console_bytes": len(raw), "console_sha256": sha256(raw).hexdigest(),
    }
    return {
        "plan.json": plan, "start.json": canonical_json({**common, "time_ns": ns}), "console.raw": raw,
        "receipt.json": canonical_json(receipt), **{name + ".json": canonical_json(event) for name, event in stages.items()},
    }


def write_bundle(evidence, raw, *, run_id=None, **kwargs):
    from io import BytesIO

    run = run_id or uuid4().hex
    records = journal(raw, run_id=run, **kwargs)
    metadata, rows, final = _project(run, records)
    writer = EvidenceWriter(evidence, metadata)
    for key, name in _ARTIFACTS.items():
        writer.add_artifact(key, "application-trace", BytesIO(records[name]))
    for row in rows:
        writer.add_event(row)
    writer.seal(**final)
    return EvidenceBundle.open(evidence, run)


class TraceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.evidence = self.root / "evidence"
        self.evidence.mkdir(mode=0o700)

    def bundle(self, raw, **kwargs):
        return write_bundle(self.evidence, raw, **kwargs)

    def test_projection_preserves_raw_references_and_matches_across_pids(self):
        def trace(pid):
            return self.bundle(console(b"create 11 61", b"modify 12 61", b"delete 15 61",
                                       start=pid + b" 10", finish=b"20 3000 4096 complete"))

        a, b = trace(b"32"), trace(b"45")
        events = a.verify()
        self.assertEqual([a.inspect(event.raw_ref).split()[1] for event in events],
                         [b"START", b"FILE", b"FILE", b"FILE", b"EXIT", b"RESULT"])
        self.assertEqual(events[2].payload.path, "/tmp/a")
        self.assertIsNone(events[2].payload.pid)
        self.assertEqual(events[2].observed_at.timestamp, 12)
        report = compare_bundles([a], [b]).to_dict()
        self.assertEqual(len(report["findings"]), 5)
        for finding in report["findings"]:
            self.assertEqual(finding["classification"], "observed-in-both")
            if finding["event_type"].startswith("file-"):
                self.assertEqual(finding["normalized"], {"path": "/tmp/a"})
            else:
                self.assertEqual(finding["normalized"]["process"]["lineage"], ["/application"])
        self.assertEqual(len(report["resource_measurements"]), 4)
        for metric in report["resource_measurements"]:
            self.assertEqual(metric["scope"], "process")
            self.assertEqual(metric["observed_samples"], 1)
            self.assertEqual(metric["minimum_observed"], {"cpu_time_ns": 3000, "memory_bytes": 4096}[metric["metric"]])
        saved = self.root / "comparison.json"
        saved.write_bytes(canonical_json(report))
        verify_comparison_report(saved, self.evidence)

    def test_response_contrasts_recompute_from_exact_exchange_lines(self):
        def boot(name):
            return self.bundle(world_console(name, files=b"CHAMELEON FILE create 13 61\n"), **plan_settings(name))

        a, b, c = boot("ghost-internet"), boot("ghost-internet"), boot("broken-internet")
        events = a.verify()
        self.assertEqual([e.observed_at.timestamp for e in events], [10, 12, 12, 13, 14, 14, 20, 20])
        self.assertEqual(a.inspect(events[2].raw_ref), b"DNS 12 fixture.test 0\n")
        self.assertEqual(a.inspect(events[4].raw_ref), b"HTTP 14 fixture.test / 200\n")
        self.assertEqual(events[4].raw_ref, events[5].raw_ref)
        self.assertEqual(events[5].payload.request_event_id, events[4].event_id)
        self.assertEqual(events[2].payload.answers, ("127.0.0.1",))
        self.assertEqual(c.verify()[2].payload.answers, ())
        report = compare_bundles([a, b], [c]).to_dict()
        dns, http = report["application_responses"]
        for row, baseline, candidate in ((dns, 0, 3), (http, 200, 503)):
            self.assertTrue(row["observed_codes_differ"])
            self.assertEqual(row["baseline"][0]["code"], baseline)
            self.assertEqual(len(row["baseline"][0]["runs"]), 2)
            self.assertEqual(row["candidate"][0]["code"], candidate)
        self.assertEqual(http["request"], {"method": "GET", "host": "fixture.test", "target": "/"})
        saved = self.root / "comparison.json"
        saved.write_bytes(canonical_json(report))
        verify_comparison_report(saved, self.evidence)
        _, html = _verified_html(saved, self.evidence, None)
        self.assertIn(b"Guest service responses", html)
        self.assertIn(b"broken-internet", html)
        dns["baseline"][0]["code"] = 3
        saved.write_bytes(canonical_json(report))
        with self.assertRaises(ConfigurationError):
            _verified_html(saved, self.evidence, None)

    def test_service_coverage_and_empty_side_are_explicit(self):
        a = self.bundle(world_console("blackout"), **plan_settings("blackout"))
        b = self.bundle(world_console(exchanges=b"DNS 12 a 0\nPARTIAL\n"), **plan_settings("ghost-internet"))
        for bundle, status in ((a, "unsupported"), (b, "partial")):
            scopes = [c for c in bundle.manifest.coverage if c.event_type.value.startswith(("dns-", "http-"))]
            self.assertEqual([c.status.value for c in scopes], [status] * 4)
        report = compare_bundles([a], [b]).to_dict()
        self.assertIsNone(report["application_responses"][0]["observed_codes_differ"])
        self.assertEqual(report["application_responses"][0]["baseline"], [])
        for finding in report["findings"]:
            if finding["event_type"].startswith("dns-"):
                self.assertEqual(finding["classification"], "indeterminate")

    def test_world_variation_does_not_relax_other_plan_checks(self):
        a = self.bundle(world_console(), **plan_settings("ghost-internet"))
        broken = plan_settings("broken-internet")
        for mutation in ({"nics": 1}, {"kernel_arguments": "other"}, {"world_sha256": "a" * 64},
                         {"world": "custom"}, {"world": "ghost-internet"}):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                self.bundle(world_console("broken-internet"), **(broken | mutation))
        for field in ("application_sha256", "initramfs_sha256", "profile_sha256", "qemu_sha256", "kernel_sha256"):
            b = self.bundle(world_console("broken-internet"), **(broken | {field: "f" * 64}))
            with self.assertRaises(ComparisonError):
                compare_bundles([a], [b])
        with self.assertRaises(ComparisonError):
            compare_bundles([a], [self.bundle(console())])

    def test_missing_notifications_do_not_imply_absence_and_signal_is_preserved(self):
        a = self.bundle(console(b"create 12 61"))
        b = self.bundle(console(finish=b"20 0 0 partial", result=b"signal 9 -"), signal=True)
        self.assertEqual(b.verify()[-1].payload.signal, 9)
        self.assertIsNone(b.manifest.exit_code)
        self.assertEqual(b.manifest.outcome.value, "failed")
        for scope in b.manifest.coverage:
            self.assertEqual(scope.status.value, "partial" if scope.event_type.value.startswith("file-") else "complete")
        report = compare_bundles([a], [b]).to_dict()
        created = next(item for item in report["findings"] if item["event_type"] == "file-create")
        self.assertEqual(created["classification"], "indeterminate")

    def test_rejects_boot_drift_plan_changes_and_invalid_isolation_claims(self):
        a = self.bundle(console())
        for changes in ({"boot_id": str(uuid4())}, {"profile_sha256": "a" * 64}, {"application_sha256": "b" * 64}):
            with self.assertRaises(ComparisonError):
                compare_bundles([a], [self.bundle(console(), **changes)])
        for changes in ({"nics": 1}, {"disks": False}, {"collector": "application-console-v1"}, {"extra": True}):
            with self.assertRaises(ValueError):
                self.bundle(console(), **changes)

    def test_qemu_11_worlds_require_the_reviewed_machine_and_matching_provider(self):
        provider = {"machine": "pc-q35-11.0", "qemu_version": [11, 0, 0]}
        healthy = self.bundle(world_console(), **plan_settings("ghost-internet"), **provider)
        broken = self.bundle(world_console("broken-internet"), **plan_settings("broken-internet"), **provider)
        report = compare_bundles([healthy], [broken]).to_dict()
        self.assertEqual(len(report["application_responses"]), 2)
        self.assertTrue(all(row["observed_codes_differ"] for row in report["application_responses"]))
        old = self.bundle(world_console(), **plan_settings("ghost-internet"))
        with self.assertRaises(ComparisonError):
            compare_bundles([old], [broken])
        for change in ({"machine": "q35"}, {"machine": "pc-q35-10.2"}, {"qemu_version": [10, 2, 1]}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.bundle(console(), **(provider | change))

    def test_rehashed_event_or_coverage_change_never_verifies(self):
        a = self.bundle(console())
        for change in ("path", "locator", "coverage", "limitations"):
            b = self.bundle(console(b"create 12 61", finish=b"20 0 0 partial"))
            directory = self.evidence / b.manifest.run.experiment_id
            manifest = b.manifest.to_dict()
            if change in ("path", "locator"):
                path = directory / "events.jsonl"
                events = [json.loads(line) for line in path.read_bytes().splitlines()]
                if change == "path":
                    events[1]["payload"]["path"] = "/tmp/b"
                else:
                    events[1]["raw_ref"]["offset"] += 1
                data = b"".join(canonical_json(event) + b"\n" for event in events)
                path.write_bytes(data)
                manifest["events"].update(size_bytes=len(data), sha256=sha256(data).hexdigest())
            elif change == "coverage":
                manifest["coverage"][0]["status"] = "complete"
            else:
                manifest["limitations"] = []
            (directory / "manifest.json").write_bytes(canonical_json(manifest) + b"\n")
            changed = EvidenceBundle.open(self.evidence, directory.name)
            with self.subTest(change=change), self.assertRaises(EvidenceError):
                changed.verify()
            with self.assertRaises(ComparisonError):
                compare_bundles([a], [changed])

    def test_rejects_inconsistent_lifecycle_and_impossible_wait4_units(self):
        for finish in (b"20 1001 1024 complete", b"20 1000 1025 complete"):
            with self.assertRaises(ValueError):
                self.bundle(console(finish=finish))
        for stage, change in (("resumed", "early"), ("retired", "late"), ("admitted", "nic")):
            run = uuid4().hex
            records = journal(console(), run_id=run)
            receipt = json.loads(records["receipt.json"])
            event = receipt["stages"][stage]
            if change == "nic":
                event["facts"]["nics"] = 1
            else:
                event["time_ns"] = receipt["started_ns"] if change == "early" else receipt["finished_ns"] + 1
            records["receipt.json"] = canonical_json(receipt)
            records[stage + ".json"] = canonical_json(event)
            with self.subTest(change=change), self.assertRaises(ValueError):
                _project(run, records)

    def test_interruption_never_promotes_a_complete_looking_console(self):
        run = uuid4().hex
        records = journal(console(), run_id=run)
        receipt = json.loads(records["receipt.json"])
        receipt.update(outcome="interrupted", ok=False, result=None)
        records["receipt.json"] = canonical_json(receipt)
        with self.assertRaises(ValueError):
            _project(run, records)

    @unittest.skipUnless(sys.platform == "linux", "Linux private journal files")
    def test_new_checksummed_journal_compares_with_legacy_trace(self):
        raw = console(b"create 11 61")
        legacy = self.bundle(raw)
        runs, store = self.root / "runs", self.root / "store"
        for directory in (runs, store):
            directory.mkdir(mode=0o700)
        guest = replace(image(runs), manifest=journal(raw, run_id=uuid4().hex)["plan.json"])

        def provider(image, serial, budget, record):
            for stage, facts in stage_facts().items():
                if stage == "retired":
                    os.write(serial, raw)
                record(stage, facts)

        with patch("chameleon.application_run.provision", provider):
            result = _run_prepared(guest, store, Event())
        directory = runs / result["run_id"]
        self.assertIn("integrity", json.loads((directory / "receipt.json").read_bytes()))
        exported = export_trace(directory, self.evidence, result["receipt_sha256"])
        current = EvidenceBundle.open(self.evidence, exported["experiment_id"])
        self.assertEqual(len(current.verify()), len(legacy.verify()))
        report = compare_bundles([legacy], [current]).to_dict()
        self.assertTrue(report["findings"])
        self.assertEqual({entry["classification"] for entry in report["findings"]}, {"observed-in-both"})

    @unittest.skipUnless(sys.platform == "linux", "Linux private journal files")
    def test_export_pins_all_inputs_and_never_replaces_evidence(self):
        d = self.root / "runs" / uuid4().hex
        d.mkdir(parents=True, mode=0o700)
        records = journal(console(), run_id=d.name)
        pin = sha256(records["receipt.json"]).hexdigest()
        for name, raw in records.items():
            (d / name).write_bytes(raw)
            (d / name).chmod(0o600)
        for destination, digest in ((self.evidence, "0" * 64), (d.parent, pin), (d, pin)):
            with self.assertRaises(ConfigurationError):
                export_trace(d, destination, digest)
        (d / "owner.json").write_bytes(b"{}")
        with self.assertRaises(ConfigurationError):
            export_trace(d, self.evidence, pin)
        self.assertEqual(list(self.evidence.iterdir()), [])
        (d / "owner.json").write_bytes(records["owner.json"])
        exported = export_trace(d, self.evidence, pin)
        with self.assertRaises(ConfigurationError):
            export_trace(d, self.evidence, pin)
        bundle = EvidenceBundle.open(self.evidence, d.name)
        self.assertEqual(exported["manifest_sha256"], bundle.manifest.sha256)
        self.assertEqual(len(bundle.verify()), 3)
