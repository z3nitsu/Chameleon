# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind command counters to published manifests, including terminal failures."""

from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import controller_usage as usage
from chameleon.config import ConfigurationError
from chameleon.controller import Outcome
from chameleon.evidence import EvidenceBundle
from chameleon.managed_evidence import observe_publications
from chameleon.smoke_cli import _managed_record_result
import test_network_smoke_store as fixture


_START = usage.Sample(100, 501, 2000, 110)
_END = usage.Sample(200, 721, 2100, 215)
_CLOCK = usage.ControllerClock("abcdef01-2222-4333-8444-555555555555", 4, 12345)


class ControllerUsageTests(unittest.TestCase):
    def setUp(self):
        self.lab = fixture.NetworkSmokeStoreTests()
        self.addCleanup(self.lab.doCleanups)
        self.lab.setUp()
        self.lab.prepare()
        self.path = Path(self.enterContext(TemporaryDirectory())).resolve() / "run.json"

    def measure(self, *, publications=1, pending=False, failed=False, clock=None, pid_namespace=None):
        record = self.lab.terminal(outcome=Outcome.FAILED if failed else Outcome.COMPLETED)
        final = replace(record, pending=pending, publication_pending=pending)
        result = _managed_record_result(
            final, ok=not (pending or failed), status="pending" if pending else "failed" if failed else "completed",
        )

        def dispatch():
            for _ in range(publications):
                self.lab.store.publish(record)
            return result

        samples = [replace(point, clock=clock, pid_namespace=pid_namespace) for point in (_START, _END)]
        with patch.object(usage, "_sample", side_effect=samples):
            code, response = usage.measure_controller(dispatch)
        self.assertEqual(code, result[0])
        self.assertEqual({k: v for k, v in response.items() if k != "controller_usage"}, result[1])
        return json.loads(json.dumps(response))

    def save(self, report):
        raw = json.dumps(report).encode() if isinstance(report, dict) else report
        self.path.write_bytes(raw)
        return sha256(raw).hexdigest()

    def verify(self, digest, **options):
        defaults = dict(
            root=self.lab.root, run_id=fixture.RUN, manifest_sha256=self.manifest().sha256,
            report=self.path, report_sha256=digest,
        )
        return usage.verify_controller_usage(**(defaults | options))

    def manifest(self):
        return EvidenceBundle.open(self.lab.root, fixture.RUN).manifest

    def test_failed_run_with_verified_publication_retains_both_samples(self):
        report = self.measure(failed=True)
        self.assertFalse(report["ok"])
        verified = self.verify(self.save(report))
        counters = verified["controller_usage"]
        self.assertEqual(counters["status"], "recorded")
        self.assertEqual(counters["cpu_delta_ns"], 220)
        self.assertEqual(counters["elapsed_ns"], 90)
        self.assertEqual(counters["lifetime_peak_rss_bytes"], 2100 * 1024)
        self.assertEqual(counters["start"]["max_rss_kib"], 2000)
        self.assertEqual(counters, report["controller_usage"])

    def test_version_two_requires_exact_valid_clock_identities_at_both_samples(self):
        original = self.measure(clock=_CLOCK)
        counters = self.verify(self.save(original))["controller_usage"]
        self.assertEqual(counters, original["controller_usage"])
        self.assertEqual(counters["schema_version"], 2)
        self.assertEqual(counters["start"]["clock"], counters["end"]["clock"])
        self.assertEqual(counters["start"]["clock"]["boot_id"], _CLOCK.boot_id)
        for field, value in (
            ("time_namespace_device", True), ("time_namespace_device", 0), ("time_namespace_inode", 1 << 64),
            ("time_namespace_inode", 3.0), ("time_namespace_inode", -1), ("boot_id", _CLOCK.boot_id.upper()),
            ("boot_id", "00000000-0000-0000-0000-000000000000"), ("boot_id", None), ("unknown", 0),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ConfigurationError):
                changed = deepcopy(original)
                for side in ("start", "end"):
                    changed["controller_usage"][side]["clock"][field] = value
                self.verify(self.save(changed))
        for edit in ("v1", "one", "both", "partial", "null", "device", "inode", "boot"):
            with self.subTest(edit=edit), self.assertRaises(ConfigurationError):
                changed = deepcopy(original)
                usage_row = changed["controller_usage"]
                end = usage_row["end"]
                if edit == "v1":
                    usage_row["schema_version"] = 1
                elif edit in ("one", "both"):
                    del end["clock"]
                    if edit == "both":
                        del usage_row["start"]["clock"]
                elif edit == "partial":
                    del end["clock"]["time_namespace_inode"]
                elif edit == "null":
                    end["clock"] = None
                elif edit == "boot":
                    end["clock"]["boot_id"] = "11111111-2222-4333-8444-555555555555"
                else:
                    end["clock"][f"time_namespace_{edit}"] += 1
                self.verify(self.save(changed))

    def test_pid_namespace_requires_both_endpoints_and_distinct_time_identity(self):
        pid = usage.PidNamespace(4, 12346)
        original = self.measure(clock=_CLOCK, pid_namespace=pid)
        result = self.verify(self.save(original))["controller_usage"]
        self.assertEqual(result["schema_version"], 3)
        for side in ("start", "end"):
            self.assertEqual(result[side]["pid_namespace"], {"device": 4, "inode": 12346})
        for entry in (
            None, {}, {"device": 4, "inode": 12345}, {"device": True, "inode": 1},
            {"device": 4, "inode": 1 << 64}, {"inode": 1, "device": 0}, {"device": 1, "inode": 1, "pid": 3},
        ):
            with self.subTest(entry=entry), self.assertRaises(ConfigurationError):
                row = deepcopy(original)
                for side in ("start", "end"):
                    row["controller_usage"][side]["pid_namespace"] = entry
                self.verify(self.save(row))
        for key in ("clock", "pid_namespace", "version", "changed"):
            with self.subTest(key=key), self.assertRaises(ConfigurationError):
                row = deepcopy(original)
                counters = row["controller_usage"]
                if key == "version":
                    counters["schema_version"] = 2
                elif key == "changed":
                    counters["end"]["pid_namespace"]["inode"] += 1
                else:
                    del counters["start"][key]
                self.verify(self.save(row))

    def test_changed_pid_view_preserves_result_without_redispatch(self):
        calls = []
        samples = (
            replace(_START, clock=_CLOCK, pid_namespace=usage.PidNamespace(4, 12346)),
            replace(_END, clock=_CLOCK, pid_namespace=usage.PidNamespace(4, 12347)),
        )

        def dispatch():
            calls.append(1)
            return 1, {"ok": False}

        with patch.object(usage, "_sample", side_effect=samples):
            code, result = usage.measure_controller(dispatch)
        self.assertEqual((code, calls), (1, [1]))
        self.assertEqual(result, {"ok": False, "controller_usage": {
            "schema_version": 3, "scope": "linux-controller-process", "status": "unavailable",
        }})

    def test_clock_change_preserves_the_acknowledged_result_without_redispatch(self):
        samples = (
            replace(_START, clock=_CLOCK),
            replace(_END, clock=replace(_CLOCK, time_namespace_inode=54321)),
        )
        with patch.object(usage, "_sample", side_effect=samples):
            calls = []

            def publish():
                calls.append(self.lab.store.publish(self.lab.terminal()))
                return 0, {"ok": True}

            code, result = usage.measure_controller(publish)
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0].manifest, self.manifest())
        self.assertEqual((code, result["ok"]), (0, True))
        self.assertEqual(result["controller_usage"], {
            "schema_version": 2, "scope": "linux-controller-process", "status": "unavailable",
        })

    def test_requires_exactly_one_acknowledged_publication_and_resets_context(self):
        for count, pending in ((1, True), (0, False), (2, False), (1, False)):
            with self.subTest(count=count, pending=pending):
                measured = self.measure(publications=count, pending=pending)
                if count == 1 and not pending:
                    self.assertTrue(self.verify(self.save(measured))["ok"])
                else:
                    self.assertEqual(measured["controller_usage"]["status"], "unbound")
                    self.assertNotIn("manifest_sha256", measured["controller_usage"])
                    with self.assertRaises(ConfigurationError):
                        self.verify(self.save(measured))

    def test_dispatch_error_propagates_and_resets_publication_observer(self):
        def failing():
            self.lab.store.publish(self.lab.terminal())
            raise TimeoutError

        with observe_publications() as outer:
            with patch.object(usage, "_sample", return_value=_START), self.assertRaises(TimeoutError):
                usage.measure_controller(failing)
            self.assertFalse(outer)
            self.lab.store.publish(self.lab.terminal())
            self.assertEqual(outer, [self.manifest()])

    def test_report_and_bundle_pins_are_independent(self):
        report = self.measure()
        digest = self.save(report)
        with self.assertRaises(ConfigurationError):
            self.verify("a" * 64)
        with self.assertRaises(ConfigurationError):
            self.verify(digest, manifest_sha256="a" * 64)
        with self.assertRaises(ConfigurationError):
            self.verify(digest, run_id="0" * 32)
        self.path.write_bytes(self.path.read_bytes() + b"\n")
        with self.assertRaises(ConfigurationError):
            self.verify(digest)
        self.save(report)
        (self.lab.root / fixture.RUN / "events.jsonl").write_bytes(b"")
        with self.assertRaises(ConfigurationError):
            self.verify(digest)

    def test_repinned_output_must_match_controller_state_and_derived_counters(self):
        report = self.measure()
        for key, value in (
            ("ok", 1), ("status", "pending"), ("replay_of", "d" * 32),
            ("record.run_id", "d" * 32), ("record.publication_pending", True),
            ("record.end_utc", "2026-12-08T00:00:07Z"), ("record.exit_code", True),
            ("record.lab_binding_sha256", "f" * 64), ("record.spec.fixture_sha256", "a" * 64),
            ("record.spec.timeout_seconds", 99), ("record.spec.world_sha256", "d" * 64),
            ("record.cleanup", "failed"), ("record.evidence", "partial"), ("record.outcome", "failed"),
            ("controller_usage.status", "unbound"), ("controller_usage.schema_version", True),
            ("controller_usage.cpu_delta_ns", 90), ("controller_usage.elapsed_ns", 115),
            ("controller_usage.lifetime_peak_rss_bytes", 2100),
            ("controller_usage.start.cpu_ns", 501.0), ("controller_usage.start.max_rss_kib", 2101),
            ("controller_usage.end.cpu_ns", 500), ("controller_usage.end.before_ns", 109),
            ("controller_usage.end.after_ns", 199), ("controller_usage.start.before_ns", -1),
            ("controller_usage.start.before_ns", True), ("controller_usage.end.after_ns", 1 << 63),
            ("controller_usage.end.unknown", 0), ("controller_usage.end.max_rss_kib", 1 << 60),
        ):
            with self.subTest(field=key, value=value), self.assertRaises(ConfigurationError):
                changed = deepcopy(report)
                *parents, field = key.split(".")
                item = changed
                for name in parents:
                    item = item[name]
                item[field] = value
                self.verify(self.save(changed))

    def test_input_bytes_are_bounded_and_decoded_strictly(self):
        raw = json.dumps(self.measure()).encode()
        for invalid in (b'{"ok":true,' + raw[1:], b" " * 32768 + raw, b"\xff" + raw):
            with self.assertRaises(ConfigurationError):
                self.verify(self.save(invalid))

    def test_changed_process_or_counter_regression_prevents_attribution(self):
        for pid, end in ((62, _END), (61, replace(_END, cpu_ns=1)), (61, replace(_END, max_rss_kib=1))):
            with (
                self.subTest(pid=pid, end=end),
                patch.object(usage.os, "getpid", side_effect=(61, pid)),
                patch.object(usage, "_sample", side_effect=(_START, end)),
            ):
                code, result = usage.measure_controller(lambda: (1, {"status": "pending"}))
                self.assertEqual((code, result["status"], result["controller_usage"]["status"]), (1, "pending", "unavailable"))
