# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise saved journal reports without access to the original deployment."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.evidence_manifest import EvidenceError
from chameleon.journal_storage_comparison import compare_journal_storage, validate_journal_storage


def _file(digit, size, allocation):
    return {"identity_sha256": digit * 64, "logical_bytes": size, "allocated_bytes": allocation}


def _totals(report):
    for key in ("logical_bytes", "allocated_bytes"):
        report["total_" + key] = sum(row[key] for row in report["files"].values() if row is not None)


def _report(*, paired=False, after=False):
    files = {
        "controller": _file("1", 8192 if after else 4096, 8192 if after else 4096),
        "analysis": _file("2", 2048 if after else 4096, 0 if after else 4096),
        "lease": _file("3", 0, 0) if after else None,
    }
    if paired:
        files.update(paired=_file("4", 4096, 4096), simulator=_file("5", 4096, 8192 if after else 4096))
    report = {
        "schema_version": 1, "scope": "managed-journal-storage", "profile": "paired" if paired else "single",
        "deployment_sha256": "a" * 64, "state_identity_sha256": "b" * 64,
        "checked_from_utc": "2026-12-02T00:00:01.000001+00:00" if after else "2026-12-02T00:00:00+00:00",
        "checked_until_utc": "2026-12-02T00:00:02+00:00" if after else "2026-12-02T00:00:01+00:00",
        "stat_block_bytes": 512, "files": files, "run_count": int(after), "event_count": 12 if after else 0,
        "run_ids_sha256": "d" * 64 if after else sha256(b"").hexdigest(), "live_containment_verified": False,
    }
    _totals(report)
    return report


def _encode(report):
    return json.dumps({"ok": True, **report}, sort_keys=True, indent=2).encode() + b"\n"


class JournalStorageComparisonTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def compare(self, before, after):
        left, right = self.root / "before.json", self.root / "after.json"
        first = before if isinstance(before, bytes) else _encode(before)
        last = after if isinstance(after, bytes) else _encode(after)
        left.write_bytes(first)
        right.write_bytes(last)
        return compare_journal_storage(
            left, right, before_sha256=sha256(first).hexdigest(), after_sha256=sha256(last).hexdigest(),
        )

    def test_boot_bound_observations_cannot_mix_formats_or_boots(self):
        boot = {"schema_version": 2, "host_boot_sha256": "f" * 64}
        first, last = _report() | boot, _report(after=True) | boot
        result = self.compare(first, last)
        self.assertEqual({key: result[key] for key in boot}, boot)
        self.assertNotIn("host_boot_sha256", self.compare(_report(), _report(after=True)))
        for wrong in (
            _report(), _report() | {"schema_version": 2}, _report() | {"host_boot_sha256": "f" * 64},
            first | {"host_boot_sha256": "a" * 64}, first | {"host_boot_sha256": "F" * 64},
            first | {"schema_version": 2.0}, first | {"schema_version": 3},
        ):
            with self.subTest(wrong=wrong), self.assertRaises(EvidenceError):
                self.compare(wrong, last)

    def test_initial_single_controller_and_new_zero_byte_lease(self):
        first, last = _report(), _report(after=True)
        original = deepcopy(first)
        self.assertIsNone(validate_journal_storage(first))
        self.assertEqual(first, original)
        result = self.compare(first, last)
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(result["scope"], "managed-journal-storage-comparison")
        self.assertEqual(result["source_scope"], first["scope"])
        self.assertIs(result["live_containment_verified"], False)
        for field in ("profile", "deployment_sha256", "state_identity_sha256", "stat_block_bytes"):
            self.assertEqual(result[field], first[field])
        for field in ("checked_from_utc", "checked_until_utc"):
            self.assertEqual(result[field], {"before": first[field], "after": last[field]})
        self.assertEqual(result["before_sha256"], sha256(_encode(first)).hexdigest())
        self.assertEqual(result["after_sha256"], sha256(_encode(last)).hexdigest())
        self.assertEqual(result["run_count"], {"before": 0, "after": 1, "delta": 1})
        self.assertEqual(result["event_count"], {"before": 0, "after": 12, "delta": 12})
        self.assertEqual(result["total_logical_bytes"], {"before": 8192, "after": 10240, "delta": 2048})
        self.assertEqual(result["total_allocated_bytes"], {"before": 8192, "after": 8192, "delta": 0})
        self.assertEqual(result["files"]["lease"], {
            "identity_sha256": "3" * 64, "created": True,
            "logical_bytes": {"before": 0, "after": 0, "delta": 0},
            "allocated_bytes": {"before": 0, "after": 0, "delta": 0},
        })

    def test_paired_roles_keep_signed_changes_and_unchanged_counters(self):
        first, last = _report(paired=True), _report(paired=True, after=True)
        first.update(run_count=1, event_count=12, run_ids_sha256=last["run_ids_sha256"])
        first["files"]["lease"] = _file("3", 4096, 8192)
        _totals(first)
        result = self.compare(first, last)
        self.assertEqual(result["event_count"]["delta"], 0)
        self.assertEqual(result["run_count"]["delta"], 0)
        self.assertEqual(result["total_allocated_bytes"]["delta"], -4096)
        self.assertEqual(set(result["files"]), {"analysis", "simulator", "paired", "controller", "lease"})
        for name, item in result["files"].items():
            self.assertIs(item["created"], False)
            self.assertEqual(item["identity_sha256"], first["files"][name]["identity_sha256"])
            for key in ("logical_bytes", "allocated_bytes"):
                left, right = first["files"][name][key], last["files"][name][key]
                self.assertEqual(item[key], {"before": left, "after": right, "delta": right - left})

    def test_absent_lease_is_distinct_from_existing_empty_file(self):
        last = _report(after=True)
        last.update(run_count=0, event_count=0, run_ids_sha256=sha256(b"").hexdigest())
        last["files"]["lease"] = None
        self.assertIsNone(self.compare(_report(), last)["files"]["lease"])
        first = _report()
        first["files"]["lease"] = _file("3", 0, 0)
        with self.assertRaises(EvidenceError):
            self.compare(first, last)

    def test_id_digest_rejects_changes_unrelated_to_the_run_count(self):
        first, last = _report(), _report(after=True)
        for digest in ("A" * 64, "a" * 63, sha256(b"").hexdigest()):
            with self.subTest(digest=digest), self.assertRaises(EvidenceError):
                self.compare(first, last | {"run_ids_sha256": digest})
        first["files"]["lease"] = _file("3", 0, 0)
        first.update(run_count=1, event_count=12, run_ids_sha256="c" * 64)
        with self.assertRaisesRegex(EvidenceError, "digest change"):
            self.compare(first, last)
        with self.assertRaisesRegex(EvidenceError, "digest change"):
            self.compare(first, last | {"run_ids_sha256": "c" * 64, "run_count": 2})

    def test_settled_reservations_require_corresponding_finish_events(self):
        first, last = _report(), _report(after=True)
        first["files"]["lease"] = _file("3", 0, 0)
        for wrong in (first | {"event_count": 1}, last | {"event_count": 0}):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(EvidenceError, "event count"):
                validate_journal_storage(wrong)
        first.update(run_count=1, event_count=11, run_ids_sha256="c" * 64)
        last.update(run_count=3)
        with self.assertRaisesRegex(EvidenceError, "event growth"):
            self.compare(first, last)
        self.assertEqual(self.compare(first, last | {"event_count": 13})["event_count"]["delta"], 2)

    def test_shared_validator_requires_closed_schema_and_exact_types(self):
        for path, bad in (
            ("scope", "idle-guest-storage"), ("schema_version", True), ("schema_version", 1.0), ("profile", []),
            ("profile", "other"), ("stat_block_bytes", 512.0), ("stat_block_bytes", 4096),
            ("live_containment_verified", 0), ("live_containment_verified", True), ("deployment_sha256", "A" * 64),
            ("state_identity_sha256", "b" * 63), ("run_count", True), ("run_count", -1), ("event_count", 2**63),
            ("event_count", 1.0), ("files.lease.logical_bytes", False), ("files.analysis.allocated_bytes", 4096.0),
            ("files.controller.identity_sha256", None), ("files.controller.identity_sha256", "1" * 64 + "\n"),
            ("checked_from_utc", "2026-12-02T00:00:01Z"), ("checked_until_utc", "2026-12-02T00:00:03.1+00:00"),
            ("checked_from_utc", None), ("checked_until_utc", "2026-02-31T00:00:00+00:00"),
            ("checked_from_utc", "2026-12-02T00:00:03+00:00"), ("total_allocated_bytes", 8192.0),
            ("total_logical_bytes", 10240.0), ("total_logical_bytes", 10239), ("total_allocated_bytes", 4096),
            ("files", None), ("files.lease", None), ("files.controller", None), ("files.simulator", None),
            ("files.analysis.path", "private"), ("unknown", 0), ("ok", True),
        ):
            report = _report(after=True)
            target = report
            *parents, key = path.split(".")
            for parent in parents:
                target = target[parent]
            target[key] = bad
            with self.subTest(path=path, bad=bad), self.assertRaises(EvidenceError):
                validate_journal_storage(report)

    def test_missing_fields_and_wrong_rosters(self):
        for paired in (True, False):
            complete = _report(paired=paired, after=True)
            for path in ((), ("files",), ("files", "controller")):
                values = complete
                for key in path:
                    values = values[key]
                for key in values:
                    report = deepcopy(complete)
                    fields = report
                    for name in path:
                        fields = fields[name]
                    del fields[key]
                    with self.subTest(path=path, key=key, paired=paired), self.assertRaises(EvidenceError):
                        validate_journal_storage(report)
            complete["profile"] = "single" if paired else "paired"
            with self.assertRaises(EvidenceError):
                validate_journal_storage(complete)

    def test_lease_required_if_either_counter_is_nonzero(self):
        for key in ("event_count", "run_count"):
            with self.subTest(key=key), self.assertRaises(EvidenceError):
                validate_journal_storage(_report() | {key: 1})

    def test_size_bounds_and_block_alignment_even_when_totals_balance(self):
        maximum = (1 << 63) - 1
        report = _report(after=True)
        report.update(run_count=maximum, event_count=maximum)
        report["files"]["analysis"] = _file("2", 100, 0)
        report["files"]["controller"] = _file("1", 64 << 20, maximum * 512)
        report["files"]["lease"] = _file("3", 64 << 20, 0)
        _totals(report)
        validate_journal_storage(report)
        for name, size, allocation in (
            ("analysis", 99, 4096), ("controller", (64 << 20) + 1, 0), ("lease", -1, 0),
            ("lease", (64 << 20) + 1, 0), ("analysis", 1024, -512), ("controller", 100, 513),
            ("lease", 0, (maximum + 1) * 512),
        ):
            invalid = deepcopy(report)
            invalid["files"][name].update(logical_bytes=size, allocated_bytes=allocation)
            _totals(invalid)
            with self.subTest(name=name, size=size, allocation=allocation), self.assertRaises(EvidenceError):
                validate_journal_storage(invalid)

    def test_rejects_replacement_role_swaps_and_reused_identities(self):
        for name in ("controller", "analysis", "paired", "simulator", "lease"):
            for identity in ("f", "b", "1" if name != "controller" else "2"):
                first, last = _report(paired=True), _report(paired=True, after=True)
                if name == "lease" and identity == "f":
                    first["files"]["lease"] = _file("3", 0, 0)
                last["files"][name]["identity_sha256"] = identity * 64
                with self.subTest(name=name, identity=identity), self.assertRaises(EvidenceError):
                    self.compare(first, last)
        first, last = _report(paired=True), _report(paired=True, after=True)
        files = last["files"]
        files["analysis"], files["simulator"] = files["simulator"], files["analysis"]
        with self.assertRaises(EvidenceError):
            self.compare(first, last)

    def test_rejects_changed_deployment_state_or_profile(self):
        for field in ("deployment_sha256", "state_identity_sha256"):
            with self.subTest(field=field), self.assertRaises(EvidenceError):
                self.compare(_report(), _report(after=True) | {field: "c" * 64})
        with self.assertRaises(EvidenceError):
            self.compare(_report(), _report(paired=True, after=True))

    def test_rejects_decreasing_row_counts_and_overlapping_or_reversed_windows(self):
        first, last = _report(), _report(after=True)
        first["files"]["lease"] = _file("3", 0, 0)
        for key in ("event_count", "run_count"):
            with self.subTest(key=key), self.assertRaises(EvidenceError):
                self.compare(first | {key: last[key] + 1, "run_ids_sha256": "c" * 64 if key == "run_count"
                                      else first["run_ids_sha256"]}, last)
        first.update(run_count=1, event_count=12, run_ids_sha256=last["run_ids_sha256"])
        for start in (first["checked_from_utc"], first["checked_until_utc"]):
            with self.subTest(start=start), self.assertRaises(EvidenceError):
                self.compare(first, last | {"checked_from_utc": start})
        with self.assertRaises(EvidenceError):
            self.compare(last, first)

    def test_original_bytes_and_both_pins_required_before_parsing(self):
        with patch("chameleon.journal_storage_comparison.read_saved_report") as reader:
            for pin in ("a" * 63, "A" * 64, 1, None):
                with self.subTest(pin=pin), self.assertRaises(EvidenceError):
                    compare_journal_storage(self.root, self.root, before_sha256="a" * 64, after_sha256=pin)
            reader.assert_not_called()
        first, last = _encode(_report()), _encode(_report(after=True))
        before, after = self.root / "left", self.root / "right"
        for change in (before, after):
            before.write_bytes(first)
            after.write_bytes(last)
            change.write_bytes(change.read_bytes().rstrip())
            with self.subTest(change=change), self.assertRaisesRegex(EvidenceError, "SHA-256"):
                compare_journal_storage(
                    before, after, before_sha256=sha256(first).hexdigest(), after_sha256=sha256(last).hexdigest(),
                )

    def test_declines_invalid_envelopes_and_oversize_or_duplicate_json(self):
        first = _report()
        raw = _encode(first)
        self.compare(raw.ljust(16 * 1024), _report(after=True))
        for invalid in (
            json.dumps(first).encode(), _encode(first | {"ok": 1}), _encode(first | {"ok": False}),
            raw.ljust(16 * 1024 + 1), b"\xff", b"[]", b"{}", b'{"private": 0, "private": 1}',
            raw.replace(b'"run_count": 0', b'"run_count": 0, "run_count": 0'),
        ):
            with self.subTest(length=len(invalid)), self.assertRaises(EvidenceError) as error:
                self.compare(invalid, _report(after=True))
            self.assertNotIn("private", str(error.exception))
