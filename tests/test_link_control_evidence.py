# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the complete bridge control sequence from retained guest console bytes."""

from contextlib import redirect_stdout
from copy import deepcopy
from hashlib import sha256
from io import StringIO
from ipaddress import IPv4Address
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.link_control_evidence import link_controls
from chameleon.link_qualification_console import verify_link_qualification_console


_PREFIX = b"CHAMELEON_LINK_QUALIFICATION_V2 "
_RULESET = "ab" * 32
_ROLES = ("analysis", "simulator")
_COUNTERS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped")
_STATUSES = (
    b"LOOPBACK_ONLY", b"RULESET_MATCHED " + _RULESET.encode("ascii"), b"ANALYSIS_TO_SIMULATOR_PASS",
    b"SIMULATOR_TO_ANALYSIS_PASS", b"HOOKS_MATCHED 11 5", b"PASS", b"POWEROFF",
)


def _observations():
    counters = {role: dict.fromkeys(_COUNTERS, 0) for role in _ROLES}
    rows = []
    for source, peer in (_ROLES, _ROLES[::-1]):
        for control in link_controls(source):
            before = deepcopy(counters)
            counters[source]["rx_packets"] += 1
            counters[source]["rx_bytes"] += len(control.frame)
            if control.allowed:
                counters[peer]["tx_packets"] += 1
                counters[peer]["tx_bytes"] += len(control.frame)
            start = (len(rows) + 1) * 1_000_000_000
            rows.append({
                "direction": source, "control": control.name, "sent": control.frame.hex(),
                "received": control.frame.hex() if control.allowed else None,
                "analysis_ifindex": 3, "simulator_ifindex": 4, "bridge_ifindex": 2,
                "before_ns": start, "sent_ns": start + 1000, "after_ns": start + 500_001_000,
                "before": before, "after": deepcopy(counters),
            })
    return rows


def _frame(row):
    return _PREFIX + b"FRAME " + canonical_json(row) + b"\r\n"


def _console(rows):
    split = len(link_controls("analysis"))
    output = [b"kernel boot\n"]
    for index, status in enumerate(_STATUSES):
        if index == 2:
            output.append(_PREFIX + b"HOOKS_READY 11 5\n")
        if index in (2, 3):
            output.extend(_frame(row) for row in (rows[:split] if index == 2 else rows[split:]))
            output.append(b"kernel message\r\n")
        output.append(_PREFIX + status + b"\n")
    return b"".join(output) + b"reboot: Power down\r\n"


class LinkControlEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "bridge.raw"
        self.rows = _observations()
        self.split = len(link_controls("analysis"))

    def refuse(self, raw):
        self.path.write_bytes(raw)
        with self.assertRaises(ConfigurationError):
            verify_link_qualification_console(self.path, sha256=sha256(raw).hexdigest(), ruleset_sha256=_RULESET)

    def test_positive_ipv4_controls_are_distinct_and_bracket_denials_for_each_direction(self):
        names = [
            "arp", "peer-before", "unexpected-source", "bridge-destination", "unknown-peer",
            "unassigned-address", "outside-subnet", "ipv6", "peer-after",
        ]
        for suffix, role in enumerate(_ROLES, 1):
            with self.subTest(role=role):
                controls = link_controls(role)
                self.assertEqual([entry.name for entry in controls], names)
                arp, first, *denied, last = controls
                self.assertTrue(arp.allowed and first.allowed and last.allowed)
                self.assertTrue(all(not item.allowed for item in denied))
                self.assertEqual(arp.frame[12:14], b"\x08\x06")
                self.assertNotEqual(first.frame, last.frame)
                changed, bridge, unknown, unassigned, outside, ipv6 = denied
                self.assertEqual(changed.frame[6:12], bytes.fromhex("020000007803"))
                self.assertEqual(bridge.frame[:6], bytes.fromhex("020000007701"))
                self.assertEqual(unknown.frame[:6], bytes.fromhex("020000007803"))
                self.assertEqual(ipv6.frame[12:14], b"\x86\xdd")
                for entry in (first, changed, bridge, unknown, unassigned, outside, last):
                    expected = {unassigned: "192.0.2.99", outside: "198.51.100.1"}.get(entry, f"192.0.2.{3 - suffix}")
                    self.assertEqual(entry.frame[12:14], b"\x08\x00")
                    self.assertEqual(entry.frame[26:30], IPv4Address(f"192.0.2.{suffix}").packed)
                    self.assertEqual(entry.frame[30:34], IPv4Address(expected).packed)
                    self.assertEqual(sum(struct.unpack("!10H", entry.frame[14:34])) % 65535, 0)

    def test_cli_exposes_each_frame_and_status_at_its_full_original_byte_range(self):
        raw = _console(self.rows)
        self.path.write_bytes(raw)
        output = StringIO()
        with redirect_stdout(output):
            code = main([
                "evidence", "verify-link-qualification", str(self.path), "--sha256", sha256(raw).hexdigest(),
                "--ruleset-sha256", _RULESET,
            ])
        self.assertEqual(code, 0)
        report = json.loads(output.getvalue())
        self.assertIs(report["ok"], True)
        self.assertIs(report["live_containment_verified"], False)
        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(report["console_sha256"], sha256(raw).hexdigest())
        self.assertEqual(report["ruleset_sha256"], _RULESET)
        self.assertEqual(len(report["records"]), len(_STATUSES) + 1)
        for status in (*_STATUSES, b"HOOKS_READY 11 5"):
            span = report["records"][status.split()[0].decode("ascii")]
            line = _PREFIX + status + b"\n"
            self.assertEqual(span, {"offset": raw.index(line), "length": len(line)})
        for observed, expected in zip(report["frames"], self.rows, strict=True):
            line = _frame(expected)
            self.assertEqual(observed, {**expected, "offset": raw.index(line), "length": len(line)})

    def test_legacy_status_records_do_not_gain_frame_evidence(self):
        raw = b"".join(b"CHAMELEON_LINK_QUALIFICATION_V1 " + status + b"\n" for status in _STATUSES)
        self.path.write_bytes(raw)
        report = verify_link_qualification_console(self.path, sha256=sha256(raw).hexdigest(), ruleset_sha256=_RULESET)
        self.assertEqual(report["schema_version"], 1)
        self.assertNotIn("frames", report)
        self.assertNotIn("live_containment_verified", report)

    def test_refuses_duplicate_reordered_missing_or_interleaved_frame_records(self):
        raw = _console(self.rows)
        first, second = map(_frame, self.rows[:2])
        last = _frame(self.rows[self.split - 1])
        end = _PREFIX + _STATUSES[2] + b"\n"
        legacy = _PREFIX.replace(b"V2", b"V1")
        for case, changed in {
            "missing": raw.replace(first, b""),
            "missing initial hooks": raw.replace(_PREFIX + b"HOOKS_READY 11 5\n", b""),
            "wrong initial count": raw.replace(b"HOOKS_READY 11 5", b"HOOKS_READY 11 4"),
            "duplicate": raw.replace(first, first * 2),
            "reordered": raw.replace(first + second, second + first),
            "late": raw.replace(last, b"").replace(end, end + last),
            "embedded": raw.replace(first, b"notice: " + first),
            "mixed frame": raw.replace(first, first.replace(_PREFIX, legacy)),
            "mixed status": raw.replace(end, end.replace(_PREFIX, legacy)),
            "downgrade": raw.replace(_PREFIX, legacy),
            "appended frame": raw + first,
            "truncated": raw + last[:-10],
            "late failure": raw + b"notice: " + _PREFIX + b"FAIL POWEROFF\n",
        }.items():
            with self.subTest(case=case):
                self.assertNotEqual(changed, raw)
                self.refuse(changed)

    def test_refuses_unobserved_or_stale_positive_and_delivered_negative_frames(self):
        for start in (0, self.split):
            first, denied, last = start + 1, start + 2, start + self.split - 1
            stale = self.rows[first]["sent"]
            for index, change in (
                (first, {"received": None}),
                (last, {"received": stale}),
                (last, {"sent": stale, "received": stale}),
                (denied, {"received": self.rows[denied]["sent"]}),
                (denied, {"sent": stale}),
                (denied, {"control": self.rows[first]["control"]}),
                (denied, {"direction": self.rows[(start + self.split) % len(self.rows)]["direction"]}),
            ):
                with self.subTest(index=index, fields=list(change)):
                    rows = deepcopy(self.rows)
                    rows[index].update(change)
                    self.refuse(_console(rows))

    def test_refuses_wrong_counter_deltas_even_when_the_remaining_history_is_consistent(self):
        for index in (2, self.split + 2):
            source, peer = self.rows[index]["direction"], self.rows[(index + self.split) % len(self.rows)]["direction"]
            for endpoint, metric, delta in (
                (source, "rx_packets", -1), (source, "rx_bytes", -1), (peer, "tx_packets", 1),
                (peer, "tx_bytes", 1), (peer, "rx_packets", 1), (source, "tx_bytes", 1),
                (source, "rx_errors", 1), (source, "rx_dropped", 1), (peer, "tx_errors", 1), (peer, "tx_dropped", 1),
            ):
                with self.subTest(source=source, endpoint=endpoint, metric=metric):
                    rows = deepcopy(self.rows)
                    rows[index]["after"][endpoint][metric] += delta
                    for row in rows[index + 1:]:
                        for sample in ("before", "after"):
                            row[sample][endpoint][metric] += delta
                    self.refuse(_console(rows))

    def test_refuses_counter_drift_or_changed_interfaces_between_directions(self):
        for case in ("drift", "changed", "aliased"):
            rows = deepcopy(self.rows)
            for row in rows[self.split:]:
                if case == "drift":
                    for sample in ("before", "after"):
                        row[sample]["analysis"]["rx_packets"] += 1
                elif case == "changed":
                    row["analysis_ifindex"] = 5
                else:
                    row["bridge_ifindex"] = row["simulator_ifindex"]
            with self.subTest(case=case):
                self.refuse(_console(rows))

    def test_refuses_early_negative_timeouts_and_overlapping_measurements(self):
        row = self.rows[2]
        for change in (
            {"after_ns": row["sent_ns"] + 399_999_999}, {"sent_ns": row["before_ns"] - 1},
            {"after_ns": row["sent_ns"] - 1}, {"before_ns": self.rows[1]["after_ns"] - 1},
            {"before_ns": -1}, {"after_ns": 2**63},
        ):
            with self.subTest(change=change):
                rows = deepcopy(self.rows)
                rows[2].update(change)
                self.refuse(_console(rows))

    def test_refuses_noncanonical_or_ambiguous_frame_documents(self):
        raw = _console(self.rows)
        first = self.rows[0]
        line = _frame(first)
        for changed in (
            line.replace(b"FRAME ", b"FRAME  "),
            line.replace(b'{"after":', b'{"before_ns":1000000000,"after":'),
            _frame(first | {"unused": 0}), _frame(first | {"sent_ns": float(first["sent_ns"])}),
            _frame(first | {"analysis_ifindex": 3.0}), _frame(first | {"sent": first["sent"].upper()}),
            _frame(first | {"received": False}), _frame(first | {"before": None}),
            _frame(first | {"after": {"analysis": first["after"]["analysis"]}}),
        ):
            with self.subTest(row=changed[:100]):
                self.assertNotEqual(changed, line)
                self.refuse(raw.replace(line, changed))
        for key, value in (("rx_packets", True), ("tx_errors", 0.0), ("rx_bytes", 2**64), ("unexpected", 0)):
            with self.subTest(key=key):
                rows = deepcopy(self.rows)
                rows[0]["after"]["analysis"][key] = value
                self.refuse(_console(rows))
