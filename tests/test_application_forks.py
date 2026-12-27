# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic one-fork Blackout input, acknowledgement and evidence checks."""

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.application_console import parse_input_trace
from chameleon.application_guest import plan_settings
from chameleon.application_inputs import encode_inputs
from chameleon.application_trace import _project
from chameleon.comparison import compare_bundles
from chameleon.comparison_verification import verify_comparison_report
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from test_application_trace import journal, write_bundle
from test_application_worlds import world_console


_RUN = "0123456789abcdef" * 2
_SPEC = {"version": 4, "arguments": [], "environment": {}, "scratch_file_bytes": 16384, "fork_limit": 1}
_WIRE = b"CHI4\0\0\0\x40\0\0\x01"
_PIN = sha256(_WIRE).hexdigest()
_FILES = b"CHAMELEON FILE create 12 61\nCHAMELEON FILE delete 18 61\n"
_FORK = b"CHAMELEON FORK 52 53 11\n"
_REAP = b"CHAMELEON REAP 53 17 exit 7\n"
_NONE = b"CHAMELEON FORKS 0\n"
_ONE = b"CHAMELEON FORKS 1\n"
_PAIR = _FORK + _REAP + _ONE


def _console(records=_PAIR, *, wire=_WIRE, protocol=b"7", files=_FILES):
    ready = protocol + b" blackout " + _RUN.encode() + b" " + wire.hex().encode()
    raw = world_console("blackout", files=files + records)
    return raw.replace(b"3 blackout", ready).replace(b"END 3", b"END " + protocol)


class ForkInputTests(unittest.TestCase):
    def test_comparison_normalizes_the_child_lineage_and_verifies_both_journals(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        evidence = root / "evidence"
        evidence.mkdir(mode=0o700)
        plan = plan_settings("blackout", inputs_version=4, inputs_sha256=_PIN)
        first = write_bundle(evidence, _console(), run_id=_RUN, **plan)
        second_id = "b" * 32
        raw = _console().replace(_RUN.encode(), second_id.encode())
        raw = raw.replace(b" 52 ", b" 83 ").replace(b" 53 ", b" 89 ")
        second = write_bundle(evidence, raw, run_id=second_id, **plan)
        report = compare_bundles([first], [second]).to_dict()
        self.assertEqual(report["resource_measurements"], [])
        self.assertEqual(len(report["findings"]), 6)
        starts = [row["normalized"]["process"] for row in report["findings"] if row["event_type"] == "process-start"]
        self.assertEqual(sorted(process["lineage"] for process in starts),
                         [["/application"], ["/application", "/application"]])
        self.assertTrue(all(row["classification"] == "observed-in-both" for row in report["findings"]))
        saved = root / "comparison.json"
        saved.write_bytes(canonical_json(report))
        verify_comparison_report(saved, evidence)

    def test_exact_opt_in_and_canonical_wire(self):
        self.assertEqual(encode_inputs(_SPEC), _WIRE)
        extended = b"CHT4\x0a" + _WIRE[4:]
        self.assertEqual(encode_inputs(dict(_SPEC, timeout_seconds=10)), extended)
        parse_input_trace(_console(wire=extended), _RUN, sha256(extended).hexdigest(), version=4, timeout_seconds=10)
        for key in ("fork_limit", "scratch_file_bytes"):
            with self.subTest(missing=key), self.assertRaises(ConfigurationError):
                encode_inputs({k: v for k, v in _SPEC.items() if k != key})
        for value in (True, 1.0, "1", 0, -1, 2, None):
            with self.subTest(limit=value), self.assertRaises(ConfigurationError):
                encode_inputs(dict(_SPEC, fork_limit=value))
        with self.assertRaises(ConfigurationError):
            encode_inputs(dict(_SPEC, version=3))
        for wire in (_WIRE[:-1], _WIRE[:-1] + b"\0", _WIRE[:-1] + b"\x02", _WIRE.replace(b"\x40", b"\x41")):
            with self.subTest(wire=wire), self.assertRaises(ConfigurationError):
                parse_input_trace(_console(wire=wire), _RUN, sha256(wire).hexdigest(), version=4)

    def test_collector_and_acknowledgement_cannot_be_downgraded(self):
        plan = plan_settings("blackout", inputs_version=4, inputs_sha256=_PIN)
        self.assertEqual(plan["collector"], "application-console-v7")
        self.assertEqual(plan["fork_limit"], 1)
        self.assertEqual(plan["scratch_file_bytes"], 16384)
        with self.assertRaises(ConfigurationError):
            plan_settings("ghost-internet", inputs_version=4, inputs_sha256=_PIN)
        raw = _console()
        for changed in (dict(plan, fork_limit=True), dict(plan, fork_limit=2), dict(plan, inputs_version=3),
                        dict(plan, collector="application-console-v6"), dict(plan, inputs_sha256="f" * 64),
                        {k: v for k, v in plan.items() if k != "fork_limit"}):
            with self.subTest(plan=changed), self.assertRaises(ValueError):
                _project(_RUN, journal(raw, run_id=_RUN, **changed))
        v3 = b"CHI3" + _WIRE[4:-1]
        for data, wire, version in (
            (_console(b"", protocol=b"6"), _WIRE, 4), (raw.replace(b"END 7", b"END 6"), _WIRE, 4),
            (_console(wire=v3), v3, 3), (_console(wire=v3, protocol=b"6"), v3, 3),
            (_console(wire=v3), v3, 4), (raw.replace(_RUN.encode(), b"f" * 32), _WIRE, 4),
        ):
            with self.subTest(data=data, version=version), self.assertRaises(ConfigurationError):
                parse_input_trace(data, _RUN, sha256(wire).hexdigest(), version=version)

    def test_one_pair_or_explicit_zero_and_bounded_file_inventory(self):
        line = b"CHAMELEON FILE create 12 61\n"
        for records in (_NONE, _PAIR, _PAIR.replace(b" 11\n", b" 10\n").replace(b" 17 ", b" 20 ")):
            for count in (0, 16):
                trace = parse_input_trace(_console(records, files=line * count), _RUN, _PIN, version=4)
                self.assertEqual(len(trace.files), count)
                self.assertEqual(trace.network, "disabled")
            with self.assertRaises(ConfigurationError):
                parse_input_trace(_console(records, files=line * 17), _RUN, _PIN, version=4)
        for records in (
            b"", _ONE, _FORK + _ONE, _REAP + _ONE, _FORK + _REAP, _REAP + _FORK + _ONE,
            _FORK + _PAIR, _FORK + _REAP * 2 + _ONE, _PAIR + _ONE, _NONE * 2, _FORK + _REAP + _NONE,
            (_FORK + _REAP) * 2 + b"CHAMELEON FORKS 2\n", _PAIR + line, _PAIR * 1024,
        ):
            with self.subTest(length=len(records), prefix=records[:96]), self.assertRaises(ConfigurationError):
                parse_input_trace(_console(records), _RUN, _PIN, version=4)

    def test_fork_parent_child_time_and_termination_must_agree(self):
        for old, new in (
            (b"52", b"54"), (b"53", b"52"), (b"53", b"1"), (b"53", b"4194305"), (b"53", b"053"),
            (b"REAP 53", b"REAP 54"), (b" 11\n", b" 9\n"), (b" 17 ", b" 21 "), (b" 17 ", b" 10 "),
            (b" 11\n", b" " + b"9" * 64 + b"\n"), (b"FORKS 1", b"FORKS 01"), (b"FORKS 1", b"FORKS 2"),
            (b"exit 7", b"exit 256"), (b"exit 7", b"signal 0"), (b"exit 7", b"signal 65"),
            (b"exit 7", b"timeout 0"), (b"exit 7", b"exit 7 extra"),
        ):
            with self.subTest(old=old, new=new), self.assertRaises(ConfigurationError):
                parse_input_trace(_console(_PAIR.replace(old, new)), _RUN, _PIN, version=4)

    def test_projection_orders_events_without_attributing_files_or_combined_resource_usage(self):
        plan = plan_settings("blackout", inputs_version=4, inputs_sha256=_PIN)
        for records, status in ((_PAIR, {"exit_code": 7}), (_PAIR.replace(b"exit 7", b"signal 9"), {"signal": 9}),
                                (_NONE, None)):
            raw = _console(records)
            meta, rows, final = _project(_RUN, journal(raw, run_id=_RUN, **plan))
            self.assertEqual(meta["collectors"], [{"id": "application-trace", "version": "7"}])
            self.assertEqual(final["outcome"], "completed")
            expected = [
                ("process-start", 10, {"pid": 52, "parent_pid": 1, "executable": "/application"}, 1),
                ("file-create", 12, {"path": "/tmp/a"}, 2),
                ("file-delete", 18, {"path": "/tmp/a"}, 3),
                ("process-exit", 20, {"pid": 52, "exit_code": 0}, -2),
            ]
            if status:
                child = {"pid": 53, "parent_pid": 52, "executable": "/application"}
                expected.insert(1, ("process-start", 11, child, 4))
                expected.insert(3, ("process-exit", 17, {"pid": 53, **status}, 5))
            lines = raw.splitlines(keepends=True)
            for row, (kind, ns, payload, index) in zip(rows, expected, strict=True):
                self.assertEqual((row["event_type"], row["observed_at"]["timestamp"], row["payload"]),
                                 (kind, ns, payload))
                self.assertEqual(row["raw_ref"], {
                    "artifact_id": "application-console", "offset": len(b"".join(lines[:index])),
                    "length": len(lines[index]),
                })
