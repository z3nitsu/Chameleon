# SPDX-License-Identifier: GPL-3.0-or-later
"""Canonical application inputs and their per-run blackout acknowledgement."""

from hashlib import sha256
import json
import unittest

from chameleon.application_console import ApplicationTrace, parse_input_trace, parse_world_trace
from chameleon.application_inputs import encode_inputs
from chameleon.application_guest import plan_settings, with_world
from chameleon.application_run import _guest_outcome, _validate_receipt
from chameleon.application_trace import _project
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from test_application_trace import journal
from test_application_worlds import world_console


_RUN = "0123456789abcdef" * 2
_VALUE = {"version": 1, "arguments": ["", " a=b ", "z"], "environment": {"TZ": "UTC0", "LC_ALL": "C", "TMPDIR": "/tmp"}}
_WIRE = b"CHI1\x03\x03\0 a=b \0z\0LC_ALL=C\0TMPDIR=/tmp\0TZ=UTC0\0"
_DIGEST = sha256(_WIRE).hexdigest()
_FILES = b"CHAMELEON FILE create 12 61\nCHAMELEON FILE delete 18 61\n"
_MAXIMUM = b"CHI1\x06\x00" + (b"x" * 128 + b"\0") * 5 + b"y" * 116 + b"\0"


def _console(wire=_WIRE, run=_RUN):
    ready = b"6 blackout " + run.encode("ascii") + b" " + wire.hex().encode("ascii")
    return world_console("blackout", files=_FILES).replace(b"3 blackout", ready).replace(b"END 3", b"END 6")


class InputEncodingTests(unittest.TestCase):
    def test_timeout_requires_exact_opt_in_and_counts_toward_the_same_limit(self):
        empty = {"version": 1, "arguments": [], "environment": {}, "timeout_seconds": 10}
        self.assertEqual(encode_inputs(empty), b"CHT1\x0a\0\0")
        self.assertEqual(encode_inputs(dict(empty, version=2, stdin="x")), b"CHT2\x0a\0\0x")
        self.assertEqual(encode_inputs(dict(empty, version=3, scratch_file_bytes=16384, stdin="x")),
                         b"CHT3\x0a\0\0\0\x40\0\0x")
        for seconds in (None, False, 0, 3, 9, 10.0, "10", 11):
            with self.subTest(seconds=seconds), self.assertRaises(ConfigurationError):
                encode_inputs(dict(_VALUE, timeout_seconds=seconds))
        with self.assertRaises(ConfigurationError):
            encode_inputs(dict(empty, arguments=["x" * 128] * 5 + ["y" * 116]))

    def test_only_explicit_version_three_can_set_the_fixed_scratch_limit(self):
        spec = {"version": 3, "arguments": [], "environment": {}, "scratch_file_bytes": 16384}
        block = b"CHI3\0\0\0\x40\0\0"
        self.assertEqual(encode_inputs(spec), block)
        self.assertEqual(encode_inputs(dict(spec, stdin="hello")), block + b"hello")
        self.assertEqual(encode_inputs(dict(spec, arguments=["x"], environment={"TZ": "UTC0"}, stdin="y")),
                         b"CHI3\x01\x01\0\x40\0\0x\0TZ=UTC0\0y")
        for limit in (0, False, None, "16384", 16384.0, 16383, 16385, -1):
            with self.subTest(limit=limit), self.assertRaises(ConfigurationError):
                encode_inputs(dict(spec, scratch_file_bytes=limit))
        for bad in (dict(_VALUE, version=3), dict(_VALUE, scratch_file_bytes=16384),
                    dict(spec, version=2, stdin="x"), dict(spec, stdin=""), dict(spec, stdin="x" * 513)):
            with self.assertRaises(ConfigurationError):
                encode_inputs(bad)

    def test_standard_input_has_an_exact_byte_limit_and_preserves_line_endings(self):
        text = "\t  $term\r\n" + "x" * 502
        spec = {"version": 2, "arguments": [], "environment": {}, "stdin": text}
        wire = encode_inputs(spec)
        self.assertEqual(len(text), 512)
        self.assertEqual(wire, b"CHI2\0\0" + text.encode())
        self.assertEqual(encode_inputs(dict(_VALUE, version=2, stdin="\n")), b"CHI2" + _WIRE[4:] + b"\n")
        for value in ("", None, 1, b"x", "x\0", "é", "\x1b", "\x7f", "x" * 513):
            with self.subTest(value=value), self.assertRaises(ConfigurationError):
                encode_inputs(dict(spec, stdin=value))
        for invalid in (dict(spec, version=1), dict(spec, arguments=["x" * 128] * 2),
                        dict(_VALUE, version=2), dict(spec, stdin_path="example.txt")):
            with self.assertRaises(ConfigurationError):
                encode_inputs(invalid)

    def test_preserves_argument_order_and_empty_values_but_sorts_environment(self):
        self.assertIs(type(encode_inputs(_VALUE)), bytes)
        self.assertEqual(encode_inputs(_VALUE), _WIRE)
        reversed_env = dict(reversed(list(_VALUE["environment"].items())))
        self.assertEqual(encode_inputs(dict(_VALUE, environment=reversed_env)), _WIRE)
        self.assertEqual(encode_inputs(dict(_VALUE, arguments=[], environment={"TZ": "UTC0"})),
                         b"CHI1\x00\x01TZ=UTC0\0")
        self.assertEqual(encode_inputs(dict(_VALUE, arguments=[""], environment={})), b"CHI1\x01\x00\0")

    def test_argument_count_printable_range_and_total_size(self):
        printable = bytes(range(32, 127))
        args = [printable.decode("ascii")] + [""] * 7
        self.assertEqual(encode_inputs(dict(_VALUE, arguments=args, environment={})),
                         b"CHI1\x08\x00" + printable + b"\0" * 8)
        args = ["x" * 128] * 5 + ["y" * 116]
        self.assertEqual(len(_MAXIMUM), 768)
        self.assertEqual(encode_inputs(dict(_VALUE, arguments=args, environment={})), _MAXIMUM)
        with self.assertRaises(ConfigurationError):
            encode_inputs(dict(_VALUE, arguments=args[:-1] + ["y" * 117], environment={}))
        with self.assertRaises(ConfigurationError):
            encode_inputs(dict(_VALUE, arguments=args, environment={"LC_ALL": "C"}))

    def test_closed_schema_and_exact_types(self):
        for key in _VALUE:
            with self.subTest(missing=key), self.assertRaises(ConfigurationError):
                encode_inputs({k: v for k, v in _VALUE.items() if k != key})
        for value in (None, [], {}, dict(_VALUE, extra=True), dict(_VALUE, arguments=[], environment={})):
            with self.subTest(value=value), self.assertRaises(ConfigurationError):
                encode_inputs(value)
        for field, values in (
            ("version", (True, 1.0, "1", 0, 2, None)),
            ("arguments", ("x", ("x",), {}, None, [None], [1], [False], [b"x"], [""] * 9, ["x" * 129])),
            ("environment", (None, [], "TZ=UTC0", {"LANG": "C"}, {"tz": "UTC0"}, {"LC_ALL": "POSIX"},
                             {"TMPDIR": "/tmp/"}, {"TZ": "UTC"}, {"TZ": None}, {1: "C"})),
        ):
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(ConfigurationError):
                    encode_inputs(_VALUE | {field: value})
        for char in ("\0", "\t", "\n", "\r", "\x1f", "\x7f", "\x80", "é", "\ud800"):
            with self.subTest(char=char), self.assertRaises(ConfigurationError):
                encode_inputs(dict(_VALUE, arguments=["a" + char + "b"]))


class InputTraceTests(unittest.TestCase):
    def test_longer_deadline_is_part_of_the_world_and_cannot_be_silently_downgraded(self):
        block = b"CHT1\x0a" + _WIRE[4:]
        digest = sha256(block).hexdigest()
        settings = plan_settings("blackout", inputs_sha256=digest, timeout_seconds=10)
        default = plan_settings("blackout", inputs_sha256=digest)
        self.assertNotEqual(settings["world_sha256"], default["world_sha256"])
        raw = _console(block)
        records = journal(raw, run_id=_RUN, **settings)
        meta, _, _ = _project(_RUN, records)
        self.assertEqual(meta["world"]["experiment"]["timeout_seconds"], 10)
        self.assertEqual(meta["world_sha256"], settings["world_sha256"])
        for bad in (default, dict(settings, timeout_seconds=3), dict(settings, timeout_seconds=True),
                    dict(settings, world_sha256=default["world_sha256"]),
                    dict(settings, kernel_arguments=default["kernel_arguments"])):
            with self.assertRaises(ValueError):
                _project(_RUN, journal(raw, run_id=_RUN, **bad))
        timeout = raw.replace(b"exit 0", b"timeout 0").replace(b"2048 complete", b"2048 partial")
        self.assertEqual(_guest_outcome(timeout, records["plan.json"], run_id=_RUN), ("invalid-console", None))
        expired = timeout.replace(b"EXIT 20 ", b"EXIT 10000000010 ")
        self.assertEqual(_guest_outcome(expired, records["plan.json"], run_id=_RUN)[0], "guest-timeout")
        with self.assertRaises(ConfigurationError):
            plan_settings("ghost-internet", inputs_sha256=digest, timeout_seconds=10)
        for bad in (_WIRE, block.replace(b"CHT1\n", b"CHT1\x09")):
            with self.assertRaises(ConfigurationError):
                parse_input_trace(_console(bad), _RUN, sha256(bad).hexdigest(), timeout_seconds=10)

    def test_scratch_limit_binds_the_boot_policy_and_does_not_infer_written_bytes(self):
        wire = b"CHI3\0\0\0\x40\0\0"
        digest = sha256(wire).hexdigest()
        raw = _console(wire)
        settings = plan_settings("blackout", inputs_sha256=digest, inputs_version=3)
        self.assertEqual(settings["scratch_file_bytes"], 16384)
        records = journal(raw, run_id=_RUN, **settings)
        self.assertEqual(_guest_outcome(raw, records["plan.json"], run_id=_RUN)[0], "completed")
        _, rows, final = _project(_RUN, records)
        self.assertEqual(rows[1]["payload"], {"path": "/tmp/a"})
        self.assertTrue(any("number of bytes" in reason for reason in final["limitations"]))
        partial = raw.replace(b"2048 complete", b"2048 partial")
        _, _, incomplete = _project(_RUN, journal(partial, run_id=_RUN, **settings))
        self.assertTrue(any("Missing file events" in item for item in incomplete["limitations"]))
        for block in (wire[:-1], wire[:6], wire[:6] + bytes(4), wire.replace(b"\x40", b"\x41"), _WIRE):
            with self.assertRaises(ConfigurationError):
                parse_input_trace(_console(block), _RUN, sha256(block).hexdigest(), version=3)
        for plan in (dict(settings, scratch_file_bytes=16384.0), dict(settings, scratch_file_bytes=16385),
                     dict(settings, inputs_version=2), dict(settings, nics=1),
                     {k: v for k, v in settings.items() if k != "scratch_file_bytes"},
                     dict(plan_settings("blackout"), scratch_file_bytes=16384)):
            self.assertEqual(_guest_outcome(raw, canonical_json(plan), run_id=_RUN), ("invalid-console", None))
            with self.assertRaises(ValueError):
                _project(_RUN, journal(raw, run_id=_RUN, **plan))

    def test_stdin_requires_matching_plan_mode_and_readback_even_with_valid_digest(self):
        block = b"CHI2" + _WIRE[4:] + b"example\r\n"
        digest = sha256(block).hexdigest()
        settings = plan_settings("blackout", inputs_sha256=digest, inputs_version=2)
        self.assertEqual(settings["inputs_version"], 2)
        self.assertTrue(settings["kernel_arguments"].endswith(" -- blackout inputs-v2 {run_id}"))
        raw = _console(block)
        records = journal(raw, run_id=_RUN, **settings)
        self.assertEqual(_guest_outcome(raw, records["plan.json"], run_id=_RUN)[0], "completed")
        self.assertEqual(_project(_RUN, records)[2]["outcome"], "completed")
        for invalid in (_WIRE, b"CHI2\0\0", block + b"\0", block + b"\x01", b"CHI2\0\0" + b"y" * 513):
            with self.assertRaises(ConfigurationError):
                parse_input_trace(_console(invalid), _RUN, sha256(invalid).hexdigest(), version=2)
        legacy = plan_settings("blackout", inputs_sha256=digest)
        for bad in (legacy, dict(settings, inputs_version=True), dict(settings, inputs_version=2.0),
                    dict(settings, kernel_arguments=legacy["kernel_arguments"]),
                    {k: v for k, v in settings.items() if k != "inputs_version"}):
            self.assertEqual(_guest_outcome(raw, canonical_json(bad), run_id=_RUN), ("invalid-console", None))
            with self.assertRaises(ValueError):
                _project(_RUN, journal(raw, run_id=_RUN, **bad))

    def test_fresh_run_and_exact_inputs_are_required_for_outcome_and_trace(self):
        settings = plan_settings("blackout", inputs_sha256=_DIGEST)
        raw = _console()
        records = journal(raw, run_id=_RUN, **settings)
        metadata, rows, final = _project(_RUN, records)
        self.assertEqual(final["outcome"], "completed")
        self.assertEqual(metadata["collectors"], [{"id": "application-trace", "version": "6"}])
        self.assertEqual([row["event_type"] for row in rows], [
            "process-start", "file-create", "file-delete", "resource-sample", "process-exit",
        ])
        for row, verb in zip(rows, (b"START", b"FILE", b"FILE", b"EXIT", b"RESULT"), strict=True):
            ref = row["raw_ref"]
            line = raw[ref["offset"]:ref["offset"] + ref["length"]]
            self.assertEqual(line.split()[1], verb)
        self.assertEqual(_guest_outcome(raw, records["plan.json"], run_id=_RUN)[0], "completed")
        receipt = json.loads(records["receipt.json"])
        receipt.pop("console_lease")
        with self.assertRaisesRegex(ConfigurationError, "version two receipt"):
            _validate_receipt(_RUN, dict(receipt, schema_version=1), records.__getitem__)
        with self.assertRaises(ConfigurationError):
            with_world(settings, "ghost-internet")
        for data, plan in (
            (world_console("blackout"), settings), (_console(run="a" * 32), settings),
            (raw, dict(settings, inputs_sha256="a" * 64)), (raw, dict(settings, world="ghost-internet")),
            (raw, dict(settings, collector="application-console-v3")),
            (raw, {k: v for k, v in settings.items() if k != "inputs_sha256"}),
        ):
            with self.subTest(plan=plan):
                self.assertEqual(_guest_outcome(data, canonical_json(plan), run_id=_RUN), ("invalid-console", None))
                with self.assertRaises(ValueError):
                    _project(_RUN, journal(data, run_id=_RUN, **plan))

    def test_verified_readback_preserves_blackout_observations(self):
        expected = parse_world_trace(world_console("blackout", files=_FILES), "blackout")
        for wire in (_WIRE, _MAXIMUM, b"CHI1\x01\x00\0", b"CHI1\x00\x01LC_ALL=C\0"):
            with self.subTest(length=len(wire)):
                trace = parse_input_trace(_console(wire), _RUN, sha256(wire).hexdigest())
                self.assertIsInstance(trace, ApplicationTrace)
                self.assertEqual(trace, expected)

    def test_identity_must_be_canonical_and_match_the_observed_run_and_inputs(self):
        with self.assertRaises(ConfigurationError):
            parse_input_trace(_console(), "f" * 32, _DIGEST)
        for run in (_RUN.upper(), _RUN[:-1], _RUN + "0", "g" * 32, ""):
            with self.subTest(run=run), self.assertRaises(ConfigurationError):
                parse_input_trace(_console(run=run), run, _DIGEST)
        hex_digest = sha256(_WIRE.hex().encode()).hexdigest()
        for digest in ("0" * 64, _DIGEST.upper(), _DIGEST[:-1], _DIGEST + "0", hex_digest):
            with self.subTest(digest=digest), self.assertRaises(ConfigurationError):
                parse_input_trace(_console(), _RUN, digest)
        with self.assertRaises(ConfigurationError):
            parse_input_trace(_console(_WIRE.replace(b"z", b"x")), _RUN, _DIGEST)

    def test_matching_digest_cannot_authorize_invalid_or_noncanonical_input_bytes(self):
        for wire in (
            b"", b"CHI1", b"CHI1\x00\x00", _WIRE.replace(b"CHI1", b"CHI2"),
            _WIRE[:-1], _WIRE + b"\0", _WIRE + b"extra", _WIRE.replace(b"\x03\x03", b"\x02\x03"),
            _WIRE.replace(b"\x03\x03", b"\x03\x04"), _WIRE.replace(b"z", b"\x1f"),
            _WIRE.replace(b"z", b"\xff"), b"CHI1\x09\x00" + b"\0" * 9,
            b"CHI1\x01\x00" + b"a" * 129 + b"\0", _MAXIMUM[:-1] + b"y\0",
            b"CHI1\x00\x02TZ=UTC0\0LC_ALL=C\0", b"CHI1\x00\x02TZ=UTC0\0TZ=UTC0\0",
            b"CHI1\x00\x01TZ\0", b"CHI1\x00\x01TZ=UTC\0", b"CHI1\x00\x01LANG=C\0",
        ):
            with self.subTest(wire=wire[:32], length=len(wire)), self.assertRaises(ConfigurationError):
                parse_input_trace(_console(wire), _RUN, sha256(wire).hexdigest())

    def test_hex_and_console_framing_cannot_fall_back_to_another_protocol(self):
        raw = _console()
        encoded = _WIRE.hex().encode("ascii")
        for token in (b"", encoded.upper(), encoded[:-1], b"zz" + encoded[2:], encoded[:2] + b" " + encoded[2:]):
            with self.subTest(token=token), self.assertRaises(ConfigurationError):
                parse_input_trace(raw.replace(encoded, token), _RUN, _DIGEST)
        for malformed in (
            b"", bytearray(raw), raw[:-1], raw + b"\n", raw + raw, world_console("blackout"),
            raw.replace(b"READY 6", b"READY 3"), raw.replace(b"END 6", b"END 3"),
            raw.replace(b"6 blackout", b"6 ghost-internet"), raw.replace(b"blackout ", b"blackout  "),
            raw.replace(b"CHAMELEON NETWORK disabled\n", b""), raw.replace(b"disabled", b"enabled"),
            raw.replace(b"disabled", b"disabled\nDNS 14 fixture.test 0"), raw.replace(b"START 52", b"START 1"),
            raw.replace(b"EXIT 20", b"EXIT 11"), raw.replace(b"RESULT exit 0", b"RESULT exit 256"),
        ):
            with self.subTest(raw=malformed), self.assertRaises(ConfigurationError):
                parse_input_trace(malformed, _RUN, _DIGEST)
        with self.assertRaises(ConfigurationError):
            parse_world_trace(raw, "blackout")
