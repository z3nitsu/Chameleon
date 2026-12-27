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
