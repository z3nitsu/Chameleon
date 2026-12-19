# SPDX-License-Identifier: GPL-3.0-or-later

import unittest

from chameleon.application_guest import parse_console
from chameleon.config import ConfigurationError


def console(*files: bytes, start=b"2 10", finish=b"20 0 0 complete", result=b"exit 0 -") -> bytes:
    records = (
        b"READY 2", b"START " + start, *(b"FILE " + event for event in files),
        b"EXIT " + finish, b"RESULT " + result, b"END 2",
    )
    return b"".join(b"CHAMELEON " + record + b"\n" for record in records)


class ApplicationConsoleV2Tests(unittest.TestCase):
    def test_traced_plan_refuses_result_only_protocol(self):
        raw = b"CHAMELEON READY 1\nCHAMELEON RESULT exit 0 -\nCHAMELEON END 1\n"
        with self.assertRaises(ConfigurationError):
            parse_console(raw, require_trace=True)

    def test_preserves_legacy_result_with_or_without_file_events(self):
        legacy = b"CHAMELEON READY 1\r\nCHAMELEON RESULT exit 0 -\r\nCHAMELEON END 1\r\n"
        expected = {"kind": "exit", "code": 0, "output_hex": ""}
        self.assertEqual(parse_console(legacy), expected)
        self.assertEqual(parse_console(console()), expected)
        name = b".aZ_0-".hex().encode()
        self.assertEqual(parse_console(console(
            b"create 10 " + name, b"modify 10 " + name, b"delete 20 " + name,
        )), expected)

    def test_accepts_maximum_event_count_name_and_output(self):
        event = b"modify 15 " + b"61" * 64
        payload = b"ff" * 4096
        raw = console(*([event] * 16), result=b"exit 255 " + payload)
        self.assertEqual(parse_console(raw), {"kind": "exit", "code": 255, "output_hex": payload.decode()})
        with self.assertRaises(ConfigurationError):
            parse_console(console(*([event] * 17)))

    def test_partial_collection_and_result_ranges(self):
        for kind, code in (("exit", 0), ("signal", 64), ("timeout", 0), ("error", 4095)):
            result = f"{kind} {code} 00".encode()
            expected = {"kind": kind, "code": code, "output_hex": "00"}
            with self.subTest(kind=kind):
                self.assertEqual(parse_console(console(finish=b"20 1 2 partial", result=result)), expected)
                if kind in ("timeout", "error"):
                    with self.assertRaises(ConfigurationError):
                        parse_console(console(result=result))
                else:
                    self.assertEqual(parse_console(console(result=result)), expected)

    def test_rejects_invalid_results_even_with_partial_collection(self):
        for result in (
            b"exit 256 -", b"signal 0 -", b"signal 65 -", b"timeout 1 -", b"error 0 -", b"error 4096 -",
            b"exit 00 -", b"exit 0 FF", b"exit 0 a", b"exit 0 ", b"exit 0 " + b"00" * 4097,
        ):
            with self.subTest(result=result[:20]), self.assertRaises(ConfigurationError):
                parse_console(console(finish=b"20 0 0 partial", result=result))

    def test_rejects_invalid_file_names_and_actions(self):
        for name in (b".", b"..", b"a/b", b"a\\b", b"a b", b"a\0", b"\xff", b"a" * 65):
            with self.subTest(name=name), self.assertRaises(ConfigurationError):
                parse_console(console(b"create 12 " + name.hex().encode()))
        for event in (b"create 12 ", b"create 12 6", b"create 12 6A", b"create 12 zz", b"rename 12 61"):
            with self.subTest(event=event), self.assertRaises(ConfigurationError):
                parse_console(console(event))

    def test_rejects_out_of_order_observations(self):
        for raw in (
            console(finish=b"9 0 0 complete"), console(b"create 9 61"), console(b"delete 21 61"),
            console(b"create 15 61", b"modify 14 61"),
        ):
            with self.subTest(raw=raw), self.assertRaises(ConfigurationError):
                parse_console(raw)

    def test_requires_canonical_bounded_numbers(self):
        raw = console(b"create 12 61", finish=b"20 30 40 complete")
        for value in (b"2", b"10", b"12", b"20", b"30", b"40"):
            delimiter = b"\n" if value == b"10" else b" "
            for invalid in (b"0" + value, b"+" + value, b"-1", b"9223372036854775807", b"9" * 5000):
                with self.subTest(value=value, invalid=invalid[:20]), self.assertRaises(ConfigurationError):
                    parse_console(raw.replace(b" " + value + delimiter, b" " + invalid + delimiter))
        for pid in (b"0", b"1", b"4194305"):
            with self.subTest(pid=pid), self.assertRaises(ConfigurationError):
                parse_console(console(start=pid + b" 10"))
        boundary = console(start=b"4194304 0", finish=b"9223372036854775806 0 0 complete")
        self.assertEqual(parse_console(boundary), {"kind": "exit", "code": 0, "output_hex": ""})

    def test_requires_exact_lf_framing_and_record_order(self):
        raw = console()
        ready, start, finish, result, end = raw.splitlines(keepends=True)
        for invalid in (
            raw[:-1], raw + b"\n", b"\n" + raw, raw + raw, raw.replace(b"\n", b"\r\n"),
            raw.replace(b"\n", b"\r\n", 1), raw.replace(b"END 2", b"END 1"),
            raw.replace(b"READY 2", b"READY 1"), raw.replace(b"complete", b"unknown"),
            raw.replace(b"START ", b"START  "), ready + start + result + finish + end,
            ready + start + finish + b"CHAMELEON FILE delete 20 61\n" + result + end,
        ):
            with self.subTest(raw=invalid), self.assertRaises(ConfigurationError):
                parse_console(invalid)
        for line in (ready, start, finish, result, end):
            for count in (0, 2):
                with self.subTest(line=line, count=count), self.assertRaises(ConfigurationError):
                    parse_console(raw.replace(line, line * count))
