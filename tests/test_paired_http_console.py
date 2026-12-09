# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the bounded HTTP console codec with synthetic byte transcripts."""

from base64 import b64encode
from dataclasses import replace
from hashlib import sha256
import unittest

from chameleon.evidence_manifest import canonical_json
from chameleon.paired_http_console import (
    MAX_PAIRED_HTTP_BYTES, MAX_PAIRED_HTTP_CONSOLE_BYTES, MAX_PAIRED_HTTP_RECORDS, MAX_PAIRED_HTTP_ROW_BYTES,
    PAIRED_HTTP_CONSOLE_PREFIX, HttpConsoleRow, HttpConsoleSource, PairedHttpConsoleError,
    decode_http_console_capture, encode_http_console_limit, encode_http_console_row, encode_http_console_source,
    require_http_console_source,
)
from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_paired_console import find_paired_simulator_readiness
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.worlds import validate_world
from test_simulator_boot import BOTH, DNS_PIN, GHOST
from test_simulator_paired_console import BOOT, PEER, link_frame, ready_frame


DIAGNOSTICS = b"Guest boot diagnostics\r\n"
ROW = b'{"msec":"1735689600.123","method":"GET","target":"/fixture","status":"200"}\n'
SECOND_ROW = b' {"status":"503", "target":"/fixture"}\r\n'


def marker(kind: str, **fields: object) -> bytes:
    return PAIRED_HTTP_CONSOLE_PREFIX + canonical_json({"version": 1, "kind": kind} | fields) + b"\n"


def row_marker(raw: bytes = ROW, **fields: object) -> bytes:
    values = {"offset": 0, "raw_base64": b64encode(raw).decode("ascii"), "raw_sha256": sha256(raw).hexdigest()}
    return marker("row", **(values | fields))


class PairedHttpConsoleTests(unittest.TestCase):
    def setUp(self):
        self.source_frame = encode_http_console_source(BOOT)
        self.before = DIAGNOSTICS + link_frame()
        self.startup = self.before + self.source_frame + ready_frame()

    def decode(self, suffix: bytes = b""):
        return decode_http_console_capture(self.startup, self.startup + suffix, boot=BOOT)

    def test_source_binds_exact_enrollment_and_precedes_real_readiness_boundary(self):
        self.assertEqual(self.source_frame, marker("source", boot_enrollment_sha256=BOOT.sha256))
        source = require_http_console_source(self.startup, boot=BOOT)
        self.assertEqual(source, HttpConsoleSource(BOOT.sha256, len(self.before), len(self.source_frame)))
        ready = find_paired_simulator_readiness(self.startup, boot=BOOT, peer=PEER)
        self.assertIsNotNone(ready)
        self.assertLessEqual(source.offset + source.length, ready.service.offset)
        self.assertEqual(self.decode().raw_log, b"")
        self.assertEqual(self.decode().rows, ())

    def test_exact_raw_log_and_console_ranges_preserve_outer_and_inner_line_endings(self):
        source_line = self.source_frame[:-1] + b"\r\n"
        startup = self.before + source_line + ready_frame()
        first = encode_http_console_row(ROW, offset=0)
        second = encode_http_console_row(SECOND_ROW, offset=len(ROW))[:-1] + b"\r\n"
        middle = b"Ordinary guest messages\n"
        captured = startup + first + middle + second + b"Another guest message\n"
        observed = decode_http_console_capture(startup, captured, boot=BOOT)
        self.assertEqual(observed.source, HttpConsoleSource(BOOT.sha256, len(self.before), len(source_line)))
        self.assertEqual(observed.raw_log, ROW + SECOND_ROW)
        self.assertEqual(observed.rows, (
            HttpConsoleRow(len(startup), len(first), 0, len(ROW), sha256(ROW).hexdigest()),
            HttpConsoleRow(len(startup + first + middle), len(second), len(ROW), len(SECOND_ROW), sha256(SECOND_ROW).hexdigest()),
        ))
        for record, wire, raw in zip(observed.rows, (first, second), (ROW, SECOND_ROW), strict=True):
            self.assertEqual(captured[record.console_offset:record.console_offset + record.console_length], wire)
            self.assertEqual(observed.raw_log[record.raw_offset:record.raw_offset + record.raw_length], raw)
        self.assertFalse(observed.limited)
        self.assertFalse(observed.truncated_tail)

    def test_missing_duplicate_foreign_and_pre_boundary_log_markers_refuse_admission(self):
        different = enroll_simulator_boot(GHOST, replace(BOTH, http_sha256="c" * 64))
        for startup in (
            self.before + ready_frame(), self.startup + self.source_frame, self.startup + row_marker(),
            self.startup + encode_http_console_limit(offset=0), self.startup + PAIRED_HTTP_CONSOLE_PREFIX,
            self.before + encode_http_console_source(different) + ready_frame(), self.source_frame[:-1],
        ):
            with self.subTest(startup=startup[:64]), self.assertRaises(PairedHttpConsoleError):
                require_http_console_source(startup, boot=BOOT)
        settings = GHOST.settings()
        settings["name"] = "custom"
        settings["network"]["http"] = {"enabled": False}
        disabled = enroll_simulator_boot(validate_world(settings), SimulatorProviderPins(dns_sha256=DNS_PIN))
        with self.assertRaisesRegex(PairedHttpConsoleError, "enrolled simulator HTTP provider"):
            encode_http_console_source(disabled)

    def test_rejects_changed_or_oversized_console_and_late_source(self):
        for captured in (
            b"x" + self.startup[1:], self.startup[:-1], self.startup + b"x" * MAX_PAIRED_HTTP_CONSOLE_BYTES,
        ):
            with self.subTest(extent=len(captured)), self.assertRaisesRegex(PairedHttpConsoleError, "preserve its exact startup prefix"):
                decode_http_console_capture(self.startup, captured, boot=BOOT)
        for suffix in (self.source_frame, row_marker() + self.source_frame):
            with self.subTest(suffix=suffix[:32]), self.assertRaisesRegex(PairedHttpConsoleError, "late or repeated source"):
                self.decode(suffix)

    def test_truncated_final_marker_keeps_prior_positives_and_unrelated_tail_is_ignored(self):
        first = encode_http_console_row(ROW, offset=0)
        second = encode_http_console_row(SECOND_ROW, offset=len(ROW))
        for truncated in (second[:len(PAIRED_HTTP_CONSOLE_PREFIX) - 4], second[:-16], second[:-1], second[:-1] + b"\r"):
            with self.subTest(truncated=truncated[:45]):
                result = self.decode(first + truncated)
                self.assertEqual(result.raw_log, ROW)
                self.assertEqual(len(result.rows), 1)
                self.assertTrue(result.truncated_tail)
                self.assertFalse(result.limited)
        self.assertFalse(self.decode(first + b"Console message without LF").truncated_tail)

    def test_startup_end_in_unrelated_line_cannot_manufacture_a_frame_boundary(self):
        startup = self.startup + b"Unrelated partial line "
        hidden = encode_http_console_row(b"ignored\n", offset=0)
        real = encode_http_console_row(ROW, offset=0)
        captured = startup + hidden + real
        observed = decode_http_console_capture(startup, captured, boot=BOOT)
        self.assertEqual(observed.raw_log, ROW)
        self.assertEqual(observed.rows[0].console_offset, len(startup + hidden))

    def test_http_log_frame_cannot_complete_after_starting_inside_admitted_prefix(self):
        startup = self.startup + b"C"
        require_http_console_source(startup, boot=BOOT)
        for marker in (encode_http_console_row(ROW, offset=0), encode_http_console_limit(offset=0)):
            with self.subTest(marker=marker), self.assertRaisesRegex(PairedHttpConsoleError, "inside the admitted startup prefix"):
                decode_http_console_capture(startup, startup + marker[1:], boot=BOOT)
        completed_noise = startup + b"onsole diagnostics\n"
        later_row = encode_http_console_row(ROW, offset=0)
        observed = decode_http_console_capture(startup, completed_noise + later_row, boot=BOOT)
        self.assertEqual(observed.raw_log, ROW)
        self.assertEqual(observed.rows[0].console_offset, len(completed_noise))

    def test_rejects_malformed_complete_frames_and_noncanonical_json(self):
        for invalid in (
            PAIRED_HTTP_CONSOLE_PREFIX[:-1] + b"\n", PAIRED_HTTP_CONSOLE_PREFIX + b"not JSON\n",
            PAIRED_HTTP_CONSOLE_PREFIX.replace(b"_V1", b"_V2") + b"{}\n", marker("unknown", offset=0),
            row_marker(extra="unknown"), row_marker(version=True), row_marker().replace(b'"offset":0', b'"offset":0,"offset":0'),
            row_marker().replace(b'"kind":', b'"kind" :'), row_marker()[:-1] + b"\r\r\n",
            PAIRED_HTTP_CONSOLE_PREFIX + b"x" * 4096 + b"\n",
        ):
            with self.subTest(invalid=invalid[:62]), self.assertRaises(PairedHttpConsoleError):
                self.decode(row_marker() + invalid)

    def test_rejects_forged_offsets_noncanonical_base64_hashes_and_nested_rows(self):
        for invalid in (
            row_marker(offset=True), row_marker(offset=1), row_marker(offset=-1), row_marker(raw_sha256="a" * 64),
            row_marker(b"a\n", raw_base64="YQp="), row_marker(raw_base64="###"),
            row_marker(b"a\nb\n"), row_marker(b"unterminated"), row_marker(b"x" * MAX_PAIRED_HTTP_ROW_BYTES + b"\n"),
        ):
            with self.subTest(invalid=invalid[:70]), self.assertRaises(PairedHttpConsoleError):
                self.decode(invalid)
        with self.assertRaisesRegex(PairedHttpConsoleError, "contiguous from zero"):
            self.decode(row_marker() + row_marker())
        with self.assertRaisesRegex(PairedHttpConsoleError, "digest differs"):
            self.decode(row_marker(raw_sha256=sha256(ROW).hexdigest().upper()))

    def test_capacity_marker_is_terminal_and_independent_of_raw_extent_boundaries(self):
        row = b"x" * (MAX_PAIRED_HTTP_ROW_BYTES - 1) + b"\n"
        offsets = range(0, MAX_PAIRED_HTTP_BYTES, MAX_PAIRED_HTTP_ROW_BYTES)
        at_byte_limit = b"".join(encode_http_console_row(row, offset=offset) for offset in offsets)
        self.assertEqual(len(self.decode(at_byte_limit).raw_log), MAX_PAIRED_HTTP_BYTES)
        self.assertFalse(self.decode(at_byte_limit).limited)
        capacity = encode_http_console_limit(offset=MAX_PAIRED_HTTP_BYTES)
        self.assertTrue(self.decode(at_byte_limit + capacity).limited)
        self.assertTrue(self.decode(encode_http_console_limit(offset=0)).limited)
        with self.assertRaisesRegex(PairedHttpConsoleError, "bounded, original"):
            self.decode(at_byte_limit + row_marker(b"\n", offset=MAX_PAIRED_HTTP_BYTES))
        for extra in (capacity, row_marker(), PAIRED_HTTP_CONSOLE_PREFIX):
            with self.subTest(extra=extra), self.assertRaisesRegex(PairedHttpConsoleError, "follows the terminal"):
                self.decode(at_byte_limit + capacity + extra)

    def test_exact_record_count_and_row_encoding_bounds(self):
        at_record_limit = b"".join(encode_http_console_row(b"\n", offset=offset) for offset in range(MAX_PAIRED_HTTP_RECORDS))
        observed = self.decode(at_record_limit)
        self.assertEqual(len(observed.rows), MAX_PAIRED_HTTP_RECORDS)
        self.assertFalse(observed.limited)
        with self.assertRaisesRegex(PairedHttpConsoleError, "exceeds its raw row count"):
            self.decode(at_record_limit + encode_http_console_row(b"\n", offset=MAX_PAIRED_HTTP_RECORDS))
        self.assertTrue(self.decode(at_record_limit + encode_http_console_limit(offset=MAX_PAIRED_HTTP_RECORDS)).limited)
        for raw, offset in ((b"", 0), (b"b\nc\n", 0), (b"\n", True), (b"\n", MAX_PAIRED_HTTP_BYTES)):
            with self.subTest(raw=raw, offset=offset), self.assertRaises(PairedHttpConsoleError):
                encode_http_console_row(raw, offset=offset)
        with self.assertRaises(PairedHttpConsoleError):
            encode_http_console_limit(offset=MAX_PAIRED_HTTP_BYTES + 1)


if __name__ == "__main__":
    unittest.main()
