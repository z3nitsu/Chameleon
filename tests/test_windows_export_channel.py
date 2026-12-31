# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise archive delivery with synthetic exports and an in-memory byte sink."""

from contextlib import contextmanager
from functools import partial
from hashlib import sha256
from struct import pack
import unittest
from unittest.mock import Mock, patch

from chameleon import windows_guest_prelaunch as guest
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.windows_export_channel import FrameBoundary, MAX_ARCHIVE_BYTES, MAX_CONFIG_BYTES
import test_windows_guest_capture as capture
import test_windows_guest_export as prelaunch
import test_windows_trial_export as trial


@contextmanager
def prepared(*, after=False):
    fixture = trial.WindowsTrialExportTests() if after else prelaunch.GuestExportTests()
    try:
        fixture.setUp()
        # The trial fixture first obtains a comparison receipt without any sink.
        args = fixture.command(values=after)
        case = fixture.case if after else fixture
        archive = fixture.archive if after else prelaunch._ARCHIVE
        yield case, args, fixture.path, archive
    finally:
        fixture.doCleanups()


def deliver(case, args, sink, expected=0):
    compare = partial(guest.compare_guest_prelaunch, export_sink=sink)
    with patch.object(guest, "compare_guest_prelaunch", compare):
        return case.invoke(args, expected)


class FrameBoundaryTests(unittest.TestCase):
    def test_every_cut_in_header_binary_archive_receipt_and_binary_trailer(self):
        raw = pack(">8sI", b"CHMEVT1\n", 256) + bytes(range(256)) + b'{"note":"\\n"}\n' + bytes(range(32))
        for index in range(1, len(raw)):
            with self.subTest(index=index):
                boundary = FrameBoundary()
                self.assertFalse(boundary.feed(raw[:index]))
                self.assertTrue(boundary.feed(raw[index:]))
                with self.assertRaises(EvidenceError):
                    boundary.feed(b"x")
        boundary = FrameBoundary()
        for byte in raw[:-1]:
            self.assertFalse(boundary.feed(bytes([byte])))
        self.assertTrue(boundary.feed(raw[-1:]))

    def test_lengths_include_the_lf_and_reject_any_overrun(self):
        header = pack(">8sI", b"CHMEVT1\n", 1)
        limit = header + b"\n" + b"0" * (MAX_CONFIG_BYTES - 1)
        boundary = FrameBoundary()
        self.assertFalse(boundary.feed(limit))
        self.assertTrue(boundary.feed(b"\n" * 33))
        for raw in (
            b"", b"X" + header[1:], header + b"0{}\n" + bytes(33),
            pack(">8sI", b"CHMEVT1\n", 0), pack(">8sI", b"CHMEVT1\n", MAX_ARCHIVE_BYTES + 1),
            limit + b"0\n", limit + b"00",
        ):
            with self.assertRaises(EvidenceError):
                FrameBoundary().feed(raw)


class WindowsExportChannelTests(unittest.TestCase):
    def test_one_exact_frame_per_export_including_short_writes(self):
        # Include binary delimiters and cross the archive reader's chunk boundary.
        self.enterContext(patch.object(prelaunch, "_ARCHIVE", bytes(range(256)) * 257))
        for after in (False, True):
            with self.subTest(after=after), prepared(after=after) as (case, args, path, archive):
                received = bytearray()

                def accept(data):
                    self.assertIs(type(data), bytes)
                    self.assertTrue(data)
                    chunk = data[:7] if after else data
                    received.extend(chunk)
                    return len(chunk)

                result = deliver(case, args, accept)
                body = pack(">8sI", b"CHMEVT1\n", len(archive)) + archive + canonical_json(result) + b"\n"
                self.assertEqual(received, body + sha256(body).digest())
                self.assertEqual(path.read_bytes(), archive)
                self.assertIs(result["execution_allowed"], False)

    def test_invalid_counts_fail_without_retrying_or_discarding_the_archive(self):
        for count in (0, -1, True, False, "oversized"):
            with self.subTest(count=count), prepared() as (case, args, path, archive):
                def refuse(data):
                    self.assertEqual(sink.call_count, 1)
                    return len(data) + 1 if count == "oversized" else count

                sink = Mock(side_effect=refuse)
                deliver(case, args, sink, 1)
                sink.assert_called_once()
                self.assertEqual(path.read_bytes(), archive)

    def test_error_after_a_partial_write_keeps_the_original_trial_archive(self):
        with prepared(after=True) as (case, args, path, archive):
            sink = Mock(side_effect=[1, OSError("private-sink failure")])
            deliver(case, args, sink, 1)
            self.assertEqual(sink.call_count, 2)
            self.assertEqual(path.read_bytes(), archive)

    def test_late_collector_failure_never_completes_the_frame(self):
        with prepared() as (case, args, path, archive):
            received = bytearray()

            @contextmanager
            def lost():
                yield case.instance
                raise EvidenceError("Collector exited")

            def accept(data):
                received.extend(data)
                return len(data)

            case.hold.return_value = lost()
            deliver(case, args, accept, 1)
            self.assertEqual(path.read_bytes(), archive)
            self.assertTrue(received.startswith(pack(">8sI", b"CHMEVT1\n", len(archive)) + archive))
            self.assertTrue(received.endswith(b"\n"))
            self.assertNotEqual(received[-32:], sha256(received[:-32]).digest())

    def test_existing_prelaunch_and_capture_comparisons_refuse_a_sink(self):
        for after in (False, True):
            with self.subTest(after=after):
                case = capture.GuestCaptureTests()
                try:
                    case.setUp()
                    args = case.prepare() if after else case.arguments() + ["--running-collector", "Sysmon", case.exe]
                    case.invoke(args)
                    case.live.reset_mock()
                    sink = Mock()
                    deliver(case, args, sink, 1)
                    sink.assert_not_called()
                    case.live.assert_not_called()
                finally:
                    case.doCleanups()
