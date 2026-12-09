# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic trace records for the reviewed network filesystem fixture."""

import unittest

from chameleon.events import MAX_COUNTER, EventType
from chameleon.network_smoke_trace import COLLECTOR_ID, COLLECTOR_VERSION, FILES_COLLECTOR_VERSION, normalize_network_smoke_trace
from chameleon.smoke_trace import TraceStatus
from test_network_smoke_trace import PID, launch
from test_smoke_trace import ARTIFACT, RUN_ID, issue_codes, row


SCRIPT = "/fixture/network_smoke_files.py"
ACTIVITY = "/tmp/chameleon-network-a1b2c3d4/activity.txt"
OTHER = "/tmp/chameleon-network-b4c5d6e7/activity.txt"
FLAGS = "O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC"
CREATE = EventType.FILE_CREATE
MODIFY = EventType.FILE_MODIFY
DELETE = EventType.FILE_DELETE
START = EventType.PROCESS_START
EXIT = EventType.PROCESS_EXIT


def _open(path=ACTIVITY, *, flags=FLAGS, mode="0600", result=None):
    return row(PID, f'openat(AT_FDCWD, "{path}", {flags}, {mode}) = {result or f"3<{path}>"}')


def _write(path=ACTIVITY, *, pid=PID, descriptor=3, payload=r"chameleon network fixture\n", count=26, result=26):
    return row(pid, f'write({descriptor}<{path}>, "{payload}", {count}) = {result}')


def _close(path=ACTIVITY, *, descriptor=3, result=0):
    return row(PID, f"close({descriptor}<{path}>) = {result}")


def _unlink(path=ACTIVITY, *, result=0):
    return row(PID, f'unlink("{path}") = {result}')


def _end():
    return row(PID, "+++ exited with 0 +++")


def _decode(raw, *, start=1, filesystem=True):
    return normalize_network_smoke_trace(
        raw, experiment_id=RUN_ID, artifact_id=ARTIFACT, source_sequence_start=start, filesystem=filesystem,
    )


class NetworkSmokeFilesTraceTests(unittest.TestCase):
    def test_original_process_and_file_observations_have_exact_locators(self):
        started = launch(script=SCRIPT)
        create, write, close, unlink, terminal = _open(), _write(), _close(), _unlink(), _end()
        stdout = row(PID, 'write(1<pipe:[55]>, "fixture\\n", 8) = 8')
        raw = started + create + write + close + unlink + stdout + terminal
        report = _decode(raw, start=9)
        self.assertIs(report.status, TraceStatus.OBSERVED)
        self.assertEqual(report.issues, ())
        self.assertEqual((report.root_pid, report.root_exit_code, report.root_signal), (PID, 0, None))
        records = zip((START, CREATE, MODIFY, DELETE, EXIT), (started, create, write, unlink, terminal), strict=True)
        for sequence, (event, (kind, line)) in enumerate(zip(report.events, records, strict=True), 9):
            self.assertIs(event.event_type, kind)
            self.assertEqual((event.collector.id, event.collector.version), (COLLECTOR_ID, FILES_COLLECTOR_VERSION))
            self.assertEqual((event.event_id, event.source_sequence), (f"network-strace-{sequence}", sequence))
            self.assertEqual((event.raw_ref.offset, event.raw_ref.length), (raw.index(line), len(line)))
            self.assertEqual(raw[event.raw_ref.offset:event.raw_ref.offset + event.raw_ref.length], line)
            if kind in (CREATE, MODIFY, DELETE):
                self.assertEqual(event.to_dict()["payload"], {"pid": PID, "path": ACTIVITY})

    def test_short_writes_keep_only_actual_successful_calls_before_close(self):
        short = _write(result=10)
        rest = _write(payload=r"network fixture\n", count=16, result=16)
        raw = launch(script=SCRIPT) + _open() + short + rest + _close() + _unlink() + _end()
        report = _decode(raw)
        self.assertIs(report.status, TraceStatus.OBSERVED)
        self.assertEqual([event.event_type for event in report.events], [START, CREATE, MODIFY, MODIFY, DELETE, EXIT])
        for event, original in zip(report.events[2:4], (short, rest), strict=True):
            ref = event.raw_ref
            self.assertEqual(raw[ref.offset:ref.offset + ref.length], original)

    def test_v2_requires_the_distinct_reviewed_launch_and_v1_stays_process_only(self):
        old = launch() + _open() + _write() + _unlink() + _end()
        legacy = _decode(old, filesystem=False)
        self.assertEqual([event.event_type for event in legacy.events], [START, EXIT])
        self.assertTrue(all(event.collector.version == COLLECTOR_VERSION for event in legacy.events))
        for raw, filesystem in (
            (old, True), (launch(script=SCRIPT) + _end(), False),
            (launch(script=SCRIPT, arguments=', "activity.txt"') + _end(), True),
            (launch(script="/fixture/other.py") + _end(), True),
        ):
            with self.subTest(filesystem=filesystem, raw=raw):
                self.assertIs(_decode(raw, filesystem=filesystem).status, TraceStatus.UNAVAILABLE)
        with self.assertRaises(ValueError):
            _decode(old, filesystem=1)

    def test_wrong_or_failed_create_never_confers_file_attribution(self):
        for opening in (
            _open(path=ACTIVITY + ".bak"), _open(path=ACTIVITY.replace("a1b2c3d4", "A1b2c3d4")),
            _open(flags=FLAGS.replace("|O_NOFOLLOW", "")), _open(flags=FLAGS + "|O_NOFOLLOW"), _open(mode="0644"),
            _open(result=f"3<{OTHER}>"), _open(result="3"), _open(result=f"2147483648<{ACTIVITY}>"),
            _open(result="-1 EEXIST (File exists)"), _write(), _unlink(),
        ):
            with self.subTest(opening=opening):
                report = _decode(launch(script=SCRIPT) + opening + _write() + _close() + _unlink() + _end())
                self.assertEqual([event.event_type for event in report.events], [START, EXIT])
                self.assertIs(report.status, TraceStatus.LIMITED)

    def test_wrong_descriptor_payload_and_failed_or_incomplete_writes_do_not_claim_modify_or_delete(self):
        for operation in (
            _write(descriptor=6), _write(path=OTHER), _write(payload="different bytes"), _write(count=25),
            _write(result=0), _write(result=27), _write(result="-1 EIO (Input/output error)"),
            row(PID, 'write(3, "chameleon network fixture\\n", 26) = 26'),
            row(PID, 'openat(AT_FDCWD, "/other", O_RDONLY) = 3</other>'),
        ):
            with self.subTest(operation=operation):
                report = _decode(launch(script=SCRIPT) + _open() + operation + _close() + _unlink() + _end())
                self.assertEqual([event.event_type for event in report.events], [START, CREATE, EXIT])
                self.assertIn("unattributed-activity-operation", issue_codes(report))
        truncated = row(PID, f'write(3<{ACTIVITY}>, "chameleon network fixture\\n", 26 <unfinished ...>')
        report = _decode(launch(script=SCRIPT) + _open() + truncated)
        self.assertEqual([event.event_type for event in report.events], [START, CREATE])
        self.assertIn("unfinished-call", issue_codes(report))

    def test_delete_requires_matching_success_after_full_write_and_close(self):
        for operations in (
            _unlink(), _close(descriptor=4) + _unlink(), _close(result="-1 EINTR (Interrupted system call)") + _unlink(),
            row(PID, "close(3) = 0") + _unlink(), _close() + _unlink(path=OTHER),
            _close() + _unlink(result="-1 ENOENT (No such file or directory)"),
        ):
            with self.subTest(operations=operations):
                report = _decode(launch(script=SCRIPT) + _open() + _write() + operations + _end())
                self.assertEqual([event.event_type for event in report.events], [START, CREATE, MODIFY, EXIT])
                self.assertIn("missing-expected-file-evidence", issue_codes(report))
        raw = launch(script=SCRIPT) + _open() + _write(result=10) + _close() + _unlink() + _end()
        self.assertEqual([event.event_type for event in _decode(raw).events], [START, CREATE, MODIFY, EXIT])

    def test_competing_files_foreign_tasks_and_reused_root_withhold_file_claims(self):
        for extra, ending, expected_issue in (
            (_open(path=OTHER), _end(), "ambiguous-activity-file"),
            (_write(pid=PID + 1), _end(), "unexpected-task"),
            (row(PID, "fork() = 102"), _end(), "unexpected-fork"),
            (launch(script="/fixture/other.py"), _end(), "ambiguous-pid-lifetime"),
            (b"", _end() + _write(), "ambiguous-pid-lifetime"),
        ):
            with self.subTest(extra=extra, ending=ending):
                report = _decode(launch(script=SCRIPT) + _open() + _write() + _close() + _unlink() + extra + ending)
                self.assertTrue(all(event.event_type in (START, EXIT) for event in report.events))
                self.assertIn(expected_issue, issue_codes(report))

    def test_wall_clock_regression_and_sequence_limit_do_not_fabricate_file_observations(self):
        earlier = _write().replace(b"1796742000.123456", b"1796742000.123455")
        raw = launch(script=SCRIPT) + _open() + earlier + _close() + _unlink() + _end()
        result = _decode(raw)
        self.assertEqual([event.event_type for event in result.events], [START, CREATE, EXIT])
        self.assertIn("activity-clock-order", issue_codes(result))
        raw = launch(script=SCRIPT) + _open() + _write() + _close() + _unlink() + _end()
        bounded = _decode(raw, start=MAX_COUNTER - 1)
        self.assertEqual([event.event_type for event in bounded.events], [START, EXIT])
        self.assertEqual([event.source_sequence for event in bounded.events], [MAX_COUNTER - 1, MAX_COUNTER])
        self.assertEqual(bounded.root_exit_code, 0)
        self.assertIn("trace-sequence-limit", issue_codes(bounded))
