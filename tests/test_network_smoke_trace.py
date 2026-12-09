# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic output from the pinned network fixture tracing profile."""

import unittest

from chameleon.events import MAX_COUNTER, EventType
from chameleon.network_smoke_trace import COLLECTOR_ID, COLLECTOR_VERSION, normalize_network_smoke_trace
from chameleon.smoke_capture import MAX_TRACE_BYTES
from chameleon.smoke_trace import SmokeTraceReport, TraceStatus
from test_smoke_trace import ARTIFACT, PYTHON, RUN_ID, issue_codes, row


PID = 101
SCRIPT = "/fixture/network_smoke.py"


def launch(pid=PID, *, executable=PYTHON, script=SCRIPT, mode='"-I", "-S", "-B", ', arguments="", result="0"):
    return row(pid, f'execve("{executable}", ["{executable}", {mode}"{script}"{arguments}], 0xabc /* 1 var */) = {result}')


def decode(raw: bytes, start: int = 1) -> SmokeTraceReport:
    return normalize_network_smoke_trace(raw, experiment_id=RUN_ID, artifact_id=ARTIFACT, source_sequence_start=start)


class NetworkSmokeTraceTests(unittest.TestCase):
    def test_only_the_reviewed_root_and_numeric_exit_become_events(self):
        start = launch()
        other = (
            row(PID, 'openat(AT_FDCWD, "/tmp/chameleon-blackout-a1b2c3d4/activity.txt", O_WRONLY|O_CREAT|O_EXCL, 0600) = 5')
            + row(PID, 'write(1<pipe:[55]>, "fixture\\n", 8) = 8')
            + row(PID, "exit_group(7) = ?")
        )
        end = row(PID, "+++ exited with 7 +++", "1796742000.865123")
        raw = start + other + end
        report = decode(raw, start=9)
        self.assertIs(report.status, TraceStatus.OBSERVED)
        self.assertEqual(report.issues, ())
        self.assertEqual((report.root_pid, report.root_exit_code, report.root_signal), (PID, 7, None))
        expected = ((EventType.PROCESS_START, {"pid": PID, "executable": PYTHON}, 0, start, ".123456+00:00"),
                    (EventType.PROCESS_EXIT, {"pid": PID, "exit_code": 7}, len(start + other), end, ".865123+00:00"))
        for sequence, (event, (kind, payload, offset, line, timestamp)) in enumerate(zip(report.events, expected, strict=True), 9):
            with self.subTest(kind=kind):
                self.assertIs(event.event_type, kind)
                self.assertEqual(event.to_dict()["payload"], payload)
                self.assertEqual((event.event_id, event.source_sequence), (f"network-strace-{sequence}", sequence))
                self.assertEqual((event.collector.id, event.collector.version), (COLLECTOR_ID, COLLECTOR_VERSION))
                self.assertEqual((event.collector.id, event.collector.version), ("network-smoke-strace", "1"))
                self.assertEqual(event.observed_at.clock_domain, "guest-strace")
                self.assertTrue(event.observed_at.timestamp.endswith(timestamp))
                ref = event.raw_ref
                self.assertEqual((ref.artifact_id, ref.offset, ref.length), (ARTIFACT, offset, len(line)))
                self.assertEqual(raw[ref.offset:ref.offset + ref.length], line)

    def test_delivery_and_exit_group_alone_are_nonterminal_but_a_raw_signal_exit_is_positive(self):
        prefix = launch() + row(PID, "--- SIGSEGV {si_signo=SIGSEGV} ---") + row(PID, "exit_group(0) = ?")
        pending = decode(prefix)
        self.assertIs(pending.status, TraceStatus.LIMITED)
        self.assertEqual([event.event_type for event in pending.events], [EventType.PROCESS_START])
        self.assertIn("missing-process-exit", issue_codes(pending))
        self.assertIsNone(pending.root_exit_code)
        self.assertIsNone(pending.root_signal)

        ending = row(PID, "+++ killed by SIGSEGV (core dumped) +++")
        raw = prefix + ending
        result = decode(raw)
        self.assertIs(result.status, TraceStatus.OBSERVED)
        self.assertEqual((result.root_exit_code, result.root_signal), (None, 11))
        self.assertEqual(result.events[-1].to_dict()["payload"], {"pid": PID, "signal": 11})
        span = result.events[-1].raw_ref
        self.assertEqual(raw[span.offset:span.offset + span.length], ending)

    def test_different_executable_script_flags_arguments_or_failed_exec_cannot_establish_root(self):
        for attempt in (
            launch(executable="/usr/bin/python3"), launch(script="/fixture/blackout_smoke.py"),
            launch(script="/other/network_smoke.py"), launch(mode='"-S", "-I", "-B", '),
            launch(mode='"-I", "-B", '), launch(arguments=', "--child"'), launch(result="-1 ENOENT (No such file)"),
        ):
            with self.subTest(attempt=attempt):
                report = decode(attempt + row(PID, "+++ exited with 0 +++"))
                self.assertIs(report.status, TraceStatus.UNAVAILABLE)
                self.assertEqual(report.events, ())
                self.assertEqual((report.root_pid, report.root_exit_code, report.root_signal), (None, None, None))
                self.assertIn("unsupported-fixture-exec", issue_codes(report))

    def test_more_than_one_reviewed_launch_cannot_establish_a_unique_root(self):
        for pid in (PID, PID + 1):
            with self.subTest(pid=pid):
                report = decode(launch() + launch(pid) + row(PID, "+++ exited with 0 +++"))
                self.assertIs(report.status, TraceStatus.UNAVAILABLE)
                self.assertEqual(report.events, ())
                self.assertIsNone(report.root_pid)
                self.assertIn("missing-or-ambiguous-fixture-root", issue_codes(report))

    def test_foreign_task_and_fork_mark_limited_without_emitting_child_or_file_events(self):
        fork = row(PID, 'clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD}, 88) = 102')
        foreign = row(PID + 1, "--- SIGSTOP {si_signo=SIGSTOP} ---")
        raw = launch() + fork + foreign + row(PID, "+++ exited with 0 +++")
        report = decode(raw)
        self.assertIs(report.status, TraceStatus.LIMITED)
        self.assertEqual(report.root_exit_code, 0)
        self.assertEqual([(event.event_type, event.to_dict()["payload"]["pid"]) for event in report.events],
                         [(EventType.PROCESS_START, PID), (EventType.PROCESS_EXIT, PID)])
        for code, original in (("unexpected-fork", fork), ("unexpected-task", foreign)):
            issue, = (item for item in report.issues if item.code == code)
            ref = issue.raw_ref
            self.assertEqual(raw[ref.offset:ref.offset + ref.length], original)

    def test_competing_exec_or_ambiguous_or_invalid_terminal_keeps_only_the_known_start(self):
        ok = row(PID, "+++ exited with 0 +++")
        for raw, issue in (
            (launch() + launch(script="/fixture/other.py") + ok, "unexpected-fixture-exec"),
            (launch() + ok + row(PID, "+++ killed by SIGTERM +++"), "ambiguous-pid-lifetime"),
            (launch() + ok + row(PID, 'write(1, "after exit", 10) = 10'), "ambiguous-pid-lifetime"),
            (ok + launch(), "ambiguous-pid-lifetime"),
            (launch() + row(PID, "+++ exited with 256 +++"), "unsupported-trace-record"),
            (launch() + row(PID, "+++ exited with 001 +++"), "invalid-process-exit"),
            (launch() + row(PID, "+++ killed by SIGUNKNOWN +++"), "unsupported-exit-signal"),
        ):
            with self.subTest(issue=issue, raw=raw):
                report = decode(raw)
                self.assertIs(report.status, TraceStatus.LIMITED)
                self.assertIn(issue, issue_codes(report))
                self.assertEqual([event.event_type for event in report.events], [EventType.PROCESS_START])
                self.assertEqual((report.root_exit_code, report.root_signal), (None, None))

    def test_truncated_bounded_and_empty_streams_have_distinct_trace_health(self):
        self.assertEqual(decode(b"").status, TraceStatus.UNAVAILABLE)
        self.assertIn("missing-trace", issue_codes(decode(b"")))
        started = launch()
        for raw, issue in (
            (started + b"101 1796742000.123456 +++ exited with 0 +++", "truncated-trace-line"),
            (started + b"x" * MAX_TRACE_BYTES, "trace-byte-limit"),
        ):
            with self.subTest(issue=issue):
                report = decode(raw)
                self.assertIs(report.status, TraceStatus.LIMITED)
                self.assertIn(issue, issue_codes(report))
                self.assertEqual([event.event_type for event in report.events], [EventType.PROCESS_START])
                self.assertIsNone(report.root_exit_code)

    def test_sequence_limit_is_explicit_and_identifiers_are_validated(self):
        raw = launch() + row(PID, "+++ exited with 0 +++")
        report = decode(raw, start=MAX_COUNTER)
        self.assertIs(report.status, TraceStatus.LIMITED)
        self.assertIn("trace-sequence-limit", issue_codes(report))
        self.assertEqual([event.source_sequence for event in report.events], [MAX_COUNTER])
        for options in ({"source_sequence_start": True}, {"source_sequence_start": MAX_COUNTER + 1},
                        {"experiment_id": "bad"}, {"artifact_id": "../trace"}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                normalize_network_smoke_trace(raw, **({"experiment_id": RUN_ID, "artifact_id": ARTIFACT} | options))
