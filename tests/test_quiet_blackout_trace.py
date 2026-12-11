# SPDX-License-Identifier: GPL-3.0-or-later
"""Review quiet strace records without launching a process or guest."""

import unittest

from chameleon.blackout_profile import QUIET_RECEIPT
from chameleon.events import MAX_COUNTER, EventType
from chameleon.quiet_blackout_trace import normalize_quiet_trace
from chameleon.smoke_capture import MAX_TRACE_BYTES
from chameleon.smoke_trace import TraceStatus


RUN = "c" * 32
ARTIFACT = "quiet-strace"
PID = 250
ARGV = (
    b'execve("/usr/bin/python3.14", ["/usr/bin/python3.14", "-I", "-S", "-B", '
    b'"/fixture/blackout_quiet.py"], 0x12a /* 1 var */) = 0'
)
QUOTED = (
    rb'"{\"event\":\"parent_completed\",\"exit_code\":0,\"fixture_id\":\"blackout-quiet\",'
    rb'\"schema_version\":1,\"source\":\"fixture\"}\n"'
)
LENGTH = str(len(QUIET_RECEIPT)).encode("ascii")
RECEIPT = b"write(1<pipe:[617]>, " + QUOTED + b", " + LENGTH + b") = " + LENGTH


def line(body: bytes, stamp: int, pid: int = PID) -> bytes:
    return f"{pid:<5} 1796742000.{stamp:06} ".encode("ascii") + body + b"\n"


START = line(ARGV, 1)
WRITE = line(RECEIPT, 4)
EXIT_CALL = line(b"exit_group(0) = ?", 5)
TERMINAL = line(b"+++ exited with 0 +++", 6)
CLEAN = START + WRITE + EXIT_CALL + TERMINAL


def decode(raw: bytes, *, start: int = 1):
    return normalize_quiet_trace(raw, experiment_id=RUN, artifact_id=ARTIFACT, source_sequence_start=start)


class QuietBlackoutTraceTests(unittest.TestCase):
    def test_complete_trace_preserves_only_the_two_exact_source_observations(self):
        read_cache = line(b'open("/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3</etc/ld.so.cache>', 2)
        missing = line(
            b'openat(AT_FDCWD</>, "/lib/missing.so", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory)', 3,
        )
        read_dir = line(
            b'openat(4</usr/lib>, "python3.14", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = 5</usr/lib/python3.14>', 3,
        )
        raw = START + read_cache + missing + read_dir + WRITE + EXIT_CALL + TERMINAL
        report = decode(raw, start=9)
        self.assertIs(report.status, TraceStatus.OBSERVED)
        self.assertEqual(report.issues, ())
        self.assertEqual((report.root_pid, report.root_exit_code, report.root_signal), (PID, 0, None))
        expected = (
            (EventType.PROCESS_START, START, {"pid": PID, "executable": "/usr/bin/python3.14"}),
            (EventType.PROCESS_EXIT, TERMINAL, {"pid": PID, "exit_code": 0}),
        )
        for sequence, (event, (kind, source, payload)) in enumerate(zip(report.events, expected, strict=True), 9):
            self.assertIs(event.event_type, kind)
            self.assertEqual((event.event_id, event.source_sequence), (f"strace-{sequence}", sequence))
            self.assertEqual(event.collector.to_dict(), {"id": "blackout-quiet-strace", "version": "1"})
            self.assertEqual(event.to_dict()["payload"], payload)
            self.assertEqual((event.observed_at.clock_domain, event.observed_at.basis), ("guest-strace", "utc"))
            self.assertEqual(event.raw_ref.artifact_id, ARTIFACT)
            self.assertEqual(raw[event.raw_ref.offset:event.raw_ref.offset + event.raw_ref.length], source)
        self.assertIs(decode(CLEAN).status, TraceStatus.OBSERVED)

    def test_additional_watched_operations_refuse_coverage_but_retain_root_events(self):
        for body in (
            b'openat(AT_FDCWD, "/tmp/unexpected", O_RDWR|O_CREAT, 0600) = 3</tmp/unexpected>',
            b'openat(AT_FDCWD, "/tmp/unexpected"..., O_RDONLY|O_CLOEXEC) = 3',
            b'open("/dev/null", O_RDONLY|O_CLOEXEC|O_CLOEXEC) = 3</dev/null>',
            b'open("/dev/null", O_RDONLY) = 9999999999</dev/null>',
            b'openat(9999999999</lib>, "libc.so.6", O_RDONLY) = 3',
            b'open("/etc/shadow", O_RDONLY) = -1 EACCES (Permission denied)',
            b'openat2(AT_FDCWD, "/dev/null", {flags=O_RDONLY}, 24) = 3',
            b'write(2<pipe:[618]>, "diagnostic", 10) = 10',
            b'writev(1<pipe:[617]>, [{iov_base="diagnostic", iov_len=10}], 1) = 10',
            b'write(3</tmp/unexpected>, "x", 1) = 1',
            b'unlink("/tmp/unexpected") = 0',
            b'fork() = 251',
            b'--- SIGCHLD {si_signo=SIGCHLD} ---',
            RECEIPT,
        ):
            with self.subTest(body=body):
                report = decode(START + line(body, 2) + WRITE + EXIT_CALL + TERMINAL)
                self.assertIs(report.status, TraceStatus.LIMITED)
                self.assertEqual(tuple(event.event_type for event in report.events), (EventType.PROCESS_START, EventType.PROCESS_EXIT))

    def test_receipt_requires_exact_successful_stdout_pipe_bytes(self):
        for body in (
            RECEIPT.replace(b"pipe:[617]", b"/dev/console"),
            RECEIPT.replace(b"1<pipe:", b"2<pipe:"),
            RECEIPT.replace(b"617", b"0"),
            RECEIPT.replace(b"617", b"99999999999999999999"),
            RECEIPT.replace(b"parent_completed", b"parent_completeX"),
            RECEIPT.removesuffix(LENGTH) + b"1",
            RECEIPT.replace(LENGTH + b")", b"1)"),
        ):
            with self.subTest(body=body):
                report = decode(START + line(body, 4) + EXIT_CALL + TERMINAL)
                self.assertIs(report.status, TraceStatus.LIMITED)
                self.assertEqual(report.root_exit_code, 0)
        self.assertIs(decode(START + EXIT_CALL + TERMINAL).status, TraceStatus.LIMITED)

    def test_exact_first_exec_and_unambiguous_process_attribution(self):
        invalid_exec = line(ARGV.replace(b'"-I", "-S"', b'"-S", "-I"'), 1)
        for raw in (invalid_exec + WRITE + EXIT_CALL + TERMINAL, line(b'open("/", O_RDONLY) = 3', 0) + CLEAN):
            report = decode(raw)
            self.assertIs(report.status, TraceStatus.UNAVAILABLE)
            self.assertEqual(report.events, ())
        replacement = line(b'execveat(AT_FDCWD, "/usr/bin/true", ["true"], 0xab, 0) = 0', 2)
        for raw in (START + replacement + WRITE + EXIT_CALL + TERMINAL, CLEAN + line(b"+++ exited with 1 +++", 8)):
            report = decode(raw)
            self.assertIs(report.status, TraceStatus.LIMITED)
            self.assertEqual(tuple(event.event_type for event in report.events), (EventType.PROCESS_START,))
            self.assertIsNone(report.root_exit_code)

    def test_clock_exit_and_trailing_records_block_quiet_coverage(self):
        for raw in (
            START + line(RECEIPT, 7) + EXIT_CALL + TERMINAL,
            START + line(RECEIPT, 1) + line(b"exit_group(0) = ?", 1) + line(b"+++ exited with 0 +++", 1),
            START + line(b'open("/", O_RDONLY) = 3', 2, pid=PID + 1) + WRITE + EXIT_CALL + TERMINAL,
            START + WRITE + line(b"exit_group(1) = ?", 5) + line(b"+++ exited with 1 +++", 6),
            START + WRITE + line(b"+++ killed by SIGKILL +++", 6),
            START + WRITE + TERMINAL,
            CLEAN + line(b'open("/", O_RDONLY) = 3', 7),
            CLEAN + b"incomplete physical line",
        ):
            with self.subTest(raw=raw):
                report = decode(raw)
                self.assertIs(report.status, TraceStatus.LIMITED)
                self.assertEqual(tuple(event.event_type for event in report.events), (EventType.PROCESS_START, EventType.PROCESS_EXIT))

    def test_bounded_prefix_and_sequence_keep_a_positive_start_without_quiet_absence(self):
        for raw in (
            CLEAN[:-1], START + line(b"write(1,  <unfinished ...>", 2),
            START + line(b"unknown() = 0", 2) + WRITE + EXIT_CALL + TERMINAL,
            START + b"x" * MAX_TRACE_BYTES,
        ):
            with self.subTest(size=len(raw)):
                report = decode(raw)
                self.assertIs(report.status, TraceStatus.LIMITED)
                self.assertEqual(tuple(event.event_type for event in report.events), (EventType.PROCESS_START,))
                self.assertIsNone(report.root_exit_code)
        overflow = decode(CLEAN, start=MAX_COUNTER)
        self.assertIs(overflow.status, TraceStatus.LIMITED)
        self.assertEqual([event.source_sequence for event in overflow.events], [MAX_COUNTER])
        with self.assertRaises(ValueError):
            decode(CLEAN, start=True)
        self.assertIs(decode(b"").status, TraceStatus.UNAVAILABLE)


if __name__ == "__main__":
    unittest.main()
