# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic records matching the pinned strace profile. No tracee is launched."""

import tempfile
import unittest
from pathlib import Path

from chameleon.collection import (
    SMOKE_TRACE_COLLECTOR, SMOKE_WAIT_COLLECTOR, ingest_blackout_smoke_trace, ingest_blackout_smoke_wait,
)
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.events import MAX_COUNTER, EventType
from chameleon.evidence_manifest import MAX_EVENT_BYTES
from chameleon.smoke_trace import MAX_TRACE_BYTES, SmokeTraceReport, TraceStatus, normalize_smoke_trace
from chameleon.smoke_wait import SmokeWaitError
from chameleon.worlds import load_world


RUN_ID = "a" * 32
ARTIFACT = "synthetic-strace"
PYTHON = "/usr/bin/python3.14"
SCRIPT = "/fixture/blackout_smoke.py"
SCRATCH = "/tmp/chameleon-blackout-a1b2c3d4"
FILE = f"{SCRATCH}/activity.txt"


def row(pid: int, body: str, stamp: str = "1796742000.123456") -> bytes:
    return f"{pid:<5} {stamp} {body}\n".encode("ascii")


def execve(pid: int, *, child: bool = False) -> bytes:
    mode = ', "--child"' if child else ""
    return row(pid, f'execve("{PYTHON}", ["{PYTHON}", "-I", "-S", "-B", "{SCRIPT}"{mode}], 0xabc /* 0 vars */) = 0')


def decode(raw: bytes, start: int = 1) -> SmokeTraceReport:
    return normalize_smoke_trace(raw, experiment_id=RUN_ID, artifact_id=ARTIFACT, source_sequence_start=start)


def issue_codes(report: SmokeTraceReport) -> set[str]:
    return {issue.code for issue in report.issues}


class SmokeTraceTests(unittest.TestCase):
    def test_ingestion_keeps_trace_and_malformed_wait_under_distinct_sources(self) -> None:
        world = load_world(Path(__file__).resolve().parents[1] / "examples" / "blackout.v1.json")
        metadata = {
            "experiment_id": RUN_ID,
            "fixture": {"id": "blackout-smoke", "sha256": "1" * 64},
            "world": world.settings(),
            "world_sha256": world.sha256,
            "lab": {
                "binding_sha256": "2" * 64,
                "vm_uuid": "12345678-1234-4234-8234-123456789abc",
                "snapshot_name": "approved-snapshot",
                "baseline_sha256": "3" * 64,
            },
            "started_at": "2026-12-08T00:00:00Z",
            "collectors": [SMOKE_TRACE_COLLECTOR.to_dict(), SMOKE_WAIT_COLLECTOR.to_dict()],
            "required_coverage": [],
            "replay_of": None,
        }
        start = execve(101)
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            writer = EvidenceWriter(root, metadata)
            report = ingest_blackout_smoke_trace(writer, start, artifact_id=ARTIFACT)
            with self.assertRaises(SmokeWaitError):
                ingest_blackout_smoke_wait(writer, b"incomplete wait", artifact_id="wrapper-status")
            writer.seal(
                ended_at="2026-12-08T00:00:03Z", outcome="interrupted", exit_code=None,
                cleanup="verified", coverage=[], limitations=["Collector window incomplete."],
            )
            bundle = EvidenceBundle.open(root, RUN_ID)
            self.assertEqual({artifact.collector_id for artifact in bundle.manifest.artifacts}, {
                SMOKE_TRACE_COLLECTOR.id, SMOKE_WAIT_COLLECTOR.id,
            })
            self.assertEqual(bundle.verify(), report.events)
            self.assertEqual(bundle.inspect(report.events[0].raw_ref), start)
            self.assertIsNone(bundle.manifest.exit_code)

    def test_successful_calls_yield_only_scoped_outputs_and_precise_raw_references(self) -> None:
        pid, child = 101, 102
        root_start = execve(pid)
        create = row(pid, f'openat(AT_FDCWD, "{FILE}", O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0666) = 3<{FILE}>')
        unrelated = row(pid, 'openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 4</etc/ld.so.cache>')
        initial = row(pid, f'write(3<{FILE}>, "created\\n", 8) = 8')
        append = row(pid, f'write(3<{FILE}>, "updated\\n", 8) = 8')
        child_fork = row(pid, "vfork( <unfinished ...>")
        child_start = execve(child, child=True)
        fork_return = row(pid, "<... vfork resumed>) = 102")
        child_exit = row(child, "+++ exited with 0 +++")
        signal_notice = row(pid, "--- SIGCHLD {si_signo=SIGCHLD, si_pid=102, si_status=0} ---")
        removed = row(pid, f'unlink("{FILE}") = 0')
        root_exit = row(pid, "+++ exited with 0 +++")
        raw = b"".join((
            root_start, unrelated, create, initial, append, child_fork, child_start, fork_return,
            child_exit, signal_notice, removed, row(pid, "exit_group(0) = ?"), root_exit,
        ))
        report = decode(raw, start=5)
        self.assertIs(report.status, TraceStatus.OBSERVED)
        self.assertEqual((report.root_pid, report.root_exit_code, report.root_signal), (pid, 0, None))
        expected = [
            (EventType.PROCESS_START, {"pid": pid, "executable": PYTHON}, root_start),
            (EventType.FILE_CREATE, {"pid": pid, "path": FILE}, create),
            (EventType.FILE_MODIFY, {"pid": pid, "path": FILE}, initial),
            (EventType.FILE_MODIFY, {"pid": pid, "path": FILE}, append),
            (EventType.PROCESS_START, {"pid": child, "executable": PYTHON, "parent_pid": pid},
             child_fork + child_start + fork_return),
            (EventType.PROCESS_EXIT, {"pid": child, "exit_code": 0}, child_exit),
            (EventType.FILE_DELETE, {"pid": pid, "path": FILE}, removed),
            (EventType.PROCESS_EXIT, {"pid": pid, "exit_code": 0}, root_exit),
        ]
        for sequence, (event, (kind, payload, evidence)) in enumerate(zip(report.events, expected, strict=True), 5):
            with self.subTest(kind=kind, sequence=sequence):
                self.assertIs(event.event_type, kind)
                self.assertEqual(event.to_dict()["payload"], payload)
                self.assertEqual(event.source_sequence, sequence)
                self.assertEqual(event.collector.id, "blackout-smoke-strace")
                self.assertEqual(event.collector.version, "1")
                self.assertEqual(event.observed_at.clock_domain, "guest-strace")
                self.assertTrue(event.observed_at.timestamp.endswith(".123456+00:00"))
                reference = event.raw_ref
                self.assertEqual(reference.artifact_id, ARTIFACT)
                self.assertEqual(raw[reference.offset:reference.offset + reference.length], evidence)

    def test_only_wait_marker_supports_an_exit_and_signal_mapping_is_guest_specific(self) -> None:
        prefix = execve(101) + row(101, "--- SIGKILL {si_signo=SIGKILL} ---") + row(101, "exit_group(0) = ?")
        interrupted = decode(prefix)
        self.assertIs(interrupted.status, TraceStatus.LIMITED)
        self.assertIsNone(interrupted.root_exit_code)
        self.assertIsNone(interrupted.root_signal)
        self.assertEqual(len(interrupted.events), 1)
        ending = row(101, "+++ killed by SIGSEGV (core dumped) +++")
        report = decode(prefix + ending)
        self.assertEqual(report.root_signal, 11)
        self.assertIsNone(report.root_exit_code)
        self.assertEqual(report.events[-1].to_dict()["payload"], {"pid": 101, "signal": 11})

    def test_clone3_parent_requires_a_positive_unambiguous_qualified_fork(self) -> None:
        for syscall, linked in (
            ("clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD}, 88) = 102", True),
            ("clone(child_stack=NULL, flags=CLONE_VM|CLONE_VFORK|SIGCHLD) = 102", True),
            ("clone3({flags=CLONE_THREAD|CLONE_VM, exit_signal=SIGCHLD}, 88) = 102", False),
            ("clone3({flags=CLONE_VM|CLONE_VFORK, exit_signal=SIGCHLD}, 88) = -1 ENOSYS (Unavailable)", False),
        ):
            raw = execve(101) + row(101, syscall) + execve(102, child=True)
            with self.subTest(syscall=syscall):
                report = decode(raw)
                child = report.events[-1]
                self.assertEqual(child.to_dict()["payload"].get("parent_pid"), 101 if linked else None)
                self.assertEqual("unverified-parent-relationship" in issue_codes(report), not linked)

    def test_repeated_lifetime_or_conflicting_fork_prevents_parent_inference(self) -> None:
        repeated = decode(execve(101) + row(101, "+++ exited with 0 +++") + execve(101))
        self.assertIs(repeated.status, TraceStatus.UNAVAILABLE)
        self.assertEqual(repeated.events, ())
        self.assertIn("ambiguous-pid-lifetime", issue_codes(repeated))
        conflict = decode(execve(101) + row(101, "fork() = 102") + row(103, "fork() = 102") + execve(102, child=True))
        self.assertEqual(conflict.events[-1].to_dict()["payload"], {"pid": 102, "executable": PYTHON})
        self.assertIn("unverified-parent-relationship", issue_codes(conflict))

    def test_file_attempts_and_unidentified_descriptors_do_not_become_effects(self) -> None:
        raw = b"".join((
            execve(101),
            row(101, f'openat(AT_FDCWD, "{FILE}", O_RDWR|O_CLOEXEC) = 3<{FILE}>'),
            row(101, f'openat(AT_FDCWD, "{FILE}", O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC, 0666) = -1 EEXIST (Exists)'),
            row(101, f'openat(AT_FDCWD, "{FILE}", O_PATH|O_CREAT|O_EXCL, 0666) = 3<{FILE}>'),
            row(101, 'write(3, "updated\\n", 8) = 8'),
            row(101, f'write(3<{FILE}>, "updated\\n", 8) = 0'),
            row(101, f'write(3<{FILE}>, "updated\\n", 8) = 10'),
            row(101, f'unlink("{FILE}") = -1 ENOENT (Missing)'),
            row(101, 'unlinkat(3</another/directory>, "activity.txt", 0) = 0'),
            row(101, f'unlinkat(3<{SCRATCH}>, "activity.txt", 0) = 0'),
            row(101, "+++ exited with 1 +++"),
        ))
        report = decode(raw)
        self.assertIs(report.status, TraceStatus.LIMITED)
        self.assertEqual(
            [event.event_type for event in report.events],
            [EventType.PROCESS_START, EventType.FILE_DELETE, EventType.PROCESS_EXIT],
        )
        self.assertTrue({"unattributed-write", "unsupported-create-flags"} <= issue_codes(report))

    def test_malformed_truncated_and_unmatched_records_keep_only_the_safe_prefix(self) -> None:
        prefix = execve(101)
        for suffix, issue in (
            (b"no PID\n", "invalid-trace-prefix"),
            (row(101, "+++ exited with 0 +++")[:-1], "truncated-trace-line"),
            (row(101, "<... clone resumed>) = 102"), "unmatched-resumed-call"),
            (row(101, "vfork( <unfinished ...>"), "unfinished-call"),
            (b"a" * (MAX_TRACE_BYTES + 1), "trace-byte-limit"),
        ):
            with self.subTest(issue=issue):
                report = decode(prefix + suffix)
                self.assertIs(report.status, TraceStatus.LIMITED)
                self.assertEqual(len(report.events), 1)
                self.assertIn(issue, issue_codes(report))
                self.assertIsNone(report.root_exit_code)
        self.assertIs(decode(b"").status, TraceStatus.UNAVAILABLE)

    def test_parent_link_is_omitted_if_its_contiguous_raw_span_is_too_large(self) -> None:
        filler = row(101, 'openat(AT_FDCWD, "/tmp/ordinary", O_RDONLY) = -1 ENOENT (No such file)')
        raw = execve(101) + row(101, "vfork() = 102") + filler * (MAX_EVENT_BYTES // len(filler) + 1)
        child = decode(raw + execve(102, child=True)).events[-1]
        self.assertNotIn("parent_pid", child.to_dict()["payload"])
        self.assertLessEqual(child.raw_ref.length, MAX_EVENT_BYTES)

    def test_identifiers_and_sequence_boundaries_are_checked(self) -> None:
        report = decode(execve(101) + row(101, "+++ exited with 1 +++"), start=MAX_COUNTER)
        self.assertEqual(len(report.events), 1)
        self.assertIn("trace-sequence-limit", issue_codes(report))
        with self.assertRaises(ValueError):
            decode(b"", start=True)
        with self.assertRaises(ValueError):
            normalize_smoke_trace(b"", experiment_id=RUN_ID, artifact_id="untrusted/path")
