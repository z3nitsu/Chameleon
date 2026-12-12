# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the real quiet tracer and receiver in an opt-in, private Linux test worker."""

from contextlib import ExitStack
import errno
from io import BytesIO
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon.blackout_observation_evidence import verify_blackout_observations
from chameleon.blackout_profile import BLACKOUT_QUIET_FIXTURE_ID, QUIET_RECEIPT
from chameleon.controller import EvidenceStatus, Outcome
from chameleon.events import EventType
from chameleon.evidence_manifest import CoverageStatus
from chameleon.replay import ReplayError, prepare_bundle_replay
from chameleon.smoke_backend import smoke_run_spec
from chameleon.smoke_capture import decode_smoke_capture
from chameleon.smoke_wait import WaitOutcome, decode_smoke_wait
from fixtures import blackout_smoke_supervisor as supervisor
import test_smoke_evidence as smoke


@unittest.skipUnless(
    sys.platform == "linux" and os.environ.get("CHAMELEON_NATIVE_QUIET_TRACE") == "1",
    "requires the isolated Linux quiet fixture worker",
)
class QuietLinuxCollectorTests(unittest.TestCase):
    def setUp(self):
        self.assertNotEqual(os.geteuid(), 0)
        self.assertEqual([name for _, name in socket.if_nameindex()], ["lo"])
        self.assertIn("NoNewPrivs:\t1", Path("/proc/self/status").read_text().splitlines())
        self.fixture = smoke.SmokeEvidenceTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.spec = smoke_run_spec(self.fixture.world, fixture_id=BLACKOUT_QUIET_FIXTURE_ID)
        supervisor._check_guest_layout(supervisor._QUIET_FIXTURE, self.spec.fixture_sha256)

    def collect(self, *, fail_trace_eof=False, trace_limit=None):
        # The service already runs without privileges. Only its own account can
        # access the FIFO. Guest UID changes and boot admission are separate tests.
        with ExitStack() as stack:
            directory = stack.enter_context(TemporaryDirectory())
            path = Path(directory) / "trace"
            os.mkfifo(path, 0o600)
            flags = os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
            trace = stack.enter_context(os.fdopen(os.open(path, os.O_RDONLY | flags), "rb", buffering=0))
            hold = stack.enter_context(os.fdopen(os.open(path, os.O_WRONLY | flags), "wb", buffering=0))
            process = subprocess.Popen(
                supervisor._trace_command(path, supervisor._QUIET_FIXTURE), cwd="/", env={"LC_ALL": "C"},
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                close_fds=True, start_new_session=True, umask=0o077,
            )
            stack.enter_context(process.stdout)
            stack.enter_context(process.stderr)
            if trace_limit is not None:
                stack.enter_context(patch.object(supervisor, "TRACE_LIMIT", trace_limit))
            if fail_trace_eof:
                read = os.read

                def fail_at_eof(fd, count):
                    data = read(fd, count)
                    if fd == trace.fileno() and not data:
                        raise OSError(errno.EIO, "trace read failed")
                    return data

                stack.enter_context(patch.object(supervisor.os, "read", side_effect=fail_at_eof))
            captured = supervisor._drain(process, trace, hold, monotonic() + supervisor.TIMEOUT_SECONDS)
            self.assertIsNotNone(process.returncode, "tracer did not reap within the cleanup budget")
        output = BytesIO()
        supervisor._emit(output, captured)
        raw = output.getvalue()
        decoded = decode_smoke_capture(raw, artifact_id="smoke-console")
        self.assertIsNone(decoded.problem)
        stdout, trace, wait = decoded.frames
        return raw, stdout, trace, decode_smoke_wait(wait.data)

    def publish(self, raw, expected):
        store = self.fixture.store
        store.reserve(smoke.RUN, **(self.fixture.args | {"spec": self.spec}))
        observation = store.stage_capture(smoke.RUN, smoke.capture(raw))
        self.assertIs(observation.evidence_status, expected)
        complete = expected is EvidenceStatus.COMPLETE
        self.assertEqual(observation.exit_code, 0 if complete else None)
        # The store uses synthetic deployment metadata. It retains the actual
        # console, stream and trace bytes without changing the process records.
        record = self.fixture.terminal(
            spec=self.spec, evidence=expected, outcome=Outcome.COMPLETED if complete else Outcome.FAILED,
            exit_code=observation.exit_code,
        )
        bundle = store.publish(record)
        report = verify_blackout_observations(bundle, manifest_sha256=bundle.manifest.sha256, include_collection=True)
        self.assertEqual(report["evidence_status"], expected.value)
        with bundle.open_artifact("smoke-console") as console:
            self.assertEqual(console.read(), raw)
        if not complete:
            self.assertIsNone(report["exit_code"])
            self.assertEqual(report["observed_absence"], [])
            self.assertTrue(all(scope.status is not CoverageStatus.COMPLETE for scope in bundle.manifest.coverage))
            with self.assertRaises(ReplayError):
                prepare_bundle_replay(bundle)
        return bundle, report

    def check_process(self, bundle, trace):
        with bundle.open_artifact("smoke-trace") as stream:
            self.assertEqual(stream.read(), trace.data)
        start, end = bundle.verify()
        self.assertEqual((start.event_type, end.event_type), (EventType.PROCESS_START, EventType.PROCESS_EXIT))
        lines = trace.data.splitlines(keepends=True)
        self.assertEqual((bundle.inspect(start.raw_ref), bundle.inspect(end.raw_ref)), (lines[0], lines[-1]))

    def test_complete_trace_supports_only_the_reviewed_file_absences(self):
        raw, stdout, trace, wait = self.collect()
        self.assertEqual((wait.outcome, wait.returncode, wait.stderr), (WaitOutcome.EXITED, 0, b""))
        self.assertEqual(stdout.data, QUIET_RECEIPT)
        bundle, report = self.publish(raw, EvidenceStatus.COMPLETE)
        self.check_process(bundle, trace)
        self.assertEqual(report["collection"]["wait"]["outcome"], "exited")
        self.assertEqual(report["collection"]["trace"]["issue_count"], 0)
        self.assertCountEqual([row["event_type"] for row in report["observed_absence"]],
                              ["file-create", "file-modify", "file-delete"])

    def test_injected_final_read_error_keeps_real_trace_and_withholds_absence(self):
        raw, _, trace, wait = self.collect(fail_trace_eof=True)
        self.assertEqual((wait.outcome, wait.returncode), (WaitOutcome.UNAVAILABLE, None))
        self.assertEqual((wait.failure.stage, wait.failure.errno), ("trace-read", errno.EIO))
        bundle, report = self.publish(raw, EvidenceStatus.PARTIAL)
        self.check_process(bundle, trace)
        self.assertEqual(report["collection"]["wait"]["failure"], {
            "stage": "trace-read", "kind": "os-error", "errno": errno.EIO,
        })

    def test_receiver_overflow_omits_trace_and_withholds_absence(self):
        raw, _, trace, wait = self.collect(trace_limit=1)
        self.assertIs(wait.outcome, WaitOutcome.CAPTURE_LIMIT)
        self.assertEqual((trace.data, trace.omission), (None, "limit"))
        bundle, report = self.publish(raw, EvidenceStatus.UNAVAILABLE)
        self.assertEqual(report["collection"]["wait"]["outcome"], "capture-limit")
        self.assertEqual(report["collection"]["frames"][1]["omission"], "limit")
        self.assertIsNone(report["collection"]["trace"])
        self.assertEqual(bundle.verify(), ())
        self.assertNotIn("smoke-trace", report["sources"])
        self.assertIn("smoke-wait", report["sources"])
