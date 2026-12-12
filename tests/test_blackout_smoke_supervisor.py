# SPDX-License-Identifier: GPL-3.0-or-later

from collections import deque
from contextlib import ExitStack, nullcontext
import errno
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import signal
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

from chameleon import network_smoke_init as init
from chameleon.blackout_profile import BLACKOUT_QUIET_FIXTURE_ID, QUIET_RECEIPT
from chameleon.events import EventType
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256
from chameleon.smoke_capture import decode_network_smoke_capture, decode_smoke_capture
from chameleon.smoke_evidence import _read_smoke_console
from chameleon.smoke_wait import WaitOutcome, decode_smoke_wait
from fixtures import blackout_smoke_supervisor as supervisor
import test_quiet_blackout_trace as quiet


class _SelectedReads:
    def __init__(self, batches: list[list[int]]) -> None:
        self.batches = deque(batches)
        self.keys = {}

    def register(self, descriptor, events, stream) -> None:
        self.keys[descriptor] = SimpleNamespace(fd=descriptor, fileobj=descriptor, data=stream)

    def unregister(self, descriptor) -> None:
        del self.keys[descriptor]

    def get_map(self):
        return self.keys

    def select(self, _delay):
        return [(self.keys[descriptor], 1) for descriptor in self.batches.popleft()]


class TestBlackoutSmokeSupervisor(unittest.TestCase):
    def test_blackout_supervisor_selects_the_sole_installed_fixture(self):
        for quiet in (False, True):
            with self.subTest(quiet=quiet):
                fixture = "blackout_quiet.py" if quiet else "blackout_smoke.py"
                expected = ("b9f506d5e8bf37c81e88fd1afd482df27f989582dc532ab8530f65f0ead0932c"
                            if quiet else "cad5434f660e6a19f28fe762d29e24f6139c1ce52266b45499e9fda2811bd11d")
                self.assertEqual(sha256(Path(supervisor.__file__).with_name(fixture).read_bytes()).hexdigest(), expected)
                presence = (FileNotFoundError, object()) if quiet else (object(), FileNotFoundError)
                console = BytesIO()
                with (
                    patch.object(supervisor, "_capture", return_value=supervisor._Capture(outcome="exited", returncode=0)) as capture,
                    patch.object(supervisor.os, "lstat", side_effect=presence),
                    patch.object(supervisor, "sys", SimpleNamespace(stdout=SimpleNamespace(buffer=console))),
                ):
                    self.assertEqual(supervisor.main(), 0)
                capture.assert_called_once_with(f"/fixture/{fixture}", expected)
                decoded = decode_smoke_capture(console.getvalue(), artifact_id="console")
                self.assertIsNone(decoded.problem)
                self.assertEqual(decode_smoke_wait(decoded.frames[-1].data).returncode, 0)

    def test_blackout_supervisor_refuses_ambiguous_or_missing_fixture_paths(self):
        for presence in ((object(), object()), (FileNotFoundError, FileNotFoundError)):
            with self.subTest(presence=presence):
                console = BytesIO()
                with (
                    patch.object(supervisor, "_capture") as capture,
                    patch.object(supervisor.os, "lstat", side_effect=presence),
                    patch.object(supervisor, "sys", SimpleNamespace(stdout=SimpleNamespace(buffer=console))),
                ):
                    self.assertEqual(supervisor.main(), 0)
                capture.assert_not_called()
                stdout, trace, wait = decode_smoke_capture(console.getvalue(), artifact_id="console").frames
                self.assertEqual((stdout.omission, trace.omission), ("unavailable", "unavailable"))
                self.assertEqual(decode_smoke_wait(wait.data).outcome, WaitOutcome.UNAVAILABLE)
                self.assertEqual(json.loads(wait.data)["failure"]["stage"], "guest-layout")

    def test_selected_quiet_fixture_must_match_its_reviewed_digest_before_launch(self):
        console = BytesIO()
        invocation = SimpleNamespace(
            platform="linux", argv=["supervisor"], flags=SimpleNamespace(isolated=1, no_site=1, dont_write_bytecode=1),
            stdout=SimpleNamespace(buffer=console),
        )
        with (
            patch.object(supervisor, "sys", invocation),
            patch.object(supervisor.os, "geteuid", return_value=0, create=True),
            patch.object(supervisor.os, "lstat", side_effect=(FileNotFoundError, object())),
            patch.object(supervisor, "_check_program") as check,
            patch.object(Path, "open", return_value=BytesIO(b"unreviewed bytes")),
            patch.object(supervisor, "_apply_guest_limits") as limits,
            patch.object(supervisor.subprocess, "Popen") as launch,
        ):
            self.assertEqual(supervisor.main(), 0)
        self.assertEqual(check.call_args.args[0].as_posix(), "/fixture/blackout_quiet.py")
        limits.assert_not_called()
        launch.assert_not_called()
        wait = decode_smoke_capture(console.getvalue(), artifact_id="console").frames[-1]
        self.assertEqual(decode_smoke_wait(wait.data).outcome, WaitOutcome.UNAVAILABLE)
        self.assertEqual(json.loads(wait.data)["failure"]["stage"], "guest-layout")

    def test_quiet_launch_uses_fixed_reviewed_syscalls_and_path(self):
        sink = Path("/tmp/.chameleon-smoke-test/trace")
        with patch.object(supervisor.subprocess, "Popen") as create:
            supervisor._launch(sink, "/fixture/blackout_quiet.py")
            with self.assertRaisesRegex(supervisor.SupervisionError, "reviewed launch roster"):
                supervisor._launch(sink, "/fixture/unknown.py")
        create.assert_called_once()
        self.assertEqual(create.call_args.args[0], [
            "/usr/bin/strace", "-f", "-ttt", "-y", "-s", "128", "-q", "--kill-on-exit", "-e",
            "trace=execve,execveat,clone,clone3,fork,vfork,open,openat,openat2,creat,write,writev,pwrite64,pwritev,pwritev2,"
            "unlink,unlinkat,rename,renameat,renameat2,truncate,ftruncate,link,linkat,symlink,symlinkat,mkdir,mkdirat,rmdir,exit,exit_group",
            "-o", str(sink), "--", "/usr/bin/python3.14", "-I", "-S", "-B", "/fixture/blackout_quiet.py",
        ])
        self.assertEqual((create.call_args.kwargs["user"], create.call_args.kwargs["group"]), (65534, 65534))

    def test_network_supervisor_pins_the_same_fixture_and_preserves_exit_one(self):
        fixture = Path(supervisor.__file__).with_name("network_smoke.py")
        expected = "123c5139036b523dd4801eebf775ccafd42703a6519178bae40b5a9f4283091c"
        self.assertEqual(sha256(fixture.read_bytes()).hexdigest(), expected)
        console = BytesIO()
        capture = supervisor._Capture(outcome="exited", returncode=1)
        with (
            patch.object(supervisor, "_capture", return_value=capture) as collect,
            patch.object(supervisor.os, "lstat", side_effect=FileNotFoundError),
            patch.object(supervisor, "sys", SimpleNamespace(stdout=SimpleNamespace(buffer=console))),
        ):
            self.assertEqual(supervisor.run_network_smoke(), 0)
        collect.assert_called_once_with("/fixture/network_smoke.py", expected)
        decoded = decode_network_smoke_capture(console.getvalue(), artifact_id="console")
        self.assertIsNone(decoded.problem)
        self.assertEqual(decode_smoke_wait(decoded.frames[-1].data).returncode, 1)

    def test_network_supervisor_selects_only_installed_v2_and_retains_close(self):
        fixture = Path(supervisor.__file__).with_name("network_smoke_files.py")
        expected = sha256(fixture.read_bytes()).hexdigest()
        sink = Path("/tmp/.chameleon-smoke-test/trace")
        console = BytesIO()
        with (
            patch.object(supervisor, "_capture", return_value=supervisor._Capture()) as capture,
            patch.object(supervisor.os, "lstat", side_effect=(FileNotFoundError, object(), FileNotFoundError, FileNotFoundError)),
            patch.object(supervisor, "sys", SimpleNamespace(stdout=SimpleNamespace(buffer=console))),
            patch.object(supervisor.subprocess, "Popen") as create,
        ):
            supervisor.run_network_smoke()
            supervisor._launch(sink, "/fixture/network_smoke_files.py")
        capture.assert_called_once_with("/fixture/network_smoke_files.py", expected)
        argv = create.call_args.args[0]
        self.assertEqual(argv[argv.index("-e") + 1], f"trace={supervisor._SYSCALLS},close")
        self.assertEqual(argv[-5:], [supervisor.PYTHON, "-I", "-S", "-B", "/fixture/network_smoke_files.py"])

    def test_measurement_supervisor_requires_the_paired_boot_for_the_fixed_trace(self):
        sink = Path("/tmp/.chameleon-smoke-test/trace")
        for basename, digest in (
            ("paired_dns_measurement.py", NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256),
            ("paired_dns_qdisc_measurement.py", NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256),
        ):
            script = f"/fixture/{basename}"
            self.assertEqual(sha256(Path(supervisor.__file__).with_name(basename).read_bytes()).hexdigest(), digest)

            def installed(path):
                if path == script:
                    return object()
                raise FileNotFoundError

            for marker, reviewed, launched in ((init._PAIRED, True, True), (init._ZERO_NIC, True, False), (init._PAIRED, False, False)):
                console = BytesIO()
                with (
                    self.subTest(script=script, marker=marker, reviewed=reviewed),
                    patch.object(supervisor, "_capture", return_value=supervisor._Capture(outcome="exited", returncode=0)) as capture,
                    patch.object(supervisor.os, "lstat", side_effect=installed),
                    patch.object(supervisor, "sys", SimpleNamespace(stdout=SimpleNamespace(buffer=console))),
                    patch.object(init, "_reviewed_invocation", return_value=reviewed),
                    patch.object(init, "_open_directory", return_value=18), patch.object(init, "_require_procfs"),
                    patch.object(init, "_read_entry", return_value=marker + b"\n"),
                    patch.object(init, "os", SimpleNamespace(ST_RDONLY=1, fstatvfs=lambda fd: SimpleNamespace(f_flag=1))),
                ):
                    self.assertEqual(supervisor.run_network_smoke(), 0)
                    if launched:
                        capture.assert_called_once_with(script, digest)
                    else:
                        capture.assert_not_called()
                        frames = decode_network_smoke_capture(console.getvalue(), artifact_id="console").frames
                        self.assertEqual(decode_smoke_wait(frames[-1].data).outcome, WaitOutcome.UNAVAILABLE)
            with patch.object(supervisor.subprocess, "Popen") as create:
                supervisor._launch(sink, script)
            self.assertEqual(create.call_args.args[0], [
                "/usr/bin/strace", "-f", "-ttt", "-y", "-s", "128", "-q", "--kill-on-exit", "-e",
                "trace=execve,clone,clone3,fork,vfork,openat,write,unlink,unlinkat,exit,exit_group",
                "-o", str(sink), "--", "/usr/bin/python3.14", "-I", "-S", "-B", script,
            ])
            self.assertEqual([create.call_args.kwargs[name] for name in ("user", "group", "extra_groups")], [65534, 65534, ()])

    def test_network_supervisor_refuses_both_installed_paths_before_launch(self):
        console = BytesIO()
        with (
            patch.object(supervisor, "_capture") as collect,
            patch.object(supervisor.os, "lstat", return_value=object()),
            patch.object(supervisor, "sys", SimpleNamespace(stdout=SimpleNamespace(buffer=console))),
        ):
            self.assertEqual(supervisor.run_network_smoke(), 0)
        collect.assert_not_called()
        frames = decode_network_smoke_capture(console.getvalue(), artifact_id="console").frames
        self.assertEqual(json.loads(frames[-1].data)["failure"], {"stage": "guest-layout", "kind": "layout", "errno": None})
        self.assertEqual(decode_smoke_wait(frames[-1].data).outcome, WaitOutcome.UNAVAILABLE)

    def test_v2_guest_layout_rechecks_the_reviewed_protocol_digest(self):
        with (
            patch.object(supervisor, "_check_program"),
            patch.object(supervisor, "_check_fixture_source", side_effect=(None, supervisor.SupervisionError("changed"))) as check,
            self.assertRaisesRegex(supervisor.SupervisionError, "changed"),
        ):
            supervisor._check_guest_layout(supervisor._NETWORK_FILES_FIXTURE, supervisor._NETWORK_FILES_FIXTURE_SHA256)
        path, digest = check.call_args.args
        self.assertEqual(path.as_posix(), "/usr/lib/python3.14/chameleon/network_smoke_protocol.py")
        self.assertEqual(digest, supervisor._NETWORK_FIXTURE_SHA256)

    def test_qdisc_guest_layout_rejects_an_altered_import_after_checking_the_wrapper(self):
        with (
            patch.object(supervisor, "_check_program"),
            patch.object(supervisor, "_check_fixture_source", side_effect=(None, supervisor.SupervisionError("changed"))) as check,
            self.assertRaisesRegex(supervisor.SupervisionError, "changed"),
        ):
            supervisor._check_guest_layout(supervisor._DNS_QDISC_FIXTURE, NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256)
        self.assertEqual([(entry.args[0].as_posix(), entry.args[1]) for entry in check.call_args_list], [
            ("/fixture/paired_dns_qdisc_measurement.py", NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256),
            ("/usr/lib/python3.14/chameleon/paired_dns_guest_workload.py", NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256),
        ])

    def test_fixture_pin_and_absolute_unprivileged_launch(self):
        fixture = Path(supervisor.__file__).with_name("blackout_smoke.py")
        self.assertEqual(sha256(fixture.read_bytes()).hexdigest(), supervisor.FIXTURE_SHA256)
        sink = Path("/tmp/.chameleon-smoke-test/trace")
        with patch.object(supervisor.subprocess, "Popen") as create:
            supervisor._launch(sink)
        create.assert_called_once_with(
            [
                "/usr/bin/strace", "-f", "-ttt", "-y", "-s", "128", "-q", "--kill-on-exit", "-e",
                "trace=execve,clone,clone3,fork,vfork,openat,write,unlink,unlinkat,exit,exit_group",
                "-o", str(sink), "--", "/usr/bin/python3.14", "-I", "-S", "-B", "/fixture/blackout_smoke.py",
            ],
            cwd="/",
            env={"LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            close_fds=True,
            user=65534,
            group=65534,
            extra_groups=(),
            umask=0o077,
            start_new_session=True,
        )

    def test_drain_separates_bytes_and_observes_wrapper_signal(self):
        selected = MagicMock()
        selected.__enter__.return_value = _SelectedReads([[12, 10, 11], [10, 11, 12]])
        process = SimpleNamespace(stdout=10, stderr=11, returncode=None)

        def finish(*, timeout):
            self.assertEqual(timeout, 0)
            process.returncode = -signal.SIGTERM
            return process.returncode

        process.wait = Mock(side_effect=finish)
        hold = BytesIO()
        with (
            patch.object(supervisor.selectors, "DefaultSelector", return_value=selected),
            patch.object(supervisor, "monotonic", return_value=0),
            patch.object(supervisor, "_wrapper_exited", side_effect=[False, True, True]),
            patch.object(supervisor.os, "read", side_effect=[b"trace", b"stdout", b"stderr", b"", b"", b""]),
            patch.object(supervisor.os, "fchmod", create=True) as restrict,
            patch.object(supervisor, "_stop_wrapper") as stop,
        ):
            result = supervisor._drain(process, 12, hold, 1)
        self.assertEqual(result.outcome, "signaled")
        self.assertEqual(result.returncode, -signal.SIGTERM)
        self.assertEqual(result.trace.buffer, b"trace")
        self.assertEqual(result.stdout.buffer, b"stdout")
        self.assertEqual(result.stderr.buffer, b"stderr")
        self.assertTrue(hold.closed)
        restrict.assert_called_once_with(12, 0o600)
        stop.assert_not_called()

    def test_drain_read_error_keeps_only_observed_bytes_and_withholds_exit(self):
        prefix = quiet.START + quiet.WRITE[:16]
        for descriptors, chunks, stdout_bytes, trace_bytes, kinds in (
            ([12], [], None, None, ()),
            ([10, 12], [QUIET_RECEIPT], QUIET_RECEIPT, None, ()),
            ([12, 12], [quiet.START], None, quiet.START, (EventType.PROCESS_START,)),
            ([12, 10, 10], [prefix, QUIET_RECEIPT[:20]], QUIET_RECEIPT[:20], prefix, (EventType.PROCESS_START,)),
            ([12, 10, 12, 11], [quiet.START, QUIET_RECEIPT, quiet.CLEAN[len(quiet.START):]],
             QUIET_RECEIPT, quiet.CLEAN, (EventType.PROCESS_START, EventType.PROCESS_EXIT)),
        ):
            with self.subTest(descriptors=descriptors), BytesIO() as hold:
                selected = MagicMock()
                selected.__enter__.return_value = _SelectedReads([descriptors])
                process = SimpleNamespace(stdout=10, stderr=11, returncode=None)
                error = OSError(errno.EIO, "/private/" + "x" * supervisor.WAIT_LIMIT)
                with (
                    patch.object(supervisor.selectors, "DefaultSelector", return_value=selected),
                    patch.object(supervisor, "monotonic", return_value=0),
                    patch.object(supervisor, "_wrapper_exited", return_value=False),
                    patch.object(supervisor.os, "read", side_effect=[*chunks, error]),
                    patch.object(supervisor.os, "fchmod", create=True),
                    patch.object(supervisor, "_stop_wrapper", return_value=0) as stop,
                ):
                    result = supervisor._drain(process, 12, hold, 1)
                stop.assert_called_once_with(process)
                console = BytesIO()
                supervisor._emit(console, result)
                raw = console.getvalue()
                decoded = decode_smoke_capture(raw, artifact_id="console")
                self.assertIsNone(decoded.problem)
                stdout, trace, wait = decoded.frames
                for frame, expected in ((stdout, stdout_bytes), (trace, trace_bytes)):
                    self.assertEqual(frame.data, expected)
                    self.assertEqual(frame.omission, "unavailable" if expected is None else None)
                self.assertLessEqual(len(wait.data), supervisor.WAIT_LIMIT)
                self.assertNotIn(b"/private", wait.data)
                record = decode_smoke_wait(wait.data)
                self.assertEqual((record.outcome, record.returncode), (WaitOutcome.UNAVAILABLE, None))
                self.assertEqual((record.stderr, record.stderr_omission), (None, "unavailable"))
                self.assertEqual(json.loads(wait.data)["failure"], {
                    "stage": "trace-read", "kind": "os-error", "errno": errno.EIO,
                })
                observed = _read_smoke_console(raw, quiet.RUN, fixture_id=BLACKOUT_QUIET_FIXTURE_ID)
                self.assertIsNone(observed.exit_code)
                events = observed.trace.events if observed.trace is not None else ()
                self.assertEqual(tuple(event.event_type for event in events), kinds)

    def test_timeout_and_overflow_preserve_distinct_wait_outcomes(self):
        for overflowing in (False, True):
            with self.subTest(overflowing=overflowing):
                selected = MagicMock()
                selected.__enter__.return_value = _SelectedReads([[10]])
                process = SimpleNamespace(stdout=10, stderr=11, returncode=None)
                with (
                    patch.object(supervisor.selectors, "DefaultSelector", return_value=selected),
                    patch.object(supervisor, "monotonic", side_effect=[0, 2]),
                    patch.object(supervisor, "_wrapper_exited", return_value=False),
                    patch.object(supervisor.os, "read", return_value=b"x" * (supervisor.STDOUT_LIMIT + 1)) as read,
                    patch.object(supervisor, "_stop_wrapper", return_value=-9) as stop,
                ):
                    result = supervisor._drain(process, 12, BytesIO(), 1 if overflowing else 0)
                self.assertEqual(result.outcome, "capture-limit" if overflowing else "timed-out")
                self.assertEqual(result.returncode, -9)
                self.assertEqual(result.stdout.omission, "limit" if overflowing else None)
                self.assertEqual(result.stdout.buffer, b"")
                if overflowing:
                    read.assert_called_once_with(10, supervisor.STDOUT_LIMIT + 1)
                else:
                    read.assert_not_called()
                stop.assert_called_once_with(process)

    def test_secondary_cleanup_errors_do_not_replace_the_original_read_failure(self):
        selected = MagicMock()
        selected.__enter__.return_value = _SelectedReads([[12, 12]])
        process = SimpleNamespace(stdout=10, stderr=11, returncode=None)
        with (
            patch.object(supervisor.selectors, "DefaultSelector", return_value=selected),
            patch.object(supervisor, "monotonic", return_value=0),
            patch.object(supervisor, "_wrapper_exited", return_value=False),
            patch.object(supervisor.os, "read", side_effect=[quiet.START, OSError(errno.EIO, "read")]),
            patch.object(supervisor.os, "fchmod", create=True),
            patch.object(supervisor, "_stop_wrapper", side_effect=OSError(errno.EPERM, "stop")) as stop,
            BytesIO() as hold,
        ):
            result = supervisor._drain(process, 12, hold, 1)
        stop.assert_called_once_with(process)
        self.assertEqual(result.failure, supervisor._Failure("trace-read", "os-error", errno.EIO))
        closed = supervisor._Capture.unavailable(supervisor._Failure("trace-read", "os-error", errno.ENOSPC), retained=result)
        self.assertEqual((closed.outcome, closed.returncode), ("unavailable", None))
        self.assertEqual(closed.failure, supervisor._Failure("trace-read", "os-error", errno.EIO))
        self.assertEqual(closed.trace.buffer, quiet.START)

    def test_pipe_restriction_failure_keeps_bytes_read_before_the_error(self):
        selected = MagicMock()
        selected.__enter__.return_value = _SelectedReads([[12]])
        process = SimpleNamespace(stdout=10, stderr=11, returncode=None)
        with (
            patch.object(supervisor.selectors, "DefaultSelector", return_value=selected),
            patch.object(supervisor, "monotonic", return_value=0),
            patch.object(supervisor, "_wrapper_exited", return_value=False),
            patch.object(supervisor.os, "read", return_value=quiet.START),
            patch.object(supervisor.os, "fchmod", side_effect=OSError(errno.EPERM, "private"), create=True),
            patch.object(supervisor, "_stop_wrapper", return_value=-9) as stop,
            BytesIO() as hold,
        ):
            result = supervisor._drain(process, 12, hold, 1)
        stop.assert_called_once_with(process)
        self.assertEqual((result.outcome, result.returncode), ("unavailable", None))
        self.assertEqual(result.failure, supervisor._Failure("trace-read", "os-error", errno.EPERM))
        self.assertEqual((result.trace.buffer, result.trace.omission), (quiet.START, None))

    def test_cleanup_wait_is_bounded_even_when_wrapper_does_not_reap(self):
        process = SimpleNamespace(pid=2468, wait=Mock(side_effect=subprocess.TimeoutExpired("strace", 1)))
        with (
            patch.object(supervisor.os, "killpg", create=True) as kill,
            patch.object(supervisor.signal, "SIGKILL", 9, create=True),
        ):
            self.assertIsNone(supervisor._stop_wrapper(process))
        kill.assert_called_once_with(2468, 9)
        process.wait.assert_called_once_with(timeout=supervisor.STOP_TIMEOUT_SECONDS)

    def test_emission_round_trips_through_host_decoder_at_limits(self):
        capture = supervisor._Capture(outcome="exited", returncode=0)
        prefix = b"CHAMELEON_BLACKOUT_SMOKE_V1 END\n"
        payload = prefix + b"x" * (supervisor.STDOUT_LIMIT - len(prefix))
        capture.stdout.append(payload)
        capture.trace.append(b"t" * supervisor.TRACE_LIMIT)
        capture.stderr.append(b"\x00" * supervisor.STDERR_LIMIT)
        console = BytesIO()
        supervisor._emit(console, capture)
        decoded = decode_smoke_capture(console.getvalue(), artifact_id="console")
        self.assertIsNone(decoded.problem)
        stdout, trace, wait = decoded.frames
        self.assertEqual(stdout.data, payload)
        self.assertEqual(trace.data, b"t" * supervisor.TRACE_LIMIT)
        self.assertLessEqual(len(wait.data), supervisor.WAIT_LIMIT)
        record = decode_smoke_wait(wait.data)
        self.assertNotIn("failure", json.loads(wait.data))
        self.assertEqual(record.outcome, WaitOutcome.EXITED)
        self.assertEqual(record.returncode, 0)
        self.assertEqual(record.stderr, b"\x00" * supervisor.STDERR_LIMIT)
        self.assertIsNone(record.stderr_omission)

    def test_unavailable_run_keeps_omissions_and_sanitized_diagnostic(self):
        console = BytesIO()
        failure = supervisor._Failure.from_error("launch", OSError(errno.EACCES, "/private/not-for-transport"))
        supervisor._emit(console, supervisor._Capture.unavailable(failure))
        decoded = decode_smoke_capture(console.getvalue(), artifact_id="console")
        self.assertIsNone(decoded.problem)
        stdout, trace, wait = decoded.frames
        self.assertEqual((stdout.omission, trace.omission), ("unavailable", "unavailable"))
        record = json.loads(wait.data)
        self.assertEqual(record["outcome"], "unavailable")
        self.assertEqual(record["stderr_omission"], "unavailable")
        self.assertIsNone(record["returncode"])
        self.assertIsNone(record["stderr_base64"])
        self.assertEqual(record["failure"], {"stage": "launch", "kind": "os-error", "errno": errno.EACCES})
        self.assertNotIn(b"/private", wait.data)

    def test_failures_report_the_selected_stage_and_bounded_kind(self):
        stages = (
            (None, None, "invocation", "layout", None),
            ("_check_guest_layout", supervisor.SupervisionError("private"), "guest-layout", "layout", None),
            ("_apply_guest_limits", ImportError("private"), "guest-limits", "missing-import", None),
            ("_open_trace_pipe", OSError(errno.ENOSPC, "private"), "trace-pipe", "os-error", errno.ENOSPC),
            ("_launch", subprocess.SubprocessError("private"), "launch", "subprocess-error", None),
            ("_drain", OSError(-1, "private"), "trace-read", "os-error", None),
        )
        for step, error, stage, kind, code in stages:
            with self.subTest(stage=stage), ExitStack() as stack:
                invocation = SimpleNamespace(
                    platform="linux" if step else "unsupported",
                    argv=["supervisor"],
                    flags=SimpleNamespace(isolated=1, no_site=1, dont_write_bytecode=1),
                )
                stack.enter_context(patch.object(supervisor, "sys", invocation))
                stack.enter_context(patch.object(supervisor.os, "geteuid", return_value=0, create=True))
                stack.enter_context(patch.object(supervisor.signal, "SIGCHLD", 17, create=True))
                stack.enter_context(patch.object(supervisor.signal, "signal"))
                stack.enter_context(patch.object(supervisor, "TemporaryDirectory", return_value=nullcontext("/tmp/fixed")))
                results = {
                    "_check_guest_layout": None,
                    "_apply_guest_limits": None,
                    "_open_trace_pipe": (Path("trace"), BytesIO(), BytesIO()),
                    "_launch": SimpleNamespace(stdout=BytesIO(), stderr=BytesIO()),
                    "_drain": None,
                }
                for name, value in results.items():
                    stack.enter_context(patch.object(supervisor, name, return_value=value, side_effect=error if name == step else None))
                capture = supervisor._capture()
                self.assertEqual(capture.outcome, "unavailable")
                self.assertEqual(capture.failure, supervisor._Failure(stage, kind, code))


if __name__ == "__main__":
    unittest.main()
