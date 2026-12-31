# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe an export pipe held by one inert, test-owned Linux child."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import replace
import os
from pathlib import Path
import select
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon import windows_export_writer as channel
from chameleon.controller import Budget, ContainmentRejected, RunCancelled
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.qemu_runtime import _start_ticks
from chameleon.windows_export_session import receive_guest_session
from chameleon.windows_export_writer import handoff_export_writer, recheck_export_writer
from test_windows_collector_profile import ARCHIVE
from test_windows_export_frame import frame, transfer


_CHILD = r"""
import os, signal, struct, sys
signal.alarm(12)
fault, writer = sys.argv[1], int(sys.argv[2])
for fd in sys.argv[2:]:
    os.set_inheritable(int(fd), False)
if fault in ("reopened", "split"):
    alias = os.open(f"/proc/self/fd/{writer}", os.O_WRONLY | os.O_NONBLOCK | os.O_APPEND | os.O_CLOEXEC)
    assert os.path.samestat(os.fstat(writer), os.fstat(alias))
    if fault == "reopened":
        # Both child slots now share a description, but it differs from the parent's.
        os.dup2(alias, writer, inheritable=False)
else:
    alias = os.dup(writer)
if fault == "extra":
    os.dup(writer)
elif fault == "missing":
    os.close(alias)
elif fault == "stdio":
    os.dup2(alias, 2, inheritable=False)
    os.close(alias)
elif fault == "inheritable":
    os.set_inheritable(alias, True)
elif fault == "early":
    os.write(writer, b"prefix")
elif fault == "threaded":
    import threading
    stop = threading.Event()
    worker = threading.Thread(target=stop.wait)
    worker.start()
os.write(1, struct.pack("!II", writer, alias))
if fault in ("transfer", "move"):
    for line in sys.stdin.buffer:
        if fault == "move":
            previous, alias = alias, os.dup(writer)
            os.close(previous)
        else:
            raw = bytes.fromhex(line.decode("ascii"))
            assert len(raw) <= 4096 and os.write(writer, raw) == len(raw)
        os.write(1, b"W")
eof = os.read(0, 1) == b""
if fault == "threaded":
    stop.set()
    worker.join()
sys.exit(0 if eof else 1)
"""


@unittest.skipUnless(
    sys.platform == "linux" and os.geteuid() != 0 and os.uname().machine == "x86_64"
    and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1",
    "Requires opted-in unprivileged x86-64 Linux with pidfds and KCMP_FILE",
)
class WindowsExportWriterTests(unittest.TestCase):
    def stop(self, child):
        if child.stdout.closed:
            return
        try:
            child.stdin.close()
            self.assertEqual(child.wait(timeout=3), 0)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=3)
            raise
        finally:
            child.stdout.close()

    @contextmanager
    def provider(self, fault=""):
        import fcntl

        with ExitStack() as stack:
            reader, fd = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
            stack.callback(os.close, reader)
            writer = stack.enter_context(os.fdopen(fd, "wb", buffering=0))
            fcntl.fcntl(fd, fcntl.F_SETFL, os.O_NONBLOCK | os.O_APPEND)
            slots = (fd, reader) if fault == "reader" else (fd,)
            child = subprocess.Popen(
                [sys.executable, "-I", "-S", "-B", "-c", _CHILD, fault, *map(str, slots)],
                pass_fds=slots, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            )
            stack.callback(self.stop, child)
            self.assertTrue(select.select([child.stdout], [], [], 4)[0])
            aliases = struct.unpack("!II", child.stdout.read(8))
            ticks = _start_ticks(Path(f"/proc/{child.pid}/stat").read_bytes(), child.pid)
            options = dict(reader=reader, writer=writer, provider_pid=child.pid, provider_start_ticks=ticks,
                           budget=Budget("writer-test", monotonic() + 5), operator_authorized=True)
            yield options, child, tuple(sorted(aliases))

    def test_only_provider_writers_remain_until_real_eof(self):
        with self.provider() as (options, child, slots):
            reader = options["reader"]
            sample = handoff_export_writer(**options)
            self.assertTrue(options["writer"].closed)
            self.assertEqual(sample.reader, reader)
            self.assertEqual(sample.provider_pid, child.pid)
            self.assertEqual(sample.provider_start_ticks, options["provider_start_ticks"])
            self.assertEqual(sample.writer_slots, slots)
            with self.assertRaises(AttributeError):
                sample.reader = -1
            self.assertFalse(os.get_blocking(reader))
            self.assertFalse(os.get_inheritable(reader))
            with self.assertRaises(BlockingIOError):
                os.read(reader, 1)
            self.stop(child)
            self.assertEqual(os.read(reader, 1), b"")

    def test_provider_threads_share_the_same_two_writer_slots(self):
        with self.provider("threaded") as (options, child, slots):
            self.assertEqual(len(list(Path(f"/proc/{child.pid}/task").iterdir())), 2)
            self.assertEqual(handoff_export_writer(**options).writer_slots, slots)
            self.assertTrue(options["writer"].closed)
            self.stop(child)
            self.assertEqual(os.read(options["reader"], 1), b"")

    def test_child_requires_exactly_two_private_aliases_of_the_inherited_writer(self):
        for fault in ("reopened", "split", "reader", "extra", "missing", "stdio", "inheritable"):
            with self.subTest(fault=fault), self.provider(fault) as (options, _, _):
                with self.assertRaises(ContainmentRejected):
                    handoff_export_writer(**options)

    def test_parent_aliases_and_changed_pipe_flags_block_handoff(self):
        import fcntl

        for fault in ("extra-reader", "extra-writer", "blocking", "no-append", "inheritable"):
            with self.subTest(fault=fault), self.provider() as (options, _, _), ExitStack() as stack:
                writer = options["writer"].fileno()
                if fault.startswith("extra-"):
                    stack.callback(os.close, os.dup(writer if fault == "extra-writer" else options["reader"]))
                elif fault == "blocking":
                    os.set_blocking(writer, True)
                elif fault == "no-append":
                    fcntl.fcntl(writer, fcntl.F_SETFL, os.O_NONBLOCK)
                else:
                    os.set_inheritable(writer, True)
                with self.assertRaises(ContainmentRejected):
                    handoff_export_writer(**options)
                self.assertFalse(options["writer"].closed)
                with self.assertRaises(BlockingIOError):
                    os.read(options["reader"], 1)

    def test_premature_output_is_preserved_for_review(self):
        with self.provider("early") as (options, _, _):
            with self.assertRaises(ContainmentRejected):
                handoff_export_writer(**options)
            self.assertFalse(options["writer"].closed)
            self.assertEqual(os.read(options["reader"], 32), b"prefix")

    def test_failed_description_comparison_stops_before_closing_the_launcher_writer(self):
        with self.provider() as (options, _, _), patch.object(channel, "_syscall") as system:
            system.return_value.return_value = 1
            with self.assertRaises(ContainmentRejected):
                handoff_export_writer(**options)
            self.assertEqual(system.return_value.call_args.args[3].value, channel._KCMP_FILE)
            self.assertFalse(options["writer"].closed)

    def send(self, child, raw):
        child.stdin.write(raw.hex().encode("ascii") + b"\n")
        child.stdin.flush()
        self.assertTrue(select.select([child.stdout], [], [], 3)[0])
        self.assertEqual(child.stdout.read(1), b"W")

    def recheck(self, sample, options, **changes):
        pins = dict(observed_sha256=sample.handoff_sha256, budget=options["budget"], operator_authorized=True)
        return recheck_export_writer(sample, **(pins | changes))

    def test_recheck_requires_the_observed_pin_and_the_same_live_provider(self):
        with self.provider("threaded") as (options, child, _):
            sample = handoff_export_writer(**options)
            self.assertIsNone(self.recheck(sample, options))
            stale = replace(sample, provider_start_ticks=sample.provider_start_ticks + 1)
            with self.assertRaises(ContainmentRejected):
                self.recheck(sample, options, observed_sha256=stale.handoff_sha256)
            with self.assertRaises(ContainmentRejected):
                self.recheck(stale, options)
            with self.assertRaises(ContainmentRejected):
                self.recheck(sample, options, operator_authorized=1)
            self.assertIsNone(child.poll())
            self.stop(child)
            with self.assertRaises(ContainmentRejected):
                self.recheck(sample, options)
            self.assertEqual(os.read(sample.reader, 1), b"")

    def test_recheck_rejects_extra_reader_and_moved_writer_on_the_same_pipe(self):
        with self.provider("move") as (options, child, _):
            sample = handoff_export_writer(**options)
            with os.fdopen(os.dup(sample.reader), "rb"), self.assertRaises(ContainmentRejected):
                self.recheck(sample, options)
            self.assertIsNone(self.recheck(sample, options))
            # Keep exactly two aliases of the original description but move one to another slot.
            self.send(child, b"move")
            with self.assertRaises(ContainmentRejected):
                self.recheck(sample, options)
            self.assertIsNone(child.poll())
            with self.assertRaises(BlockingIOError):
                os.read(sample.reader, 1)

    def test_recheck_does_not_consume_early_output(self):
        with self.provider("transfer") as (options, child, _):
            sample = handoff_export_writer(**options)
            self.send(child, b"early")
            with self.assertRaises(ContainmentRejected):
                self.recheck(sample, options)
            self.assertIsNone(child.poll())
            self.assertEqual(os.read(sample.reader, 16), b"early")

    def test_output_during_final_scan_invalidates_handoff_and_keeps_the_prefix(self):
        scan = channel._slots
        with self.provider("transfer") as (options, child, _):
            def early(*args, **kwargs):
                if kwargs["reader"] is not None and options["writer"].closed:
                    self.send(child, b"early")
                return scan(*args, **kwargs)

            with patch.object(channel, "_slots", early), self.assertRaises(ContainmentRejected):
                handoff_export_writer(**options)
            self.assertTrue(options["writer"].closed)
            self.assertEqual(os.read(options["reader"], 8), b"early")

    def test_session_matches_the_run_and_held_reader_before_consuming_the_first_frame(self):
        with (
            transfer(after=True) as (second, trial, _, _),
            TemporaryDirectory() as target,
            self.provider("transfer") as (options, child, _),
        ):
            budget = Budget(second.trial.experiment_id, monotonic() + 8)
            sample = handoff_export_writer(**(options | {"budget": budget}))
            retained = Event()
            before = frame(ARCHIVE, second.prelaunch[0].read_bytes())
            self.send(child, before)
            folder = Path(target).resolve()

            def receive(handoff):
                return receive_guest_session(
                    reader=handoff, destination=folder, binding=replace(second, prelaunch=None),
                    budget=budget, operator_authorized=True, prelaunch_retained=retained,
                    retain=lambda *_: True,
                )

            for stale in (
                replace(sample, run_id="other"), replace(sample, reader_identity=(0, 0)),
                replace(sample, controller_pid=child.pid), replace(sample, boot_id="other"),
                replace(sample, controller_start_ticks=sample.controller_start_ticks + 1),
            ):
                with self.assertRaises(EvidenceError):
                    receive(stale)
                self.assertFalse(retained.is_set())
                self.assertEqual(list(folder.iterdir()), [])

            def finish():
                self.assertTrue(retained.wait(4))
                self.send(child, trial)
                child.stdin.close()

            with ThreadPoolExecutor(max_workers=1) as pool:
                sent = pool.submit(finish)
                result = receive(sample)
                sent.result(timeout=5)
            self.assertEqual((folder / "before.bin").read_bytes(), before)
            self.assertEqual((folder / "trial.bin").read_bytes(), trial)
            self.assertEqual(result["schema_version"], 2)
            self.assertEqual(result["handoff_sha256"], sample.handoff_sha256)
            self.assertEqual((folder / "session.json").read_bytes(), canonical_json(result))
            self.assertNotIn("provider_pid", result)
            self.assertIs(result["ok"], True)
            self.assertIs(result["sender_verified"], False)
            self.assertIs(result["execution_allowed"], False)

    def test_stale_generation_or_retired_child_cannot_own_the_pipe(self):
        with self.provider() as (options, child, _):
            with self.assertRaises(ContainmentRejected):
                handoff_export_writer(**(options | {"provider_start_ticks": options["provider_start_ticks"] + 1}))
            self.stop(child)
            with self.assertRaises(ContainmentRejected):
                handoff_export_writer(**options)

    def test_operator_authorization_deadline_and_cancellation_precede_transfer(self):
        cancel = Event()
        cancel.set()
        with self.provider() as (options, _, _):
            for error, change in (
                (ContainmentRejected, {"operator_authorized": False}),
                (ContainmentRejected, {"operator_authorized": 1}),
                (TimeoutError, {"budget": Budget("writer-test", monotonic() - 1)}),
                (RunCancelled, {"budget": Budget("writer-test", monotonic() + 5, cancel)}),
            ):
                with self.subTest(error=error, change=change), self.assertRaises(error):
                    handoff_export_writer(**(options | change))
                self.assertFalse(options["writer"].closed)
