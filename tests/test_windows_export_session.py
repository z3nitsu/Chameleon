# SPDX-License-Identifier: GPL-3.0-or-later
"""Receive two synthetic Windows exports over a single private Linux pipe."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from itertools import cycle
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon.controller import Budget
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.windows_export_channel import DIGEST_BYTES
from chameleon.windows_export_session import receive_guest_session
from test_windows_bundle import digest
from test_windows_collector_profile import ARCHIVE
from test_windows_export_frame import frame, transfer


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsExportSessionTests(unittest.TestCase):
    def setUp(self):
        self.second, self.trial, _, self.receipt = self.enterContext(transfer(after=True))
        self.binding = replace(self.second, prelaunch=None)
        self.line = self.second.prelaunch[0].read_bytes()
        self.before = frame(ARCHIVE, self.line)

    @contextmanager
    def channel(self, *, seconds=10):
        with TemporaryDirectory(prefix="private-session-") as target:
            self.folder = Path(target).resolve()
            self.budget = Budget(self.binding.trial.experiment_id, monotonic() + seconds)
            self.retained = Event()
            reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(reader, "rb", buffering=0), os.fdopen(writer, "wb", buffering=0) as sink:
                self.reader = reader
                yield sink
                self.assertFalse(os.get_blocking(reader))
                self.assertFalse(os.get_inheritable(reader))

    def receive(self, retain, *, after_pin=None, **changes):
        options = dict(reader=self.reader, destination=self.folder, binding=self.binding, budget=self.budget,
                       operator_authorized=True, retain=retain, prelaunch_retained=self.retained)
        if after_pin is None:
            return receive_guest_session(**(options | changes))

        def sender():
            self.assertTrue(self.retained.wait(4))
            after_pin()

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(sender)
            try:
                return receive_guest_session(**(options | changes))
            finally:
                future.result(timeout=5)

    def test_split_binary_frames_are_synced_and_retained_in_order_before_eof(self):
        # Neither binary region is line-delimited. This synthetic archive gives the trailer an LF too.
        archive = b"bin\nary\x00\r"
        line = canonical_json(self.receipt | {"source_trace_sha256": digest(archive)}) + b"\n"
        trial = frame(archive, line)
        self.assertIn(b"\n", trial[-DIGEST_BYTES:])
        expected = {"before.bin": self.before, "before.evtx": ARCHIVE, "before.json": self.line}
        phases = []
        synced = []
        read, fsync = os.read, os.fsync
        widths = cycle((1, 12, 3, 109, 7, 31))

        def sync(fd):
            fsync(fd)
            synced.append(os.fstat(fd).st_ino)

        def fragments(fd, count):
            if os.path.samestat(os.fstat(fd), os.fstat(self.reader)):
                count = min(count, next(widths))
            return read(fd, count)

        def write(data):
            for part in (data[:2], data[2:13], data[13:-29], data[-29:-1], data[-1:]):
                self.assertEqual(sink.write(part), len(part))

        def retain(phase, receipt_sha256, budget):
            self.assertIs(budget, self.budget)
            self.assertFalse(sink.closed)
            with self.assertRaises(BlockingIOError):
                read(self.reader, 1)
            self.assertEqual(phase, ("prelaunch", "trial")[len(phases)])
            phases.append(phase)
            if phase == "trial":
                expected.update({"trial.bin": trial, "trial.evtx": archive, "trial.json": line})
            self.assertEqual(receipt_sha256, digest(self.line if phase == "prelaunch" else line))
            self.assertEqual({p.name: p.read_bytes() for p in self.folder.iterdir()}, expected)
            self.assertEqual(synced[-1], self.folder.stat().st_ino)
            for path in self.folder.iterdir():
                self.assertIn(path.stat().st_ino, synced[:-1])
            self.assertEqual(self.retained.is_set(), phase == "trial")
            if phase == "trial":
                sink.close()
            return True

        with self.channel() as sink:
            write(self.before)
            with patch.object(os, "read", side_effect=fragments), patch.object(os, "fsync", side_effect=sync):
                result = self.receive(retain, after_pin=lambda: write(trial))
            self.assertEqual(read(self.reader, 1), b"")
            self.assertEqual(phases, ["prelaunch", "trial"])
            self.assertIs(result["ok"], True)
            self.assertEqual(result["kind"], "windows-export-session")
            self.assertEqual(result["schema_version"], 1)
            self.assertNotIn("handoff_sha256", result)
            self.assertEqual(result["coverage_status"], "partial")
            self.assertEqual(result["prelaunch_receipt_sha256"], digest(self.line))
            self.assertEqual(result["trial_receipt_sha256"], digest(line))
            self.assertEqual(result["artifacts"], {
                name: {"bytes": len(raw), "sha256": digest(raw)} for name, raw in expected.items()
            })
            for key in ("live_verified", "execution_allowed", "guest_started", "archive_rendered", "sender_verified"):
                self.assertIs(result[key], False)
            expected["session.json"] = canonical_json(result)
            self.assertEqual({p.name: p.read_bytes() for p in self.folder.iterdir()}, expected)
            self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in self.folder.iterdir()))

    def test_authorization_binding_and_retainer_checked_before_consumption(self):
        stale = Event()
        stale.set()
        for changes in ({"operator_authorized": 1}, {"binding": self.second}, {"retain": None},
                        {"prelaunch_retained": stale}):
            with self.subTest(fields=list(changes)), self.channel() as sink:
                sink.write(self.before)
                callback = Mock()
                with self.assertRaises(EvidenceError):
                    self.receive(**({"retain": callback} | changes))
                callback.assert_not_called()
                self.assertEqual(os.read(self.reader, len(self.before)), self.before)
                self.assertEqual(list(self.folder.iterdir()), [])

    def test_premature_eof_or_coalesced_trial_prevents_first_retention(self):
        for data in (self.before[:-1], self.before, self.before + self.trial):
            with self.subTest(size=len(data)), self.channel() as sink:
                self.assertEqual(sink.write(data), len(data))
                if len(data) <= len(self.before):
                    sink.close()
                callback = Mock(return_value=True)
                with self.assertRaises(EvidenceError):
                    self.receive(callback)
                callback.assert_not_called()
                self.assertFalse((self.folder / "session.json").exists())

    def test_trial_bytes_or_eof_during_retention_cannot_signal_a_ready_prelaunch(self):
        for close in (True, False):
            with self.subTest(close=close), self.channel() as sink:
                sink.write(self.before)

                def retain(phase, receipt_sha256, budget):
                    self.assertEqual(phase, "prelaunch")
                    if close:
                        sink.close()
                    else:
                        sink.write(self.trial)
                    return True

                with self.assertRaises(EvidenceError):
                    self.receive(retain)
                self.assertFalse(self.retained.is_set())
                self.assertFalse((self.folder / "session.json").exists())

    def test_each_retention_requires_exact_true_and_unchanged_receipts(self):
        for target in ("prelaunch", "trial"):
            for fault in ("refuse", "truthy", "tamper"):
                with self.subTest(phase=target, fault=fault), self.channel() as sink:
                    sink.write(self.before)
                    phases = []

                    def retain(phase, receipt_sha256, budget):
                        phases.append(phase)
                        if phase == target and fault != "tamper":
                            return False if fault == "refuse" else 1
                        if phase == target:
                            path = self.folder / ("before.json" if phase == "prelaunch" else "trial.json")
                            path.write_bytes(b"!" + path.read_bytes()[1:])
                        if phase == "trial":
                            sink.close()
                        return True

                    with self.assertRaises(EvidenceError):
                        self.receive(retain, after_pin=(lambda: sink.write(self.trial)) if target == "trial" else None)
                    self.assertEqual(phases, ["prelaunch"] if target == "prelaunch" else ["prelaunch", "trial"])
                    self.assertFalse((self.folder / "session.json").exists())
                    self.assertEqual((self.folder / "before.bin").read_bytes(), self.before)

    def test_no_publication_when_eof_is_missing_or_extra_bytes_follow_retention(self):
        for trailing in (False, True):
            with self.subTest(trailing=trailing), self.channel(seconds=10 if trailing else 1) as sink:
                sink.write(self.before)
                phases = []

                def retain(phase, receipt_sha256, budget):
                    phases.append(phase)
                    if phase == "trial" and trailing:
                        sink.write(b"x")
                        sink.close()
                    return True

                with self.assertRaises(EvidenceError if trailing else TimeoutError):
                    self.receive(retain, after_pin=lambda: sink.write(self.trial))
                self.assertEqual(phases, ["prelaunch", "trial"])
                self.assertEqual((self.folder / "trial.bin").read_bytes(), self.trial)
                self.assertFalse((self.folder / "session.json").exists())
