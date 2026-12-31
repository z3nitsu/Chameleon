# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the Linux evidence receiver on private pipes with synthetic Windows exports."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from chameleon import windows_export_receiver as receiver
from chameleon.controller import Budget, RecoveryRequired, RunCancelled
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.windows_export_receiver import receive_guest_export
from test_windows_export_frame import transfer


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsExportReceiverTests(unittest.TestCase):
    def destination(self):
        return Path(self.enterContext(TemporaryDirectory(prefix="private-receiver-"))).resolve()

    @contextmanager
    def pipe(self, data, *, keep_open=False):
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            self.assertEqual(os.write(writer, data), len(data))
            if not keep_open:
                os.close(writer)
                writer = None
            yield reader
        finally:
            if writer is not None:
                os.close(writer)
            os.close(reader)

    def receive(self, reader, destination, binding, *, budget=None, authorized=True):
        return receive_guest_export(
            reader=reader, destination=destination, binding=binding,
            budget=budget or Budget(binding.trial.experiment_id, monotonic() + 10),
            operator_authorized=authorized,
        )

    def test_both_phases_publish_exact_bytes_once_and_leave_the_pipe_borrowed(self):
        for after, name in ((False, "before"), (True, "trial")):
            with self.subTest(after=after), transfer(after=after) as (binding, data, archive, receipt):
                folder = self.destination()
                initial = folder.stat()
                with self.pipe(data) as reader:
                    result = self.receive(reader, folder, binding)
                    self.assertEqual(os.read(reader, 1), b"")
                    self.assertFalse(os.get_blocking(reader))
                    self.assertFalse(os.get_inheritable(reader))
                self.assertIs(result["ok"], True)
                self.assertEqual(result["phase"], "trial" if after else "prelaunch")
                self.assertEqual(result["coverage_status"], "partial")
                flags = ("execution_allowed", "live_verified", "guest_started", "archive_rendered", "sender_verified")
                for key in flags:
                    self.assertIs(result[key], False)
                expected = {
                    "frame.bin": data, f"{name}.evtx": archive, f"{name}.json": canonical_json(receipt) + b"\n",
                }
                self.assertEqual(result["artifacts"], {
                    key: {"bytes": len(raw), "sha256": sha256(raw).hexdigest()} for key, raw in expected.items()
                })
                expected["transfer.json"] = canonical_json(result)
                self.assertTrue(os.path.samestat(initial, folder.stat()))
                self.assertEqual({p.name: p.read_bytes() for p in folder.iterdir()}, expected)
                self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in folder.iterdir()))
                with self.pipe(b"different") as reader, self.assertRaises(EvidenceError):
                    self.receive(reader, folder, binding)
                self.assertEqual({p.name: p.read_bytes() for p in folder.iterdir()}, expected)

    def test_authorization_scope_directory_and_descriptor_checks_precede_consumption(self):
        with transfer() as (binding, data, _, _):
            for fault in ("refused", "truthy", "run", "permissions", "blocking", "inheritable"):
                with self.subTest(fault=fault), self.pipe(data) as reader:
                    folder = self.destination()
                    options = {}
                    if fault in ("refused", "truthy"):
                        options["authorized"] = False if fault == "refused" else 1
                    elif fault == "run":
                        options["budget"] = Budget("fe" * 16, monotonic() + 10)
                    elif fault == "permissions":
                        folder.chmod(0o750)
                    elif fault == "blocking":
                        os.set_blocking(reader, True)
                    else:
                        os.set_inheritable(reader, True)
                    with self.assertRaises(EvidenceError):
                        self.receive(reader, folder, binding, **options)
                    self.assertEqual(os.read(reader, len(data)), data)
                    self.assertEqual(list(folder.iterdir()), [])

    def test_truncated_trailing_corrupt_or_wrong_phase_preserves_untrusted_raw_bytes(self):
        with transfer(after=True) as (binding, data, _, _):
            for fault, payload in (
                ("cut", data[:-1]), ("trailing", data + b"unexpected"),
                ("corrupt", data[:-1] + bytes([data[-1] ^ 1])), ("phase", data),
            ):
                with self.subTest(fault=fault), self.pipe(payload) as reader:
                    folder = self.destination()
                    expected = replace(binding, prelaunch=None) if fault == "phase" else binding
                    with self.assertRaises(EvidenceError):
                        self.receive(reader, folder, expected)
                    self.assertEqual((folder / "frame.bin").read_bytes(), payload)
                    self.assertFalse((folder / "transfer.json").exists())

    def test_timeout_while_waiting_for_eof_keeps_even_a_full_frame_uncommitted(self):
        with transfer() as (binding, data, _, _), self.pipe(data, keep_open=True) as reader:
            folder = self.destination()
            budget = Budget(binding.trial.experiment_id, monotonic() + 1)
            with self.assertRaises(TimeoutError):
                self.receive(reader, folder, binding, budget=budget)
            self.assertEqual((folder / "frame.bin").read_bytes(), data)
            self.assertFalse((folder / "transfer.json").exists())

    def test_exact_limit_and_overflow_probe_do_not_exceed_storage_limit(self):
        with transfer() as (binding, data, _, _), patch.object(receiver, "MAX_FRAME_BYTES", len(data)):
            with self.pipe(data) as reader:
                self.assertTrue(self.receive(reader, self.destination(), binding)["ok"])
            folder = self.destination()
            with self.pipe(data + b"more") as reader, self.assertRaises(EvidenceError):
                self.receive(reader, folder, binding)
            self.assertEqual((folder / "frame.bin").read_bytes(), data)
            self.assertFalse((folder / "transfer.json").exists())

    def test_capacity_refusal_leaves_input_intact(self):
        with transfer() as (binding, data, _, _):
            for space in ((1, 100, 4096), (2**32, 1, 4096)):
                folder = self.destination()
                with self.pipe(data) as reader, patch.object(receiver, "_available", return_value=space):
                    with self.assertRaises(EvidenceError):
                        self.receive(reader, folder, binding)
                    self.assertEqual(os.read(reader, len(data)), data)
                self.assertEqual(list(folder.iterdir()), [])

    def test_permissions_lost_after_a_short_write_stop_the_next_write(self):
        with transfer() as (binding, data, _, _), self.pipe(data) as reader:
            folder = self.destination()
            write = os.write

            def change(fd, raw):
                written = write(fd, raw[:16])
                folder.chmod(0o750)
                return written

            with patch.object(os, "write", side_effect=change), self.assertRaises(EvidenceError):
                self.receive(reader, folder, binding)
            self.assertEqual((folder / "frame.bin").read_bytes(), data[:16])
            self.assertFalse((folder / "transfer.json").exists())

    def test_uncertain_sync_or_cancellation_after_publication_requires_reconciliation(self):
        with transfer() as (binding, data, _, _):
            for fault in ("sync", "cancel"):
                folder = self.destination()
                cancel = Event()
                budget = Budget(binding.trial.experiment_id, monotonic() + 10, cancel)
                sync = os.fsync

                def at_commit(fd):
                    if (folder / "transfer.json").exists():
                        if fault == "sync":
                            raise OSError("simulated writeback failure")
                        cancel.set()
                    return sync(fd)

                with self.pipe(data) as reader, patch.object(os, "fsync", side_effect=at_commit):
                    with self.assertRaises(RecoveryRequired):
                        self.receive(reader, folder, binding, budget=budget)
                self.assertTrue((folder / "transfer.json").is_file())
                self.assertEqual((folder / "frame.bin").read_bytes(), data)

    def test_concurrent_writer_cannot_replace_a_capture_and_cancellation_keeps_its_prefix(self):
        with transfer() as (binding, data, _, _), self.pipe(data[:32], keep_open=True) as reader:
            folder = self.destination()
            frame = folder / "frame.bin"
            cancel = Event()
            budget = Budget(binding.trial.experiment_id, monotonic() + 10, cancel)
            with ThreadPoolExecutor(max_workers=1) as executor:
                active = executor.submit(self.receive, reader, folder, binding, budget=budget)
                try:
                    # Keep the writer open until the prefix is visible and the competing receiver has failed.
                    until = monotonic() + 4
                    while not frame.exists() or frame.stat().st_size != 32:
                        self.assertFalse(active.done())
                        self.assertLess(monotonic(), until)
                        sleep(0.005)
                    with self.pipe(data) as other, self.assertRaises(EvidenceError):
                        self.receive(other, folder, binding)
                finally:
                    cancel.set()
                with self.assertRaises(RunCancelled):
                    active.result(timeout=3)
            self.assertEqual(frame.read_bytes(), data[:32])
            self.assertFalse((folder / "transfer.json").exists())
