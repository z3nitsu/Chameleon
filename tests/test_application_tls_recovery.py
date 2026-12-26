# SPDX-License-Identifier: GPL-3.0-or-later
"""Interrupted TLS frames must never be presented as completed requests."""

from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
from struct import pack
import sys
from tempfile import TemporaryDirectory
from threading import Barrier, Event
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon.application_guest import plan_settings
from chameleon.application_run import _run_prepared, recover_application, verify_run
from chameleon.application_services import tls_summary, validate_attempts
from chameleon.config import ConfigurationError
from chameleon.controller import Budget
from chameleon.evidence_manifest import canonical_json
from test_application_group import channel, observation
from test_application_run import image, stage_facts
from test_application_services import BASE


START = {"attempt": 1, "started_ns": 42, "frame_bytes": 1, "frame_sha256": sha256(b"\x16").hexdigest()}


class TLSJournalTests(unittest.TestCase):
    def test_incomplete_prefix_requires_ordered_unresolved_start(self):
        data = dict(complete=False, attempts=[], tls_starts=[START])
        validate_attempts(BASE, data)
        self.assertEqual(tls_summary(data), {"tls_starts": 1, "unresolved_tls_start": True})
        self.assertEqual(tls_summary(dict(complete=True, attempts=[])), {})
        for change in (dict(complete=True), dict(tls_starts=[]), dict(tls_starts=[START, START]),
                       dict(attempts=[observation(BASE)])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_attempts(BASE, {**data, **change})

    def test_bound_to_https_and_attempt_times(self):
        data = dict(complete=True, attempts=[observation(BASE, "https")], tls_starts=[START])
        validate_attempts(BASE, data)
        self.assertFalse(tls_summary(data)["unresolved_tls_start"])
        for change in (dict(frame_bytes=2049), dict(frame_bytes=False), dict(attempt=2), dict(started_ns=101),
                       dict(frame_sha256=""), dict(raw="private"), dict(attempt=True)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                validate_attempts(BASE, dict(data, tls_starts=[{**START, **change}]))
        data.update(complete=False, tls_starts=[START, dict(START, attempt=2, started_ns=100)])
        with self.assertRaises(ValueError):
            validate_attempts(BASE, data)

    @unittest.skipUnless(sys.platform == "linux", "private Unix socket pair")
    def test_reset_and_eof_do_not_hide_pending_tls(self):
        for suffix in (b"", pack("!cH", b"R", 0)):
            with self.subTest(suffix=suffix), ExitStack() as stack:
                service = channel(Barrier(1))
                saved = []
                service.tls_checkpoint = lambda i, start: saved.append((i, start))
                peer = service.attach(stack)
                peer.settimeout(3)
                service.start(Budget("tls", monotonic() + 4))
                service.release()
                peer.sendall(pack("!cH", b"T", 1) + b"\x16")
                self.assertEqual(peer.recv(3), pack("!cH", b"T", 0))
                self.assertEqual(len(saved), 1)
                if suffix:
                    peer.sendall(suffix)
                    self.assertEqual(peer.recv(3), suffix)
                peer.close()
                result = service.finish(resumed=True)
                validate_attempts(BASE, result)
                self.assertFalse(result["complete"])
                self.assertEqual(result["attempts"], [])
                self.assertEqual(saved, [(1, result["tls_starts"][0])])
                self.assertEqual(saved[0][1]["frame_sha256"], START["frame_sha256"])


@unittest.skipUnless(sys.platform == "linux", "directory lease and checkpoint publication")
class TLSRecoveryTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.runs, self.store = root / "runs", root / "store"
        self.runs.mkdir(mode=0o700)
        self.store.mkdir(mode=0o700)
        self.service = channel(Barrier(1))
        self.guest = replace(image(self.runs), service=BASE, manifest=canonical_json(plan_settings(None, BASE)))
        self.enterContext(patch("chameleon.application_recovery.prove_qemu_guard_absent", return_value=True))

    def crash(self, *, dispatch=True):
        def interrupt(image, serial, budget, record, channel):
            if dispatch:
                facts = stage_facts()
                facts["admitted"].update(channel.identity)
                for stage in ("dispatch", "owner", "admitted", "resumed"):
                    record(stage, facts[stage])
                channel.tls_checkpoint(1, START)
            raise KeyboardInterrupt

        with patch("chameleon.application_run.provision", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
            _run_prepared(self.guest, self.store, Event(), self.service)

    def test_crash_before_dispatch_binds_session_without_claiming_admission(self):
        self.crash(dispatch=False)
        old = recover_application(self.runs)["recovered"]
        result = verify_run(self.runs / old["run_id"], old["receipt_sha256"])
        self.assertEqual(result["cleanup"], "not-started")
        self.assertEqual(result["service_session"]["session"], self.service.identity["session"])
        self.assertNotIn("service_complete", result)

    def test_retirement_cannot_claim_service_activity_before_admission(self):
        def interrupt(image, serial, budget, record, channel):
            record("dispatch", stage_facts()["dispatch"])
            record("retired", {"reaped": True, "services": {
                "complete": False, "attempts": [], "tls_starts": [START],
            }})
            raise KeyboardInterrupt

        with patch("chameleon.application_run.provision", interrupt), self.assertRaises(KeyboardInterrupt):
            _run_prepared(self.guest, self.store, Event(), self.service)
        with self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        self.assertFalse((self.runs / "active" / "receipt.json").exists())

    def test_checkpoint_sync_error_survives_worker_shutdown_and_retirement(self):
        active = self.runs / "active"
        sync = os.fsync
        failed = Event()

        def fail_once(fd):
            if (not failed.is_set() and (active / "tls-start-1.json").exists()
                    and os.path.samestat(active.stat(), os.fstat(fd))):
                failed.set()
                raise OSError("checkpoint directory sync")
            sync(fd)

        def provider(image, serial, budget, record, channel):
            facts = stage_facts()
            facts["admitted"].update(channel.identity)
            with ExitStack() as stack:
                peer = channel.attach(stack)
                for name in ("dispatch", "owner", "admitted", "resumed"):
                    record(name, facts[name])
                channel.start(budget)
                channel.release()
                peer.settimeout(3)
                peer.sendall(pack("!cH", b"T", 1) + b"\x16")
                self.assertEqual(peer.recv(3), b"")
                record("retired", {"reaped": True, "services": channel.finish(resumed=True)})

        with patch("os.fsync", side_effect=fail_once), patch("chameleon.application_run.provision", provider):
            with self.assertRaises(ConfigurationError):
                _run_prepared(self.guest, self.store, Event(), self.service)
        self.assertTrue(failed.is_set())
        self.assertFalse((active / "receipt.json").exists())
        old = recover_application(self.runs)["recovered"]
        result = verify_run(self.runs / old["run_id"], old["receipt_sha256"])
        self.assertTrue(result["unresolved_tls_start"])
        self.assertFalse(result["service_complete"])
        self.assertEqual((result["outcome"], result["cleanup"]), ("interrupted", "retired"))

    def test_pending_tls_only_is_preserved_and_rechecked(self):
        self.crash()
        old = recover_application(self.runs)["recovered"]
        directory = self.runs / old["run_id"]
        result = verify_run(directory, old["receipt_sha256"])
        self.assertTrue(result["unresolved_tls_start"])
        self.assertFalse(result["service_complete"])
        self.assertEqual(result["outcome"], "interrupted")
        self.assertEqual(result["cleanup"], "absent")
        self.assertIsNone(recover_application(self.runs)["recovered"])
        # The digest still matches. A second installed start must not disappear
        # merely because it is absent from the receipt.
        extra = directory / "tls-start-2.json"
        extra.write_bytes((directory / "tls-start-1.json").read_bytes())
        extra.chmod(0o600)
        with self.assertRaises(ConfigurationError):
            verify_run(directory, old["receipt_sha256"])
        extra.unlink()
        record = directory / "tls-start-1.json"
        data = json.loads(record.read_bytes())
        data["tls_start"]["frame_bytes"] += 1
        record.write_bytes(canonical_json(data))
        with self.assertRaises(ConfigurationError):
            verify_run(directory, old["receipt_sha256"])

    def test_changed_session_blocks_recovery(self):
        self.crash()
        path = self.runs / "active" / "start.json"
        data = json.loads(path.read_bytes())
        data["service_session"]["session"] = "c" * 32
        path.write_bytes(canonical_json(data))
        with self.assertRaises(ConfigurationError):
            recover_application(self.runs)
        self.assertTrue(path.is_file())
        self.assertFalse((path.parent / "receipt.json").exists())
