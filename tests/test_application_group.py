# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared guest admission, service evidence and interrupted collection."""

from contextlib import ExitStack, redirect_stderr
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
import socket
import ssl
from struct import pack
import sys
from tempfile import TemporaryDirectory
from threading import Barrier, BrokenBarrierError, Event
from time import monotonic
import unittest
from unittest.mock import Mock, call, patch

from chameleon.__main__ import main
from chameleon.application_channel import ServiceChannel
from chameleon.application_group import shared_applications
from chameleon.application_guest import plan_settings
from chameleon.application_run import _run_prepared, recover_application, verify_run
from chameleon.application_services import ServicePort, validate_attempts
from chameleon.application_vm import _argv
from chameleon.config import ConfigurationError
from chameleon.controller import Budget, ContainmentRejected
from chameleon.evidence_manifest import canonical_json
from chameleon.virtualization import PreflightError
from test_application_run import image, stage_facts
from test_application_services import BASE, DNS


def observation(policy, protocol="dns"):
    lost = policy.drops(1)
    code = (3 if policy.broken else 0) if protocol == "dns" else (503 if policy.broken else 200)
    ready = 100 + policy.delay_ms * 1_000_000
    return dict(protocol=protocol, attempt=1, started_ns=100, ready_ns=ready, finished_ns=ready + 1,
                code=None if lost else code, outcome="dropped" if lost else "written",
                request_sha256="a" * 64, response_sha256=None if lost else "b" * 64)


def channel(barrier):
    port = ServicePort(BASE, ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    return ServiceChannel(port, barrier, "b" * 32, "a" * 64)


class SharedGuestTests(unittest.TestCase):
    def test_slow_checkpoint_must_stop_before_service_snapshot(self):
        service = channel(Barrier(1))
        service.worker = Mock()
        service.stream = Mock()
        service.worker.is_alive.return_value = True
        service.complete = True
        self.assertEqual(service.finish(), {"complete": False, "attempts": []})
        self.assertEqual(service.worker.join.call_args_list, [call(timeout=1), call()])
        service.stream.close.assert_called_once_with()

    def test_launch_rejects_duplicated_or_missing_authorization_before_opening_inputs(self):
        args = ["application", "run-shared", "group", "--store", "objects", "--plan-sha256", "a" * 64,
                "--private-key", "key"]
        with patch("chameleon.application_group.shared_applications") as run, redirect_stderr(StringIO()):
            with self.assertRaises(SystemExit):
                main(args)
            for duplicate in (["--authorize-guests"], ["--private-key", "other"], ["--store", "other"],
                              ["--plan-sha256", "b" * 64]):
                self.assertNotEqual(main(args + ["--authorize-guests", *duplicate]), 0)
        run.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "Linux service enrollment")
    def test_plan_rejects_duplicate_machine_or_overlapping_storage(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        runs = root / "runs"
        store = root / "store"
        for directory in (runs, store):
            directory.mkdir(mode=0o700)
        member = dict(id="alpha", profile="/private/a", application_sha256="b" * 64, broken=False,
                      delay_ms=0, loss_percent=0, seed=1)
        cfg = dict(version=1, environment="team", certificate="/private/cert", certificate_sha256="a" * 64)
        with patch("chameleon.application_group._check_capacity"), patch("chameleon.application_group._read") as read, \
                patch("chameleon.application_group.prepare_guest", return_value=image(runs)), \
                patch("chameleon.application_group._run_prepared") as run:
            for other in (member, {**member, "id": "beta"}, {**member, "gateway": "invalid"}):
                read.side_effect = [canonical_json({**cfg, "machines": [member, other]}), b"certificate"]
                with self.assertRaises(ConfigurationError):
                    shared_applications(root / "group", store)
            run.assert_not_called()

    def test_zero_nic_and_channel_must_match_the_guest_plan(self):
        args = ("a" * 32, 4, 5, 6, 7)
        shared = replace(image(), service=BASE)
        with self.assertRaises(ContainmentRejected):
            _argv(shared, *args)
        with self.assertRaises(ContainmentRejected):
            _argv(image(), *args, 8)
        argv = _argv(shared, *args, 8)
        self.assertEqual(argv[-2:], ("-nic", "none"))
        self.assertIn("socket,id=sharedsvc,fd=8,server=off", argv)
        self.assertNotIn("-netdev", argv)

    @unittest.skipUnless(sys.platform == "linux", "anonymous AF_UNIX streams")
    def test_channel_preserves_complete_frames_and_rejects_partial_or_unknown_frames(self):
        for raw, valid in ((pack("!cH", b"D", len(DNS)) + DNS, True), (b"D\0", False),
                           (b"D\0\4a", False), (b"H\xff\xff", False), (b"Z\0\0", False)):
            with self.subTest(raw=raw), ExitStack() as stack:
                service = channel(Barrier(1))
                saved = []
                service.checkpoint = saved.append
                peer = service.attach(stack)
                service.start(Budget("test", monotonic() + 3))
                service.release()
                peer.sendall(raw)
                peer.shutdown(socket.SHUT_WR)
                if valid:
                    self.assertEqual(peer.recv(1), b"D")
                result = service.finish(resumed=True)
                self.assertIs(result["complete"], valid)
                self.assertEqual(len(saved), int(valid))
                validate_attempts(BASE, result)

    @unittest.skipUnless(sys.platform == "linux", "anonymous AF_UNIX streams")
    def test_eof_after_release_requires_a_recorded_resume_even_for_a_quiet_guest(self):
        for resumed in (True, False):
            with self.subTest(resumed=resumed), ExitStack() as stack:
                service = channel(Barrier(1))
                peer = service.attach(stack)
                service.start(Budget("test", monotonic() + 3))
                service.release()
                peer.close()
                self.assertEqual(service.finish(resumed=resumed), {"complete": resumed, "attempts": []})
                self.assertIs(service.complete, resumed)

    @unittest.skipUnless(sys.platform == "linux", "anonymous AF_UNIX streams")
    def test_failed_peer_blocks_admission(self):
        with ExitStack() as stack:
            barrier = Barrier(2)
            service = channel(barrier)
            peer = service.attach(stack)
            barrier.abort()
            with self.assertRaises(BrokenBarrierError):
                service.start(Budget("test", monotonic() + 2))
            peer.close()
            service.finish()
            self.assertFalse(service.admitted)

    def test_worker_failure_breaks_the_pending_group_barrier(self):
        barrier = Barrier(2)
        service = channel(barrier)
        service.stream = Mock()
        with patch("chameleon.application_channel._input_pending", side_effect=OSError("closed")), \
                self.assertRaises(BrokenBarrierError):
            service.start(Budget("test", monotonic() + 3))
        self.assertTrue(barrier.broken)
        self.assertFalse(service.admitted)
        self.assertFalse(service.finish()["complete"])
        service.stream.close.assert_called_once_with()

    def test_failed_collector_cannot_pass_a_released_barrier(self):
        closed = Event()
        service = channel(Barrier(1, action=lambda: self.assertTrue(closed.wait(2))))
        service.stream = Mock()
        service.stream.close.side_effect = closed.set
        with patch("chameleon.application_channel._input_pending", return_value=True), \
                self.assertRaises((BrokenBarrierError, PreflightError)):
            service.start(Budget("test", monotonic() + 3))
        self.assertFalse(service.admitted)
        self.assertFalse(service.finish()["complete"])

    @unittest.skipUnless(sys.platform == "linux", "anonymous AF_UNIX streams")
    def test_input_or_disconnect_after_admission_blocks_first_start(self):
        for frame in (b"", b"D", pack("!cH", b"D", len(DNS)) + DNS):
            with self.subTest(size=len(frame)), ExitStack() as stack:
                service = channel(Barrier(1))
                peer = service.attach(stack)
                service.start(Budget("test", monotonic() + 3))
                if frame:
                    peer.sendall(frame)
                else:
                    peer.close()
                with self.assertRaises(PreflightError):
                    service.release()
                self.assertEqual(service.finish(), {"complete": False, "attempts": []})
                self.assertTrue(service.admission.broken)

    def test_validate_drop_schedule_timing_and_completeness(self):
        policy = replace(BASE, delay_ms=5)
        item = observation(policy)
        for changes in (dict(ready_ns=101), dict(attempt=2), dict(code=3), dict(protocol="ftp"),
                        dict(outcome="dropped"), dict(finished_ns=1), dict(request_sha256="")):
            with self.assertRaises(ValueError):
                validate_attempts(policy, dict(complete=True, attempts=[{**item, **changes}]))
        with self.assertRaises(ValueError):
            validate_attempts(replace(policy, loss_percent=100), dict(complete=True, attempts=[item]))

    @unittest.skipUnless(sys.platform == "linux", "Linux publication and locks")
    def test_crash_preserves_only_durable_observations_as_partial(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        runs, store = root / "runs", root / "store"
        runs.mkdir(mode=0o700)
        store.mkdir(mode=0o700)
        guest = replace(image(runs), service=BASE, manifest=canonical_json(plan_settings(None, BASE)))

        def crash(image, serial, budget, record, channel):
            facts = stage_facts()
            facts["admitted"].update(channel.identity)
            for stage in ("dispatch", "owner", "admitted", "resumed"):
                record(stage, facts[stage])
            channel.checkpoint(observation(BASE))
            raise KeyboardInterrupt

        with patch("chameleon.application_run.provision", side_effect=crash), self.assertRaises(KeyboardInterrupt):
            _run_prepared(guest, store, Event(), channel(Barrier(1)))
        with patch("chameleon.application_recovery.prove_qemu_guard_absent", return_value=True):
            result = recover_application(runs)["recovered"]
        directory = runs / result["run_id"]
        receipt = json.loads((directory / "receipt.json").read_bytes())
        self.assertEqual(receipt["partial_services"], dict(complete=False, attempts=[observation(BASE)]))
        self.assertFalse(verify_run(directory, result["receipt_sha256"])["run_ok"])
        (directory / "service-1.json").write_bytes(b"{}")
        with self.assertRaises(ConfigurationError):
            verify_run(directory, result["receipt_sha256"])
