# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared guest worker startup and admission failure handling."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
from threading import Barrier, BrokenBarrierError, Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import application_group as group
from chameleon.application_channel import ServiceChannel
from chameleon.config import ConfigurationError
from chameleon.controller import Budget, RunCancelled


class DispatchTests(unittest.TestCase):
    def setUp(self):
        self.reservations = self.enterContext(patch.object(group, "GuestReservations")).return_value
        self.reservations.other_guests.return_value = 0
        self.guests = {name: Mock(port=name) for name in ("alpha", "beta")}
        ports = {name: Mock(attempts=[]) for name in self.guests}
        prepared = ({"environment": "team"}, self.guests, b"certificate")
        self.enterContext(patch.object(group, "_prepare", return_value=prepared))
        self.enterContext(patch.object(group, "_check_capacity"))
        self.storage = self.enterContext(patch.object(group, "journal_capacity", return_value={"fits": True}))
        self.enterContext(patch.object(group, "_read", return_value=b"key"))
        self.enterContext(patch.object(group, "SharedInternet", return_value=Mock(ports=ports)))
        self.launch = self.enterContext(patch.object(group, "_run_prepared"))

    def dispatch(self):
        path, store = Path("group"), Path("store")
        pin = group.shared_applications(path, store)["plan_sha256"]
        return group.shared_applications(path, store, key=Path("key"), pin=pin, authorized=True)

    def test_submit_failure_after_enqueue_prevents_every_launch(self):
        submit = ThreadPoolExecutor.submit
        queued = []

        def fail_second(pool, *args, **kwargs):
            queued.append(submit(pool, *args, **kwargs))
            if len(queued) == 2:
                raise RuntimeError("can't start new thread")
            return queued[-1]

        with patch.object(ThreadPoolExecutor, "submit", fail_second), self.assertRaises(ConfigurationError):
            self.dispatch()
        self.assertEqual(len(queued), 2)
        self.assertTrue(all(job.done() for job in queued))
        self.launch.assert_not_called()

    def test_storage_refusal_prevents_dispatch_after_preparation(self):
        self.storage.return_value = {"fits": False}
        with self.assertRaisesRegex(ConfigurationError, "inodes"):
            self.dispatch()
        self.launch.assert_not_called()

    def test_complete_submission_dispatches_each_member_once(self):
        def simulate(image, store, cancel, channel):
            channel.admission.wait(timeout=3)
            channel.admitted = channel.complete = True
            return {"ok": True, "run_id": image.port}

        self.launch.side_effect = simulate
        result = self.dispatch()
        self.assertTrue(result["ok"])
        self.assertEqual(self.launch.call_count, len(self.guests))
        self.assertEqual({name: row["run_id"] for name, row in result["machines"].items()},
                         {name: name for name in self.guests})

    def test_cancellation_releases_waiting_peer_before_other_worker_returns(self):
        waiting = Event()
        released = Event()

        class ObservedBarrier(Barrier):
            def wait(self, timeout=None):
                waiting.set()
                return super().wait(timeout)

        def simulate(image, store, cancel, channel):
            if image.port == "alpha":
                with self.assertRaises(BrokenBarrierError):
                    channel.admission.wait(timeout=5)
                released.set()
            else:
                self.assertTrue(waiting.wait(timeout=2))
                cancel.set()
                self.assertTrue(released.wait(timeout=2))
            return {"ok": False, "outcome": "cancelled"}

        self.launch.side_effect = simulate
        with patch.object(group, "Barrier", ObservedBarrier):
            result = self.dispatch()
        self.assertFalse(result["ok"])
        self.assertTrue(released.is_set())
        self.assertEqual([row["outcome"] for row in result["machines"].values()], ["cancelled", "cancelled"])


class AdmissionTests(unittest.TestCase):
    def test_cancellation_during_broken_admission_closes_worker_stream(self):
        cancel = Event()
        barrier = Barrier(2)
        barrier.abort()
        wait = barrier.wait

        def cancel_at_wait(timeout):
            cancel.set()
            return wait(timeout)

        channel = ServiceChannel(Mock(attempts=[]), barrier, "b" * 32, "a" * 64)
        with patch.object(barrier, "wait", cancel_at_wait), socket.socket() as stream:
            channel.stream = stream
            try:
                with self.assertRaises(RunCancelled):
                    channel.start(Budget("test", monotonic() + 10, cancel))
            finally:
                channel.finish()
            self.assertFalse(channel.admitted)
            self.assertFalse(channel.worker.is_alive())
            self.assertEqual(stream.fileno(), -1)

    def test_expired_budget_prevents_worker_start(self):
        channel = ServiceChannel(Mock(attempts=[]), Barrier(1), "b" * 32, "a" * 64)
        with self.assertRaises(TimeoutError):
            channel.start(Budget("test", monotonic() - 1))
        self.assertIsNone(channel.worker)
        self.assertFalse(channel.admitted)
