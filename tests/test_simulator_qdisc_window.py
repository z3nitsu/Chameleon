# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import nullcontext
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon import simulator_qdisc_window as window
from test_paired_qdisc_console import _NAMESPACE, _OBSERVATION
from test_simulator_paired_console import BOOT, PEER


class SimulatorQdiscWindowTests(unittest.TestCase):
    def setUp(self):
        self.operations = Mock()
        self.worker = self.operations.worker
        self.worker.poll.side_effect = [None, None, 0]
        self.worker.wait.return_value = 0
        self.operations.launch.return_value = self.worker
        self.terminal = object()
        self.operations.receiver.poll.return_value = self.terminal
        self.operations.sampler.sample.side_effect = [object(), object()]
        self.operations.encode.side_effect = [b"before", b"after"]
        self.cancellation = Event()
        self.enterContext(patch.object(window, "decode_analysis_peer", return_value=object()))
        self.enterContext(patch.object(window, "pin_network_namespace", return_value=nullcontext(SimpleNamespace(identity=_NAMESPACE))))
        self.enterContext(patch.object(window, "open_simulator_qdisc_sampler", return_value=nullcontext(self.operations.sampler)))
        self.enterContext(patch.object(window, "open_simulator_dns_terminal", return_value=nullcontext(self.operations.receiver)))
        self.enterContext(patch.object(window, "require_clean_simulator_listeners", self.operations.clean))
        self.enterContext(patch.object(window, "encode_paired_qdisc_sample", self.operations.encode))
        self.hold = self.enterContext(patch.object(window, "_wait"))

    def run_window(self):
        window.run_simulator_qdisc_window(
            boot=BOOT, peer=PEER, analysis_enrollment=b"enrolled peer", netem=_OBSERVATION, link_frame=b"link",
            setup_deadline=monotonic() + 5, cancellation=self.cancellation,
            start_worker=self.operations.launch, emit=self.operations.emit,
        )

    def test_records_brackets_around_ingress_and_verified_worker_retirement(self):
        self.run_window()
        names = [item[0] for item in self.operations.mock_calls]
        self.assertEqual(names, [
            "emit", "sampler.sample", "encode", "emit", "launch", "worker.poll", "receiver.poll",
            "worker.poll", "worker.terminate", "worker.wait", "worker.poll", "clean",
            "sampler.sample", "encode", "emit",
        ])
        self.assertEqual([item.args[0] for item in self.operations.emit.call_args_list], [b"link", b"before", b"after"])
        self.assertIs(self.operations.encode.call_args.kwargs["terminal"], self.terminal)
        self.hold.assert_called_once()
        seconds, cancellation = self.hold.call_args.args
        self.assertGreaterEqual(seconds, window._MIN_HOST_RETIREMENT_SECONDS)
        self.assertIs(cancellation, self.cancellation)

    def test_failed_worker_cleanup_cannot_emit_a_terminal_sample(self):
        self.worker.wait.return_value = 1
        with self.assertRaisesRegex(window.SimulatorQdiscWindowError, "terminal service cleanup"):
            self.run_window()
        self.assertEqual([item.args[0] for item in self.operations.emit.call_args_list], [b"link", b"before"])
        self.operations.clean.assert_not_called()
        self.worker.terminate.assert_called_once_with()
        self.hold.assert_not_called()
