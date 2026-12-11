# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the paused start gate on jointly admitted, scripted private streams."""

import unittest
from dataclasses import replace
from threading import Event, Lock
from unittest.mock import Mock, patch

from chameleon import ethernet_broker_service
from chameleon.controller import ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_ethernet_batch import QemuBatchStartup, serve_paused_qemu_ethernet_batch
from chameleon.qemu_stream_network import QemuFrameStreamError
import test_qemu_ethernet_groups as group_fixture
from test_network_dns_port import frame_with_length, udp_query
from test_network_environment import machine
from test_network_policy import DNS_FRONTEND, machine_settings
from test_qemu_dns_environment import candidate, receipt


class PausedEthernetBatchTests(unittest.TestCase):
    def setUp(self):
        self.group = group_fixture.QemuEthernetGroupTests()
        self.addCleanup(self.group.doCleanups)
        self.group.setUp()

        left = self.group.left
        extra_machine = "extra-client"
        plan = left.plan.settings()
        plan["machines"].append(machine(extra_machine, "engineering", "10.60.1.14", "ghost-internet",
                                        "shared-dns", "shared-web"))
        attachment = replace(left.attachments[0], machine_id=extra_machine, port_id="port-extra-client")
        left = replace(left, plan=validate_network_environment(plan), attachments=(*left.attachments, attachment))
        extra = candidate(left, extra_machine, 60)
        self.group.left_ports += (extra,)
        self.group.groups = ((self.group.right, self.group.right_ports), (left, self.group.left_ports))
        self.group.receipts[extra.broker] = receipt(extra, 5)

        self.candidates = self.group.all_candidates()
        self.ports = tuple(item.enrollment.port for item in self.candidates)
        self.generation = {item.enrollment.port: self.group.receipts[item.broker] for item in self.candidates}
        self.live = self.generation.copy()
        self.cancel = Event()
        self.budget = replace(self.group.budget, cancellation=self.cancel)
        self.calls = []
        self.acknowledged = []
        self.control = Mock(spec=("verify_paused", "resume_journaled"))
        self.control.verify_paused.side_effect = self._verify
        self.control.resume_journaled.side_effect = self._acknowledge

    def _assert_no_traffic(self):
        for item in self.candidates:
            item.broker.recv.assert_not_called()
            item.broker.send.assert_not_called()

    def _assert_retired(self):
        for item in self.candidates:
            item.broker.close.assert_called_once_with()

    def _record(self, command, port, attachment, budget):
        self.assertIs(budget, self.budget)
        self.assertIs(attachment, self.generation[port])
        self._assert_no_traffic()
        self.calls.append((command, port))

    def _verify(self, port, attachment, budget):
        self._record("verify", port, attachment, budget)
        return self.live.get(port) == attachment

    def _acknowledge(self, port, attachment, budget):
        self._record("resume", port, attachment, budget)
        self.acknowledged.append(port)
        return True

    def _serve(self, runtimes, *, startup=None):
        return serve_paused_qemu_ethernet_batch(
            runtimes, control=self.control, budget=self.budget, max_ports=len(self.ports), max_frames_per_port=2,
            startup=startup,
        )

    def _initial_proofs(self):
        return [("verify", port) for port in self.ports]

    def _expect_gate_failure(self, error, *, startup=None):
        with self.group.open_groups(scope=None) as runtimes:
            with self.assertRaises(error) as raised:
                self._serve(runtimes, startup=startup)
            # Retirement must precede the outer context's own cleanup.
            self._assert_retired()
            self._assert_no_traffic()
        return raised.exception

    def test_arms_every_worker_and_opens_traffic_only_after_all_exact_resume_acknowledgements(self):
        offered = {}
        for binding, ports in self.group.groups:
            for item in ports:
                port = item.enrollment.port
                record = udp_query(
                    source=machine_settings(binding, port.attachment.machine_id)["address"],
                    target=DNS_FRONTEND if port.attachment.network_id == "engineering" else "10.60.2.53",
                    source_mac=port.guest_mac, dest_mac=port.frontend_mac,
                )
                offered[port] = record
                chunks = iter((frame_with_length(record)[:4], record, b""))

                def receive(_limit, *, chunks=chunks):
                    self.assertEqual(tuple(self.acknowledged), self.ports)
                    return next(chunks)

                def send(data):
                    self.assertEqual(tuple(self.acknowledged), self.ports)
                    return len(data)

                item.broker.recv.side_effect = receive
                item.broker.send.side_effect = send

        started = set()
        lock, armed = Lock(), Event()
        worker = ethernet_broker_service._serve_port

        def track_workers(environment, port, gate, budget, limit):
            with lock:
                started.add(port)
                if started == set(self.ports):
                    armed.set()
            return worker(environment, port, gate, budget, limit)

        def verify_when_armed(port, attachment, budget):
            self.assertTrue(armed.wait(3), "Provider proof started before all workers could arm")
            return self._verify(port, attachment, budget)

        self.control.verify_paused.side_effect = verify_when_armed
        with self.group.open_groups(scope=None) as runtimes, patch.object(
            ethernet_broker_service, "_serve_port", side_effect=track_workers,
        ):
            results = self._serve(runtimes)
            self._assert_retired()

        self.assertEqual(self.calls, self._initial_proofs() + [step for port in self.ports
                                                              for step in (("verify", port), ("resume", port))])
        self.assertEqual([(item.instance_id, len(item.captures), item.reason) for item in results],
                         [("right", 2, "ports-closed"), ("left", 3, "ports-closed")])
        for result in results:
            for capture in result.captures:
                self.assertTrue(capture.eof)
                exchange, = capture.exchanges
                self.assertEqual(exchange.ingress_frame, offered[capture.port])
                self.assertEqual((exchange.delivery.egress, exchange.delivery.kind), (capture.port, "dns"))

    def test_failed_proof_on_last_participant_prevents_all_resume(self):
        del self.live[self.ports[-1]]
        self._expect_gate_failure(ContainmentRejected)
        self.assertEqual(self.calls, self._initial_proofs())
        self.control.resume_journaled.assert_not_called()

    def test_startup_requires_complete_exact_admitted_ports_before_proof(self):
        previous = self.ports[0]
        wrong_port = replace(previous, guest_mac=b"\x02\x10\x20\x30\x40\x50")
        callback = Mock(return_value=None)
        startup = QemuBatchStartup((wrong_port, *self.ports[1:]), callback)
        self._expect_gate_failure(ContainmentRejected, startup=startup)
        self.assertEqual(self.calls, [])
        callback.assert_not_called()

    def test_callback_cancellation_blocks_fresh_proof_and_every_later_resume(self):
        order = self.ports[::-1]
        first = order[0]

        def after_resume(port, budget):
            self.assertIs(budget, self.budget)
            self.assertEqual(port, first)
            self.assertEqual(self.acknowledged, [first])
            self._assert_no_traffic()
            self.calls.append(("after-resume", port))
            self.cancel.set()

        self._expect_gate_failure(RunCancelled, startup=QemuBatchStartup(order, after_resume))
        self.assertEqual(self.calls, self._initial_proofs() + [
            ("verify", first), ("resume", first), ("after-resume", first),
        ])

    def test_rejects_subset_before_taking_traffic_or_provider_authority(self):
        with self.group.open_groups(scope=None) as runtimes:
            with self.assertRaisesRegex(QemuFrameStreamError, "complete admitted batch"):
                self._serve(runtimes[:1])
            self.control.verify_paused.assert_not_called()
            self.control.resume_journaled.assert_not_called()
            self._assert_no_traffic()
            for item in self.candidates:
                item.broker.shutdown.assert_not_called()
                item.broker.close.assert_not_called()
        self._assert_retired()

    def test_replaced_generation_after_first_ack_refuses_second_resume(self):
        first, second = self.ports[:2]

        def acknowledge_then_replace(port, attachment, budget):
            result = self._acknowledge(port, attachment, budget)
            previous = self.live[second]
            self.live[second] = replace(previous, start_ticks=previous.start_ticks + 1)
            return result

        self.control.resume_journaled.side_effect = acknowledge_then_replace
        self._expect_gate_failure(ContainmentRejected)
        self.assertEqual(self.calls, self._initial_proofs() + [("verify", first), ("resume", first), ("verify", second)])
        self.assertEqual(self.acknowledged, [first])

    def test_cancellation_after_first_ack_stops_before_next_proof_or_resume(self):
        first = self.ports[0]

        def acknowledge_then_cancel(port, attachment, budget):
            result = self._acknowledge(port, attachment, budget)
            self.cancel.set()
            return result

        self.control.resume_journaled.side_effect = acknowledge_then_cancel
        self._expect_gate_failure(RunCancelled)
        self.assertEqual(self.calls, self._initial_proofs() + [("verify", first), ("resume", first)])
        self.assertEqual(self.acknowledged, [first])

    def test_lost_acknowledgement_retires_streams_without_resuming_later_participants(self):
        first, second = self.ports[:2]

        def report_acknowledgements(port, attachment, budget):
            if port == second:
                self._record("resume", port, attachment, budget)
                return False
            return self._acknowledge(port, attachment, budget)

        self.control.resume_journaled.side_effect = report_acknowledgements
        self._expect_gate_failure(RecoveryRequired)
        self.assertEqual(self.calls, self._initial_proofs() + [
            ("verify", first), ("resume", first), ("verify", second), ("resume", second),
        ])
        self.assertEqual(self.acknowledged, [first])

    def test_resume_timeout_requires_recovery_with_original_cause(self):
        first, second = self.ports[:2]
        timeout = TimeoutError("Scripted provider reply elapsed after resume intent")

        def timeout_after_first_ack(port, attachment, budget):
            if port == second:
                self._record("resume", port, attachment, budget)
                raise timeout
            return self._acknowledge(port, attachment, budget)

        self.control.resume_journaled.side_effect = timeout_after_first_ack
        error = self._expect_gate_failure(RecoveryRequired)
        self.assertIs(error.__cause__, timeout)
        self.assertEqual(self.calls, self._initial_proofs() + [
            ("verify", first), ("resume", first), ("verify", second), ("resume", second),
        ])
        self.assertEqual(self.acknowledged, [first])


if __name__ == "__main__":
    unittest.main()
