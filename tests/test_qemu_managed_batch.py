# SPDX-License-Identifier: GPL-3.0-or-later
"""Managed Ethernet lifecycle with scripted provider effects and real SQLite state."""

from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_batch_journal import BatchGeneration, BatchMember, BatchOperation, BatchPhase, QemuBatchJournal
from chameleon.qemu_ethernet_batch import QemuBatchStartup
from chameleon.qemu_managed_batch import ManagedQemuEthernetBatch, StartedBatchPort
from chameleon.qemu_stream_network import QemuFrameStreamError
from chameleon import qemu_managed_batch
import test_qemu_ethernet_groups as group_fixture
from test_network_dns_port import frame_with_length, udp_query
from test_network_policy import DNS_FRONTEND, GHOST, machine_settings
from test_qemu_batch_journal import _GUARD


_RUN = "e" * 32
_DEPLOYMENT = "f" * 64
_OTHER_BOOT = "9e86359d-0eff-45ce-8b1c-96f73e520bb2"


class ManagedQemuBatchTests(unittest.TestCase):
    def setUp(self):
        self.group = group_fixture.QemuEthernetGroupTests()
        self.addCleanup(self.group.doCleanups)
        self.group.setUp()
        bindings = []
        for binding, _ in self.group.groups:
            plan = binding.plan.settings()
            plan["machines"] = [machine for machine in plan["machines"] if machine["network"] is not None]
            bindings.append(replace(binding, plan=validate_network_environment(plan)))
        self.environments = tuple(bindings)
        self.candidates = {}
        self.generations = {}
        for candidate in self.group.all_candidates():
            port = candidate.enrollment.port
            owner = BatchMember(port.instance_id, port.attachment.machine_id, candidate.enrollment.domain_uuid)
            receipt = self.group.receipts[candidate.broker]
            self.candidates[owner] = candidate
            self.generations[owner] = BatchGeneration(receipt.pid, receipt.start_ticks, receipt.argv_sha256)
            candidate.broker.close.side_effect = lambda broker=candidate.broker: setattr(broker.fileno, "return_value", -1)
            self.group.incoming(candidate, eof=True)

        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "batch.sqlite3"
        self.members = tuple(self.candidates)
        self.boot = self.group.namespace.identity.boot_id
        self.provider = Mock(spec=("read_boot_id", "start_paused", "verify_paused", "resume", "stop_verified", "prove_retired"))
        self.provider.read_boot_id.side_effect = lambda _budget: self.boot
        self.provider.start_paused.side_effect = self._start_paused
        self.provider.verify_paused.side_effect = self._verify_paused
        self.provider.resume.side_effect = self._resume
        self.provider.stop_verified.side_effect = self._stop_verified
        self.provider.prove_retired.side_effect = self._prove_retired
        self.effects = []
        self.live = {}
        self.lost_at = None
        self.uncertain_owner = None

    def _journal(self, *, existing_only=False):
        return QemuBatchJournal(
            self.path, deployment_sha256=_DEPLOYMENT, members=self.members, existing_only=existing_only,
        )

    def _managed(self, *, existing_only=False):
        return ManagedQemuEthernetBatch(self._journal(existing_only=existing_only), self.provider, self.environments)

    def _budget(self):
        return Budget(_RUN, monotonic() + 10)

    def _serve(self, *, authorized=True, budget=None, startup=None):
        return self._managed().serve(
            self.group.namespace, budget=self._budget() if budget is None else budget,
            max_ports=len(self.members), max_frames_per_port=3,
            operator_authorized=authorized, startup=startup,
        )

    def _stop(self):
        return self._managed(existing_only=True).stop(budget=self._budget())

    def _qualify_paused(self, *, budget=None, authorized=True, **settings):
        return self._managed().qualify_paused(
            self.group.namespace, budget=self._budget() if budget is None else budget,
            cleanup_seconds=5, operator_authorized=authorized, **settings,
        )

    def _assert_no_traffic(self):
        for candidate in self.candidates.values():
            candidate.broker.recv.assert_not_called()
            candidate.broker.send.assert_not_called()

    def _record_effect(self, intent, operation, budget):
        owner = intent.owner
        self.assertEqual((intent.operation, owner.run_id, owner.boot_id, budget.run_id), (operation, _RUN, self.boot, _RUN))
        # A distinct journal instance must already see committed intent when the provider is invoked.
        witness = self._journal(existing_only=True)
        self.assertEqual(witness.active_run_id(), _RUN)
        current = self._states(witness)[owner.member]
        self.assertEqual(current.owner, owner)
        self.assertEqual(current.pending, intent)
        expected = None if operation is BatchOperation.START_PAUSED else self.generations[owner.member]
        self.assertEqual((current.generation, intent.generation), (expected, expected))
        self.effects.append((operation, owner.member))
        return owner.member

    def _lose_second_effect(self, operation, owner):
        if self.lost_at is operation and sum(prior is operation for prior, _ in self.effects) == 2:
            self.uncertain_owner = owner
            raise TimeoutError("Scripted provider applied the operation and lost its acknowledgement")

    def _start_paused(self, intent, budget):
        member = self._record_effect(intent, BatchOperation.START_PAUSED, budget)
        self.assertNotIn(member, self.live)
        self._assert_no_traffic()
        self.live[member] = "paused"
        self._lose_second_effect(BatchOperation.START_PAUSED, member)
        return StartedBatchPort(self.candidates[member], self.generations[member])

    def _verify_paused(self, owner, generation, port, attachment, budget):
        candidate = self.candidates[owner.member]
        self.assertEqual((owner.run_id, generation, port, attachment, budget.run_id), (
            _RUN, self.generations[owner.member], candidate.enrollment.port, self.group.receipts[candidate.broker], _RUN,
        ))
        self._assert_no_traffic()
        return self.live[owner.member] == "paused"

    def _resume(self, intent, budget):
        member = self._record_effect(intent, BatchOperation.RESUME, budget)
        self.assertEqual(self.live[member], "paused")
        self._assert_no_traffic()
        self.live[member] = "running"
        self._lose_second_effect(BatchOperation.RESUME, member)
        return True

    def _stop_verified(self, intent, budget):
        member = self._record_effect(intent, BatchOperation.STOP, budget)
        self.assertIn(self.live[member], {"paused", "running"})
        self.live[member] = "retired"
        return True

    def _stop_while_brokers_open(self, intent, budget):
        # The provider must still be able to inspect each original QEMU backend.
        for candidate in self.candidates.values():
            self.assertGreaterEqual(candidate.broker.fileno(), 0)
            candidate.broker.shutdown.assert_not_called()
        return self._stop_verified(intent, budget)

    def _prove_retired(self, state, budget):
        self.assertEqual(budget.run_id, _RUN)
        status = self.live.get(state.owner.member)
        return status == "retired" or (status is None and state.pending is None)

    def _states(self, journal=None):
        witness = self._journal(existing_only=True) if journal is None else journal
        return {state.owner.member: state for state in witness.states(_RUN)}

    def _effects(self, operation):
        return [member for kind, member in self.effects if kind is operation]

    def test_scripted_start_resume_and_service_then_verified_stop_from_fresh_manager(self):
        source = self.group.right_ports[0]
        ingress = source.enrollment.port
        request = udp_query(source=machine_settings(self.group.right, GHOST)["address"], target=DNS_FRONTEND,
                            source_mac=ingress.guest_mac, dest_mac=ingress.frontend_mac)
        chunks = iter((frame_with_length(request)[:4], request, b""))

        def receive(_limit):
            self.assertTrue(all(state.phase is BatchPhase.RUNNING and state.pending is None
                                for state in self._states().values()))
            return next(chunks)

        source.broker.recv.side_effect = receive
        with patch.object(qemu_managed_batch, "open_enrolled_qemu_ethernet_environments",
                          wraps=qemu_managed_batch.open_enrolled_qemu_ethernet_environments) as admission:
            results = self._serve()
        self.assertEqual(admission.call_args.kwargs["scope"], "complete")
        self.assertEqual({result.instance_id for result in results}, {binding.instance_id for binding in self.environments})
        self.assertTrue(all(result.reason == "ports-closed" for result in results))
        capture, = (capture for result in results for capture in result.captures if capture.port == ingress)
        exchange, = capture.exchanges
        self.assertEqual((exchange.ingress_frame, exchange.delivery.kind, exchange.delivery.egress), (request, "dns", ingress))
        self.assertEqual(set(self._effects(BatchOperation.START_PAUSED)), set(self.members))
        self.assertEqual(set(self._effects(BatchOperation.RESUME)), set(self.members))
        self.assertEqual(set(self.live.values()), {"running"})
        self.assertEqual(self._journal().active_run_id(), _RUN)
        for candidate in self.candidates.values():
            candidate.broker.close.assert_called_once_with()

        self._stop()
        self._stop()
        self.assertCountEqual(self._effects(BatchOperation.STOP), self.members)
        self.assertEqual(set(self.live.values()), {"retired"})
        self.assertIsNone(self._journal().active_run_id())
        self.assertTrue(all(state.pending is None for state in self._states().values()))

    def test_paused_qualification_retains_exact_verified_roster_only_after_retirement(self):
        self.provider.stop_verified.side_effect = self._stop_while_brokers_open
        with (
            patch.object(qemu_managed_batch, "serve_paused_qemu_ethernet_batch") as serve,
            patch.object(qemu_managed_batch, "open_enrolled_qemu_ethernet_environments",
                         wraps=qemu_managed_batch.open_enrolled_qemu_ethernet_environments) as admission,
        ):
            report, digest = self._qualify_paused(scope="udp-qualification-v1", enrollment_sha256="e" * 64)
        serve.assert_not_called()
        self.assertEqual(admission.call_args.kwargs["scope"], "udp-qualification-v1")
        self.assertEqual(report, {
            "version": 2, "scope": "native-qemu-batch-paused-qualification", "run_id": _RUN,
            "deployment_sha256": _DEPLOYMENT,
            "enrollment_sha256": "e" * 64,
            "instances": [
                {
                    "instance_id": environment.instance_id,
                    "environment_sha256": environment.plan.sha256,
                    "machine_ids": sorted(attachment.machine_id for attachment in environment.attachments),
                }
                for environment in sorted(self.environments, key=lambda value: value.instance_id)
            ],
        })
        witness = self._journal(existing_only=True)
        self.assertEqual(witness.paused_report(_RUN), (report, digest))
        self.assertIsNone(witness.active_run_id())
        self.assertTrue(all(state.phase is BatchPhase.RETIRED for state in witness.states(_RUN)))
        self.assertEqual(self.provider.verify_paused.call_count, len(self.members))
        self.assertEqual(
            [kind for kind, _ in self.effects],
            [BatchOperation.START_PAUSED] * len(self.members) + [BatchOperation.STOP] * len(self.members),
        )
        self.provider.resume.assert_not_called()
        self._assert_no_traffic()
        for candidate in self.candidates.values():
            candidate.broker.close.assert_called_once_with()

    def test_native_paused_qualification_retires_reversed_starts_before_admission(self):
        journal = self._journal()
        namespace = self.group.namespace
        managed = ManagedQemuEthernetBatch(journal, self.provider, self.environments, native_guard_required=True)

        def guarded_start(intent, budget):
            journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=namespace.identity)
            member = intent.owner.member
            # Every individual launch matches its guard. Only the final start contradicts the roster.
            ticks = 99 if member == journal.members[-1] else 100
            generation = replace(self.generations[member], start_ticks=ticks)
            self.generations[member] = generation
            candidate = self.candidates[member]
            self.candidates[member] = replace(candidate, start_ticks=ticks)
            self.group.receipts[candidate.broker] = replace(self.group.receipts[candidate.broker], start_ticks=ticks)
            guard = replace(_GUARD, boot_id=self.boot, pid=generation.pid, start_ticks=ticks,
                            process_inode=1000 + generation.pid, pidfd_inode=2000 + generation.pid)
            journal.record_native_guard(intent, identity=guard, argv_sha256=generation.argv_sha256)
            return self._start_paused(intent, budget)

        self.provider.start_paused.side_effect = guarded_start
        self.provider.stop_verified.side_effect = self._stop_while_brokers_open
        with (
            patch.object(managed, "_verify_retired_environment", return_value=namespace.identity),
            patch.object(qemu_managed_batch, "open_enrolled_qemu_ethernet_environments",
                         wraps=qemu_managed_batch.open_enrolled_qemu_ethernet_environments) as admission,
            self.assertRaisesRegex(RecoveryRequired, "start ticks"),
        ):
            managed.qualify_paused(namespace, budget=self._budget(), cleanup_seconds=5, operator_authorized=True,
                                   enrollment_sha256="e" * 64)
        admission.assert_not_called()
        self.provider.verify_paused.assert_not_called()
        self.provider.resume.assert_not_called()
        self._assert_no_traffic()
        self.assertEqual(self._effects(BatchOperation.START_PAUSED), list(journal.members))
        self.assertEqual(self._effects(BatchOperation.STOP), list(reversed(journal.members)))
        witness = self._journal(existing_only=True)
        self.assertIsNone(witness.active_run_id())
        self.assertIsNone(witness.paused_report(_RUN))
        self.assertTrue(all(state.phase is BatchPhase.RETIRED and state.pending is None for state in witness.states(_RUN)))

    def test_udp_scope_refuses_shaping_before_provider_checks_or_reservation(self):
        environment, *rest = self.environments
        shaped = group_fixture.with_machine_world(environment, GHOST, "slow-internet")
        self.environments = (shaped, *rest)
        managed = self._managed()
        scope = "udp-qualification-v1"
        for operation, settings in (
            (managed.serve, {"max_ports": len(self.members), "max_frames_per_port": 3}),
            (managed.qualify_paused, {"cleanup_seconds": 5}),
        ):
            with self.subTest(operation=operation.__name__), self.assertRaisesRegex(QemuFrameStreamError, "cannot enforce latency"):
                operation(self.group.namespace, budget=self._budget(), operator_authorized=True, scope=scope, **settings)
        self.assertEqual(self.provider.mock_calls, [])
        self.assertIsNone(self._journal().active_run_id())

    def test_cancelled_paused_verification_uses_fresh_cleanup_without_retaining_report(self):
        cancellation = Event()
        self.provider.stop_verified.side_effect = self._stop_while_brokers_open

        def cancel_after_final_proof(*args):
            verified = self._verify_paused(*args)
            if self.provider.verify_paused.call_count == len(self.members):
                cancellation.set()
            return verified

        self.provider.verify_paused.side_effect = cancel_after_final_proof
        with self.assertRaises(RunCancelled):
            self._qualify_paused(budget=replace(self._budget(), cancellation=cancellation))
        for call in self.provider.stop_verified.call_args_list:
            self.assertIsNone(call.args[1].cancellation)
        self.assertCountEqual(self._effects(BatchOperation.STOP), self.members)
        self.provider.resume.assert_not_called()
        self._assert_no_traffic()
        for candidate in self.candidates.values():
            candidate.broker.close.assert_called_once_with()
        witness = self._journal(existing_only=True)
        self.assertIsNone(witness.active_run_id())
        self.assertIsNone(witness.paused_report(_RUN))

    def test_paused_cleanup_lost_ack_stays_active_and_recovery_cannot_retain_report(self):
        def lose_ack(intent, budget):
            confirmed = self._stop_while_brokers_open(intent, budget)
            if self.provider.stop_verified.call_count == 1:
                raise TimeoutError("Controlled lost stop acknowledgement")
            return confirmed

        self.provider.stop_verified.side_effect = lose_ack
        with self.assertRaises(RecoveryRequired):
            self._qualify_paused()
        witness = self._journal(existing_only=True)
        self.assertEqual(witness.active_run_id(), _RUN)
        pending, = (state.pending for state in witness.states(_RUN) if state.pending is not None)
        self.assertIs(pending.operation, BatchOperation.STOP)
        for candidate in self.candidates.values():
            candidate.broker.close.assert_called_once_with()
        self._stop()
        self.assertIsNone(witness.active_run_id())
        self.assertIsNone(witness.paused_report(_RUN))
        self.provider.resume.assert_not_called()
        self._assert_no_traffic()

    def test_paused_qualification_does_not_adopt_or_cleanup_an_existing_run(self):
        witness = self._journal()
        witness.reserve(_RUN, self.boot)
        with self.assertRaises(RecoveryRequired):
            self._qualify_paused()
        self.assertEqual(witness.active_run_id(), _RUN)
        self.assertEqual(self.provider.mock_calls, [])
        self._assert_no_traffic()

    def test_ambiguous_resume_blocks_later_resumes_and_fresh_stop_cleans_known_siblings(self):
        self.lost_at = BatchOperation.RESUME
        with self.assertRaises(RecoveryRequired):
            self._serve()
        resumed = self._effects(BatchOperation.RESUME)
        self.assertEqual(len(resumed), 2)
        uncertain = self.uncertain_owner
        self.assertEqual(resumed[-1], uncertain)
        original = self._states()[uncertain].pending
        self.assertEqual(original.operation, BatchOperation.RESUME)
        self._assert_no_traffic()
        for candidate in self.candidates.values():
            candidate.broker.close.assert_called_once_with()

        with self.assertRaises(RecoveryRequired):
            self._stop()
        siblings = set(self.members) - {uncertain}
        self.assertCountEqual(self._effects(BatchOperation.STOP), siblings)
        self.assertEqual(self.live[uncertain], "running")
        self.assertTrue(all(self.live[sibling] == "retired" for sibling in siblings))
        self.assertEqual(self._states()[uncertain].pending, original)
        self.assertEqual(self._journal().active_run_id(), _RUN)

    def test_ordered_callbacks_observe_durable_ack_before_later_resume_and_traffic(self):
        budget = self._budget()
        order = tuple(reversed(sorted(self.members)))
        ports = tuple(self.candidates[member].enrollment.port for member in order)
        observed = []

        def after_resume(port, current_budget):
            self.assertIs(current_budget, budget)
            index = len(observed)
            self.assertEqual(port, ports[index])
            self.assertEqual(self._effects(BatchOperation.RESUME), list(order[:index + 1]))
            self._assert_no_traffic()
            states = self._states()
            for member in order[:index + 1]:
                self.assertIs(states[member].phase, BatchPhase.RUNNING)
                self.assertIsNone(states[member].pending)
            for member in order[index + 1:]:
                self.assertIs(states[member].phase, BatchPhase.PAUSED)
                self.assertIsNone(states[member].pending)
            observed.append(port)

        def receive(_limit):
            self.assertEqual(tuple(observed), ports)
            return b""

        for candidate in self.candidates.values():
            candidate.broker.recv.side_effect = receive
        results = self._serve(budget=budget, startup=QemuBatchStartup(ports, after_resume))
        self.assertTrue(all(result.reason == "ports-closed" for result in results))
        self.assertEqual(self._effects(BatchOperation.RESUME), list(order))
        self._stop()

    def test_stale_startup_attachment_refuses_before_reservation_or_provider_queries(self):
        first, *rest = (candidate.enrollment.port for candidate in self.candidates.values())
        startup = QemuBatchStartup((replace(first, attachment=replace(first.attachment, generation="stale")), *rest),
                                   Mock(return_value=None))
        with self.assertRaisesRegex(ContainmentRejected, "enrolled attachments"):
            self._serve(startup=startup)
        self.assertEqual(self.provider.mock_calls, [])
        self._assert_no_traffic()
        self.assertIsNone(self._journal(existing_only=True).active_run_id())

    def test_first_paused_port_mismatch_prevents_later_starts_and_preserves_cleanup(self):
        first, *rest = sorted(self.members)
        exact = self.candidates[first].enrollment.port
        stale = replace(exact, guest_mac=b"\x02\x10\x20\x30\x40\x50")
        startup = QemuBatchStartup((stale, *(self.candidates[member].enrollment.port for member in rest)),
                                   Mock(return_value=None))
        with self.assertRaisesRegex(ContainmentRejected, "acknowledged paused guest"):
            self._serve(startup=startup)
        self.assertEqual(self._effects(BatchOperation.START_PAUSED), [first])
        self.provider.verify_paused.assert_not_called()
        self.provider.resume.assert_not_called()
        self.assertIs(self._states()[first].phase, BatchPhase.PAUSED)
        self._assert_no_traffic()
        self._stop()
        self.assertIsNone(self._journal(existing_only=True).active_run_id())

    def test_ambiguous_second_start_prevents_admission_and_known_first_can_stop_after_restart(self):
        self.lost_at = BatchOperation.START_PAUSED
        with self.assertRaises(RecoveryRequired):
            self._serve()
        first, uncertain = self._effects(BatchOperation.START_PAUSED)
        self.assertEqual(uncertain, self.uncertain_owner)
        original = self._states()[uncertain].pending
        self.assertEqual(original.operation, BatchOperation.START_PAUSED)
        self.provider.verify_paused.assert_not_called()
        self.provider.resume.assert_not_called()
        self.group.prove.assert_not_called()
        self._assert_no_traffic()
        self.candidates[first].broker.close.assert_called_once_with()
        self.candidates[uncertain].broker.close.assert_not_called()

        with self.assertRaises(RecoveryRequired):
            self._stop()
        self.assertEqual(self._effects(BatchOperation.STOP), [first])
        self.assertEqual(self.live, {first: "retired", uncertain: "paused"})
        self.assertEqual(self._states()[uncertain].pending, original)
        self.assertEqual(self._journal().active_run_id(), _RUN)

    def test_wrong_boot_refuses_stop_without_changing_original_run(self):
        self._serve()
        states = self._states()
        original_boot, self.boot = self.boot, _OTHER_BOOT
        with self.assertRaises(RecoveryRequired):
            self._stop()
        self.provider.stop_verified.assert_not_called()
        self.assertEqual(self._states(), states)
        self.assertEqual(self._journal().active_run_id(), _RUN)

        self.boot = original_boot
        self._stop()
        self.assertIsNone(self._journal().active_run_id())

    def test_recovery_requires_existing_journal_and_original_run_history(self):
        with self.assertRaises(RecoveryRequired):
            self._stop()
        self.assertFalse(self.path.exists())

        self._journal()
        with self.assertRaises(RecoveryRequired):
            self._stop()
        self.provider.read_boot_id.assert_not_called()
        self.provider.stop_verified.assert_not_called()
        self.provider.prove_retired.assert_not_called()
        self.assertIsNone(self._journal(existing_only=True).active_run_id())

    def test_provider_boot_must_match_pinned_namespace_before_reserving_run(self):
        self.boot = _OTHER_BOOT
        with self.assertRaises(ContainmentRejected):
            self._serve()
        self.provider.start_paused.assert_not_called()
        self.provider.resume.assert_not_called()
        self.assertIsNone(self._journal().active_run_id())

    def test_cancellation_during_acknowledged_resume_preserves_success_and_never_opens_traffic(self):
        cancellation = Event()

        def acknowledge_then_cancel(intent, budget):
            acknowledged = self._resume(intent, budget)
            cancellation.set()
            return acknowledged

        self.provider.resume.side_effect = acknowledge_then_cancel
        with self.assertRaises(RunCancelled):
            self._serve(budget=replace(self._budget(), cancellation=cancellation))
        first, = self._effects(BatchOperation.RESUME)
        states = self._states()
        self.assertIs(states[first].phase, BatchPhase.RUNNING)
        self.assertTrue(all(state.pending is None for state in states.values()))
        self.assertTrue(all(states[member].phase is BatchPhase.PAUSED for member in self.members if member != first))
        self._assert_no_traffic()

        self._stop()
        self.assertCountEqual(self._effects(BatchOperation.STOP), self.members)
        self.assertIsNone(self._journal().active_run_id())

    def test_serve_requires_explicit_authorization_before_mutation(self):
        with self.assertRaises(ContainmentRejected):
            self._serve(authorized=False)
        self.provider.start_paused.assert_not_called()
        self.provider.resume.assert_not_called()
        self.assertIsNone(self._journal().active_run_id())


if __name__ == "__main__":
    unittest.main()
