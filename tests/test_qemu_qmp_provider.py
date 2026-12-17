# SPDX-License-Identifier: GPL-3.0-or-later
"""Managed QMP provider integration over scripted metadata and private frames."""

from contextlib import closing, contextmanager
from dataclasses import replace
import os
import signal
from socket import socket
import sqlite3
from struct import unpack_from
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, call, patch

from chameleon.controller import RecoveryRequired
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.qemu_batch_journal import BatchIntent, BatchOperation, BatchPhase
from chameleon.qemu_guard_identity import QemuGuardIdentity
from chameleon.qemu_managed_batch import ManagedQemuEthernetBatch, QemuPausedStartFailure, QemuPausedStartStage, StartedBatchPort
from chameleon.qemu_qmp_provider import QemuLaunchedGuest, open_qmp_ethernet_batch_provider
import test_qemu_managed_batch as managed_fixture
from test_network_dns_port import frame_with_length, udp_query
from test_network_policy import DNS_FRONTEND, GHOST, machine_settings
from test_qemu_stream_launch import MONITOR_FD


_VERSION = (11, 0, 0)


class QmpEthernetProviderTests(unittest.TestCase):
    def setUp(self):
        self.managed = managed_fixture.ManagedQemuBatchTests()
        self.addCleanup(self.managed.doCleanups)
        self.managed.setUp()
        self.journal = self.managed._journal()
        self.monitors = {member: Mock(spec=socket) for member in self.managed.members}
        for member, candidate in self.managed.candidates.items():
            profile = replace(candidate.profile, expected_monitor_fd=MONITOR_FD)
            self.managed.candidates[member] = replace(candidate, profile=profile)
        self.launches = set()
        self.controls = set()
        self.released = []
        self.failed_owner = None
        self.fail_launch = None
        self.open_control = self.enterContext(patch(
            "chameleon.qemu_qmp_provider.open_journaled_qemu_control", side_effect=self._open_control,
        ))

    def _factory(self, journal=None, *, native_guard_required=False, defer_native_dispatch=False, namespace=None):
        return open_qmp_ethernet_batch_provider(
            self.journal if journal is None else journal,
            namespace=self.managed.group.namespace if namespace is None else namespace,
            launch=self._launch, expected_version=_VERSION, operator_authorized=True, native_guard_required=native_guard_required,
            defer_native_dispatch=defer_native_dispatch,
        )

    @contextmanager
    def _launch(self, intent, budget):
        member = self.managed._record_effect(intent, BatchOperation.START_PAUSED, budget)
        if member == self.fail_launch:
            self.failed_owner = intent.owner
            raise TimeoutError("Scripted launcher lost its provider acknowledgement")
        self.assertNotIn(member, self.launches)
        self.managed.live[member] = "paused"
        self.launches.add(member)
        try:
            yield QemuLaunchedGuest(
                StartedBatchPort(self.managed.candidates[member], self.managed.generations[member]), self.monitors[member],
            )
        finally:
            self.assertNotIn(member, self.controls)
            self.launches.remove(member)
            self.released.append(("launch", member))

    @contextmanager
    def _open_control(
        self, journal, *, start_intent, generation, candidate, monitor, namespace,
        expected_version, budget, operator_authorized,
    ):
        owner = start_intent.owner
        member = owner.member
        self.assertIn(member, self.launches)
        self.assertIs(journal, self.journal)
        self.assertEqual((self.managed._states()[member].pending, budget.run_id), (start_intent, owner.run_id))
        self.assertEqual((generation, candidate, monitor, namespace, expected_version, operator_authorized), (
            self.managed.generations[member], self.managed.candidates[member], self.monitors[member],
            self.managed.group.namespace, _VERSION, True,
        ))
        self.controls.add(member)

        def verify(port, attachment, current_budget):
            self.assertIn(member, self.launches)
            self.assertIn(member, self.controls)
            return self.managed._verify_paused(owner, generation, port, attachment, current_budget)

        def mutate(intent, current_budget):
            self.assertEqual(intent.owner, owner)
            self.assertIn(member, self.launches)
            self.assertIn(member, self.controls)
            if intent.operation is BatchOperation.RESUME:
                self.assertEqual(self.controls, set(self.managed.members))
                return self.managed._resume(intent, current_budget)
            self.assertIs(intent.operation, BatchOperation.STOP)
            self.assertGreater(self.managed.candidates[member].broker.close.call_count, 0)
            return self.managed._stop_verified(intent, current_budget)

        try:
            yield SimpleNamespace(
                verify_paused=verify, resume=mutate, stop_verified=mutate, prove_retired=self.managed._prove_retired,
            )
        finally:
            self.assertIn(member, self.launches)
            self.controls.remove(member)
            self.released.append(("control", member))

    def _manager(self, provider):
        return ManagedQemuEthernetBatch(self.journal, provider, self.managed.environments)

    def _serve(self, manager, *, budget=None):
        return manager.serve(
            self.managed.group.namespace, budget=self.managed._budget() if budget is None else budget,
            max_ports=len(self.managed.members), max_frames_per_port=3, operator_authorized=True,
        )

    def _reserve_recovery(self, *, native_guard_required=False):
        budget = self.managed._budget()
        return budget, self.journal.reserve(budget.run_id, self.managed.boot, native_guard_required=native_guard_required)

    def test_native_start_refuses_substituted_namespace_before_claim_and_launch(self):
        budget = self.managed._budget()
        original = self.managed.group.namespace
        other = PinnedNetworkNamespace(24, 25, replace(original.identity, inode=original.identity.inode + 1))
        owner, *_ = self.journal.reserve(
            budget.run_id, self.managed.boot, native_guard_required=True, native_namespace=original.identity,
        )
        intent = self.journal.begin(owner, BatchOperation.START_PAUSED)
        with (
            patch.object(other, "recheck"),
            self._factory(native_guard_required=True, namespace=other) as provider,
            self.assertRaisesRegex(RecoveryRequired, "namespace"),
        ):
            provider.start_paused(intent, budget)
        self.assertFalse(self.launches)
        self.open_control.assert_not_called()
        self.assertTrue(self.journal.retire_undispatched_native_start(intent))

    def _guard_identity(self, owner):
        generation = self.managed.generations[owner.member]
        return QemuGuardIdentity(
            pid=generation.pid, boot_id=owner.boot_id, start_ticks=generation.start_ticks,
            process_device=17, process_inode=generation.pid + 1, pid_namespace_device=4, pid_namespace_inode=23,
            time_namespace_device=4, time_namespace_inode=24, proc_mount_device=17, proc_mount_inode=1,
            pidfd_device=27, pidfd_inode=generation.pid + 2,
        )

    def test_deferred_native_handoff_requires_exact_guard_receipt_before_qmp(self):
        budget, (owner, *_) = self._reserve_recovery(native_guard_required=True)
        intent = self.journal.begin(owner, BatchOperation.START_PAUSED)

        @contextmanager
        def incomplete_handoff(_intent, _budget):
            yield QemuLaunchedGuest(
                StartedBatchPort(self.managed.candidates[owner.member], self.managed.generations[owner.member]),
                self.monitors[owner.member],
            )

        with (
            patch.object(self, "_launch", incomplete_handoff),
            self._factory(native_guard_required=True, defer_native_dispatch=True) as provider,
            self.assertRaisesRegex(RecoveryRequired, "exact durable guard receipt"),
        ):
            provider.start_paused(intent, budget)

        self.open_control.assert_not_called()
        self.monitors[owner.member].close.assert_called_once_with()
        self.managed.candidates[owner.member].broker.close.assert_called_once_with()
        self.assertIsNone(self.journal.native_guard_dispatch(owner))

    def _record_start_for_recovery(self, owner, *, native=True, receipt=True, acknowledged=False):
        start = self.journal.begin(owner, BatchOperation.START_PAUSED)
        self.journal.claim_start_dispatch(start, native_guard_required=native)
        generation = self.managed.generations[owner.member]
        identity = self._guard_identity(owner)
        if native and receipt:
            self.journal.record_native_guard(start, identity=identity, argv_sha256=generation.argv_sha256)
        if acknowledged:
            self.journal.acknowledge(start, generation=generation)
        return start, identity

    def _mock_guard_absence(self, result=True):
        self.raw_signal = self.enterContext(patch.object(os, "kill", side_effect=AssertionError("Recovery signaled a raw PID")))
        self.pidfd_signal = self.enterContext(patch.object(
            signal, "pidfd_send_signal", side_effect=AssertionError("Absence-only recovery signaled a process"), create=True,
        ))
        return self.enterContext(patch("chameleon.qemu_qmp_provider.prove_qemu_guard_absent", return_value=result))

    def _assert_no_recovery_effects(self):
        self.raw_signal.assert_not_called()
        self.pidfd_signal.assert_not_called()
        self.open_control.assert_not_called()
        self.assertEqual(self.managed.effects, [])
        self.managed._assert_no_traffic()

    def test_reopened_native_stop_uses_exact_absence_proof_without_issuing_qmp(self):
        budget, (owner, *_) = self._reserve_recovery()
        _, identity = self._record_start_for_recovery(owner, acknowledged=True)
        absence = self._mock_guard_absence()
        reopened = self.managed._journal(existing_only=True)
        stop = reopened.begin(owner, BatchOperation.STOP)
        with self._factory(reopened, native_guard_required=True) as provider:
            self.assertIs(provider.stop_verified(stop, budget), True)
            self.assertEqual(self.managed._states(reopened)[owner.member].pending, stop)

        absence.assert_called_once_with(identity, budget)
        reopened.acknowledge(stop)
        self.assertIs(self.managed._states(reopened)[owner.member].phase, BatchPhase.RETIRED)
        self._assert_no_recovery_effects()

    def test_reopened_manager_retires_pending_start_and_stop_after_separate_exact_absence_proofs(self):
        budget, (known, unknown, *_) = self._reserve_recovery()
        _, known_identity = self._record_start_for_recovery(known, acknowledged=True)
        start, unknown_identity = self._record_start_for_recovery(unknown)
        stop = self.journal.begin(known, BatchOperation.STOP)
        absence = self._mock_guard_absence()
        reopened = self.managed._journal(existing_only=True)
        self.assertEqual(self.managed._states(reopened)[unknown.member].pending, start)
        self.assertEqual(self.managed._states(reopened)[known.member].pending, stop)

        with self._factory(reopened, native_guard_required=True) as provider:
            ManagedQemuEthernetBatch(reopened, provider, self.managed.environments).stop(budget=budget)

        self.assertCountEqual(absence.call_args_list, [call(known_identity, budget), call(unknown_identity, budget)])
        self.assertTrue(all(state.phase is BatchPhase.RETIRED and state.pending is None for state in reopened.states(budget.run_id)))
        self.assertIsNone(reopened.active_run_id())
        self._assert_no_recovery_effects()

    def test_reopened_native_manager_retires_start_intent_persisted_before_dispatch(self):
        budget, (owner, *_) = self._reserve_recovery(native_guard_required=True)
        pending = self.journal.begin(owner, BatchOperation.START_PAUSED)
        absence = self._mock_guard_absence()
        reopened = self.managed._journal(existing_only=True)
        original = self.managed._states(reopened)[owner.member]
        self.assertEqual((original.phase, original.pending, original.generation), (BatchPhase.RESERVED, pending, None))
        self.assertIsNone(reopened.native_guard_dispatch(owner))

        with patch.object(self, "_launch", side_effect=AssertionError("Recovery dispatched a guest")) as launch:
            with self._factory(reopened) as generic:
                self.assertIs(generic.prove_retired(original, budget), False)
                with self.assertRaises(RecoveryRequired):
                    generic.start_paused(pending, budget)
            self.assertEqual(self.managed._states(reopened)[owner.member], original)

            with self._factory(reopened, native_guard_required=True) as native:
                ManagedQemuEthernetBatch(
                    reopened, native, self.managed.environments, native_guard_required=True,
                ).stop(budget=budget)

        verified = self.managed._journal(existing_only=True)
        self.assertIsNone(verified.active_run_id())
        self.assertTrue(all(state.phase is BatchPhase.RETIRED and state.pending is None
                            for state in verified.states(budget.run_id)))
        settled = self.managed._states(verified)[owner.member]
        self.assertEqual((settled.owner, settled.generation), (owner, None))
        with self.assertRaises(RecoveryRequired):
            verified.claim_start_dispatch(pending, native_guard_required=True)
        launch.assert_not_called()
        absence.assert_not_called()
        self._assert_no_recovery_effects()

    def test_reopened_native_manager_does_not_treat_a_missing_claim_as_unused(self):
        budget, (owner, *_) = self._reserve_recovery(native_guard_required=True)
        pending = self.journal.begin(owner, BatchOperation.START_PAUSED)
        absence = self._mock_guard_absence()
        for sql, parameters in (
            ("DELETE FROM batch_start_dispatch WHERE launch_id = ?", (owner.launch_id,)),
            ("DROP TABLE batch_start_dispatch", ()),
        ):
            with self.subTest(sql=sql):
                with closing(sqlite3.connect(self.managed.path)) as database, database:
                    database.execute(sql, parameters)
                reopened = self.managed._journal(existing_only=True)
                with self._factory(reopened, native_guard_required=True) as native:
                    with self.assertRaises(RecoveryRequired):
                        ManagedQemuEthernetBatch(
                            reopened, native, self.managed.environments, native_guard_required=True,
                        ).stop(budget=budget)
                self.assertEqual(reopened.active_run_id(), budget.run_id)
                self.assertEqual(self.managed._states(reopened)[owner.member].pending, pending)

        absence.assert_not_called()
        self._assert_no_recovery_effects()

    def test_native_recovery_cannot_infer_no_dispatch_for_an_unmarked_reservation(self):
        budget, (owner, *_) = self._reserve_recovery()
        pending = self.journal.begin(owner, BatchOperation.START_PAUSED)
        absence = self._mock_guard_absence()
        reopened = self.managed._journal(existing_only=True)
        original = self.managed._states(reopened)[owner.member]
        with self._factory(reopened, native_guard_required=True) as provider:
            self.assertIs(provider.prove_retired(original, budget), False)
            with self.assertRaises(RecoveryRequired):
                ManagedQemuEthernetBatch(
                    reopened, provider, self.managed.environments, native_guard_required=True,
                ).stop(budget=budget)
        self.assertEqual(self.managed._states(reopened)[owner.member].pending, pending)
        self.assertEqual(reopened.active_run_id(), budget.run_id)
        absence.assert_not_called()
        self._assert_no_recovery_effects()

    def test_unbound_legacy_claim_and_marker_only_start_do_not_call_absence_verifier(self):
        budget, (legacy, marker, *_) = self._reserve_recovery()
        self._record_start_for_recovery(legacy, native=False, acknowledged=True)
        start, _ = self._record_start_for_recovery(marker, receipt=False)
        stop = self.journal.begin(legacy, BatchOperation.STOP)
        absence = self._mock_guard_absence()
        reopened = self.managed._journal(existing_only=True)
        states = self.managed._states(reopened)

        with self._factory(reopened, native_guard_required=True) as provider:
            self.assertIs(provider.stop_verified(stop, budget), False)
            for owner in (legacy, marker):
                self.assertIs(provider.prove_retired(states[owner.member], budget), False)

        absence.assert_not_called()
        self.assertEqual(self.managed._states()[legacy.member].pending, stop)
        self.assertEqual(self.managed._states()[marker.member].pending, start)
        self.assertEqual(self.journal.active_run_id(), budget.run_id)
        self._assert_no_recovery_effects()

    def test_absence_verifier_must_return_literal_true_for_exact_current_state_and_boot(self):
        budget, (owner, *_) = self._reserve_recovery()
        self._record_start_for_recovery(owner, acknowledged=True)
        paused = self.managed._states()[owner.member]
        stop = self.journal.begin(owner, BatchOperation.STOP)
        pending = self.managed._states()[owner.member]
        wrong_budget = replace(budget, run_id="d" * 32)
        absence = self._mock_guard_absence(result=1)
        reopened = self.managed._journal(existing_only=True)

        with self._factory(reopened) as generic_provider:
            self.assertIs(generic_provider.prove_retired(pending, budget), False)
            with self.assertRaises(RecoveryRequired):
                generic_provider.stop_verified(stop, budget)

        changed_identity = replace(self.managed.group.namespace.identity, boot_id=managed_fixture._OTHER_BOOT)
        changed_namespace = PinnedNetworkNamespace(41, 42, changed_identity)
        with patch.object(changed_namespace, "recheck"), self._factory(
            reopened, native_guard_required=True, namespace=changed_namespace,
        ) as provider:
            self.assertIs(provider.prove_retired(pending, budget), False)
            self.assertIs(provider.stop_verified(stop, budget), False)
        absence.assert_not_called()

        with self._factory(reopened, native_guard_required=True) as provider:
            with self.assertRaises(RecoveryRequired):
                provider.prove_retired(pending, wrong_budget)
            with self.assertRaises(RecoveryRequired):
                provider.stop_verified(stop, wrong_budget)
            with self.assertRaises(RecoveryRequired):
                provider.stop_verified(BatchIntent(owner, BatchOperation.RESUME, pending.generation), budget)
            self.assertIs(provider.prove_retired(paused, budget), False)
            absence.assert_not_called()
            self.assertIs(provider.stop_verified(stop, budget), False)
            self.assertIs(provider.prove_retired(pending, budget), False)

        self.assertEqual(absence.call_count, 2)
        self.assertEqual(self.managed._states()[owner.member], pending)
        self.assertEqual(self.journal.active_run_id(), budget.run_id)
        self._assert_no_recovery_effects()

    def test_native_absence_proof_is_refused_if_durable_stop_changes_during_observation(self):
        budget, (owner, *_) = self._reserve_recovery()
        _, identity = self._record_start_for_recovery(owner, acknowledged=True)
        stop = self.journal.begin(owner, BatchOperation.STOP)
        absence = self._mock_guard_absence()
        reopened = self.managed._journal(existing_only=True)

        def settle_during_observation(_identity, _budget):
            self.journal.acknowledge(stop)
            return True

        absence.side_effect = settle_during_observation
        with self._factory(reopened, native_guard_required=True) as provider:
            self.assertIs(provider.stop_verified(stop, budget), False)

        absence.assert_called_once_with(identity, budget)
        self.assertIs(self.managed._states(reopened)[owner.member].phase, BatchPhase.RETIRED)
        self.assertEqual(reopened.active_run_id(), budget.run_id)
        self._assert_no_recovery_effects()

    def test_complete_group_lifecycle_keeps_each_launch_and_monitor_context_through_stop(self):
        offered = {}
        for binding, candidates in self.managed.group.groups:
            candidate = candidates[0]
            port = candidate.enrollment.port
            request = udp_query(source=machine_settings(binding, GHOST)["address"], target=DNS_FRONTEND,
                                source_mac=port.guest_mac, dest_mac=port.frontend_mac)
            offered[port] = request
            chunks = iter((frame_with_length(request)[:4], request, b""))

            def receive(_limit, chunks=chunks):
                self.assertEqual(self.launches, set(self.managed.members))
                self.assertEqual(self.controls, self.launches)
                self.assertTrue(all(state.phase is BatchPhase.RUNNING and state.pending is None
                                    for state in self.managed._states().values()))
                return next(chunks)

            candidate.broker.recv.side_effect = receive

        with self._factory() as provider:
            manager = self._manager(provider)
            results = self._serve(manager)
            replies = {
                capture.port: exchange for result in results for capture in result.captures for exchange in capture.exchanges
            }
            self.assertEqual({result.instance_id for result in results}, {"left", "right"})
            self.assertEqual(replies.keys(), offered.keys())
            for port, exchange in replies.items():
                self.assertEqual((exchange.ingress_frame, exchange.delivery.egress), (offered[port], port))
                expected_flags = 0x8400 if port.instance_id == "left" else 0x8403
                self.assertEqual(unpack_from("!H", exchange.delivery.frame, 44)[0], expected_flags)
            self.assertEqual(self.released, [])

            manager.stop(budget=self.managed._budget())
            self.assertCountEqual(self.managed._effects(BatchOperation.STOP), self.managed.members)
            self.assertEqual(set(self.managed.live.values()), {"retired"})
            self.assertIsNone(self.journal.active_run_id())
            self.assertEqual(self.released, [])

        self.assertFalse(self.launches)
        self.assertFalse(self.controls)
        self.assertEqual(self.open_control.call_count, len(self.managed.members))
        started_members = self.managed._effects(BatchOperation.START_PAUSED)
        self.assertEqual(self.released, [step for member in reversed(started_members)
                                        for step in (("control", member), ("launch", member))])
        with self.assertRaises(RecoveryRequired):
            provider.read_boot_id(self.managed._budget())

    def test_failed_launch_keeps_exact_intent_without_retry_and_can_stop_known_sibling(self):
        first, failed, *_ = self.journal.members
        self.fail_launch = failed
        with self._factory() as provider:
            manager = self._manager(provider)
            with self.assertRaises(RecoveryRequired) as failure:
                self._serve(manager)
            self.assertIsInstance(failure.exception.__cause__, TimeoutError)
            states = self.managed._states()
            pending = states[failed].pending
            self.assertEqual((pending.owner, pending.operation), (self.failed_owner, BatchOperation.START_PAUSED))
            self.assertEqual(self.managed._effects(BatchOperation.START_PAUSED), [first, failed])
            self.assertEqual(self.controls, {first})
            self.assertEqual(self.launches, {first})
            self.managed._assert_no_traffic()

            with self.assertRaises(RecoveryRequired):
                provider.start_paused(pending, self.managed._budget())
            with self.assertRaises(RecoveryRequired):
                self._serve(manager, budget=replace(self.managed._budget(), run_id="d" * 32))
            self.assertEqual(self.managed._effects(BatchOperation.START_PAUSED), [first, failed])
            self.assertEqual(self.managed._states()[failed].pending, pending)

            with self.assertRaises(RecoveryRequired):
                manager.stop(budget=self.managed._budget())
            self.assertEqual(self.managed._effects(BatchOperation.STOP), [first])
            self.assertEqual(self.managed._states()[failed].pending, pending)
            self.assertEqual(self.journal.active_run_id(), pending.owner.run_id)

        self.assertEqual(self.released, [("control", first), ("launch", first)])
        self.managed.group.prove.assert_not_called()
        self.managed._assert_no_traffic()

        reopened = self.managed._journal(existing_only=True)
        with self._factory(reopened) as fresh_provider:
            with self.assertRaises(RecoveryRequired):
                fresh_provider.start_paused(pending, self.managed._budget())
        self.assertEqual(self.managed._effects(BatchOperation.START_PAUSED), [first, failed])
        self.assertEqual(self.managed._states(reopened)[failed].pending, pending)

    def test_failed_control_handoff_retires_both_channels_before_releasing_launch(self):
        first = self.journal.members[0]
        candidate = self.managed.candidates[first]
        monitor = self.monitors[first]
        monitor.fileno.return_value = 712
        monitor.close.side_effect = lambda: setattr(monitor.fileno, "return_value", -1)
        refused = RecoveryRequired("Scripted monitor peer verification failed")
        failed_control = MagicMock()
        failed_control.__enter__.side_effect = refused
        self.open_control.side_effect = None
        self.open_control.return_value = failed_control

        with self._factory() as provider:
            manager = self._manager(provider)
            with self.assertRaises(RecoveryRequired) as failure:
                self._serve(manager)
            self.assertIs(failure.exception, refused)
            candidate.broker.close.assert_called_once_with()
            monitor.close.assert_called_once_with()
            self.assertFalse(self.launches)
            self.assertEqual(self.released, [("launch", first)])
            self.assertFalse(self.controls)
            self.managed._assert_no_traffic()
            self.managed.group.prove.assert_not_called()

            pending = self.managed._states()[first].pending
            self.assertEqual(pending.operation, BatchOperation.START_PAUSED)
            self.assertEqual(self.journal.active_run_id(), pending.owner.run_id)
            self.assertIs(provider.prove_retired(self.managed._states()[first], self.managed._budget()), False)
            with self.assertRaises(RecoveryRequired):
                provider.start_paused(pending, self.managed._budget())
            self.assertEqual(self.managed._effects(BatchOperation.START_PAUSED), [first])
            self.assertEqual(self.managed._states()[first].pending, pending)

        self.assertEqual(self.released, [("launch", first)])
        self.assertEqual(self.managed._states()[first].pending, pending)
        candidate.broker.close.assert_called_once_with()
        monitor.close.assert_called_once_with()

    def test_failed_native_monitor_admission_releases_only_its_launch_before_cleanup(self):
        first, failed, *_ = self.journal.members
        rejected = TimeoutError("Scripted second monitor admission deadline")
        launch = self._launch
        cleanup_budget = self.managed._budget()
        identities = {}

        @contextmanager
        def guarded_launch(intent, budget):
            self.journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=self.managed.group.namespace.identity)
            with launch(intent, budget) as guest:
                identity = self._guard_identity(intent.owner)
                self.journal.record_native_guard(intent, identity=identity, argv_sha256=guest.started.generation.argv_sha256)
                identities[intent.owner.member] = identity
                yield guest

        @contextmanager
        def admit_control(*args, **kwargs):
            if kwargs["start_intent"].owner.member == failed:
                raise rejected
            with self._open_control(*args, **kwargs) as control:
                yield control

        def prove_absence(identity, budget):
            self.assertEqual(identity, identities[failed])
            self.assertIs(budget, cleanup_budget)
            self.assertEqual(self.controls, {first})
            self.assertEqual(self.launches, {first})
            self.assertEqual(self.released, [("launch", failed)])
            return True

        self.open_control.side_effect = admit_control
        absence = self._mock_guard_absence()
        absence.side_effect = prove_absence
        with (
            patch.object(self, "_launch", guarded_launch),
            self._factory(native_guard_required=True, defer_native_dispatch=True) as provider,
        ):
            manager = ManagedQemuEthernetBatch(
                self.journal, provider, self.managed.environments, native_guard_required=True,
            )
            with self.assertRaises(QemuPausedStartFailure) as failure:
                self._serve(manager)
            self.assertIs(failure.exception.stage, QemuPausedStartStage.QMP_ADMISSION)
            self.assertIs(failure.exception.__cause__, rejected)
            states = self.managed._states()
            self.assertEqual(self.released, [("launch", failed)])
            self.assertIs(states[first].phase, BatchPhase.PAUSED)
            self.assertIs(states[failed].pending.operation, BatchOperation.START_PAUSED)
            absence.assert_not_called()

            with patch.object(manager, "_verify_retired_environment", return_value=self.managed.group.namespace.identity):
                manager.stop(budget=cleanup_budget)
            self.assertEqual(self.managed._effects(BatchOperation.STOP), [first])
            self.assertTrue(all(state.phase is BatchPhase.RETIRED and state.pending is None
                                for state in self.managed._states().values()))
            self.assertIsNone(self.journal.active_run_id())
            self.assertEqual(self.released, [("launch", failed)])

        absence.assert_called_once_with(identities[failed], cleanup_budget)
        self.assertEqual(self.released, [("launch", failed), ("control", first), ("launch", first)])
        self.raw_signal.assert_not_called()
        self.pidfd_signal.assert_not_called()
        self.managed._assert_no_traffic()


if __name__ == "__main__":
    unittest.main()
