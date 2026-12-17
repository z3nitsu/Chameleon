# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise interrupted packet collection through paired journals, cleanup and publication."""

from contextlib import contextmanager
from dataclasses import replace
from threading import Event
import unittest
from unittest.mock import Mock, patch

from chameleon import network_smoke_store as storage
from chameleon import paired_network_smoke_backend as backend, paired_network_smoke_session as session
from chameleon.config import ConfigurationError
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome
from chameleon.evidence_manifest import CoverageStatus
from chameleon.events import EventType
from chameleon.network_smoke_evidence import NETWORK_SMOKE_TRACE_COLLECTOR
from chameleon.packet_capture_pcap import iter_managed_pcap
from chameleon.paired_dns_capture import PairedDnsCaptureCheckpoint, PairedDnsCaptureError
from chameleon.pcap import PCAP_COLLECTOR
from chameleon.smoke_journal import Mutation
from chameleon.virtualization import PreflightError
import test_paired_network_smoke_dns_session as dns_fixture
import test_paired_network_smoke_http_session as http_fixture


ANALYSIS, SIMULATOR = dns_fixture.ANALYSIS, dns_fixture.SIMULATOR


class PairedPacketPrefixSessionTests(unittest.TestCase):
    def setUp(self):
        self.dns = dns_fixture.PairedNetworkSmokeDnsSessionTests()
        self.addCleanup(self.dns.doCleanups)
        self.dns.setUp()
        self.scenario = self.dns.scenario
        self.dns.checkpoint = None

    def checkpoint(self):
        # The final frame arrived after the last successful socket recheck.
        result = self.dns.result
        last = tuple(iter_managed_pcap(result.pcap))[-1]
        return PairedDnsCaptureCheckpoint(
            run_id=result.run_id, before=result.before,
            after=replace(result.after, before_ns=result.before.before_ns + 20, after_ns=result.before.before_ns + 21),
            pcap=result.pcap[:last.offset], packet_records=result.packet_records - 1, limit=None,
            packet_auxdata=result.packet_auxdata[:-1],
        )

    def assert_interrupted(self, record, outcome, *, prefix, analysis=True):
        self.assertEqual((record.outcome, record.cleanup, record.exit_code, record.pending),
                         (outcome, CleanupStatus.VERIFIED, None, False))
        self.assertFalse(self.dns.handle_open)
        self.assertEqual(self.scenario.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        bundle = self.scenario.bundle()
        self.scenario.assert_retained_host_admission(bundle, capture_scope=self.dns.scope)
        events = bundle.verify()
        self.assertEqual(bundle.manifest.outcome, outcome)
        self.assertEqual(bundle.manifest.evidence_status, record.evidence)
        self.assertEqual(any(event.collector == NETWORK_SMOKE_TRACE_COLLECTOR for event in events), analysis)
        if analysis:
            self.assertEqual(record.evidence, EvidenceStatus.PARTIAL)
        self.assertFalse(any(event.collector.id == PCAP_COLLECTOR.id for event in events))
        scopes = [scope for scope in bundle.manifest.coverage if scope.collector_id == PCAP_COLLECTOR.id]
        expected = {EventType.DNS_QUERY, EventType.DNS_RESPONSE}
        if self.dns.include_tcp:
            expected.update((EventType.CONNECTION_ATTEMPT, EventType.CONNECTION_OUTCOME))
        self.assertEqual({scope.event_type for scope in scopes}, expected)
        self.assertEqual({scope.status for scope in scopes}, {CoverageStatus.UNAVAILABLE})
        storage.verify_paired_packet_events(bundle, verified_events=events)
        artifacts = {item.artifact_id for item in bundle.manifest.artifacts}
        self.assertTrue(artifacts.isdisjoint({
            storage.DNS_PCAP_ARTIFACT, storage.DNS_METADATA_ARTIFACT,
            storage.TRANSPORT_PCAP_ARTIFACT, storage.TRANSPORT_METADATA_ARTIFACT,
        }))
        pair = {storage.PACKET_PREFIX_PCAP_ARTIFACT, storage.PACKET_PREFIX_METADATA_ARTIFACT}
        if prefix is None:
            self.assertTrue(artifacts.isdisjoint(pair))
        else:
            self.assertTrue(pair <= artifacts)
            retained = storage.read_paired_packet_prefix(bundle)
            self.assertEqual(retained.pcap, prefix.pcap)
            self.assertEqual(retained.packet_auxdata, prefix.packet_auxdata)
            self.assertEqual((retained.before, retained.after), (prefix.before, prefix.after))
            self.assertEqual((retained.packet_records, retained.include_tcp), (prefix.packet_records, self.dns.include_tcp))
            self.assertNotEqual(retained.pcap, self.dns.result.pcap)

    def test_failed_finish_retains_only_the_last_verified_batch(self):
        self.dns.checkpoint = checked = self.checkpoint()
        with patch.object(self.dns, "finish", side_effect=PairedDnsCaptureError("final statistics unavailable")) as finish:
            record = self.dns.session().run()
        finish.assert_called_once()
        self.assert_interrupted(record, Outcome.FAILED, prefix=checked)

    def _observe_drain(self, checked):
        original = self.dns.drain

        def drain(budget):
            if self.scenario.states[ANALYSIS] == "running":
                return original(budget)
            budget.check()
            self.assertTrue(self.dns.handle_open)
            self.assertEqual(self.scenario.states[ANALYSIS], "off")
            self.dns.checkpoint = checked
            return False

        self.enterContext(patch.object(self.dns, "drain", side_effect=drain))

    def test_socket_sample_cannot_precede_qualified_link_admission(self):
        stage = storage.NetworkSmokeEvidenceStore._stage_packet_sample
        rejected = []

        def check(store, run_id, evidence):
            early = replace(evidence, before=replace(evidence.before, before_ns=80, after_ns=81))
            with self.assertRaisesRegex(storage.NetworkSmokeStoreError, "predates the qualified link"):
                stage(store, run_id, early)
            rejected.append(run_id)
            stage(store, run_id, evidence)

        with patch.object(storage.NetworkSmokeEvidenceStore, "_stage_packet_sample", new=check):
            run = self.dns.session().run()
        self.assertEqual(rejected, [run.run_id])
        self.assertEqual(run.outcome, Outcome.COMPLETED)
        bundle = self.scenario.bundle()
        sample = storage.read_paired_packet_sample(bundle, expected_scope=self.dns.scope)
        early = replace(sample, before=replace(sample.before, before_ns=80, after_ns=81))
        with patch.object(storage, "_decode_dns", return_value=early):
            with self.assertRaisesRegex(storage.NetworkSmokeStoreError, "predates the qualified link"):
                storage.read_paired_packet_sample(bundle, expected_scope=self.dns.scope)

    def test_checkpoint_cancellation_preserves_exact_prefix_before_statistics(self):
        registered = self.dns.session()
        registered._controller(allow_new=True)
        checked = self.checkpoint()
        self._observe_drain(checked)
        cancel = Event()
        calls = []

        def interrupt(prefix, budget):
            calls.append((prefix, budget.cancellation, self.dns.handle_open, self.scenario.states[ANALYSIS]))
            cancel.set()

        record = registered.run(cancellation=cancel, on_packet_checkpoint=interrupt)
        self.assert_interrupted(record, Outcome.CANCELLED, prefix=checked)
        self.assertEqual(calls, [(storage.read_paired_packet_prefix(self.scenario.bundle()), cancel, True, "off")])
        self.assertEqual(self.dns.finish_budgets, [])
        self.assertTrue(self.scenario.registration.call_args.kwargs["existing_only"])

    def test_observing_a_checkpoint_without_cancellation_still_requires_final_statistics(self):
        registered = self.dns.session()
        registered._controller(allow_new=True)
        self._observe_drain(self.checkpoint())
        observed = Mock()
        record = registered.run(on_packet_checkpoint=observed)
        observed.assert_called_once()
        self.assertEqual(record.outcome, Outcome.COMPLETED)
        self.assertEqual(len(self.dns.finish_budgets), 1)
        retained = storage.read_paired_dns_capture_evidence(self.scenario.bundle(), expected_scope=self.dns.scope)
        self.assertEqual(retained.pcap, self.dns.result.pcap)

    def test_missing_checkpoint_cannot_trigger_interruption(self):
        registered = self.dns.session()
        registered._controller(allow_new=True)
        self._observe_drain(None)
        observed = Mock()
        record = registered.run(on_packet_checkpoint=observed)
        observed.assert_not_called()
        self.assertEqual((record.outcome, record.cleanup), (Outcome.COMPLETED, CleanupStatus.VERIFIED))
        self.assertEqual(len(self.dns.finish_budgets), 1)

    def test_observer_failure_cannot_promote_a_prefix_or_retry_during_cleanup(self):
        registered = self.dns.session()
        registered._controller(allow_new=True)
        self._observe_drain(checked := self.checkpoint())
        observer = Mock(side_effect=ConfigurationError("Unexpected exchange"))
        record = registered.run(on_packet_checkpoint=observer)
        observer.assert_called_once()
        self.assert_interrupted(record, Outcome.FAILED, prefix=checked)
        self.assertEqual(self.dns.finish_budgets, [])

    def test_cleanup_after_early_cancellation_never_calls_checkpoint_observer(self):
        registered = self.dns.session()
        registered._controller(allow_new=True)
        self.scenario.cancel_analysis_after_ack = True
        self.dns.checkpoint = self.checkpoint()
        observer = Mock()
        tap = Mock()
        record = registered.run(cancellation=Event(), on_packet_checkpoint=observer, on_tap_sample=tap)
        observer.assert_not_called()
        tap.assert_not_called()
        self.assertEqual((record.outcome, record.cleanup), (Outcome.CANCELLED, CleanupStatus.VERIFIED))
        self.assertEqual(len(self.dns.finish_budgets), 1)
        self.assertIsNone(self.dns.finish_budgets[0].cancellation)

    def test_live_feature_refusal_prevents_trigger_and_still_retires_the_pair(self):
        registered = self.dns.session()
        registered._controller(allow_new=True)
        sample, checkpoint = Mock(), Mock()
        with patch.object(backend, "observe_live_tap_features", side_effect=PreflightError("unavailable")) as probe:
            record = registered.run(on_tap_sample=sample, on_packet_checkpoint=checkpoint)
        probe.assert_called_once()
        sample.assert_not_called()
        checkpoint.assert_not_called()
        self.assertEqual((record.outcome, record.cleanup, record.pending), (Outcome.FAILED, CleanupStatus.VERIFIED, False))
        self.assertFalse(self.dns.handle_open)
        self.assertEqual(self.scenario.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        self.scenario.bundle().verify()

    def test_observer_cannot_initialize_a_new_deployment_or_select_a_missing_collector(self):
        observed = Mock()
        with self.assertRaises(ConfigurationError):
            self.dns.session().run(on_tap_sample=observed)
        with self.assertRaises(ConfigurationError):
            self.dns.session().run(on_tap_sample=True, on_packet_checkpoint=observed)
        with self.assertRaises(ConfigurationError):
            self.dns.session().run(on_tap_sample=observed, on_packet_checkpoint=observed)
        for active, observer in (
            (self.scenario.session(), observed), (self.dns.session(), True), (self.dns.session(), observed),
        ):
            with self.subTest(observer=observer), self.assertRaises(ConfigurationError):
                active.run(on_packet_checkpoint=observer)
        observed.assert_not_called()
        self.assertEqual(list(self.scenario.root.iterdir()), [])
        self.assertEqual(self.scenario.mutations, [])

    def test_failed_context_exit_never_promotes_the_returned_mixed_capture(self):
        self.dns.configure_capture(include_tcp=True)
        self.dns.checkpoint = checked = self.checkpoint()

        @contextmanager
        def fail_exit(*args, **kwargs):
            with self.dns.open_capture(*args, **kwargs) as capture:
                yield capture
            raise PairedDnsCaptureError("scripted final namespace recheck failure")

        with patch.object(backend, "open_paired_dns_capture", side_effect=fail_exit):
            record = self.dns.session(capture_tcp=True).run()
        self.assertEqual(len(self.dns.finish_budgets), 1)
        self.assert_interrupted(record, Outcome.FAILED, prefix=checked)

    def cancel_with_http(self, checked):
        http = http_fixture.PairedNetworkSmokeHttpSessionTests()
        http.scenario = self.scenario
        http.timeline, http.simulator_capture_budgets = [], []
        simulator = self.scenario.lab.simulator
        http.boot, http.peer = simulator.simulator_boot, simulator.peer_enrollment
        http.base_prefix = self.scenario.prefix
        http.rows = (http_fixture.LINE, http_fixture.line(msec="1735689600.125"))
        http.configure_console()
        self.scenario.cancel_analysis_after_ack = True
        finish = self.dns.finish

        def interrupted_finish(budget):
            finish(budget)
            self.dns.checkpoint = checked
            raise PairedDnsCaptureError("scripted failure during cleanup")

        with (
            patch.object(session, "PairedDomainControl", side_effect=http.role_control),
            patch.object(backend, "sleep", side_effect=http.relay_grace),
            patch.object(self.dns, "finish", side_effect=interrupted_finish),
        ):
            active = session.PairedNetworkSmokeSession(
                self.scenario.lab, self.scenario.root, operator_authorized=True, capture_dns=True, capture_http=True,
            )
            record = active.run(cancellation=Event())
        self.assertEqual(len(self.dns.finish_budgets), 1)
        self.assertIsNone(self.dns.finish_budgets[0].cancellation)
        return record, http

    def test_cancelled_finish_preserves_independent_http_and_analysis_evidence(self):
        checked = self.checkpoint()
        record, http = self.cancel_with_http(checked)
        self.assert_interrupted(record, Outcome.CANCELLED, prefix=checked)
        http.assert_http_bundle()

    def test_lost_prefix_acknowledgement_does_not_block_independent_http_staging(self):
        checked = self.checkpoint()
        stage = storage.NetworkSmokeEvidenceStore.stage_packet_prefix

        def lose_acknowledgement(store, run_id, prefix):
            stage(store, run_id, prefix)
            raise OSError("scripted lost acknowledgement after durable prefix commit")

        with patch.object(storage.NetworkSmokeEvidenceStore, "stage_packet_prefix", new=lose_acknowledgement):
            pending, http = self.cancel_with_http(checked)
        self.assertEqual((pending.cleanup, pending.publication_pending, pending.pending), (CleanupStatus.VERIFIED, True, True))
        self.assertFalse((self.scenario.evidence / pending.run_id).exists())
        mutations = list(self.scenario.mutations)
        self.dns.checkpoint = None
        recovered = self.scenario.session().recover()
        self.assertEqual(self.scenario.mutations, mutations)
        self.assertEqual(recovered.run_id, pending.run_id)
        self.assert_interrupted(recovered, Outcome.CANCELLED, prefix=checked)
        http.assert_http_bundle()

    def test_failed_stop_leaves_prefix_for_fresh_recovery_without_reopening_capture(self):
        checked = self.checkpoint()
        stop = dns_fixture._PollingRole.stop

        def cancel_after_batch(budget):
            self.dns.checkpoint = checked
            budget.cancellation.set()
            budget.check()

        def fail_after_stop(role, budget):
            stop(role, budget)
            if role.role is SIMULATOR:
                raise PreflightError("scripted readback failure after acknowledged simulator stop")

        with (
            patch.object(self.dns, "drain", side_effect=cancel_after_batch),
            patch.object(dns_fixture._PollingRole, "stop", new=fail_after_stop),
        ):
            pending = self.dns.session().run(cancellation=Event())
        self.assertEqual((pending.outcome, pending.cleanup, pending.pending), (Outcome.CANCELLED, CleanupStatus.FAILED, True))
        self.assertFalse(self.dns.handle_open)
        self.assertFalse((self.scenario.evidence / pending.run_id).exists())
        self.dns.checkpoint = None
        recovered = self.scenario.session().recover()
        self.assertEqual(recovered.run_id, pending.run_id)
        self.assertEqual(self.dns.open_profiles, [False])
        self.assertEqual(self.dns.finish_budgets, [])
        self.assert_interrupted(recovered, Outcome.CANCELLED, prefix=checked, analysis=False)

    def test_unadmitted_resume_discards_even_a_well_formed_checkpoint(self):
        self.scenario.cancel_analysis_before_intent = True
        self.dns.checkpoint = self.checkpoint()
        record = self.dns.session().run(cancellation=Event())
        self.assertNotIn((ANALYSIS, Mutation.RESUME), self.scenario.mutations)
        self.assertEqual(self.dns.finish_budgets, [])
        self.assert_interrupted(record, Outcome.CANCELLED, prefix=None, analysis=False)

    def test_failed_finish_without_a_checkpoint_does_not_invent_a_prefix(self):
        with patch.object(self.dns, "finish", side_effect=PairedDnsCaptureError("no verified batch")) as finish:
            record = self.dns.session().run()
        finish.assert_called_once()
        self.assert_interrupted(record, Outcome.FAILED, prefix=None)
