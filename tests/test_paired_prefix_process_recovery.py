# SPDX-License-Identifier: GPL-3.0-or-later
"""Recover an interrupted paired packet prefix after real controller process death."""

from contextlib import ExitStack, nullcontext
from dataclasses import replace
import multiprocessing
from multiprocessing.connection import Connection
from pathlib import Path
from threading import Event
import unittest
from unittest.mock import patch

from chameleon import network_smoke_store as storage, paired_network_smoke_backend as backend
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome, Phase
from chameleon.evidence_manifest import CoverageStatus
from chameleon.events import EventType
from chameleon.packet_capture_pcap import iter_managed_pcap
from chameleon.paired_dns_capture import PairedDnsCaptureCheckpoint
from chameleon.paired_dns_capture_evidence import PairedPacketPrefix
from chameleon.paired_network_smoke_evidence import read_paired_host_admission
from chameleon.pcap import PCAP_COLLECTOR
from chameleon.smoke_journal import Mutation
from chameleon.virtualization import PreflightError
import test_paired_network_smoke_backend as role_fixture
import test_paired_network_smoke_dns_session as dns_fixture


ANALYSIS, SIMULATOR = dns_fixture.ANALYSIS, dns_fixture.SIMULATOR


def _checkpoint(result):
    # The last frame was outside the final verified batch.
    last = tuple(iter_managed_pcap(result.pcap))[-1]
    return PairedDnsCaptureCheckpoint(
        run_id=result.run_id, before=result.before, after=replace(result.after, before_ns=320, after_ns=321),
        pcap=result.pcap[:last.offset], packet_records=result.packet_records - 1, limit=None,
        packet_auxdata=result.packet_auxdata[:-1],
    )


def _run_to_prefix_commit(root: Path, barrier: Connection) -> None:
    dns = dns_fixture.PairedNetworkSmokeDnsSessionTests()
    stop = dns_fixture._PollingRole.stop
    stage = storage.NetworkSmokeEvidenceStore.stage_packet_prefix

    def cancel_after_batch(budget):
        dns.checkpoint = _checkpoint(dns.result)
        budget.cancellation.set()
        budget.check()

    def fail_after_stop(role, budget):
        stop(role, budget)
        if role.role is SIMULATOR:
            raise PreflightError("Simulator readback failed after the stop acknowledgement")

    def pause_after_commit(store, run_id, prefix):
        stage(store, run_id, prefix)
        barrier.send((run_id, dns.scenario.states, dns.scenario.bootstrap_phase))
        Event().wait(30)
        raise AssertionError("The child was not terminated at the packet prefix barrier")

    with barrier, ExitStack() as stack:
        stack.callback(dns.doCleanups)
        # The parent owns the temporary directory and removes it after recovery.
        with patch.object(role_fixture, "TemporaryDirectory", return_value=nullcontext(root)):
            dns.setUp()
        dns.configure_capture(include_tcp=True)
        stack.enter_context(patch.object(dns, "drain", side_effect=cancel_after_batch))
        stack.enter_context(patch.object(dns_fixture._PollingRole, "stop", new=fail_after_stop))
        stack.enter_context(patch.object(
            storage.NetworkSmokeEvidenceStore, "stage_packet_prefix", new=pause_after_commit,
        ))
        dns.session(capture_tcp=True).run(cancellation=Event())
    raise AssertionError("Unexpected controller return before process death")


class PairedPrefixProcessRecoveryTests(unittest.TestCase):
    def test_process_death_after_prefix_commit_recovers_without_reopening_either_collector(self):
        dns = dns_fixture.PairedNetworkSmokeDnsSessionTests()
        self.addCleanup(dns.doCleanups)
        dns.setUp()
        dns.configure_capture(include_tcp=True)
        scenario = dns.scenario
        expected = PairedPacketPrefix.from_checkpoint(_checkpoint(dns.result), include_tcp=True)
        context = multiprocessing.get_context("spawn")
        receiver, sender = context.Pipe(duplex=False)
        with receiver, sender:
            child = context.Process(target=_run_to_prefix_commit, args=(scenario.root, sender))
            child.start()
            sender.close()
            try:
                self.assertTrue(receiver.poll(15), "Controller never reached the durable packet prefix barrier")
                try:
                    run_id, states, phase = receiver.recv()
                except EOFError:
                    self.fail("Controller exited before confirming the durable packet prefix")
                self.assertEqual(run_id, scenario.run_id)
                self.assertEqual(states, {ANALYSIS: "off", SIMULATOR: "off"})
                self.assertEqual(phase, "ready")
                stage = scenario.evidence / ".network-smoke" / run_id
                path = stage / "paired-dns.stage"
                original = path.read_bytes()
                self.assertEqual(original, expected.metadata_bytes + expected.pcap)
                admission = storage.NetworkSmokeEvidenceStore(scenario.evidence).staged_simulator_host_admission(run_id)
                self.assertEqual(admission.capture_scope, dns.scope)
                self.assertFalse((stage / "console.stage").exists())
                self.assertFalse((scenario.evidence / run_id).exists())
                child.kill()
                child.join(10)
                self.assertFalse(child.is_alive())
                self.assertNotIn(child.exitcode, (None, 0))
            finally:
                if child.is_alive():
                    child.kill()
                    child.join(10)
                child.close()

        # Restore only the scripted provider's view. All run state comes from disk.
        scenario.states, scenario.bootstrap_phase = states, phase
        controller = scenario.session()._controller(allow_new=False)
        interrupted = controller.get(run_id)
        self.assertIsNone(interrupted.outcome)
        self.assertTrue(interrupted.pending)
        self.assertEqual(controller.events(run_id)[-1].phase, Phase.STOP)
        for role in (ANALYSIS, SIMULATOR):
            journal = scenario.roles[role].journal
            self.assertEqual(journal.acknowledged_operations(run_id)[-2:], (Mutation.RESUME, Mutation.STOP))
            self.assertIsNone(journal.pending())

        with ExitStack() as stack:
            forbidden = []
            for owner, name in (
                (backend, "open_paired_dns_capture"),
                (dns_fixture._PollingRole, "resume"), (dns_fixture._PollingRole, "capture_admitted"),
                (storage.NetworkSmokeEvidenceStore, "reserve"), (storage.NetworkSmokeEvidenceStore, "stage_capture"),
                (storage.NetworkSmokeEvidenceStore, "stage_dns_capture"),
                (storage.NetworkSmokeEvidenceStore, "stage_packet_prefix"),
            ):
                forbidden.append(stack.enter_context(patch.object(
                    owner, name, side_effect=AssertionError(f"Unexpected {name} during recovery"),
                )))
            record = scenario.session().recover()
            self.assertIsNotNone(record)
            self.assertEqual((record.run_id, record.outcome, record.exit_code), (run_id, Outcome.INTERRUPTED, None))
            self.assertEqual((record.cleanup, record.evidence), (CleanupStatus.VERIFIED, EvidenceStatus.UNAVAILABLE))
            self.assertFalse(record.pending or record.publication_pending)
            bundle = scenario.bundle()
            self.assertIsNone(scenario.session().recover())
            self.assertEqual(scenario.bundle().manifest.sha256, bundle.manifest.sha256)
            for boundary in forbidden:
                boundary.assert_not_called()

        self.assertEqual(scenario.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        self.assertEqual(scenario.mutations, [
            (ANALYSIS, Mutation.DEFINE_BLANK), (ANALYSIS, Mutation.RESET),
            (SIMULATOR, Mutation.DEFINE_BLANK), (SIMULATOR, Mutation.RESET),
        ])
        for role in (ANALYSIS, SIMULATOR):
            journal = scenario.roles[role].journal
            self.assertEqual(journal.acknowledged_operations(run_id)[-2:], (Mutation.DEFINE_BLANK, Mutation.RESET))
            self.assertIsNone(journal.pending())
        self.assertEqual(controller.get(run_id), record)
        self.assertEqual(controller.events(run_id)[-1].phase, Phase.PUBLISH)
        self.assertEqual(path.read_bytes(), original)
        self.assertFalse((stage / "console.stage").exists())
        scenario.assert_retained_host_admission(bundle, capture_scope=dns.scope)
        self.assertEqual(read_paired_host_admission(bundle, scenario.lab.provenance), admission)
        self.assertEqual(storage.read_paired_packet_prefix(bundle), expected)
        self.assertEqual(bundle.manifest.evidence_status, EvidenceStatus.UNAVAILABLE)
        self.assertEqual((bundle.manifest.outcome, bundle.manifest.cleanup), (record.outcome, record.cleanup))
        events = bundle.verify()
        self.assertEqual(events, ())
        storage.verify_paired_packet_events(bundle, verified_events=events)
        scopes = [scope for scope in bundle.manifest.coverage if scope.collector_id == PCAP_COLLECTOR.id]
        self.assertEqual({scope.event_type for scope in scopes}, {
            EventType.CONNECTION_ATTEMPT, EventType.CONNECTION_OUTCOME, EventType.DNS_QUERY, EventType.DNS_RESPONSE,
        })
        self.assertEqual({scope.status for scope in scopes}, {CoverageStatus.UNAVAILABLE})
