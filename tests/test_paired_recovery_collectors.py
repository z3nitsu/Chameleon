# SPDX-License-Identifier: GPL-3.0-or-later
"""Recover selected optional evidence from the original paired reservation."""

from contextlib import ExitStack
from threading import Event
import unittest
from unittest.mock import patch

from chameleon import network_smoke_store as storage, paired_network_smoke_backend as backend
from chameleon.console_capture import CaptureEnd, ConsoleCaptureResult
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome
from chameleon.paired_http_console import encode_http_console_row, encode_http_console_source
from chameleon.paired_http_evidence import PairedHttpEvidence
from chameleon.paired_network_smoke_session import PairedNetworkSmokeSession
from chameleon.simulator_paired_console import find_paired_simulator_readiness
from chameleon.smoke_journal import Mutation
from test_http_log import LINE
import test_paired_network_smoke_backend as role_fixture
import test_paired_network_smoke_dns_session as dns_fixture


ANALYSIS, SIMULATOR = role_fixture.ANALYSIS, role_fixture.SIMULATOR


class PairedRecoveryCollectorsTests(unittest.TestCase):
    def setUp(self):
        self.capture = capture = dns_fixture.PairedNetworkSmokeDnsSessionTests()
        self.addCleanup(capture.doCleanups)
        capture.setUp()
        capture.configure_capture(include_tcp=True)
        self.scenario = scenario = capture.scenario
        simulator = scenario.lab.simulator
        insertion = scenario.ready.service.offset
        source = encode_http_console_source(simulator.simulator_boot)
        scenario.prefix = scenario.prefix[:insertion] + source + scenario.prefix[insertion:]
        scenario.ready = find_paired_simulator_readiness(
            scenario.prefix, boot=simulator.simulator_boot, peer=simulator.peer_enrollment,
        )
        raw_console = scenario.prefix + encode_http_console_row(LINE, offset=0)
        self.http_console = ConsoleCaptureResult(
            raw_console, CaptureEnd.EOF, len(raw_console), scenario.paused[SIMULATOR].enrollment.output_identity,
        )
        self.http_evidence = PairedHttpEvidence.from_capture(
            run_id=scenario.run_id, provenance=scenario.lab.provenance, startup_prefix=scenario.prefix,
            capture=self.http_console,
        )
        self.simulator_reads = []
        self.enterContext(patch.object(dns_fixture._PollingRole, "capture_admitted", autospec=True, side_effect=self._read))
        self.enterContext(patch.object(backend, "sleep"))

    def _read(self, role, budget, paused):
        if role.role is ANALYSIS:
            return role_fixture._ScriptedRole.capture_admitted(role, budget, paused)
        self.assertEqual(self.scenario.states, {ANALYSIS: "off", SIMULATOR: "off"})
        self.assertEqual((role.admitted, budget.run_id), (paused, self.scenario.run_id))
        self.simulator_reads.append(budget.run_id)
        return self.http_console

    def _session(self, **selection):
        return PairedNetworkSmokeSession(self.scenario.lab, self.scenario.root, operator_authorized=True, **selection)

    def _start(self, *, cancellation=None):
        return self._session(capture_dns=True, capture_tcp=True, capture_http=True).run(cancellation=cancellation)

    def _stage_files(self):
        directory = self.scenario.evidence / ".network-smoke" / self.scenario.run_id
        records = {}
        for name in ("reservation.json", "paired-dns.stage", "paired-http.stage"):
            path = directory / name
            status = path.stat()
            records[name] = (status.st_dev, status.st_ino, status.st_mtime_ns, path.read_bytes())
        return records

    def _recover(self, expected_evidence):
        original = self._stage_files()
        self.assertEqual(self.capture.open_profiles, [True])
        self.assertEqual(self.simulator_reads, [self.scenario.run_id])
        forbidden = {}
        with ExitStack() as stack:
            for owner, method in (
                (backend, "open_paired_dns_capture"),
                (dns_fixture._PollingRole, "resume"), (dns_fixture._PollingRole, "capture_admitted"),
                (dns_fixture._PollingRole, "wait_for_shutdown"),
                (storage.NetworkSmokeEvidenceStore, "reserve"), (storage.NetworkSmokeEvidenceStore, "stage_capture"),
                (storage.NetworkSmokeEvidenceStore, "stage_dns_capture"),
                (storage.NetworkSmokeEvidenceStore, "stage_http_capture"),
                (storage.NetworkSmokeEvidenceStore, "stage_http_export_rejection"),
            ):
                forbidden[method] = stack.enter_context(patch.object(
                    owner, method, side_effect=AssertionError(f"Unexpected {method} during recovery"),
                ))
            record = self._session().recover()
        for method, boundary in forbidden.items():
            with self.subTest(boundary=method):
                boundary.assert_not_called()
        self.assertIsNotNone(record)
        self.assertEqual(record.run_id, self.scenario.run_id)
        self.assertFalse(record.pending)
        self.assertFalse(record.publication_pending)
        self.assertIs(record.cleanup, CleanupStatus.VERIFIED)
        self.assertIs(record.evidence, expected_evidence)
        self.assertEqual(self._stage_files(), original)
        self.assertTrue(self.scenario.registration.call_args.kwargs["existing_only"])
        bundle = self.scenario.bundle()
        self.assertEqual(storage.read_paired_http_evidence(bundle), self.http_evidence)
        self.assertEqual(storage.read_paired_dns_capture_evidence(
            bundle, expected_scope=self.capture.scope, include_tcp=True,
        ), self.capture.dns_evidence)
        return record

    def test_default_session_recovers_staged_collectors_after_publication_failure(self):
        with patch.object(storage.NetworkSmokeEvidenceStore, "_publish_bundle", side_effect=OSError("publication interrupted")):
            original = self._start()
        self.assertEqual((original.outcome, original.cleanup, original.evidence),
                         (Outcome.COMPLETED, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE))
        self.assertTrue(original.publication_pending)
        self.assertFalse((self.scenario.evidence / self.scenario.run_id).exists())
        previous_mutations = list(self.scenario.mutations)
        recovered = self._recover(EvidenceStatus.COMPLETE)
        self.assertEqual((recovered.outcome, recovered.exit_code), (Outcome.COMPLETED, 0))
        self.assertEqual(self.scenario.mutations, previous_mutations)

    def test_default_session_finishes_remaining_reset_using_staged_partial_collectors(self):
        def fail_before_simulator_reset(role, budget):
            if role.role is SIMULATOR:
                raise OSError("simulator reset unavailable before intent")
            role_fixture._ScriptedRole.reset(role, budget)

        self.scenario.cancel_analysis_after_ack = True
        with patch.object(dns_fixture._PollingRole, "reset", autospec=True, side_effect=fail_before_simulator_reset):
            original = self._start(cancellation=Event())
        self.assertEqual((original.outcome, original.cleanup, original.evidence),
                         (Outcome.CANCELLED, CleanupStatus.FAILED, EvidenceStatus.PARTIAL))
        self.assertTrue(original.pending)
        self.assertEqual(self.scenario.states, {ANALYSIS: "blank", SIMULATOR: "off"})
        self.assertFalse((self.scenario.evidence / self.scenario.run_id).exists())
        previous_mutations = list(self.scenario.mutations)
        recovered = self._recover(EvidenceStatus.PARTIAL)
        self.assertEqual((recovered.outcome, recovered.exit_code), (Outcome.CANCELLED, None))
        self.assertEqual(self.scenario.mutations[len(previous_mutations):], [
            (SIMULATOR, Mutation.DEFINE_BLANK), (SIMULATOR, Mutation.RESET),
        ])
        self.assertEqual(self.scenario.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
