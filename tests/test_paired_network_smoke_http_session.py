# SPDX-License-Identifier: GPL-3.0-or-later
"""Script the paired roles while exercising HTTP session journals and evidence."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
from threading import Event
import unittest
from unittest.mock import Mock, patch, sentinel

from chameleon import paired_cli, paired_network_smoke_backend as backend, paired_network_smoke_session as session
from chameleon.__main__ import main
from chameleon.config import decode_json_object
from chameleon.console_capture import ActiveConsolePrefix, CaptureEnd, ConsoleCaptureResult
from chameleon.controller import CleanupStatus, Controller, EvidenceStatus, Outcome
from chameleon.evidence_manifest import CoverageStatus, canonical_json
from chameleon.events import EventType, HttpResponse, RawReference
from chameleon.http_log import HTTP_LOG_COLLECTOR
from chameleon.network_smoke_evidence import NETWORK_SMOKE_TRACE_COLLECTOR
from chameleon.network_smoke_store import read_paired_http_evidence, verify_paired_http_events
from chameleon.packet_socket_observation import PacketSocketExclusivity, PacketSocketIdentity
from chameleon.paired_http_console import PAIRED_HTTP_CONSOLE_PREFIX, encode_http_console_row, encode_http_console_source
from chameleon.paired_http_evidence import PAIRED_HTTP_CONSOLE_ARTIFACT, PAIRED_HTTP_INDEX, PAIRED_HTTP_LOG_ARTIFACT, PairedHttpEvidence
from chameleon.replay import ReplayError
from chameleon.simulator_paired_console import find_paired_simulator_readiness
from chameleon.smoke_journal import Mutation
from test_http_log import LINE, line
from test_paired_controller_cli import QUALIFICATION_FLAGS
import test_paired_network_smoke_backend as fixture


ANALYSIS, SIMULATOR = fixture.ANALYSIS, fixture.SIMULATOR


class _HttpRole(fixture._ScriptedRole):
    def __init__(self, test, lab, journal, require_mutation):
        super().__init__(test.scenario, lab, journal, require_mutation)
        self.test = test

    def stop(self, budget):
        super().stop(budget)
        self.test.assertIsNone(budget.cancellation)
        self.test.timeline.append(("stop", self.role))

    def capture_admitted(self, budget, paused):
        if self.role is ANALYSIS:
            result = super().capture_admitted(budget, paused)
            self.test.timeline.append(("capture", ANALYSIS))
            return result
        budget.check()
        self.test.assertIsNone(budget.cancellation)
        self.test.assertEqual((budget.run_id, self.admitted, paused), (self.scenario.run_id, paused, self.scenario.paused[SIMULATOR]))
        self.test.assertEqual(self.scenario.states, {ANALYSIS: "off", SIMULATOR: "off"})
        self.test.assertEqual(self.journal.acknowledged_operations(budget.run_id)[-2:], (Mutation.RESUME, Mutation.STOP))
        self.test.assertTrue(self.scenario.roles[ANALYSIS].journal.acknowledged(budget.run_id, Mutation.RESUME))
        self.test.timeline.append(("capture", SIMULATOR))
        self.test.simulator_capture_budgets.append(budget)
        return self.test.simulator_console

    def reset(self, budget):
        super().reset(budget)
        self.test.timeline.append(("reset", self.role))


class PairedNetworkSmokeHttpSessionTests(unittest.TestCase):
    def setUp(self):
        self.scenario = fixture.PairedNetworkSmokeBackendTests()
        self.addCleanup(self.scenario.doCleanups)
        self.scenario.setUp()
        self.timeline = []
        self.simulator_capture_budgets = []
        self.boot = self.scenario.lab.simulator.simulator_boot
        self.peer = self.scenario.lab.simulator.peer_enrollment
        self.base_prefix = self.scenario.prefix
        self.rows = (LINE, line(msec="1735689600.125"))
        self.configure_console()
        self.enterContext(patch.object(session, "PairedDomainControl", side_effect=self.role_control))
        self.grace = self.enterContext(patch.object(backend, "sleep", side_effect=self.relay_grace))

    def configure_console(self, *, include_source=True):
        self.source = encode_http_console_source(self.boot).replace(b"\n", b"\r\n") if include_source else b""
        service = find_paired_simulator_readiness(self.base_prefix, boot=self.boot, peer=self.peer).service.offset
        self.scenario.prefix = self.base_prefix[:service] + self.source + self.base_prefix[service:]
        self.scenario.ready = find_paired_simulator_readiness(self.scenario.prefix, boot=self.boot, peer=self.peer)
        later = self.scenario.prefix
        offset = 0
        for row in self.rows:
            later += encode_http_console_row(row, offset=offset)
            offset += len(row)
        identity = self.scenario.paused[SIMULATOR].enrollment.output_identity
        self.simulator_console = ConsoleCaptureResult(later, CaptureEnd.EOF, len(later), identity)

    def role_control(self, lab, journal, *, operator_authorized, require_mutation):
        self.assertIs(operator_authorized, True)
        role = _HttpRole(self, lab, journal, require_mutation)
        self.scenario.roles[lab.role] = role
        return role

    def relay_grace(self, delay):
        self.assertEqual(self.scenario.states, {ANALYSIS: "off", SIMULATOR: "running"})
        self.assertGreater(delay, 0)
        self.assertLessEqual(delay, backend._HTTP_RELAY_GRACE_SECONDS)
        self.timeline.append(("relay grace",))

    def session(self, *, capture_http=True):
        return session.PairedNetworkSmokeSession(
            self.scenario.lab, self.scenario.root, operator_authorized=True, capture_http=capture_http,
        )

    def assert_http_bundle(self):
        bundle = self.scenario.bundle()
        retained = read_paired_http_evidence(bundle)
        expected = PairedHttpEvidence.from_capture(
            run_id=self.scenario.run_id, provenance=self.scenario.lab.provenance,
            startup_prefix=self.scenario.prefix, capture=self.simulator_console,
        )
        self.assertEqual(retained, expected)
        self.assertEqual(retained.raw_log, b"".join(self.rows))
        self.assertEqual(retained.capture_completeness, "unknown")
        for artifact, original in (
            (PAIRED_HTTP_CONSOLE_ARTIFACT, self.simulator_console.data),
            (PAIRED_HTTP_LOG_ARTIFACT, b"".join(self.rows)), (PAIRED_HTTP_INDEX, expected.index_bytes),
        ):
            self.assertEqual(bundle.inspect(RawReference(artifact, 0, len(original))), original)
        index = decode_json_object(retained.index_bytes)
        self.assertEqual(bundle.inspect(RawReference.from_mapping(index["source"])), self.source)
        self.assertEqual([bundle.inspect(RawReference.from_mapping(row["raw_log"])) for row in index["rows"]], list(self.rows))
        events = bundle.verify()
        http = [event for event in events if event.collector == HTTP_LOG_COLLECTOR]
        self.assertEqual([event.event_type for event in http], [EventType.HTTP_REQUEST, EventType.HTTP_RESPONSE] * 2)
        for request, response, row in zip(http[::2], http[1::2], self.rows, strict=True):
            self.assertEqual(response.payload, HttpResponse(200, request.event_id))
            self.assertEqual(request.raw_ref, response.raw_ref)
            self.assertEqual(bundle.inspect(request.raw_ref), row)
        self.assertEqual({item.status for item in bundle.manifest.coverage if item.collector_id == HTTP_LOG_COLLECTOR.id},
                         {CoverageStatus.PARTIAL})
        trace = [event.event_type for event in events if event.collector == NETWORK_SMOKE_TRACE_COLLECTOR]
        self.assertEqual(trace, [EventType.PROCESS_START, EventType.PROCESS_EXIT, EventType.FIXTURE_EXIT])
        return bundle

    def test_http_session_stages_verified_stopped_console_and_replays_only_with_same_opt_in(self):
        configured = self.session()
        run = configured.run()
        self.assertEqual((run.outcome, run.cleanup, run.evidence, run.exit_code, run.pending),
                         (Outcome.COMPLETED, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE, 0, False))
        self.assertEqual(self.timeline, [
            ("capture", ANALYSIS), ("stop", ANALYSIS), ("relay grace",), ("stop", SIMULATOR),
            ("capture", SIMULATOR), ("reset", ANALYSIS), ("reset", SIMULATOR),
        ])
        self.grace.assert_called_once()
        self.assertEqual(len(self.simulator_capture_budgets), 1)
        self.assert_http_bundle()

        with (
            patch.object(Controller, "run", return_value=sentinel.replayed) as dispatch,
            patch.object(session, "verify_paired_http_events", wraps=verify_paired_http_events) as verify,
        ):
            with self.assertRaisesRegex(ReplayError, "collector policy"):
                self.session(capture_http=False).replay(run.run_id)
            dispatch.assert_not_called()
            verify.assert_not_called()
            self.assertIs(configured.replay(run.run_id), sentinel.replayed)
        dispatch.assert_called_once_with(run.spec, cancellation=None)
        verify.assert_called_once()

    def test_invalid_stopped_http_export_preserves_complete_analysis_evidence_for_replay(self):
        invalid = self.scenario.prefix + PAIRED_HTTP_CONSOLE_PREFIX + b'{"kind":"row"}\n'
        self.simulator_console = replace(self.simulator_console, data=invalid, size_bytes=len(invalid))
        run = self.session().run()
        self.assertEqual((run.outcome, run.cleanup, run.evidence, run.exit_code, run.pending),
                         (Outcome.COMPLETED, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE, 0, False))
        bundle = self.scenario.bundle()
        self.assertEqual([event.event_type for event in bundle.verify()],
                         [EventType.PROCESS_START, EventType.PROCESS_EXIT, EventType.FIXTURE_EXIT])
        self.assertEqual({scope.status for scope in bundle.manifest.coverage if scope.collector_id == HTTP_LOG_COLLECTOR.id},
                         {CoverageStatus.UNAVAILABLE})
        self.assertTrue(any("invalid HTTP access export" in text for text in bundle.manifest.limitations))
        self.assertFalse(any(item.collector_id == HTTP_LOG_COLLECTOR.id for item in bundle.manifest.artifacts))

        def replay(pin):
            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main([
                    "paired", "replay", run.run_id, "--lab", "fixture-lab.json", "--state", str(self.scenario.root),
                    "--capture-http", "--manifest-sha256", pin, *QUALIFICATION_FLAGS,
                ])
            return code, stdout.getvalue(), stderr.getvalue()

        mutations = tuple(self.scenario.mutations)
        successor = replace(run, run_id="5" * 32)
        with (
            patch.object(paired_cli, "load_paired_lab", return_value=self.scenario.lab),
            patch.object(Controller, "run", autospec=True, return_value=successor) as dispatch,
        ):
            code, output, error = replay(bundle.manifest.sha256)
            self.assertEqual((code, error), (0, ""))
            report = json.loads(output)
            self.assertEqual((report["ok"], report["status"], report["replay_of"]), (True, "completed", run.run_id))
            self.assertEqual(report["record"]["run_id"], successor.run_id)
            dispatch.assert_called_once()
            self.assertEqual(dispatch.call_args.args[1:], (run.spec,))
            self.assertIsInstance(dispatch.call_args.kwargs["cancellation"], Event)
            dispatch.reset_mock()

            manifest = bundle.manifest.to_dict()
            manifest["coverage"] = [
                scope.to_dict() for scope in bundle.manifest.coverage
                if (scope.collector_id, scope.event_type) != (HTTP_LOG_COLLECTOR.id, EventType.HTTP_RESPONSE)
            ]
            (self.scenario.evidence / run.run_id / "manifest.json").write_bytes(canonical_json(manifest) + b"\n")
            changed = self.scenario.bundle()
            self.assertNotEqual(changed.manifest.sha256, bundle.manifest.sha256)
            self.assertEqual(changed.verify(), bundle.verify())

            code, output, error = replay(changed.manifest.sha256)
            self.assertEqual((code, output), (1, ""))
            failure = json.loads(error)
            self.assertFalse(failure["ok"])
            self.assertIn("HTTP coverage must be unavailable", failure["error"])
            dispatch.assert_not_called()
        self.assertEqual(tuple(self.scenario.mutations), mutations)

    def test_missing_relay_source_blocks_analysis_resume_and_restores_both_domains(self):
        self.configure_console(include_source=False)
        run = self.session().run()
        self.assertEqual((run.outcome, run.cleanup, run.evidence, run.pending),
                         (Outcome.REJECTED, CleanupStatus.VERIFIED, EvidenceStatus.UNAVAILABLE, False))
        self.assertIn((SIMULATOR, Mutation.RESUME), self.scenario.mutations)
        self.assertNotIn((ANALYSIS, Mutation.RESUME), self.scenario.mutations)
        self.assertEqual(self.scenario.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        self.assertEqual(self.timeline, [("stop", ANALYSIS), ("stop", SIMULATOR), ("reset", ANALYSIS), ("reset", SIMULATOR)])
        self.grace.assert_not_called()
        bundle = self.scenario.bundle()
        self.assertFalse(any(item.collector_id == HTTP_LOG_COLLECTOR.id for item in bundle.manifest.artifacts))
        self.assertEqual({item.status for item in bundle.manifest.coverage if item.collector_id == HTTP_LOG_COLLECTOR.id},
                         {CoverageStatus.UNAVAILABLE})

    def test_http_row_at_the_final_socket_aware_recheck_blocks_analysis_resume(self):
        topology = self.scenario.lab.analysis.topology
        identity = PacketSocketIdentity(topology.analysis_ifindex, 91234, 1000)
        capture = Mock(verify_socket=Mock(return_value=PacketSocketExclusivity(topology.namespace, 240, 241, identity)))

        def reobserve(policy, paused, view, budget, *, first=None, socket_identity=None, **options):
            observed = self.scenario.observe_startup(policy, paused, view, budget, first=first, **options)
            if socket_identity is None:
                return observed
            self.assertEqual(socket_identity, identity)
            self.assertEqual(self.scenario.states, {ANALYSIS: "paused", SIMULATOR: "running"})
            self.assertIsNotNone(first)
            prefix = observed.simulator.prefix
            extended = prefix.data + encode_http_console_row(self.rows[0], offset=0)
            simulator = replace(
                observed.simulator, prefix=ActiveConsolePrefix(prefix.identity, len(extended), extended),
                ready=find_paired_simulator_readiness(extended, boot=self.boot, peer=self.peer),
            )
            return replace(observed, simulator=simulator)

        opted_in = session.PairedNetworkSmokeSession(
            self.scenario.lab, self.scenario.root, operator_authorized=True, capture_dns=True, capture_http=True,
        )
        with (
            patch.object(backend, "observe_paired_startup", side_effect=reobserve) as startup,
            patch.object(backend, "open_paired_dns_capture", return_value=nullcontext(capture)) as arm,
        ):
            run = opted_in.run()
        self.assertEqual((run.outcome, run.cleanup, run.evidence, run.exit_code, run.pending),
                         (Outcome.REJECTED, CleanupStatus.VERIFIED, EvidenceStatus.UNAVAILABLE, None, False))
        self.assertIs(startup.call_args.kwargs["socket_identity"], identity)
        arm.assert_called_once()
        capture.finish.assert_not_called()
        self.assertIn((SIMULATOR, Mutation.RESUME), self.scenario.mutations)
        self.assertNotIn((ANALYSIS, Mutation.RESUME), self.scenario.mutations)
        self.assertEqual(self.timeline, [("stop", ANALYSIS), ("stop", SIMULATOR), ("reset", ANALYSIS), ("reset", SIMULATOR)])
        self.assertEqual(self.simulator_capture_budgets, [])
        bundle = self.scenario.bundle()
        self.assertFalse(any(item.collector_id == HTTP_LOG_COLLECTOR.id for item in bundle.manifest.artifacts))

    def test_cancellation_after_analysis_ack_still_captures_simulator_under_cleanup_budget(self):
        self.scenario.cancel_analysis_after_ack = True
        cancellation = Event()
        run = self.session().run(cancellation=cancellation)
        self.assertTrue(cancellation.is_set())
        self.assertEqual((run.outcome, run.cleanup, run.evidence, run.exit_code, run.pending),
                         (Outcome.CANCELLED, CleanupStatus.VERIFIED, EvidenceStatus.PARTIAL, None, False))
        self.assertEqual(self.timeline, [
            ("stop", ANALYSIS), ("relay grace",), ("stop", SIMULATOR), ("capture", SIMULATOR),
            ("capture", ANALYSIS), ("reset", ANALYSIS), ("reset", SIMULATOR),
        ])
        self.assertEqual(len(self.simulator_capture_budgets), 1)
        self.assertIsNone(self.simulator_capture_budgets[0].cancellation)
        self.assertIsNone(self.assert_http_bundle().manifest.exit_code)
