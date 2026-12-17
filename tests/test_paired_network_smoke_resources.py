# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace
from threading import Event
from unittest.mock import patch

import test_paired_network_smoke_backend as fixture
import test_paired_network_smoke_dns_session as dns_fixture
from chameleon import network_smoke_store as storage
from chameleon import paired_network_smoke_backend as backend, paired_network_smoke_session as session
from chameleon.comparison import compare_bundles
from chameleon.controller import CleanupStatus, Controller, EvidenceStatus, Outcome
from chameleon.evidence_manifest import CoverageStatus
from chameleon.events import ClockBasis, EventType, RawReference
from chameleon.network_smoke_store import PAIRED_RESOURCE_ARTIFACTS, NetworkSmokeEvidenceStore, read_paired_resource_evidence
from chameleon.paired_network_smoke_evidence import read_paired_host_admission
from chameleon.paired_resource_evidence import PAIRED_RESOURCE_COLLECTORS
from chameleon.qemu_resources import QemuResourceError
from chameleon.replay import ReplayError
from test_qemu_resource_capture import observation


_ROLES = (fixture.ANALYSIS, fixture.SIMULATOR)
_POLL_TIMES = (10_000_000_000, 10_400_000_000, 11_100_000_000)


def _pins(scenario):
    return {role: (scenario.paused[role].qemu.pid, scenario.paused[role].qemu.start_ticks) for role in _ROLES}


class PairedNetworkSmokeResourceTests(unittest.TestCase):
    def setUp(self):
        self.scenario = fixture.PairedNetworkSmokeBackendTests()
        self.addCleanup(self.scenario.doCleanups)
        self.scenario.setUp()
        self.pins = _pins(self.scenario)
        self.expected = {role: [] for role in _ROLES}
        self.samples = []
        self.stages = []
        self.unavailable = set()
        self.cancel_after_first = False
        self.now = 0
        self.stage_path = self.scenario.evidence / ".network-smoke" / self.scenario.run_id / "paired-qemu-resources.stage"

        def wait_for_shutdown(role, budget, paused, *, poll=None):
            return self.poll(role, budget, paused, poll=poll)

        self.enterContext(patch.object(fixture._ScriptedRole, "wait_for_shutdown", new=wait_for_shutdown))
        self.enterContext(patch.object(backend, "monotonic_ns", side_effect=lambda: self.now))
        self.inspect = self.enterContext(patch.object(backend, "inspect_qemu_resources", side_effect=self.read_sample))

    def read_sample(self, *, pid, start_ticks):
        self.assertEqual(self.scenario.states, dict.fromkeys(_ROLES, "running"))
        role, = (role for role, pin in self.pins.items() if pin == (pid, start_ticks))
        self.samples.append((role, self.now))
        if role in self.unavailable:
            raise QemuResourceError("No stable scripted proc sample")
        index = _ROLES.index(role)
        sample = observation(pid=pid, start=start_ticks, user=11 + index * 40 + len(self.expected[role]), rss=20 + index * 50)
        self.expected[role].append((self.now, sample))
        return sample

    def poll(self, role, budget, paused, *, poll=None):
        self.assertEqual(role.role, fixture.ANALYSIS)
        self.assertEqual(role.state, "running")
        self.assertEqual(role.admitted, paused)
        if poll is not None:
            for index, timestamp in enumerate(_POLL_TIMES):
                self.now = timestamp
                poll(budget)
                self.stages.append(self.stage_path.read_bytes() if self.stage_path.is_file() else None)
                if index == 0 and self.cancel_after_first:
                    budget.cancellation.set()
                budget.check()
        self.scenario.states[role.role] = "off"
        return True

    def operator_session(self, *, resources=True):
        return session.PairedNetworkSmokeSession(
            self.scenario.lab, self.scenario.root, operator_authorized=True, capture_resources=resources,
        )

    def test_early_sample_cannot_enter_the_private_spool(self):
        stage = NetworkSmokeEvidenceStore.stage_resources
        instant = self.scenario.fixture.before.tap_channels.before.analysis.observed_at_ns
        rejected = []

        def check(store, run_id, capture):
            if not rejected:
                sample = capture.analysis_samples[0][1]
                early = replace(capture, analysis_samples=((instant - 1, sample),))
                with self.assertRaisesRegex(storage.NetworkSmokeStoreError, "predates the qualified link"):
                    stage(store, run_id, early)
                self.assertFalse(self.stage_path.exists())
                rejected.append(run_id)
            stage(store, run_id, capture)

        with patch.object(NetworkSmokeEvidenceStore, "stage_resources", new=check):
            run = self.operator_session().run()
        self.assertEqual(rejected, [run.run_id])
        self.assert_resource_bundle(self.scenario.bundle())

    def test_each_sealed_role_requires_samples_after_qualified_link_inspection(self):
        self.operator_session().run()
        bundle = self.scenario.bundle()
        proof = read_paired_host_admission(bundle, self.scenario.lab.provenance)
        instant = proof.before_start.qualification.link_started_ns
        decode = storage._decode_resources

        def shift_first(raw, **kwargs):
            capture = decode(raw, **kwargs)
            samples = getattr(capture, field)
            if not samples:
                return capture
            return replace(capture, **{field: ((instant - 1, samples[0][1]), *samples[1:])})

        for field in ("analysis_samples", "simulator_samples"):
            with self.subTest(field=field), patch.object(storage, "_decode_resources", side_effect=shift_first):
                with self.assertRaisesRegex(storage.NetworkSmokeStoreError, "predates the qualified link"):
                    read_paired_resource_evidence(bundle)

        with patch.object(storage, "read_paired_host_admission", return_value=replace(proof, role_identities=None)):
            with self.assertRaisesRegex(storage.NetworkSmokeStoreError, "without admitted process generations"):
                read_paired_resource_evidence(bundle)

    def assert_resource_bundle(self, bundle):
        retained = read_paired_resource_evidence(bundle)
        self.assertIsNotNone(retained)
        self.assertEqual((retained.analysis_generation, retained.simulator_generation),
                         (self.pins[fixture.ANALYSIS], self.pins[fixture.SIMULATOR]))
        self.assertEqual((retained.analysis_samples, retained.simulator_samples),
                         tuple(tuple(self.expected[role]) for role in _ROLES))
        events = bundle.verify()
        collectors = set(bundle.manifest.run.collectors)
        coverage = {entry.collector_id: entry.status for entry in bundle.manifest.coverage
                    if entry.event_type is EventType.RESOURCE_SAMPLE}
        artifacts = {entry.artifact_id for entry in bundle.manifest.artifacts}
        for role, collector, artifact in zip(_ROLES, PAIRED_RESOURCE_COLLECTORS, PAIRED_RESOURCE_ARTIFACTS, strict=True):
            self.assertIn((collector.id, collector.version), collectors)
            expected = self.expected[role]
            self.assertIs(coverage[collector.id], CoverageStatus.PARTIAL if expected else CoverageStatus.UNAVAILABLE)
            self.assertEqual(artifact in artifacts, bool(expected))
            observed = [event for event in events if event.collector == collector]
            self.assertEqual(len(observed), len(expected))
            for sequence, (event, (timestamp, sample)) in enumerate(zip(observed, expected, strict=True), 1):
                self.assertEqual(event.source_sequence, sequence)
                self.assertIs(event.event_type, EventType.RESOURCE_SAMPLE)
                self.assertIs(event.observed_at.basis, ClockBasis.MONOTONIC)
                self.assertEqual(event.observed_at.clock_domain, "host-qemu-monotonic")
                self.assertEqual(event.observed_at.timestamp, timestamp)
                self.assertEqual(event.payload.scope, "host")
                self.assertIsNone(event.payload.pid)
                cpu_time = (sample.user_ticks + sample.system_ticks) * 1_000_000_000 // sample.clock_ticks_per_second
                self.assertEqual((event.payload.cpu_time_ns, event.payload.memory_bytes), (cpu_time, sample.rss_bytes))
                self.assertEqual(event.raw_ref.artifact_id, artifact)
                self.assertTrue(bundle.inspect(event.raw_ref).endswith(sample.raw_stat))

    def test_both_pinned_generations_are_throttled_and_staged_before_shutdown(self):
        run = self.operator_session().run()
        self.assertEqual((run.outcome, run.exit_code, run.cleanup, run.evidence, run.pending),
                         (Outcome.COMPLETED, 0, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE, False))
        self.assertEqual(self.samples, [(role, timestamp) for timestamp in (_POLL_TIMES[0], _POLL_TIMES[2]) for role in _ROLES])
        first, throttled, last = self.stages
        self.assertTrue(first)
        self.assertEqual(first, throttled)
        self.assertNotEqual(first, last)
        self.assertEqual(self.scenario.states, dict.fromkeys(_ROLES, "blank"))
        self.assert_resource_bundle(self.scenario.bundle())

    def test_resource_failure_is_independent_for_the_other_pinned_role(self):
        self.unavailable.add(fixture.SIMULATOR)
        run = self.operator_session().run()
        self.assertEqual((run.outcome, run.exit_code, run.evidence), (Outcome.COMPLETED, 0, EvidenceStatus.COMPLETE))
        self.assertEqual(len(self.expected[fixture.ANALYSIS]), 2)
        self.assertEqual(self.expected[fixture.SIMULATOR], [])
        self.assertTrue(all(raw is not None for raw in self.stages))
        self.assert_resource_bundle(self.scenario.bundle())

    def test_cancellation_keeps_the_committed_samples_and_verifies_reset(self):
        self.cancel_after_first = True
        cancellation = Event()
        run = self.operator_session().run(cancellation=cancellation)
        self.assertTrue(cancellation.is_set())
        self.assertEqual((run.outcome, run.exit_code, run.cleanup, run.evidence, run.pending),
                         (Outcome.CANCELLED, None, CleanupStatus.VERIFIED, EvidenceStatus.PARTIAL, False))
        self.assertEqual(self.samples, [(role, _POLL_TIMES[0]) for role in _ROLES])
        self.assertEqual(self.scenario.states, dict.fromkeys(_ROLES, "blank"))
        self.assert_resource_bundle(self.scenario.bundle())

    def test_recovery_reconstructs_qualified_tap_and_role_pins_before_initial_stage(self):
        scenario = self.scenario
        operator = session.PairedNetworkSmokeSession(
            scenario.lab, scenario.root, operator_authorized=True, capture_dns=True, capture_resources=True,
        )
        with patch.object(NetworkSmokeEvidenceStore, "stage_simulator_readiness", side_effect=OSError("storage unavailable")):
            blocked = operator.run()
        self.assertTrue(blocked.publication_pending)
        self.assertFalse(self.stage_path.with_name("simulator-startup.stage").exists())
        mutations = tuple(scenario.mutations)
        recovered = self.operator_session(resources=False).recover()
        self.assertFalse(recovered.pending)
        self.assertEqual(tuple(scenario.mutations), mutations)
        proof = read_paired_host_admission(scenario.bundle(), scenario.lab.provenance)
        self.assertEqual(proof.to_dict()["schema_version"], 4)
        self.assertEqual(proof.before_start.qualification.paused_run_id, scenario.historical_start.run_id)
        topology = scenario.lab.analysis.topology
        self.assertEqual(proof.capture_scope, (topology.namespace, topology.analysis_ifindex))
        self.assertEqual(proof.resource_generations, tuple(_pins(scenario)[role] for role in _ROLES))

    def test_recovery_keeps_legacy_startup_bytes_and_resource_samples(self):
        stage = NetworkSmokeEvidenceStore.stage_simulator_readiness

        def stage_legacy(store, run_id, prefix, *, host_admission):
            if store.staged_simulator_host_admission(run_id) is None:
                self.assertIsNotNone(host_admission.role_identities)
                host_admission = replace(host_admission, role_identities=None)
            return stage(store, run_id, prefix, host_admission=host_admission)

        with (
            # Simulate a historical journal and stage predating qualification pins.
            patch.object(fixture.VerifiedPairedQualification, "record", return_value=None),
            patch.object(NetworkSmokeEvidenceStore, "stage_simulator_readiness", new=stage_legacy),
            patch.object(NetworkSmokeEvidenceStore, "_publish_bundle", side_effect=OSError("interrupted publication")),
        ):
            blocked = self.operator_session().run()
        self.assertTrue(blocked.publication_pending)
        startup = self.stage_path.with_name("simulator-startup.stage")
        staged = startup.read_bytes(), self.stage_path.read_bytes()
        mutations = tuple(self.scenario.mutations)

        recovered = self.operator_session(resources=False).recover()
        self.assertEqual((recovered.run_id, recovered.publication_pending), (blocked.run_id, False))
        self.assertEqual((startup.read_bytes(), self.stage_path.read_bytes()), staged)
        self.assertEqual(tuple(self.scenario.mutations), mutations)
        bundle = self.scenario.bundle()
        self.assertIsNone(read_paired_host_admission(bundle, self.scenario.lab.provenance).resource_generations)
        self.assert_resource_bundle(bundle)

    def test_default_profile_does_not_inspect_qemu_resources(self):
        run = self.operator_session(resources=False).run()
        self.assertEqual((run.outcome, run.evidence), (Outcome.COMPLETED, EvidenceStatus.COMPLETE))
        self.inspect.assert_not_called()
        self.assertFalse(self.stage_path.exists())
        bundle = self.scenario.bundle()
        self.assertTrue(all(event.event_type is not EventType.RESOURCE_SAMPLE for event in bundle.verify()))
        collectors = set(bundle.manifest.run.collectors)
        self.assertTrue(all((collector.id, collector.version) not in collectors for collector in PAIRED_RESOURCE_COLLECTORS))

    def test_replay_requires_the_same_capture_profile_and_reverifies_its_seal(self):
        run = self.operator_session().run()
        cancellation = Event()
        with (
            patch.object(Controller, "run", autospec=True, return_value=run) as dispatch,
            patch.object(session, "read_paired_resource_evidence", wraps=read_paired_resource_evidence) as read,
        ):
            with self.assertRaises(ReplayError):
                self.operator_session(resources=False).replay(run.run_id)
            dispatch.assert_not_called()
            read.assert_not_called()

            self.assertIs(self.operator_session().replay(run.run_id, cancellation=cancellation), run)
            read.assert_called_once()
            self.assertEqual(read.call_args.args[0].manifest.run.experiment_id, run.run_id)
            dispatch.assert_called_once()
            self.assertEqual(dispatch.call_args.args[1], run.spec)
            self.assertIs(dispatch.call_args.kwargs["cancellation"], cancellation)

    def test_comparison_keeps_role_measurements_separate_across_two_sealed_runs(self):
        first = self.operator_session().run()
        baseline = self.scenario.bundle()
        second_fixture = PairedNetworkSmokeResourceTests()
        self.addCleanup(second_fixture.doCleanups)
        with patch.object(fixture.fixture, "_RUN", "fedcba9876543210fedcba9876543210"):
            second_fixture.setUp()
            second = second_fixture.operator_session().run()
            candidate = second_fixture.scenario.bundle()
        self.assertNotEqual(first.run_id, second.run_id)

        by_run = {first.run_id: baseline, second.run_id: candidate}
        measurements = compare_bundles([baseline], [candidate]).to_dict()["resource_measurements"]
        metrics = {"cpu_time_ns", "memory_bytes"}
        expected = {
            (run_id, collector.id, metric)
            for run_id in by_run for collector in PAIRED_RESOURCE_COLLECTORS for metric in metrics
        }
        self.assertEqual({(item["experiment_id"], item["collector_id"], item["metric"]) for item in measurements}, expected)
        self.assertEqual(len(measurements), len(expected))
        for item in measurements:
            bundle = by_run[item["experiment_id"]]
            collector_index = next(i for i, collector in enumerate(PAIRED_RESOURCE_COLLECTORS)
                                   if collector.id == item["collector_id"])
            self.assertEqual(item["observed_samples"], 2)
            for field in ("minimum_reference", "maximum_reference"):
                reference = RawReference.from_mapping(item[field]["raw_ref"])
                self.assertEqual(reference.artifact_id, PAIRED_RESOURCE_ARTIFACTS[collector_index])
                self.assertTrue(bundle.inspect(reference))


class PairedDnsAndResourcesTests(unittest.TestCase):
    def test_combined_profile_drains_dns_before_sampling_on_the_same_running_poll(self):
        dns = dns_fixture.PairedNetworkSmokeDnsSessionTests()
        self.addCleanup(dns.doCleanups)
        dns.setUp()
        scenario = dns.scenario
        pins = _pins(scenario)

        def sample(*, pid, start_ticks):
            role, = (role for role, pin in pins.items() if pin == (pid, start_ticks))
            dns.timeline.append(("resource", role))
            return observation(pid=pid, start=start_ticks)

        with (patch.object(backend, "inspect_qemu_resources", side_effect=sample),
              patch.object(backend, "monotonic_ns", return_value=_POLL_TIMES[0])):
            run = session.PairedNetworkSmokeSession(
                scenario.lab, scenario.root, operator_authorized=True, capture_dns=True, capture_resources=True,
            ).run()
        self.assertEqual((run.outcome, run.exit_code, run.evidence), (Outcome.COMPLETED, 0, EvidenceStatus.COMPLETE))
        beginning = dns.timeline.index(("drain",))
        self.assertEqual(dns.timeline[beginning:beginning + 3], [
            ("drain",), ("resource", fixture.ANALYSIS), ("resource", fixture.SIMULATOR),
        ])
        dns.assert_dns_bundle()
        self.assertIsNotNone(read_paired_resource_evidence(scenario.bundle()))


if __name__ == "__main__":
    unittest.main()
