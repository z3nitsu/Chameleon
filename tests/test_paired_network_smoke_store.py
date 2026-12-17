# SPDX-License-Identifier: GPL-3.0-or-later
"""Seal synthetic paired evidence through the real private spool and bundle."""

import unittest
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from unittest.mock import patch

from chameleon import network_smoke_store as storage
from chameleon.config import decode_json_object
from chameleon.console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from chameleon.controller import Budget, CleanupStatus, EvidenceStatus, Outcome, RunRecord, RunSpec
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import MAX_EVENT_BYTES, EvidenceError, canonical_json
from chameleon.events import EventType, RawReference
from chameleon.fixture_receipts import FixtureId
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_SHA256
from chameleon.paired_host_admission import PairedHostAdmission
from chameleon.paired_network_smoke_evidence import (
    PAIRED_ENROLLMENT_ARTIFACT,
    PAIRED_ENROLLMENT_COLLECTOR,
    PAIRED_STARTUP_ARTIFACT,
    PAIRED_STARTUP_COLLECTOR,
    PAIRED_STARTUP_INDEX,
    read_paired_host_admission,
    verify_paired_network_smoke_readiness,
)
from chameleon.paired_qdisc_console import encode_paired_qdisc_sample
from chameleon.paired_qdisc_evidence import PAIRED_QDISC_COLLECTOR, PAIRED_QDISC_CONSOLE, PAIRED_QDISC_INDEX
from chameleon.paired_run_journal import PairedBeforeStart, PairedSimulatorReady
from chameleon.qdisc_statistics import QdiscCounterDelta
from chameleon.simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from chameleon.simulator_paired_console import find_paired_simulator_readiness
from chameleon.simulator_qdisc_sample import SimulatorQdiscSample
from chameleon.smoke_journal import ProcessGeneration, SmokeRunIdentity
from chameleon.worlds import load_world
from test_network_smoke_definition import BOOT as ANALYSIS_BOOT, PAIRED_IMAGE, PEER as ANALYSIS_PEER, ZERO_NIC_IMAGE, inputs
from test_network_smoke_evidence import result, transcript
from test_network_smoke_store import DEPLOYMENT, EXAMPLES, RUN
from test_paired_qdisc_console import _NAMESPACE, _OBSERVATION, _listing
from test_paired_run_journal import launch_record
from test_simulator_paired_console import link_frame, ready_frame
from test_simulator_paired_definition import BOOT, BOOT_POLICY, IMAGE, PEER, bind


DEFAULT_GENERATIONS = ((100, 200), (101, 201))
HOST_BOOT = "11111111-2222-4333-8444-555555555555"


def _read_artifact(bundle, artifact_id):
    artifact = next(item for item in bundle.manifest.artifacts if item.artifact_id == artifact_id)
    return bundle.inspect(RawReference(artifact_id, 0, artifact.size_bytes))


class PairedNetworkSmokeStoreTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.store = storage.NetworkSmokeEvidenceStore(self.root)
        self.stage = self.root / ".network-smoke" / RUN
        analysis_binding, _ = inputs(paired=True)
        self.provenance = storage.PairedNetworkSmokeProvenance(
            deployment_sha256=DEPLOYMENT, pair_enrollment_sha256="3" * 64,
            analysis=storage.PairedNetworkSmokeRole.from_binding(analysis_binding, ANALYSIS_BOOT),
            simulator=storage.PairedNetworkSmokeRole.from_binding(bind(), BOOT_POLICY),
            analysis_image=PAIRED_IMAGE, analysis_peer=ANALYSIS_PEER, simulator_image=IMAGE, simulator_boot=BOOT, simulator_peer=PEER,
        )
        self.world = self.provenance.simulator_boot.world
        self.spec = RunSpec(FixtureId.NETWORK, NETWORK_SMOKE_FIXTURE_SHA256, self.world.sha256, self.world.timeout_seconds)
        self.reservation = {
            "spec": self.spec, "world": self.world, "lab_binding_sha256": DEPLOYMENT,
            "vm_uuid": analysis_binding.domain_uuid, "snapshot_name": analysis_binding.snapshot_name,
            "baseline_sha256": analysis_binding.snapshot_xml_sha256, "paired": self.provenance,
        }
        self.link = link_frame()[:-1] + b"\r\n"
        self.service = ready_frame()
        self.prefix = b"\xff boot\n" + self.link + b"guest chatter\n" + self.service + b"later output"

    def terminal(self, **changes):
        item = RunRecord(
            RUN, "paired-analysis-lab", DEPLOYMENT, self.spec, "2026-12-08T00:00:00Z", "2026-12-08T00:00:02Z",
            Outcome.COMPLETED, 0, EvidenceStatus.COMPLETE, CleanupStatus.VERIFIED, True, True,
        )
        return replace(item, **changes)

    def _seal_startup_only(self, prefix, *, host_admission=None):
        self.store.reserve(RUN, **self.reservation)
        ready = self.store.stage_simulator_readiness(RUN, prefix, host_admission=host_admission)
        record = self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        return self.store.publish(record), ready

    def _host_admission(
        self, *, retain_role_identities=False, observed_size_bytes=None, generations=DEFAULT_GENERATIONS, **changes,
    ):
        boot, peer = self.provenance.simulator_boot, self.provenance.simulator_peer
        before = PairedBeforeStart(**({
            "run_id": RUN, "deployment_sha256": DEPLOYMENT,
            "host_boot_id": HOST_BOOT, "world_sha256": self.world.sha256,
            "provider_sha256": "a" * 64, "link_sha256": "b" * 64, "host_policy_sha256": "c" * 64,
            "link_policy_sha256": peer.link_policy_sha256, "simulator_boot_sha256": boot.sha256,
            "simulator_peer_sha256": peer.sha256,
        } | changes))
        parsed = find_paired_simulator_readiness(self.prefix, boot=boot, peer=peer)
        analysis_generation, simulator_generation = generations
        analysis = SmokeRunIdentity(LogIdentity(8, 1), LogIdentity(8, 2), "a" * 64, ProcessGeneration(7, *analysis_generation))
        simulator = SmokeRunIdentity(LogIdentity(9, 1), LogIdentity(9, 2), "b" * 64, ProcessGeneration(8, *simulator_generation))
        ready = PairedSimulatorReady(
            run_id=before.run_id, before_start_sha256=before.sha256, analysis=analysis, simulator=simulator,
            prefix=self.prefix, observed_size_bytes=len(self.prefix) if observed_size_bytes is None else observed_size_bytes,
            link_offset=parsed.link.offset, link_length=parsed.link.length,
            service_offset=parsed.service.offset, service_length=parsed.service.length,
        )
        return PairedHostAdmission.from_journal(before, ready, retain_role_identities=retain_role_identities)

    def _reseal_startup(
        self, original, *, prefix, index, prefix_source=PAIRED_STARTUP_COLLECTOR.id, source_version="1", coverage=(),
    ):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        manifest = original.manifest
        metadata = manifest.run.to_dict()
        for collector in metadata["collectors"]:
            if collector["id"] == PAIRED_STARTUP_COLLECTOR.id:
                collector["version"] = source_version
        writer = EvidenceWriter(root, metadata)
        writer.add_artifact(PAIRED_ENROLLMENT_ARTIFACT, PAIRED_ENROLLMENT_COLLECTOR.id, BytesIO(self.provenance.encoded()))
        if prefix is not None:
            writer.add_artifact(PAIRED_STARTUP_ARTIFACT, prefix_source, BytesIO(prefix))
        if index is not None:
            writer.add_artifact(PAIRED_STARTUP_INDEX, PAIRED_STARTUP_COLLECTOR.id, BytesIO(index))
        writer.seal(
            ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code,
            cleanup=manifest.cleanup.value, coverage=list(coverage), limitations=list(manifest.limitations),
        )
        bundle = EvidenceBundle.open(root, RUN)
        bundle.verify()
        return bundle

    def test_staged_assessment_matches_retained_bytes_without_reopening_the_spool(self):
        self.store.reserve(RUN, **self.reservation)
        self.store.stage_simulator_readiness(RUN, self.prefix)
        self.store.stage_capture(RUN, result(transcript(0)[0]))
        files = {path.name: path.read_bytes() for path in self.stage.iterdir()}
        reservation = storage._decode_reservation(files["reservation.json"])
        expected = storage._staged_assessment(self.stage, reservation, interrupted=False)
        with patch.object(storage, "_bounded_file", side_effect=AssertionError("reopened stage")):
            observed = storage._staged_assessment(files, reservation, interrupted=False)
            self.assertEqual(observed, expected)
            for name in ("console.stage", "simulator-startup.stage"):
                with self.subTest(name=name), self.assertRaises(EvidenceError):
                    storage._staged_assessment(files | {name: files[name] + b"x"}, reservation, interrupted=False)
        self.assertEqual(self.store.publish(self.terminal()).verify(), observed.events)

    def test_replay_source_pin_survives_paired_spool_reopen_and_publication(self):
        source_id = "1" * 32
        source_digest = "2" * 64
        with self.assertRaises(EvidenceError):
            self.store.reserve(RUN, **self.reservation, replay_source_manifest_sha256=source_digest)
        self.assertFalse(self.stage.exists())

        self.store.reserve(RUN, **self.reservation, replay_of=source_id, replay_source_manifest_sha256=source_digest)
        self.store.stage_simulator_readiness(RUN, self.prefix)
        self.store.stage_capture(RUN, result(transcript(0)[0]))
        staged = decode_json_object((self.stage / "reservation.json").read_bytes())
        self.assertEqual((staged["schema_version"], staged["replay_of"], staged["replay_source_manifest_sha256"]),
                         (2, source_id, source_digest))
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        with self.assertRaisesRegex(EvidenceError, "differs"):
            reopened.reserve(RUN, **self.reservation, replay_of=source_id, replay_source_manifest_sha256="3" * 64)
        bundle = reopened.publish(self.terminal())
        self.assertTrue(bundle.verify())
        metadata = bundle.manifest.run.to_dict()
        self.assertEqual((metadata["replay_of"], metadata["replay_source_manifest_sha256"]), (source_id, source_digest))

    def _qdisc_samples(self):
        original = _OBSERVATION.raw_qdisc
        first = SimulatorQdiscSample(_NAMESPACE, 100, 110, _listing(original, bytes_count=100, packets=1))
        last = SimulatorQdiscSample(_NAMESPACE, 200, 210, _listing(original, bytes_count=200, packets=2, drops=1))
        before, after = (
            encode_paired_qdisc_sample(phase, boot=BOOT, peer=PEER, observation=_OBSERVATION, sample=sample)
            for phase, sample in (("before", first), ("after", last))
        )
        self.prefix = self.prefix.replace(self.service, before + self.service)
        admission = self._host_admission(retain_role_identities=True)
        raw = self.prefix + b"\n" + after
        capture = ConsoleCaptureResult(raw, CaptureEnd.EOF, len(raw), admission.role_identities[1].output)
        return admission, capture, before, after

    def test_qdisc_samples_survive_spool_reopen_with_exact_console_and_no_coverage_claim(self):
        admission, capture, before, after = self._qdisc_samples()
        self.store.reserve(RUN, **self.reservation, capture_qdisc=True)
        with self.assertRaisesRegex(EvidenceError, "output identity"):
            self.store.stage_simulator_readiness(RUN, self.prefix)
        self.store.stage_simulator_readiness(RUN, self.prefix, host_admission=admission)
        for invalid in (
            replace(capture, identity=admission.role_identities[0].output),
            replace(capture, end=CaptureEnd.OVERFLOW, size_bytes=len(capture.data) + 1),
        ):
            with self.subTest(invalid=invalid.identity), self.assertRaisesRegex(EvidenceError, "original simulator console"):
                self.store.stage_qdisc_capture(RUN, invalid)
        self.store.stage_qdisc_capture(RUN, capture)
        self.store.stage_capture(RUN, result(transcript(0)[0]))
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        reopened.stage_qdisc_capture(RUN, capture)
        observed = reopened.publish(self.terminal())
        evidence = storage.read_paired_qdisc_evidence(observed)
        self.assertEqual(evidence.observation.delta, QdiscCounterDelta(100, 1, 1))
        self.assertEqual(_read_artifact(observed, PAIRED_QDISC_CONSOLE), capture.data)
        self.assertEqual(evidence.console, capture.data)
        index = decode_json_object(_read_artifact(observed, PAIRED_QDISC_INDEX))
        self.assertEqual(observed.inspect(RawReference.from_mapping(index["before"])), before)
        self.assertEqual(observed.inspect(RawReference.from_mapping(index["after"])), after)
        self.assertFalse(any(item.collector_id == PAIRED_QDISC_COLLECTOR.id for item in observed.manifest.coverage))
        self.assertFalse(any(event.collector.id == PAIRED_QDISC_COLLECTOR.id for event in observed.verify()))
        stage = self.stage / "paired-qdisc.stage"
        staged = stage.read_bytes()
        index_line, newline, console = staged.partition(b"\n")
        altered = decode_json_object(index_line)
        altered["after"]["offset"] -= 1
        stage.write_bytes(canonical_json(altered) + newline + console)
        with self.assertRaisesRegex(EvidenceError, "staged paired qdisc evidence is invalid"):
            reopened.observation(RUN)

    def test_selected_qdisc_collection_with_no_terminal_sample_leaves_no_counter_claim(self):
        admission, capture, _, _ = self._qdisc_samples()
        self.store.reserve(RUN, **self.reservation, capture_qdisc=True)
        self.store.stage_simulator_readiness(RUN, self.prefix, host_admission=admission)
        record = self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        bundle = self.store.publish(record)
        self.assertIsNone(storage.read_paired_qdisc_evidence(bundle))
        with self.assertRaisesRegex(EvidenceError, "after paired evidence publication"):
            self.store.stage_qdisc_capture(RUN, capture)

    def test_qdisc_terminal_sample_must_follow_the_full_admitted_extent(self):
        _, capture, _, after = self._qdisc_samples()
        earlier_extent = len(capture.data) - len(after) + 1
        admission = self._host_admission(retain_role_identities=True, observed_size_bytes=earlier_extent)
        self.store.reserve(RUN, **self.reservation, capture_qdisc=True)
        self.store.stage_simulator_readiness(RUN, self.prefix, host_admission=admission)
        with self.assertRaisesRegex(EvidenceError, "overlaps the simulator output observed at admission"):
            self.store.stage_qdisc_capture(RUN, capture)

    def test_seals_exact_roles_prefix_locators_and_reported_replies_without_network_events(self):
        self.store.reserve(RUN, **self.reservation)
        ready = self.store.stage_simulator_readiness(RUN, self.prefix)
        raw, _, stdout = transcript(0)
        stage = self.store.stage_capture(RUN, result(raw))
        self.assertEqual((stage.exit_code, stage.evidence_status), (0, EvidenceStatus.COMPLETE))
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        self.assertEqual(reopened.stage_simulator_readiness(RUN, self.prefix), ready)
        self.assertEqual(reopened.observation(RUN), stage)
        record = self.terminal()
        self.assertIsNone(reopened.publish_terminal(record, Budget(RUN, monotonic() + 5)))
        bundle = EvidenceBundle.open(self.root, RUN)
        provenance_bytes = _read_artifact(bundle, PAIRED_ENROLLMENT_ARTIFACT)
        self.assertEqual(sha256(provenance_bytes).hexdigest(), "b168e3e232217a1ecd195fa20157c9c3fb2a0b3eecf1eaa75ebcb85f2717e2fb")
        self.assertEqual(sha256((self.stage / "reservation.json").read_bytes()).hexdigest(),
                         "513748d24511ef1870a12a355f0ccbb158c2fe21ea22ca343492e6c8bf4e52e3")
        self.assertEqual(bundle.manifest.sha256, "e12030bfdb218976ebe555f708f3b39b29ee208903768adb4aca30500dc41b82")
        self.assertEqual(storage.read_paired_network_smoke_provenance(bundle), self.provenance)
        self.assertEqual(verify_paired_network_smoke_readiness(bundle, self.provenance), ready)
        self.assertIsNone(read_paired_host_admission(bundle, self.provenance))
        self.assertEqual(provenance_bytes, self.provenance.encoded())
        self.assertEqual(_read_artifact(bundle, PAIRED_STARTUP_ARTIFACT), self.prefix)
        self.assertEqual(_read_artifact(bundle, "fixture-stdout"), stdout)
        dns, http, _ = map(decode_json_object, stdout.splitlines())
        self.assertEqual((dns["rcode"], http["status_code"]), (3, 503))
        index = decode_json_object(_read_artifact(bundle, PAIRED_STARTUP_INDEX))
        self.assertEqual((index["scope"], index["experiment_id"], index["prefix_sha256"]),
                         ("simulator-guest-local-startup", RUN, sha256(self.prefix).hexdigest()))
        self.assertEqual(bundle.inspect(RawReference.from_mapping(index["link"])), self.link)
        self.assertEqual(bundle.inspect(RawReference.from_mapping(index["service"])), self.service)
        self.assertEqual([event.event_type for event in bundle.verify()],
                         [EventType.PROCESS_START, EventType.PROCESS_EXIT, EventType.FIXTURE_EXIT])
        self.assertEqual(set(item.event_type for item in bundle.manifest.coverage), {EventType.PROCESS_START, EventType.PROCESS_EXIT})
        self.assertTrue(any("Independent packet" in item for item in bundle.manifest.limitations))
        self.assertEqual(reopened.publish(record).manifest, bundle.manifest)

    def test_v2_stages_exact_receipt_and_rejects_a_different_receipt_on_retry(self):
        admission = self._host_admission()
        bundle, ready = self._seal_startup_only(self.prefix, host_admission=admission)
        path = self.stage / "simulator-startup.stage"
        staged = path.read_bytes()
        index = _read_artifact(bundle, PAIRED_STARTUP_INDEX)
        wire = decode_json_object(index)
        self.assertEqual((wire["schema_version"], wire["host_admission"]), (2, admission.to_dict()))
        self.assertEqual(staged, index + self.prefix)
        self.assertEqual(read_paired_host_admission(bundle, self.provenance), admission)
        self.assertEqual(verify_paired_network_smoke_readiness(bundle, self.provenance), ready)

        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        self.assertEqual(reopened.stage_simulator_readiness(RUN, self.prefix, host_admission=admission), ready)
        changed = self._host_admission(provider_sha256="9" * 64)
        with self.assertRaises(EvidenceError):
            reopened.stage_simulator_readiness(RUN, self.prefix, host_admission=changed)
        self.assertEqual(path.read_bytes(), staged)

    def test_upgraded_retry_does_not_rewrite_a_committed_v1_index(self):
        self.store.reserve(RUN, **self.reservation)
        ready = self.store.stage_simulator_readiness(RUN, self.prefix)
        path = self.stage / "simulator-startup.stage"
        original = path.read_bytes()
        index, remainder = original.split(b"\n", 1)
        self.assertEqual(remainder, self.prefix)
        self.assertEqual(decode_json_object(index)["schema_version"], 1)

        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        with self.assertRaises(EvidenceError):
            reopened.stage_simulator_readiness(RUN, self.prefix, host_admission=self._host_admission(world_sha256="f" * 64))
        with self.assertRaisesRegex(EvidenceError, "guest-only"):
            reopened.stage_simulator_readiness(
                RUN, self.prefix, host_admission=self._host_admission(qualification=launch_record(HOST_BOOT)),
            )
        self.assertEqual(reopened.stage_simulator_readiness(RUN, self.prefix, host_admission=self._host_admission()), ready)
        self.assertEqual(path.read_bytes(), original)
        bundle = reopened.publish(self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE))
        self.assertEqual(_read_artifact(bundle, PAIRED_STARTUP_INDEX), index + b"\n")
        self.assertIsNone(read_paired_host_admission(bundle, self.provenance))
        self.assertEqual(verify_paired_network_smoke_readiness(bundle, self.provenance), ready)

    def test_capture_scope_round_trips_and_staging_rejects_a_different_reserved_tap(self):
        legacy = self._host_admission()
        self.assertEqual(legacy.to_dict()["schema_version"], 1)
        self.assertNotIn("capture_scope", legacy.to_dict())
        namespace = NetworkNamespaceIdentity(boot_id=legacy.before_start.host_boot_id, device=4, inode=259)
        scope = (namespace, 7)
        self.reservation["dns_scope"] = scope
        admission = replace(legacy, capture_scope=scope)
        self.assertEqual(admission.to_dict()["capture_scope"], {
            "boot_id": namespace.boot_id, "device": 4, "inode": 259, "analysis_ifindex": 7,
        })
        self.assertEqual(admission.to_dict()["schema_version"], 2)
        self.store.reserve(RUN, **self.reservation)
        self.assertIsNone(self.store.staged_simulator_host_admission(RUN))
        with self.assertRaisesRegex(EvidenceError, "reserved analysis TAP"):
            self.store.stage_simulator_readiness(RUN, self.prefix, host_admission=replace(admission, capture_scope=(namespace, 8)))
        self.assertIsNone(self.store.staged_simulator_host_admission(RUN))

        bundle, _ = self._seal_startup_only(self.prefix, host_admission=admission)
        self.assertEqual(bundle.verify(), ())
        self.assertEqual(read_paired_host_admission(bundle, self.provenance), admission)
        self.assertEqual(self.store.staged_simulator_host_admission(RUN), admission)

        path = self.stage / "simulator-startup.stage"
        original = decode_json_object(_read_artifact(bundle, PAIRED_STARTUP_INDEX))
        foreign = replace(admission, capture_scope=(namespace, 8))
        path.write_bytes(canonical_json(original | {"host_admission": foreign.to_dict()}) + b"\n" + self.prefix)
        with self.assertRaisesRegex(EvidenceError, "reserved analysis TAP"):
            self.store.staged_simulator_host_admission(RUN)

    def test_qualified_admission_preserves_explicit_nullable_scope_and_role_identities(self):
        launch = launch_record(HOST_BOOT)
        base = self._host_admission(qualification=launch, retain_role_identities=True)
        scope = (NetworkNamespaceIdentity(boot_id=HOST_BOOT, device=4, inode=259), 7)
        for capture in (None, scope):
            for roles in (None, base.role_identities):
                with self.subTest(capture=capture is not None, identities=roles is not None):
                    admission = replace(base, capture_scope=capture, role_identities=roles)
                    wire = decode_json_object(canonical_json(admission.to_dict()))
                    self.assertEqual(wire["schema_version"], 4)
                    self.assertEqual(wire["before_start"]["qualification"]["paused_run_id"], launch.paused_run_id)
                    self.assertEqual(wire["capture_scope"] is None, capture is None)
                    self.assertEqual(wire["role_identities"] is None, roles is None)
                    self.assertEqual(PairedHostAdmission.from_mapping(wire), admission)

        self.reservation["dns_scope"] = scope
        full = replace(base, capture_scope=scope)
        bundle, _ = self._seal_startup_only(self.prefix, host_admission=full)
        self.assertLessEqual(len(_read_artifact(bundle, PAIRED_STARTUP_INDEX)), 4096)
        self.assertEqual(self.store.staged_simulator_host_admission(RUN), full)
        self.assertEqual(read_paired_host_admission(bundle, self.provenance), full)

    def test_legacy_admission_versions_forbid_injected_launch_qualifications_even_when_null(self):
        legacy = self._host_admission()
        scope = (NetworkNamespaceIdentity(boot_id=HOST_BOOT, device=4, inode=259), 7)
        qualified = self._host_admission(qualification=launch_record(HOST_BOOT))
        proof = qualified.to_dict()["before_start"]["qualification"]
        for version, admission in enumerate((
            legacy, replace(legacy, capture_scope=scope), self._host_admission(retain_role_identities=True),
        ), 1):
            wire = admission.to_dict()
            self.assertEqual(wire["schema_version"], version)
            self.assertNotIn("qualification", wire["before_start"])
            self.assertEqual(PairedHostAdmission.from_mapping(wire), admission)
            for injected in (None, proof):
                with self.subTest(version=version, null=injected is None), self.assertRaises(EvidenceError):
                    PairedHostAdmission.from_mapping(wire | {"before_start": wire["before_start"] | {"qualification": injected}})

    def test_qualified_admission_rejects_incomplete_or_invalid_fields(self):
        wire = self._host_admission(qualification=launch_record(HOST_BOOT)).to_dict()
        before = wire["before_start"]
        proof = before["qualification"]
        clock = proof["finished"]["clock"]
        alias = {"boot_id": HOST_BOOT, "device": clock["time_namespace_device"],
                 "inode": clock["time_namespace_inode"], "analysis_ifindex": 7}
        for missing in ("capture_scope", "role_identities", "before_start"):
            with self.subTest(missing=missing), self.assertRaises(EvidenceError):
                PairedHostAdmission.from_mapping({k: v for k, v in wire.items() if k != missing})
        for change in (
            {"capture_scope": {}}, {"capture_scope": alias}, {"role_identities": {}}, {"extra": True},
            {"before_start": {k: v for k, v in before.items() if k != "qualification"}},
            {"before_start": before | {"qualification": None}},
            {"before_start": before | {"qualification": proof | {"ruleset": "unexpected"}}},
            {"before_start": before | {"qualification": proof | {"paused_report_sha256": "invalid"}}},
        ):
            with self.subTest(change=change), self.assertRaises(EvidenceError):
                PairedHostAdmission.from_mapping(wire | change)

    def _change_admission(self, original, admission):
        index = decode_json_object(_read_artifact(original, PAIRED_STARTUP_INDEX))
        index["host_admission"] = admission.to_dict()
        return self._reseal_startup(original, prefix=self.prefix, index=canonical_json(index) + b"\n")

    def test_resealed_scope_requires_selected_packet_collection(self):
        admission = self._host_admission(qualification=launch_record(HOST_BOOT))
        original, _ = self._seal_startup_only(self.prefix, host_admission=admission)
        scope = (NetworkNamespaceIdentity(boot_id=HOST_BOOT, device=4, inode=259), 7)
        altered = self._change_admission(original, replace(admission, capture_scope=scope))
        with self.assertRaisesRegex(EvidenceError, "capture scope.*collector"):
            read_paired_host_admission(altered, self.provenance)

    def test_qualified_packet_collection_cannot_lose_scope_before_first_frame(self):
        scope = (NetworkNamespaceIdentity(boot_id=HOST_BOOT, device=4, inode=259), 7)
        self.reservation.update(dns_scope=scope, include_tcp=True)
        admission = replace(self._host_admission(qualification=launch_record(HOST_BOOT)), capture_scope=scope)
        original, _ = self._seal_startup_only(self.prefix, host_admission=admission)
        self.assertEqual(read_paired_host_admission(original, self.provenance), admission)
        altered = self._change_admission(original, replace(admission, capture_scope=None))
        with self.assertRaisesRegex(EvidenceError, "capture scope.*collector"):
            verify_paired_network_smoke_readiness(altered, self.provenance)

    def test_legacy_selected_packet_collection_preserves_unknown_scope(self):
        self.reservation["dns_scope"] = (NetworkNamespaceIdentity(boot_id=HOST_BOOT, device=4, inode=259), 7)
        admission = self._host_admission()
        original, _ = self._seal_startup_only(self.prefix, host_admission=admission)
        self.assertEqual(read_paired_host_admission(original, self.provenance), admission)

    def test_qdisc_collection_requires_the_admitted_output_even_if_cancelled(self):
        self.reservation["capture_qdisc"] = True
        admission, _, _, _ = self._qdisc_samples()
        original, _ = self._seal_startup_only(self.prefix, host_admission=admission)
        self.assertEqual(read_paired_host_admission(original, self.provenance), admission)
        altered = self._change_admission(original, replace(admission, role_identities=None))
        with self.assertRaisesRegex(EvidenceError, "admitted simulator output identity"):
            read_paired_host_admission(altered, self.provenance)

    def test_qualified_resources_cannot_lose_role_identities_before_first_sample(self):
        self.reservation["capture_resources"] = True
        admission = self._host_admission(qualification=launch_record(HOST_BOOT), retain_role_identities=True)
        original, _ = self._seal_startup_only(self.prefix, host_admission=admission)
        self.assertEqual(read_paired_host_admission(original, self.provenance), admission)
        altered = self._change_admission(original, replace(admission, role_identities=None))
        with self.assertRaisesRegex(EvidenceError, "both admitted process identities"):
            read_paired_host_admission(altered, self.provenance)

    def test_stripping_qualification_from_a_resealed_index_invalidates_readiness(self):
        admission = self._host_admission(qualification=launch_record(HOST_BOOT), retain_role_identities=True)
        original, _ = self._seal_startup_only(self.prefix, host_admission=admission)
        index = decode_json_object(_read_artifact(original, PAIRED_STARTUP_INDEX))
        saved = index["host_admission"]
        saved["schema_version"] = 3
        with self.assertRaises(EvidenceError):
            PairedHostAdmission.from_mapping(saved)
        del saved["before_start"]["qualification"]
        bundle = self._reseal_startup(original, prefix=self.prefix, index=canonical_json(index) + b"\n")
        with self.assertRaisesRegex(EvidenceError, "readiness digest"):
            read_paired_host_admission(bundle, self.provenance)

    def test_role_identity_preimages_must_reproduce_the_durable_readiness_digests(self):
        admission = self._host_admission(retain_role_identities=True)
        wire = admission.to_dict()
        self.assertEqual((wire["schema_version"], wire["capture_scope"]), (3, None))
        self.assertEqual(PairedHostAdmission.from_mapping(wire), admission)
        self.assertEqual(admission.resource_generations, ((100, 200), (101, 201)))

        roles = wire["role_identities"]
        analysis = roles["analysis"]
        changed = analysis | {"process": analysis["process"] | {"start_ticks": 199}}
        with self.assertRaisesRegex(EvidenceError, "role identity differs from its recorded digest"):
            PairedHostAdmission.from_mapping(wire | {"role_identities": roles | {"analysis": changed}})

    def test_rehashed_admission_cannot_reuse_the_other_role_definition_or_directory(self):
        wire = self._host_admission(retain_role_identities=True).to_dict()
        roles = wire["role_identities"]
        other = roles["simulator"]
        for change in (
            {"definition_sha256": other["definition_sha256"]},
            {"output": other["directory"], "directory": other["output"]},
        ):
            analysis = roles["analysis"] | change
            repinned = wire | {
                "role_identities": roles | {"analysis": analysis},
                "analysis_identity_sha256": sha256(canonical_json(analysis)).hexdigest(),
            }
            with self.subTest(change=change), self.assertRaises(EvidenceError):
                PairedHostAdmission.from_mapping(repinned)

    def test_rejects_malformed_and_foreign_boot_capture_scopes(self):
        legacy = self._host_admission()
        scope = {"boot_id": legacy.before_start.host_boot_id, "device": 4, "inode": 259, "analysis_ifindex": 7}
        self.assertEqual(PairedHostAdmission.from_mapping(legacy.to_dict()), legacy)
        for invalid in (
            None, {}, scope | {"extra": 1}, scope | {"device": True}, scope | {"inode": 2**64},
            scope | {"analysis_ifindex": True}, scope | {"analysis_ifindex": 2**31},
            scope | {"boot_id": "22222222-2222-4333-8444-555555555555"},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(EvidenceError):
                PairedHostAdmission.from_mapping(legacy.to_dict() | {"schema_version": 2, "capture_scope": invalid})
        with self.assertRaises(EvidenceError):
            PairedHostAdmission.from_mapping(legacy.to_dict() | {"capture_scope": scope})

    def test_resealed_v2_rejects_internally_committed_foreign_provenance_pins(self):
        original, _ = self._seal_startup_only(self.prefix, host_admission=self._host_admission())
        index = decode_json_object(_read_artifact(original, PAIRED_STARTUP_INDEX))
        for field in ("run_id", "deployment_sha256", "world_sha256", "link_policy_sha256",
                      "simulator_boot_sha256", "simulator_peer_sha256"):
            with self.subTest(field=field):
                foreign = self._host_admission(**{field: "f" * (32 if field == "run_id" else 64)})
                wire = canonical_json(index | {"host_admission": foreign.to_dict()}) + b"\n"
                bundle = self._reseal_startup(original, prefix=self.prefix, index=wire)
                with self.assertRaises(EvidenceError):
                    read_paired_host_admission(bundle, self.provenance)

    def test_resealed_v2_rejects_changed_host_commitment_or_rebound_prefix(self):
        original, _ = self._seal_startup_only(self.prefix, host_admission=self._host_admission())
        index = decode_json_object(_read_artifact(original, PAIRED_STARTUP_INDEX))
        host = index["host_admission"]
        changed_prefix = b"!" + self.prefix[1:]
        changed_before = host["before_start"] | {"provider_sha256": "9" * 64}
        for label, prefix, wire in (
            ("provider", self.prefix, index | {"host_admission": host | {"before_start": changed_before}}),
            ("identity", self.prefix, index | {"host_admission": host | {"analysis_identity_sha256": "9" * 64}}),
            ("prefix", changed_prefix, index | {"prefix_bytes": len(changed_prefix), "prefix_sha256": sha256(changed_prefix).hexdigest()}),
        ):
            with self.subTest(label=label):
                bundle = self._reseal_startup(original, prefix=prefix, index=canonical_json(wire) + b"\n")
                with self.assertRaises(EvidenceError):
                    read_paired_host_admission(bundle, self.provenance)

    def test_seals_and_reopens_optional_simulator_archive_member_digest(self):
        digest = "6" * 64
        key = "common_archive_members_v1_sha256"
        legacy = self.provenance.to_dict()
        image = replace(IMAGE, common_archive_members_v1_sha256=digest)
        updated = replace(self.provenance, simulator_image=image)
        self.reservation["paired"] = updated
        bundle, ready = self._seal_startup_only(self.prefix)
        reopened = EvidenceBundle.open(self.root, RUN)
        reopened.verify()
        original = _read_artifact(reopened, PAIRED_ENROLLMENT_ARTIFACT)
        self.assertEqual(original, canonical_json(legacy | {"simulator_image": legacy["simulator_image"] | {key: digest}}) + b"\n")
        self.assertEqual(storage.read_paired_network_smoke_provenance(reopened), updated)
        self.assertEqual(verify_paired_network_smoke_readiness(reopened, updated), ready)
        self.assertEqual(bundle.manifest, reopened.manifest)
        for invalid in (None, True, "F" * 64):
            with self.subTest(invalid=invalid), self.assertRaises(EvidenceError):
                data = legacy | {"simulator_image": legacy["simulator_image"] | {key: invalid}}
                storage.PairedNetworkSmokeProvenance.decode(canonical_json(data) + b"\n")

    def test_enrollment_rejects_crossed_profile_identity_and_world(self):
        for change in ({"analysis_image": ZERO_NIC_IMAGE}, {"simulator": self.provenance.analysis},
                       {"simulator_image": replace(IMAGE, peer_enrollment_sha256="9" * 64)}):
            with self.subTest(change=tuple(change)), self.assertRaises(EvidenceError):
                replace(self.provenance, **change)
        broken = load_world(EXAMPLES / "broken-internet.v1.json")
        for change in ({"paired": None}, {"lab_binding_sha256": "9" * 64},
                       {"world": broken, "spec": replace(self.spec, world_sha256=broken.sha256)}):
            with self.subTest(change=tuple(change)), self.assertRaises(EvidenceError):
                self.store.reserve(RUN, **(self.reservation | change))
        self.assertFalse(self.stage.exists())
        self.store.reserve(RUN, **self.reservation)
        changed = replace(self.provenance, simulator_image=replace(IMAGE, archive_sha256="8" * 64))
        with self.assertRaisesRegex(EvidenceError, "differs"):
            self.store.reserve(RUN, **(self.reservation | {"paired": changed}))

    def test_readiness_rejects_scope_drift_oversize_and_different_valid_retry(self):
        self.store.reserve(RUN, **self.reservation)
        for raw in (self.link, link_frame(link_policy_sha256="6" * 64) + self.service,
                    b"a" * (MAX_SIMULATOR_STARTUP_BYTES + 1)):
            with self.subTest(length=len(raw)), self.assertRaisesRegex(EvidenceError, "does not establish"):
                self.store.stage_simulator_readiness(RUN, raw)
        self.assertFalse((self.stage / "simulator-startup.stage").exists())
        self.store.stage_simulator_readiness(RUN, self.prefix)
        with self.assertRaisesRegex(EvidenceError, "differs"):
            self.store.stage_simulator_readiness(RUN, self.prefix + b" added")

    def test_ready_only_restart_retains_bytes_without_analysis_coverage_or_exit(self):
        self.store.reserve(RUN, **self.reservation)
        self.store.stage_simulator_readiness(RUN, self.prefix)
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        self.assertFalse(reopened.has_capture(RUN))
        self.assertEqual(reopened.observation(RUN).evidence_status, EvidenceStatus.UNAVAILABLE)
        record = self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        self.assertIsNone(reopened.publish_terminal(record, Budget(RUN, monotonic() + 5)))
        bundle = reopened.publish(record)
        self.assertIs(bundle.manifest.evidence_status, EvidenceStatus.UNAVAILABLE)
        self.assertIsNone(bundle.manifest.exit_code)
        self.assertEqual(bundle.verify(), ())
        self.assertEqual(_read_artifact(bundle, PAIRED_STARTUP_ARTIFACT), self.prefix)

    def test_retains_analysis_bytes_without_ready_and_forbids_late_upgrade(self):
        self.store.reserve(RUN, **self.reservation)
        raw, _, _ = transcript(0)
        observed = self.store.stage_capture(RUN, result(raw))
        self.assertEqual(observed.evidence_status, EvidenceStatus.PARTIAL)
        self.assertEqual(observed.exit_code, 0)
        with self.assertRaisesRegex(EvidenceError, "before paired analysis capture"):
            self.store.stage_simulator_readiness(RUN, self.prefix)
        with self.assertRaisesRegex(EvidenceError, "terminal controller record disagree"):
            self.store.publish(self.terminal())
        bundle = self.store.publish(self.terminal(outcome=Outcome.FAILED, exit_code=None, evidence=EvidenceStatus.PARTIAL))
        self.assertEqual(_read_artifact(bundle, "network-smoke-console"), raw)
        self.assertEqual(storage.read_paired_network_smoke_provenance(bundle), self.provenance)
        self.assertFalse(any(item.artifact_id == PAIRED_STARTUP_ARTIFACT for item in bundle.manifest.artifacts))

    def test_detects_committed_prefix_digest_change_even_with_valid_frames(self):
        self.store.reserve(RUN, **self.reservation)
        self.store.stage_simulator_readiness(RUN, self.prefix)
        path = self.stage / "simulator-startup.stage"
        path.write_bytes(path.read_bytes() + b" unsolicited")
        with self.assertRaisesRegex(EvidenceError, "staged paired simulator startup is invalid"):
            self.store.publish(self.terminal(outcome=Outcome.CANCELLED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE))
        self.assertFalse((self.root / RUN).exists())

    def test_lost_readiness_sync_acknowledgement_can_retry_exact_prefix(self):
        self.store.reserve(RUN, **self.reservation)
        with patch("chameleon.smoke_evidence._sync_directory", side_effect=OSError("sync acknowledgement lost")):
            with self.assertRaisesRegex(EvidenceError, "durably stage"):
                self.store.stage_simulator_readiness(RUN, self.prefix)
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        self.assertEqual(reopened.stage_simulator_readiness(RUN, self.prefix).prefix_sha256, sha256(self.prefix).hexdigest())

    def test_pair_publication_requires_verified_cleanup(self):
        self.store.reserve(RUN, **self.reservation)
        self.store.stage_simulator_readiness(RUN, self.prefix)
        self.store.stage_capture(RUN, result(transcript(0)[0]))
        with self.assertRaisesRegex(EvidenceError, "verified cleanup"):
            self.store.publish(self.terminal(cleanup=CleanupStatus.FAILED))
        self.assertFalse((self.root / RUN).exists())

    def test_lost_bundle_sync_reopens_the_original_paired_bundle(self):
        self.store.reserve(RUN, **self.reservation)
        self.store.stage_simulator_readiness(RUN, self.prefix)
        self.store.stage_capture(RUN, result(transcript(0)[0]))
        original_confirm = storage._confirm_directory

        def lose_ack(path):
            if path == self.root and (self.root / RUN).exists():
                raise storage.NetworkSmokeStoreError("lost paired publication sync acknowledgement")
            original_confirm(path)

        record = self.terminal()
        with patch.object(storage, "_confirm_directory", side_effect=lose_ack):
            with self.assertRaisesRegex(EvidenceError, "lost paired publication sync"):
                self.store.publish_terminal(record, Budget(RUN, monotonic() + 5))
        first = EvidenceBundle.open(self.root, RUN)
        reopened = storage.NetworkSmokeEvidenceStore(self.root)
        self.assertIsNone(reopened.publish_terminal(record, Budget(RUN, monotonic() + 5)))
        self.assertEqual(reopened.publish(record).manifest, first.manifest)
        self.assertEqual(_read_artifact(first, PAIRED_STARTUP_ARTIFACT), self.prefix)

    def test_verifies_a_prefix_larger_than_one_evidence_inspection(self):
        large = b"x" * MAX_EVENT_BYTES + b"\n" + self.prefix
        bundle, ready = self._seal_startup_only(large)
        self.assertEqual(verify_paired_network_smoke_readiness(bundle, self.provenance), ready)
        self.assertEqual(ready.prefix_sha256, sha256(large).hexdigest())
        foreign = replace(self.provenance, pair_enrollment_sha256="6" * 64)
        with self.assertRaisesRegex(EvidenceError, "expected paired provenance"):
            verify_paired_network_smoke_readiness(bundle, foreign)

    def test_rejects_resealed_missing_misattributed_or_repurposed_startup_artifacts(self):
        original, _ = self._seal_startup_only(self.prefix)
        index = _read_artifact(original, PAIRED_STARTUP_INDEX)
        for changes in ({"prefix": None}, {"index": None}, {"prefix_source": PAIRED_ENROLLMENT_COLLECTOR.id},
                        {"source_version": "2"}, {"coverage": ({
                            "collector_id": PAIRED_STARTUP_COLLECTOR.id, "event_type": EventType.DNS_QUERY.value,
                            "status": "unavailable", "window_start": None, "window_end": None, "artifact_id": None,
                        },)}):
            with self.subTest(changes=tuple(changes)):
                bundle = self._reseal_startup(original, **({"prefix": self.prefix, "index": index} | changes))
                with self.assertRaisesRegex(EvidenceError, "reviewed .*collector"):
                    verify_paired_network_smoke_readiness(bundle, self.provenance)

    def test_rejects_resealed_wrong_ranges_foreign_run_stale_digest_or_invalid_prefix(self):
        original, _ = self._seal_startup_only(self.prefix)
        index = _read_artifact(original, PAIRED_STARTUP_INDEX)
        mapping = decode_json_object(index)
        shifted = mapping | {"link": mapping["link"] | {"offset": mapping["link"]["offset"] + 1}}
        swapped = mapping | {"service": mapping["link"]}
        foreign = mapping | {"experiment_id": "f" * 32}
        for mapping in (shifted, swapped, foreign):
            bundle = self._reseal_startup(original, prefix=self.prefix, index=canonical_json(mapping) + b"\n")
            with self.assertRaisesRegex(EvidenceError, "prefix digest or locators"):
                verify_paired_network_smoke_readiness(bundle, self.provenance)
        changed = self._reseal_startup(original, prefix=self.prefix + b" additional chatter", index=index)
        with self.assertRaisesRegex(EvidenceError, "prefix digest or locators"):
            verify_paired_network_smoke_readiness(changed, self.provenance)
        incomplete = self._reseal_startup(original, prefix=self.link, index=index)
        with self.assertRaisesRegex(EvidenceError, "does not establish paired guest-local readiness"):
            verify_paired_network_smoke_readiness(incomplete, self.provenance)


if __name__ == "__main__":
    unittest.main()
