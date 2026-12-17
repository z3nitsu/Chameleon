# SPDX-License-Identifier: GPL-3.0-or-later
"""CLI readback of paired startup from sealed evidence and protected journal copies."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict
from hashlib import sha256
from io import BytesIO, StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import paired_cli, paired_lab_config
from chameleon.__main__ import main
from chameleon.config import ConfigurationError, decode_json_object
from chameleon.controller import Outcome
from chameleon.controller_status import _CONTROLLER_DB
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.paired_network_smoke_evidence import (
    PAIRED_ENROLLMENT_ARTIFACT, PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_COLLECTOR,
    PAIRED_STARTUP_INDEX,
)
from chameleon.paired_startup_journals import verify_paired_startup_journals
from chameleon.paired_state import _ANALYSIS_DB, _PAIRED_RUN_DB, _SIMULATOR_DB
from chameleon.pcap import PCAP_COLLECTOR
import test_paired_lab_config as scripted_enrollment
import test_paired_network_smoke_backend as scripted_pair
from test_paired_raw_collectors import reseal_raw_collector


class PairedStartupCliTests(unittest.TestCase):
    def setUp(self):
        self.scenario = scripted_pair.PairedStartupJournalTests()
        self.addCleanup(self.scenario.doCleanups)
        self.scenario.setUp()
        self.scenario.run_pair(refuse=True)
        enrollment = scripted_enrollment.PairedLabConfigTests()
        enrollment.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        enrollment.reads = []
        enrollment._populate(lab=self.scenario.lab, native=sys.platform == "linux")
        self.lab_path = Path(enrollment.prefix) / "pair.json"
        if sys.platform != "linux":
            self.enterContext(patch.object(paired_lab_config, "_require_linux"))
            self.enterContext(patch.object(paired_lab_config, "_read_operator_file", side_effect=enrollment._read))
        self.enterContext(patch.object(
            paired_cli, "PairedNetworkSmokeSession", side_effect=AssertionError("unexpected session setup"),
        ))

    def invoke(self, state, *extra, pin=None, accepted=True):
        argv = [
            "paired", "verify-startup", "--lab", str(self.lab_path), "--state", str(state),
            "--run", self.scenario.run_id, "--manifest-sha256", pin if pin is not None else self.scenario.digest, *extra,
        ]
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(argv)
        if accepted:
            self.assertEqual((code, stderr.getvalue()), (0, ""))
            self.assertNotIn(str(state), stdout.getvalue())
            self.assertNotIn("private-marker", stdout.getvalue())
            return json.loads(stdout.getvalue())
        self.assertEqual((code, stdout.getvalue()), (1, ""))
        self.assertIs(json.loads(stderr.getvalue())["ok"], False)
        self.assertNotIn(str(state), stderr.getvalue())

    def test_failed_attempt_matches_the_sealed_original_and_a_separate_journal_backup(self):
        report = self.invoke(self.scenario.state)
        self.assertEqual(report, self.scenario.verify())
        self.assertEqual(report["outcome"], "failed")
        self.invoke(self.scenario.state, "--require-interruption-reference", accepted=False)
        raw = self.scenario.pair.prefix
        ready = self.scenario.pair.ready
        self.assertEqual(report["startup"], {
            "artifact_id": PAIRED_STARTUP_ARTIFACT, "sha256": sha256(raw).hexdigest(), "size_bytes": len(raw),
            "link": {"offset": ready.link.offset, "length": ready.link.length},
            "service": {"offset": ready.service.offset, "length": ready.service.length},
        })
        backup = Path(self.enterContext(TemporaryDirectory())).resolve()
        for name in (_CONTROLLER_DB, _ANALYSIS_DB, _SIMULATOR_DB, _PAIRED_RUN_DB):
            target = backup / name
            target.write_bytes((self.scenario.state / name).read_bytes())
            target.chmod(0o600)
        self.invoke(backup, accepted=False)
        args = ("--evidence-root", str(self.scenario.pair.evidence))
        self.assertEqual(self.invoke(backup, *args), report)
        self.invoke(backup, *args, pin="0" * 64, accepted=False)
        self.invoke(backup, *args, pin="bad", accepted=False)
        (backup / (_SIMULATOR_DB + "-wal")).write_bytes(b"unsettled")
        self.invoke(backup, *args, accepted=False)
        self.assertFalse((backup / "evidence").exists())


class PairedStartupCaptureScopeTests(unittest.TestCase):
    def test_inserting_the_enrolled_tap_cannot_claim_unselected_packet_capture(self):
        scenario = scripted_pair.PairedStartupJournalTests()
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        record = scenario.run_pair()
        self.assertIs(record.outcome, Outcome.COMPLETED)
        source = scenario.pair.bundle()
        manifest = source.manifest
        self.assertNotIn(PCAP_COLLECTOR.id, dict(manifest.run.collectors))
        original = verify_paired_startup_journals(
            scenario.state, scenario.lab, run_id=scenario.run_id, manifest_sha256=manifest.sha256,
        )
        self.assertTrue(original["ok"])
        self.assertEqual(original["schema_version"], 2)

        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        writer = EvidenceWriter(root, manifest.run.to_dict())
        topology = scenario.lab.analysis.topology
        for artifact in manifest.artifacts:
            with source.open_artifact(artifact.artifact_id) as stream:
                if artifact.artifact_id == PAIRED_STARTUP_INDEX:
                    index = decode_json_object(stream.read())
                    admission = index["host_admission"]
                    self.assertEqual(admission["schema_version"], 4)
                    self.assertIsNone(admission["capture_scope"])
                    self.assertEqual(admission["readiness_sha256"], original["readiness_sha256"])
                    admission["capture_scope"] = {**asdict(topology.namespace), "analysis_ifindex": topology.analysis_ifindex}
                    writer.add_artifact(artifact.artifact_id, artifact.collector_id, BytesIO(canonical_json(index) + b"\n"))
                else:
                    writer.add_artifact(artifact.artifact_id, artifact.collector_id, stream)
        events = source.verify()
        for event in events:
            writer.add_event(event.to_dict())
        writer.seal(
            ended_at=manifest.ended_at, outcome=manifest.outcome.value, exit_code=manifest.exit_code,
            cleanup=manifest.cleanup.value, coverage=[item.to_dict() for item in manifest.coverage],
            limitations=list(manifest.limitations),
        )
        changed = EvidenceBundle.open(root, scenario.run_id)
        self.assertEqual(changed.verify(), events)
        pin = changed.manifest.sha256
        self.assertNotEqual(pin, manifest.sha256)
        with self.assertRaises(ConfigurationError) as caught:
            verify_paired_startup_journals(
                scenario.state, scenario.lab, run_id=scenario.run_id, manifest_sha256=pin, evidence_root=root,
            )
        self.assertIsInstance(caught.exception.__cause__, EvidenceError)
        self.assertRegex(str(caught.exception.__cause__), "Paired capture scope requires the packet collector")


class PairedStartupEventIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.scenario = scripted_pair.PairedStartupJournalTests()
        self.addCleanup(self.scenario.doCleanups)
        self.scenario.setUp()
        self.assertIs(self.scenario.run_pair().outcome, Outcome.COMPLETED)
        self.source = self.scenario.pair.bundle()
        self.assertIs(self.scenario.verify()["ok"], True)

    def test_resealed_events_or_coverage_cannot_use_raw_only_collectors(self):
        for collector, artifact in (
            (PAIRED_STARTUP_COLLECTOR, PAIRED_STARTUP_ARTIFACT),
            (PAIRED_ENROLLMENT_COLLECTOR, PAIRED_ENROLLMENT_ARTIFACT),
        ):
            for coverage_only in (False, True):
                with self.subTest(collector=collector.id, coverage_only=coverage_only):
                    root, changed = reseal_raw_collector(
                        self, self.source, collector, artifact, coverage_only=coverage_only,
                    )
                    with self.assertRaises(ConfigurationError) as caught:
                        self.scenario.verify(evidence_root=root, manifest_sha256=changed.manifest.sha256)
                    self.assertIsInstance(caught.exception.__cause__, EvidenceError)

    @unittest.skipUnless(sys.platform == "linux", "Requires Linux directory modes")
    def test_operator_owned_root_cannot_admit_a_group_writable_run_directory(self):
        directory = self.scenario.pair.evidence / self.scenario.run_id
        directory.chmod(0o770)
        with self.assertRaisesRegex(ConfigurationError, "protected run directory"):
            self.scenario.verify()

    def test_corrupted_event_bytes_cannot_pass_with_the_original_manifest_pin(self):
        root, run_id = self.scenario.pair.evidence, self.scenario.run_id
        events_path = root / run_id / "events.jsonl"
        raw = events_path.read_bytes()
        changed = raw.replace(b'"source_sequence":1', b'"source_sequence":2', 1)
        self.assertNotEqual(changed, raw)
        self.assertEqual(len(changed), len(raw))
        events_path.write_bytes(changed)
        self.assertEqual(EvidenceBundle.open(root, run_id).manifest.sha256, self.scenario.digest)
        with self.assertRaises(ConfigurationError) as caught:
            self.scenario.verify()
        self.assertIsInstance(caught.exception.__cause__, EvidenceError)
