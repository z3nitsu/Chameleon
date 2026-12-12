# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise a paired DNS comparison against sealed reference and shaped runs."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.controller import EvidenceStatus
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import canonical_json
from chameleon.events import RawReference
from chameleon.network_smoke_store import NetworkSmokeEvidenceStore
from chameleon.paired_dns_measurement_protocol import attempt_identity, build_query
from chameleon.paired_host_admission import PairedHostAdmission
from chameleon.paired_network_smoke_evidence import read_paired_network_smoke_provenance
from chameleon.paired_run_journal import PairedSimulatorReady
from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_paired_console import find_paired_simulator_readiness
from chameleon.simulator_peer_enrollment import enroll_simulator_peer
from chameleon.worlds import validate_world
import test_paired_dns_measurement_evidence as measurement_fixture
from test_paired_dns_capture_evidence import NAMESPACE, capture, envelope
from test_paired_world_evidence import _SLOW_QDISC, _prefix, _world
from test_simulator_boot import BOTH
from test_simulator_link import POLICY


class PairedDnsStudyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.shaped_root = self.root / "shaped"
        self.shaped_root.mkdir()
        self.measurement = measurement_fixture.PairedDnsMeasurementEvidenceTests()
        self.addCleanup(self.measurement.doCleanups)
        self.measurement.setUp()
        self.reference_root = self.measurement.staged.root
        self.reference = tuple(self.measurement.seal(digit * 32) for digit in ("1", "2"))
        self.slow = _world("slow-internet")
        self.shaped = self.seal_shaped(self.slow, "3" * 32)

    def seal_shaped(self, world, run_id, *, deployment="a" * 64):
        staged = self.measurement.staged
        boot = enroll_simulator_boot(world, BOTH)
        peer = enroll_simulator_peer(boot, POLICY)
        source = staged.provenance
        analysis = replace(source.analysis, vm_uuid="32efea22-91a1-4171-ba0a-b86dcc968ad6", binding_sha256="4" * 64)
        simulator = replace(source.simulator, vm_uuid="51bcd6e6-2550-4729-b44d-d4efaf7b98ed", binding_sha256="5" * 64)
        provenance = replace(
            source, deployment_sha256=deployment, pair_enrollment_sha256="6" * 64, analysis=analysis, simulator=simulator,
            simulator_image=replace(source.simulator_image, archive_sha256="7" * 64, runtime_manifest_sha256="8" * 64,
                                    enrollment_sha256=boot.sha256, peer_enrollment_sha256=peer.sha256),
            simulator_boot=boot, simulator_peer=peer,
        )
        spec = replace(staged.spec, world_sha256=world.sha256, timeout_seconds=world.timeout_seconds)
        scope = measurement_fixture._SCOPE
        store = NetworkSmokeEvidenceStore(self.shaped_root)
        store.reserve(run_id, **(staged.reservation | {
            "world": world, "spec": spec, "lab_binding_sha256": deployment, "vm_uuid": analysis.vm_uuid,
            "paired": provenance, "dns_scope": scope,
        }))
        prefix = _prefix(provenance, qdisc=_SLOW_QDISC)
        parsed = find_paired_simulator_readiness(prefix, boot=boot, peer=peer)
        self.assertIsNotNone(parsed)
        original = staged._host_admission(run_id=run_id, host_boot_id=NAMESPACE.boot_id, retain_role_identities=True)
        before = replace(
            original.before_start, deployment_sha256=deployment, world_sha256=world.sha256,
            simulator_boot_sha256=boot.sha256, simulator_peer_sha256=peer.sha256,
        )
        analysis_live, simulator_live = original.role_identities
        ready = PairedSimulatorReady(
            run_id=run_id, before_start_sha256=before.sha256, analysis=analysis_live, simulator=simulator_live,
            prefix=prefix, observed_size_bytes=len(prefix),
            link_offset=parsed.link.offset, link_length=parsed.link.length,
            service_offset=parsed.service.offset, service_length=parsed.service.length,
        )
        admission = PairedHostAdmission.from_journal(before, ready, capture_scope=scope)
        store.stage_simulator_readiness(run_id, prefix, host_admission=admission)
        console, packets = self.measurement.transcript()
        observed = store.stage_capture(run_id, console)
        self.assertEqual((observed.exit_code, observed.evidence_status), (0, EvidenceStatus.COMPLETE))
        store.stage_dns_capture(run_id, envelope(capture(*packets), run_id=run_id))
        return store.publish(staged.terminal(run_id=run_id, spec=spec, lab_binding_sha256=deployment))

    @staticmethod
    def cohort(world, bundles):
        return {"world_sha256": world.sha256, "runs": [
            {"experiment_id": bundle.manifest.run.experiment_id, "manifest_sha256": bundle.manifest.sha256}
            for bundle in bundles
        ]}

    def plan(self):
        return {
            "version": 1, "reference": self.cohort(self.measurement.staged.world, self.reference),
            "shaped": self.cohort(self.slow, (self.shaped,)),
        }

    def cli(self, action, *args):
        argv = [
            "evidence", action, *args,
            "--reference-root", str(self.reference_root), "--shaped-root", str(self.shaped_root),
        ]
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def invoke(self, plan):
        path = self.root / "study.json"
        path.write_bytes(canonical_json(plan) + b"\n")
        return self.cli("compare-paired-dns-measurements", str(path))

    def prepare(self, reference=("1" * 32, "2" * 32), shaped=("3" * 32,)):
        args = []
        for cohort, runs in (("reference", reference), ("shaped", shaped)):
            for identifier in runs:
                args.extend((f"--{cohort}-run", identifier))
        return self.cli("prepare-paired-dns-measurements", *args)

    def test_preparation_emits_only_the_canonical_plan_and_leaves_bundles_intact(self):
        def inventory():
            return {path: sha256(path.read_bytes()).digest() for root in (self.reference_root, self.shaped_root)
                    for path in root.rglob("*") if path.is_file()}

        before = inventory()
        code, stdout, stderr = self.prepare(reference=("2" * 32, "1" * 32))
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(inventory(), before)
        raw = stdout.encode("ascii")
        self.assertEqual(raw, canonical_json(self.plan()) + b"\n")
        path = self.root / "prepared.json"
        path.write_bytes(raw)
        code, stdout, stderr = self.cli("compare-paired-dns-measurements", str(path))
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout)["plan_sha256"], sha256(raw).hexdigest())

    def test_preparation_rejects_bad_rosters_before_opening_evidence(self):
        with patch("chameleon.paired_dns_study.EvidenceBundle.open") as opened:
            for reference, shaped, message in (
                (("1" * 32,), ("../invalid",), "canonical lowercase"),
                (("A" * 32,), ("3" * 32,), "canonical lowercase"),
                (("1" * 32,), ("1" * 32,), "globally distinct"),
                (("1" * 32, "1" * 32), ("3" * 32,), "globally distinct"),
                (("1" * 32,), tuple(f"{n:032x}" for n in range(2, 11)), "one through 8"),
            ):
                with self.subTest(message=message):
                    code, stdout, stderr = self.prepare(reference, shaped)
                    self.assertEqual((code, stdout), (1, ""))
                    self.assertIn(message, json.loads(stderr)["error"])
            opened.assert_not_called()

    def test_preparation_requires_the_original_measurement_evidence(self):
        code, stdout, stderr = self.prepare(shaped=("f" * 32,))
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("could not be opened", json.loads(stderr)["error"])
        capture = self.shaped_root / self.shaped.manifest.run.experiment_id / "artifact-paired-dns-pcap.raw"
        original = capture.read_bytes()
        capture.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        code, stdout, stderr = self.prepare()
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("lacks verified measurements", json.loads(stderr)["error"])

    def test_preparation_refuses_a_replacement_between_selection_and_verification(self):
        original = self.shaped_root
        self.shaped_root = self.root / "alternate"
        self.shaped_root.mkdir()
        replacement = self.seal_shaped(self.slow, "3" * 32, deployment="b" * 64)
        self.shaped_root = original
        self.assertNotEqual(replacement.manifest.sha256, self.shaped.manifest.sha256)
        open_bundle = EvidenceBundle.open
        revisions = iter((self.shaped, replacement))

        def open_revision(root, identifier):
            return next(revisions) if root == original else open_bundle(root, identifier)

        with patch.object(EvidenceBundle, "open", side_effect=open_revision):
            code, stdout, stderr = self.prepare()
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("pinned manifest", json.loads(stderr)["error"])

    def test_preparation_checks_scheduled_ingress_against_the_tap(self):
        candidate = measurement_fixture.PairedDnsMeasurementEvidenceTests()
        self.addCleanup(candidate.doCleanups)
        candidate.setUp()
        self.shaped_root = candidate.staged.root
        self.measurement.seal_queue("4" * 32, ingress_indices=range(8))
        candidate.seal_queue("5" * 32, full_loss=True, no_replies=True, ingress_indices=range(8))
        code, stdout, stderr = self.prepare(("4" * 32,), ("5" * 32,))
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout)["shaped"]["world_sha256"], candidate.staged.world.sha256)
        candidate.seal_queue("6" * 32, full_loss=True, no_replies=True, ingress_indices=range(8), changed_attempt=2)
        code, stdout, stderr = self.prepare(("4" * 32,), ("6" * 32,))
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn("DNS attempt 2 differs", json.loads(stderr)["error"])

    def test_cli_compares_sealed_reference_and_shaped_runs(self):
        code, stdout, stderr = self.invoke(self.plan())
        self.assertEqual((code, stderr), (0, ""))
        report = json.loads(stdout)
        self.assertIs(report["ok"], True)
        self.assertEqual(report["scope"], "retained-paired-dns-measurement-study")
        self.assertEqual(report["plan_sha256"], sha256(canonical_json(self.plan()) + b"\n").hexdigest())
        for side, bundles in (("reference", self.reference), ("shaped", (self.shaped,))):
            cohort = report[side]
            expected = read_paired_network_smoke_provenance(bundles[0])
            self.assertEqual(cohort["deployment_sha256"], expected.deployment_sha256)
            self.assertEqual(cohort["paired_enrollment_sha256"], expected.pair_enrollment_sha256)
            self.assertEqual(cohort["world_sha256"], expected.simulator_boot.world.sha256)
            self.assertEqual([(run["experiment_id"], run["manifest_sha256"]) for run in cohort["runs"]], [
                (bundle.manifest.run.experiment_id, bundle.manifest.sha256) for bundle in bundles
            ])
            attempt = cohort["runs"][0]["attempts"][0]
            guest = bundles[0].inspect(RawReference.from_mapping(attempt["guest_receipt"]))
            query = bundles[0].inspect(RawReference.from_mapping(attempt["tap_query"]))
            port, transaction = attempt_identity(0)
            self.assertEqual(json.loads(guest)[:3], [0, port, transaction])
            self.assertTrue(query.endswith(build_query(transaction)))
            count = len(bundles)
            self.assertEqual({field: cohort["summary"][field] for field in (
                "attempt_count", "observed_before_cutoff", "elapsed_receive_cutoffs", "late_datagrams",
                "no_datagram_observed_before_cutoff", "cutoffs_with_tap_response",
            )}, {
                "attempt_count": 8 * count, "observed_before_cutoff": 5 * count, "elapsed_receive_cutoffs": 2 * count,
                "late_datagrams": count, "no_datagram_observed_before_cutoff": 3 * count, "cutoffs_with_tap_response": count,
            })
        self.assertNotEqual(report["reference"]["deployment_sha256"], report["shaped"]["deployment_sha256"])
        self.assertEqual(report["inputs"]["analysis_kernel_sha256"]["status"], "matched")
        self.assertEqual(report["inputs"]["simulator_runtime_manifest_sha256"]["status"], "different")
        self.assertEqual(report["inputs"]["simulator_common_archive_members_v1_sha256"]["status"], "unavailable")
        self.assertEqual(report["comparison"]["shaped_minus_reference_timely_median_ns"], [-100, 100])
        self.assertEqual(report["comparison"]["no_datagram_observed_before_cutoff"], {
            "reference": {"count": 6, "attempt_count": 16}, "shaped": {"count": 3, "attempt_count": 8},
        })
        reordered = self.plan()
        reordered["reference"]["runs"].reverse()
        self.assertEqual(self.invoke(reordered), (0, stdout, ""))

    def test_cli_rejects_changed_manifest_or_world_pin(self):
        for field in ("manifest_sha256", "world_sha256"):
            plan = self.plan()
            target = plan["shaped"]["runs"][0] if field == "manifest_sha256" else plan["shaped"]
            target[field] = "f" * 64
            with self.subTest(field=field):
                code, stdout, stderr = self.invoke(plan)
                self.assertEqual((code, stdout), (1, ""))
                self.assertIn(field.partition("_")[0], stderr.lower())

    def test_cli_rejects_world_changes_beyond_shaping(self):
        settings = self.slow.settings()
        settings["name"] = "custom"
        settings["network"]["http"]["status_code"] = 503
        different = validate_world(settings)
        bundle = self.seal_shaped(different, "4" * 32)
        plan = self.plan() | {"shaped": self.cohort(different, (bundle,))}
        for code, stdout, stderr in (self.invoke(plan), self.prepare(shaped=("4" * 32,))):
            self.assertEqual((code, stdout), (1, ""))
            self.assertIn("shaping", stderr.lower())

    def test_cli_rejects_mixed_enrollment_inside_one_cohort(self):
        other = self.seal_shaped(self.slow, "4" * 32, deployment="b" * 64)
        plan = self.plan() | {"shaped": self.cohort(self.slow, (self.shaped, other))}
        for code, stdout, stderr in (self.invoke(plan), self.prepare(shaped=("3" * 32, "4" * 32))):
            self.assertEqual((code, stdout), (1, ""))
            self.assertIn("exact paired enrollment", stderr.lower())

    def test_combined_study_budget_is_checked_before_reading_measurements(self):
        with (
            patch("chameleon.paired_dns_study.MAX_COMPARISON_EVENTS", 1),
            patch("chameleon.paired_dns_study._match_measurement_bundle") as rederive,
        ):
            for code, stdout, stderr in (self.invoke(self.plan()), self.prepare()):
                self.assertEqual((code, stdout), (1, ""))
                self.assertIn("combined evidence verification budget", stderr.lower())
        rederive.assert_not_called()
