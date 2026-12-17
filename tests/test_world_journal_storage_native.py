# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure real SQLite journals around a sealed five-world study with scripted providers."""

from collections import Counter
from dataclasses import replace
from hashlib import sha256
import json
import sys
import unittest
from unittest.mock import patch
from uuid import UUID

from chameleon.controller import Controller, Outcome, RunSpec
from chameleon.fixture_receipts import FixtureId
from chameleon.host_link_identity import read_host_boot_id
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256
from chameleon.paired_network_smoke_evidence import read_paired_network_smoke_provenance
from chameleon.paired_run_journal import PairedRunJournal
from chameleon.paired_state import _ANALYSIS_DB, _PAIRED_RUN_DB, _SIMULATOR_DB
from chameleon.smoke_cli import _CONTROLLER_DB, _MUTATION_DB
from chameleon.smoke_journal import Mutation, SmokeJournal
from test_controller import RecordingBackend, RecordingPublisher
import test_paired_dns_capture_evidence as capture
import test_world_repeatability_integration as fixtures


@unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation and controller leases")
class NativeWorldJournalStorageTests(unittest.TestCase):
    def setUp(self):
        # Keep the synthetic DNS socket observations on the controller's real boot.
        namespace = replace(capture.NAMESPACE, boot_id=read_host_boot_id())
        self.enterContext(patch.object(fixtures, "_SCOPE", (namespace, capture.SOCKET.ifindex)))
        for name in ("BEFORE", "AFTER", "CLOSED"):
            self.enterContext(patch.object(capture, name, replace(getattr(capture, name), namespace=namespace)))
        self.case = fixtures.WorldRepeatabilityIntegrationTests()
        self.addCleanup(self.case.doCleanups)
        self.case.setUp()

    def _controller(self, name, state, deployment, template):
        state.mkdir(mode=0o700)
        if name == "blackout":
            roles = (SmokeJournal(state / _MUTATION_DB, deployment_sha256=deployment),)
        else:
            sealed = read_paired_network_smoke_provenance(template)
            analysis = SmokeJournal(state / _ANALYSIS_DB, deployment_sha256=sealed.analysis.binding_sha256)
            simulator = SmokeJournal(state / _SIMULATOR_DB, deployment_sha256=sealed.simulator.binding_sha256)
            PairedRunJournal(
                state / _PAIRED_RUN_DB, deployment_sha256=deployment,
                analysis=analysis, simulator=simulator, provider_generation=(101, 123),
            )
            roles = (analysis, simulator)

        def restore(budget):
            for role in roles:
                role.acknowledge(role.begin(budget.run_id, Mutation.RESTORE))

        def publish(record, budget):
            bundle = self.case.seal(name, int(record.run_id, 16), started_at=record.start_utc, ended_at=record.end_utc)
            self.case.bundles[name].append(bundle)

        lab = "synthetic-repeatability-lab"
        backend = RecordingBackend()
        backend.exit_code = template.manifest.exit_code
        backend.receipt_changes.update(lab_id=lab, lab_binding_sha256=deployment)
        backend.hooks["restore"] = restore
        publisher = RecordingPublisher()
        publisher.hook = publish
        return Controller(state / _CONTROLLER_DB, lab, backend, lab_binding_sha256=deployment, publisher=publisher)

    def _measure(self, state, deployment, label, totals):
        code, out, err = self.case._cli("measure-journal-storage", str(state), "--deployment-sha256", deployment)
        self.assertEqual((code, err), (0, ""))
        for path in state.iterdir():
            info = path.stat()
            totals["total_logical_bytes"] += info.st_size
            totals["total_allocated_bytes"] += info.st_blocks * 512
        report = self.case.root / f"{state.name}-{label}.json"
        raw = out.encode("utf-8")
        report.write_bytes(raw)
        return str(report), sha256(raw).hexdigest()

    def test_counts_distinct_journal_sets_separately_from_selected_spools(self):
        before, after = Counter(), Counter()
        args = []
        # The synthetic trace encodes the experiment index as an eight-digit scratch directory.
        indices = iter((12, 8, 10, 11, 9, 13, 14))
        for name, bundles in self.case.bundles.items():
            state = self.case.root / f"{name}-state"
            deployment = bundles[0].manifest.run.to_dict()["lab"]["binding_sha256"]
            controller = self._controller(name, state, deployment, bundles[0])
            world = self.case.worlds[name]
            spec = RunSpec(FixtureId.NETWORK, NETWORK_SMOKE_FILES_FIXTURE_SHA256, world.sha256, world.timeout_seconds)
            self.case.bundles[name] = []
            args.extend(("--journal-storage", name, *self._measure(state, deployment, "before", before)))
            for _ in bundles:
                with patch("chameleon.controller.uuid4", return_value=UUID(int=next(indices))):
                    record = controller.run(spec)
                self.assertEqual((record.outcome, record.pending), (Outcome.COMPLETED, False))
                after["run_count"] += 1
                after["event_count"] += len(controller.events(record.run_id))
            args.extend(self._measure(state, deployment, "after", after))

        self.case.bundles["blackout"].reverse()
        self.case.plan_path.write_text(json.dumps(self.case.plan()), encoding="utf-8")
        code, out, err = self.case._verify_prepared(self.case.roots, "--include-timing", "--include-spool", *args)
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        self.assertEqual((report["schema_version"], report["recorded_outcomes_met"]), (9, True))
        self.assertEqual(report["timing_summary"]["run_count"], 7)
        self.assertEqual(report["storage_summary"]["bundles"], 7)
        summary = report["journal_storage_summary"]
        self.assertEqual(summary["deployment_count"], 5)
        for key, total in after.items():
            self.assertEqual(summary[key], {"before": before[key], "after": total, "delta": total - before[key]})
        for world in report["worlds"]:
            journal = world["journal_storage"]
            single = world["name"] == "blackout"
            self.assertEqual(journal["profile"], "single" if single else "paired")
            self.assertEqual(journal["run_count"]["delta"], 3 if single else 1)
            self.assertIs(journal["files"]["lease"]["created"], True)
            self.assertIs(journal["live_containment_verified"], False)
