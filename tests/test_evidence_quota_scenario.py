# SPDX-License-Identifier: GPL-3.0-or-later

import errno
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from chameleon import evidence
from chameleon.controller import Controller, RecoveryRequired
from chameleon.evidence_storage import EvidenceStoragePolicy
from tools import evidence_quota_scenario as scenario


class EvidenceQuotaScenarioTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.state = root / "state"
        self.evidence = root / "evidence"
        for directory in (self.state, self.evidence):
            directory.mkdir(mode=0o700)
        self.active = False
        self.attempts = []

    @contextmanager
    def full_during_publication(self):
        write_new = evidence._write_new

        def write(path, payload):
            if path.name != "manifest.pending":
                return write_new(path, payload)
            self.assertTrue(self.active)
            self.attempts.append(path)
            with path.open("xb") as stream:
                stream.write(payload[:16])
            raise OSError(errno.ENOSPC, "scripted filesystem exhaustion")

        self.active = True
        try:
            with patch.object(evidence, "_write_new", side_effect=write):
                yield
        finally:
            self.active = False

    def block(self):
        return scenario.block_publication(self.state, self.evidence, exhaust=self.full_during_publication)

    def test_pending_and_recovered_bundles_use_same_state_across_processes(self):
        check_bundle = scenario._bundle_hashes
        checked_while_full = []

        def check(root, run_id):
            if self.active:
                checked_while_full.append(run_id)
            return check_bundle(root, run_id)

        with patch.object(scenario, "_bundle_hashes", side_effect=check):
            receipt = self.block()
        self.assertEqual(checked_while_full, [receipt.baseline_run_id])
        self.assertFalse(self.active)
        self.assertEqual(receipt.publication_errno, errno.ENOSPC)
        self.assertEqual(len(self.attempts), 1)
        self.assertEqual(self.attempts[0].parent.name, receipt.pending_run_id)
        self.assertFalse((self.evidence / receipt.pending_run_id).exists())
        runner = (
            "import json, sys\n"
            "from pathlib import Path\n"
            "from tools.evidence_quota_scenario import QuotaInterruptionReceipt, recover_publication\n"
            "receipt = QuotaInterruptionReceipt.from_mapping(json.load(sys.stdin))\n"
            "print(json.dumps(recover_publication(Path(sys.argv[1]), Path(sys.argv[2]), receipt)))\n"
        )
        child = subprocess.run(
            (sys.executable, "-B", "-c", runner, str(self.state), str(self.evidence)),
            input=json.dumps(receipt.to_dict()), capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(child.returncode, 0, child.stderr)
        result = json.loads(child.stdout)
        self.assertEqual((result["scenario"], result["cleanup"]), ("scripted-blackout", "verified"))
        self.assertEqual(result["recovered_run_id"], receipt.pending_run_id)
        self.assertEqual(result["baseline_manifest_sha256"], receipt.baseline_manifest_sha256)
        self.assertEqual(result["baseline_console_sha256"], receipt.baseline_console_sha256)
        self.assertEqual(result["pending_capture_sha256"], receipt.pending_capture_sha256)
        self.assertEqual(result["publication_errno"], errno.ENOSPC)
        self.assertFalse(result["publication_pending"])
        self.assertEqual(result["vm_calls_during_recovery"], 0)
        self.assertFalse(self.attempts[0].parent.exists())
        self.assertTrue(evidence.EvidenceBundle.open(self.evidence, receipt.pending_run_id).verify())

    def test_refuses_missing_publisher_exhaustion_and_preexisting_state(self):
        with self.assertRaisesRegex(scenario.QuotaScenarioError, "expected publication state"):
            scenario.block_publication(self.state, self.evidence, exhaust=nullcontext)
        with self.assertRaisesRegex(scenario.QuotaScenarioError, "requires empty"):
            self.block()

    def test_recovery_lease_refuses_a_replacement_pending_run_with_the_same_spec(self):
        receipt = self.block()
        store = scenario.SmokeEvidenceStore(self.evidence)
        backend = scenario._ScriptedBackend(scenario.load_world(scenario._WORLD), store)
        peer = Controller(
            self.state / scenario._JOURNAL, scenario._LAB_ID, backend,
            lab_binding_sha256=scenario._DEPLOYMENT, publisher=store,
        )
        original_get = Controller.get
        replacement = events = marker = None

        def read_then_advance(controller, run_id):
            nonlocal replacement, events, marker
            prior = original_get(controller, run_id)
            self.assertEqual(run_id, receipt.pending_run_id)
            # Another controller finishes the original publication and leaves a new one pending
            # between the receipt check and acquisition of the recovery lease.
            published = peer.recover(expected_run_id=run_id, expected_spec=backend.spec)
            self.assertFalse(published.pending)
            with self.full_during_publication():
                replacement = peer.run(backend.spec)
            self.assertTrue(replacement.publication_pending)
            self.assertEqual(replacement.spec, prior.spec)
            self.assertNotEqual(replacement.run_id, prior.run_id)
            events = peer.events(replacement.run_id)
            marker = self.attempts[-1].read_bytes()
            return prior

        with patch.object(Controller, "get", read_then_advance), self.assertRaises(RecoveryRequired):
            scenario.recover_publication(self.state, self.evidence, receipt)
        self.assertEqual(peer.get(replacement.run_id), replacement)
        self.assertEqual(peer.events(replacement.run_id), events)
        self.assertEqual(self.attempts[-1].read_bytes(), marker)
        self.assertFalse((self.evidence / replacement.run_id).exists())

        current = replace(
            receipt, pending_run_id=replacement.run_id,
            pending_capture_sha256=scenario._capture_hash(self.evidence, replacement.run_id),
        )
        report = scenario.recover_publication(self.state, self.evidence, current)
        self.assertEqual(report["recovered_run_id"], replacement.run_id)
        self.assertFalse(peer.get(replacement.run_id).pending)
        self.assertTrue(evidence.EvidenceBundle.open(self.evidence, replacement.run_id).verify())

    def test_recovery_refuses_replaced_state_identity_and_changed_staged_bytes(self):
        receipt = self.block()
        with self.assertRaisesRegex(scenario.QuotaScenarioError, "original state and evidence"):
            scenario.recover_publication(self.state, self.evidence, replace(receipt, state_identity=receipt.evidence_identity))
        capture = self.evidence / ".blackout-smoke" / receipt.pending_run_id / "console.stage"
        capture.write_bytes(capture.read_bytes() + b"tamper")
        with self.assertRaisesRegex(scenario.QuotaScenarioError, "differs from the interruption receipt"):
            scenario.recover_publication(self.state, self.evidence, receipt)
        self.assertFalse((self.evidence / receipt.pending_run_id).exists())

    def test_policy_initializer_and_recovery_use_the_same_bound_root_guard(self):
        evidence_identity = scenario._private_directory(self.evidence)
        policy = EvidenceStoragePolicy("/qualified/evidence", evidence_identity, 1024**2, 128)
        with patch.object(scenario, "EvidenceStorageBinding") as binding:
            binding.return_value.root = self.evidence
            receipt = scenario.block_publication(self.state, self.evidence, exhaust=self.full_during_publication, policy=policy)
            binding.return_value.bind.assert_called_once_with(allow_new=True)
            self.assertGreater(binding.return_value.verify.call_count, 4)
            binding.reset_mock()
            scenario.recover_publication(self.state, self.evidence, receipt, policy=policy)
            binding.return_value.bind.assert_not_called()
            binding.return_value.verify.assert_called()


if __name__ == "__main__":
    unittest.main()
