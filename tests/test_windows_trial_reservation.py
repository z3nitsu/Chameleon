# SPDX-License-Identifier: GPL-3.0-or-later
"""Reserve a prepared Windows study restore without launching a provider."""

from dataclasses import replace
import os
import sys
from time import monotonic
import unittest

from chameleon.config import ConfigurationError
from chameleon.controller import Budget, ContainmentRejected
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.windows_export_frame import ExportBinding
from chameleon.windows_restored_files import RestoredFiles
from chameleon.windows_trial_reservation import claim_trial_files
from test_windows_bundle import digest
from test_windows_deployment import VM_UUID, invoke, replace as set_flag
import test_windows_observation_plan as plans
from test_windows_observation_study import CHANGE, FIRST, SECOND
from test_windows_restored_files import MARKER, write
import test_windows_study_trial as trials


def prepared(test, *, run=FIRST, legacy=False, provider=plans.PROVIDER):
    """Return a CLI-prepared study fixture and claim arguments owned by the calling test."""
    suite = trials.WindowsStudyTrialTests()
    test.addCleanup(suite.doCleanups)
    suite.setUp(provider=provider)
    study, fixture = suite.study, suite.fixture
    if not legacy:
        base = set_flag(study.base, "--provider-sha256", provider)
        base = set_flag(base, "--collector-sha256", digest(suite.inputs[3].read_bytes()))
        base = set_flag(base, "--collector-config-sha256", digest(suite.inputs[4].read_bytes()))
        receipt = invoke(*base, *study.launch, *study.ids, "--require-collector-profile", "--require-prelaunch")
        test.assertEqual(receipt["plan"]["schema_version"], 4)
        suite.pin = receipt["plan_sha256"]
        suite.options[1] = write(fixture.root / "private-v4.json", canonical_json(receipt))
        suite.options[2] = suite.pin
    trial = suite.prepare(run)
    fixture.state = suite.trials / run
    binding = ExportBinding(trial=suite.inspection_pin(run, trial["trial_sha256"]), copy_sha256=trial["copy_sha256"])
    return suite, dict(
        trials=suite.trials, deployment=fixture.plan, registry=fixture.registry, binding=binding,
        provider_sha256=provider, budget=Budget(run, monotonic() + 30), operator_authorized=True, **fixture.fds,
    )


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class TrialReservationTests(unittest.TestCase):
    def reject_unconsumed(self, suite, options, error=ConfigurationError):
        fixture = suite.fixture
        before = fixture.comparison_files()
        with self.assertRaises(error), claim_trial_files(**options):
            self.fail("unverified trial files exposed")
        self.assertEqual(fixture.comparison_files(), before)
        self.assertFalse((fixture.state / MARKER).exists())
        self.assertFalse((fixture.registry / VM_UUID / "active.json").exists())

    def test_assignment_consumes_exactly_one_copy_and_retains_the_machine_after_exit(self):
        for run in (FIRST, CHANGE):
            with self.subTest(run=run):
                suite, options = prepared(self, run=run)
                fixture = suite.fixture
                root = fixture.state.stat()
                marker = fixture.state / MARKER
                active = fixture.registry / VM_UUID / "active.json"
                record = canonical_json({
                    "schema_version": 1, "kind": "windows-restore-claim", "run_id": run, "vm_uuid": VM_UUID,
                    "deployment_sha256": fixture.pin, "snapshot_sha256": fixture.snapshot,
                    "device": root.st_dev, "inode": root.st_ino,
                })
                with claim_trial_files(**options) as held:
                    self.assertIs(type(held), RestoredFiles)
                    self.assertTrue(os.path.samestat(os.fstat(held.state_fd), root))
                    self.assertEqual(held.claim_sha256, digest(record))
                    self.assertEqual(marker.read_bytes(), record)
                    self.assertEqual(active.read_bytes(), record)
                    held.recheck()
                before = fixture.comparison_files()
                with self.assertRaises(ConfigurationError), claim_trial_files(**options):
                    self.fail("a consumed trial was reserved again")
                self.assertEqual(fixture.comparison_files(), before)
                self.assertEqual(marker.read_bytes(), record)
                self.assertEqual(active.read_bytes(), record)

    def test_provider_run_and_authorization_must_match_before_consumption(self):
        suite, options = prepared(self)
        for invalid in ({"provider_sha256": "0" * 64}, {"budget": replace(options["budget"], run_id=SECOND)}):
            with self.subTest(changed=list(invalid)):
                self.reject_unconsumed(suite, options | invalid)
        for flag in (False, 1):
            with self.subTest(operator_authorized=flag):
                self.reject_unconsumed(suite, options | {"operator_authorized": flag}, ContainmentRejected)
        later = replace(options["binding"], prelaunch=(suite.fixture.state / "before.json", "0" * 64))
        self.reject_unconsumed(suite, options | {"binding": later})
        binding = replace(options["binding"], copy_sha256="0" * 64)
        self.reject_unconsumed(suite, options | {"binding": binding}, (ConfigurationError, EvidenceError))

    def test_legacy_plan_cannot_reserve_an_export_trial(self):
        suite, options = prepared(self, legacy=True)
        self.reject_unconsumed(suite, options, (ConfigurationError, EvidenceError))

    def test_new_restore_with_identical_bytes_cannot_replace_the_pinned_copy(self):
        suite, options = prepared(self)
        fixture = suite.fixture
        previous = fixture.state.rename(fixture.root / "private-preserved")
        fixture.restore(fixture.state)
        self.assertFalse(previous.samefile(fixture.state))
        suite.assert_copy(previous)
        suite.assert_copy(fixture.state)
        self.reject_unconsumed(suite, options)
