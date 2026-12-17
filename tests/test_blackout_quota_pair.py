# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise complete Blackout quota journal histories with a scripted provider."""

from dataclasses import replace
import errno
import unittest
from unittest.mock import patch

from chameleon.controller import Phase
from chameleon.smoke_control import SmokeLibvirtControl
from chameleon.smoke_evidence import SmokeEvidenceStore
import test_blackout_fault_integration as integration
from test_blackout_recovery_journal import BOOT, ENDED, OTHER, WRONG_BOOT
from tools.blackout_recovery_journal import (
    BlackoutJournalError, quota_journal_digest, require_quota_baseline, verify_quota_journals,
)


class QuotaPairTests(unittest.TestCase):
    def setUp(self):
        scenario = integration.BlackoutFaultIntegrationTests()
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        self.scenario = scenario
        self.case = scenario.case
        record = self._controller().run(self.case.spec)
        self.baseline = self._facts(record.run_id, "baseline")

    def _controller(self):
        provider = self.scenario.provider
        control = SmokeLibvirtControl(self.case.lab, self.case.mutations, runner=provider.run, define=provider.define)
        return self.scenario._controller(control)

    def _facts(self, run_id, stage):
        return verify_quota_journals(
            self.case.state, self.case.lab, run_id, spec=self.case.spec, host_boot_id=BOOT, stage=stage,
        )

    def _recover(self, *, reuse_generation=False):
        if not reuse_generation:
            self.scenario.provider.next_generation()
        with patch.object(SmokeEvidenceStore, "publish_terminal", side_effect=OSError(errno.ENOSPC, "capacity")):
            pending = self._controller().run(self.case.spec)
        self.assertIs(pending.storage_capacity_failure, Phase.PUBLISH)
        self._controller().recover(
            expected_spec=self.case.spec, expected_run_id=pending.run_id, expected_publication=pending,
        )
        return self._facts(pending.run_id, "recovered")

    def _digest(self, recovered):
        return quota_journal_digest(self.case.state, self.case.lab, self.baseline, recovered)

    def _baseline(self):
        require_quota_baseline(self.case.state, self.case.lab, self.baseline)

    def _snapshot(self):
        case = self.case
        return (tuple(self.scenario.provider.writes), tuple(self.scenario.provider.read_calls),
                *(path.read_bytes() for path in (case.registry, case.controller_path, case.mutations_path)))

    def test_reads_are_stable_and_leave_provider_and_databases_unchanged(self):
        first = self._snapshot()
        self._baseline()
        self.assertEqual(self._snapshot(), first)
        recovered = self._recover()
        retained = self._snapshot()
        digest = self._digest(recovered)
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(self._digest(self._facts(recovered.run_id, "recovered")), digest)
        with self.assertRaises(BlackoutJournalError):
            self._baseline()
        self.assertEqual(self._snapshot(), retained)

    def test_two_individually_verified_runs_cannot_use_one_host_process(self):
        recovered = self._recover(reuse_generation=True)
        self.assertNotEqual(self.baseline.run_id, recovered.run_id)
        self.assertEqual(self.baseline.identity.process, recovered.identity.process)
        with self.assertRaisesRegex(BlackoutJournalError, "distinct QEMU generations"):
            self._digest(recovered)
        # A new provider domain ID does not establish another host process.
        self.case._write(self.case.mutations_path, "UPDATE enrollments SET active_id=active_id+1 WHERE run_id=?",
                         recovered.run_id)
        with self.assertRaisesRegex(BlackoutJournalError, "distinct QEMU generations"):
            self._digest(self._facts(recovered.run_id, "recovered"))

    def test_second_generation_must_follow_the_baseline_even_with_a_different_pid(self):
        recovered = self._recover()
        process = self.baseline.identity.process
        self.case._write(self.case.mutations_path, "UPDATE enrollments SET pid=?, start_ticks=? WHERE run_id=?",
                         process.pid + 1, str(process.start_ticks - 1), recovered.run_id)
        with self.assertRaisesRegex(BlackoutJournalError, "distinct QEMU generations"):
            self._digest(self._facts(recovered.run_id, "recovered"))
        self.case._write(self.case.mutations_path, "UPDATE enrollments SET start_ticks=? WHERE run_id=?",
                         str(process.start_ticks), recovered.run_id)
        self.assertRegex(self._digest(self._facts(recovered.run_id, "recovered")), r"^[0-9a-f]{64}$")

    def test_additional_completed_run_prevents_dispatch_and_pair_verification(self):
        self.scenario.provider.next_generation()
        self._controller().run(self.case.spec)
        with self.assertRaises(BlackoutJournalError):
            self._baseline()
        recovered = self._recover()
        with self.assertRaises(BlackoutJournalError):
            self._digest(recovered)

    def test_refuses_foreign_boot_enrollment_or_provider_rows_before_dispatch(self):
        case = self.case
        for table, statement, values in (
            ("simulator_host_boots", "INSERT INTO simulator_host_boots VALUES (?, ?)", (OTHER, BOOT)),
            ("enrollments", "INSERT INTO enrollments(run_id,output_device,output_inode,directory_device,directory_inode) "
                            "VALUES (?, 1, 2, 1, 3)", (OTHER,)),
            ("mutations", "INSERT INTO mutations VALUES (0, ?, 'reset', ?, ?)", (OTHER, ENDED, ENDED)),
            ("mutations", "INSERT INTO mutations VALUES (10, ?, 'reset', ?, NULL)", (OTHER, ENDED)),
        ):
            case._write(case.mutations_path, statement, *values)
            with self.subTest(table=table), self.assertRaises(BlackoutJournalError):
                self._baseline()
            case._write(case.mutations_path, f"DELETE FROM {table} WHERE run_id=?", OTHER)
        self._baseline()

    def test_original_identity_and_shared_spec_are_required(self):
        recovered = self._recover()
        other_state = replace(recovered.state_identity, inode=recovered.state_identity.inode + 1)
        for invalid in (
            self.baseline, replace(recovered, host_boot_id=WRONG_BOOT),
            replace(recovered, lab_binding_sha256="a" * 64), replace(recovered, spec=None),
            replace(recovered, state_identity=other_state),
            replace(recovered, mutation_rows=recovered.mutation_rows[:-1]),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(BlackoutJournalError):
                self._digest(invalid)
        with self.assertRaises(BlackoutJournalError):
            quota_journal_digest(self.case.state, self.case.lab, recovered, self.baseline)
        self.case._write(self.case.controller_path, "UPDATE runs SET timeout_seconds=timeout_seconds+1")
        with self.assertRaises(BlackoutJournalError):
            self._digest(recovered)

    def test_rechecks_terminal_rows_and_mutations_after_individual_verification(self):
        recovered = self._recover()
        case = self.case
        original = self._digest(recovered)
        case._write(case.controller_path, "UPDATE runs SET exit_code=1 WHERE run_id=?", recovered.run_id)
        with self.assertRaises(BlackoutJournalError):
            self._digest(recovered)
        case._write(case.controller_path, "UPDATE runs SET exit_code=0 WHERE run_id=?", recovered.run_id)
        case._write(case.mutations_path, "UPDATE enrollments SET pid=pid+1 WHERE run_id=?", self.baseline.run_id)
        with self.assertRaises(BlackoutJournalError):
            self._digest(recovered)
        case._write(case.mutations_path, "UPDATE enrollments SET pid=pid-1 WHERE run_id=?", self.baseline.run_id)
        case._write(case.mutations_path, "UPDATE mutations SET acknowledged_utc=? WHERE operation='reset'", ENDED)
        with self.assertRaises(BlackoutJournalError):
            self._digest(recovered)
        self.baseline = self._facts(self.baseline.run_id, "baseline")
        self.assertNotEqual(self._digest(self._facts(recovered.run_id, "recovered")), original)

    def test_retry_timestamps_are_bound_beyond_the_sealed_lifecycle(self):
        recovered = self._recover()
        initial = self._digest(recovered)
        for additional in (1, 2):
            sequence = recovered.publication_failure.sequence + additional
            self.case._write(self.case.controller_path, "UPDATE events SET timestamp_utc=? WHERE sequence=?", ENDED, sequence)
            self.assertEqual(self._facts(recovered.run_id, "recovered"), recovered)
            changed = self._digest(recovered)
            self.assertNotEqual(changed, initial)
            initial = changed
        self.case._write(self.case.controller_path, "UPDATE events SET phase='reset' WHERE phase='recover'")
        with self.assertRaises(BlackoutJournalError):
            self._digest(recovered)

    def test_per_run_validity_does_not_allow_out_of_order_or_unowned_events(self):
        recovered = self._recover()
        case = self.case
        case._write(case.controller_path, "UPDATE events SET sequence=sequence+100 WHERE run_id=?", self.baseline.run_id)
        self.baseline = self._facts(self.baseline.run_id, "baseline")
        with self.assertRaisesRegex(BlackoutJournalError, "consecutive"):
            self._digest(recovered)
        case._write(case.controller_path, "UPDATE events SET sequence=sequence-100 WHERE run_id=?", self.baseline.run_id)
        self.baseline = self._facts(self.baseline.run_id, "baseline")
        case._write(case.controller_path, "INSERT INTO events(run_id,phase,timestamp_utc) VALUES (?,?,?)",
                    OTHER, Phase.RECOVER, ENDED)
        with self.assertRaisesRegex(BlackoutJournalError, "consecutive"):
            self._digest(recovered)
