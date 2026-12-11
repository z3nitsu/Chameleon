# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the pre-resume observation against the paused batch gate."""

import unittest
from unittest.mock import Mock

from chameleon.controller import ContainmentRejected, RunCancelled
from chameleon.qemu_ethernet_batch import QemuBatchStartup
import test_qemu_paused_ethernet_batch as paused_fixture


class PausedRosterObservationTests(unittest.TestCase):
    def setUp(self):
        self.paused = paused_fixture.PausedEthernetBatchTests()
        self.addCleanup(self.paused.doCleanups)
        self.paused.setUp()

    def test_observation_runs_after_all_initial_proofs_before_any_resume(self):
        paused = self.paused
        after_resume = Mock()

        def observe(participants, budget):
            self.assertEqual(paused.calls, paused._initial_proofs())
            self.assertEqual(participants, tuple((port, paused.generation[port]) for port in paused.ports))
            self.assertIs(budget, paused.budget)
            paused.cancel.set()

        before_resume = Mock(side_effect=observe)
        startup = QemuBatchStartup(paused.ports[::-1], after_resume, before_resume)
        paused._expect_gate_failure(RunCancelled, startup=startup)
        before_resume.assert_called_once()
        after_resume.assert_not_called()
        paused.control.resume_journaled.assert_not_called()

    def test_incomplete_roster_proof_skips_pre_resume_observation(self):
        paused = self.paused
        del paused.live[paused.ports[-1]]
        before_resume = Mock()
        startup = QemuBatchStartup(paused.ports, Mock(), before_resume)
        paused._expect_gate_failure(ContainmentRejected, startup=startup)
        before_resume.assert_not_called()
        paused.control.resume_journaled.assert_not_called()
