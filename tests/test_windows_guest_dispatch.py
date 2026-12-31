# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconcile synthetic prelaunch evidence with a mocked Windows fixture dispatch."""

from contextlib import contextmanager
from dataclasses import FrozenInstanceError, replace
import json
import unittest
from unittest.mock import Mock, patch

from chameleon import windows_guest_dispatch as dispatch
from chameleon.windows_boot_assignment import encode_assignment
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.windows_dispatch_receipt import check_dispatch
from chameleon.windows_guest_account import account_receipt
from chameleon.windows_guest_preflight import preflight_receipt
from chameleon.windows_study_trial import _assignment, _trial_digest
from test_windows_application import pe_image
from test_windows_bundle import digest
from test_windows_export_frame import transfer
from test_windows_observation_study import CHANGE, FIRST, SID_PIN, study_receipt


def line(record):
    return canonical_json(record) + b"\n"


class GuestDispatchTests(unittest.TestCase):
    def setUp(self):
        self.binding, _, _, _ = self.enterContext(transfer(after=True))
        self.assertEqual(self.binding.expected()[1]["schema_version"], 4)
        self.reviewed = digest(pe_image(3))
        self.events = []
        self.enterContext(patch.object(dispatch, "sys")).platform = "win32"
        self.computer = self.enterContext(patch.object(dispatch, "_computer", return_value="lab.EXAMPLE"))
        self.machine = self.enterContext(patch("chameleon.windows_boot_assignment.read_guest_assignment"))
        self.machine.return_value = encode_assignment(replace(self.binding, prelaunch=None))
        self.enterContext(patch.object(dispatch, "current_account", side_effect=self.account))
        self.access = self.enterContext(patch.object(dispatch, "fixture_access", side_effect=self.fixture))
        self.create = self.enterContext(patch.object(dispatch, "_suspended_fixture", side_effect=self.suspended))
        self.child = Mock(pid=8174, created_filetime=133500000000000001)
        self.child.run.side_effect = lambda *, deadline: self.events.append("run") or 0
        self.claim = Mock(side_effect=lambda request: self.events.append("claim") or True)
        self.options = dict(binding=self.binding, preflight_sha256=self.preflight(self.binding),
                            reviewed_application_sha256=self.reviewed, claim=self.claim, operator_authorized=True)

    def preflight(self, binding, *, registry=True):
        before = json.loads(binding.prelaunch[0].read_bytes())
        trial = binding.trial
        _, assignment = trial.verify_inputs_for_copy(binding.copy_sha256)
        account = account_receipt(trial, assignment, binding.copy_sha256, check_fixture_access=True,
                                  check_registry_access=registry)
        review = preflight_receipt(assignment, before, digest(line(account)), binding.prelaunch[1])
        return digest(line(review))

    @contextmanager
    def account(self, sid, *, check_registry_access=False):
        self.assertEqual(sid, SID_PIN)
        name = "registry" if check_registry_access else "account"
        self.events.append(name)
        yield
        self.events.append("end-" + name)

    @contextmanager
    def fixture(self, *args, **kwargs):
        self.events.append("access")
        yield
        self.events.append("end-access")

    @contextmanager
    def suspended(self, *args, **kwargs):
        self.events.append("create")
        yield self.child

    def check_dispatch(self, binding, run, condition):
        trial = binding.trial
        source = trial.control if condition == "control" else trial.changed
        invocation = json.loads(source.read_bytes())
        pin = self.preflight(binding)
        self.machine.return_value = encode_assignment(replace(binding, prelaunch=None))
        result = dispatch.dispatch_observation(**(self.options | dict(binding=binding, preflight_sha256=pin)))
        expected = dispatch.DispatchRequest(
            experiment_id=run, plan_sha256=trial.study_plan[1], trial_sha256=trial.trial_sha256,
            copy_sha256=binding.copy_sha256, preflight_sha256=pin, condition=condition,
            application_sha256=self.reviewed, invocation_sha256=digest(source.read_bytes()),
            prelaunch_receipt_sha256=binding.prelaunch[1],
        )
        self.claim.assert_called_once_with(expected)
        with self.assertRaises(FrozenInstanceError):
            self.claim.call_args.args[0].condition = "other"
        self.machine.assert_any_call(binding.expected()[1]["lab"]["vm_uuid"])
        self.access.assert_called_once_with(trial.application, invocation["image"], self.reviewed, SID_PIN)
        self.create.assert_called_once_with(trial.application, invocation["command_line"],
                                            invocation["current_directory"], SID_PIN)
        self.child.run.assert_called_once()
        self.assertIsInstance(self.child.run.call_args.kwargs["deadline"], float)
        self.assertEqual(self.events, [
            "account", "registry", "access", "claim", "create", "end-access", "end-registry", "run", "end-account",
        ])
        self.assertIs(result["ok"], True)
        self.assertEqual((result["experiment_id"], result["condition"]), (run, condition))
        self.assertEqual((result["pid"], result["exit_code"]), (8174, 0))
        self.assertEqual(result["created_filetime"], "133500000000000001")
        self.assertEqual(result["prelaunch_receipt_sha256"], binding.prelaunch[1])
        checked, _ = check_dispatch(
            line(result), trial=trial, before=binding.expected()[2], prelaunch_sha256=binding.prelaunch[1],
        )
        self.assertEqual(checked, result)
        self.assertIs(result["live_verified"], False)
        self.assertIs(result["execution_allowed"], False)

    def test_control_is_claimed_once_before_suspended_creation(self):
        self.check_dispatch(self.binding, FIRST, "control")

    def rebind(self, trial):
        _, assignment = _assignment(
            trial.study_plan, trial.experiment_id, trial.application, trial.control, trial.changed,
            trial.collector, trial.collector_config,
        )
        trial = replace(trial, trial_sha256=_trial_digest(assignment, self.binding.copy_sha256))
        path, _ = self.binding.prelaunch
        before = json.loads(path.read_bytes())
        before.update(experiment_id=trial.experiment_id, condition=assignment["condition"],
                      plan_sha256=trial.study_plan[1], trial_sha256=trial.trial_sha256)
        path.write_bytes(line(before))
        return replace(self.binding, trial=trial, prelaunch=(path, digest(path.read_bytes())))

    def test_changed_assignment_uses_its_own_invocation_and_receipt(self):
        trial = replace(self.binding.trial, experiment_id=CHANGE)
        self.check_dispatch(self.rebind(trial), CHANGE, "changed")

    def reject_before_claim(self, **changes):
        with self.assertRaises(EvidenceError):
            dispatch.dispatch_observation(**(self.options | changes))
        self.claim.assert_not_called()
        self.create.assert_not_called()

    def test_legacy_collector_plan_cannot_supply_a_prelaunch_assignment(self):
        _, plan, _ = self.binding.expected()
        legacy = study_receipt(inputs=plan["inputs"], require_collector_profile=True)
        self.assertEqual(legacy["plan"]["schema_version"], 2)
        path = self.binding.trial.study_plan[0].with_name("legacy.json")
        path.write_bytes(canonical_json(legacy))
        trial = replace(self.binding.trial, study_plan=(path, legacy["plan_sha256"]))
        binding = self.rebind(trial)
        self.reject_before_claim(binding=binding, preflight_sha256=self.preflight(binding))

    def test_explicit_authorization_and_independent_review_pins_are_required(self):
        for change in (
            dict(operator_authorized=False), dict(operator_authorized=1),
            dict(reviewed_application_sha256="0" * 64), dict(preflight_sha256="0" * 64),
            dict(preflight_sha256=self.preflight(self.binding, registry=False)),
            dict(binding=replace(self.binding, prelaunch=None)),
            dict(binding=replace(self.binding, copy_sha256="0" * 64)),
        ):
            with self.subTest(change=list(change)):
                self.reject_before_claim(**change)
        dispatch.sys.platform = "linux"
        self.reject_before_claim()

    def test_wrong_machine_or_changed_prelaunch_receipt_prevents_claim(self):
        self.computer.return_value = "other.example"
        self.reject_before_claim()
        self.computer.return_value = "lab.EXAMPLE"
        self.machine.side_effect = EvidenceError("different VM")
        self.reject_before_claim()
        self.machine.side_effect = None
        self.binding.prelaunch[0].write_bytes(b"changed")
        self.reject_before_claim()

    def test_foreign_firmware_binding_and_drift_block_dispatch(self):
        wire = self.machine.return_value
        self.machine.return_value = encode_assignment(replace(self.binding, include_registry_values=False, prelaunch=None))
        self.reject_before_claim()
        self.machine.side_effect = [wire, wire, b"foreign"]
        with self.assertRaises(EvidenceError):
            dispatch.dispatch_observation(**self.options)
        self.child.run.assert_not_called()

    def test_claim_requires_literal_approval_without_retries(self):
        self.claim.side_effect = None
        for decision in (False, None, 1):
            with self.subTest(decision=decision), self.assertRaises(EvidenceError):
                self.claim.reset_mock()
                self.claim.return_value = decision
                dispatch.dispatch_observation(**self.options)
            self.claim.assert_called_once()
            self.create.assert_not_called()

    def test_input_change_during_claim_prevents_creation(self):
        def change(request):
            self.binding.trial.control.write_bytes(b"changed")
            return True

        self.claim.side_effect = change
        with self.assertRaises(EvidenceError):
            dispatch.dispatch_observation(**self.options)
        self.claim.assert_called_once()
        self.create.assert_not_called()

    def test_ambiguous_claim_failure_is_private_and_never_retried(self):
        self.claim.side_effect = OSError("private reservation details")
        with self.assertRaises(EvidenceError) as caught:
            dispatch.dispatch_observation(**self.options)
        self.assertNotIn("private", str(caught.exception))
        self.claim.assert_called_once()
        self.create.assert_not_called()

    def test_expired_claim_is_not_retried(self):
        with patch.object(dispatch, "monotonic", side_effect=[10, 11, 71]), self.assertRaises(EvidenceError):
            dispatch.dispatch_observation(**self.options)
        self.claim.assert_called_once()
        self.create.assert_not_called()

    def test_machine_change_while_suspended_blocks_execution(self):
        self.computer.side_effect = ["lab.EXAMPLE", "lab.EXAMPLE", "other.example"]
        with self.assertRaises(EvidenceError):
            dispatch.dispatch_observation(**self.options)
        self.claim.assert_called_once()
        self.create.assert_called_once()
        self.child.run.assert_not_called()

    def test_failed_exit_is_not_reported_as_success(self):
        self.child.run.side_effect = None
        self.child.run.return_value = 1
        with self.assertRaises(EvidenceError):
            dispatch.dispatch_observation(**self.options)
        self.claim.assert_called_once()
        self.child.run.assert_called_once()
