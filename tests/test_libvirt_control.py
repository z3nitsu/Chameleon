# SPDX-License-Identifier: GPL-3.0-or-later

import os
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from threading import Event
from time import monotonic
from unittest.mock import Mock, patch

from chameleon.controller import Budget, RunCancelled
from chameleon.libvirt_control import BoundLibvirtControl, LibvirtControlError, _run_virsh
from chameleon.smoke_cli import load_smoke_lab
from chameleon.storage import DiskRevision, Qcow2Metadata, StorageError, StoragePolicy, StorageReceipt
from chameleon.virtualization import LabBinding, PreflightError, StaticPreflight
from test_virtualization import ACTIVE_XML, DOMAIN_INFO, DOMAIN_XML, PAUSED_INFO, PAUSED_REASON, SNAPSHOT_XML, binding_data


_VIRSH = ("/usr/bin/virsh", "--connect", "qemu:///system", "--no-pkttyagent", "--quiet")
_READ = (*_VIRSH[:3], "--readonly", *_VIRSH[3:])
BINDING = LabBinding.from_mapping(binding_data())
POLICY = StoragePolicy(BINDING.sha256, 9, 10, 107, 2**31, 2**31)
STORAGE = StorageReceipt(
    BINDING.sha256, BINDING.disk_path, 9, 10, 107, 65536, 32768,
    Qcow2Metadata(65536, 4096, 1, "1"), "2026-12-08T15:00:00+00:00",
    revision=DiskRevision(group_gid=107, mode=0o100600, modified_ns=100, changed_ns=101),
)
DOMAIN_ARGS = ("--domain", BINDING.domain_uuid)
INFO = (*_READ, "dominfo", *DOMAIN_ARGS)
INACTIVE = (*_READ, "dumpxml", *DOMAIN_ARGS, "--inactive")
SNAPSHOT = (*_READ, "snapshot-dumpxml", *DOMAIN_ARGS, "--snapshotname", BINDING.snapshot_name)
ACTIVE = (*_READ, "dumpxml", *DOMAIN_ARGS)
STATE = (*_READ, "domstate", *DOMAIN_ARGS)
REASON = (*STATE, "--reason")
CURRENT = (*_READ, "snapshot-current", *DOMAIN_ARGS, "--name")
REVERT = (*_VIRSH, "snapshot-revert", BINDING.domain_uuid, BINDING.snapshot_name)
START = (*_VIRSH, "start", *DOMAIN_ARGS, "--paused")
STOP = (*_VIRSH, "destroy", BINDING.domain_uuid)
EXPECTED_CURRENT = BINDING.snapshot_name.encode()


def static(*, first=DOMAIN_INFO, last=DOMAIN_INFO):
    return [(INFO, first), (INACTIVE, DOMAIN_XML), (SNAPSHOT, SNAPSHOT_XML), (INFO, last)]


def current_domain(observations, *, last_current=EXPECTED_CURRENT):
    return [(CURRENT, EXPECTED_CURRENT), *observations, (CURRENT, last_current)]


def offline(storage=STORAGE, *, last_current=EXPECTED_CURRENT):
    return current_domain([*static(), (None, storage), *static()], last_current=last_current)


def restore_cycle():
    return [*offline(), (REVERT, b""), *offline()]


def paused(*, active=ACTIVE_XML):
    return [
        (INFO, PAUSED_INFO), (REASON, PAUSED_REASON), (INACTIVE, DOMAIN_XML), (SNAPSHOT, SNAPSHOT_XML),
        (ACTIVE, active), (REASON, PAUSED_REASON), (INFO, PAUSED_INFO),
    ]


class BoundControlTests(unittest.TestCase):
    def setUp(self):
        self.cancellation = Event()
        self.budget = Budget("a" * 32, monotonic() + 30, self.cancellation)

    def control(self, schedule, *, policy=POLICY):
        self.schedule = list(schedule)

        def observe(expected):
            self.assertTrue(self.schedule, "Unexpected operation on the lab")
            operation, response = self.schedule.pop(0)
            self.assertEqual(operation, expected)
            if isinstance(response, BaseException):
                raise response
            return response() if callable(response) else response

        def runner(argv, limit, budget):
            self.assertIs(budget, self.budget)
            self.assertGreater(limit, 0)
            return observe(argv)

        def inspector(binding, policy):
            self.assertEqual(binding, BINDING)
            self.assertEqual(policy, POLICY)
            return observe(None)

        return BoundLibvirtControl(BINDING, policy, runner=runner, storage_inspector=inspector)

    def tearDown(self):
        self.assertEqual(getattr(self, "schedule", []), [])

    def test_restore_checks_storage_and_pinned_domain_before_and_after_exact_command(self):
        after = replace(STORAGE, file_bytes=STORAGE.file_bytes + 4096)
        control = self.control([*offline(), (REVERT, b""), *offline(after)])
        self.assertEqual(control.restore_offline(self.budget), after)
        self.assertFalse(control.requires_reconciliation)

    def test_restore_checks_the_prior_snapshot_metadata_before_calling_provider(self):
        changed = replace(STORAGE, qcow2=replace(STORAGE.qcow2, snapshot_id="2"))
        control = self.control(offline(changed))
        with self.assertRaisesRegex(LibvirtControlError, "snapshot metadata changed before restore"):
            control.restore_offline(self.budget, expected_qcow2=STORAGE.qcow2)
        self.assertFalse(control.requires_reconciliation)

    def test_current_snapshot_accepts_only_the_exact_name_with_optional_single_newline(self):
        control = self.control([*offline(), (REVERT, b""), *offline(last_current=EXPECTED_CURRENT + b"\n")])
        self.assertEqual(control.restore_offline(self.budget), STORAGE)
        control = self.control([*offline(), (REVERT, b""), *offline(last_current=EXPECTED_CURRENT + b"\nextra")])
        with self.assertRaisesRegex(LibvirtControlError, "bound snapshot as current"):
            control.restore_offline(self.budget)
        self.assertTrue(control.requires_reconciliation)

    def test_start_brackets_offline_checks_and_returns_only_a_paused_observation(self):
        control = self.control([*restore_cycle(), *offline(), (START, b""), *current_domain(paused())])
        control.restore_offline(self.budget)
        receipt = control.start_paused(self.budget)
        self.assertEqual(receipt.lab_binding_sha256, BINDING.sha256)
        self.assertEqual(receipt.active_domain_id, 7)
        self.assertFalse(receipt.live_containment_verified)
        self.assertFalse(control.requires_reconciliation)
        with self.assertRaisesRegex(LibvirtControlError, "verified restore for this run"):
            control.start_paused(self.budget)

    def test_stop_only_after_paused_preflight_and_idempotent_when_already_off(self):
        control = self.control([
            (STATE, b"paused\n"), *paused(), (STOP, b""), *current_domain(static()),
            (STATE, b"shut off\n"), *current_domain(static()),
        ])
        self.assertEqual(control.stop_paused(self.budget).domain_uuid, BINDING.domain_uuid)
        self.assertEqual(control.stop_paused(self.budget).domain_uuid, BINDING.domain_uuid)
        self.assertFalse(control.requires_reconciliation)

    def test_marker_drift_after_paused_start_requires_reconciliation(self):
        control = self.control([
            *restore_cycle(), *offline(), (START, b""), *current_domain(paused(), last_current=b"other"),
        ])
        control.restore_offline(self.budget)
        with self.assertRaisesRegex(PreflightError, "bound snapshot as current"):
            control.start_paused(self.budget)
        self.assertTrue(control.requires_reconciliation)

    def test_marker_drift_permits_scoped_stop_but_never_a_clean_idle_receipt(self):
        for state, commands in ((b"paused", [*paused(), (STOP, b"")]), (b"shut off", [])):
            with self.subTest(state=state):
                control = self.control([(STATE, state), *commands, (CURRENT, b"other")])
                with self.assertRaisesRegex(PreflightError, "bound snapshot as current"):
                    control.stop_paused(self.budget)
                self.assertEqual(control.requires_reconciliation, bool(commands))
                self.assertEqual(self.schedule, [])

    def test_refuses_running_and_invalid_paused_state_without_stop(self):
        control = self.control([(STATE, b"running\n")])
        with self.assertRaisesRegex(LibvirtControlError, "neither off nor"):
            control.stop_paused(self.budget)
        self.assertFalse(control.requires_reconciliation)

        control = self.control([(STATE, b"paused\n"), (INFO, PAUSED_INFO), (REASON, b"paused (migration)\n")])
        with self.assertRaisesRegex(PreflightError, "user-paused state"):
            control.stop_paused(self.budget)
        self.assertFalse(control.requires_reconciliation)

    def test_restore_and_start_refuse_invalid_storage_before_any_mutation(self):
        for action in ("restore_offline", "start_paused"):
            with self.subTest(action=action):
                setup = restore_cycle() if action == "start_paused" else []
                failed = StorageError("Cannot confirm disk")
                control = self.control([*setup, (CURRENT, EXPECTED_CURRENT), *static(), (None, failed)])
                if setup:
                    control.restore_offline(self.budget)
                with self.assertRaises(StorageError) as caught:
                    getattr(control, action)(self.budget)
                self.assertIs(caught.exception, failed)
                self.assertFalse(control.requires_reconciliation)

                control = self.control([*setup, (CURRENT, EXPECTED_CURRENT), *static(), (None, replace(STORAGE, inode=99))])
                if setup:
                    control.restore_offline(self.budget)
                with self.assertRaisesRegex(LibvirtControlError, "enrolled disk identity"):
                    getattr(control, action)(self.budget)
                self.assertFalse(control.requires_reconciliation)

    def test_failed_post_storage_bracket_prevents_restore(self):
        control = self.control([(CURRENT, EXPECTED_CURRENT), *static(), (None, STORAGE), (INFO, PAUSED_INFO)])
        with self.assertRaisesRegex(PreflightError, "required State value"):
            control.restore_offline(self.budget)
        self.assertFalse(control.requires_reconciliation)

    def test_current_marker_mismatch_prevents_start_and_failed_restore_latches(self):
        control = self.control([*restore_cycle(), *offline(last_current=b"unreviewed\n")])
        control.restore_offline(self.budget)
        with self.assertRaisesRegex(LibvirtControlError, "bound snapshot as current"):
            control.start_paused(self.budget)
        self.assertFalse(control.requires_reconciliation)
        with self.assertRaisesRegex(LibvirtControlError, "verified restore for this run"):
            control.start_paused(self.budget)

        control = self.control([*offline(), (REVERT, b""), *offline(last_current=b"unreviewed\n")])
        with self.assertRaisesRegex(LibvirtControlError, "bound snapshot as current"):
            control.restore_offline(self.budget)
        self.assertTrue(control.requires_reconciliation)
        with self.assertRaisesRegex(LibvirtControlError, "independent reconciliation"):
            control.stop_paused(self.budget)

    def test_restore_rejects_changed_internal_snapshot_identity(self):
        changed = replace(STORAGE, qcow2=replace(STORAGE.qcow2, snapshot_id="2"))
        control = self.control([*offline(), (REVERT, b""), *offline(changed)])
        with self.assertRaisesRegex(LibvirtControlError, "snapshot metadata changed"):
            control.restore_offline(self.budget)
        self.assertTrue(control.requires_reconciliation)

    def test_paused_start_requires_a_fresh_same_run_restore(self):
        control = self.control([])
        with self.assertRaisesRegex(LibvirtControlError, "verified restore for this run"):
            control.start_paused(self.budget)

        control = self.control(restore_cycle())
        control.restore_offline(self.budget)
        with self.assertRaisesRegex(LibvirtControlError, "verified restore for this run"):
            control.start_paused(replace(self.budget, run_id="b" * 32))
        with self.assertRaisesRegex(LibvirtControlError, "verified restore for this run"):
            control.start_paused(self.budget)

    def test_stop_and_failed_restore_invalidate_an_earlier_verified_restore(self):
        control = self.control([*restore_cycle(), (STATE, b"shut off\n"), *current_domain(static())])
        control.restore_offline(self.budget)
        control.stop_paused(self.budget)
        with self.assertRaisesRegex(LibvirtControlError, "verified restore for this run"):
            control.start_paused(self.budget)

        control = self.control([*restore_cycle(), (CURRENT, EXPECTED_CURRENT), (INFO, PAUSED_INFO)])
        control.restore_offline(self.budget)
        with self.assertRaises(PreflightError):
            control.restore_offline(self.budget)
        with self.assertRaisesRegex(LibvirtControlError, "verified restore for this run"):
            control.start_paused(self.budget)

    def test_start_rejects_snapshot_metadata_change_since_restore(self):
        changed = replace(STORAGE, qcow2=replace(STORAGE.qcow2, snapshot_count=2))
        control = self.control([*restore_cycle(), *offline(changed)])
        control.restore_offline(self.budget)
        with self.assertRaisesRegex(LibvirtControlError, "metadata changed after"):
            control.start_paused(self.budget)
        self.assertFalse(control.requires_reconciliation)

    def test_refuses_storage_policy_mismatch_and_invalid_initial_budget(self):
        with self.assertRaisesRegex(LibvirtControlError, "different lab binding"):
            self.control([], policy=replace(POLICY, lab_binding_sha256="0" * 64))
        control = self.control([])
        with self.assertRaises(TimeoutError):
            control.restore_offline(replace(self.budget, deadline=monotonic() - 1))
        with self.assertRaisesRegex(LibvirtControlError, "finite monotonic deadline"):
            control.restore_offline(replace(self.budget, deadline=float("nan")))
        self.cancellation.set()
        with self.assertRaises(RunCancelled):
            control.restore_offline(self.budget)
        self.assertFalse(control.requires_reconciliation)

    def test_nonzero_mutation_rejects_and_latches_without_provider_output(self):
        failure = subprocess.CalledProcessError(1, REVERT, stderr=b"private output")
        control = self.control([*offline(), (REVERT, failure)])
        with self.assertRaisesRegex(LibvirtControlError, "Could not complete") as caught:
            control.restore_offline(self.budget)
        self.assertNotIn("private output", str(caught.exception))
        self.assertTrue(control.requires_reconciliation)
        with self.assertRaisesRegex(LibvirtControlError, "independent reconciliation"):
            control.restore_offline(self.budget)

    def test_late_command_reply_is_timed_out_and_blocks_followup_mutation(self):
        with patch("chameleon.controller.monotonic", return_value=self.budget.deadline - 1) as clock:
            def late_reply():
                clock.return_value = self.budget.deadline + 1
                return b""

            control = self.control([*offline(), (REVERT, late_reply)])
            with self.assertRaises(TimeoutError):
                control.restore_offline(self.budget)
            self.assertTrue(control.requires_reconciliation)

        with self.assertRaisesRegex(LibvirtControlError, "independent reconciliation"):
            control.stop_paused(self.budget)

    def test_cancellation_after_dispatch_preserves_unknown_mutation(self):
        def cancel_after_dispatch():
            self.cancellation.set()
            return b""

        control = self.control([*offline(), (REVERT, cancel_after_dispatch)])
        with self.assertRaises(RunCancelled):
            control.restore_offline(self.budget)
        self.assertTrue(control.requires_reconciliation)
        self.cancellation.clear()
        with self.assertRaisesRegex(LibvirtControlError, "independent reconciliation"):
            control.stop_paused(self.budget)

    def test_start_and_stop_postcondition_failures_leave_adapter_latched(self):
        active = ACTIVE_XML.replace(b"<devices>", b"<devices><interface type='user'/>")
        control = self.control([
            *restore_cycle(), *offline(), (START, b""), (CURRENT, EXPECTED_CURRENT), *paused(active=active)[:5],
        ])
        control.restore_offline(self.budget)
        with self.assertRaises(PreflightError):
            control.start_paused(self.budget)
        self.assertTrue(control.requires_reconciliation)

        control = self.control([(STATE, b"paused\n"), *paused(), (STOP, b""), (CURRENT, EXPECTED_CURRENT), (INFO, PAUSED_INFO)])
        with self.assertRaises(PreflightError):
            control.stop_paused(self.budget)
        self.assertTrue(control.requires_reconciliation)


class LocalVirshRunnerTests(unittest.TestCase):
    def test_runner_uses_fixed_process_environment_pipe_and_budget(self):
        budget = Budget("a" * 32, monotonic() + 30)
        with (
            patch("chameleon.libvirt_control.sys.platform", "linux"),
            patch("chameleon.libvirt_control.subprocess.Popen") as launch,
            patch("chameleon.libvirt_control.selectors.DefaultSelector") as selector,
            patch("chameleon.libvirt_control.os.read", side_effect=[b"ok", b""]) as read,
        ):
            process = launch.return_value
            process.poll.return_value = 0
            process.returncode = 0
            process.stdout.fileno.return_value = 12
            readiness = selector.return_value.__enter__.return_value.select
            readiness.return_value = [object()]
            self.assertEqual(_run_virsh(INFO, 8, budget), b"ok")

        launch.assert_called_once_with(
            INFO, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            cwd="/", env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
        )
        self.assertEqual([call.args for call in read.call_args_list], [(12, 9), (12, 7)])
        self.assertTrue(all(0 < call.args[0] <= 0.05 for call in readiness.call_args_list))
        process.kill.assert_not_called()
        process.stdout.close.assert_called_once()

    def test_runner_cancellation_reaps_only_the_client_with_a_bounded_wait(self):
        cancellation = Event()
        budget = Budget("a" * 32, monotonic() + 30, cancellation)
        with (
            patch("chameleon.libvirt_control.sys.platform", "linux"),
            patch("chameleon.libvirt_control.subprocess.Popen") as launch,
            patch("chameleon.libvirt_control.selectors.DefaultSelector") as selector,
        ):
            process = launch.return_value
            process.poll.return_value = None
            process.wait.side_effect = subprocess.TimeoutExpired(REVERT, 0.1)

            def cancel(_wait):
                cancellation.set()
                return []

            selector.return_value.__enter__.return_value.select.side_effect = cancel
            with self.assertRaises(RunCancelled):
                _run_virsh(REVERT, 8, budget)

        process.kill.assert_called_once()
        process.wait.assert_called_once_with(timeout=0.1)
        process.stdout.close.assert_called_once()

    def test_runner_closes_output_and_reaps_client_on_excess_output(self):
        budget = Budget("a" * 32, monotonic() + 30)
        with (
            patch("chameleon.libvirt_control.sys.platform", "linux"),
            patch("chameleon.libvirt_control.subprocess.Popen") as launch,
            patch("chameleon.libvirt_control.selectors.DefaultSelector") as selector,
            patch("chameleon.libvirt_control.os.read", return_value=b"012345678"),
        ):
            process = launch.return_value
            process.poll.return_value = None
            selector.return_value.__enter__.return_value.select.return_value = [object()]
            with self.assertRaisesRegex(LibvirtControlError, "output limit"):
                _run_virsh(INFO, 8, budget)
        process.kill.assert_called_once()
        process.wait.assert_called_once_with(timeout=0.1)
        process.stdout.close.assert_called_once()


@unittest.skipUnless(
    sys.platform == "linux" and os.environ.get("CHAMELEON_NATIVE_BLACKOUT_PREFLIGHT_LAB"),
    "set CHAMELEON_NATIVE_BLACKOUT_PREFLIGHT_LAB for an authorized powered-off Linux Blackout enrollment",
)
class NativeBlackoutIdleControlTests(unittest.TestCase):
    def test_original_idle_enrollment_rejects_wrong_snapshot_xml_digests_and_disk_inode(self):
        lab = load_smoke_lab(Path(os.environ["CHAMELEON_NATIVE_BLACKOUT_PREFLIGHT_LAB"]))
        binding, storage_policy = lab.binding, lab.storage
        domain = ("--domain", binding.domain_uuid)
        read_only_requests = {
            (*_READ, "dominfo", *domain),
            (*_READ, "dumpxml", *domain, "--inactive"),
            (*_READ, "snapshot-dumpxml", *domain, "--snapshotname", binding.snapshot_name),
            (*_READ, "snapshot-current", *domain, "--name"),
        }

        def runner(argv, limit, budget):
            self.assertTrue(argv in read_only_requests, "Live preflight attempted a request outside the enrolled read-only set")
            return _run_virsh(argv, limit, budget)

        budget = Budget("a" * 32, monotonic() + 30)
        enrolled = BoundLibvirtControl(binding, storage_policy, runner=runner)
        before = enrolled.inspect_idle(budget)
        other = "other" if binding.snapshot_name != "other" else "unselected"
        wrong_snapshot = replace(binding, snapshot_name=other)
        standalone = StaticPreflight(lambda argv, limit: runner(argv, limit, budget))
        self.assertEqual(standalone.check(binding).snapshot_name, binding.snapshot_name)
        with self.assertRaisesRegex(PreflightError, "bound snapshot as current"):
            standalone.check(wrong_snapshot)
        wrong_policy = replace(storage_policy, lab_binding_sha256=wrong_snapshot.sha256)
        with self.assertRaisesRegex(LibvirtControlError, "bound snapshot as current"):
            BoundLibvirtControl(wrong_snapshot, wrong_policy, runner=runner).inspect_idle(budget)
        for field, error in (
            ("snapshot_xml_sha256", "The snapshot XML differs from the reviewed digest."),
            ("domain_xml_sha256", "The domain XML differs from the reviewed digest."),
        ):
            digest = getattr(binding, field)
            wrong_digest = ("1" if digest[0] == "0" else "0") + digest[1:]
            changed_binding = replace(binding, **{field: wrong_digest})
            changed_policy = replace(storage_policy, lab_binding_sha256=changed_binding.sha256)
            with self.subTest(field=field):
                with self.assertRaises(PreflightError) as rejected:
                    BoundLibvirtControl(changed_binding, changed_policy, runner=runner).inspect_idle(budget)
                self.assertEqual(str(rejected.exception), error)

        wrong_inode = 1 if storage_policy.inode != 1 else 2
        with self.assertRaises(StorageError) as rejected:
            BoundLibvirtControl(binding, replace(storage_policy, inode=wrong_inode), runner=runner).inspect_idle(budget)
        self.assertEqual(str(rejected.exception), "Disk identity differs from the enrolled filesystem device, inode, or owner")
        after = enrolled.inspect_idle(budget)
        self.assertTrue(replace(after, checked_at_utc=before.checked_at_utc) == before, "The enrolled idle storage facts changed")
