# SPDX-License-Identifier: GPL-3.0-or-later
"""External process and task observations for a supervised Windows inspection."""

from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import replace
from hashlib import sha256
import os
from pathlib import Path
import select
import subprocess
import sys
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import windows_export_observer as export
from chameleon import windows_supervisor_roles as roles
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired
from chameleon.evidence_manifest import canonical_json
from chameleon.host_link_identity import pin_network_namespace
from chameleon.windows_inspection_policy import ControllerImage
from chameleon.windows_inspection_threads import InspectionThreads, require_inspection_groups
from chameleon.windows_installer import RestoredProfile
from chameleon.windows_supervision import _Process
from chameleon.windows_boot_assignment import AssignmentSource, encode_assignment
from chameleon.windows_supervisor_arguments import TrialProviderLayout, intent_digests
from chameleon.windows_trial_hardware import TrialProfile
from test_windows_export_frame import transfer
from test_windows_supervisor_arguments import PINS, commands, deployment
import test_windows_supervisor_scope as scopes


@contextmanager
def changed(obj, field, value):
    original = getattr(obj, field)
    try:
        setattr(obj, field, value)
        yield
    finally:
        setattr(obj, field, original)


class SupervisorRolesTests(unittest.TestCase):
    def setUp(self):
        self.base = base = scopes.WindowsSupervisorScopeTests()
        self.addCleanup(base.doCleanups)
        base.setUp()
        self.budget = base.budget
        pin = ControllerImage("/usr/local/libexec/inspection/python3", "d" * 64)
        self.policy = base.policy = replace(base.policy, controller_image=pin)
        base.enrollment = replace(base.enrollment, inspection_policy_sha256=self.policy.inspection_policy_sha256)
        self.interpreter = Mock(facts=SimpleNamespace(path=pin.path, sha256=pin.sha256, device=3, inode=11))
        self.opener = self.enterContext(patch.object(roles, "open_inspection_interpreter",
                                                     return_value=nullcontext(self.interpreter)))
        self.stack = self.enterContext(ExitStack())
        self.processes = {pid: Mock(pid=pid, ticks=ticks, directory=pid + 30)
                          for pid, ticks in ((27, 300), (19, 310), (2, 305))}
        self.threads = {pid: Mock() for pid in self.processes}
        for pid, task in self.threads.items():
            task.observe_enrolled.return_value = ((pid, self.processes[pid].ticks),)
        self.threads[19].observe_enrolled.return_value += ((20, 315),)
        self.group = base.group
        self.group.controller = self.processes[27]
        self.group.caller = SimpleNamespace(proc=201, fdinfo=202, descriptors=203)
        self.group._recheck = Mock()
        self.provider = Mock(provider_sha256=self.policy.provider_sha256)
        self.observer = Mock(identity=replace(self.policy.namespace, inode=9))
        self.enterContext(patch.object(roles, "os")).geteuid.return_value = 1001
        self.enterContext(patch.object(roles, "pin_network_namespace", return_value=nullcontext(self.observer)))
        self.account = self.enterContext(patch.object(roles, "require_inspection_groups", return_value=(1002, (5,))))
        self.net = self.enterContext(patch.object(roles, "_open_proc_namespace", return_value=(12, (4, 3))))
        self.identity = self.enterContext(patch.object(roles, "_namespace_fd_identity_at", return_value=(4, 3)))
        self.image = self.enterContext(patch.object(roles, "_recheck_qemu_executable"))
        self.hold = self.enterContext(patch.object(_Process, "hold", side_effect=lambda s, p, pid: self.processes[pid]))
        self.enterContext(patch.object(InspectionThreads, "hold", side_effect=lambda s, d, pid, b: self.threads[pid]))

    def start(self, count=0):
        check = roles.SupervisorRoles(self.stack, self.base.start(), self.provider, self.budget)
        for index in range(count):
            self.phase(check, index)
        return check

    def phase(self, check, index):
        stage, qemu, tpm, roster = scopes._PHASES[index]
        self.group.observe.return_value = self.base.sample(roster)
        return check.observe(stage, qemu, tpm, self.budget)

    def export_case(self, *, trial=False, fault=None, preflight=True, assigned=False):
        if not hasattr(self, "binding"):
            self.binding, _, _, _ = self.enterContext(transfer())
            common, plan, _ = self.binding.expected()
            self.budget = self.base.budget = replace(self.budget, run_id=common["experiment_id"])
            self.provider.provider_sha256 = plan["inputs"]["provider_sha256"]
            self.policy = self.base.policy = replace(self.policy, provider_sha256=self.provider.provider_sha256)
            self.base.enrollment = replace(
                self.base.enrollment, run_id=self.budget.run_id,
                inspection_policy_sha256=self.policy.inspection_policy_sha256,
            )
        self.assignment = None
        if assigned:
            wire = encode_assignment(self.binding)
            self.assignment = AssignmentSource(59, sha256(wire).hexdigest(), (1, 254, len(wire), 311, 312))
        if trial:
            enrollment = self.base.enrollment
            claim = export.trial_claim_record(
                self.binding, claim_sha256=enrollment.claim_sha256, assignment=self.assignment,
                inspection_policy_sha256=enrollment.inspection_policy_sha256,
            )
            self.base.enrollment = replace(enrollment, claim_record_sha256=sha256(claim).hexdigest())
            if fault in ("claim_sha256", "claim_record_sha256"):
                self.base.enrollment = replace(self.base.enrollment, **{fault: "0" * 64})
        check = self.start(1 if preflight else 0)
        self.group.observe.side_effect = lambda budget, *, expected_pids: self.base.sample(expected_pids)
        sample = export.ExportWriter(
            self.budget.run_id, 12, (15, 41), 19, 310, (8, 14), 17, self.base.enrollment.boot_id, 27, 300,
        )
        options = dict(reader=12, qemu_pid=19, swtpm_pid=2, handoff_sha256=sample.handoff_sha256, binding=self.binding,
                       budget=self.budget, operator_authorized=True)
        return check, sample, options

    @contextmanager
    def trial_case(self, fault=None, *, preflight=True, assigned=False):
        check, sample, options = self.export_case(trial=True, fault=fault, preflight=preflight, assigned=assigned)
        if fault == "archive":
            options["binding"] = replace(self.binding, include_registry_values=True)
        plan = deployment() | {"vm_uuid": self.binding.expected()[1]["lab"]["vm_uuid"]}
        for role, pin in (("qemu", PINS.qemu), ("swtpm", PINS.swtpm)):
            facts = getattr(self.provider, role).facts
            facts.path, facts.sha256 = pin
        base = RestoredProfile._from_plan(plan, monitor_fd=41, tpm_fd=42, code_fd=43, vars_fd=44, disk_fd=45)
        machine = TrialProfile(base, 48, self.assignment)
        qemu = b"".join(arg.encode("ascii") + b"\0" for arg in (PINS.qemu[0], *machine.qemu_arguments()))
        tpm = commands(plan, range(41, 48))["swtpm"]
        if fault == "extra":
            qemu += b"-serial\0stdio\0"
        pins = intent_digests(qemu, tpm)
        options.update(deployment=Path("deployment.json"), qemu_arguments_sha256=pins["qemu"],
                       swtpm_arguments_sha256=pins["swtpm"])
        changed_writer = qemu.replace(b"fd=48,", b"fd=49,")
        if fault == "writer":
            qemu = changed_writer
        reads = [qemu, tpm, changed_writer if fault == "drift" else qemu, tpm]
        if fault == "missing":
            reads[-1] = FileNotFoundError()
        observations = Mock()
        observations.layout = TrialProviderLayout(machine, state_fd=47, control_fd=46)
        observations.argv.side_effect = reads
        observations.pipe.return_value = sample
        with (
            patch.object(export.SupervisorCommands, "load", return_value=plan),
            patch.object(export, "_read_generation_argv", observations.argv),
            patch.object(export, "_sample_export_roles", observations.pipe),
        ):
            yield check, options, observations

    @contextmanager
    def resource_case(self, fault=None, *, assigned=False):
        with self.trial_case(fault, preflight=False, assigned=assigned) as (check, options, observations):
            reservation = Mock(controller=check.controller.process, enrollment=check.scope.enrollment)
            sockets = tuple((fd, (1, fd + 100)) for fd in (40, 41, 42, 46))
            initial = self.group.observe.call_count
            stages = []

            def preflight(directory, budget):
                self.assertEqual((directory, budget), (check.controller.process.directory, self.budget))
                stages.append(self.group.observe.call_count - initial)
                if fault == "sockets" and len(stages) == 2:
                    return sockets[:-1] + ((46, (1, 999)),)
                return sockets

            def sample(*args):
                stages.append((self.group.observe.call_count - initial, observations.pipe.call_count))
                return "a" * 64 if observations.resources.call_count != fault else "b" * 64

            observations.resources.side_effect = sample
            with (
                patch.object(export, "TrialReservation", return_value=reservation),
                patch.object(export, "preflight_sockets", side_effect=preflight),
                patch.object(export.TrialResources, "observe", observations.resources),
            ):
                context = export.open_trial_resources(
                    check, trials=Path("/trials"), registry=Path("/registry"), state_fd=47, reservation_fd=51,
                    expected_inodes=(140, 141, 142, 146), assignment=self.assignment,
                    binding=options["binding"], budget=self.budget, operator_authorized=True,
                )
                yield check, options, observations, context, stages

    def test_firmware_cannot_share_a_renumbered_writer_slot(self):
        with self.resource_case(assigned=True) as (check, options, seen, context, _), context as resources:
            seen.pipe.return_value = replace(seen.pipe.return_value, writer_slots=(15, self.assignment.fd))
            options["handoff_sha256"] = seen.pipe.return_value.handoff_sha256
            with self.assertRaises(ContainmentRejected):
                export.observe_trial_handoff(check, resources=resources, **options)
            self.assertTrue(check.failed)
            seen.pipe.assert_called_once()

    def test_trial_resources_bracket_preflight_and_pipe_and_follow_final_role_check(self):
        with self.resource_case() as (check, options, observations, context, stages), context as resources:
            result = export.observe_trial_handoff(check, resources=resources, **options)
            self.assertEqual(stages, [0, 1, (2, 0), (2, 1), (3, 1)])
            sample = call(self.processes[19], self.processes[2], observations.layout, self.budget)
            self.assertEqual(observations.resources.call_args_list, [sample] * 3)
            self.assertEqual(result["kind"], "windows-supervised-trial-handoff")
            self.assertEqual(result["schema_version"], 2)
            self.assertEqual(result["resources_sha256"], "a" * 64)
            self.assertEqual(result["preflight"]["stage"], "preflight")
            self.assertEqual(result["preflight"]["workload"]["process_count"], 1)
            for field in ("execution_allowed", "sender_verified", "live_verified"):
                self.assertIs(result[field], False)
            self.phase(check, 3)

    def test_resource_change_during_handoff_or_after_live_observation_blocks_approval(self):
        for index in (2, 3):
            with self.subTest(index=index), self.resource_case(index) as (check, options, seen, context, _):
                with context as resources, self.assertRaises(ContainmentRejected):
                    export.observe_trial_handoff(check, resources=resources, **options)
                self.assertEqual(seen.resources.call_count, index)
                self.assertTrue(check.failed)
                self.phase(check, 3)

    def test_preflight_socket_drift_or_wrong_trial_claim_prevents_live_observation(self):
        for fault in ("sockets", "claim_record_sha256"):
            with self.subTest(fault=fault), self.resource_case(fault) as (_, _, seen, context, _):
                with self.assertRaises(ContainmentRejected), context:
                    self.fail("unverified trial resources admitted")
                seen.resources.assert_not_called()
                seen.pipe.assert_not_called()

    def test_closed_resource_context_cannot_supply_a_live_observation(self):
        with self.resource_case() as (check, options, seen, context, _):
            with context as resources:
                pass
            with self.assertRaises(ContainmentRejected):
                export.observe_trial_handoff(check, **options)
            with self.assertRaises(ContainmentRejected):
                export.observe_trial_handoff(check, resources=resources, **options)
            seen.resources.assert_not_called()
            seen.pipe.assert_not_called()

    def test_enrollment_pins_only_the_initial_trial_binding_and_independent_host_inputs(self):
        pins = dict(claim_sha256="1" * 64, inspection_policy_sha256="2" * 64)
        with transfer() as (binding, _, _, _):
            common, plan, _ = binding.expected()
            raw = export.trial_claim_record(binding, **pins)
            self.assertEqual(raw, canonical_json({
                "kind": "windows-trial-claim", "schema_version": 1, **common, **pins,
                "vm_uuid": plan["lab"]["vm_uuid"], "snapshot_sha256": plan["lab"]["baseline_sha256"],
                "deployment_sha256": plan["inputs"]["deployment_sha256"],
                "provider_sha256": plan["inputs"]["provider_sha256"],
            }))
            for key in pins:
                with self.subTest(key=key), self.assertRaises(ContainmentRejected):
                    export.trial_claim_record(binding, **(pins | {key: "invalid"}))
        with transfer(after=True) as (binding, _, _, _), self.assertRaises(ContainmentRejected):
            export.trial_claim_record(binding, **pins)

    def test_trial_claim_and_both_command_generations_bracket_the_export_pipe(self):
        with self.trial_case() as (check, options, observations):
            result = export.observe_trial_handoff(check, **options)
        pair = [call.argv(49, 19, 310), call.argv(32, 2, 305)]
        pipe = call.pipe(self.processes[27], self.processes[19], self.processes[2], reader=12, budget=self.budget)
        self.assertEqual(observations.mock_calls, [*pair, pipe, *pair])
        self.assertEqual(result["kind"], "windows-supervised-trial-handoff")
        self.assertEqual(result["schema_version"], 1)
        self.assertNotIn("resources_sha256", result)
        self.assertEqual(result["claim_record_sha256"], check.scope.enrollment.claim_record_sha256)
        self.assertEqual(result["arguments_sha256"], {
            role: options[role + "_arguments_sha256"] for role in ("qemu", "swtpm")
        })
        self.assertEqual(result["handoff_sha256"], options["handoff_sha256"])
        for field in ("execution_allowed", "sender_verified", "live_verified"):
            self.assertIs(result[field], False)
        self.phase(check, 3)

    def test_unmatched_trial_claim_prevents_provider_access(self):
        for field in ("claim_sha256", "claim_record_sha256", "archive"):
            with self.subTest(field=field), self.trial_case(field) as (check, options, observations):
                with self.assertRaises(ContainmentRejected):
                    export.observe_trial_handoff(check, **options)
                self.assertTrue(check.failed)
                with self.assertRaises(ContainmentRejected):
                    export.observe_trial_handoff(check, **options)
                for key in ("deployment", "qemu_arguments_sha256", "swtpm_arguments_sha256"):
                    del options[key]
                with self.assertRaises(ContainmentRejected):
                    export.observe_export_handoff(check, **options)
                self.assertEqual(observations.mock_calls, [])
                self.phase(check, 3)

    def test_trial_command_mismatch_or_loss_leaves_only_retirement(self):
        for fault in ("writer", "extra", "drift", "missing"):
            with self.subTest(fault=fault), self.trial_case(fault) as (check, options, observations):
                with self.assertRaises(ContainmentRejected):
                    export.observe_trial_handoff(check, **options)
                self.assertEqual(observations.pipe.call_count, int(fault in ("drift", "missing")))
                self.assertTrue(check.failed)
                with self.assertRaises(ContainmentRejected):
                    self.phase(check, 2)
                self.phase(check, 3)

    def test_reader_cannot_overlap_the_provider_launch_slots(self):
        for slot in range(41, 49):
            with self.subTest(slot=slot), self.trial_case() as (check, options, seen):
                with self.assertRaises(ContainmentRejected):
                    export.observe_trial_handoff(check, **(options | {"reader": slot}))
                seen.pipe.assert_not_called()
                self.phase(check, 3)

    def test_export_observation_brackets_external_pipe_checks_with_the_enrolled_roster(self):
        check, sample, options = self.export_case()
        with patch.object(export, "_sample_export_roles", return_value=sample) as observe:
            for invalid in ({"operator_authorized": 1}, {"handoff_sha256": "bad"}):
                with self.assertRaises(ContainmentRejected):
                    export.observe_export_handoff(check, **(options | invalid))
            observe.assert_not_called()
            result = export.observe_export_handoff(check, **options)
        observe.assert_called_once_with(
            self.processes[27], self.processes[19], self.processes[2], reader=12, budget=self.budget,
        )
        self.assertEqual(result["handoff_sha256"], sample.handoff_sha256)
        self.assertEqual(result["claim_sha256"], self.base.enrollment.claim_sha256)
        for key, value in self.binding.expected()[0].items():
            self.assertEqual(result[key], value)
        for phase in ("before", "after"):
            self.assertEqual(result[phase]["stage"], phase)
            self.assertEqual(result[phase]["workload"]["process_count"], 3)
        for field in ("execution_allowed", "sender_verified", "live_verified"):
            self.assertIs(result[field], False)
        self.phase(check, 3)

    def test_mismatched_experiment_or_provider_cannot_consume_the_live_checks(self):
        check, sample, options = self.export_case()
        with patch.object(export, "_sample_export_roles") as observe:
            with self.assertRaises(ContainmentRejected):
                export.observe_export_handoff(check, **(options | {"budget": replace(self.budget, run_id="other")}))
            policy = replace(self.policy, provider_sha256="0" * 64)
            with changed(check.scope, "policy", policy), self.assertRaises(ContainmentRejected):
                export.observe_export_handoff(check, **options)
            observe.assert_not_called()
        self.phase(check, 3)

    def test_export_digest_or_boot_disagreement_leaves_only_retirement_available(self):
        for fault in ("claim", "boot", "controller", "provider", "generation", "reader", "run", "pipe"):
            with self.subTest(fault=fault):
                check, sample, options = self.export_case()
                if fault == "claim":
                    options["handoff_sha256"] = "0" * 64
                elif fault != "pipe":
                    sample = replace(sample, **{
                        "boot": {"boot_id": "33333333-aaaa-4444-bbbb-333333333333"},
                        "controller": {"controller_start_ticks": 299},
                        "provider": {"provider_pid": 29}, "generation": {"provider_start_ticks": 312},
                        "reader": {"reader": 17}, "run": {"run_id": "other"},
                    }[fault])
                    options["handoff_sha256"] = sample.handoff_sha256
                failure = ContainmentRejected("unavailable") if fault == "pipe" else None
                with patch.object(export, "_sample_export_roles", return_value=sample, side_effect=failure):
                    with self.assertRaises(ContainmentRejected):
                        export.observe_export_handoff(check, **options)
                with self.assertRaises(ContainmentRejected):
                    self.phase(check, 2)
                self.phase(check, 3)

    def test_changed_provider_thread_after_writer_check_refuses_export_observation(self):
        check, sample, options = self.export_case()

        def change(*args, **kwargs):
            self.threads[19].observe_enrolled.return_value = ((19, 310),)
            return sample

        with patch.object(export, "_sample_export_roles", side_effect=change), self.assertRaises(ContainmentRejected):
            export.observe_export_handoff(check, **options)
        self.assertTrue(check.failed)
        self.phase(check, 3)

    def test_repeated_workload_sample_cannot_confirm_the_second_export_check(self):
        check, sample, options = self.export_case()
        self.group.observe.side_effect = None
        self.group.observe.return_value = self.base.sample(scopes._LIVE)
        with patch.object(export, "_sample_export_roles", return_value=sample), self.assertRaises(ContainmentRejected):
            export.observe_export_handoff(check, **options)
        self.phase(check, 3)

    def test_complete_sequence_pins_roles_across_both_live_checks(self):
        check = self.start()
        for index in range(4):
            result = self.phase(check, index)
            stage, qemu, _, roster = scopes._PHASES[index]
            self.assertEqual(result["stage"], stage)
            self.assertEqual(result["inspection_policy_sha256"], self.policy.inspection_policy_sha256)
            self.assertEqual(result["workload"]["process_count"], len(roster))
            self.assertEqual(result["threads"]["controller"], [[27, 300]])
            if qemu:
                self.assertEqual(result["threads"]["qemu"], [[19, 310], [20, 315]])
                self.assertEqual(result["threads"]["swtpm"], [[2, 305]])
                result["threads"]["qemu"].clear()
            else:
                self.assertEqual(set(result["threads"]), {"controller"})
        self.assertEqual(self.hold.call_count, 2)
        for pid, profile in ((27, "chameleon-guard"), (19, "chameleon-emulator"), (2, "chameleon-tpm")):
            expected = call(201, self.policy.namespace, self.budget, uid=1001, gid=1002, groups=(5,),
                            apparmor_profile=profile, controller=pid == 27)
            self.assertEqual(self.threads[pid].observe_enrolled.call_args_list, [expected] * (8 if pid == 27 else 2))
            if pid != 27:
                self.processes[pid].check.assert_any_call(201, parent=27)
                self.processes[pid].check.assert_called_with(201, exited=True)
        pin = self.policy.controller_image
        self.opener.assert_called_once_with(pin.sha256, self.budget, executable_path=pin.path)
        self.assertEqual(self.interpreter.recheck.call_count, 8)
        for pid, image in ((27, self.interpreter), (19, self.provider.qemu), (2, self.provider.swtpm)):
            self.image.assert_any_call(pid + 30, image.facts, self.budget)

    def test_historical_policy_is_insufficient_for_live_supervision(self):
        policy = self.base.policy = replace(self.policy, controller_image=None)
        self.base.enrollment = replace(self.base.enrollment, inspection_policy_sha256=policy.inspection_policy_sha256)
        with self.assertRaises(ContainmentRejected):
            self.start()
        self.opener.assert_not_called()

    def test_interpreter_must_be_independent_of_both_providers(self):
        for image in (self.provider.qemu, self.provider.swtpm):
            for facts in (SimpleNamespace(sha256="d" * 64, device=4, inode=12),
                          SimpleNamespace(sha256="e" * 64, device=3, inode=11)):
                with changed(image, "facts", facts), self.assertRaises(ContainmentRejected):
                    self.start()
        self.image.assert_not_called()

    def test_controller_mapping_is_required_before_sampling_and_after_retirement(self):
        with changed(self.image, "side_effect", PermissionError()), self.assertRaises(PermissionError):
            self.start()
        check = self.start(1)
        self.interpreter.recheck.side_effect = PermissionError()
        with self.assertRaises(PermissionError):
            self.phase(check, 3)

    def test_wrong_target_namespace_shared_observer_or_wrong_images_prevent_start(self):
        for obj, name, value in (
            (self.observer, "identity", self.policy.namespace),
            (self.observer, "identity", replace(self.observer.identity, boot_id="22222222-aaaa-4444-bbbb-333333333333")),
            (self.net, "return_value", (12, (9, 3))),
            (self.provider, "provider_sha256", "f" * 64),
        ):
            with self.subTest(field=name), changed(obj, name, value), self.assertRaises(ContainmentRejected):
                self.start()
        self.hold.assert_not_called()

    def test_role_rejection_blocks_live_retry_but_preserves_retirement(self):
        for obj, field, value in (
            (self.account, "return_value", (1002, (5, 6))),
            (self.identity, "return_value", (4, 4)),
            (self.threads[19].observe_enrolled, "return_value", ((19, 311),)),
            (self.threads[2].observe_enrolled, "side_effect", PermissionError()),
            (self.image, "side_effect", ContainmentRejected()),
        ):
            with self.subTest(field=field, value=value):
                check = self.start(1)
                with changed(obj, field, value), self.assertRaises((PermissionError, ContainmentRejected)):
                    self.phase(check, 1)
                with self.assertRaises(ContainmentRejected):
                    self.phase(check, 2)
                self.phase(check, 3)

    def test_changed_worker_generation_or_incomplete_exit_is_rejected(self):
        check = self.start(2)
        self.threads[19].observe_enrolled.return_value = ((19, 310), (20, 316))
        with self.assertRaises(ContainmentRejected):
            self.phase(check, 2)
        self.processes[2].check.side_effect = ContainmentRejected()
        with self.assertRaises(ContainmentRejected):
            self.phase(check, 3)

    def test_early_retirement_checks_controller_and_opens_no_providers(self):
        check = self.start(1)
        self.phase(check, 3)
        self.hold.assert_not_called()
        self.threads[27].observe_enrolled.assert_called()

    def test_site_failure_reaches_the_provider_context_on_exit(self):
        @contextmanager
        def provider(pins, budget):
            yield self.provider
            raise TimeoutError("Only a clean exit can recheck the budget")

        with (
            patch.object(roles, "open_supervisor_scope", return_value=nullcontext(self.base.start())),
            patch.object(roles, "open_windows_provider", provider),
            self.assertRaises(RecoveryRequired),
            roles.open_supervisor_roles(self.base.enrollment, self.policy, Mock(), self.budget),
        ):
            raise RecoveryRequired()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0
                     and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private child observation opt-in")
class NativeSupervisorRoleTests(unittest.TestCase):
    def test_inert_child_has_no_enrolled_label_and_cannot_stand_in_for_a_controller(self):
        if not Path("/proc/self/attr/apparmor/current").is_file():
            self.skipTest("AppArmor process attributes unavailable")
        if b"Seccomp:\t0\n" not in Path("/proc/self/status").read_bytes():
            self.skipTest("Requires an unfiltered observer")
        code = (
            "import ctypes,os,select;"
            "assert ctypes.CDLL(None).prctl(38,1,0,0,0)==0;"
            "os.write(1,b'R');select.select([0],[],[],12)"
        )
        budget = Budget("controller-role", monotonic() + 10)
        with ExitStack() as stack:
            namespace = stack.enter_context(pin_network_namespace())
            child = stack.enter_context(subprocess.Popen(
                [sys.executable, "-I", "-S", "-B", "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            ))
            self.assertTrue(select.select([child.stdout], [], [], 5)[0])
            self.assertEqual(child.stdout.read(1), b"R")
            process = _Process.hold(stack, namespace._proc_fd, child.pid)
            tasks = InspectionThreads.hold(stack, process.directory, child.pid, budget)
            process.check(namespace._proc_fd, parent=os.getpid())
            gid, groups = require_inspection_groups()
            def observe(network):
                return tasks.observe_enrolled(
                    namespace._proc_fd, network, budget, uid=os.geteuid(), gid=gid, groups=groups,
                    apparmor_profile="chameleon-missing-control", controller=True,
                )

            with self.assertRaisesRegex(ContainmentRejected, "thread group"):
                observe(replace(namespace.identity, inode=namespace.identity.inode + 1))
            with self.assertRaisesRegex(ContainmentRejected, "enforcing AppArmor profile"):
                observe(namespace.identity)
            child.stdin.close()
            self.assertEqual(child.wait(timeout=3), 0)
            process.check(namespace._proc_fd, exited=True)
