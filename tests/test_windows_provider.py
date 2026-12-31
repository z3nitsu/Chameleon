# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline admission of two independent Windows inspection provider executables."""

from contextlib import ExitStack, contextmanager
from dataclasses import replace
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryFile
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon.controller import Budget, ContainmentRejected
from chameleon.evidence_manifest import canonical_json
from chameleon.host_link_identity import HostLinkIdentityError, _open_directory, _read_entry, pin_network_namespace
from chameleon.qemu_executable import (
    PinnedQemuExecutable, QemuExecutableError, QemuExecutableFacts, open_qemu_launch_executable,
)
from chameleon.qemu_guard_identity import _require_guest_namespace
from chameleon.qemu_runtime import _MAX_STAT, _start_ticks
from chameleon.route_netlink import RouteNetlinkError
from chameleon.windows_inspection_capacity import InspectionCapacity, InspectionResources
from chameleon.windows_inspection_host import LinuxInspectionPolicy
from chameleon.windows_inspection_storage import InspectionStorage
from chameleon.windows_paused_inspection import InspectionChild, _OwnedChild
from chameleon.windows_provider import WindowsProviderPins
from chameleon.windows_supervisor_plan import plan_supervision
from test_windows_deployment import invoke
import test_windows_paused_inspection as paused


ACTION = "verify-inspection-provider"
QEMU = ("/usr/bin/qemu-system-x86_64", "ab" * 32)
TPM = ("/usr/bin/swtpm", "cd" * 32)
PROVIDER_SHA256 = sha256(canonical_json({
    "qemu": {"bytes": 101, "sha256": QEMU[1]}, "swtpm": {"bytes": 73, "sha256": TPM[1]},
})).hexdigest()
OPENER = "chameleon.windows_provider.open_qemu_launch_executable"
INVENTORY = "chameleon.windows_paused_inspection.require_loopback_only"
PEERS = "chameleon.windows_inspection_channels.inspect_unix_stream_pair"
SYSCALL = "chameleon.windows_paused_inspection._syscall"
NATIVE_CHANNELS = os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1"


def arguments(qemu=QEMU, swtpm=TPM):
    return [ACTION, "--qemu", *qemu, "--swtpm", *swtpm]


class WindowsProviderSyntaxTests(unittest.TestCase):
    def test_both_private_pairs_are_required_unique_and_unabbreviated(self):
        args = arguments(("private-emulator", QEMU[1]), ("private-tpm", TPM[1]))
        for i in (1, 4):
            with self.subTest(option=args[i]):
                invoke(*args[:i], *args[i + 3:], expected=2)
                invoke(*args, *args[i:i + 3], expected=2)
                invoke(*args[:i], args[i][:-1], *args[i + 1:], expected=2)
        invoke(*args[:-1], expected=2)
        invoke(*args, "private-extra", expected=2)

    def test_unsupported_platform_refuses_before_opening_executables(self):
        with patch(OPENER) as opener, patch.object(sys, "platform", "win32"):
            invoke(*arguments(), expected=1)
            opener.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsProviderTests(unittest.TestCase):
    def setUp(self):
        self.held = {}
        self.checked = set()
        self.opened = []
        self.fault = ""
        self.opener = self.enterContext(patch(OPENER, side_effect=self.open))
        if not NATIVE_CHANNELS:
            # Scripted providers also run where the kernel denies kcmp.
            self.enterContext(patch(SYSCALL)).return_value.return_value = 0

    @contextmanager
    def open(self, expected_sha256, budget, *, executable_path):
        budget.check()
        pair = executable_path, expected_sha256
        self.assertIn(pair, (QEMU, TPM))
        self.assertNotIn(pair, self.held)
        if self.fault == "second-open" and self.held:
            raise QemuExecutableError("private-open")
        size = 101 if pair == QEMU else 73
        inode = 10 if pair == QEMU or self.fault == "alias" else 11
        facts = QemuExecutableFacts(executable_path, expected_sha256, 5, inode, size, 0, 0, 0o755, 1, 2)

        def recheck():
            self.assertEqual(set(self.held), {QEMU, TPM})
            for stream in self.held.values():
                self.assertFalse(stream.closed)
            self.checked.add(pair)
            if self.fault == pair:
                raise QemuExecutableError("private-recheck")

        with TemporaryFile() as stream:
            self.opened.append(stream)
            self.held[pair] = stream
            try:
                yield PinnedQemuExecutable(stream.fileno(), facts, recheck)
            finally:
                del self.held[pair]

    def assert_released(self):
        self.assertFalse(self.held)
        self.assertTrue(all(stream.closed for stream in self.opened))

    def test_rechecks_both_held_pins_and_reports_only_file_facts(self):
        result = invoke(*arguments())
        self.assertEqual(result["action"], ACTION)
        self.assertIs(result["live_verified"], False)
        self.assertEqual(result["executables"], {
            "qemu": {"bytes": 101, "sha256": QEMU[1]},
            "swtpm": {"bytes": 73, "sha256": TPM[1]},
        })
        self.assertEqual(self.checked, {QEMU, TPM})
        self.assertEqual(result["provider_sha256"], sha256(canonical_json(result["executables"])).hexdigest())
        self.assertEqual(len(self.opened), 2)
        self.assert_released()
        self.assertNotIn("/usr/bin/", json.dumps(result))

    def test_invalid_paths_pins_and_repeated_inputs_fail_before_open(self):
        for pair in (
            ("private-relative", QEMU[1]), ("/usr/../private-qemu", QEMU[1]),
            (QEMU[0], QEMU[1].upper()), (QEMU[0], QEMU[1][:-1]), (QEMU[0], "z" * 64),
            (TPM[0], QEMU[1]), (QEMU[0], TPM[1]),
        ):
            with self.subTest(pair=pair):
                invoke(*arguments(qemu=pair), expected=1)
        invoke(*arguments(swtpm=(TPM[0], "private-pin")), expected=1)
        self.opener.assert_not_called()

    def test_inode_alias_open_failure_and_each_failed_recheck_release_every_pin(self):
        for fault in ("alias", "second-open", QEMU, TPM):
            with self.subTest(fault=fault):
                self.fault = fault
                self.checked.clear()
                self.opened.clear()
                invoke(*arguments(), expected=1)
                self.assertEqual(len(self.opened), 1 if fault == "second-open" else 2)
                if fault in (QEMU, TPM):
                    self.assertIn(fault, self.checked)
                self.assert_released()

    def test_provider_kind_and_pin_errors_refuse_before_claim_or_launch(self):
        case = paused.WindowsPausedInspectionTests()
        self.addCleanup(case.doCleanups)
        case.prepare()
        pins = WindowsProviderPins(QEMU, TPM)
        with self.assertRaises(ContainmentRejected):
            case.inspect(provider_pins=pins)
        case.host.kind = "supervised"
        with self.assertRaises(ContainmentRejected):
            case.inspect()
        with self.assertRaises(ContainmentRejected):
            case.inspect(provider_pins=pins)
        ns = self.enterContext(pin_network_namespace()).identity
        for call, result in (("getegid", 0), ("getgroups", [0]), ("getresgid", (os.getegid(),) * 2 + (0,))):
            with self.subTest(call=call), patch.object(os, call, return_value=result), self.assertRaises(ContainmentRejected):
                case.inspect(provider_pins=pins, expected_namespace=ns)
        self.opener.assert_not_called()
        with self.assertRaises(HostLinkIdentityError):
            case.inspect(provider_pins=pins, expected_namespace=replace(ns, inode=ns.inode + 1))
        self.assert_released()
        self.assertFalse(case.active.exists())
        self.assertFalse(list(case.journal.iterdir()))
        with patch(INVENTORY) as inventory, self.assertRaises(ContainmentRejected):
            case.inspect(provider_pins=pins, expected_namespace=ns, expected_provider_sha256="0" * 64)
        inventory.assert_not_called()
        self.assert_released()
        self.assertFalse(case.active.exists())
        self.assertFalse(list(case.journal.iterdir()))
        self.fault = "second-open"
        with self.assertRaises(ValueError):
            case.inspect(provider_pins=pins, expected_namespace=ns)
        self.assert_released()
        self.assertFalse(case.active.exists())
        self.assertFalse(list(case.journal.iterdir()))
        self.assertEqual(case.host.starts, [])

    def test_profile_collision_precedes_channel_observation_and_restore_claim(self):
        case = paused.WindowsPausedInspectionTests()
        self.addCleanup(case.doCleanups)
        case.prepare()
        case.host.kind = "supervised"
        ns = self.enterContext(pin_network_namespace()).identity
        with patch(INVENTORY), patch(PEERS) as pairs, self.assertRaises(ContainmentRejected):
            case.inspect(provider_pins=WindowsProviderPins(QEMU, TPM), expected_namespace=ns,
                         profiles=("chameleon-shared", "chameleon-shared"))
        pairs.assert_not_called()
        self.assertFalse(case.active.exists())
        self.assertFalse(list(case.journal.iterdir()))
        self.assertEqual(case.host.starts, [])
        self.assert_released()

    def test_trial_binding_precedes_consumption_and_survives_preflight_refusal(self):
        from chameleon.config import ConfigurationError
        from test_windows_study_trial import FIRST, SECOND, WindowsStudyTrialTests

        provider = PROVIDER_SHA256
        study = WindowsStudyTrialTests()
        self.addCleanup(study.doCleanups)
        study.setUp(provider)
        case = paused.WindowsPausedInspectionTests()
        case.fixture = f = study.fixture
        case.journal = f.root / "journal"
        case.journal.mkdir(mode=0o700)
        case.host = paused.ScriptedHost(self, f, case.journal, "refused")
        f.state = study.trials / FIRST
        trial = study.inspection_pin(FIRST, study.prepare(FIRST)["trial_sha256"])
        other = study.prepare(SECOND)["trial_sha256"]
        options = dict(provider_pins=WindowsProviderPins(QEMU, TPM),
                       expected_namespace=self.enterContext(pin_network_namespace()).identity)
        with self.assertRaises(ContainmentRejected):
            case.inspect(trial=trial)
        case.host.kind = "supervised"
        with self.assertRaises(ContainmentRejected):
            case.inspect(trial=trial, **options)
        self.opener.assert_not_called()
        options["expected_provider_sha256"] = provider
        with patch(INVENTORY), patch(PEERS):
            for wrong in (replace(trial, experiment_id=SECOND), replace(trial, trial_sha256=other)):
                with self.assertRaises(ConfigurationError):
                    case.inspect(trial=wrong, **options)
                study.assert_copy(f.state)
                self.assertEqual(list(case.journal.iterdir()), [])
                self.assertEqual(case.host.checks, [])
                self.assertFalse(any(f.registry.rglob("active.json")))
            with self.assertRaises(ContainmentRejected):
                case.inspect(trial=trial, **options)
        self.assertEqual(case.host.checks, ["preflight", "retired"])
        self.assertEqual(case.host.starts, [])
        self.assert_released()
        self.assertEqual([p.name for p in case.journal.iterdir()], ["claim.json"])
        claim = json.loads((case.journal / "claim.json").read_bytes())
        self.assertEqual(claim["schema_version"], 3)
        self.assertEqual(claim["trial_sha256"], trial.trial_sha256)
        self.assertEqual(claim["provider_sha256"], provider)
        study.verify(FIRST, trial.trial_sha256, expected=1)
        study.verify(SECOND, other)
        review = invoke("diagnose-paused-inspection", case.journal, *f.binding, "--snapshot-sha256", f.snapshot,
                        "--run-id", "paused-test", "--claim-sha256", claim["claim_sha256"],
                        "--provider-sha256", provider, "--trial-sha256", trial.trial_sha256)
        self.assertEqual(review["outcome"], "unconfirmed")

    def policy_case(self):
        case = paused.WindowsPausedInspectionTests()
        self.addCleanup(case.doCleanups)
        case.prepare("refused")
        namespace = self.enterContext(pin_network_namespace())
        capacity = InspectionCapacity(os.geteuid(), 6 * 2**30, 512 * 2**20, "e" * 64)
        policy = LinuxInspectionPolicy(
            capacity, namespace.identity, PROVIDER_SHA256, "chameleon-guard", "chameleon-emulator", "chameleon-tpm",
        )
        resources = InspectionResources(capacity, Mock(), namespace)
        self.enterContext(patch.object(resources, "observe"))
        return case, dict(
            inspection_policy=policy, provider_pins=WindowsProviderPins(QEMU, TPM),
            expected_namespace=namespace.identity, expected_provider_sha256=PROVIDER_SHA256,
            profiles=(policy.qemu_profile, policy.swtpm_profile), resources=resources,
        )

    def test_policy_requires_matching_supervised_pins_and_resources_before_open(self):
        case, options = self.policy_case()
        policy = options["inspection_policy"]
        with self.assertRaises(ContainmentRejected):
            case.inspect(inspection_policy=policy)
        case.host.kind = "supervised"
        other = replace(policy.namespace, inode=policy.namespace.inode + 1)
        other_capacity = replace(policy.capacity, overhead_bytes=policy.capacity.overhead_bytes + 1)
        for changed in (
            {"inspection_policy": policy.inspection_policy_sha256},
            {"provider_pins": None}, {"expected_provider_sha256": None}, {"expected_provider_sha256": "0" * 64},
            {"expected_namespace": None}, {"expected_namespace": other},
            {"profiles": None}, {"profiles": (policy.swtpm_profile, policy.qemu_profile)},
            {"resources": None}, {"inspection_policy": replace(policy, capacity=other_capacity)},
            {"inspection_policy": replace(policy, namespace=other), "expected_namespace": other},
        ):
            with self.subTest(changed=changed), self.assertRaises(ContainmentRejected):
                case.inspect(**(options | changed))
        self.opener.assert_not_called()
        options["resources"].observe.assert_not_called()
        self.assertFalse(case.active.exists())
        self.assertFalse((case.fixture.state / paused.restored.MARKER).exists())
        self.assertEqual(list(case.journal.iterdir()), [])
        self.assertEqual(case.host.checks, [])
        self.assertEqual(case.host.starts, [])

    def test_policy_binding_survives_supervised_preflight_refusal(self):
        case, options = self.policy_case()
        f = case.fixture
        planned = plan_supervision(
            str(f.state), f.plan, f.pin, f.snapshot, budget=Budget("paused-test", monotonic() + 30),
            expected_version=paused.VERSION, inspection_policy=options["inspection_policy"],
        )
        case.host.kind = "supervised"
        with patch(INVENTORY), patch(PEERS), self.assertRaises(ContainmentRejected):
            case.inspect(**options)
        case.assert_stopped_and_reserved()
        self.assertEqual(case.host.checks, ["preflight", "retired"])
        self.assertEqual(case.host.starts, [])
        self.assert_released()
        self.assertEqual([p.name for p in case.journal.iterdir()], ["claim.json"])
        claim = json.loads((case.journal / "claim.json").read_bytes())
        policy = options["inspection_policy"]
        self.assertEqual(claim["schema_version"], 4)
        self.assertEqual(claim["provider_sha256"], PROVIDER_SHA256)
        self.assertEqual(claim["inspection_policy_sha256"], policy.inspection_policy_sha256)
        self.assertEqual(case.host.plan.inspection_policy_sha256, policy.inspection_policy_sha256)
        self.assertEqual(case.host.plan.claim_record_sha256, sha256((case.journal / "claim.json").read_bytes()).hexdigest())
        self.assertEqual(planned.claim_sha256, case.host.plan.claim_sha256)
        self.assertEqual(planned.claim_record_sha256, case.host.plan.claim_record_sha256)
        self.assertNotIn("trial_sha256", claim)
        self.assertNotIn(policy.controller_profile, json.dumps(claim))

    def test_network_inventory_must_pass_before_claim_and_before_each_release(self):
        ns = self.enterContext(pin_network_namespace()).identity
        for stage in ("claim", "swtpm", "qemu"):
            with self.subTest(stage=stage):
                case = paused.WindowsPausedInspectionTests()
                self.addCleanup(case.doCleanups)
                case.prepare()
                case.host.kind = "supervised"

                def inventory(*, deadline):
                    self.assertGreater(deadline, monotonic())
                    if stage == "claim" or stage in case.host.starts:
                        raise RouteNetlinkError("Unexpected second interface")

                with patch(INVENTORY, side_effect=inventory), patch(PEERS) as observe, patch(
                    "os.write", wraps=os.write,
                ) as writes, self.assertRaisesRegex(ContainmentRejected, "loopback-only"):
                    case.inspect(provider_pins=WindowsProviderPins(QEMU, TPM), expected_namespace=ns)
                self.assertEqual([c.args[1] for c in writes.call_args_list if c.args[1] == b"1"],
                                 [b"1"] if stage == "qemu" else [])
                if stage == "claim":
                    observe.assert_not_called()
                    self.assertFalse(case.active.exists())
                    self.assertFalse(list(case.journal.iterdir()))
                    self.assertFalse(case.host.checks)
                else:
                    case.assert_stopped_and_reserved()
                    self.assertEqual(case.host.checks, ["preflight", "retired"])
                    self.assertEqual(case.host.starts[-1], stage)
                    self.assertFalse((case.journal / "result.json").exists())
                self.assert_released()

    def test_tpm_namespace_drift_while_qemu_is_waiting_prevents_second_release(self):
        ns = self.enterContext(pin_network_namespace()).identity
        case = paused.WindowsPausedInspectionTests()
        self.addCleanup(case.doCleanups)
        case.prepare()
        case.host.kind = "supervised"

        def observe(process, namespace):
            if "qemu" in case.host.starts:
                tpm = case.host.children["swtpm"].pid
                if os.path.samestat(os.fstat(process), os.stat(f"/proc/{tpm}")):
                    raise ContainmentRejected("TPM moved")
            _require_guest_namespace(process, namespace)

        with patch(INVENTORY), patch(PEERS), patch(
            "chameleon.windows_paused_inspection._require_guest_namespace", side_effect=observe,
        ), patch("os.write", wraps=os.write) as writes, self.assertRaisesRegex(ContainmentRejected, "TPM moved"):
            case.inspect(provider_pins=WindowsProviderPins(QEMU, TPM), expected_namespace=ns)
        self.assertEqual([c.args[1] for c in writes.call_args_list if c.args[1] == b"1"], [b"1"])
        self.assertEqual(case.host.checks, ["preflight", "retired"])
        case.assert_stopped_and_reserved()
        self.assert_released()

    def test_late_link_inventory_failure_prevents_receipt_even_after_clean_exits(self):
        ns = self.enterContext(pin_network_namespace()).identity
        for stage in ("after", "retired"):
            with self.subTest(stage=stage):
                case = paused.WindowsPausedInspectionTests()
                self.addCleanup(case.doCleanups)
                case.prepare()
                case.host.kind = "supervised"

                def inventory(*, deadline):
                    if stage in case.host.checks:
                        raise RouteNetlinkError("Unexpected link")

                with patch(INVENTORY, side_effect=inventory), patch(PEERS), patch.object(
                    _OwnedChild, "check_image",
                ), patch("chameleon.windows_paused_inspection.inspect_windows_channels") as live, patch(
                    "chameleon.windows_paused_inspection.OriginalChannels.check",
                ), self.assertRaisesRegex(ContainmentRejected, "loopback-only"):
                    case.inspect(provider_pins=WindowsProviderPins(QEMU, TPM), expected_namespace=ns)
                self.assertEqual(live.call_count, 2)
                self.assertTrue(all(c.kwargs["verify_threads"] is True for c in live.call_args_list))
                p = case.host.plan.profile
                expected = InspectionStorage(p.code_fd, p.vars_fd, p.disk_fd, case.host.plan.tpm.pass_fds[1])
                self.assertEqual([c.kwargs["storage"] for c in live.call_args_list], [expected, expected])
                self.assertEqual(case.host.checks, ["preflight", "before", "after", "retired"])
                self.assertEqual("quit" in case.host.commands(), stage == "retired")
                if stage == "retired":
                    self.assertTrue(all(child.returncode == 0 for child in case.host.children.values()))
                self.assertFalse((case.journal / "result.json").exists())
                case.assert_stopped_and_reserved()
                self.assert_released()

    def test_guard_missing_executable_descriptor_is_never_released(self):
        case = paused.WindowsPausedInspectionTests()
        self.addCleanup(case.doCleanups)
        case.prepare("missing-executable")
        case.host.kind = "supervised"
        ns = self.enterContext(pin_network_namespace()).identity
        with patch(INVENTORY), patch(PEERS):
            with self.assertRaises((ContainmentRejected, OSError)):
                case.inspect(provider_pins=WindowsProviderPins(QEMU, TPM), expected_namespace=ns)
        case.assert_stopped_and_reserved()
        self.assertEqual(case.host.starts, ["swtpm"])
        self.assert_released()
        self.assertEqual([p.name for p in case.journal.iterdir()], ["claim.json"])
        claim = json.loads((case.journal / "claim.json").read_bytes())
        self.assertEqual(claim["schema_version"], 2)
        self.assertEqual(claim["provider_sha256"], PROVIDER_SHA256)

    def test_supervised_guard_requires_the_exact_ready_descriptor_table_before_release(self):
        self.check_faults(("file", "directory", "pipe", "stderr", "inheritable-image"))

    @unittest.skipUnless(NATIVE_CHANNELS, "Private guard comparison opt-in")
    def test_second_open_of_the_same_inode_is_not_the_inherited_description(self):
        self.check_faults(("reopened",))

    @unittest.skipUnless(NATIVE_CHANNELS, "Private guard comparison opt-in")
    def test_supervised_children_reject_same_inode_reopens_after_release(self):
        ns = self.enterContext(pin_network_namespace()).identity
        for fault in ("swtpm:live-reopened", "qemu:live-reopened", "qemu:late-reopened"):
            with self.subTest(fault=fault), ExitStack() as stack:
                case = paused.WindowsPausedInspectionTests()
                stack.callback(case.doCleanups)
                case.prepare(fault)
                case.host.kind = "supervised"
                # Simulate image and network checks while retaining kernel file comparisons.
                with patch(INVENTORY), patch(PEERS), patch.object(_OwnedChild, "check_image"), patch(
                    "chameleon.windows_paused_inspection.inspect_windows_channels",
                ), patch("chameleon.windows_paused_inspection.OriginalChannels.check"):
                    with self.assertRaisesRegex(ContainmentRejected, "file description"):
                        case.inspect(provider_pins=WindowsProviderPins(QEMU, TPM), expected_namespace=ns)
                self.assertTrue(case.host.log.with_suffix(".ready").is_file())
                self.assertEqual(case.host.starts, ["swtpm", "qemu"])
                self.assertEqual(case.host.checks[-1], "retired")
                commands = case.host.commands()
                if fault == "qemu:late-reopened":
                    self.assertIn("query-named-block-nodes", commands)
                else:
                    self.assertEqual(commands, [])
                self.assertNotIn("quit", commands)
                self.assertFalse((case.journal / "result.json").exists())
                case.assert_stopped_and_reserved()
                self.assert_released()

    def check_faults(self, changes):
        ns = self.enterContext(pin_network_namespace()).identity
        for role in ("swtpm", "qemu"):
            for change in changes:
                fault = f"{role}:{change}"
                with self.subTest(fault=fault), ExitStack() as stack:
                    case = paused.WindowsPausedInspectionTests()
                    stack.callback(case.doCleanups)
                    case.prepare(fault)
                    case.host.kind = "supervised"
                    with patch(INVENTORY), patch(PEERS), patch("os.write", wraps=os.write) as writes:
                        with self.assertRaises(ContainmentRejected):
                            case.inspect(provider_pins=WindowsProviderPins(QEMU, TPM), expected_namespace=ns)
                    self.assertEqual(case.host.log.with_suffix(".fault").read_text(encoding="ascii"), fault)
                    self.assertEqual(case.host.starts, ["swtpm", "qemu"] if role == "qemu" else ["swtpm"])
                    self.assertEqual([c.args[1] for c in writes.call_args_list if c.args[1] == b"1"],
                                     [b"1"] if role == "qemu" else [])
                    self.assertEqual(case.host.checks, ["preflight", "retired"])
                    self.assertFalse((case.journal / "result.json").exists())
                    case.assert_stopped_and_reserved()
                    self.assert_released()

    def test_file_comparison_denied_after_intent_prevents_release(self):
        ns = self.enterContext(pin_network_namespace()).identity
        case = paused.WindowsPausedInspectionTests()
        self.addCleanup(case.doCleanups)
        case.prepare()
        case.host.kind = "supervised"
        intent = case.journal / "swtpm.json"
        checks = []

        def compare(*args):
            checks.append(intent.exists())
            return -1 if checks[-1] else 0

        with patch(INVENTORY), patch(PEERS), patch(SYSCALL, return_value=compare), patch(
            "os.write", wraps=os.write,
        ) as writes, self.assertRaisesRegex(ContainmentRejected, "file description"):
            case.inspect(provider_pins=WindowsProviderPins(QEMU, TPM), expected_namespace=ns)
        self.assertEqual(checks, [False] * 4 + [True])  # TPM control, state, executable and gate
        self.assertFalse(any(c.args[1] == b"1" for c in writes.call_args_list))
        self.assertEqual(case.host.starts, ["swtpm"])
        self.assertEqual(case.host.checks, ["preflight", "retired"])
        self.assertEqual({p.name for p in case.journal.iterdir()}, {"claim.json", "swtpm.json"})
        case.assert_stopped_and_reserved()
        self.assert_released()

    def test_bad_or_unclosed_acknowledgment_never_releases_the_guard(self):
        ns = self.enterContext(pin_network_namespace()).identity
        for fault, error in (("bad-ready", ContainmentRejected), ("held-ready", TimeoutError)):
            with self.subTest(fault=fault):
                case = paused.WindowsPausedInspectionTests()
                self.addCleanup(case.doCleanups)
                case.prepare(fault)
                case.host.kind = "supervised"
                with patch(INVENTORY), patch(PEERS), patch("os.write", wraps=os.write) as writes, self.assertRaises(error):
                    case.inspect(provider_pins=WindowsProviderPins(QEMU, TPM), expected_namespace=ns, seconds=2)
                self.assertFalse(any(c.args[1] == b"1" for c in writes.call_args_list))
                self.assertEqual(case.host.starts, ["swtpm"])
                self.assertTrue(case.host.children["swtpm"].stdout.closed)
                self.assertEqual(case.host.checks, ["preflight", "retired"])
                self.assertEqual([p.name for p in case.journal.iterdir()], ["claim.json"])
                case.assert_stopped_and_reserved()
                self.assert_released()

    def test_either_pin_changing_before_a_release_blocks_that_launch(self):
        ns = self.enterContext(pin_network_namespace()).identity
        for stage in ("preflight", "swtpm", "qemu"):
            with self.subTest(stage=stage):
                self.fault = ""
                case = paused.WindowsPausedInspectionTests()
                self.addCleanup(case.doCleanups)
                case.prepare()
                case.host.kind = "supervised"
                original, start = case.host.preflight, case.host.start_guarded

                def preflight(plan, budget):
                    if stage == "preflight":
                        self.fault = QEMU
                    return original(plan, budget)

                def guarded(child, gate, budget):
                    process = start(child, gate, budget)
                    if child.role == stage:
                        self.fault = TPM if stage == "qemu" else QEMU
                    return process

                case.host.preflight, case.host.start_guarded = preflight, guarded
                with patch(INVENTORY), patch(PEERS), patch(
                    "os.write", wraps=os.write,
                ) as writes, self.assertRaises(QemuExecutableError):
                    case.inspect(provider_pins=WindowsProviderPins(QEMU, TPM), expected_namespace=ns)
                self.assertEqual([c.args[1] for c in writes.call_args_list if c.args[1] == b"1"],
                                 [b"1"] if stage == "qemu" else [])
                self.assertEqual(case.host.starts, {"preflight": [], "swtpm": ["swtpm"],
                                                    "qemu": ["swtpm", "qemu"]}[stage])
                self.assertEqual(case.host.checks, ["preflight", "retired"])
                case.assert_stopped_and_reserved()
                self.assert_released()
                self.assertFalse((case.journal / "result.json").exists())


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0 and
                     os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private child observation opt-in")
class WindowsMappedImageTests(unittest.TestCase):
    def test_owned_inert_child_requires_exact_image_and_argv(self):
        path = Path(sys.executable).resolve(strict=True)
        with path.open("rb") as stream:
            pin = file_digest(stream, "sha256").hexdigest()
        budget = Budget("image-binding", monotonic() + 10)
        args = ("-I", "-S", "-B", "-c", "import os,signal;signal.alarm(10);os.read(0,1)")
        with ExitStack() as stack:
            image = stack.enter_context(open_qemu_launch_executable(pin, budget, executable_path=str(path)))
            spec = InspectionChild("qemu", args, (), image)
            proc = _open_directory(stack, "/proc")
            with subprocess.Popen([str(path), *args], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL) as process:
                pid = process.pid
                pidfd = os.pidfd_open(pid, 0)
                stack.callback(os.close, pidfd)
                directory = _open_directory(stack, str(pid), parent=proc)
                ticks = _start_ticks(_read_entry(directory, "stat", _MAX_STAT), pid)
                owned = _OwnedChild(process, pidfd, pid, ticks, {}, image, ())
                owned.check_image(proc, spec, budget)
                with self.assertRaises(ContainmentRejected):
                    owned.check_image(proc, replace(spec, arguments=args[:-1]), budget)
                wrong = replace(image, facts=replace(image.facts, inode=image.facts.inode + 1))
                with self.assertRaises(QemuExecutableError):
                    replace(owned, executable=wrong).check_image(proc, replace(spec, executable=wrong), budget)
                process.stdin.close()
                self.assertEqual(process.wait(timeout=3), 0)
