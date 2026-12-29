# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe only the private sockets of this test's two owned children."""

from contextlib import contextmanager
from dataclasses import replace
import os
import sys
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired
from chameleon.host_link_identity import pin_network_namespace
from chameleon.windows_inspection_channels import OriginalChannels, inspect_windows_channels
from test_windows_inspection_channels import held_channels, _sockets
import test_windows_paused_inspection as paused


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsChannelBindingTests(unittest.TestCase):
    @contextmanager
    def hold(self, fault="", *, enroll=False):
        budget = Budget("private-windows-pairs", monotonic() + 12)
        with pin_network_namespace() as ns:
            def observe(*sockets):
                self.original = OriginalChannels.observe(ns, *sockets, budget, operator_authorized=True)

            with held_channels(self, fault, before_handoff=observe if enroll else None) as held:
                yield dict(held, namespace=ns, budget=budget, operator_authorized=True)

    def test_extra_sockets_and_aliases_rejected_before_sampling(self):
        for fault in ("extra", "duplicate"):
            with self.subTest(fault=fault), self.hold(fault) as held:
                with patch("chameleon.windows_inspection_channels._syscall") as sample:
                    with self.assertRaises(ContainmentRejected):
                        inspect_windows_channels(**held)
                    sample.assert_not_called()

    def test_identity_and_authority_checks_precede_descriptor_duplication(self):
        with self.hold() as held, patch("chameleon.windows_inspection_channels._syscall") as sample:
            for change in (
                {"operator_authorized": 1}, {"qemu_pid": os.getpid()}, {"tpm_pid": held["qemu_pid"]},
                {"control_fd": held["link_fd"]}, {"monitor_fd": True},
                {"monitor_fd": held["link_fd"], "link_fd": held["monitor_fd"]},
                {"expected_inodes": held["expected_inodes"][::-1]},
            ):
                with self.subTest(keys=tuple(change)), self.assertRaises(ContainmentRejected):
                    inspect_windows_channels(**(held | change))
            sample.assert_not_called()

    def test_sampling_denial_closes_all_temporaries(self):
        with self.hold() as held:
            initial = set(os.listdir("/proc/self/fd"))
            with patch("chameleon.windows_inspection_channels._syscall") as syscall:
                syscall.return_value.return_value = -1
                with self.assertRaises(ContainmentRejected):
                    inspect_windows_channels(**held)
                syscall.return_value.assert_called_once()
            self.assertEqual(set(os.listdir("/proc/self/fd")), initial)

    def test_missing_kernel_observation_blocks_supervised_claim(self):
        case = paused.WindowsPausedInspectionTests()
        self.addCleanup(case.doCleanups)
        case.prepare()
        case.host.kind = "supervised"
        with patch("chameleon.windows_inspection_channels.inspect_unix_stream_pair", side_effect=PermissionError):
            with self.assertRaises(ContainmentRejected):
                case.inspect()
        self.assertFalse(case.active.exists())
        self.assertEqual(case.host.starts, [])
        self.assertFalse(list(case.journal.iterdir()))

    def test_host_approval_cannot_replace_independent_live_observation(self):
        case = paused.WindowsPausedInspectionTests()
        self.addCleanup(case.doCleanups)
        case.prepare()
        case.host.kind = "supervised"
        with patch.object(OriginalChannels, "observe") as observe, patch(
            "chameleon.windows_paused_inspection.inspect_windows_channels", side_effect=ContainmentRejected,
        ) as live, self.assertRaises(ContainmentRejected):
            case.inspect()
        observe.assert_called_once()
        live.assert_called_once()
        self.assertEqual(case.host.checks, ["preflight", "before", "retired"])
        self.assertEqual(case.host.commands(), [])
        self.assertFalse((case.journal / "result.json").exists())
        case.assert_stopped_and_reserved()

    @unittest.skipUnless(os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private socket diagnostics opt-in")
    def test_real_channel_checks_bracket_scripted_qmp_and_detect_late_alias(self):
        for fault, error in (("native-pairs", RecoveryRequired), ("late-alias", ContainmentRejected)):
            with self.subTest(fault=fault):
                case = paused.WindowsPausedInspectionTests()
                self.addCleanup(case.doCleanups)
                case.prepare(fault)
                case.host.kind = "supervised"
                with self.assertRaises(error):
                    case.inspect()
                self.assertEqual(case.host.checks, ["preflight", "before", "after", "retired"])
                self.assertEqual("quit" in case.host.commands(), fault == "native-pairs")
                if fault == "native-pairs":
                    self.assertTrue(all(child.returncode == 0 for child in case.host.children.values()))
                self.assertFalse((case.journal / "result.json").exists())
                case.assert_stopped_and_reserved()

    @unittest.skipUnless(os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private socket diagnostics opt-in")
    def test_kernel_proof_across_tpm_descriptor_transfer_and_unrelated_live_peers(self):
        with self.hold(enroll=True) as held:
            before = _sockets("self")
            first = inspect_windows_channels(**held)
            self.original.check(first, None)
            second = inspect_windows_channels(**held)
            self.original.check(second, first)
            self.assertEqual(_sockets("self"), before)
            self.assertEqual(first, second)
            self.assertEqual((first.monitor.broker.inode, first.monitor.peer.inode,
                              first.control.broker.inode, first.control.peer.inode), held["expected_inodes"])
            self.assertEqual(first.data.broker.inode, _sockets(held["qemu_pid"])[first.data_slots[0]])
            self.assertEqual(first.data.peer.inode, _sockets(held["tpm_pid"])[first.data_slots[1]])
            for drift in (replace(second, data_slots=(0, 0)), replace(second, control=second.data),
                          replace(second, data=second.control)):
                with self.assertRaises(ContainmentRejected):
                    self.original.check(drift, first)
        with self.hold("unrelated", enroll=True) as held:
            before = _sockets("self")
            with self.assertRaises(ContainmentRejected):
                inspect_windows_channels(**held)
            self.assertEqual(_sockets("self"), before)
