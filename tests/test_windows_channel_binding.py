# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe only the private sockets of this test's two owned children."""

from contextlib import ExitStack, contextmanager
from dataclasses import replace
import os
from pathlib import Path
import select
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired
from chameleon.host_link_identity import pin_network_namespace
from chameleon.windows_inspection_channels import OriginalChannels, _Child, inspect_windows_channels
from chameleon.windows_inspection_storage import InspectionStorage
from test_windows_inspection_channels import held_channels, _sockets
import test_windows_paused_inspection as paused


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsChannelBindingTests(unittest.TestCase):
    @contextmanager
    def hold(self, fault="", *, enroll=False, storage=None):
        budget = Budget("private-windows-pairs", monotonic() + 12)
        with pin_network_namespace() as ns:
            def observe(*sockets):
                self.original = OriginalChannels.observe(ns, *sockets, budget, operator_authorized=True)

            with held_channels(self, fault, before_handoff=observe if enroll else None, storage=storage) as held:
                yield dict(held, namespace=ns, budget=budget, operator_authorized=True, verify_threads=False)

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
                {"operator_authorized": 1}, {"verify_threads": 0}, {"qemu_pid": os.getpid()}, {"tpm_pid": held["qemu_pid"]},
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

    def test_invalid_provider_labels_block_live_channel_inspection(self):
        with self.hold() as held, patch.object(_Child, "hold") as child:
            for profiles in (("chameleon-a", "chameleon-a"), ("unconfined", "chameleon-b"),
                             ("chameleon-a", "chameleon-*"), ("chameleon-a",), ["chameleon-a", "chameleon-b"]):
                with self.subTest(profiles=profiles), self.assertRaises(ContainmentRejected):
                    inspect_windows_channels(**(held | {"verify_threads": True, "profiles": profiles}))
            child.assert_not_called()

    def test_missing_kernel_observation_blocks_claim(self):
        case = paused.WindowsPausedInspectionTests()
        self.addCleanup(case.doCleanups)
        case.prepare()
        with patch("chameleon.windows_inspection_channels.inspect_unix_stream_pair", side_effect=PermissionError):
            with self.assertRaises(ContainmentRejected):
                case.inspect(verify_scripted_channels=True)
        self.assertFalse(case.active.exists())
        self.assertEqual(case.host.starts, [])
        self.assertFalse(list(case.journal.iterdir()))

    def test_host_approval_cannot_replace_independent_live_observation(self):
        case = paused.WindowsPausedInspectionTests()
        self.addCleanup(case.doCleanups)
        case.prepare()
        with patch.object(OriginalChannels, "observe") as observe, patch(
            "chameleon.windows_paused_inspection.inspect_windows_channels", side_effect=ContainmentRejected,
        ) as live, self.assertRaises(ContainmentRejected):
            case.inspect(verify_scripted_channels=True)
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
                with self.assertRaises(error):
                    case.inspect(verify_scripted_channels=True)
                self.assertEqual(case.host.checks, ["preflight", "before", "after", "retired"])
                self.assertEqual("quit" in case.host.commands(), fault == "native-pairs")
                if fault == "native-pairs":
                    self.assertTrue(all(child.returncode == 0 for child in case.host.children.values()))
                self.assertFalse((case.journal / "result.json").exists())
                case.assert_stopped_and_reserved()

    @unittest.skipUnless(os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private socket diagnostics opt-in")
    def test_thread_tables_must_be_shared_even_with_identical_socket_inventories(self):
        for fault in ("threads", "split-qemu", "split-swtpm"):
            with self.subTest(fault=fault), self.hold(fault, enroll=True) as held:
                before = set(os.listdir("/proc/self/fd"))
                sockets = inspect_windows_channels(**held)
                self.assertEqual(sockets.threads, ((), ()))
                held["verify_threads"] = True
                if fault == "threads":
                    proof = inspect_windows_channels(**held)
                    self.assertEqual(tuple(map(len, proof.threads)), (2, 2))
                    self.original.check(inspect_windows_channels(**held), proof)
                    with self.assertRaises(ContainmentRejected):
                        self.original.check(replace(proof, threads=proof.threads[::-1]), proof)
                else:
                    pid = held["qemu_pid" if fault == "split-qemu" else "tpm_pid"]
                    worker, = set(os.listdir(f"/proc/{pid}/task")) - {str(pid)}
                    self.assertEqual(_sockets(pid), _sockets(f"{pid}/task/{worker}"))
                    with self.assertRaises(ContainmentRejected):
                        inspect_windows_channels(**held)
                self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    @unittest.skipUnless(os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private socket diagnostics opt-in")
    def test_labels_cover_both_worker_rosters_on_both_sides_of_socket_sampling(self):
        with self.hold("threads", enroll=True) as held:
            held.update(verify_threads=True, profiles=("chameleon-emulator", "chameleon-tpm"))
            with patch("chameleon.windows_inspection_threads._require_apparmor") as label:
                inspect_windows_channels(**held)
                self.assertEqual([c.args[2] for c in label.call_args_list],
                                 ["chameleon-emulator"] * 2 + ["chameleon-tpm"] * 2
                                 + ["chameleon-emulator"] * 2 + ["chameleon-tpm"] * 2)
                label.side_effect = [None] * 7 + [ContainmentRejected("last worker")]
                with self.assertRaisesRegex(ContainmentRejected, "last worker"):
                    inspect_windows_channels(**held)
            held.update(verify_threads=False)
            with self.assertRaises(ContainmentRejected):
                inspect_windows_channels(**held)

    def storage(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        state = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, state)
        (root / "code").touch()
        code = self.enterContext((root / "code").open("rb"))
        variables = self.enterContext((root / "vars").open("xb+"))
        disk = self.enterContext((root / "disk").open("xb+"))
        return InspectionStorage(code.fileno(), variables.fileno(), disk.fileno(), state)

    def trigger_worker(self, held):
        controller = held["controller"]
        controller.sendall(b"S")
        self.assertTrue(select.select([controller], [], [], 3)[0])
        self.assertEqual(controller.recv(1), b"S")

    @unittest.skipUnless(os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private child observation opt-in")
    def test_storage_recheck_without_peer_diagnostics(self):
        # Exercise real descriptor tables even on kernels without UNIX_DIAG.
        storage = self.storage()
        with self.hold("late-storage", storage=storage) as held:
            ns, budget = held["namespace"], held["budget"]
            _, monitor, link, control = held["expected_inodes"]
            before = set(os.listdir("/proc/self/fd"))
            with ExitStack() as stack:
                qemu = _Child.hold(
                    stack, held["qemu_pid"], {held["monitor_fd"]: monitor, held["link_fd"]: link}, ns, budget,
                    verify_threads=True, profile=None, role="qemu", storage=storage,
                )
                tpm = _Child.hold(
                    stack, held["tpm_pid"], {held["control_fd"]: control}, ns, budget,
                    verify_threads=True, profile=None, role="swtpm", storage=storage,
                )
                self.assertEqual((len(qemu.files), len(tpm.files)), (6, 4))
                q, t = qemu.sample(stack, budget), tpm.sample(stack, budget)
                qemu.recheck(q, ns, budget)
                tpm.recheck(t, ns, budget)
                self.trigger_worker(held)
                with self.assertRaisesRegex(ContainmentRejected, "provider storage"):
                    qemu.recheck(q, ns, budget)
                tpm.recheck(t, ns, budget)
            self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    @unittest.skipUnless(os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private socket diagnostics opt-in")
    def test_storage_is_checked_on_both_sides_of_socket_sampling(self):
        storage = self.storage()
        with self.hold("late-storage", enroll=True, storage=storage) as held:
            held.update(verify_threads=True, storage=storage)
            proof = inspect_windows_channels(**held)
            self.assertEqual(tuple(map(len, proof.storage)), (6, 4))
            self.original.check(inspect_windows_channels(**held), proof)
            with self.assertRaises(ContainmentRejected):
                self.original.check(replace(proof, storage=proof.storage[::-1]), proof)
            before = set(os.listdir("/proc/self/fd"))
            original = _Child.recheck

            def open_directory(child, *args):
                self.assertEqual(child.pid, held["qemu_pid"])
                self.trigger_worker(held)
                original(child, *args)

            with patch.object(_Child, "recheck", open_directory), self.assertRaisesRegex(
                ContainmentRejected, "provider storage",
            ):
                inspect_windows_channels(**held)
            self.assertEqual(set(os.listdir("/proc/self/fd")), before)

    @unittest.skipUnless(os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private socket diagnostics opt-in")
    def test_worker_splitting_after_peer_sampling_blocks_success_and_releases_descriptors(self):
        with self.hold("late-split", enroll=True) as held:
            held["verify_threads"] = True
            before = set(os.listdir("/proc/self/fd"))
            original, ack = _Child.recheck, []

            def split(child, *args):
                self.assertEqual(child.pid, held["qemu_pid"])
                self.trigger_worker(held)
                ack.append(child.pid)
                original(child, *args)

            with patch.object(_Child, "recheck", split), self.assertRaises(ContainmentRejected):
                inspect_windows_channels(**held)
            self.assertEqual(ack, [held["qemu_pid"]])
            self.assertEqual(set(os.listdir("/proc/self/fd")), before)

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
