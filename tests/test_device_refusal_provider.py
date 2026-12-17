# SPDX-License-Identifier: GPL-3.0-or-later
"""Check provider continuity around a read-only control and native Linux listener metadata."""

from contextlib import ExitStack
from dataclasses import replace
import os
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import device_refusal_provider as daemon, direct_log_provider as provider
from chameleon.virtualization import PreflightError
import test_direct_log_provider as fixture


@unittest.skipUnless(sys.platform == "linux", "requires Linux UNIX socket metadata")
class NativeListenerTests(unittest.TestCase):
    def test_repeated_listener_lookup_and_replacement_on_private_socket(self):
        with ExitStack() as stack:
            root = stack.enter_context(TemporaryDirectory())
            path = str(Path(root) / "ro.sock")
            proc = provider._open_directory(stack, f"/proc/{os.getpid()}")
            net = provider._open_directory(stack, "net", parent=proc)
            fds = provider._open_directory(stack, "fd", parent=proc)

            def sample():
                table = provider._read_entry(net, "unix", provider._MAX_UNIX_TABLE)
                inode = provider._listener_inode(table, path)
                return inode, provider._find_listener_fd(fds, inode, fixture.stage())

            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as first:
                first.bind(path)
                first.listen(1)
                initial = os.fstat(first.fileno()).st_ino
                for _ in range(3):
                    self.assertEqual(sample(), (initial, first.fileno()))
                if os.geteuid() != 0:
                    with self.assertRaisesRegex(PreflightError, "authenticate"):
                        provider._check_peer(fixture.MONOLITHIC_POLICY, fixture.stage(), socket_path=path)
                os.unlink(path)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as second:
                    second.bind(path)
                    second.listen(1)
                    with self.assertRaisesRegex(PreflightError, "unique listener"):
                        sample()
                    first.close()
                    replacement = os.fstat(second.fileno()).st_ino
                    self.assertNotEqual(initial, replacement)
                    self.assertEqual(sample(), (replacement, second.fileno()))


class ReadOnlyDaemonTests(unittest.TestCase):
    def setUp(self):
        self.require_generation = provider._require_generation
        probe = self.probe = fixture.ProviderObservationTests()
        self.addCleanup(probe.doCleanups)
        probe.setUp()
        probe.table.return_value = fixture.MONOLITHIC_TABLE
        original = probe.entry.side_effect
        probe.entry.side_effect = lambda name, parent: (
            probe.socket_stat if (name, parent) == ("libvirt-sock-ro", 9) else original(name, parent)
        )
        self.stack = self.enterContext(ExitStack())
        self.enterContext(patch.object(daemon, "_native_abi", return_value=True))
        self.enterContext(patch.object(daemon, "_open_directory", return_value=31))
        self.enterContext(patch.object(daemon, "_require_procfs"))
        self.enterContext(patch.object(daemon, "_calling_proc_thread", return_value=32))
        self.pid = self.enterContext(patch.object(daemon, "_open_proc_namespace", return_value=(33, (55, 66))))
        self.peer = self.enterContext(patch.object(daemon, "_check_peer"))

    def pin(self):
        policy = fixture.MONOLITHIC_POLICY
        return daemon.pin_device_provider(
            self.stack, (policy.pid, policy.start_ticks, policy.executable_sha256, policy.argv_sha256),
            boot_id=fixture.BOOT, socket_id="8:772", mount_namespace=(1, 2), budget=fixture.stage(),
        )

    def test_pins_only_the_read_only_listener_and_rechecks_generation_and_root(self):
        facts, check = self.pin()
        self.assertEqual(facts.listener_inode, 1978)
        self.assertEqual((facts.root_device, facts.root_inode, facts.root_mount_id), (9, 8, 5))
        self.assertEqual((facts.pid_namespace_device, facts.pid_namespace_inode), (55, 66))
        self.peer.assert_called_once()
        policy = self.peer.call_args.args[0]
        self.assertEqual(policy.uri, "qemu+unix:///system?mode=legacy&socket=/run/libvirt/libvirt-sock-ro")
        with self.assertRaises(PreflightError):
            replace(policy, socket_path=fixture.MONOLITHIC_POLICY.socket_path)
        for op in (self.probe.generation, self.probe.root, self.probe.listener, self.probe.exe_end):
            op.reset_mock()
        check()
        for op in (self.probe.generation, self.probe.root, self.probe.listener, self.probe.exe_end):
            self.assertTrue(op.called)
        self.probe.table.return_value = fixture.MONOLITHIC_TABLE.replace(b"1978 ", b"1980 ")
        with self.assertRaisesRegex(PreflightError, "listener changed"):
            check()

    def test_read_only_daemon_requires_clean_monolithic_launch_environment(self):
        self.pin()
        policy = self.peer.call_args.args[0]
        rows = [fixture.PROC_STAT, fixture.MONOLITHIC_STATUS, fixture.MONOLITHIC_ARGV]
        with patch.object(provider, "_read_entry", side_effect=[*rows, fixture.MONOLITHIC_ENV]):
            self.require_generation(12, policy)
        with patch.object(provider, "_read_entry", side_effect=[*rows, fixture.MONOLITHIC_ENV + b"LISTEN_FDS=1\0"]):
            with self.assertRaisesRegex(PreflightError, "clean launch"):
                self.require_generation(12, policy)

    def test_refuses_other_mount_namespace_before_peer_or_query(self):
        self.probe.pin.side_effect = [1, PreflightError("daemon mount changed")]
        with self.assertRaisesRegex(PreflightError, "daemon mount"):
            self.pin()
        self.peer.assert_not_called()

    def test_refuses_group_access_before_peer(self):
        self.probe.socket_stat = fixture.private_socket(st_gid=44)
        with self.assertRaisesRegex(PreflightError, "private"):
            self.pin()
        self.peer.assert_not_called()

    def test_refuses_namespace_change_while_descriptor_is_held(self):
        _, check = self.pin()
        self.pid.return_value = (33, (55, 67))
        with self.assertRaisesRegex(PreflightError, "PID namespace"):
            check()
