# SPDX-License-Identifier: GPL-3.0-or-later
"""Passive provider qualification and bounded peer probe tests without Linux I/O."""

import stat
import unittest
from dataclasses import replace
from hashlib import sha256
from threading import Event
from time import monotonic
from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

from chameleon import direct_log_provider as provider
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget, RunCancelled
from chameleon.direct_log_config import DirectLogConfigFacts
from chameleon.direct_log_storage import DirectLogStorageFacts, DirectLogStoragePolicy
from chameleon.link_topology import NetworkNamespaceIdentity

BOOT = "aaaaaaaa-0000-4000-8000-000000000001"
NAMESPACE = LogIdentity(4, 4026531840)
ARGV = b"/usr/sbin/virtqemud\x00--timeout\x00120\x00"
POLICY = provider.DirectLogProviderPolicy(
    pid=411, start_ticks=567, executable_sha256="a" * 64, argv_sha256=sha256(ARGV).hexdigest(),
    socket_path="/run/libvirt/virtqemud-sock", socket_identity=LogIdentity(8, 772),
)
MONOLITHIC_ARGV = b"/usr/sbin/libvirtd\x00--config\x00/etc/libvirt/libvirtd.conf\x00"
MONOLITHIC_POLICY = provider.MonolithicDirectLogProviderPolicy(
    pid=411, start_ticks=567, executable_sha256="a" * 64, argv_sha256=sha256(MONOLITHIC_ARGV).hexdigest(),
    socket_path="/run/libvirt/libvirt-sock", socket_identity=LogIdentity(8, 772), daemon_config_sha256="b" * 64,
)
SERIAL = DirectLogStoragePolicy(
    directory="/var/tmp/chameleon-serial", directory_owner_uid=1000, directory_identity=LogIdentity(42, 1),
    host_boot_id=BOOT, mount_namespace_identity=NAMESPACE, mount_id=41, capacity_bytes=1024**2, inode_capacity=10,
)
DIAGNOSTICS = replace(SERIAL, directory=provider._DIAGNOSTIC_DIRECTORY, directory_owner_uid=0,
                      directory_identity=LogIdentity(43, 1), mount_id=42)
PEER_SERIAL = replace(SERIAL, directory="/var/tmp/chameleon-peer-serial", directory_identity=LogIdentity(44, 1), mount_id=43)
LISTENER = b"0000000000000000: 00000002 00000000 00010000 0001 01 1977 /run/libvirt/virtqemud-sock\n"
UNIX_TABLE = provider._UNIX_HEADER + b"\n" + LISTENER
PROC_STATUS = b"Name:\tvirtqemud\nTgid:\t411\nNSpid:\t411\nUid:\t0\t0\t0\t0\n"
PROC_STAT = b"411 (virtqemud) S " + b"0 " * 18 + b"567\n"
MONOLITHIC_STATUS = PROC_STATUS.replace(b"virtqemud", b"libvirtd") + b"Gid:\t0\t0\t0\t0\n"
MONOLITHIC_ENV = b"PATH=/usr/sbin:/usr/bin:/sbin:/bin\0LC_ALL=C\0"
MONOLITHIC_TABLE = provider._UNIX_HEADER + b"\n" + b"".join(
    f"0000000000000000: 00000002 00000000 00010000 0001 01 {inode} {name}\n".encode("ascii")
    for inode, name in enumerate((MONOLITHIC_POLICY.socket_path, *provider._MONOLITHIC_COMPANIONS), start=1977)
)
DAEMON_CONFIG = DirectLogConfigFacts(411, 567, BOOT, "b" * 64, LogIdentity(5, 92), 201, 0o600, 3, 4)


def refused_socket_samples():
    for mode in (0o602, 0o666, 0o777):
        for initial in (True, False):
            yield {"st_mode": stat.S_IFSOCK | mode}, initial
    for drift in ({"st_mode": stat.S_IFSOCK | 0o660}, {"st_mode": stat.S_IFSOCK | 0o640}, {"st_gid": 1000}):
        yield drift, False


def private_socket(**changes):
    fields = dict(st_mode=stat.S_IFSOCK | 0o600, st_uid=0, st_gid=0, st_nlink=1, st_dev=8, st_ino=772)
    return SimpleNamespace(**(fields | changes))


def stage():
    return Budget("run", monotonic() + 10)


class ProviderEnrollmentTests(unittest.TestCase):
    def setUp(self):
        self.opened = self.enterContext(patch.object(
            provider, "_open_directory", side_effect=lambda _stack, path, **_: {"/proc": 11, "411": 12, "fdinfo": 14}[path],
        ))
        self.enterContext(patch.object(provider, "_native_abi", return_value=True))
        self.enterContext(patch.object(provider, "_require_procfs"))
        self.enterContext(patch.object(provider, "_require_caller_pid_namespace"))
        self.enterContext(patch.object(provider, "_descend", return_value=13))
        self.enterContext(patch.object(provider.os, "fstat", side_effect=lambda fd: SimpleNamespace(st_dev=9, st_ino=fd)))
        self.mount_id = self.enterContext(patch.object(provider, "_mount_id", return_value=99))
        self.boot = self.enterContext(patch.object(provider, "_boot_id", return_value=BOOT))
        self.enterContext(patch.object(provider, "_linux_flags", return_value=(1, 2)))
        self.chain = self.enterContext(patch.object(provider, "_directory_chain", return_value=[SimpleNamespace(fd=9)]))
        self.enterContext(patch.object(provider, "_check_chain"))
        self.proc_data = {"stat": PROC_STAT, "status": PROC_STATUS, "cmdline": ARGV}
        self.read = self.enterContext(patch.object(provider, "_read_entry", side_effect=lambda _fd, name, _limit: self.proc_data[name]))
        self.exe = self.enterContext(patch.object(provider.os, "readlink", return_value=POLICY.executable_path))
        self.socket_stat = private_socket()
        self.entry = self.enterContext(patch.object(provider, "_entry_stat", side_effect=self._entry))
        for name in ("_check_peer", "_measure_executable", "inspect_monolithic_daemon_config"):
            self.enterContext(patch.object(provider, name, side_effect=AssertionError(f"Unexpected observation of {name}")))

    def _entry(self, name, parent):
        if (name, parent) == ("/proc", None):
            return SimpleNamespace(st_dev=9, st_ino=11)
        if (name, parent) == ("411", 11):
            return SimpleNamespace(st_dev=9, st_ino=12)
        if (name, parent) in (("virtqemud-sock", 9), ("libvirt-sock", 9)):
            return self.socket_stat
        self.fail(f"Unexpected path lookup {name!r} relative to {parent}")

    def observe(self, **overrides):
        return provider.observe_direct_log_daemon_policy(**({
            "provider_kind": "modular", "pid": 411, "executable_sha256": POLICY.executable_sha256,
            "argv_sha256": POLICY.argv_sha256, "budget": stage(),
        } | overrides))

    def test_collects_exact_modular_generation_and_fixed_write_endpoint(self):
        launch = stage()
        self.assertEqual(self.observe(budget=launch), POLICY)
        self.assertEqual([(item.args[1], item.kwargs.get("parent")) for item in self.opened.call_args_list], [
            ("/proc", None), ("411", 11), ("fdinfo", 13),
        ])
        self.assertEqual(self.chain.call_args.args[:3], ("/run/libvirt", 0, 1))
        self.assertEqual(self.entry.call_args_list, [
            call("virtqemud-sock", 9), call("virtqemud-sock", 9), call("/proc", None), call("411", 11),
        ])
        self.assertEqual([item.args[1] for item in self.read.call_args_list], ["stat", "stat", "status", "cmdline", "stat", "status", "cmdline"])

    def test_derives_only_the_reviewed_monolithic_argv_and_preserves_config_pin(self):
        self.proc_data |= {"status": MONOLITHIC_STATUS, "cmdline": MONOLITHIC_ARGV, "environ": MONOLITHIC_ENV}
        self.exe.return_value = MONOLITHIC_POLICY.executable_path
        observed = self.observe(
            provider_kind="monolithic", argv_sha256=None, daemon_config_sha256=MONOLITHIC_POLICY.daemon_config_sha256,
        )
        self.assertEqual(observed, MONOLITHIC_POLICY)
        self.assertEqual(self.entry.call_args_list[:2], [call("libvirt-sock", 9)] * 2)
        self.assertEqual(sum(item.args[1] == "environ" for item in self.read.call_args_list), 2)

    def test_rejects_unreviewed_requests_before_proc_io(self):
        for overrides in (
            {"provider_kind": "auto"}, {"provider_kind": ["modular"]}, {"pid": True}, {"pid": 1},
            {"executable_sha256": "A" * 64}, {"argv_sha256": None}, {"daemon_config_sha256": "b" * 64},
            {"provider_kind": "monolithic", "argv_sha256": None},
            {"provider_kind": "monolithic", "daemon_config_sha256": "b" * 64},
            {"budget": Budget("run", float("nan"))},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(provider.DirectLogProviderError):
                self.observe(**overrides)
        cancelled = Event()
        cancelled.set()
        with self.assertRaises(RunCancelled):
            self.observe(budget=Budget("run", monotonic() + 10, cancelled))
        with self.assertRaises(TimeoutError):
            self.observe(budget=Budget("run", monotonic() - 1))
        self.opened.assert_not_called()

    def test_refuses_different_mapped_executable_and_reviewed_argv(self):
        self.proc_data["cmdline"] = ARGV + b"--foreign\0"
        with self.assertRaisesRegex(provider.DirectLogProviderError, "argv differs"):
            self.observe()
        self.proc_data["cmdline"] = ARGV
        self.exe.return_value = "/usr/local/sbin/virtqemud"
        with self.assertRaisesRegex(provider.DirectLogProviderError, "mapped executable"):
            self.observe()

    def test_rejects_socket_replacement_and_unprotected_socket(self):
        replaced = SimpleNamespace(**(vars(self.socket_stat) | {"st_ino": 773}))
        self.entry.side_effect = [self.socket_stat, replaced]
        with self.assertRaisesRegex(provider.DirectLogProviderError, "socket path differs"):
            self.observe()
        self.entry.side_effect = None
        self.entry.return_value = SimpleNamespace(**(vars(self.socket_stat) | {"st_mode": stat.S_IFLNK | 0o777}))
        with self.assertRaisesRegex(provider.DirectLogProviderError, "root-owned inode"):
            self.observe()

    def test_stable_dedicated_controller_group_remains_eligible(self):
        self.socket_stat = private_socket(st_mode=stat.S_IFSOCK | 0o660, st_gid=1000)
        self.assertEqual(self.observe(), POLICY)

    def test_modular_enrollment_rejects_public_write_access_and_permission_drift(self):
        for change, initial in refused_socket_samples():
            with self.subTest(change=change, initial=initial):
                unsafe = private_socket(**change)
                self.entry.reset_mock()
                self.entry.side_effect = [
                    unsafe if initial else self.socket_stat, unsafe, self._entry("/proc", None), self._entry("411", 11),
                ]
                with self.assertRaisesRegex(provider.DirectLogProviderError, "socket"):
                    self.observe()
                self.assertEqual(self.entry.call_args_list, [call("virtqemud-sock", 9)] * (1 if initial else 2))

    def test_rejects_generation_and_boot_drift_and_substituted_proc_mount(self):
        self.read.side_effect = [PROC_STAT, PROC_STAT, PROC_STATUS, ARGV, PROC_STAT.replace(b"567", b"568")]
        with self.assertRaisesRegex(provider.DirectLogProviderError, "generation differs"):
            self.observe()
        self.read.side_effect = lambda _fd, name, _limit: self.proc_data[name]
        self.boot.side_effect = [BOOT, "bbbbbbbb-0000-4000-8000-000000000001"]
        with self.assertRaisesRegex(provider.DirectLogProviderError, "host boot.*changed"):
            self.observe()
        self.boot.side_effect = None
        self.mount_id.side_effect = [99, 108]
        with self.assertRaisesRegex(provider.DirectLogProviderError, "cross the pinned proc mount"):
            self.observe()


class ProviderProfileTests(unittest.TestCase):
    def test_refuses_proxy_bare_and_noncanonical_socket_policies(self):
        for different in (
            {"socket_path": "/run/libvirt/libvirt-sock"}, {"socket_path": "/var/run/libvirt/virtqemud-sock"},
            {"socket_path": "qemu:///system"}, {"socket_identity": (8, 772)}, {"pid": 1}, {"start_ticks": True},
            {"executable_sha256": "A" * 64}, {"argv_sha256": "z" * 64},
        ):
            with self.subTest(different=different), self.assertRaises(provider.DirectLogProviderError):
                replace(POLICY, **different)

    def test_exact_live_root_daemon_generation_and_raw_argv(self):
        with patch.object(provider, "_read_entry", side_effect=[PROC_STAT, PROC_STATUS, ARGV]):
            provider._require_generation(10, POLICY)
        for events in (
            [PROC_STAT.replace(b"567", b"568")],
            [PROC_STAT, PROC_STATUS.replace(b"0\t0\t0\t0", b"0\t1000\t0\t0")],
            [PROC_STAT, PROC_STATUS.replace(b"NSpid:\t411", b"NSpid:\t411\t7")],
            [PROC_STAT, PROC_STATUS + b"Uid:\t0\t0\t0\t0\n"],
            [PROC_STAT, PROC_STATUS, ARGV[:-1]],
            [PROC_STAT, PROC_STATUS, ARGV + b"--extra\x00"],
        ):
            with self.subTest(events=events), patch.object(provider, "_read_entry", side_effect=events):
                with self.assertRaises(provider.DirectLogProviderError):
                    provider._require_generation(10, POLICY)

    def test_monolithic_launch_binds_exact_argv_root_group_and_clean_environment(self):
        with patch.object(provider, "_read_entry", side_effect=[PROC_STAT, MONOLITHIC_STATUS, MONOLITHIC_ARGV, MONOLITHIC_ENV]):
            provider._require_generation(10, MONOLITHIC_POLICY)
        for values in (
            [PROC_STAT, MONOLITHIC_STATUS.replace(b"Gid:\t0", b"Gid:\t1000")],
            [PROC_STAT, MONOLITHIC_STATUS, MONOLITHIC_ARGV + b"--listen\0"],
            [PROC_STAT, MONOLITHIC_STATUS, MONOLITHIC_ARGV, MONOLITHIC_ENV + b"LISTEN_FDS=3\0"],
            [PROC_STAT, MONOLITHIC_STATUS, MONOLITHIC_ARGV, MONOLITHIC_ENV + b"LD_PRELOAD=foreign.so\0"],
            [PROC_STAT, MONOLITHIC_STATUS, MONOLITHIC_ARGV, MONOLITHIC_ENV[:-1]],
        ):
            with self.subTest(values=values), patch.object(provider, "_read_entry", side_effect=values):
                with self.assertRaises(provider.DirectLogProviderError):
                    provider._require_generation(10, MONOLITHIC_POLICY)

    def test_monolithic_companion_socket_requires_private_effective_permissions(self):
        fields = {"st_mode": stat.S_IFSOCK | 0o600, "st_nlink": 1, "st_uid": 0, "st_gid": 0, "st_dev": 8, "st_ino": 772}
        with patch.object(provider, "_entry_stat", return_value=SimpleNamespace(**fields)):
            self.assertEqual(provider._private_monolithic_socket(9, "libvirt-sock-ro"), LogIdentity(8, 772))
        for update in (
            {"st_mode": stat.S_IFSOCK | 0o660}, {"st_mode": stat.S_IFLNK | 0o777},
            {"st_nlink": 2}, {"st_uid": 1000}, {"st_gid": 1000},
        ):
            with self.subTest(update=update), patch.object(provider, "_entry_stat", return_value=SimpleNamespace(**(fields | update))):
                with self.assertRaises(provider.DirectLogProviderError):
                    provider._private_monolithic_socket(9, "libvirt-sock-ro")

    def test_named_listener_identifies_only_bound_stream_listener(self):
        self.assertEqual(provider._listener_inode(UNIX_TABLE, POLICY.socket_path), 1977)
        for raw in (
            UNIX_TABLE[:-1], UNIX_TABLE.replace(b"00010000", b"00000000"), UNIX_TABLE + LISTENER,
            UNIX_TABLE.replace(b"1977", b"0"), UNIX_TABLE.replace(b"1977", b"18446744073709551616"),
            UNIX_TABLE.replace(b"virtqemud-sock", b"virtqemud-sock-admin"),
        ):
            with self.subTest(raw=raw), self.assertRaises(provider.DirectLogProviderError):
                provider._listener_inode(raw, POLICY.socket_path)

    def test_matching_root_inode_on_different_mount_is_rejected(self):
        root = SimpleNamespace(st_dev=9, st_ino=9, st_mode=stat.S_IFDIR)
        with (
            patch.object(provider.os, "O_CLOEXEC", 0o2000000, create=True),
            patch.object(provider.os, "O_DIRECTORY", 0o200000, create=True),
            patch.object(provider.os, "open", return_value=51),
            patch.object(provider.os, "close") as close,
            patch.object(provider.os, "fstat", return_value=root),
            patch.object(provider, "_mount_id", return_value=12),
        ):
            with self.assertRaisesRegex(provider.DirectLogProviderError, "root view differs"):
                provider._require_root(20, 21, LogIdentity(9, 9), 11)
            close.assert_called_once_with(51)


class ListenerTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(provider.socket, "AF_UNIX", 1, create=True))
        self.pidfd = self.enterContext(patch.object(provider.os, "pidfd_open", return_value=19, create=True))
        self.close = self.enterContext(patch.object(provider.os, "close"))
        self.generation = self.enterContext(patch.object(provider, "_require_generation"))
        self.syscall = MagicMock(return_value=29)
        self.enterContext(patch.object(provider.ctypes, "CDLL", return_value=SimpleNamespace(syscall=self.syscall)))
        self.fstat = self.enterContext(patch.object(provider.os, "fstat", return_value=SimpleNamespace(st_ino=1977, st_mode=stat.S_IFSOCK)))
        self.inheritable = self.enterContext(patch.object(provider.os, "get_inheritable", return_value=False))
        self.socket = MagicMock()
        self.socket.family = provider.socket.AF_UNIX
        self.socket.type = provider.socket.SOCK_STREAM
        self.socket.getsockname.return_value = POLICY.socket_path
        self.socket.getsockopt.return_value = 1
        self.create = self.enterContext(patch.object(provider.socket, "socket", return_value=self.socket))

    def test_checks_natively_duplicated_listener_metadata_without_connecting(self):
        provider._require_owned_listener(11, POLICY, 8, 1977, stage())
        self.pidfd.assert_called_once_with(POLICY.pid, 0)
        self.generation.assert_called_once_with(11, POLICY)
        arguments = self.syscall.call_args.args
        self.assertEqual((arguments[0], *(arg.value for arg in arguments[1:])), (438, 19, 8, 0))
        self.create.assert_called_once_with(fileno=29)
        self.socket.getsockopt.assert_called_once_with(provider.socket.SOL_SOCKET, provider.socket.SO_ACCEPTCONN)
        self.socket.connect.assert_not_called()
        self.socket.__exit__.assert_called_once()
        self.close.assert_called_once_with(19)

    def test_unprivileged_duplicate_and_bad_listener_refuse_qualification(self):
        self.syscall.return_value = -1
        with self.assertRaisesRegex(provider.DirectLogProviderError, "would not provide"):
            provider._require_owned_listener(11, POLICY, 8, 1977, stage())
        self.create.assert_not_called()
        self.syscall.return_value = 29
        self.socket.getsockname.return_value = "/run/libvirt/libvirt-sock"
        with self.assertRaisesRegex(provider.DirectLogProviderError, "not the exact named"):
            provider._require_owned_listener(11, POLICY, 8, 1977, stage())
        self.socket.__exit__.assert_called_once()
        self.assertEqual(self.close.call_args_list, [call(19), call(19)])


class PeerCredentialTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(provider.socket, "AF_UNIX", 1, create=True))
        self.transport = MagicMock()
        self.transport.__enter__.return_value = self.transport
        self.transport.getsockopt.return_value = provider._UCRED.pack(POLICY.pid, 0, 0)
        self.create = self.enterContext(patch.object(provider.socket, "socket", return_value=self.transport))
        self.enterContext(patch.object(provider.socket, "SO_PEERCRED", 17, create=True))

    def test_probe_uses_only_fixed_registered_path_and_credentials(self):
        provider._check_peer(POLICY, stage())
        self.create.assert_called_once_with(provider.socket.AF_UNIX, provider.socket.SOCK_STREAM)
        self.transport.connect.assert_called_once_with(POLICY.socket_path)
        self.transport.getsockopt.assert_called_once_with(provider.socket.SOL_SOCKET, 17, 12)
        self.assertLessEqual(self.transport.settimeout.call_args.args[0], 2.0)
        self.transport.send.assert_not_called()
        self.transport.recv.assert_not_called()
        self.transport.__exit__.assert_called_once()

    def test_systemd_proxy_nonroot_and_malformed_credentials_fail_closed(self):
        for response in (provider._UCRED.pack(1, 0, 0), provider._UCRED.pack(901, 0, 0),
                         provider._UCRED.pack(POLICY.pid, 1000, 0), b"\0" * 11):
            with self.subTest(response=response), self.assertRaisesRegex(provider.DirectLogProviderError, "did not authenticate"):
                self.transport.getsockopt.return_value = response
                provider._check_peer(POLICY, stage())
        self.assertEqual(self.transport.__exit__.call_count, 4)


def measured_storage(policy, _budget):
    return DirectLogStorageFacts(policy.directory, policy.directory_identity, policy.host_boot_id,
                                 policy.mount_namespace_identity, policy.mount_id, policy.capacity_bytes, policy.inode_capacity)


class ProviderObservationTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(provider, "_native_abi", return_value=True))
        self.storage = self.enterContext(patch.object(provider, "inspect_direct_log_storage", side_effect=measured_storage))
        self.enterContext(patch.object(provider, "_require_procfs"))
        self.enterContext(patch.object(provider, "_require_caller_pid_namespace"))
        self.open_directory = self.enterContext(patch.object(
            provider, "_open_directory", side_effect=[11, 12, 14, 15, 16, 17, 18],
        ))
        self.enterContext(patch.object(provider, "_descend", return_value=13))
        self.pin = self.enterContext(patch.object(provider, "_pin_mount_namespace"))
        self.enterContext(patch.object(provider, "_linux_flags", return_value=(1, 2)))
        self.enterContext(patch.object(provider, "_directory_chain", return_value=[SimpleNamespace(fd=8), SimpleNamespace(fd=9)]))
        self.socket_stat = private_socket()
        self.entry = self.enterContext(patch.object(provider, "_entry_stat", side_effect=self._entry))
        self.enterContext(patch.object(provider, "_check_chain"))
        observed_os = self.enterContext(patch.object(provider, "os", wraps=provider.os))
        observed_os.fstat.side_effect = lambda fd: SimpleNamespace(st_dev=9, st_ino=fd)
        observed_os.stat.return_value = SimpleNamespace(st_dev=9, st_ino=11)
        self.enterContext(patch.object(provider, "_mount_id", side_effect=lambda _, fd, _ino: 5 if fd == 8 else 99))
        self.root = self.enterContext(patch.object(provider, "_require_root"))
        self.enterContext(patch.object(provider, "_boot_id", return_value=BOOT))
        self.generation = self.enterContext(patch.object(provider, "_require_generation"))
        self.path = self.enterContext(patch.object(provider, "_socket_at", wraps=provider._socket_at))
        self.table = self.enterContext(patch.object(provider, "_read_entry", return_value=UNIX_TABLE))
        self.enterContext(patch.object(provider, "_find_listener_fd", return_value=7))
        self.listener = self.enterContext(patch.object(provider, "_require_owned_listener"))
        self.exe = self.enterContext(patch.object(provider, "_measure_executable", return_value=SimpleNamespace(st_dev=9, st_ino=5)))
        self.exe_end = self.enterContext(patch.object(provider, "_executable_at"))
        self.peer = self.enterContext(patch.object(provider, "_check_peer"))

    def _entry(self, name, parent):
        if (name, parent) == ("411", 11):
            return SimpleNamespace(st_dev=9, st_ino=12)
        if (name, parent) in (("virtqemud-sock", 9), ("libvirt-sock", 9)):
            return self.socket_stat
        self.fail(f"Unexpected path lookup {name!r} relative to {parent}")

    def observe(self, budget=None, diagnostics=DIAGNOSTICS, peer=None, policy=POLICY, network_namespace=None):
        return provider.inspect_direct_log_provider(
            policy, serial_storage=SERIAL, diagnostics_storage=diagnostics,
            budget=budget or stage(), peer_serial_storage=peer, expected_network_namespace=network_namespace,
        )

    def test_success_brackets_explicit_endpoint_with_root_generation_listener_and_caps(self):
        launch = stage()
        order = MagicMock()
        for name in ("root", "listener", "exe", "peer", "exe_end"):
            order.attach_mock(getattr(self, name), name)
        got = self.observe(launch)
        self.assertEqual(got.uri, f"qemu+unix:///system?mode=direct&socket={POLICY.socket_path}")
        self.assertEqual((got.root_identity, got.root_mount_id, got.listener_inode), (LogIdentity(9, 8), 5, 1977))
        self.assertEqual((got.serial_storage.mount_id, got.diagnostics_storage.mount_id), (41, 42))
        self.assertEqual((got.executable_identity, got.mount_namespace_identity), (LogIdentity(9, 5), NAMESPACE))
        self.assertEqual(self.storage.call_args_list, [call(SERIAL, launch), call(DIAGNOSTICS, launch)] * 2)
        self.assertEqual([item[0] for item in order.mock_calls], ["root", "exe", "root", "listener", "peer", "root", "listener", "root", "exe_end"])
        self.assertEqual(self.path.call_args_list, [call(9, "virtqemud-sock", POLICY.socket_identity)] * 2)

    def test_modular_peer_probe_preserves_dedicated_group_access(self):
        self.socket_stat = private_socket(st_mode=stat.S_IFSOCK | 0o660, st_gid=1000)
        self.assertEqual(self.observe().socket_identity, POLICY.socket_identity)

    def test_modular_peer_probe_rejects_public_write_access_and_permission_drift(self):
        for change, initial in refused_socket_samples():
            with self.subTest(change=change, initial=initial):
                self.open_directory.side_effect = [11, 12, 14, 15, 16, 17, 18]
                self.peer.reset_mock()
                unsafe = private_socket(**change)
                self.socket_stat = unsafe if initial else private_socket()
                self.peer.side_effect = lambda *_: setattr(self, "socket_stat", unsafe)
                with self.assertRaisesRegex(provider.DirectLogProviderError, "socket"):
                    self.observe()
                self.assertEqual(self.peer.call_count, 0 if initial else 1)

    def test_changed_mount_namespace_refuses_to_probe(self):
        self.pin.side_effect = [None, provider.DirectLogProviderError("provider namespace differs")]
        with self.assertRaisesRegex(provider.DirectLogProviderError, "namespace differs"):
            self.observe()
        self.peer.assert_not_called()

    def test_paired_provider_holds_and_brackets_original_network_namespace(self):
        self.open_directory.side_effect = [11, 12, 14, 15, 16, 17, 18, 19]
        scope = NetworkNamespaceIdentity(boot_id=BOOT, device=4, inode=4026532010)
        held = set()
        opened = []

        def open_network_namespace(holder, entries, name, *, fdinfo, descriptors):
            self.assertEqual((entries, name, fdinfo, descriptors), (16, "net", 14, 19))
            fd = 100 + len(opened)
            opened.append(fd)
            held.add(fd)
            holder.callback(held.remove, fd)
            return fd, (scope.device, scope.inode)

        self.peer.side_effect = lambda *_args: self.assertEqual(held, {100})
        with patch.object(provider, "_open_namespace_entry", side_effect=open_network_namespace):
            self.observe(peer=PEER_SERIAL, network_namespace=scope)
        self.assertEqual(opened, [100, 101, 102, 103])
        self.assertEqual(held, set())

    def test_paired_provider_rejects_wrong_network_namespace_before_endpoint(self):
        self.open_directory.side_effect = [11, 12, 14, 15, 16, 17, 18, 19]
        scope = NetworkNamespaceIdentity(boot_id=BOOT, device=4, inode=4026532010)
        with (
            patch.object(provider, "_open_namespace_entry", return_value=(100, (scope.device, scope.inode + 1))),
            self.assertRaisesRegex(provider.DirectLogProviderError, "network namespace differs from the enrolled link"),
        ):
            self.observe(peer=PEER_SERIAL, network_namespace=scope)
        self.listener.assert_not_called()
        self.peer.assert_not_called()

    def test_paired_provider_rejects_network_namespace_drift_after_endpoint(self):
        self.open_directory.side_effect = [11, 12, 14, 15, 16, 17, 18, 19]
        scope = NetworkNamespaceIdentity(boot_id=BOOT, device=4, inode=4026532010)
        original = (100, (scope.device, scope.inode))
        moved = (101, (scope.device, scope.inode + 1))
        with (
            patch.object(provider, "_open_namespace_entry", side_effect=(original, original, moved)),
            self.assertRaisesRegex(provider.DirectLogProviderError, "network namespace differs from the enrolled link"),
        ):
            self.observe(peer=PEER_SERIAL, network_namespace=scope)
        self.peer.assert_called_once()

    def test_paired_provider_rejects_a_network_namespace_from_another_boot_before_io(self):
        scope = NetworkNamespaceIdentity(
            boot_id="aaaaaaaa-0000-4000-8000-000000000002", device=4, inode=4026532010,
        )
        with self.assertRaisesRegex(provider.DirectLogProviderError, "same host boot"):
            self.observe(peer=PEER_SERIAL, network_namespace=scope)
        self.storage.assert_not_called()
        self.open_directory.assert_not_called()

    def test_brackets_both_serial_mounts_and_shared_diagnostics_with_one_endpoint(self):
        launch = stage()
        got = self.observe(launch, peer=PEER_SERIAL)
        self.assertEqual(got.peer_serial_storage, measured_storage(PEER_SERIAL, None))
        self.assertEqual(self.storage.call_args_list, [call(policy, launch) for policy in (SERIAL, DIAGNOSTICS, PEER_SERIAL)] * 2)
        self.peer.assert_called_once()

    def test_monolithic_endpoint_binds_its_acl_configuration_and_all_daemon_listeners(self):
        launch = stage()
        other_sockets = (LogIdentity(8, 773), LogIdentity(8, 774))
        self.table.return_value = MONOLITHIC_TABLE
        with (
            patch.object(provider, "inspect_monolithic_daemon_config", return_value=DAEMON_CONFIG) as config,
            patch.object(provider, "_private_monolithic_socket", side_effect=[MONOLITHIC_POLICY.socket_identity, *other_sockets] * 2),
        ):
            got = self.observe(launch, peer=PEER_SERIAL, policy=MONOLITHIC_POLICY)
        self.assertIs(type(got), provider.MonolithicDirectLogProviderFacts)
        self.assertEqual(got.uri, "qemu+unix:///system?mode=legacy&socket=/run/libvirt/libvirt-sock")
        self.assertEqual((got.listener_inode, got.daemon_config), (1977, DAEMON_CONFIG))
        self.assertEqual(got.companion_sockets, ((other_sockets[0], 1978), (other_sockets[1], 1979)))
        self.assertEqual(got.peer_serial_storage, measured_storage(PEER_SERIAL, launch))
        self.assertEqual(self.storage.call_args_list, [call(cap, launch) for cap in (SERIAL, DIAGNOSTICS, PEER_SERIAL)] * 2)
        self.assertEqual(config.call_count, 2)
        self.assertEqual(config.call_args.kwargs["config_sha256"], MONOLITHIC_POLICY.daemon_config_sha256)
        self.assertEqual(
            [observed.kwargs.get("socket_path") for observed in self.peer.call_args_list],
            [None, *provider._MONOLITHIC_COMPANIONS],
        )
        self.assertEqual(
            [observed.args[3] for observed in self.listener.call_args_list], [1977, 1978, 1979] * 2,
        )

    def test_monolithic_endpoint_with_one_serial_keeps_all_private_listener_checks(self):
        launch = stage()
        self.table.return_value = MONOLITHIC_TABLE
        other_sockets = (LogIdentity(8, 773), LogIdentity(8, 774))
        with (
            patch.object(provider, "inspect_monolithic_daemon_config", return_value=DAEMON_CONFIG) as config,
            patch.object(
                provider, "_private_monolithic_socket", side_effect=[MONOLITHIC_POLICY.socket_identity, *other_sockets] * 2,
            ) as private_socket,
        ):
            got = self.observe(launch, policy=MONOLITHIC_POLICY)
        self.assertIs(type(got), provider.MonolithicDirectLogProviderFacts)
        self.assertIsNone(got.peer_serial_storage)
        self.assertEqual(got.daemon_config, DAEMON_CONFIG)
        self.assertEqual(got.companion_sockets, ((other_sockets[0], 1978), (other_sockets[1], 1979)))
        self.assertEqual(self.storage.call_args_list, [call(SERIAL, launch), call(DIAGNOSTICS, launch)] * 2)
        self.assertEqual(config.call_count, 2)
        self.assertEqual(private_socket.call_args_list, [
            call(9, "libvirt-sock"), call(9, "libvirt-sock-ro"), call(9, "libvirt-admin-sock"),
        ] * 2)
        self.assertEqual(
            [observed.kwargs.get("socket_path") for observed in self.peer.call_args_list],
            [None, *provider._MONOLITHIC_COMPANIONS],
        )

    def test_monolithic_endpoint_with_one_serial_refuses_missing_companion_before_peer_probe(self):
        self.table.return_value = MONOLITHIC_TABLE.replace(b"libvirt-sock-ro", b"unrelated-sock")
        with (
            patch.object(provider, "inspect_monolithic_daemon_config", return_value=DAEMON_CONFIG),
            patch.object(provider, "_private_monolithic_socket", return_value=MONOLITHIC_POLICY.socket_identity),
            self.assertRaisesRegex(provider.DirectLogProviderError, "no unique listener"),
        ):
            self.observe(policy=MONOLITHIC_POLICY)
        self.peer.assert_not_called()

    def test_monolithic_endpoint_refuses_daemon_config_drift_after_peer_probe(self):
        self.table.return_value = MONOLITHIC_TABLE
        with (
            patch.object(provider, "inspect_monolithic_daemon_config", side_effect=[DAEMON_CONFIG, replace(DAEMON_CONFIG, config_ctime_ns=5)]),
            patch.object(provider, "_private_monolithic_socket", return_value=MONOLITHIC_POLICY.socket_identity),
            self.assertRaisesRegex(provider.DirectLogProviderError, "configuration changed across endpoint verification"),
        ):
            self.observe(peer=PEER_SERIAL, policy=MONOLITHIC_POLICY)
        self.assertEqual(self.peer.call_count, 3)

    def test_rejects_a_peer_mount_alias_before_connecting(self):
        with self.assertRaisesRegex(provider.DirectLogProviderError, "separate enrolled"):
            self.observe(peer=replace(PEER_SERIAL, directory_identity=SERIAL.directory_identity))
        self.storage.assert_not_called()
        self.peer.assert_not_called()

    def test_wrong_root_wrong_executable_and_unowned_listener_all_prevent_probe(self):
        for boundary in (self.root, self.exe, self.listener):
            with self.subTest(boundary=boundary), patch.object(boundary, "side_effect", provider.DirectLogProviderError("refused")):
                with patch.object(provider, "_open_directory", side_effect=[11, 12, 14, 15, 16, 17, 18]):
                    with self.assertRaisesRegex(provider.DirectLogProviderError, "refused"):
                        self.observe()
        self.peer.assert_not_called()

    def test_changed_listener_after_peer_prevents_receipt(self):
        self.table.side_effect = [UNIX_TABLE, UNIX_TABLE.replace(b"1977", b"1978")]
        with self.assertRaisesRegex(provider.DirectLogProviderError, "listener changed"):
            self.observe()
        self.peer.assert_called_once()

    def test_changed_executable_after_peer_prevents_receipt(self):
        self.exe_end.side_effect = provider.DirectLogProviderError("executable changed")
        with self.assertRaisesRegex(provider.DirectLogProviderError, "executable changed"):
            self.observe()
        self.peer.assert_called_once()

    def test_lost_hard_cap_after_probe_refuses_receipt(self):
        serial = measured_storage(SERIAL, None)
        diagnostics = measured_storage(DIAGNOSTICS, None)
        self.storage.side_effect = [serial, diagnostics, serial, replace(diagnostics, capacity_bytes=1024)]
        with self.assertRaisesRegex(provider.DirectLogProviderError, "caps changed"):
            self.observe()
        self.peer.assert_called_once()

    def test_requires_independent_diagnostics_mount_and_same_namespace(self):
        for different in (replace(DIAGNOSTICS, mount_id=SERIAL.mount_id),
                          replace(DIAGNOSTICS, mount_namespace_identity=LogIdentity(4, NAMESPACE.inode + 1))):
            with self.subTest(different=different), self.assertRaisesRegex(provider.DirectLogProviderError, "separate enrolled"):
                self.observe(diagnostics=different)
        self.storage.assert_not_called()
        self.peer.assert_not_called()

    def test_cancellation_and_timeout_propagate_without_probe(self):
        cancellation = Event()
        cancellation.set()
        with self.assertRaises(RunCancelled):
            self.observe(Budget("run", monotonic() + 3, cancellation))
        with self.assertRaises(TimeoutError):
            self.observe(Budget("run", monotonic() - 2))
        self.storage.assert_not_called()
        self.peer.assert_not_called()


if __name__ == "__main__":
    unittest.main()
