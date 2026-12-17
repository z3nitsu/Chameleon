# SPDX-License-Identifier: GPL-3.0-or-later
"""Focused tests for the read-only Linux namespace and link control reader."""

import os
import socket
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from chameleon import host_link_identity as identity
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.route_netlink import LinkIdentity


BOOT_ID = "aeed9892-8f86-409c-9809-6355d274f177"
NAMESPACE = NetworkNamespaceIdentity(boot_id=BOOT_ID, device=4, inode=4026531992)
LINK = LinkIdentity(9, "cham-tap", True, 8, "tun", "tap", True)
CONTROLS = identity._LinkControls(False, False, True, True, False, True, False)
_PATH_FLAGS = 0o10000000 | 0o2000000
_NS_FDINFO = f"pos:\t0\nflags:\t0{_PATH_FLAGS:o}\nmnt_id:\t4\nino:\t{NAMESPACE.inode}\n".encode("ascii")


class HostLinkIdentityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pinned = identity.PinnedNetworkNamespace(30, 31, NAMESPACE)

    def test_combines_global_and_per_device_proxy_controls(self) -> None:
        for settings, expected in (
            (CONTROLS, (False, True, True, True)),
            (identity._LinkControls(True, False, False, False, False, False, False), (True, False, False, False)),
            (identity._LinkControls(False, True, False, False, True, False, True), (False, True, True, True)),
        ):
            with (
                self.subTest(settings=settings),
                patch.object(self.pinned, "recheck") as check,
                patch.object(identity, "inspect_link", return_value=LINK) as query,
                patch.object(identity, "_read_controls", return_value=settings) as controls,
            ):
                result = identity.inspect_link_sysctls(self.pinned, 9, expected_name="cham-tap", paired=True, deadline=17.5)
            self.assertEqual([item.kwargs["deadline"] for item in query.call_args_list], [17.5, 17.5])
            self.assertTrue(all(item.kwargs.get("paired") is True for item in query.call_args_list))
            self.assertEqual((result.namespace, result.link), (NAMESPACE, LINK))
            self.assertEqual((result.ipv6_disabled, result.proxy_arp, result.proxy_arp_pvlan, result.proxy_ndp), expected)
            self.assertEqual((check.call_count, query.call_count, controls.call_count), (2, 2, 2))
            self.assertEqual(controls.call_args.args, (30, "cham-tap"))

    def test_reads_disable_ipv6_from_exact_interface_and_both_proxy_sources(self) -> None:
        next_directory = iter(range(40, 47))
        with (
            patch.object(identity, "_descend", side_effect=lambda *args: next(next_directory)),
            patch.object(identity, "_open_directory", side_effect=lambda *args, **kwargs: next(next_directory)) as directory,
            patch.object(identity, "_read_switch", return_value=False) as read,
        ):
            identity._read_controls(30, "cham-tap")
        self.assertEqual([call.args[1] for call in directory.call_args_list], ["all", "cham-tap", "all", "cham-tap"])
        self.assertEqual([call.args for call in read.call_args_list], [
            (46, "disable_ipv6"),
            (43, "proxy_arp"), (44, "proxy_arp"),
            (43, "proxy_arp_pvlan"), (44, "proxy_arp_pvlan"),
            (45, "proxy_ndp"), (46, "proxy_ndp"),
        ])

    def test_refuses_interface_identity_and_raw_setting_drift(self) -> None:
        for changed_link, changed_controls in (
            (replace(LINK, master_ifindex=None), CONTROLS),
            (LINK, replace(CONTROLS, ipv6_disabled=True)),
            (LINK, replace(CONTROLS, proxy_arp_all=True, proxy_arp_link=False)),
        ):
            with (
                self.subTest(link=changed_link, controls=changed_controls),
                patch.object(self.pinned, "recheck"),
                patch.object(identity, "inspect_link", side_effect=(LINK, changed_link)),
                patch.object(identity, "_read_controls", side_effect=(CONTROLS, changed_controls)),
                self.assertRaisesRegex(identity.HostLinkIdentityError, "changed during inspection"),
            ):
                identity.inspect_link_sysctls(self.pinned, 9, expected_name="cham-tap")

    def test_missing_control_and_namespace_recheck_fail_closed(self) -> None:
        with (
            patch.object(self.pinned, "recheck"),
            patch.object(identity, "inspect_link", return_value=LINK),
            patch.object(identity, "_read_controls", side_effect=FileNotFoundError),
            self.assertRaisesRegex(identity.HostLinkIdentityError, "exact Linux interface controls"),
        ):
            identity.inspect_link_sysctls(self.pinned, 9, expected_name="cham-tap")

        with (
            patch.object(self.pinned, "recheck", side_effect=(None, identity.HostLinkIdentityError("namespace changed"))),
            patch.object(identity, "inspect_link", return_value=LINK),
            patch.object(identity, "_read_controls", return_value=CONTROLS),
            self.assertRaisesRegex(identity.HostLinkIdentityError, "namespace changed"),
        ):
            identity.inspect_link_sysctls(self.pinned, 9, expected_name="cham-tap")

    def test_rejects_special_and_malformed_link_names_before_lookup(self) -> None:
        with patch.object(self.pinned, "recheck") as check:
            for name in ("all", "default", "../lo", "lo\x00", "é", "a" * 16, None):
                with self.subTest(name=name), self.assertRaisesRegex(identity.HostLinkIdentityError, "interface name"):
                    identity.inspect_link_sysctls(self.pinned, 9, expected_name=name)
        check.assert_not_called()

    def test_rejects_ambiguous_and_unbounded_control_text(self) -> None:
        with patch.object(identity, "_read_entry", return_value=b"0\n") as read:
            self.assertFalse(identity._read_switch(12, "disable_ipv6"))
        read.assert_called_once_with(12, "disable_ipv6", 2)
        for value in (b"", b"2\n", b"01\n", b" 1", b"1", b"1\r\n"):
            with (
                self.subTest(value=value),
                patch.object(identity, "_read_entry", return_value=value),
                self.assertRaisesRegex(identity.HostLinkIdentityError, "non-boolean"),
            ):
                identity._read_switch(12, "disable_ipv6")

    def test_pin_rejects_callers_in_another_thread_and_after_context_closes(self) -> None:
        with ThreadPoolExecutor(max_workers=1) as pool:
            with self.assertRaisesRegex(identity.HostLinkIdentityError, "another thread"):
                pool.submit(self.pinned.recheck).result(timeout=2)
        self.pinned._closed = True
        with self.assertRaisesRegex(identity.HostLinkIdentityError, "closed"):
            self.pinned.recheck()

    def test_pin_rejects_current_namespace_or_boot_identity_drift(self) -> None:
        proc = SimpleNamespace(st_dev=88, st_ino=1)
        net = NAMESPACE.device, NAMESPACE.inode
        different = NAMESPACE.device, NAMESPACE.inode + 1
        wrong_device = NAMESPACE.device + 1, NAMESPACE.inode
        for reopened, held, boot in ((different, net, BOOT_ID), (net, wrong_device, BOOT_ID),
                                     (net, net, "beed9892-8f86-409c-9809-6355d274f177")):
            with (
                self.subTest(reopened=reopened, held=held, boot=boot),
                patch.object(identity.os, "stat", return_value=proc),
                patch.object(identity.os, "fstat", side_effect={30: proc}.__getitem__),
                patch.object(identity, "_open_namespace", return_value=(32, reopened)),
                patch.object(identity, "_namespace_fd_identity", return_value=held),
                patch.object(identity, "_boot_id", return_value=boot),
                self.assertRaisesRegex(identity.HostLinkIdentityError, "boot or network namespace changed"),
            ):
                self.pinned.recheck()

    def test_pin_refuses_unavailable_platform(self) -> None:
        with patch.object(identity.sys, "platform", "win32"):
            with self.assertRaisesRegex(identity.HostLinkIdentityError, "requires Linux"), identity.pin_network_namespace():
                self.fail("unsupported platform opened a namespace")


class NamespaceDescriptorTests(unittest.TestCase):
    def test_device_comes_from_the_unsigned_namespace_statfs_id(self) -> None:
        for magic, words, status, expected in (
            (0x6E736673, (0x80000700, 0), 0, 0x80000700),
            (0x9FA0, (7, 0), 0, None),
            (0x6E736673, (0, 0), 0, 0),
            (0x6E736673, (7, 1), 0, None),
            (0x6E736673, (7, 0), -1, None),
        ):
            def fstatfs(fd, result):
                self.assertEqual(fd, 31)
                result._obj.f_type = magic
                result._obj.f_fsid[:] = words
                return status

            libc = SimpleNamespace(fstatfs=Mock(side_effect=fstatfs))
            with (
                self.subTest(magic=magic, words=words, status=status),
                patch.object(identity.ctypes, "sizeof", return_value=8),
                patch.object(identity.ctypes, "CDLL", return_value=libc),
            ):
                if expected is None:
                    with self.assertRaises(identity.HostLinkIdentityError):
                        identity._namespace_device(31)
                else:
                    self.assertEqual(identity._namespace_device(31), expected)

    def test_held_descriptor_requires_matching_kernel_type_and_bracketed_inode(self) -> None:
        for fdinfo, target, repeated, expected in (
            (_NS_FDINFO, f"net:[{NAMESPACE.inode}]", _NS_FDINFO, True),
            (_NS_FDINFO, f"pid:[{NAMESPACE.inode}]", _NS_FDINFO, False),
            (_NS_FDINFO, f"net:[{NAMESPACE.inode + 1}]", _NS_FDINFO, False),
            (_NS_FDINFO, f"net:[{NAMESPACE.inode}]", _NS_FDINFO.replace(b"mnt_id:\t4", b"mnt_id:\t5"), False),
        ):
            os_calls = SimpleNamespace(O_PATH=0o10000000, O_CLOEXEC=0o2000000, getpid=lambda: 500,
                                       readlink=Mock(side_effect=["500/task/501", target]))
            with (
                self.subTest(target=target, repeated=repeated),
                patch.object(identity, "os", os_calls),
                patch.object(identity, "get_native_id", return_value=501),
                patch.object(identity, "_descend", return_value=40) as caller,
                patch.object(identity, "_open_directory", side_effect=(41, 42)),
                patch.object(identity, "_read_entry", side_effect=(fdinfo, repeated)) as read,
                patch.object(identity, "_namespace_device", return_value=NAMESPACE.device) as device,
                patch.object(identity, "_legacy_namespace_device") as legacy,
            ):
                if expected:
                    self.assertEqual(identity._namespace_fd_identity(30, 31, "net"), (NAMESPACE.device, NAMESPACE.inode))
                    self.assertEqual(read.call_count, 2)
                else:
                    with self.assertRaises(identity.HostLinkIdentityError):
                        identity._namespace_fd_identity(30, 31, "net")
                self.assertEqual(caller.call_args.args[1:], (30, "500", "task", "501"))
                self.assertEqual((read.call_args.args, os_calls.readlink.call_args.args), ((41, "31", 128), ("31",)))
                self.assertEqual(os_calls.readlink.call_args.kwargs, {"dir_fd": 42})
                if target == f"net:[{NAMESPACE.inode}]":
                    device.assert_called_once_with(31)
                else:
                    device.assert_not_called()
                legacy.assert_not_called()

    def test_malformed_fdinfo_never_qualifies_even_with_a_matching_descriptor_link(self) -> None:
        for record in (
            _NS_FDINFO + b"ino:\t1\n", _NS_FDINFO.replace(b"flags:\t012000000", b"flags:\t010000000"),
            _NS_FDINFO.replace(b"mnt_id:\t4", b"mnt_id:\t2147483648"),
            _NS_FDINFO.replace(str(NAMESPACE.inode).encode("ascii"), b"18446744073709551616"),
            _NS_FDINFO[:-1],
        ):
            os_calls = SimpleNamespace(O_PATH=0o10000000, O_CLOEXEC=0o2000000, getpid=lambda: 500,
                                       readlink=Mock(side_effect=["500/task/501", f"net:[{NAMESPACE.inode}]"]))
            with (
                self.subTest(record=record),
                patch.object(identity, "os", os_calls),
                patch.object(identity, "get_native_id", return_value=501),
                patch.object(identity, "_descend", return_value=40),
                patch.object(identity, "_open_directory", side_effect=(41, 42)),
                patch.object(identity, "_read_entry", return_value=record),
                patch.object(identity, "_namespace_device") as device,
                self.assertRaisesRegex(identity.HostLinkIdentityError, "invalid proc fdinfo"),
            ):
                identity._namespace_fd_identity(30, 31, "net")
            device.assert_not_called()

    def test_zero_fsid_requires_exact_legacy_stat_and_ioctl_from_the_still_held_slot(self) -> None:
        for inode, kind, accepted in ((NAMESPACE.inode, 0x40000000, True), (NAMESPACE.inode + 1, 0x40000000, False),
                                      (NAMESPACE.inode, 0x20000000, False)):
            os_calls = SimpleNamespace(
                O_PATH=0o10000000, O_CLOEXEC=0o2000000, O_RDONLY=0,
                readlink=Mock(return_value=f"net:[{NAMESPACE.inode}]"), open=Mock(return_value=51), close=Mock(),
                fstat=Mock(return_value=SimpleNamespace(st_dev=NAMESPACE.device, st_ino=inode)),
            )
            ioctl = Mock(return_value=kind)
            with (
                self.subTest(inode=inode, kind=kind),
                patch.object(identity, "os", os_calls),
                patch.object(identity, "_calling_proc_thread", return_value=40),
                patch.object(identity, "_open_directory", side_effect=(41, 42)),
                patch.object(identity, "_read_entry", return_value=_NS_FDINFO) as read,
                patch.object(identity, "_namespace_device", return_value=0),
                patch.dict(sys.modules, {"fcntl": SimpleNamespace(ioctl=ioctl)}),
            ):
                if accepted:
                    self.assertEqual(identity._namespace_fd_identity(30, 31, "net"), (NAMESPACE.device, NAMESPACE.inode))
                    self.assertEqual(read.call_count, 2)
                else:
                    with self.assertRaisesRegex(identity.HostLinkIdentityError, "differs from the held descriptor"):
                        identity._namespace_fd_identity(30, 31, "net")
                os_calls.open.assert_called_once_with("31", os_calls.O_CLOEXEC, dir_fd=42)
                os_calls.fstat.assert_called_once_with(51)
                os_calls.close.assert_called_once_with(51)
                if inode == NAMESPACE.inode:
                    ioctl.assert_called_once_with(51, 0xB703)
                else:
                    ioctl.assert_not_called()

    def test_changed_task_namespace_releases_path_descriptor(self) -> None:
        os_calls = SimpleNamespace(O_PATH=0o10000000, O_CLOEXEC=0o2000000, open=Mock(return_value=31), close=Mock(),
                                   readlink=Mock(side_effect=[f"net:[{NAMESPACE.inode}]", f"net:[{NAMESPACE.inode + 1}]"]))
        with (
            patch.object(identity, "os", os_calls),
            patch.object(identity, "_namespace_fd_identity_at", return_value=(NAMESPACE.device, NAMESPACE.inode)) as proof,
            ExitStack() as stack,
            self.assertRaisesRegex(identity.HostLinkIdentityError, "changed or differs from the held descriptor"),
        ):
            identity._open_namespace_entry(stack, 42, "net", fdinfo=40, descriptors=41)
        os_calls.open.assert_called_once_with("net", _PATH_FLAGS, dir_fd=42)
        os_calls.close.assert_called_once_with(31)
        proof.assert_called_once_with(40, 41, 31, "net")


@unittest.skipUnless(sys.platform == "linux", "requires native Linux proc and netlink")
class NativeHostLinkIdentityTests(unittest.TestCase):
    def test_path_descriptors_preserve_real_namespace_devices_inodes_and_types(self) -> None:
        import fcntl

        with ExitStack() as stack:
            proc = identity._open_directory(stack, "/proc")
            identity._require_procfs(proc)
            thread = identity._descend(stack, proc, str(os.getpid()), "task", str(identity.get_native_id()))
            for name, kind, wrong_kind in (
                ("net", 0x40000000, "pid"), ("pid", 0x20000000, "net"), ("time", 0x00000080, "net"),
                ("mnt", 0x00020000, "cgroup"), ("cgroup", 0x02000000, "mnt"),
            ):
                with self.subTest(name=name):
                    original = os.open(f"/proc/thread-self/ns/{name}", os.O_RDONLY | os.O_CLOEXEC)
                    stack.callback(os.close, original)
                    self.assertEqual(fcntl.ioctl(original, 0xB703), kind)  # NS_GET_NSTYPE
                    info = os.fstat(original)

                    descriptor, observed = identity._open_proc_namespace(proc, thread, name, stack)
                    self.assertEqual(observed, (info.st_dev, info.st_ino))
                    self.assertEqual(fcntl.fcntl(descriptor, fcntl.F_GETFL) & os.O_PATH, os.O_PATH)
                    self.assertFalse(os.get_inheritable(descriptor))
                    with self.assertRaises(identity.HostLinkIdentityError):
                        identity._namespace_fd_identity(proc, descriptor, wrong_kind)

            symlink = os.open("/proc/thread-self/ns/net", os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC)
            stack.callback(os.close, symlink)
            with self.assertRaises(identity.HostLinkIdentityError):
                identity._namespace_fd_identity(proc, symlink, "net")

    def test_current_namespace_and_loopback_controls_without_mutation(self) -> None:
        def control(family: int, link: str, name: str) -> bool:
            with Path(f"/proc/sys/net/ipv{family}/conf/{link}/{name}").open("rb") as stream:
                value = stream.read(3)
            self.assertIn(value, (b"0\n", b"1\n"))
            return value == b"1\n"

        namespace = os.stat("/proc/thread-self/ns/net")
        with Path("/proc/sys/kernel/random/boot_id").open("r", encoding="ascii") as stream:
            boot = stream.read(38).removesuffix("\n")
        expected = NetworkNamespaceIdentity(boot_id=boot, device=namespace.st_dev, inode=namespace.st_ino)
        ifindex = socket.if_nametoindex("lo")
        with identity.pin_network_namespace(expected=expected) as pinned:
            facts = identity.inspect_link_sysctls(pinned, ifindex, expected_name="lo")
            self.assertEqual((facts.namespace, facts.link.ifindex, facts.link.name), (expected, ifindex, "lo"))
            self.assertIs(facts.ipv6_disabled, control(6, "lo", "disable_ipv6"))
            self.assertIs(facts.proxy_arp, control(4, "all", "proxy_arp") or control(4, "lo", "proxy_arp"))
            self.assertIs(facts.proxy_arp_pvlan, control(4, "all", "proxy_arp_pvlan") or control(4, "lo", "proxy_arp_pvlan"))
            self.assertIs(facts.proxy_ndp, control(6, "all", "proxy_ndp") or control(6, "lo", "proxy_ndp"))
        with self.assertRaisesRegex(identity.HostLinkIdentityError, "closed"):
            pinned.recheck()
        with (
            self.assertRaisesRegex(identity.HostLinkIdentityError, "differs from enrollment"),
            identity.pin_network_namespace(expected=replace(expected, inode=expected.inode + 1)),
        ):
            self.fail("mismatched namespace was accepted")


if __name__ == "__main__":
    unittest.main()
