# SPDX-License-Identifier: GPL-3.0-or-later
"""Focused tests for the read-only Linux namespace and link control reader."""

import os
import socket
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from chameleon import host_link_identity as identity
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.route_netlink import LinkIdentity


BOOT_ID = "aeed9892-8f86-409c-9809-6355d274f177"
NAMESPACE = NetworkNamespaceIdentity(boot_id=BOOT_ID, device=4, inode=4026531992)
LINK = LinkIdentity(9, "cham-tap", True, 8, "tun", "tap", True)
CONTROLS = identity._LinkControls(False, False, True, True, False, True, False)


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
                result = identity.inspect_link_sysctls(self.pinned, 9, expected_name="cham-tap")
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
        net = SimpleNamespace(st_dev=NAMESPACE.device, st_ino=NAMESPACE.inode)
        different = SimpleNamespace(st_dev=NAMESPACE.device, st_ino=NAMESPACE.inode + 1)
        for reopened, boot in ((different, BOOT_ID), (net, "beed9892-8f86-409c-9809-6355d274f177")):
            with (
                self.subTest(reopened=reopened, boot=boot),
                patch.object(identity.os, "stat", return_value=proc),
                patch.object(identity.os, "fstat", side_effect={30: proc, 31: net, 32: reopened}.__getitem__),
                patch.object(identity, "_open_namespace", return_value=32),
                patch.object(identity, "_boot_id", return_value=boot),
                self.assertRaisesRegex(identity.HostLinkIdentityError, "boot or network namespace changed"),
            ):
                self.pinned.recheck()

    def test_pin_refuses_unavailable_platform(self) -> None:
        with patch.object(identity.sys, "platform", "win32"):
            with self.assertRaisesRegex(identity.HostLinkIdentityError, "requires Linux"), identity.pin_network_namespace():
                self.fail("unsupported platform opened a namespace")


@unittest.skipUnless(sys.platform == "linux", "requires native Linux proc and netlink")
class NativeHostLinkIdentityTests(unittest.TestCase):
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
