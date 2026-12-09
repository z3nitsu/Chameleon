# SPDX-License-Identifier: GPL-3.0-or-later
"""Synthetic and native read-only checks for the enrolled sysfs upper reader."""

import os
import socket
import stat
import sys
import unittest
from contextlib import ExitStack, nullcontext
from dataclasses import replace
from threading import get_native_id
from types import SimpleNamespace
from unittest.mock import patch

from chameleon import link_upper_state as uppers
from chameleon.host_link_identity import PinnedNetworkNamespace, _descend, _open_directory, pin_network_namespace
from chameleon.link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from chameleon.simulator_link import LinkBridge, LinkEndpoint, SimulatorLinkPolicy

NAMESPACE = NetworkNamespaceIdentity(boot_id="bbbbbbbb-0000-4000-8000-000000000001", device=4, inode=4026531840)
LINK = SimulatorLinkPolicy(
    analysis=LinkEndpoint("aaaaaaaa-0000-4000-8000-000000000001", "cham-analysis", "02:00:00:00:00:01", 1),
    simulator=LinkEndpoint("aaaaaaaa-0000-4000-8000-000000000002", "cham-sim", "02:00:00:00:00:02", 1),
    bridge=LinkBridge("cham-br", 101),
)
POLICY = LinkTopologyPolicy(link=LINK, namespace=NAMESPACE, analysis_ifindex=102, simulator_ifindex=103)
VIEW = uppers.SysfsNetworkView(NAMESPACE, 42, 210, 99)


class SyntheticSysfs:
    """Fixed descriptor relationships with no dependence on the host filesystem."""

    def __init__(self):
        self.directories = {
            (None, "/sys"): 10, (10, "devices"): 11, (11, "virtual"): 12, (12, "net"): 13,
            (13, "cham-br"): 14, (13, "cham-analysis"): 15, (13, "cham-sim"): 16,
        }
        self.entries = {
            (14, "ifindex"): 24, (15, "ifindex"): 25, (16, "ifindex"): 26,
            (15, "upper_cham-br"): 35, (16, "upper_cham-br"): 36,
        }
        self.metadata = {
            fd: SimpleNamespace(st_mode=kind, st_dev=42, st_ino=200 + fd)
            for kind, fds in ((stat.S_IFDIR, (10, 11, 12, 13, 14, 15, 16)),
                              (stat.S_IFREG, (24, 25, 26)), (stat.S_IFLNK, (35, 36)))
            for fd in fds
        }
        self.indices = {24: b"101\n", 25: b"102\n", 26: b"103\n"}
        self.targets = {35: "../cham-br", 36: "../cham-br"}
        self.mount_overrides = {}
        self.inode_overrides = {}
        self.directory_entries = {
            14: ["ifindex", "power"],
            15: ["ifindex", "upper_cham-br", "master"],
            16: ["ifindex", "upper_cham-br", "master"],
        }
        self.read_pending = set()

    def install(self, stack: ExitStack) -> None:
        os_api = SimpleNamespace(
            O_RDONLY=0, O_PATH=4, O_NOFOLLOW=8, O_CLOEXEC=16, O_NONBLOCK=32,
            getpid=os.getpid, open=self.open, fstat=self.metadata.__getitem__, stat=self.stat,
            read=self.read, readlink=self.readlink, close=lambda fd: None, scandir=self.scandir,
        )
        stack.enter_context(patch.object(uppers, "os", os_api))
        stack.enter_context(patch.object(uppers, "_open_directory", self.directory))
        stack.enter_context(patch.object(uppers, "_require_sysfs"))
        stack.enter_context(patch.object(uppers, "_descend", return_value=5))
        stack.enter_context(patch.object(uppers, "_read_entry", self.fdinfo))

    def directory(self, stack, path, *, parent=None):
        return self.directories[parent, path]

    def open(self, path, flags, *, dir_fd):
        fd = self.entries[dir_fd, path]
        if path == "ifindex":
            assert flags == (8 | 16 | 32)
            self.read_pending.add(fd)
        else:
            assert flags == (4 | 8 | 16)
        return fd

    def stat(self, path, *, dir_fd, follow_symlinks):
        assert not follow_symlinks
        slot = dir_fd, path
        fd = self.directories.get(slot) or self.entries[slot]
        meta = self.metadata[fd]
        return SimpleNamespace(st_dev=meta.st_dev, st_ino=self.inode_overrides.get(slot, meta.st_ino))

    def read(self, fd, limit):
        if fd not in self.read_pending:
            return b""
        self.read_pending.remove(fd)
        return self.indices[fd][:limit]

    def readlink(self, path, *, dir_fd):
        assert path == "", "only an already-open symlink descriptor may be read"
        return self.targets[dir_fd]

    def scandir(self, fd):
        return nullcontext(iter(SimpleNamespace(name=name) for name in self.directory_entries[fd]))

    def fdinfo(self, fdinfo, name, limit):
        assert (fdinfo, limit) == (5, 128)
        fd = int(name)
        mount = self.mount_overrides.get(fd, 99)
        return f"pos:\t0\nflags:\t0100000\nmnt_id:\t{mount}\nino:\t{self.metadata[fd].st_ino}\n".encode("ascii")


class LinkUpperStateTests(unittest.TestCase):
    def setUp(self):
        self.pin = PinnedNetworkNamespace(1, 2, NAMESPACE)
        self.fs = SyntheticSysfs()

    def inspect(self, view=VIEW, policy=POLICY):
        with ExitStack() as stack:
            self.fs.install(stack)
            recheck = stack.enter_context(patch.object(self.pin, "recheck"))
            result = uppers.inspect_link_uppers(self.pin, policy, view)
            self.assertEqual(recheck.call_count, 2)
            return result

    def test_matching_view_records_exact_three_enrolled_indices(self):
        self.assertEqual(self.inspect(), {101: (), 102: (101,), 103: (101,)})

    def test_rejects_enrollment_and_namespace_mismatch_before_opening_sysfs(self):
        for changes in ({"mount_device": True}, {"mount_inode": 0}, {"mount_id": 2**31}, {"namespace": None}):
            with self.subTest(changes=changes), self.assertRaises(uppers.LinkUpperStateError):
                replace(VIEW, **changes)
        changed = replace(VIEW, namespace=replace(NAMESPACE, inode=NAMESPACE.inode + 1))
        with patch.object(uppers, "_open_directory") as read:
            with self.assertRaisesRegex(uppers.LinkUpperStateError, "pinned network namespace"):
                uppers.inspect_link_uppers(self.pin, POLICY, changed)
        read.assert_not_called()

    def test_refuses_wrong_mount_id_at_any_directory_attribute_or_symlink(self):
        for fd in self.fs.metadata:
            self.fs.mount_overrides = {fd: VIEW.mount_id + 1}
            with self.subTest(fd=fd), self.assertRaisesRegex(uppers.LinkUpperStateError, "escaped the enrolled mount"):
                self.inspect()
        self.fs.mount_overrides.clear()
        with self.assertRaisesRegex(uppers.LinkUpperStateError, "enrolled inode"):
            self.inspect(replace(VIEW, mount_inode=211))

    def test_refuses_wrong_index_at_bridge_or_either_tap(self):
        for fd in (24, 25, 26):
            for invalid in (b"204\n", b"0101\n", b"101\nextra", b"\n"):
                with self.subTest(fd=fd, invalid=invalid), self.assertRaisesRegex(uppers.LinkUpperStateError, "index"):
                    self.fs.indices[fd] = invalid
                    self.inspect()
                self.fs.indices[fd] = f"{fd + 77}\n".encode("ascii")

    def test_refuses_extra_missing_duplicated_or_misdirected_uppers(self):
        for directory, name in ((14, "upper_foreign"), (15, "upper_foreign"), (16, "upper_cham-br")):
            with self.subTest(directory=directory, name=name), self.assertRaisesRegex(uppers.LinkUpperStateError, "Unexpected"):
                self.fs.directory_entries[directory].append(name)
                self.inspect()
            self.fs.directory_entries[directory].pop()
        self.fs.directory_entries[15].remove("upper_cham-br")
        with self.assertRaisesRegex(uppers.LinkUpperStateError, "Unexpected"):
            self.inspect()

    def test_uses_fixed_relative_sibling_and_rejects_symlink_or_bridge_identity_drift(self):
        for target in ("/sys/devices/virtual/net/cham-br", "../../cham-br", "../elsewhere", ".././cham-br"):
            with self.subTest(target=target), self.assertRaisesRegex(uppers.LinkUpperStateError, "bridge sibling"):
                self.fs.targets[35] = target
                self.inspect()
        self.fs.targets[35] = "../cham-br"
        self.fs.inode_overrides[15, "upper_cham-br"] = 910
        with self.assertRaisesRegex(uppers.LinkUpperStateError, "upper link changed"):
            self.inspect()
        self.fs.inode_overrides.clear()
        self.fs.metadata[35].st_mode = stat.S_IFREG
        with self.assertRaisesRegex(uppers.LinkUpperStateError, "bridge sibling"):
            self.inspect()

    def test_rejects_over_budget_directory_and_fdinfo_without_one_mount_record(self):
        self.fs.directory_entries[16] += ["ordinary"] * 256
        with self.assertRaisesRegex(uppers.LinkUpperStateError, "scan bound"):
            self.inspect()
        for body in (b"", b"mnt_id:\t99\n", b"pos:\t0\nflags:\t0\nmnt_id:\t99\nino:\t999\n"):
            with (
                self.subTest(body=body), patch.object(uppers, "_read_entry", return_value=body),
                self.assertRaisesRegex(uppers.LinkUpperStateError, "descriptor mount identity"),
            ):
                uppers._mount_id(5, 10, 210)

    def test_requires_matching_filesystem_identities_on_both_passes(self):
        before = (uppers._LinkSample((42, 1), (42, 2), None),)
        after = (uppers._LinkSample((42, 3), (42, 2), None),)
        with patch.object(uppers, "_inspect_once", side_effect=(before, after)):
            with self.assertRaisesRegex(uppers.LinkUpperStateError, "identities changed"):
                self.inspect()


@unittest.skipUnless(sys.platform == "linux", "requires native Linux sysfs and proc fdinfo")
class NativeSysfsTests(unittest.TestCase):
    def test_sysfs_mount_and_loopback_attribute_without_provisioning(self):
        # Exercise native FS, descriptor mount IDs, and one exact virtual device.
        # This observation neither enrolls a lab link nor attests mount provenance.
        with pin_network_namespace() as pinned, ExitStack() as stack:
            syscall_root = _open_directory(stack, "/sys")
            metadata = os.fstat(syscall_root)
            fdinfo = _descend(stack, pinned._proc_fd, str(os.getpid()), "task", str(get_native_id()), "fdinfo")
            mount_id = uppers._mount_id(fdinfo, syscall_root, metadata.st_ino)
            view = uppers.SysfsNetworkView(pinned.identity, metadata.st_dev, metadata.st_ino, mount_id)
            directory = uppers._open_net_directory(stack, fdinfo, view)
            loopback = _open_directory(stack, "lo", parent=directory)
            index_identity = uppers._verify_ifindex(view, fdinfo, loopback, socket.if_nametoindex("lo"))
            self.assertEqual(index_identity[0], view.mount_device)


if __name__ == "__main__":
    unittest.main()
