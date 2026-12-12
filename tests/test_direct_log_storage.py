# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the fixed Linux storage observation with synthetic kernel records."""

import stat
import unittest
from contextlib import ExitStack
from dataclasses import replace
from threading import Event
from time import monotonic
from types import SimpleNamespace
from unittest.mock import MagicMock, call, patch

from chameleon import direct_log_storage as storage
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget, RunCancelled

BOOT = "aaaaaaaa-0000-4000-8000-000000000001"
POLICY = storage.DirectLogStoragePolicy(
    directory="/var/tmp/chameleon-boot",
    directory_owner_uid=1000,
    directory_identity=LogIdentity(42, 500),
    host_boot_id=BOOT,
    mount_namespace_identity=LogIdentity(4, 4026531840),
    mount_id=31,
    capacity_bytes=64 * 1024 * 1024,
    inode_capacity=64,
)
ROOT = b"1 1 8:1 / / rw,relatime - ext4 /dev/reviewed rw\n"
TMPFS = b"31 1 0:42 / /var/tmp/chameleon-boot rw,relatime - tmpfs tmpfs rw,size=65536k,nr_inodes=64\n"
NSFS = b"26 1 0:4 net:[4026532278] /run/netns/reviewed rw - nsfs nsfs rw\n"
CAPACITY = {"f_bsize": 4096, "f_frsize": 4096, "f_blocks": 16384, "f_files": 64, "f_bavail": 0, "f_ffree": 0}


def budget():
    return Budget("00000001", monotonic() + 30)


class MountRecordTests(unittest.TestCase):
    def setUp(self):
        for name, value in (("major", 0), ("minor", 42)):
            self.enterContext(patch.object(storage.os, name, return_value=value, create=True))

    def test_enrolled_mount_can_be_private_or_unbindable(self):
        unrelated = b"32 1 0:43 / /var/tmp/chameleon-boot2 rw shared:5 - tmpfs tmpfs rw\n"
        for record in (TMPFS, TMPFS.replace(b" - tmpfs", b" unbindable - tmpfs")):
            storage._require_mount_record(ROOT + unrelated + record, POLICY)

    def test_allows_independent_namespace_bind_mounts(self):
        for kind in (b"net", b"mnt", b"pid_for_children", b"time_for_children"):
            with self.subTest(kind=kind):
                record = NSFS.replace(b"net:[", kind + b":[")
                storage._require_mount_record(ROOT + record + TMPFS, POLICY)

    def test_rejects_malformed_namespace_roots_and_special_roots_on_other_filesystems(self):
        for record in (
            NSFS.replace(b"net:", b"unknown:"),
            NSFS.replace(b"4026532278", b"04026532278"),
            NSFS.replace(b"4026532278", b"18446744073709551616"),
            NSFS.replace(b"2278]", b"2278]/additional"),
            NSFS.replace(b"nsfs nsfs", b"tmpfs tmpfs"),
            NSFS.replace(b" /run/", b" run/"),
        ):
            with self.subTest(record=record), self.assertRaisesRegex(storage.DirectLogStorageError, "unsupported record"):
                storage._require_mount_record(ROOT + record + TMPFS, POLICY)

    def test_namespace_bind_mount_still_cannot_alias_cover_or_nest_under_enrolled_storage(self):
        mountpoint = b"/run/netns/reviewed"
        for record in (
            NSFS.replace(b"0:4 ", b"0:42 "),
            NSFS.replace(mountpoint, b"/var/tmp/chameleon-boot"),
            NSFS.replace(mountpoint, b"/var/tmp/chameleon-boot/nested"),
        ):
            with self.subTest(record=record), self.assertRaisesRegex(storage.DirectLogStorageError, "mount alias, cover or child"):
                storage._require_mount_record(ROOT + TMPFS + record, POLICY)

    def test_unsupported_target_mounts(self):
        for previous, substitute in (
            (b"31 1", b"32 1"),
            (b"0:42", b"0:43"),
            (b"/ /var/tmp/", b"/bind-root /var/tmp/"),
            (b" - tmpfs", b" - ramfs"),
            (b" rw,relatime", b" ro,relatime"),
            (b" rw,size", b" ro,size"),
            (b" - tmpfs", b" shared:7 - tmpfs"),
            (b" - tmpfs", b" master:7 - tmpfs"),
        ):
            with self.subTest(substitute=substitute), self.assertRaises(storage.DirectLogStorageError):
                storage._require_mount_record(ROOT + TMPFS.replace(previous, substitute), POLICY)

    def test_rejects_alias_overmount_nested_and_duplicate(self):
        for additional in (
            b"32 1 0:42 / /other rw - tmpfs tmpfs rw\n",
            b"32 1 0:43 / /var/tmp/chameleon-boot rw - tmpfs tmpfs rw\n",
            b"32 31 0:43 / /var/tmp/chameleon-boot/child\\040mount rw - tmpfs tmpfs rw\n",
            TMPFS,
        ):
            with self.subTest(additional=additional), self.assertRaises(storage.DirectLogStorageError):
                storage._require_mount_record(ROOT + TMPFS + additional, POLICY)

    def test_malformed_or_truncated_table_refuses_positive_result(self):
        for raw in (b"", ROOT, TMPFS[:-1], TMPFS + b"31 malformed\n", TMPFS + b"\x00\n", TMPFS * 10000):
            with self.subTest(size=len(raw)), self.assertRaises(storage.DirectLogStorageError):
                storage._require_mount_record(raw, POLICY)

    def test_policy_rejects_untyped_invalid_or_unlimited_enrollment(self):
        for changes in (
            {"directory": "/var/tmp/../boot"}, {"directory_owner_uid": True}, {"capacity_bytes": 0},
            {"inode_capacity": 0}, {"inode_capacity": 2**63}, {"mount_id": True}, {"host_boot_id": BOOT.upper()},
            {"directory_identity": (42, 500)}, {"mount_namespace_identity": LogIdentity(0, 1)},
        ):
            with self.subTest(changes=changes), self.assertRaises(storage.DirectLogStorageError):
                replace(POLICY, **changes)


class MountinfoReadTests(unittest.TestCase):
    def setUp(self):
        self.open = self.enterContext(patch.object(storage.os, "open", return_value=11))
        self.close = self.enterContext(patch.object(storage.os, "close"))
        self.read = self.enterContext(patch.object(storage.os, "read"))
        self.info = SimpleNamespace(st_mode=stat.S_IFREG | 0o444, st_dev=9, st_ino=31)
        self.enterContext(patch.object(storage.os, "fstat", return_value=self.info))
        self.stat = self.enterContext(patch.object(storage.os, "stat", return_value=self.info))
        self.mount_id = self.enterContext(patch.object(storage, "_mount_id", return_value=3))

    def test_short_reads_are_joined_until_eof_and_closed(self):
        self.read.side_effect = [ROOT, TMPFS, b""]
        self.assertEqual(storage._read_mountinfo(1, 2, 3, 4, budget()), ROOT + TMPFS)
        self.open.assert_called_once_with("mountinfo", 4, dir_fd=1)
        self.mount_id.assert_called_once_with(2, 11, self.info.st_ino)
        self.stat.assert_called_once_with("mountinfo", dir_fd=1, follow_symlinks=False)
        self.close.assert_called_once_with(11)

    def test_replaced_mount_is_rejected_before_read(self):
        self.mount_id.return_value = 4
        with self.assertRaisesRegex(storage.DirectLogStorageError, "outside the pinned"):
            storage._read_mountinfo(1, 2, 3, 4, budget())
        self.read.assert_not_called()
        self.close.assert_called_once_with(11)

    def test_one_byte_over_limit_is_rejected_and_closed(self):
        self.read.side_effect = [b"a" * 10, b"b"]
        with patch.object(storage, "_MAX_MOUNTINFO_BYTES", 10):
            with self.assertRaisesRegex(storage.DirectLogStorageError, "observation limit"):
                storage._read_mountinfo(1, 2, 3, 4, budget())
        self.assertEqual(self.read.call_args_list, [call(11, 11), call(11, 1)])
        self.close.assert_called_once_with(11)

    def test_mountinfo_entry_identity_change_refuses_bytes(self):
        self.read.side_effect = [TMPFS, b""]
        self.stat.return_value = SimpleNamespace(st_dev=9, st_ino=32)
        with self.assertRaisesRegex(storage.DirectLogStorageError, "changed"):
            storage._read_mountinfo(1, 2, 3, 4, budget())
        self.close.assert_called_once_with(11)


class MountNamespaceTests(unittest.TestCase):
    def setUp(self):
        identity = POLICY.mount_namespace_identity
        self.reference = f"mnt:[{identity.inode}]"
        fcntl = SimpleNamespace(ioctl=MagicMock(return_value=storage._CLONE_NEWNS))
        self.ioctl = fcntl.ioctl
        self.enterContext(patch.dict("sys.modules", {"fcntl": fcntl}))
        self.readlink = self.enterContext(patch.object(storage.os, "readlink", return_value=self.reference))
        self.open = self.enterContext(patch.object(storage.os, "open", return_value=21))
        self.close = self.enterContext(patch.object(storage.os, "close"))
        self.enterContext(patch.object(storage.os, "O_CLOEXEC", 0o2000000, create=True))
        self.fstat = self.enterContext(patch.object(storage.os, "fstat", return_value=(
            SimpleNamespace(st_dev=identity.device, st_ino=identity.inode)
        )))

    def test_mount_namespace_fd_remains_open_until_holder_exits(self):
        with ExitStack() as stack:
            self.assertEqual(storage._pin_mount_namespace(stack, 1, POLICY.mount_namespace_identity), 21)
            self.ioctl.assert_called_once_with(21, storage._NS_GET_NSTYPE)
            self.close.assert_not_called()
        self.close.assert_called_once_with(21)

    def test_initial_namespace_pin_checks_magic_link_against_descriptor_identity(self):
        self.readlink.return_value = "mnt:[4026531842]"
        with ExitStack() as stack, self.assertRaisesRegex(storage.DirectLogStorageError, "could not be pinned"):
            storage._pin_mount_namespace(stack, 1, None)
        self.close.assert_called_once_with(21)

    def test_wrong_namespace_type_inode_and_symlink_drift_close_fd(self):
        self.ioctl.return_value = 0x40000000
        with ExitStack() as stack, self.assertRaisesRegex(storage.DirectLogStorageError, "could not be pinned"):
            storage._pin_mount_namespace(stack, 1, POLICY.mount_namespace_identity)
        self.ioctl.return_value = storage._CLONE_NEWNS
        original = self.fstat.return_value
        self.fstat.return_value = SimpleNamespace(st_dev=8, st_ino=original.st_ino)
        with ExitStack() as stack, self.assertRaisesRegex(storage.DirectLogStorageError, "could not be pinned"):
            storage._pin_mount_namespace(stack, 1, POLICY.mount_namespace_identity)
        self.fstat.return_value = original
        self.readlink.side_effect = [self.reference, "mnt:[4026531842]"]
        with ExitStack() as stack, self.assertRaisesRegex(storage.DirectLogStorageError, "could not be pinned"):
            storage._pin_mount_namespace(stack, 1, POLICY.mount_namespace_identity)
        self.assertEqual(self.close.call_args_list, [call(21)] * 3)


class DirectLogStorageTests(unittest.TestCase):
    def setUp(self):
        self.native = self.enterContext(patch.object(storage, "_linux_flags", return_value=(1, 2)))
        self.directory = self.enterContext(patch.object(storage, "_directory_chain", return_value=[SimpleNamespace(fd=10)]))
        self.recheck = self.enterContext(patch.object(storage, "_check_chain"))
        self.enterContext(patch.object(storage, "_open_directory", side_effect=[11, 13, 14]))
        self.enterContext(patch.object(storage, "_require_procfs"))
        self.enterContext(patch.object(storage, "_descend", return_value=12))
        self.ns = self.enterContext(patch.object(storage, "_pin_mount_namespace", return_value=15))
        self.boot = self.enterContext(patch.object(storage, "_boot_id", return_value=BOOT))
        self.metadata = {fd: SimpleNamespace(st_dev=8, st_ino=fd) for fd in (11, 12, 13, 14)}
        self.metadata[10] = SimpleNamespace(st_dev=42, st_ino=500)
        self.metadata[15] = SimpleNamespace(st_dev=4, st_ino=4026531840)
        self.enterContext(patch.object(storage.os, "fstat", side_effect=self.metadata.__getitem__))
        self.enterContext(patch.object(storage.os, "stat", return_value=self.metadata[11]))
        self.enterContext(patch.object(storage.os, "getpid", return_value=201))
        self.enterContext(patch.object(storage, "get_native_id", return_value=202))
        self.thread = self.enterContext(patch.object(storage.os, "readlink", return_value="201/task/202"))
        self.mount = self.enterContext(patch.object(storage, "_mount_id", side_effect=lambda _, fd, _ino: 31 if fd == 10 else 3))
        self.read = self.enterContext(patch.object(storage, "_read_mountinfo", return_value=ROOT + NSFS + TMPFS))
        self.capacity = self.enterContext(patch.object(storage.os, "fstatvfs", return_value=SimpleNamespace(**CAPACITY), create=True))
        for name, value in (("major", 0), ("minor", 42)):
            self.enterContext(patch.object(storage.os, name, return_value=value, create=True))

    def observe(self, **overrides):
        inputs = {
            "directory": POLICY.directory, "directory_owner_uid": POLICY.directory_owner_uid,
            "capacity_bytes": POLICY.capacity_bytes, "inode_capacity": POLICY.inode_capacity, "budget": budget(),
        }
        return storage.observe_direct_log_storage_policy(**(inputs | overrides))

    def test_observes_identities_with_original_limits_and_rechecks(self):
        stage = budget()
        self.assertEqual(self.observe(budget=stage), POLICY)
        self.assertEqual(self.directory.call_args.args[:3], (POLICY.directory, POLICY.directory_owner_uid, 1))
        self.assertEqual(self.read.call_args_list, [call(12, 13, 3, 2, stage)] * 2)
        self.assertEqual(self.capacity.call_args_list, [call(10)] * 2)
        self.assertEqual(self.recheck.call_count, 2)
        self.assertEqual(
            [item.args[2] for item in self.ns.call_args_list],
            [None, POLICY.mount_namespace_identity, POLICY.mount_namespace_identity],
        )

    def test_observation_requires_canonical_request_before_opening(self):
        for invalid in (
            {"directory": "/var/tmp/../boot"}, {"directory_owner_uid": True},
            {"capacity_bytes": 0}, {"inode_capacity": 2**63},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(storage.DirectLogStorageError):
                self.observe(**invalid)
        self.native.assert_not_called()

    def test_observation_refuses_unenforced_operator_caps(self):
        with self.assertRaisesRegex(storage.DirectLogStorageError, "enrolled byte and inode"):
            self.observe(capacity_bytes=POLICY.capacity_bytes - CAPACITY["f_frsize"])
        self.capacity.assert_called_once_with(10)

    def test_observation_refuses_a_mount_alias_appearing_between_samples(self):
        self.read.side_effect = [ROOT + TMPFS, ROOT + TMPFS + b"32 1 0:42 / /other rw - tmpfs tmpfs rw\n"]
        with self.assertRaisesRegex(storage.DirectLogStorageError, "visible mount alias"):
            self.observe()
        self.capacity.assert_called_once_with(10)

    def test_observation_refuses_boot_drift_after_acquiring_identity(self):
        self.boot.side_effect = [BOOT, "bbbbbbbb-0000-4000-8000-000000000001"]
        with self.assertRaisesRegex(storage.DirectLogStorageError, "differs from storage enrollment"):
            self.observe()
        self.capacity.assert_called_once_with(10)

    def test_brackets_exact_mount_and_resource_limits(self):
        stage = budget()
        self.assertEqual(storage.inspect_direct_log_storage(POLICY, stage), storage.DirectLogStorageFacts(
            POLICY.directory, POLICY.directory_identity, POLICY.host_boot_id, POLICY.mount_namespace_identity,
            POLICY.mount_id, POLICY.capacity_bytes, POLICY.inode_capacity,
        ))
        self.assertEqual(self.directory.call_args.args[:3], (POLICY.directory, POLICY.directory_owner_uid, 1))
        self.assertEqual(self.read.call_args_list, [call(12, 13, 3, 2, stage)] * 2)
        self.assertEqual(self.capacity.call_args_list, [call(10)] * 2)
        self.assertEqual(self.recheck.call_count, 2)
        self.assertEqual(self.ns.call_count, 3)

    def test_positive_free_space_cannot_replace_either_enforced_limit(self):
        for changes in ({"f_blocks": 0}, {"f_files": 0}, {"f_blocks": CAPACITY["f_blocks"] + 1}, {"f_frsize": 1}):
            with self.subTest(changes=changes):
                self.capacity.return_value = SimpleNamespace(**(CAPACITY | {"f_bavail": 999} | changes))
                with self.assertRaisesRegex(storage.DirectLogStorageError, "enrolled byte and inode"):
                    storage._require_allocation_limits(10, POLICY)

    def test_refuses_limit_change_after_first_sample(self):
        extended = CAPACITY | {"f_blocks": CAPACITY["f_blocks"] * 2}
        self.capacity.side_effect = [SimpleNamespace(**CAPACITY), SimpleNamespace(**extended)]
        with self.assertRaisesRegex(storage.DirectLogStorageError, "enrolled byte and inode"):
            storage.inspect_direct_log_storage(POLICY, budget())
        self.assertEqual(self.capacity.call_count, 2)

    def test_refuses_changed_boot(self):
        self.boot.return_value = "bbbbbbbb-0000-4000-8000-000000000001"
        with self.assertRaisesRegex(storage.DirectLogStorageError, "differs from storage enrollment"):
            storage.inspect_direct_log_storage(POLICY, budget())

    def test_refuses_wrong_descriptor_mount_before_extent_probe(self):
        self.mount.side_effect = lambda _, fd, _ino: 32 if fd == 10 else 3
        with self.assertRaisesRegex(storage.DirectLogStorageError, "enrolled mount or inode"):
            storage.inspect_direct_log_storage(POLICY, budget())
        self.capacity.assert_not_called()

    def test_refuses_wrong_directory_inode_before_reading_mount_table(self):
        self.metadata[10].st_ino = 501
        with self.assertRaisesRegex(storage.DirectLogStorageError, "enrolled mount or inode"):
            storage.inspect_direct_log_storage(POLICY, budget())
        self.read.assert_not_called()

    def test_refuses_wrong_proc_thread_before_namespace_pin(self):
        self.thread.return_value = "201/task/205"
        with self.assertRaisesRegex(storage.DirectLogStorageError, "does not identify the calling thread"):
            storage.inspect_direct_log_storage(POLICY, budget())
        self.ns.assert_not_called()

    def test_cancellation_or_deadline_before_io_propagates(self):
        cancelled = Event()
        cancelled.set()
        with self.assertRaises(RunCancelled):
            storage.inspect_direct_log_storage(POLICY, Budget("00000001", monotonic() + 30, cancelled))
        with self.assertRaises(TimeoutError):
            storage.inspect_direct_log_storage(POLICY, Budget("00000001", monotonic() - 1))
        with self.assertRaisesRegex(storage.DirectLogStorageError, "finite stage deadline"):
            storage.inspect_direct_log_storage(POLICY, Budget("00000001", float("inf")))
        self.native.assert_not_called()


if __name__ == "__main__":
    unittest.main()
