# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
import errno
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon.boot_artifacts import _Directory
from chameleon.console_capture import LogIdentity
from chameleon.direct_log_storage import DirectLogStoragePolicy
from tools import evidence_quota_volume as volume


UID = 1000
CAPACITY = 2 * len(volume._BLOCK)
MOUNT = Path("/owned/evidence-volume")
STATE = Path("/owned/control-state")
NAME = "quota-qualification-" + "a" * 32
POLICY = DirectLogStoragePolicy(
    directory=MOUNT.as_posix(), directory_owner_uid=UID, directory_identity=LogIdentity(17, 4),
    host_boot_id="12345678-1234-4234-8234-123456789abc", mount_namespace_identity=LogIdentity(2, 10),
    mount_id=29, capacity_bytes=CAPACITY, inode_capacity=100,
)


def info(device, inode, *, mode=stat.S_IFDIR | 0o700, size=0, links=2):
    return SimpleNamespace(
        st_dev=device, st_ino=inode, st_mode=mode, st_uid=UID, st_gid=UID,
        st_size=size, st_nlink=links, st_mtime_ns=5, st_ctime_ns=6,
    )


class FillTests(unittest.TestCase):
    def test_short_writes_observe_actual_enospc_inside_enrolled_extent(self):
        initial = len(volume._BLOCK)
        calls = SimpleNamespace(write=Mock(side_effect=(initial, 4096, OSError(errno.ENOSPC, "full"))), fsync=Mock())
        with patch.object(volume, "os", calls), patch.object(volume, "_free_blocks", return_value=0):
            got = volume._fill(11, POLICY, volume._budget())
        self.assertEqual(got, volume.QuotaExhaustion(errno.ENOSPC, initial + 4096, CAPACITY))
        self.assertEqual([len(call.args[1]) for call in calls.write.call_args_list], [initial, initial, initial - 4096])
        self.assertEqual({call.args[0] for call in calls.write.call_args_list}, {11})
        calls.fsync.assert_called_once_with(11)

    def test_successful_fill_never_attempts_a_byte_beyond_the_hard_bound(self):
        calls = SimpleNamespace(write=Mock(side_effect=lambda _fd, data: len(data)), fsync=Mock())
        with patch.object(volume, "os", calls), self.assertRaisesRegex(volume.QualificationVolumeError, "did not observe ENOSPC"):
            volume._fill(11, POLICY, volume._budget())
        self.assertEqual(sum(len(call.args[1]) for call in calls.write.call_args_list), CAPACITY)
        calls.fsync.assert_not_called()

    def test_refuses_false_enospc_and_unrelated_io_failure(self):
        for code, available in ((errno.EIO, 0), (errno.ENOSPC, 4096)):
            calls = SimpleNamespace(write=Mock(side_effect=(4096, OSError(code, "scripted"))), fsync=Mock())
            with (
                self.subTest(code=code), patch.object(volume, "os", calls),
                patch.object(volume, "_free_blocks", return_value=available),
                self.assertRaisesRegex(volume.QualificationVolumeError, "did not establish exhaustion"),
            ):
                volume._fill(11, POLICY, volume._budget())
            calls.fsync.assert_not_called()


class HeldVolumeTests(unittest.TestCase):
    def setUp(self):
        self.check = Mock()
        self.work = volume._QualificationVolume(MOUNT / NAME, LogIdentity(17, 8), 8, POLICY, self.check)
        self.bytes_written = CAPACITY - 4096
        self.initial = info(17, 9, mode=stat.S_IFREG | 0o600, links=0)
        self.calls = SimpleNamespace(
            O_TMPFILE=1, O_WRONLY=2, O_CLOEXEC=4, open=Mock(return_value=9), close=Mock(),
            fstat=Mock(side_effect=(self.initial, SimpleNamespace(st_size=self.bytes_written))),
        )
        self.enterContext(patch.object(volume, "os", self.calls))
        self.free = self.enterContext(patch.object(volume, "_free_blocks", side_effect=(self.bytes_written, 0)))
        receipt = volume.QuotaExhaustion(errno.ENOSPC, self.bytes_written, CAPACITY)
        self.enterContext(patch.object(volume, "_fill", return_value=receipt))

    def test_unlinked_filler_closes_when_caller_fails_and_live_verification_is_available(self):
        with self.assertRaisesRegex(RuntimeError, "injected worker error"):
            with self.work.exhausted() as receipt:
                self.assertEqual(receipt.errno, errno.ENOSPC)
                self.calls.close.assert_not_called()
                self.work.verify()
                with self.assertRaisesRegex(volume.QualificationVolumeError, "already holds a filler"):
                    with self.work.exhausted():
                        self.fail("opened a second filler")
                raise RuntimeError("injected worker error")
        self.calls.open.assert_called_once_with(".", 7, 0o600, dir_fd=8)
        self.calls.close.assert_called_once_with(9)
        self.assertIsNone(self.work._filler)
        self.assertEqual(self.check.call_count, 3)

    def test_no_filler_on_empty_volume_or_when_name_is_linked(self):
        self.free.side_effect = (CAPACITY,)
        with self.assertRaisesRegex(volume.QualificationVolumeError, "retained control bundle"):
            with self.work.exhausted():
                self.fail("empty volume accepted")
        self.calls.open.assert_not_called()
        self.free.side_effect = (self.bytes_written,)
        self.initial.st_nlink = 1
        with self.assertRaisesRegex(volume.QualificationVolumeError, "private, unnamed file"):
            with self.work.exhausted():
                self.fail("linked filler accepted")
        self.calls.close.assert_called_once_with(9)

    def test_normal_exit_rechecks_block_exhaustion_before_releasing(self):
        final = SimpleNamespace(st_size=self.bytes_written)
        self.calls.fstat.side_effect = (self.initial, final, final)
        self.free.side_effect = (self.bytes_written, 0, 4096)
        with self.assertRaisesRegex(volume.QualificationVolumeError, "did not hold"):
            with self.work.exhausted():
                self.calls.close.assert_not_called()
        self.calls.close.assert_called_once_with(9)
        self.assertEqual(self.check.call_count, 3)
        self.assertGreaterEqual(self.free.call_args_list[0].kwargs["required_inodes"], 5)


class WorkspaceScopeTests(unittest.TestCase):
    def setUp(self):
        self.state = _Directory(STATE.as_posix(), None, 2, info(18, 3), True)
        self.mount = _Directory(MOUNT.as_posix(), None, 3, info(17, 4), True)
        self.work_info = info(17, 6)
        self.observe = self.enterContext(patch.object(volume, "inspect_direct_log_storage"))
        self.calls = SimpleNamespace(
            O_TMPFILE=1, geteuid=Mock(return_value=UID), mkdir=Mock(), fsync=Mock(),
            open=Mock(return_value=6), close=Mock(), rmdir=Mock(), fstat=Mock(return_value=self.work_info),
        )
        self.names = Mock(side_effect=((), (NAME,), ()))
        fcntl = SimpleNamespace(flock=Mock(), LOCK_EX=2, LOCK_NB=4)
        self.enterContext(patch.dict(sys.modules, {"fcntl": fcntl}))
        self.enterContext(patch.object(volume, "os", self.calls))
        self.enterContext(patch.object(volume, "_linux_flags", return_value=(1, 2)))
        self.enterContext(patch.object(volume, "_directory_chain", side_effect=lambda name, *_: [
            self.state if name == self.state.name else self.mount,
        ]))
        self.enterContext(patch.object(volume, "_entry_stat", return_value=self.work_info))
        self.enterContext(patch.object(volume, "_refresh_leaf"))
        self.enterContext(patch.object(volume, "_names", self.names))
        self.enterContext(patch.object(volume, "uuid4", return_value=SimpleNamespace(hex="a" * 32)))

    def test_creates_only_one_private_workspace_and_removes_it_if_empty(self):
        with volume.qualification_volume(POLICY, STATE) as work:
            self.assertEqual(work.directory, MOUNT / NAME)
            self.assertEqual(work.directory_identity, LogIdentity(17, 6))
            work.verify()
        self.calls.mkdir.assert_called_once_with(NAME, mode=0o700, dir_fd=3)
        self.calls.rmdir.assert_called_once_with(NAME, dir_fd=3)
        self.assertEqual(self.observe.call_count, 2)
        with self.assertRaisesRegex(volume.QualificationVolumeError, "workspace is closed"):
            work.verify()

    def test_scope_refusals_precede_any_workspace_creation(self):
        for policy, path in ((POLICY, MOUNT / "state"), (replace(POLICY, capacity_bytes=2**30), STATE)):
            with self.subTest(policy=policy, path=path), self.assertRaises(volume.QualificationVolumeError):
                with volume.qualification_volume(policy, path):
                    self.fail("unsafe volume entered")
        self.calls.geteuid.return_value = 0
        with self.assertRaisesRegex(volume.QualificationVolumeError, "nonroot operator"):
            with volume.qualification_volume(POLICY, STATE):
                self.fail("root operator accepted")
        self.calls.geteuid.return_value = UID
        self.names.side_effect = (("foreign-data",),)
        with self.assertRaisesRegex(volume.QualificationVolumeError, "empty dedicated mount"):
            with volume.qualification_volume(POLICY, STATE):
                self.fail("populated mount accepted")
        self.calls.mkdir.assert_not_called()

    def test_retains_caller_evidence_in_the_owned_workspace(self):
        self.names.side_effect = ((), ("sealed-control-bundle",))
        with volume.qualification_volume(POLICY, STATE):
            pass
        self.calls.rmdir.assert_not_called()
