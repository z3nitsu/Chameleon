# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import contextmanager
from dataclasses import replace
import errno
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon.boot_artifacts import BootArtifactError, _Directory
from chameleon.console_capture import LogIdentity
from chameleon.direct_log_storage import DirectLogStoragePolicy
from chameleon.evidence_storage import EvidenceStoragePolicy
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
EVIDENCE = EvidenceStoragePolicy((MOUNT / "evidence").as_posix(), LogIdentity(17, 6), CAPACITY, POLICY.inode_capacity)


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
        self.space_info = SimpleNamespace(
            f_flag=0, f_bsize=4096, f_frsize=4096, f_blocks=CAPACITY // 4096, f_bavail=3,
            f_files=POLICY.inode_capacity, f_favail=20,
        )
        self.calls = SimpleNamespace(
            ST_RDONLY=1, fstatvfs=Mock(return_value=self.space_info),
            O_TMPFILE=1, O_WRONLY=2, O_CLOEXEC=4, open=Mock(return_value=9), close=Mock(),
            fstat=Mock(side_effect=(self.initial, SimpleNamespace(st_size=self.bytes_written))),
        )
        self.enterContext(patch.object(volume, "os", self.calls))
        self.free = self.enterContext(patch.object(volume, "_free_blocks", side_effect=(self.bytes_written, 0)))
        receipt = volume.QuotaExhaustion(errno.ENOSPC, self.bytes_written, CAPACITY)
        self.enterContext(patch.object(volume, "_fill", return_value=receipt))

    def test_staging_budget_rounds_files_independently_and_leaves_room_for_pressure(self):
        self.space_info.f_bavail = 2
        with self.assertRaisesRegex(volume.QualificationVolumeError, "staging"):
            self.work.require_staging_space((10, 1), inodes=20)
        self.space_info.f_bavail = 3
        sample = self.work.require_staging_space((10, 1), inodes=20)
        self.assertEqual(sample, volume.QuotaSpace(4096, 12288, 20))
        self.assertEqual(self.calls.fstatvfs.call_count, 2)
        self.space_info.f_favail = 19
        with self.assertRaises(volume.QualificationVolumeError):
            self.work.require_staging_space((10, 1), inodes=20)
        self.calls.open.assert_not_called()

    def test_space_rejects_invalid_facts_and_changed_enrollment(self):
        for field, value in (
            ("f_flag", self.calls.ST_RDONLY), ("f_frsize", 0), ("f_bsize", 8192),
            ("f_blocks", self.space_info.f_blocks + 1), ("f_files", POLICY.inode_capacity - 1),
            ("f_bavail", -1), ("f_bavail", self.space_info.f_blocks + 1),
            ("f_favail", -1), ("f_favail", POLICY.inode_capacity + 1),
        ):
            self.calls.fstatvfs.return_value = SimpleNamespace(**(vars(self.space_info) | {field: value}))
            with self.subTest(field=field, value=value), self.assertRaises(volume.QualificationVolumeError):
                self.work.space()

    def test_rechecks_the_volume_after_sampling_the_held_descriptor(self):
        def sample(fd):
            self.assertEqual(fd, 8)
            self.check.assert_called_once()
            return self.space_info

        self.calls.fstatvfs.side_effect = sample
        self.check.side_effect = (None, volume.QualificationVolumeError("mount changed"))
        with self.assertRaisesRegex(volume.QualificationVolumeError, "mount changed"):
            self.work.space()
        self.calls.fstatvfs.assert_called_once_with(8)
        self.calls.open.assert_not_called()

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
        self.entry = self.enterContext(patch.object(volume, "_entry_stat", return_value=self.work_info))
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

    def test_pins_the_enrolled_child_and_never_creates_or_removes_it(self):
        self.names.side_effect = None
        self.names.return_value = ("evidence",)
        with volume.enrolled_qualification_volume(POLICY, STATE, EVIDENCE) as work:
            self.assertEqual(work.directory, MOUNT / "evidence")
            self.assertEqual(work.directory_identity, EVIDENCE.directory_identity)
            work.verify()
        self.calls.open.assert_called_once_with("evidence", 1, dir_fd=3)
        self.calls.close.assert_called_once_with(6)
        self.assertTrue(all(call.args == (3, 1) for call in self.names.call_args_list))
        self.calls.mkdir.assert_not_called()
        self.calls.rmdir.assert_not_called()
        with self.assertRaisesRegex(volume.QualificationVolumeError, "closed"):
            work.verify()

    def test_preflight_requires_the_original_state_and_empty_directories_until_exit(self):
        contents = {2: (), 3: ("evidence",), 6: ()}
        self.names.side_effect = lambda fd, _flags: contents[fd]

        def preflight(identity=LogIdentity(18, 3)):
            return volume.enrolled_qualification_volume(POLICY, STATE, EVIDENCE, fresh_state=identity)

        with self.assertRaisesRegex(volume.QualificationVolumeError, "state directory changed"):
            with preflight(LogIdentity(18, 4)):
                self.fail("accepted a replacement state")
        with patch.object(volume, "_check_chain"):
            with preflight() as work:
                work.verify()
            for fd in (2, 6):
                with self.subTest(fd=fd, stage="entry"), self.assertRaisesRegex(volume.QualificationVolumeError, "empty"):
                    contents[fd] = ("retained",)
                    with preflight():
                        self.fail("pre-existing entry accepted")
                contents[fd] = ()
                with self.subTest(fd=fd, stage="exit"), self.assertRaisesRegex(volume.QualificationVolumeError, "empty"):
                    with preflight():
                        contents[fd] = ("late",)
                contents[fd] = ()
        self.calls.mkdir.assert_not_called()
        self.calls.rmdir.assert_not_called()
        self.calls.fsync.assert_not_called()

    def test_missing_or_mismatched_enrollment_never_selects_a_fresh_workspace(self):
        for evidence in (
            None, replace(EVIDENCE, directory=MOUNT.as_posix()), replace(EVIDENCE, directory="/elsewhere/evidence"),
            replace(EVIDENCE, directory=(MOUNT / "nested" / "evidence").as_posix()),
            replace(EVIDENCE, directory_identity=LogIdentity(18, 6)),
            replace(EVIDENCE, directory_identity=POLICY.directory_identity),
            replace(EVIDENCE, capacity_bytes=CAPACITY + 1), replace(EVIDENCE, inode_capacity=POLICY.inode_capacity - 1),
        ):
            with self.subTest(evidence=evidence), self.assertRaises(volume.QualificationVolumeError):
                with volume.enrolled_qualification_volume(POLICY, STATE, evidence):
                    self.fail("mismatched enrollment accepted")
        self.observe.assert_not_called()
        self.calls.open.assert_not_called()
        self.calls.mkdir.assert_not_called()

    def test_refuses_foreign_mount_contents_and_untrusted_directory_entries(self):
        foreign = info(17, 6)
        foreign.st_uid += 1
        for names, entry in (
            ((), self.work_info), (("other",), self.work_info), (("evidence", "other"), self.work_info),
            (("evidence",), foreign), (("evidence",), info(17, 6, mode=stat.S_IFLNK | 0o700)),
            (("evidence",), info(17, 6, mode=stat.S_IFDIR | 0o750)),
            (("evidence",), info(17, 7)), (("evidence",), info(18, 6)),
        ):
            self.names.side_effect = (names,)
            self.entry.return_value = entry
            with self.subTest(names=names, entry=entry), self.assertRaises(volume.QualificationVolumeError):
                with volume.enrolled_qualification_volume(POLICY, STATE, EVIDENCE):
                    self.fail("untrusted directory accepted")
        self.calls.open.assert_not_called()
        self.calls.mkdir.assert_not_called()
        self.calls.rmdir.assert_not_called()

    def test_detects_a_changed_child_on_open_and_an_extra_mount_entry_on_exit(self):
        self.names.side_effect = (("evidence",),)
        self.calls.fstat.return_value = info(17, 99)
        with self.assertRaisesRegex(volume.QualificationVolumeError, "changed while opening"):
            with volume.enrolled_qualification_volume(POLICY, STATE, EVIDENCE):
                self.fail("changed workspace opened")
        self.calls.close.assert_called_once_with(6)
        self.calls.fstat.return_value = self.work_info
        self.names.side_effect = (("evidence",), ("evidence",), ("other", "evidence"))
        with self.assertRaisesRegex(volume.QualificationVolumeError, "outside"):
            with volume.enrolled_qualification_volume(POLICY, STATE, EVIDENCE):
                pass
        self.calls.rmdir.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "requires anchored Linux reads as a nonroot operator")
class EnrolledDirectoryTests(unittest.TestCase):
    def test_read_available_space_from_a_real_directory_descriptor(self):
        with TemporaryDirectory() as scratch:
            fd = os.open(scratch, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
            try:
                info = os.fstatvfs(fd)
                policy = replace(POLICY, capacity_bytes=info.f_blocks * info.f_frsize, inode_capacity=info.f_files)
                sample = volume._read_space(fd, policy)
            finally:
                os.close(fd)
        self.assertEqual(sample.block_bytes, info.f_frsize)
        self.assertEqual(sample.available_bytes % sample.block_bytes, 0)
        self.assertTrue(0 <= sample.available_bytes <= policy.capacity_bytes)
        self.assertTrue(0 <= sample.available_inodes <= policy.inode_capacity)

    @contextmanager
    def _enrollment(self):
        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            mount, state = root / "volume", root / "state"
            child = mount / "evidence"
            for directory in (mount, state, child):
                directory.mkdir(mode=0o700)
            owner = os.geteuid()
            private = volume._private_directory
            state_id = private(state.stat(), owner)
            policy = replace(
                POLICY, directory=str(mount), directory_owner_uid=owner, directory_identity=private(mount.stat(), owner),
            )
            evidence = replace(EVIDENCE, directory=str(child), directory_identity=private(child.stat(), owner))

            # Simulate only the independent state device and the tmpfs observation.
            def observed_identity(info, uid):
                identity = private(info, uid)
                return replace(identity, device=identity.device + 1) if identity == state_id else identity

            with (
                patch.object(volume, "_private_directory", side_effect=observed_identity),
                patch.object(volume, "inspect_direct_log_storage"),
            ):
                yield policy, state, evidence, observed_identity(state.stat(), owner)

    def test_real_preflight_detects_transient_writers_and_unchanged_directories_remain_empty(self):
        with self._enrollment() as (policy, state, evidence, identity):
            child = Path(evidence.directory)

            def preflight():
                return volume.enrolled_qualification_volume(policy, state, evidence, fresh_state=identity)

            with preflight() as work:
                work.verify()
            for directory in (state, child, child.parent):
                os.utime(directory, ns=(1_000_000_000, 1_000_000_000))
                with self.subTest(directory=directory), self.assertRaisesRegex(BootArtifactError, "path changed"):
                    with preflight():
                        transient = directory / "transient"
                        transient.touch()
                        transient.unlink()
            self.assertEqual(list(child.iterdir()), [])
            self.assertEqual(list(state.iterdir()), [])
            self.assertEqual(list(child.parent.iterdir()), [child])

    def test_real_directory_lock_and_path_replacement_without_allocating_a_filler(self):
        with self._enrollment() as (policy, state, evidence, _identity):
            root, child = state.parent, Path(evidence.directory)
            with volume.enrolled_qualification_volume(policy, state, evidence) as work:
                with self.assertRaises(BlockingIOError):
                    with volume.enrolled_qualification_volume(policy, state, evidence):
                        self.fail("another qualification held the same mount")
                (child / "control").write_bytes(b"preserved")
                work.verify()
                original = child.rename(root / "original")
                child.mkdir(mode=0o700)
                try:
                    with self.assertRaisesRegex(BootArtifactError, "path changed"):
                        work.verify()
                finally:
                    child.rename(root / "replacement")
                    original.rename(child)
            self.assertEqual((child / "control").read_bytes(), b"preserved")
