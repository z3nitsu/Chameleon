# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon import boot_artifacts, evidence_storage
from chameleon.config import ConfigurationError
from chameleon.console_capture import LogIdentity
from chameleon.evidence_storage import EvidenceStorageBinding, EvidenceStoragePolicy


DEPLOYMENT = "a" * 64
EVIDENCE_PATH = "/owned/independent-evidence"
EVIDENCE_DEVICE, STATE_DEVICE, OWNER = 81, 82, 1000
BLOCKS, BLOCK_BYTES, INODES = 64, 4096, 80


class PolicyTests(unittest.TestCase):
    def test_claim_name_preserves_the_original_registration_format_offline(self):
        policy = EvidenceStoragePolicy(EVIDENCE_PATH, LogIdentity(EVIDENCE_DEVICE, 4), BLOCKS * BLOCK_BYTES, INODES)
        state = Path("control").absolute()
        identity = LogIdentity(STATE_DEVICE, 6)
        expected = json.dumps({
            "schema_version": 1, "deployment_sha256": DEPLOYMENT, "state_root": state.as_posix(),
            "state_identity": asdict(identity), "evidence_storage": asdict(policy),
        }, sort_keys=True, separators=(",", ":")).encode("ascii")
        self.assertEqual(policy.claim_name(
            state_root=state, state_identity=identity, deployment_sha256=DEPLOYMENT,
        ), sha256(expected).hexdigest())

    def test_mapping_has_closed_shape_and_exact_types(self):
        policy = EvidenceStoragePolicy(EVIDENCE_PATH, LogIdentity(EVIDENCE_DEVICE, 4), BLOCKS * BLOCK_BYTES, INODES)
        self.assertEqual(EvidenceStoragePolicy.from_mapping(asdict(policy)), policy)
        for value in (
            asdict(policy) | {"rogue": 1}, asdict(policy) | {"directory": "../evidence"},
            asdict(policy) | {"directory": "/owned/../evidence"}, asdict(policy) | {"capacity_bytes": True},
            asdict(policy) | {"inode_capacity": 0}, asdict(policy) | {"directory_identity": {"device": 0, "inode": 4}},
            asdict(policy) | {"directory_identity": {"device": EVIDENCE_DEVICE, "inode": 4, "extra": 9}},
        ):
            with self.subTest(value=value), self.assertRaises(ConfigurationError):
                EvidenceStoragePolicy.from_mapping(value)


class EvidenceStorageTests(unittest.TestCase):
    """Use real private marker files with a scripted pair of Linux filesystem identities."""

    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state, self.evidence = self.base / "control", self.base / "evidence"
        for directory in (self.state, self.evidence):
            directory.mkdir(mode=0o700)
        self.claim = self.evidence / ".chameleon-evidence"
        self.policy = EvidenceStoragePolicy(EVIDENCE_PATH, self.identity(self.evidence), BLOCKS * BLOCK_BYTES, INODES)
        self.handles: dict[int, Path] = {}
        self.paths = {self.state.as_posix(): self.state, EVIDENCE_PATH: self.evidence}
        self.weak_modes = {}
        self.next_fd = 10
        self.sync = Mock()
        self.mkdir = Mock(side_effect=self.create_directory)
        self.lock = Mock()
        self.volume = SimpleNamespace(f_flag=0, f_frsize=BLOCK_BYTES, f_blocks=BLOCKS, f_files=INODES, f_bavail=0, f_ffree=0)
        metadata = SimpleNamespace(
            fstat=lambda fd: self.info(self.handles[fd]), stat=self.stat, open=self.open, close=self.handles.pop,
            geteuid=lambda: OWNER, scandir=lambda fd: os.scandir(self.handles[fd]), fstatvfs=lambda fd: self.volume,
            mkdir=self.mkdir, fsync=self.sync, ST_RDONLY=1,
        )
        self.enterContext(patch.object(evidence_storage, "os", metadata))
        self.enterContext(patch.object(boot_artifacts, "os", metadata))
        self.enterContext(patch.object(evidence_storage, "_linux_flags", return_value=(1, 2)))
        self.enterContext(patch.object(evidence_storage, "_lock_root", self.lock))
        self.enterContext(patch.object(evidence_storage, "_directory_chain", side_effect=self.directory_chain))
        self.enterContext(patch.object(evidence_storage, "_canonical_path", return_value=True))
        self.enterContext(patch.object(EvidenceStorageBinding, "root", property(lambda _: self.evidence)))
        self.binding = EvidenceStorageBinding(self.policy, self.state, self.identity(self.state), DEPLOYMENT)

    def identity(self, path):
        device = EVIDENCE_DEVICE if path.is_relative_to(self.evidence) else STATE_DEVICE
        return LogIdentity(device, path.lstat().st_ino)

    def info(self, path):
        observed = path.lstat()
        identity = self.identity(path)
        kind = stat.S_IFMT(observed.st_mode)
        return SimpleNamespace(
            st_mode=kind | self.weak_modes.get(path, 0o700), st_dev=identity.device, st_ino=identity.inode,
            st_uid=OWNER, st_gid=OWNER, st_nlink=observed.st_nlink, st_size=observed.st_size,
            st_ctime_ns=observed.st_ctime_ns, st_mtime_ns=observed.st_mtime_ns,
        )

    def path(self, name, fd):
        return self.paths[name] if fd is None else self.handles[fd] / name

    def stat(self, name, *, dir_fd=None, follow_symlinks=False):
        self.assertFalse(follow_symlinks)
        return self.info(self.path(name, dir_fd))

    def open(self, name, _flags, *, dir_fd=None):
        path = self.path(name, dir_fd)
        if not path.is_dir():
            raise NotADirectoryError(path)
        fd = self.next_fd
        self.next_fd += 1
        self.handles[fd] = path
        return fd

    def create_directory(self, name, *, mode, dir_fd):
        self.path(name, dir_fd).mkdir(mode=mode)

    def directory_chain(self, name, _owner, flags, stack):
        descriptor = self.open(name, flags)
        stack.callback(self.handles.pop, descriptor)
        return [boot_artifacts._Directory(name, None, descriptor, self.stat(name), True)]

    def test_observe_and_read_only_reopen_accept_zero_available_space(self):
        self.binding.observe()
        self.mkdir.assert_not_called()
        with self.assertRaisesRegex(ConfigurationError, "no enrolled claim"):
            self.binding.bind(allow_new=False)
        self.binding.bind(allow_new=True)
        expected, = self.claim.iterdir()
        self.assertEqual(expected.name, self.binding._claim_name)
        self.assertTrue(expected.is_dir())
        self.assertEqual(list(expected.iterdir()), [])
        self.assertEqual(self.sync.call_count, 3)
        self.mkdir.reset_mock()
        self.sync.reset_mock()
        self.binding.bind(allow_new=False)
        self.binding.verify()
        self.mkdir.assert_not_called()
        self.sync.assert_not_called()
        self.assertEqual(self.handles, {})

    def test_initializing_can_retry_empty_claim_and_keeps_exact_existing_claim(self):
        self.claim.mkdir()
        self.binding.bind(allow_new=True)
        self.mkdir.assert_called_once()
        self.mkdir.reset_mock()
        self.binding.bind(allow_new=True)
        self.binding.verify(require_empty=True)
        self.mkdir.assert_not_called()
        data = self.evidence / "retained-artifact"
        data.write_bytes(b"kept")
        for check in (lambda: self.binding.bind(allow_new=True), lambda: self.binding.verify(require_empty=True)):
            with self.assertRaisesRegex(ConfigurationError, "already contains data"):
                check()
        self.binding.verify()
        self.assertEqual(data.read_bytes(), b"kept")

    def test_an_unclaimed_nonempty_root_and_foreign_claim_are_refused(self):
        alien = self.evidence / "unclaimed-file"
        alien.write_bytes(b"outside enrollment")
        with self.assertRaisesRegex(ConfigurationError, "empty preprovisioned root"):
            self.binding.bind(allow_new=True)
        self.assertEqual(alien.read_bytes(), b"outside enrollment")
        self.assertFalse(self.claim.exists())
        alien.unlink()
        self.binding.bind(allow_new=True)
        other = replace(self.binding, deployment_sha256="b" * 64)
        with self.assertRaisesRegex(ConfigurationError, "claim differs"):
            other.bind(allow_new=True)
        self.binding.verify(require_empty=True)

    def test_marker_contents_and_non_private_claim_are_refused(self):
        self.binding.bind(allow_new=True)
        marker, = self.claim.iterdir()
        self.weak_modes[self.claim] = 0o755
        with self.assertRaisesRegex(ConfigurationError, "operator-owned 0700"):
            self.binding.verify()
        self.weak_modes.clear()
        unexpected = marker / "keep"
        unexpected.write_bytes(b"do not erase")
        with self.assertRaisesRegex(ConfigurationError, "unexpected files"):
            self.binding.verify()
        self.assertEqual(unexpected.read_bytes(), b"do not erase")

    def test_observation_rejects_bad_storage_totals_or_read_only_mount(self):
        for changes in ({"f_flag": 1}, {"f_frsize": 0}, {"f_blocks": 0}, {"f_blocks": BLOCKS + 1},
                        {"f_files": 0}, {"f_files": INODES + 1}):
            with self.subTest(changes=changes), patch.object(self, "volume", SimpleNamespace(**(vars(self.volume) | changes))):
                with self.assertRaisesRegex(ConfigurationError, "writable with bounded total"):
                    self.binding.observe()
        self.mkdir.assert_not_called()

    def test_rejects_overlapping_paths_and_devices_before_observation(self):
        with self.assertRaisesRegex(ConfigurationError, "share a state, VM disk or log device"):
            replace(self.binding, excluded_devices=frozenset({EVIDENCE_DEVICE}))
        with self.assertRaisesRegex(ConfigurationError, "share a state, VM disk or log device"):
            replace(self.binding, state_identity=self.identity(self.evidence))
        for path in (self.base, self.evidence / "nested"):
            with self.subTest(path=path), self.assertRaisesRegex(ConfigurationError, "paths must be disjoint"):
                replace(self.binding, state_root=path)

    def test_replaced_state_and_evidence_directories_are_refused(self):
        for path in (self.state, self.evidence):
            with self.subTest(path=path):
                archived = path.with_suffix(".original")
                path.rename(archived)
                path.mkdir()
                with self.assertRaisesRegex(ConfigurationError, "original operator-owned 0700"):
                    self.binding.observe()
                path.rmdir()
                archived.rename(path)
        self.mkdir.assert_not_called()

    def test_sync_failure_leaves_the_claim_retryable(self):
        self.sync.side_effect = OSError("scripted loss of durability acknowledgement")
        with self.assertRaises(ConfigurationError) as caught:
            self.binding.bind(allow_new=True)
        self.assertIsInstance(caught.exception.__cause__, OSError)
        self.assertEqual(len(tuple(self.claim.iterdir())), 1)
        self.mkdir.reset_mock()
        self.sync.side_effect = None
        self.binding.bind(allow_new=True)
        self.mkdir.assert_not_called()
        self.binding.verify(require_empty=True)
