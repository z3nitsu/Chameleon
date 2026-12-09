# SPDX-License-Identifier: GPL-3.0-or-later
"""Durable lifecycle phase transitions in the existing paired state registry."""

from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon import paired_state, smoke_cli
from chameleon.config import ConfigurationError
import test_paired_state as fixture


class LifecycleBootstrapRegistryTests(unittest.TestCase):
    def setUp(self):
        self.state = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.database = self.state / smoke_cli._PAIR_REGISTRY
        self.database.touch()
        self.pair, self.identity = fixture.PAIR, fixture.IDENTITY
        smoke_cli._bind_registry(self.database, f"paired:{self.pair.sha256}", self.state, self.identity, pair_progress="complete")
        self.account, self.descriptor = 1000, 7
        self.root = SimpleNamespace(
            st_uid=self.account, st_gid=self.account, st_mode=stat.S_IFDIR | 0o700,
            st_dev=self.identity.device, st_ino=self.identity.inode,
        )
        self.sync = Mock()
        self.unsafe = set()
        self.verify_root = self.enterContext(patch.object(paired_state, "_verify_state_root"))
        self.enterContext(patch.object(paired_state, "_private_path", side_effect=lambda path, _: path))
        self.enterContext(patch.object(paired_state.boot_artifacts, "_linux_flags", return_value=(11, 12)))
        self.enterContext(patch.object(paired_state, "os", SimpleNamespace(
            geteuid=lambda: self.account, fstat=self.root_stat, fsync=self.sync,
        )))
        self.enterContext(patch.object(smoke_cli, "_entry_if_present", side_effect=self.entry))

    def root_stat(self, fd):
        self.assertEqual(fd, self.descriptor)
        return self.root

    def entry(self, name, fd):
        self.assertEqual(fd, self.descriptor)
        try:
            info = (self.state / name).lstat()
        except FileNotFoundError:
            return None
        mode = 0o666 if name in self.unsafe else 0o600
        return SimpleNamespace(
            st_uid=self.account, st_gid=self.account, st_mode=stat.S_IFMT(info.st_mode) | mode,
            st_dev=self.identity.device, st_ino=info.st_ino, st_nlink=info.st_nlink,
        )

    def phase(self, phase=None, *, enrollment=None):
        return paired_state.paired_lifecycle_bootstrap(
            self.pair if enrollment is None else enrollment, self.state, self.identity, self.descriptor, phase=phase,
        )

    def write_fixture_sql(self, statement):
        with closing(sqlite3.connect(self.database)) as db, db:
            db.execute(statement)

    def test_unmarked_read_keeps_committed_legacy_registry_bytes(self):
        original = self.database.read_bytes()
        self.assertIsNone(self.phase())
        self.assertEqual(self.database.read_bytes(), original)
        self.assertEqual(self.verify_root.call_count, 2)

    def test_initialization_and_ready_survive_independent_reopens(self):
        self.assertEqual(self.phase("initializing"), "initializing")
        self.assertEqual(self.phase(), "initializing")
        original = self.database.read_bytes()
        self.assertEqual(self.phase("initializing"), "initializing")
        self.assertEqual(self.database.read_bytes(), original)
        self.assertEqual(self.phase("ready"), "ready")
        self.assertEqual(self.phase(), "ready")
        self.assertEqual(self.phase("ready"), "ready")
        self.assertEqual(self.sync.call_count, 6)

    def test_adopted_legacy_state_cannot_regress_to_initializing(self):
        self.assertEqual(self.phase("ready"), "ready")
        original = self.database.read_bytes()
        with self.assertRaisesRegex(ConfigurationError, "cannot return to initialization"):
            self.phase("initializing")
        self.assertEqual(self.database.read_bytes(), original)
        self.assertEqual(self.phase(), "ready")

    def test_refuses_to_recreate_a_missing_registry(self):
        self.database.unlink()
        with self.assertRaisesRegex(ConfigurationError, "existing completed pair registry"):
            self.phase("initializing")
        self.assertFalse(self.database.exists())

    def test_refuses_incomplete_registration_and_wrong_deployment(self):
        other = replace(self.pair, deployment_sha256="f" * 64)
        with self.assertRaisesRegex(ConfigurationError, "different deployment or private state root"):
            self.phase("ready", enrollment=other)
        self.write_fixture_sql("DROP TABLE paired_registration_complete")
        with self.assertRaisesRegex(ConfigurationError, "completed pair registration"):
            self.phase()

    def test_refuses_wrong_root_descriptor_before_touching_registry(self):
        self.root.st_ino += 1
        with patch.object(paired_state.sqlite3, "connect") as connect:
            with self.assertRaisesRegex(ConfigurationError, "original private state directory descriptor"):
                self.phase("ready")
            connect.assert_not_called()

    def test_refuses_unsafe_sqlite_sidecar_before_connecting(self):
        name = f"{smoke_cli._PAIR_REGISTRY}-journal"
        (self.state / name).touch()
        self.unsafe.add(name)
        with patch.object(paired_state.sqlite3, "connect") as connect:
            with self.assertRaisesRegex(ConfigurationError, "unsafe database or sidecar"):
                self.phase("ready")
            connect.assert_not_called()

    def test_missing_phase_row_cannot_be_adopted_as_legacy(self):
        self.phase("initializing")
        self.write_fixture_sql("DELETE FROM paired_lifecycle_bootstrap")
        for requested in (None, "initializing", "ready"):
            with self.subTest(requested=requested), self.assertRaisesRegex(ConfigurationError, "record is invalid"):
                self.phase(requested)

    def test_failed_first_phase_insert_rolls_back_marker_table_creation(self):
        native_connect = sqlite3.connect

        def reject_phase_insert(*args, **kwargs):
            db = native_connect(*args, **kwargs)
            db.set_authorizer(lambda action, table, *_args: (
                sqlite3.SQLITE_DENY if (action, table) == (sqlite3.SQLITE_INSERT, "paired_lifecycle_bootstrap")
                else sqlite3.SQLITE_OK
            ))
            return db

        with patch.object(paired_state.sqlite3, "connect", side_effect=reject_phase_insert):
            with self.assertRaisesRegex(ConfigurationError, "persist the paired lifecycle"):
                self.phase("initializing")
        self.assertIsNone(self.phase())

    def test_successful_commit_with_failed_directory_sync_can_be_retried(self):
        self.sync.side_effect = OSError("injected directory sync failure")
        with self.assertRaisesRegex(ConfigurationError, "persist the paired lifecycle"):
            self.phase("initializing")
        self.sync.side_effect = None
        self.assertEqual(self.phase("initializing"), "initializing")
        self.assertEqual(self.phase(), "initializing")


class NativeLifecycleBootstrapRegistryTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "requires the actual anchored paired state lock")
    def test_native_private_registry_can_be_reopened_after_phase_changes(self):
        scenario = fixture.NativeRegistryTests()
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        pair, state, identity = scenario.pair, scenario.state, scenario.identity
        paired_state.register_paired_state(pair, state, identity)
        for update, expected in ((None, None), ("initializing", "initializing"), ("ready", "ready"), (None, "ready")):
            with smoke_cli._state_bootstrap_lock(state, identity) as fd:
                self.assertEqual(paired_state.paired_lifecycle_bootstrap(pair, state, identity, fd, phase=update), expected)
