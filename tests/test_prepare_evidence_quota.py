# SPDX-License-Identifier: GPL-3.0-or-later

import io
import stat
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict
from pathlib import Path
from time import monotonic
from types import SimpleNamespace
from unittest.mock import patch

from chameleon import direct_log_storage as storage
from chameleon.console_capture import LogIdentity
from chameleon.evidence_manifest import canonical_json
from tools import prepare_evidence_quota as prepare, qualify_evidence_quota as qualify


POLICY = storage.DirectLogStoragePolicy(
    directory="/operator/volume", directory_owner_uid=1001, directory_identity=LogIdentity(23, 91),
    host_boot_id="12345678-1234-4234-8234-123456789abc", mount_namespace_identity=LogIdentity(4, 87),
    mount_id=29, capacity_bytes=4194304, inode_capacity=256,
)


class PrepareEvidenceQuotaTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(prepare.sys, "platform", "linux"))
        self.uid = self.enterContext(patch.object(prepare.os, "geteuid", create=True, return_value=1001))
        self.observe = self.enterContext(patch.object(storage, "_observe_storage", return_value=POLICY))
        self.info = SimpleNamespace(st_dev=23, st_ino=91, st_uid=1001, st_mode=stat.S_IFDIR | 0o700)
        chain = [SimpleNamespace(initial=self.info, fd=25)]
        self.enterContext(patch.object(prepare, "_linux_flags", return_value=(7, 4)))
        self.enterContext(patch.object(prepare, "_directory_chain", return_value=chain))
        self.names = self.enterContext(patch.object(prepare, "_names", return_value=()))
        self.check = self.enterContext(patch.object(prepare, "_check_chain"))

    def invoke(self, **overrides):
        arguments = {
            "directory": POLICY.directory, "capacity-bytes": POLICY.capacity_bytes, "inode-capacity": POLICY.inode_capacity,
        } | overrides
        argv = [part for key, value in arguments.items() for part in ("--" + key, str(value))]
        with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
            code = prepare.main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def refused(self, **overrides):
        code, stdout, stderr = self.invoke(**overrides)
        self.assertEqual((code, stdout), (1, ""))
        self.assertTrue(stderr.strip())
        self.assertNotIn(POLICY.directory, stderr)

    def test_emits_exact_policy_accepted_by_the_qualification_reader(self):
        start = monotonic()
        code, stdout, stderr = self.invoke()
        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(stdout.encode(), canonical_json({"schema_version": 1, "mount": asdict(POLICY)}) + b"\n")
        with patch.object(qualify, "_read_operator_file", return_value=stdout.encode()):
            self.assertEqual(qualify._load_mount_policy(Path("policy.json")), POLICY)
        directory, uid, capacity, inodes, budget = self.observe.call_args.args
        self.assertEqual((directory, uid, capacity, inodes), (POLICY.directory, 1001, 4194304, 256))
        self.assertGreater(budget.deadline, start)
        self.assertLessEqual(budget.deadline, monotonic() + 15)
        self.names.assert_called_once_with(25, 7)
        self.check.assert_called_once()

    def test_rejects_invalid_inputs_before_inspecting_storage(self):
        for overrides in (
            {"directory": "relative"}, {"directory": "/operator/../volume"}, {"directory": "/operator//volume"},
            {"capacity-bytes": 0}, {"capacity-bytes": 16 * 1024 * 1024 + 1}, {"inode-capacity": 0},
            {"inode-capacity": 2**63},
        ):
            with self.subTest(overrides=overrides):
                self.refused(**overrides)
        with patch.object(prepare.sys, "platform", "win32"):
            self.refused()
        self.uid.return_value = 0
        self.refused()
        self.observe.assert_not_called()

    def test_unavailable_expired_or_unverified_mount_emits_no_policy(self):
        for error in (TimeoutError(), PermissionError(POLICY.directory), storage.DirectLogStorageError("cap mismatch")):
            with self.subTest(error=type(error)):
                self.observe.side_effect = error
                self.refused()
        self.names.assert_not_called()

    def test_requires_private_unchanged_empty_mount_after_observation(self):
        for field, value in (("st_uid", 1002), ("st_mode", stat.S_IFDIR | 0o750), ("st_ino", 92)):
            with self.subTest(field=field), patch.object(self.info, field, value):
                self.refused()
        self.names.assert_not_called()
        self.names.return_value = ("retained",)
        self.refused()
        self.names.return_value = ()
        self.check.side_effect = prepare.PreflightError("path changed")
        self.refused()
