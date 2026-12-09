# SPDX-License-Identifier: GPL-3.0-or-later

import errno
import io
import json
import os
import unittest
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from chameleon import evidence, managed_evidence
from chameleon.config import ConfigurationError
from chameleon.console_capture import LogIdentity
from chameleon.evidence import EvidenceBundle
from tools import evidence_quota_scenario as scenario, qualify_evidence_quota as quota
from tools.evidence_quota_volume import QuotaExhaustion


_SCOPE = "scripted-controller-kernel-evidence-quota"
_CAPACITY = 2 * 1024 * 1024
_INODES = 512
_FILLER_BYTES = 4096
_POLICY_DIRECTORY = "/operator-owned/reviewed-quota-volume"


class _ScriptedVolume:
    def __init__(self, directory):
        self.directory = directory
        info = directory.lstat()
        self.directory_identity = LogIdentity(info.st_dev, info.st_ino)
        self.failure_errno = errno.ENOSPC
        self.reported_bytes = _FILLER_BYTES
        self.attempts = []
        self.checks = []
        self.pressure_active = False

    def verify(self):
        current = self.directory.lstat()
        if LogIdentity(current.st_dev, current.st_ino) != self.directory_identity:
            raise AssertionError("The test evidence directory changed")
        self.checks.append(self.pressure_active)

    @contextmanager
    def exhausted(self):
        previous_write = evidence._write_new
        publication = self.directory / ".blackout-smoke" / managed_evidence.PUBLICATION_DIRECTORY

        def write_new(path, data):
            if path.name != "manifest.pending" or path.parent.parent != publication:
                return previous_write(path, data)
            with path.open("xb") as stream:
                stream.write(data[:32])
            self.attempts.append(path)
            raise OSError(self.failure_errno, "scripted private candidate write")

        self.pressure_active = True
        try:
            with patch.object(evidence, "_write_new", side_effect=write_new):
                yield QuotaExhaustion(errno=errno.ENOSPC, bytes_written=self.reported_bytes, capacity_bytes=_CAPACITY)
        finally:
            self.pressure_active = False


class QualifyEvidenceQuotaTests(unittest.TestCase):
    def setUp(self):
        windows_base = Path(__file__).resolve().parents[1] if os.name == "nt" else None
        self.root = Path(self.enterContext(TemporaryDirectory(prefix=".quota-test-", dir=windows_base))).resolve()
        self.state = self.root / "private-state"
        self.state.mkdir(mode=0o700)
        self.evidence = self.root / "private-evidence"
        self.evidence.mkdir(mode=0o700)
        self.mount_policy = self.root / "private-policy.json"
        self.document = {"schema_version": 1, "mount": {
            "directory": _POLICY_DIRECTORY,
            "directory_owner_uid": 1000,
            "directory_identity": {"device": 25, "inode": 91},
            "host_boot_id": "12345678-1234-4234-8234-123456789abc",
            "mount_namespace_identity": {"device": 4, "inode": 87},
            "mount_id": 29,
            "capacity_bytes": _CAPACITY,
            "inode_capacity": _INODES,
        }}
        self.volume = _ScriptedVolume(self.evidence)

    def invoke(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = quota.main(["--mount-policy", str(self.mount_policy), "--state", str(self.state)])
        self.assertEqual(stderr.getvalue(), "")
        for private_path in (str(self.root), self.root.as_posix(), _POLICY_DIRECTORY):
            self.assertNotIn(json.dumps(private_path)[1:-1], stdout.getvalue())
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["scope"], _SCOPE)
        return code, result

    def install_scripted_volume(self):
        policy_type = quota.EvidenceStoragePolicy
        captured = []

        @contextmanager
        def qualification_volume(policy, state):
            self.assertEqual(state, self.state)
            self.assertEqual((policy.directory, policy.capacity_bytes, policy.inode_capacity),
                             (_POLICY_DIRECTORY, _CAPACITY, _INODES))
            yield self.volume

        def evidence_policy(**fields):
            self.assertEqual(fields["directory"], self.evidence.as_posix())
            self.assertEqual(fields["directory_identity"], self.volume.directory_identity)
            if os.name == "nt":
                fields["directory"] = _POLICY_DIRECTORY + "/evidence"
            policy = policy_type(**fields)
            captured.append(policy)
            return policy

        def binding(policy, state, identity, deployment):
            self.assertEqual(captured, [policy])
            self.assertEqual(state, self.state)
            self.assertEqual(identity, scenario._private_directory(self.state))
            substitute = Mock(root=self.evidence)
            substitute.verify.side_effect = lambda: self.assertEqual(
                scenario._private_directory(self.evidence), policy.directory_identity,
            )
            return substitute

        self.enterContext(patch.object(quota, "qualification_volume", side_effect=qualification_volume))
        self.enterContext(patch.object(quota, "EvidenceStoragePolicy", side_effect=evidence_policy))
        self.enterContext(patch.object(scenario, "EvidenceStorageBinding", side_effect=binding))

    def test_cli_reports_distinct_runs_and_reopens_original_evidence_after_pressure(self):
        self.install_scripted_volume()

        def recovery(state, evidence_root, receipt, policy):
            self.assertFalse(self.volume.pressure_active)
            self.assertEqual((state, evidence_root), (self.state, self.evidence))
            return scenario.recover_publication(state, evidence_root, receipt, policy=policy)

        with (
            patch.object(quota, "_read_operator_file", return_value=json.dumps(self.document).encode()) as reader,
            patch.object(quota, "_recover_in_process", side_effect=recovery) as worker,
        ):
            code, report = self.invoke()
        self.assertEqual((code, report["ok"], report["recovery_process"]), (0, True, "separate"))
        reader.assert_called_once_with(self.mount_policy, limit=quota._MAX_POLICY_BYTES, label="quota qualification mount policy")
        worker.assert_called_once()
        self.assertEqual(self.volume.checks, [False, False])
        self.assertEqual(len(self.volume.attempts), 1)
        self.assertEqual(report["filesystem"], {
            "kind": "tmpfs", "capacity_bytes": _CAPACITY, "inode_capacity": _INODES,
            "filler_bytes": _FILLER_BYTES, "allocation_errno": errno.ENOSPC,
        })
        blocked, recovered = report["interruption"], report["recovery"]
        self.assertNotIn("state_identity", blocked)
        self.assertNotIn("evidence_identity", blocked)
        self.assertEqual((blocked["publication_errno"], recovered["publication_errno"]), (errno.ENOSPC, errno.ENOSPC))
        self.assertEqual(recovered["recovered_run_id"], blocked["pending_run_id"])
        self.assertNotEqual(recovered["recovered_run_id"], blocked["baseline_run_id"])
        self.assertEqual(recovered["baseline_run_id"], blocked["baseline_run_id"])
        self.assertEqual((recovered["cleanup"], recovered["publication_pending"], recovered["vm_calls_during_recovery"]),
                         ("verified", False, 0))
        self.assertEqual(recovered["scenario"], "scripted-blackout")
        for field in ("baseline_manifest_sha256", "baseline_console_sha256", "pending_capture_sha256"):
            self.assertEqual(recovered[field], blocked[field])
        manifest = self.evidence / blocked["baseline_run_id"] / "manifest.json"
        self.assertEqual(sha256(manifest.read_bytes()).hexdigest(), blocked["baseline_manifest_sha256"])
        published_manifest = self.evidence / recovered["recovered_run_id"] / "manifest.json"
        self.assertEqual(sha256(published_manifest.read_bytes()).hexdigest(), recovered["recovered_manifest_sha256"])
        self.assertTrue(EvidenceBundle.open(self.evidence, recovered["recovered_run_id"]).verify())

    def test_malformed_policy_and_unsafe_mount_refuse_before_creating_journals(self):
        bad_inputs = (
            b'{"schema_version":1,"schema_version":1}',
            json.dumps(self.document | {"schema_version": True}).encode(),
            json.dumps(self.document | {"mount": self.document["mount"] | {"runtime_path": "/somewhere"}}).encode(),
        )
        with patch.object(quota, "qualification_volume") as open_volume:
            for entry in bad_inputs:
                with self.subTest(entry=entry), patch.object(quota, "_read_operator_file", return_value=entry):
                    code, report = self.invoke()
                    self.assertEqual((code, report["ok"]), (1, False))
                    self.assertTrue(report["error"])
            open_volume.assert_not_called()
        with (
            patch.object(quota, "_read_operator_file", return_value=json.dumps(self.document).encode()),
            patch.object(quota, "qualification_volume", side_effect=OSError(errno.EACCES, str(self.state))),
            patch.object(quota, "block_publication") as block,
        ):
            code, report = self.invoke()
            self.assertEqual((code, report["ok"]), (1, False))
            block.assert_not_called()
        self.assertEqual(list(self.state.iterdir()), [])
        self.assertEqual(list(self.evidence.iterdir()), [])

    def test_reported_allocation_failure_alone_does_not_qualify_a_failed_publisher(self):
        self.install_scripted_volume()
        self.volume.failure_errno = errno.EIO
        with (
            patch.object(quota, "_read_operator_file", return_value=json.dumps(self.document).encode()),
            patch.object(quota, "_recover_in_process") as recover,
        ):
            code, report = self.invoke()
        self.assertEqual((code, report["ok"]), (1, False))
        self.assertEqual(len(self.volume.attempts), 1)
        self.assertNotIn("filesystem", report)
        self.assertNotIn("recovery", report)
        recover.assert_not_called()

    def test_out_of_bound_filler_report_cannot_enter_managed_publication(self):
        self.install_scripted_volume()
        self.volume.reported_bytes = _CAPACITY + 1
        with (
            patch.object(quota, "_read_operator_file", return_value=json.dumps(self.document).encode()),
            patch.object(quota, "_recover_in_process") as recover,
        ):
            code, report = self.invoke()
        self.assertEqual((code, report["ok"]), (1, False))
        self.assertEqual(self.volume.attempts, [])
        self.assertNotIn("filesystem", report)
        recover.assert_not_called()

    def test_actual_worker_reopens_same_run_and_refuses_a_tampered_receipt(self):
        receipt = scenario.block_publication(self.state, self.evidence, exhaust=self.volume.exhausted)
        self.assertFalse((self.evidence / receipt.pending_run_id).exists())
        altered = replace(receipt, pending_capture_sha256="0" * 64)
        with self.assertRaises(quota.QualificationError):
            quota._recover_in_process(self.state, self.evidence, altered, None)
        self.assertFalse((self.evidence / receipt.pending_run_id).exists())

        recovery = quota._recover_in_process(self.state, self.evidence, receipt, None)
        self.assertEqual(recovery["recovered_run_id"], receipt.pending_run_id)
        self.assertEqual(recovery["pending_capture_sha256"], receipt.pending_capture_sha256)
        self.assertEqual((recovery["publication_pending"], recovery["vm_calls_during_recovery"]), (False, 0))
        self.assertTrue(EvidenceBundle.open(self.evidence, receipt.pending_run_id).verify())


if __name__ == "__main__":
    unittest.main()
