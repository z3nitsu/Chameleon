# SPDX-License-Identifier: GPL-3.0-or-later
"""Check receipt input boundaries and private journal reads for a copied Blackout trial."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
from shutil import copytree
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import controller_status, smoke_cli
from chameleon.controller_lease_observation import observe_controller_lease
from chameleon.smoke_cli import _private_path, _read_operator_file
from test_verify_blackout_quota import prepare_trial
from tools import blackout_recovery_journal as journal, verify_blackout_quota as command
from tools.blackout_recovery_journal import _protected_files


_OPTIONS = [
    "--lab", "lab.json", "--state", "state", "--archive", "copy", "--report", "report.json",
    "--mount-policy", "mount.json", "--sha256", "a" * 64, "--manifest-sha256", "b" * 64,
]


def invoke(arguments):
    with redirect_stdout(StringIO()) as output:
        code = command.main(arguments)
    return code, json.loads(output.getvalue())


class QuotaArchiveCommandTests(unittest.TestCase):
    def test_requires_both_digests_and_exact_options(self):
        for args in (_OPTIONS[:-2], _OPTIONS[:-4] + _OPTIONS[-2:], _OPTIONS[:-2] + ["--manifest", "b" * 64]):
            with self.subTest(args=args), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as stopped:
                command.main(args)
            self.assertEqual(stopped.exception.code, 2)

    def test_invalid_digest_or_platform_never_reads_the_enrollment(self):
        for platform, uid, pin in (("win32", 1, "b" * 64), ("linux", 0, "b" * 64), ("linux", 1, "B" * 64)):
            with (
                self.subTest(platform=platform, uid=uid, pin=pin), patch.object(sys, "platform", platform),
                patch.object(os, "geteuid", return_value=uid, create=True),
                patch.object(command, "_read_operator_file") as read, patch.object(command, "load_smoke_lab") as load,
            ):
                code, result = invoke(_OPTIONS[:-1] + [pin])
                self.assertEqual((code, result["ok"]), (1, False))
                read.assert_not_called()
                load.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "requires a Linux operator account")
    def test_reads_protected_inputs_and_original_sqlite_files_and_rejects_aliases_or_drift(self):
        case, report = prepare_trial(self)
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        archive = root / "evidence"
        copytree(case.root, archive)
        lab = case.lab
        baseline = root / "baseline.xml"
        baseline.write_bytes(lab.baseline_xml)
        enrollment = root / "lab.json"
        enrollment.write_text(json.dumps({
            "schema_version": 2, "lab_id": lab.lab_id, "binding": asdict(lab.binding), "storage": asdict(lab.storage),
            "baseline_xml": str(baseline), "boot": asdict(lab.boot), "evidence_storage": asdict(lab.evidence_storage),
            "qemu_uid": lab.qemu.uid, "virtlogd_sha256": lab.log.binary_sha256,
        }), encoding="ascii")
        policy = root / "policy.json"
        policy.write_text(json.dumps({"schema_version": 1, "mount": asdict(case.policy)}), encoding="ascii")
        receipt = root / "receipt.json"
        raw = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode("ascii")
        receipt.write_bytes(raw)
        args = [
            "--lab", str(enrollment), "--state", str(case.job.state), "--archive", str(archive), "--report", str(receipt),
            "--mount-policy", str(policy), "--sha256", sha256(raw).hexdigest(), "--manifest-sha256", case.pin,
        ]

        # Restore native file, lease and journal checks after the scripted run.
        # Only the scripted disk's registry parent needs translation.
        disk = case.scenario.case.disk

        def private_files(directory, names, *, state_root=False):
            if not state_root:
                self.assertEqual(directory, Path(lab.binding.disk_path).parent)
                directory = disk
            return _protected_files(directory, names, state_root=state_root)

        self.enterContext(patch.object(journal, "_protected_files", side_effect=private_files))
        self.enterContext(patch.object(smoke_cli, "_read_operator_file", _read_operator_file))
        self.enterContext(patch.object(smoke_cli, "_private_path", _private_path))
        self.enterContext(patch.object(controller_status, "observe_controller_lease", observe_controller_lease))
        code, result = invoke(args)
        self.assertEqual((code, result["ok"]), (0, True), result)
        self.assertIs(result["live_capacity_verified"], False)
        self.assertEqual(result["receipt_sha256"], sha256(raw).hexdigest())
        self.assertEqual(result["journal_sha256"], report["journal_sha256"])

        def refuse():
            code, failure = invoke(args)
            self.assertEqual((code, failure["ok"]), (1, False))
            self.assertEqual(set(failure), {"scope", "ok", "error"})
            self.assertNotIn(str(root), json.dumps(failure))

        receipt.chmod(0o666)
        refuse()
        receipt.chmod(0o600)
        alias = root / "alias"
        alias.hardlink_to(receipt)
        refuse()
        alias.unlink()
        archive.chmod(0o755)
        refuse()
        archive.chmod(0o700)
        alias.hardlink_to(archive / ".blackout-smoke" / case.first / "resources.stage")
        refuse()
        alias.unlink()
        self.assertEqual(invoke(args)[0], 0)
        (case.job.state / "mutations.sqlite3-wal").touch()
        refuse()
        self.assertEqual(case.provider_calls, (tuple(case.provider.writes), tuple(case.provider.read_calls)))


if __name__ == "__main__":
    unittest.main()
