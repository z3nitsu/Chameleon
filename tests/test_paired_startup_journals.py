# SPDX-License-Identifier: GPL-3.0-or-later
"""CLI readback of paired startup from sealed evidence and protected journal copies."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import paired_cli, paired_lab_config
from chameleon.__main__ import main
from chameleon.controller_status import _CONTROLLER_DB
from chameleon.paired_network_smoke_evidence import PAIRED_STARTUP_ARTIFACT
from chameleon.paired_state import _ANALYSIS_DB, _PAIRED_RUN_DB, _SIMULATOR_DB
import test_paired_lab_config as scripted_enrollment
import test_paired_network_smoke_backend as scripted_pair


class PairedStartupCliTests(unittest.TestCase):
    def setUp(self):
        self.scenario = scripted_pair.PairedStartupJournalTests()
        self.addCleanup(self.scenario.doCleanups)
        self.scenario.setUp()
        self.scenario.run_pair(refuse=True)
        enrollment = scripted_enrollment.PairedLabConfigTests()
        enrollment.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        enrollment.reads = []
        enrollment._populate(lab=self.scenario.lab, native=sys.platform == "linux")
        self.lab_path = Path(enrollment.prefix) / "pair.json"
        if sys.platform != "linux":
            self.enterContext(patch.object(paired_lab_config, "_require_linux"))
            self.enterContext(patch.object(paired_lab_config, "_read_operator_file", side_effect=enrollment._read))
        self.enterContext(patch.object(
            paired_cli, "PairedNetworkSmokeSession", side_effect=AssertionError("unexpected session setup"),
        ))

    def invoke(self, state, *extra, pin=None, accepted=True):
        argv = [
            "paired", "verify-startup", "--lab", str(self.lab_path), "--state", str(state),
            "--run", self.scenario.run_id, "--manifest-sha256", pin if pin is not None else self.scenario.digest, *extra,
        ]
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(argv)
        if accepted:
            self.assertEqual((code, stderr.getvalue()), (0, ""))
            self.assertNotIn(str(state), stdout.getvalue())
            self.assertNotIn("private-marker", stdout.getvalue())
            return json.loads(stdout.getvalue())
        self.assertEqual((code, stdout.getvalue()), (1, ""))
        self.assertIs(json.loads(stderr.getvalue())["ok"], False)
        self.assertNotIn(str(state), stderr.getvalue())

    def test_failed_attempt_matches_the_sealed_original_and_a_separate_journal_backup(self):
        report = self.invoke(self.scenario.state)
        self.assertEqual(report, self.scenario.verify())
        self.assertEqual(report["outcome"], "failed")
        self.invoke(self.scenario.state, "--require-interruption-reference", accepted=False)
        raw = self.scenario.pair.prefix
        ready = self.scenario.pair.ready
        self.assertEqual(report["startup"], {
            "artifact_id": PAIRED_STARTUP_ARTIFACT, "sha256": sha256(raw).hexdigest(), "size_bytes": len(raw),
            "link": {"offset": ready.link.offset, "length": ready.link.length},
            "service": {"offset": ready.service.offset, "length": ready.service.length},
        })
        backup = Path(self.enterContext(TemporaryDirectory())).resolve()
        for name in (_CONTROLLER_DB, _ANALYSIS_DB, _SIMULATOR_DB, _PAIRED_RUN_DB):
            target = backup / name
            target.write_bytes((self.scenario.state / name).read_bytes())
            target.chmod(0o600)
        self.invoke(backup, accepted=False)
        args = ("--evidence-root", str(self.scenario.pair.evidence))
        self.assertEqual(self.invoke(backup, *args), report)
        self.invoke(backup, *args, pin="0" * 64, accepted=False)
        self.invoke(backup, *args, pin="bad", accepted=False)
        (backup / (_SIMULATOR_DB + "-wal")).write_bytes(b"unsettled")
        self.invoke(backup, *args, accepted=False)
        self.assertFalse((backup / "evidence").exists())
