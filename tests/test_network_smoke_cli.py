# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the zero-NIC operator entry point without starting a guest."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import errno
import io
import json
from pathlib import Path
import threading
import unittest
from unittest.mock import patch

from chameleon import network_smoke_cli as cli
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.controller import CleanupStatus, EvidenceStatus, LabBusy, Outcome, RecoveryRequired, RunRecord
from chameleon.network_smoke_backend import network_smoke_run_spec
from chameleon.worlds import load_world


_SOURCE = "1" * 32
_LAB = Path("lab.json")
_STATE = Path("state")
_WORLD = Path(__file__).resolve().parents[1] / "examples" / "blackout.v1.json"


class NetworkSmokeCliTests(unittest.TestCase):
    def setUp(self):
        self.world = load_world(_WORLD)
        self.record = RunRecord(
            "2" * 32, "fixture-lab", "3" * 64, network_smoke_run_spec(self.world),
            "2026-01-01T00:00:00Z", "2026-01-01T00:00:01Z", Outcome.COMPLETED, 1,
            EvidenceStatus.COMPLETE, CleanupStatus.VERIFIED, False,
        )
        self.reader = self.enterContext(patch.object(cli, "_read_operator_file", return_value=_WORLD.read_bytes()))
        self.load_lab = self.enterContext(patch.object(cli, "load_network_smoke_lab"))
        self.make_session = self.enterContext(patch.object(cli, "NetworkSmokeSession"))
        self.session = self.make_session.return_value
        self.session.run.return_value = self.session.replay.return_value = self.record
        self.session.recover.return_value = None

    def invoke(self, action, **inputs):
        arguments = {
            "lab_path": _LAB, "state_path": _STATE, "operator_authorized": True,
            "world_path": None if action == "replay" else _WORLD,
        }
        return cli.run_network_smoke_command(action, **(arguments | inputs))

    def test_run_reports_completed_with_the_expected_nonzero_fixture_exit(self):
        code, response = self.invoke("run")
        self.load_lab.assert_called_once_with(_LAB)
        self.make_session.assert_called_once_with(self.load_lab.return_value, _STATE, operator_authorized=True)
        args, kwargs = self.session.run.call_args
        self.assertEqual(args, (self.world,))
        self.assertIsInstance(kwargs["cancellation"], threading.Event)
        self.assertIs(kwargs["capture_resources"], False)
        self.assertEqual((code, response["status"], response["record"]["exit_code"]), (0, "completed", 1))

    def test_replay_uses_the_sealed_source_without_a_world_override(self):
        digest = "3" * 64
        code, response = self.invoke("replay", source_experiment_id=_SOURCE, source_manifest_sha256=digest)
        self.reader.assert_not_called()
        self.assertEqual(self.session.replay.call_args.args, (_SOURCE,))
        self.assertIsInstance(self.session.replay.call_args.kwargs["cancellation"], threading.Event)
        self.assertEqual(self.session.replay.call_args.kwargs["manifest_sha256"], digest)
        self.assertEqual((code, response["replay_of"]), (0, _SOURCE))

    def test_recovery_only_reconciles_the_original_world(self):
        self.assertEqual(self.invoke("recover"), (0, {"ok": True, "status": "no-pending-run", "record": None}))
        self.session.recover.assert_called_once_with(self.world)
        self.session.run.assert_not_called()
        self.session.replay.assert_not_called()

    def test_rejects_the_wrong_scope_before_opening_the_lab(self):
        for action, options in (
            ("run", {"operator_authorized": False}), ("run", {"world_path": None}),
            ("replay", {"source_experiment_id": "../foreign"}), ("recover", {"source_experiment_id": _SOURCE}),
            ("run", {"source_manifest_sha256": "3" * 64}),
            ("run", {"capture_resources": 1}), ("recover", {"capture_resources": True}),
            ("replay", {"source_experiment_id": _SOURCE, "capture_resources": True}),
            ("replay", {"source_experiment_id": _SOURCE, "source_manifest_sha256": "F" * 64}),
        ):
            with self.subTest(action=action, options=options), self.assertRaises(ConfigurationError):
                self.invoke(action, **options)
        self.reader.return_value = (_WORLD.parent / "ghost-internet.v1.json").read_bytes()
        with self.assertRaisesRegex(ConfigurationError, "Blackout"):
            self.invoke("run")
        self.load_lab.assert_not_called()
        self.make_session.assert_not_called()

    def test_refuses_unexpected_exit_or_incomplete_state(self):
        for fields, expected in (
            ({"exit_code": 0}, "failed"), ({"evidence": EvidenceStatus.PARTIAL}, "failed"),
            ({"cleanup": CleanupStatus.FAILED}, "failed"), ({"pending": True}, "pending"),
        ):
            with self.subTest(fields=fields):
                self.session.run.return_value = replace(self.record, **fields)
                code, response = self.invoke("run")
                self.assertEqual((code, response["ok"], response["status"]), (1, False, expected))

    def test_reports_busy_recovery_and_storage_capacity(self):
        for error, expected in ((LabBusy("locked"), "busy"), (RecoveryRequired("pending"), "recovery-required")):
            with self.subTest(expected=expected):
                self.session.run.side_effect = error
                code, response = self.invoke("run")
                self.assertEqual((code, response["status"]), (1, expected))
        self.session.run.side_effect = OSError(errno.ENOSPC, "full")
        code, response = self.invoke("run")
        self.assertEqual((code, response["diagnostic"]["code"]), (1, "storage-capacity-exhausted"))

    def test_console_run_routes_to_the_protected_lab_and_world(self):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = main([
                "network-smoke", "run", "--lab", str(_LAB), "--state", str(_STATE),
                "--world", str(_WORLD), "--operator-authorized",
            ])
        self.assertEqual((status, stderr.getvalue()), (0, ""))
        self.assertEqual(json.loads(stdout.getvalue())["record"]["run_id"], self.record.run_id)

    def test_console_requires_operator_authorization_before_importing_the_lab(self):
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as result:
            main(["network-smoke", "replay", _SOURCE, "--lab", str(_LAB), "--state", str(_STATE)])
        self.assertEqual(result.exception.code, 2)
        self.load_lab.assert_not_called()

    def test_only_a_new_run_can_select_host_resource_sampling(self):
        common = ["--lab", str(_LAB), "--operator-authorized", "--capture-resources"]
        state = ["--state", str(_STATE)]
        world = ["--world", str(_WORLD)]
        for args in (["preflight"], ["recover", *state, *world], ["replay", _SOURCE, *state]):
            with self.subTest(args=args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as result:
                main(["network-smoke", *args, *common])
            self.assertEqual(result.exception.code, 2)
        self.load_lab.assert_not_called()
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["network-smoke", "run", *state, *world, *common]), 0)
        self.assertIs(self.session.run.call_args.kwargs["capture_resources"], True)


if __name__ == "__main__":
    unittest.main()
