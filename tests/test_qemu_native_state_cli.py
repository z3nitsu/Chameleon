# SPDX-License-Identifier: GPL-3.0-or-later
"""Native state CLI routing without opening host state or launching guests."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path, PurePosixPath
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.controller import RecoveryRequired
from chameleon.network_environment import MAX_MACHINES
from chameleon.qemu_batch_journal import BatchMember
from chameleon.qemu_native_state import NativeQemuStateEnrollment


_ROOT = "/private/research/native-state"
_DEPLOYMENT = "4" * 64
_MEMBERS = (
    ("lab-a", "receiver", "00000000-0000-0000-0000-000000000001"),
    ("lab-b", "sensor", "00000000-0000-0000-0000-000000000002"),
    ("lab-a", "sender", "00000000-0000-0000-0000-000000000003"),
)


class NativeQemuStateCliTests(unittest.TestCase):
    def setUp(self):
        self.initializer = self.enterContext(patch("chameleon.qemu_native_state.create_native_qemu_state"))

    def invoke(self, members=_MEMBERS, *, root=_ROOT, authorized=True):
        args = ["network", "init-native-state", root, "--deployment-sha256", _DEPLOYMENT]
        for member in members:
            args.extend(("--member", *member))
        if authorized:
            args.append("--operator-authorized")
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main(args)
        return code, stdout.getvalue(), stderr.getvalue()

    def assert_error(self, result, message):
        code, stdout, stderr = result
        self.assertEqual((code, stdout), (1, ""))
        response = json.loads(stderr)
        self.assertEqual(set(response), {"ok", "error"})
        self.assertIs(response["ok"], False)
        self.assertIn(message, response["error"])

    def test_bounded_multienvironment_roster_routes_to_initializer_and_exports_exact_state(self):
        members = tuple(BatchMember(*member) for member in _MEMBERS)
        self.initializer.return_value = NativeQemuStateEnrollment(
            PurePosixPath(_ROOT), 800, 42, 101, 102, _DEPLOYMENT, tuple(sorted(members)),
        )

        code, stdout, stderr = self.invoke()

        self.assertEqual((code, stderr), (0, ""))
        self.initializer.assert_called_once_with(
            PurePosixPath(_ROOT), deployment_sha256=_DEPLOYMENT, members=members, operator_authorized=True,
        )
        self.assertEqual(json.loads(stdout), {"ok": True, "state": {
            "root": _ROOT, "uid": 800, "device": 42, "directory_inode": 101, "journal_inode": 102,
            "deployment_sha256": _DEPLOYMENT,
        }})

    def test_missing_authority_never_invokes_initializer(self):
        self.assert_error(self.invoke(authorized=False), "explicit operator authorization")
        self.initializer.assert_not_called()

    def test_normalizable_and_relative_roots_are_refused_before_initializing(self):
        for root in ("native-state", "/private/./native-state", "/private/../native-state", "/private//native-state"):
            with self.subTest(root=root):
                self.assert_error(self.invoke(root=root), "canonical absolute Linux directory")
        self.initializer.assert_not_called()

    def test_invalid_member_or_excessive_count_never_invokes_initializer(self):
        self.assert_error(self.invoke(members=(("lab-a", "sender", "not-a-domain"),)), "domain UUID")
        self.assert_error(self.invoke(members=(_MEMBERS[0],) * (MAX_MACHINES + 1)), f"at most {MAX_MACHINES} members")
        self.initializer.assert_not_called()

    def test_missing_member_is_a_usage_error_without_initializer(self):
        with self.assertRaises(SystemExit) as error, redirect_stderr(StringIO()) as stderr:
            main(["network", "init-native-state", _ROOT, "--deployment-sha256", _DEPLOYMENT, "--operator-authorized"])
        self.assertEqual(error.exception.code, 2)
        self.assertIn("--member", stderr.getvalue())
        self.initializer.assert_not_called()

    def test_initializer_refusal_uses_standard_json_error_envelope(self):
        self.initializer.side_effect = RecoveryRequired("Native QEMU state is already enrolled")
        self.assert_error(self.invoke(), "already enrolled")
        self.initializer.assert_called_once()

    def test_status_routes_original_inputs_and_keeps_report_channels_separate(self):
        run_id = "a" * 32
        args = ["network", "status-native-run", "--profile", "udp-probe", "--lab", "private-lab.json",
                "--topology", "world.json", "--run", run_id, "--operator-authorized", "--rollback-interrupted-write"]
        with patch("chameleon.native_run_status.native_run_status_command") as status:
            for code, report in ((0, {"ok": True, "run_id": run_id}), (1, {"ok": False, "error": "lease unavailable"})):
                with self.subTest(code=code), redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                    status.return_value = code, report
                    self.assertEqual(main(args), code)
                    selected, other = (stderr, stdout) if code else (stdout, stderr)
                    self.assertEqual(json.loads(selected.getvalue()), report)
                    self.assertEqual(other.getvalue(), "")
                status.assert_called_once_with(
                    lab=Path("private-lab.json"), profile="udp-probe", topology=Path("world.json"), run_id=run_id,
                    rollback_interrupted_write=True, operator_authorized=True,
                )
                status.reset_mock()
        self.initializer.assert_not_called()


if __name__ == "__main__":
    unittest.main()
