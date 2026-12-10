# SPDX-License-Identifier: GPL-3.0-or-later
"""CLI routing for read-only native UDP enrollment."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.worlds import DEFAULT_TIMEOUT_SECONDS


_TOPOLOGY = "config/topology.json"
_RECIPE = "private/enrollment-recipe.json"
_COMMAND = ("network", "enroll-udp-probe", _TOPOLOGY)


class NativeUdpProbeLabCliTests(unittest.TestCase):
    def setUp(self):
        self.enroll = Mock()
        self.enterContext(patch.dict(sys.modules, {
            "chameleon.qemu_udp_probe_lab": SimpleNamespace(enroll_udp_probe_command=self.enroll),
        }))

    def invoke(self, *args):
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main([*_COMMAND, *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_enrollment_prints_lab_json_verbatim_in_shape(self):
        document = {
            "version": 1, "topology_sha256": "1" * 64,
            "state": {"root": "/private/state"}, "policy": {"uid": 450},
            "namespace": {"inode": 51}, "sender": {"vcpus": 1}, "receiver": {"vcpus": 1},
        }
        self.enroll.return_value = document

        code, stdout, stderr = self.invoke("--recipe", _RECIPE, "--operator-authorized", "--timeout", "19")

        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout), document)
        self.enroll.assert_called_once_with(Path(_TOPOLOGY), recipe=Path(_RECIPE), operator_authorized=True, timeout=19)

    def test_default_timeout_and_missing_authority_reach_the_policy(self):
        message = "Native UDP enrollment requires explicit operator authorization"
        self.enroll.side_effect = ConfigurationError(message)

        code, stdout, stderr = self.invoke("--recipe", _RECIPE)

        self.assertEqual((code, stdout), (1, ""))
        self.assertEqual(json.loads(stderr), {"ok": False, "error": message})
        self.enroll.assert_called_once_with(
            Path(_TOPOLOGY), recipe=Path(_RECIPE), operator_authorized=False, timeout=DEFAULT_TIMEOUT_SECONDS,
        )

    def test_invalid_syntax_never_reaches_enrollment(self):
        for suffix, expected in (
            (("--operator-authorized",), "--recipe"),
            (("--recipe", _RECIPE, "--timeout", "tomorrow"), "--timeout"),
            (("--recipe", _RECIPE, "--output", "private/lab.json"), "unrecognized arguments"),
        ):
            with self.subTest(suffix=suffix), self.assertRaises(SystemExit) as error, redirect_stderr(StringIO()) as stderr:
                main([*_COMMAND, *suffix])
            self.assertEqual(error.exception.code, 2)
            self.assertIn(expected, stderr.getvalue())
        self.enroll.assert_not_called()


if __name__ == "__main__":
    unittest.main()
