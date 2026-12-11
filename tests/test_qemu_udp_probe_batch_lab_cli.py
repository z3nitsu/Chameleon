# SPDX-License-Identifier: GPL-3.0-or-later
"""CLI routing for the read-only native UDP batch enrollment."""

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


_COMMAND = ("network", "enroll-udp-probe-batch")
_RECIPE = "private/batch-recipe.json"


class NativeUdpProbeBatchLabCliTests(unittest.TestCase):
    def setUp(self):
        self.enroll = Mock()
        self.enterContext(patch.dict(sys.modules, {
            "chameleon.qemu_udp_probe_batch_lab": SimpleNamespace(enroll_udp_probe_batch_command=self.enroll),
        }))

    def invoke(self, *args):
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main([*_COMMAND, *args])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_success_prints_only_the_unwrapped_version_one_lab_document(self):
        document = {
            "version": 1, "state": {"root": "/private/state"}, "policy": {"uid": 450},
            "namespace": {"inode": 51},
            "pairs": [{"topology": f"/private/{instance}.json", "topology_sha256": number * 64,
                       "sender": {"vcpus": 1}, "receiver": {"vcpus": 1}}
                      for instance, number in (("left", "1"), ("right", "2"))],
        }
        self.enroll.return_value = document

        code, stdout, stderr = self.invoke("--recipe", _RECIPE, "--operator-authorized", "--timeout", "19")

        self.assertEqual((code, stderr), (0, ""))
        self.assertEqual(json.loads(stdout), document)
        self.enroll.assert_called_once_with(recipe=Path(_RECIPE), operator_authorized=True, timeout=19)

    def test_default_deadline_and_missing_authority_reach_enrollment_policy(self):
        message = "Native UDP batch enrollment requires explicit operator authorization"
        self.enroll.side_effect = ConfigurationError(message)

        code, stdout, stderr = self.invoke("--recipe", _RECIPE)

        self.assertEqual((code, stdout), (1, ""))
        self.assertEqual(json.loads(stderr), {"ok": False, "error": message})
        self.enroll.assert_called_once_with(recipe=Path(_RECIPE), operator_authorized=False, timeout=DEFAULT_TIMEOUT_SECONDS)

    def test_pinned_build_manifest_uses_both_reviewed_inputs(self):
        manifest = "private/images/complete.json"
        digest = "a" * 64
        self.enroll.return_value = {"version": 1}

        code, stdout, stderr = self.invoke(
            "--recipe", _RECIPE, "--operator-authorized", "--images", manifest, "--images-sha256", digest,
        )

        self.assertEqual((code, json.loads(stdout), stderr), (0, {"version": 1}, ""))
        self.enroll.assert_called_once_with(
            recipe=Path(_RECIPE), operator_authorized=True, timeout=DEFAULT_TIMEOUT_SECONDS,
            images=Path(manifest), images_sha256=digest,
        )

    def test_either_image_manifest_argument_alone_is_refused_before_enrollment(self):
        for suffix in (("--images", "private/images/complete.json"), ("--images-sha256", "a" * 64)):
            with self.subTest(option=suffix[0]):
                code, stdout, stderr = self.invoke("--recipe", _RECIPE, "--operator-authorized", *suffix)
                self.assertEqual((code, stdout), (1, ""))
                self.assertEqual(json.loads(stderr), {"ok": False, "error": "Supply --images and --images-sha256 together."})
        self.enroll.assert_not_called()

    def test_parser_refuses_a_missing_recipe_nonnumeric_timeout_or_paths_outside_recipe(self):
        for suffix, message in (
            (("--operator-authorized",), "--recipe"),
            (("--recipe", _RECIPE, "--timeout", "soon"), "--timeout"),
            (("--recipe", _RECIPE, "--output", "private/lab.json"), "unrecognized arguments"),
            (("--recipe", _RECIPE, "private/topology.json"), "unrecognized arguments"),
        ):
            with self.subTest(suffix=suffix):
                with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr, self.assertRaises(SystemExit) as exit_code:
                    main([*_COMMAND, *suffix])
                self.assertEqual(exit_code.exception.code, 2)
                self.assertEqual(stdout.getvalue(), "")
                self.assertIn(message, stderr.getvalue())
        self.enroll.assert_not_called()


if __name__ == "__main__":
    unittest.main()
