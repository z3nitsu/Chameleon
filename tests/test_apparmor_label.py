# SPDX-License-Identifier: GPL-3.0-or-later
"""The diagnostic must not disclose labels or broaden the native launch check."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import unittest
from unittest.mock import mock_open, patch

from chameleon import apparmor_label as labels
from chameleon.qemu_runtime import _MAX_LABEL


PROFILE = "chameleon-enrolled"
EXPECTED = b"chameleon-enrolled (enforce)"


class AppArmorLabelTests(unittest.TestCase):
    def diagnose(self, thread, process):
        output = io.StringIO()
        with patch.object(labels, "_read", side_effect=[thread, process]) as read, redirect_stdout(output):
            code = labels._main([PROFILE])
        self.assertEqual([c.args[0] for c in read.call_args_list], [
            "/proc/thread-self/attr/apparmor/current", "/proc/self/attr/apparmor/current",
        ])
        self.assertNotIn(PROFILE, output.getvalue())
        self.assertNotIn("private", output.getvalue())
        result = json.loads(output.getvalue())
        self.assertIs(result["execution_allowed"], False)
        self.assertIs(result["live_containment_verified"], False)
        self.assertEqual(code, 0 if result["ok"] else 1)
        return result

    def test_only_exact_enforcing_labels_match(self):
        for raw in (EXPECTED, EXPECTED + b"\n"):
            with self.subTest(raw=raw):
                self.assertTrue(labels.matches_enforcing_label(raw, PROFILE))
                self.assertTrue(self.diagnose(raw, raw)["ok"])
        for raw, state in (
            (None, "unreadable"), (b"", "empty"), (b"unconfined\n", "unconfined"),
            (b"private (enforce)\n", "different_profile"), (b"chameleon-enrolled (complain)", "different_mode"),
            (b"chameleon-enrolled//&private (enforce)", "stacked"), (PROFILE.encode(), "mode_missing"),
            (EXPECTED + b"\n\n", "malformed"), (b" " + EXPECTED, "malformed"), (EXPECTED + b"\r\n", "malformed"),
            (EXPECTED + b"\x00", "embedded_nul"), (b"\xff", "malformed"), (b"x" * (_MAX_LABEL + 1), "oversized"),
        ):
            with self.subTest(state=state, raw=raw):
                if raw is not None:
                    self.assertFalse(labels.matches_enforcing_label(raw, PROFILE))
                report = self.diagnose(raw, raw)
                self.assertFalse(report["ok"])
                self.assertEqual((report["thread"], report["process"]), (state, state))
                self.assertEqual(report["same_bytes"], raw is not None and len(raw) <= _MAX_LABEL)

    def test_neither_observation_can_substitute_for_the_other(self):
        for raw in (None, b"private (enforce)\n", EXPECTED + b"\n"):
            for pair in ((EXPECTED, raw), (raw, EXPECTED)):
                report = self.diagnose(*pair)
                self.assertFalse(report["same_bytes"])
                self.assertFalse(report["ok"])

    def test_invalid_argument_does_not_read_or_echo(self):
        with patch.object(labels, "_read") as read, redirect_stderr(io.StringIO()) as err:
            for args in ([], [PROFILE, PROFILE], ["private"], ["chameleon-"], [PROFILE + "\n"], ["chameleon-" + "x" * 84]):
                self.assertEqual(labels._main(args), 2)
            read.assert_not_called()
            self.assertNotIn("private", err.getvalue())

    def test_read_is_bounded_and_redacts_failure(self):
        with patch("builtins.open", mock_open(read_data=b"a" * 500)) as source:
            self.assertEqual(len(labels._read("attribute")), _MAX_LABEL + 1)
            source().read.assert_called_once_with(_MAX_LABEL + 1)
        with patch("builtins.open", side_effect=PermissionError("private")):
            self.assertIsNone(labels._read("attribute"))
