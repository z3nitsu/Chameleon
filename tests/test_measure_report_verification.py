# SPDX-License-Identifier: GPL-3.0-or-later
"""Check portable report measurement against synthetic evidence and controlled timings."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import tomllib
import unittest
from unittest.mock import patch

from chameleon.comparison_demo import create_comparison_demo
from tools import measure_report_verification as tool


_PIN = "ab" * 32
_PROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"
_VERSION = tomllib.loads(_PROJECT.read_text(encoding="utf-8"))["project"]["version"]


class ReportMeasurementTests(unittest.TestCase):
    def test_invalid_settings_never_start_a_command(self):
        with patch.object(tool, "_invoke") as invoke:
            for options in (
                *({"wheel_sha256": pin} for pin in (None, _PIN.upper(), _PIN[:-1], "z" * 64, _PIN + "\n")),
                *({"repetitions": value} for value in (19, 201, 20.0, True)),
                *({"p95_ms": value} for value in (0, 60001, 1.0, True)),
            ):
                with self.subTest(options=options), self.assertRaises(tool.MeasurementError):
                    tool.measure(**({"wheel_sha256": _PIN, "repetitions": 20, "p95_ms": 1} | options))
            invoke.assert_not_called()

    def measure(self, samples, *, fault=None):
        commands = []
        timings = iter([900_000_000, *samples])
        verification = {}

        def invoke(directory, *args):
            commands.append(args[0])
            if args[0] == "check-install":
                bad = fault == ("before" if len(commands) == 1 else "after")
                return {"ok": True, "scope": "installed-runtime", "version": _VERSION,
                        "wheel_sha256": "00" * 32 if bad else _PIN}, 1
            if args[0] == "demo":
                self.assertEqual(args, ("demo", "comparison", "example"))
                demo = {"ok": True, **create_comparison_demo(directory / "example")}
                verification.update({k: demo[k] for k in ("ok", "kind", "report_sha256", "baseline", "candidate")})
                if fault == "demo":
                    demo["report_sha256"] = "00" * 32
                return demo, 1
            self.assertEqual(args[0], "verify-report")
            result = verification.copy()
            if len(commands) == 5:
                if fault == "changed":
                    result["candidate"] = list(reversed(result["candidate"]))
                if fault == "error":
                    result["ok"] = False
            return result, next(timings)

        with patch.object(tool, "_invoke", side_effect=invoke):
            report = tool.measure(_PIN, repetitions=len(samples), p95_ms=1)
        checks = ["verify-report"] * (len(samples) + 1)
        self.assertEqual(commands, ["check-install", "demo", *checks, "check-install"])
        return report

    def test_nearest_rank_excludes_warmup_and_preserves_sample_order(self):
        for count, excess, status in ((20, 0, "PASS"), (21, 1, "FAIL")):
            with self.subTest(count=count):
                samples = [8_000_000, 1_000_000 + excess, *range(count - 2, 0, -1)]
                result = self.measure(samples)
                self.assertEqual(result["samples_ns"], samples)
                self.assertEqual(result["p95_ns"], 1_000_000 + excess)
                self.assertEqual(result["status"], status)
                self.assertIs(result["ok"], status == "PASS")
                self.assertEqual(result["wheel_sha256"], _PIN)
                self.assertEqual(result["report_sha256"], tool._REPORT_SHA256)

    def test_missing_verification_or_changed_identity_never_returns_timings(self):
        for fault in ("before", "demo", "changed", "error", "after"):
            with self.subTest(fault=fault), self.assertRaises(tool.MeasurementError):
                self.measure([100] * 20, fault=fault)

    def test_command_failure_never_publishes_diagnostics_or_a_budget_result(self):
        args = ["--wheel-sha256", _PIN, "--p95-ms", "500"]
        for failure in (
            subprocess.TimeoutExpired("private-command", 90), OSError("private-path"),
            subprocess.CompletedProcess([], 0, b'{"ok":true}', b"private-warning"),
            subprocess.CompletedProcess([], 0, b'{"ok":1}', b""),
            subprocess.CompletedProcess([], 0, b"private-output", b""),
        ):
            with (self.subTest(failure=type(failure)), patch.object(subprocess, "run", side_effect=[failure]),
                  redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err):
                self.assertEqual(tool.main(args), 2)
                self.assertEqual(out.getvalue(), "")
                self.assertNotIn("private-", err.getvalue())
                result = json.loads(err.getvalue())
                self.assertEqual(result["status"], "BLOCKED")
                self.assertNotIn("samples_ns", result)

    def test_duplicate_budget_is_refused_before_measurement(self):
        with patch.object(tool, "measure") as measure, redirect_stderr(StringIO()):
            self.assertEqual(tool.main(["--wheel-sha256", _PIN, "--p95-ms", "500", "--p95-ms", "600"]), 2)
            measure.assert_not_called()
