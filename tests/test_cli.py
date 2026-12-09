# SPDX-License-Identifier: GPL-3.0-or-later

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from chameleon.__main__ import main

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class CommandLineTests(unittest.TestCase):
    def test_world_command_reports_canonical_hash(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = main(["world", "validate", str(EXAMPLES / "blackout.v1.json")])
        self.assertEqual(result, 0)
        report = json.loads(stdout.getvalue())
        self.assertTrue(report["ok"])
        self.assertEqual(report["world"]["name"], "blackout")
        self.assertRegex(report["world_sha256"], r"^[0-9a-f]{64}$")

    def test_world_compile_reports_broken_profile_without_deployment(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            result = main(["world", "compile", str(EXAMPLES / "broken-internet.v1.json")])
        self.assertEqual(result, 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["scope"], "configuration-only")
        self.assertEqual(report["services"]["dns"]["response"], "nxdomain")
        self.assertEqual(report["services"]["http"]["status_code"], 503)
        self.assertIn("return 503", report["files"]["nginx.conf"])

    def test_export_can_be_validated_as_a_standalone_world(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(main(["world", "export", str(EXAMPLES / "slow-internet.v1.json")]), 0)
            path = Path(root) / "shared.json"
            path.write_text(output.getvalue(), encoding="utf-8")
            report = io.StringIO()
            with contextlib.redirect_stdout(report):
                self.assertEqual(main(["world", "validate", str(path)]), 0)
            self.assertEqual(json.loads(report.getvalue())["world"], json.loads(output.getvalue()))

    def test_static_preflight_output_never_implies_live_containment(self) -> None:
        stdout = io.StringIO()
        with (
            contextlib.redirect_stdout(stdout),
            patch("chameleon.virtualization.StaticPreflight") as preflight,
        ):
            preflight.return_value.check.return_value.to_dict.return_value = {
                "scope": "static-blackout",
                "live_containment_verified": False,
            }
            result = main(["preflight", str(EXAMPLES / "lab-binding.example.json")])
        self.assertEqual(result, 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["scope"], "static-blackout")
        self.assertFalse(report["live_containment_verified"])
        binding = preflight.return_value.check.call_args.args[0]
        self.assertEqual(str(binding.domain_uuid), "12345678-1234-4234-8234-123456789abc")
        self.assertEqual(report["lab_binding_sha256"], binding.sha256)

    def test_paused_preflight_is_read_only_and_separate_from_offline_preflight(self) -> None:
        stdout = io.StringIO()
        with (
            contextlib.redirect_stdout(stdout),
            patch("chameleon.virtualization.PausedPreflight") as paused,
            patch("chameleon.virtualization.StaticPreflight") as offline,
        ):
            paused.return_value.check.return_value.to_dict.return_value = {
                "scope": "paused-blackout-domain", "live_containment_verified": False
            }
            result = main(["preflight", str(EXAMPLES / "lab-binding.example.json"), "--paused"])
        self.assertEqual(result, 0)
        offline.assert_not_called()
        paused.return_value.check.assert_called_once()
        self.assertEqual(json.loads(stdout.getvalue())["scope"], "paused-blackout-domain")
        self.assertFalse(json.loads(stdout.getvalue())["live_containment_verified"])

    def test_unsafe_input_exits_nonzero_and_does_not_call_hypervisor(self) -> None:
        stderr = io.StringIO()
        stdout = io.StringIO()
        with (
            tempfile.TemporaryDirectory() as folder,
            contextlib.redirect_stderr(stderr),
            contextlib.redirect_stdout(stdout),
            patch("chameleon.virtualization.StaticPreflight") as preflight,
        ):
            path = Path(folder) / "invalid.json"
            binding = json.loads((EXAMPLES / "lab-binding.example.json").read_text(encoding="utf-8"))
            binding["domain_uuid"] = "--help"
            path.write_text(json.dumps(binding), encoding="utf-8")
            self.assertNotEqual(main(["preflight", str(path)]), 0)
        preflight.assert_not_called()
        self.assertEqual(stdout.getvalue(), "")
        self.assertFalse(json.loads(stderr.getvalue())["ok"])

    def test_research_service_publishes_endpoint_and_closes_on_interrupt(self) -> None:
        output = io.StringIO()
        with (
            tempfile.TemporaryDirectory() as root,
            contextlib.redirect_stdout(output),
            patch("chameleon.research_http.create_research_server") as factory,
        ):
            server = factory.return_value
            server.origin = "http://127.0.0.1:43210"
            server.bearer_token = "test-capability"
            server.serve_forever.side_effect = KeyboardInterrupt()
            self.assertEqual(main(["research", "serve", root]), 0)
        self.assertEqual(factory.call_args.kwargs["port"], 0)
        server.serve_forever.assert_called_once_with()
        server.__exit__.assert_called_once()
        self.assertEqual(json.loads(output.getvalue()), {"origin": server.origin, "bearer_token": server.bearer_token})

    def test_research_service_reports_bind_failure_without_printing_credentials(self) -> None:
        output, errors = io.StringIO(), io.StringIO()
        with (
            tempfile.TemporaryDirectory() as root,
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(errors),
            patch("chameleon.research_http.create_research_server", side_effect=OSError("internal detail")),
        ):
            self.assertEqual(main(["research", "serve", root, "--port", "8090"]), 1)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(json.loads(errors.getvalue()), {"ok": False, "error": "Could not bind the research API to IPv4 loopback"})
