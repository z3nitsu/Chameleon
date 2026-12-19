# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise HTML export against sealed local comparison fixtures."""

from base64 import b64encode
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.comparison import compare_bundles
from chameleon.comparison_demo import create_comparison_demo
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.fixture_profile_report import report_fixture_profiles
from chameleon.html_report import _verified_html, export_html_report
from chameleon.research_api import ResearchAPI
import test_comparison as strict_fixture
import test_fixture_profile_report as profile_fixture


class HtmlReportTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.example = self.directory / "demo"
        self.root = self.example / "evidence"
        self.saved = self.example / "comparison.json"
        self.target = self.directory / "comparison.html"

    def test_cli_rejects_duplicate_or_missing_roots_privately(self):
        args = ["export-html", str(self.saved), str(self.root), str(self.target)]
        option = ["--candidate-root", str(self.directory)]
        for extra in ([], option + option):
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                self.assertEqual(main(args + extra), 1)
            self.assertEqual(out.getvalue(), "")
            self.assertFalse(json.loads(err.getvalue())["ok"])
            self.assertNotIn(self.directory.name, err.getvalue())
            self.assertFalse(self.target.exists())

    def test_recomputed_demo_and_exact_input_digest_survive_report_replacement(self):
        demo = create_comparison_demo(self.example)
        raw = canonical_json({"ok": True, **json.loads(self.saved.read_bytes())}) + b"\r\n"
        self.saved.write_bytes(raw)
        verify = ResearchAPI.verify_saved_report

        def replace_after_check(api, data, **kwargs):
            result = verify(api, data, **kwargs)
            self.saved.write_bytes(b'{"replacement":true}')
            return result

        with patch.object(ResearchAPI, "verify_saved_report", replace_after_check):
            digest, html = _verified_html(self.saved, self.root, None)
        self.assertEqual(digest, sha256(raw).hexdigest())
        self.assertNotIn(b"replacement", html)
        text = html.decode()
        for expected in (digest, demo["notice"], "ghost-internet", "broken-internet", "Indeterminate",
                         "Candidate only", "/demo/retry.flag", "observed-absence", "raw_ref", "omitted_references",
                         "artifact_id", "event_id", "offset", "length", "unavailable", "Omitted from the saved comparison"):
            self.assertIn(expected, text)
        for pin in demo["baseline"] + demo["candidate"]:
            self.assertIn(pin["experiment_id"], text)
            self.assertIn(pin["manifest_sha256"], text)
        self.assertNotIn(str(self.directory), text)
        self.saved.write_bytes(raw)
        self.assertEqual(_verified_html(self.saved, self.root, None), (digest, html))

    def test_valid_guest_strings_remain_text_and_only_static_style_is_permitted(self):
        fixture = strict_fixture.ComparisonTests()
        fixture.root, fixture.next_id = self.directory, 1
        payload = '/</pre><script>alert(1)</script><img src="https://example.test">&\u202e'
        first = fixture.bundle("ghost-internet", (fixture.file(payload),))
        second = fixture.bundle("broken-internet", (fixture.file("/safe"),))
        self.saved = self.directory / "saved.json"
        self.saved.write_bytes(canonical_json(compare_bundles([first], [second]).to_dict()))
        _, html = _verified_html(self.saved, self.directory, None)
        self.assertIn(b"&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertIn(b"&lt;img src=", html)
        self.assertIn(b"&amp;\\u202e", html)
        for tag in (b"<script", b"<img", b"<a ", b"<link", b"<iframe", b"<form", b"unsafe-inline"):
            self.assertNotIn(tag, html)
        style = html.split(b"<style>")[1].split(b"</style>")[0]
        digest = b64encode(sha256(style).digest())
        self.assertIn(b"default-src 'none'; style-src 'sha256-" + digest + b"'; base-uri 'none'; form-action 'none'", html)

    def test_refuses_changed_report_missing_runs_and_changed_evidence(self):
        demo = create_comparison_demo(self.example)
        original = self.saved.read_bytes()
        data = json.loads(original)
        data["findings"][0]["classification"] = "forged"
        self.saved.write_bytes(canonical_json(data))
        with self.assertRaisesRegex(ConfigurationError, "differs"):
            _verified_html(self.saved, self.root, None)
        self.saved.write_bytes(original)
        candidate = self.directory / "candidate"
        candidate.mkdir(mode=0o700)
        for pin in demo["candidate"]:
            (self.root / pin["experiment_id"]).rename(candidate / pin["experiment_id"])
        with self.assertRaises(ConfigurationError):
            _verified_html(self.saved, self.root, None)
        digest, _ = _verified_html(self.saved, self.root, candidate)
        self.assertEqual(digest, demo["report_sha256"])
        artifact = candidate / demo["candidate"][0]["experiment_id"] / "artifact-synthetic-events.raw"
        artifact.write_bytes(b"x" * artifact.stat().st_size)
        with self.assertRaises(ConfigurationError):
            _verified_html(self.saved, self.root, candidate)

    def test_refuses_descriptive_profiles(self):
        fixture = profile_fixture.FixtureProfileReportTests()
        fixture.root, fixture.next_run = self.directory, 1
        first = fixture.bundle(fixture_exit=1)
        second = fixture.bundle(world="broken-internet", fixture_exit=0, paired=True)
        report = self.directory / "profiles.json"
        report.write_bytes(canonical_json(report_fixture_profiles([first], [second])))
        with self.assertRaisesRegex(ConfigurationError, "strict comparisons"):
            _verified_html(report, self.directory, None)

    def test_rejects_oversized_rendering_and_wrong_extension(self):
        create_comparison_demo(self.example)
        with patch("chameleon.html_report.MAX_HTML_BYTES", 8192):
            with self.assertRaisesRegex(ConfigurationError, "byte limit"):
                _verified_html(self.saved, self.root, None)
        with self.assertRaisesRegex(ConfigurationError, "html"):
            export_html_report(self.saved, self.root, self.directory / "report.js")

    @unittest.skipUnless(sys.platform == "linux", "Linux private publication")
    def test_atomic_private_publication_and_failure_paths(self):
        demo = create_comparison_demo(self.example)
        candidate = self.directory / "candidate"
        candidate.mkdir(mode=0o700)
        for pin in demo["candidate"]:
            (self.root / pin["experiment_id"]).rename(candidate / pin["experiment_id"])
        result = export_html_report(self.saved, self.root, self.target, candidate_root=candidate)
        html = self.target.read_bytes()
        self.assertEqual(result, {
            "ok": True, "kind": "strict", "report_sha256": demo["report_sha256"],
            "html_sha256": sha256(html).hexdigest(), "html_bytes": len(html),
        })
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
        second = self.directory / "second.html"
        out = StringIO()
        with redirect_stdout(out):
            self.assertEqual(main(["export-html", str(self.saved), str(self.root), str(second),
                                   "--candidate-root", str(candidate)]), 0)
        self.assertEqual(json.loads(out.getvalue()), result)
        self.assertEqual(second.read_bytes(), html)
        alias = self.directory / "link"
        alias.symlink_to(self.example, target_is_directory=True)
        broad = self.directory / "shared"
        broad.mkdir()
        broad.chmod(0o755)
        self.target.write_bytes(b"keep")
        for parent in (self.directory, self.root, candidate, alias, broad):
            with self.subTest(parent=parent), self.assertRaises(ConfigurationError):
                export_html_report(self.saved, self.root, parent / self.target.name, candidate_root=candidate)
        self.assertEqual(self.target.read_bytes(), b"keep")
        for parent in (self.root, candidate, self.example, broad):
            self.assertFalse((parent / self.target.name).exists())
        self.saved.write_bytes(b"{}")
        with self.assertRaises(ConfigurationError):
            export_html_report(self.saved, self.root, self.directory / "invalid.html", candidate_root=candidate)
        self.assertFalse((self.directory / "invalid.html").exists())
