# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import tempfile
import unittest
from http.client import HTTPResponse
from pathlib import Path
from unittest.mock import patch

from chameleon import research_http
from chameleon.config import ConfigurationError
from chameleon.research_api import ResearchAPI

from test_research_http import _RequestStream


ASSETS = {
    "workspace.html": b"<!doctype html><title>Chameleon</title>",
    "workspace.js": b"console.log('workspace')",
    "workspace.css": b"body { color: black }",
}


class ResearchWorkspaceAssetsTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve(strict=True)
        self.package = self.root / "chameleon"
        self.package.mkdir()
        self.bundled = self.package / "_workspace"
        self.web = self.root / "web"
        self.dist = self.web / "dist"
        self.enterContext(patch.object(research_http, "__file__", str(self.package / "research_http.py")))

    def _write_assets(self, directory: Path, *, prefix: bytes = b"") -> None:
        directory.mkdir(parents=True)
        for name, data in ASSETS.items():
            (directory / name).write_bytes(prefix + data)

    def _checkout(self) -> None:
        self._write_assets(self.dist, prefix=b"source ")
        (self.root / "pyproject.toml").write_text('[project]\nname = "chameleon-research"\n', encoding="utf-8")
        (self.web / "package.json").write_text('{"name":"chameleon-workspace","private":true}', encoding="utf-8")
        (self.web / "build.mjs").write_text("// Source build marker\n", encoding="utf-8")

    def _symlink(self, path: Path, target: Path, *, directory: bool = False) -> None:
        try:
            path.symlink_to(target, target_is_directory=directory)
        except (NotImplementedError, OSError):
            self.skipTest("Creating a local symlink is unavailable")

    def test_package_assets_take_precedence_and_serve_exact_bytes_with_csp(self) -> None:
        self._checkout()
        self._write_assets(self.bundled)
        evidence = self.root / "evidence"
        evidence.mkdir()

        def bind(server, address, handler):
            self.assertEqual(address, ("127.0.0.1", 0))
            server.server_address = ("127.0.0.1", 41170)
            server.RequestHandlerClass = handler

        with patch.object(research_http.TCPServer, "__init__", bind):
            server = research_http.create_research_server(ResearchAPI(evidence), workspace=True)
        expected = {
            "/workspace": ("workspace.html", "text/html; charset=utf-8"),
            "/workspace/app": ("workspace.js", "text/javascript; charset=utf-8"),
            "/workspace/style": ("workspace.css", "text/css; charset=utf-8"),
        }
        for route, (filename, content_type) in expected.items():
            with self.subTest(route=route):
                request = f"GET {route} HTTP/1.1\r\nHost: 127.0.0.1:41170\r\n\r\n".encode("ascii")
                stream = _RequestStream(request, close_input=False, chunk_size=4096)
                server.RequestHandlerClass(stream, ("127.0.0.1", 2), server)
                response = HTTPResponse(stream)
                response.begin()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.getheader("Content-Type"), content_type)
                self.assertEqual(response.getheader("Content-Security-Policy"), research_http._WORKSPACE_CSP.decode())
                self.assertEqual(response.read(), ASSETS[filename])

    def test_checkout_loads_without_a_git_directory(self) -> None:
        self._checkout()
        (self.dist / "workspace.js.map").write_bytes(b"source map")
        assets = research_http._workspace_assets()
        self.assertEqual(set(assets), {b"/workspace", b"/workspace/app", b"/workspace/style"})
        self.assertEqual(assets[b"/workspace/app"][0], b"source " + ASSETS["workspace.js"])

    def test_installed_core_does_not_use_even_a_matching_sibling_checkout(self) -> None:
        self._checkout()
        (self.root / "chameleon_research-0.1.0.dev0.dist-info").mkdir()
        with self.assertRaisesRegex(ConfigurationError, "does not include the research workspace"):
            research_http._workspace_assets()

    def test_unrelated_sibling_build_lacks_checkout_markers(self) -> None:
        self._write_assets(self.dist)
        with self.assertRaisesRegex(ConfigurationError, "does not include the research workspace"):
            research_http._workspace_assets()

    def test_relative_module_location_cannot_depend_on_working_directory(self) -> None:
        with patch.object(research_http, "__file__", "chameleon/research_http.py"):
            with self.assertRaisesRegex(ConfigurationError, "package path must be absolute"):
                research_http._workspace_assets()

    def test_valid_checkout_without_a_build_reports_the_build_requirement(self) -> None:
        self._checkout()
        (self.dist / "workspace.js").unlink()
        with self.assertRaisesRegex(ConfigurationError, "Build the research workspace in web/dist"):
            research_http._workspace_assets()

    def test_invalid_packaged_layout_or_content_never_uses_checkout(self) -> None:
        self._checkout()
        self._write_assets(self.bundled)
        asset = self.bundled / "workspace.js"
        for payload in (None, b"", b"x" * (research_http.MAX_RESPONSE_BYTES + 1)):
            with self.subTest(size=None if payload is None else len(payload)):
                if payload is None:
                    asset.unlink()
                else:
                    asset.write_bytes(payload)
                with self.assertRaisesRegex(ConfigurationError, "Packaged research workspace assets"):
                    research_http._workspace_assets()
        asset.write_bytes(ASSETS[asset.name])
        (self.bundled / "unrelated.txt").touch()
        with self.assertRaisesRegex(ConfigurationError, "Packaged research workspace assets"):
            research_http._workspace_assets()

    def test_dangling_packaged_directory_cannot_trigger_checkout_fallback(self) -> None:
        self._checkout()
        self._symlink(self.bundled, self.root / "missing", directory=True)
        with self.assertRaisesRegex(ConfigurationError, "Packaged research workspace assets"):
            research_http._workspace_assets()

    def test_linked_asset_and_checkout_ancestor_are_refused(self) -> None:
        self._checkout()
        asset = self.dist / "workspace.js"
        asset.unlink()
        target = self.root / "outside.js"
        target.write_bytes(ASSETS[asset.name])
        self._symlink(asset, target)
        with self.assertRaisesRegex(ConfigurationError, "Build the research workspace in web/dist"):
            research_http._workspace_assets()
        asset.unlink()
        asset.write_bytes(ASSETS[asset.name])
        outside = self.root / "other-web"
        self.web.rename(outside)
        self._symlink(self.web, outside, directory=True)
        with self.assertRaisesRegex(ConfigurationError, "does not include the research workspace"):
            research_http._workspace_assets()
