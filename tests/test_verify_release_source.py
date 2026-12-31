# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare a pinned source download with a small independent Git checkout."""

from contextlib import redirect_stderr, redirect_stdout
import gzip
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools import verify_package_install as package, verify_release_source as source
from tools.verify_release import ReleaseVerificationError
from test_verify_package_install import _DIST, _WHEEL, _members, _wheel


VERSION = "0.8.0.dev0"
PREFIX = f"chameleon-{VERSION}/"


class ReleaseSourceTests(unittest.TestCase):
    def git(self, *args, data=None):
        return subprocess.run(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "core.autocrlf=false", "-c", "tar.umask=0002", *args],
            cwd=self.repo, input=data, capture_output=True, check=True, timeout=15,
        ).stdout

    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="private-source-"))).resolve()
        self.repo = root / "private-checkout"
        self.repo.mkdir(mode=0o700)
        self.archive = root / f"chameleon-{VERSION}.tar.gz"
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("GIT_")}
        env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
        self.enterContext(patch.dict(os.environ, env, clear=True))
        self.enterContext(patch.object(source, "_ROOT", self.repo))
        self.git("init", "--quiet", "--template=", "--object-format=sha1")
        files = {
            "pyproject.toml": f"[project]\nname = 'chameleon-research'\nversion = '{VERSION}'\n",
            ".gitignore": "*.private\n", "LICENSE": "fixture\n", "README.md": "project\n",
            "chameleon/__init__.py": "", "docs/guide.md": "reviewed $Format:%H$\n",
        }
        for name, text in files.items():
            path = self.repo / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(text.encode())
        self.git("add", ".")
        self.commit_archive()

    def commit_archive(self):
        self.git("commit", "--quiet", "-m", "Synthetic release")
        self.head = self.git("rev-parse", "HEAD").decode().strip()
        self.archive.write_bytes(self.export())
        self.archive.chmod(0o600)

    def export(self, *paths, prefix=PREFIX):
        return self.git("archive", "--format=tar.gz", "--prefix=" + prefix, self.head, *paths)

    def verify(self, **changes):
        options = dict(version=VERSION, commit=self.head, source_sha256=sha256(self.archive.read_bytes()).hexdigest())
        return source.verify_release_source(self.archive, **(options | changes))

    def test_verified_checkout_ignores_untracked_files_but_refuses_tracked_drift(self):
        (self.repo / "untracked.md").write_bytes(b"local")
        (self.repo / "notes.private").write_bytes(b"private-notes")
        result = self.verify()
        self.assertIs(result["ok"], True)
        self.assertEqual(result["scope"], "verified-release-source")
        self.assertEqual((result["version"], result["commit"], result["file_count"]), (VERSION, self.head, 6))
        self.assertEqual(result["source_sha256"], sha256(self.archive.read_bytes()).hexdigest())
        self.assertNotIn("private-", json.dumps(result))
        guide = self.repo / "docs/guide.md"
        guide.write_bytes(b"edited\n")
        self.assertRaises(ReleaseVerificationError, self.verify)
        self.git("add", "docs/guide.md")
        self.assertRaises(ReleaseVerificationError, self.verify)
        guide.unlink()
        self.assertRaises(ReleaseVerificationError, self.verify)

    def test_rehashed_substitution_omission_prefix_and_trailing_bytes_fail(self):
        original = self.archive.read_bytes()
        changed = gzip.decompress(original).replace(b"reviewed", b"modified")
        self.assertIn(b"modified $Format:%H$", changed)
        for raw in (gzip.compress(changed), self.export("--", ".", ":(exclude)docs/guide.md"),
                    self.export(prefix="other/"), original + b"extra"):
            self.archive.write_bytes(raw)
            self.assertRaises(ReleaseVerificationError, self.verify)

    def test_wheel_uses_one_verified_snapshot_even_with_clean_checkout_line_conversions(self):
        self.enterContext(patch.object(package, "_ROOT", self.repo))
        (self.repo / ".gitattributes").write_bytes(b"*.py text eol=lf\nLICENSE text eol=lf\n")
        main = self.repo / "chameleon/__main__.py"
        main.write_bytes(b"# synthetic fixture\r\n")
        (self.repo / "LICENSE").write_bytes(b"fixture\r\n")
        self.git("add", ".")
        self.commit_archive()
        self.assertEqual(self.git("status", "--porcelain"), b"")
        self.assertIn(b"\r\n", main.read_bytes())
        wheel = self.repo.parent / _WHEEL
        members = _members() | {f"{_DIST}/licenses/LICENSE": b"fixture\n"}
        wheel.write_bytes(_wheel(members))
        source_pin = self.archive, self.head, sha256(self.archive.read_bytes()).hexdigest()
        pin = sha256(wheel.read_bytes()).hexdigest()
        with self.assertRaises(package.PackageVerificationError):
            package.verify_package_install(wheel, archive_only=True, wheel_sha256=pin)
        with patch.object(source, "read_local_input", wraps=source.read_local_input) as reader:
            result = package.verify_package_install(wheel, archive_only=True, wheel_sha256=pin, source_archive=source_pin)
            reader.assert_called_once()
        self.assertEqual(result["source"], self.verify())
        self.assertIs(result["runtime_verified"], False)
        wheel.write_bytes(_wheel(members | {"chameleon/__main__.py": main.read_bytes()}))
        destination = self.repo.parent / "unused"
        with self.assertRaisesRegex(package.PackageVerificationError, "verified source archive"):
            package.verify_package_install(
                wheel, wheel_sha256=sha256(wheel.read_bytes()).hexdigest(), source_archive=source_pin, install_venv=destination,
            )
        self.assertFalse(destination.exists())

    def test_only_current_literal_head_exact_basename_and_independent_digest_pass(self):
        for commit in ("HEAD", self.head[:12], "a" * 40, self.head + "^{}"):
            self.assertRaises(ReleaseVerificationError, self.verify, commit=commit)
        self.assertRaises(ReleaseVerificationError, self.verify, source_sha256="0" * 64)
        other = self.repo.parent / "private-other.tar.gz"
        other.write_bytes(self.archive.read_bytes())
        other.chmod(0o600)
        self.assertRaises(ReleaseVerificationError, source.verify_release_source, other, version=VERSION,
                          commit=self.head, source_sha256=sha256(other.read_bytes()).hexdigest())
        self.git("commit", "--quiet", "--allow-empty", "-m", "New head, same tree")
        self.assertRaises(ReleaseVerificationError, self.verify)

    def test_cli_requires_each_pin_exactly_once(self):
        options = ["--version", VERSION, "--commit", self.head,
                   "--source-sha256", sha256(self.archive.read_bytes()).hexdigest()]
        with redirect_stdout(StringIO()) as out:
            self.assertEqual(source.main([str(self.archive), *options]), 0)
        self.assertEqual(json.loads(out.getvalue()), self.verify())
        for index in (0, 2, 4):
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                code = source.main([str(self.archive), *options, options[index], "private-duplicate"])
            self.assertEqual(code, 1)
            self.assertEqual(out.getvalue(), "")
            self.assertNotIn("private-", err.getvalue())

    def test_project_version_must_match_even_with_valid_archive_and_head(self):
        project = self.repo / "pyproject.toml"
        project.write_bytes(project.read_bytes().replace(VERSION.encode(), b"0.7.0"))
        self.git("add", "pyproject.toml")
        self.commit_archive()
        self.assertRaises(ReleaseVerificationError, self.verify)

    def test_export_attributes_cannot_omit_or_rewrite_a_tracked_document(self):
        for attribute in ("export-ignore", "export-subst"):
            with self.subTest(attribute=attribute):
                (self.repo / ".gitattributes").write_bytes(f"docs/guide.md {attribute}\n".encode())
                self.git("add", ".gitattributes")
                self.commit_archive()
                self.assertRaises(ReleaseVerificationError, self.verify)

    def test_git_symlink_mode_is_never_a_release_file(self):
        # Keep a clean checkout on both platforms without creating an operating system symlink.
        self.git("config", "--local", "core.symlinks", "false")
        target = self.git("hash-object", "-w", "--stdin", data=b"README.md").decode().strip()
        self.git("update-index", "--add", "--cacheinfo", f"120000,{target},private-link")
        self.git("checkout-index", "private-link")
        self.commit_archive()
        self.assertEqual(self.git("status", "--porcelain"), b"")
        self.assertRaises(ReleaseVerificationError, self.verify)

    def test_force_tracked_ignored_file_is_refused_without_leaking_paths(self):
        (self.repo / "private-data.private").write_bytes(b"private-body")
        self.git("add", "--force", "private-data.private")
        self.commit_archive()
        self.assertRaises(ReleaseVerificationError, self.verify)
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = source.main([str(self.archive), "--version", VERSION, "--commit", self.head,
                                "--source-sha256", sha256(self.archive.read_bytes()).hexdigest()])
        self.assertEqual(code, 1)
        self.assertEqual(out.getvalue(), "")
        self.assertTrue(err.getvalue())
        self.assertNotIn("private-", err.getvalue())

    def test_untracked_nested_override_cannot_hide_a_committed_private_file(self):
        (self.repo / "docs/private-data.private").write_bytes(b"private-body")
        self.git("add", "--force", "docs/private-data.private")
        self.commit_archive()
        (self.repo / "docs/.gitignore").write_bytes(b"!*.private\n")
        self.assertEqual(self.git("ls-files", "--cached", "--ignored", "--exclude-per-directory=.gitignore"), b"")
        self.assertRaises(ReleaseVerificationError, self.verify)

    def test_tracked_nested_ignore_rules_are_applied(self):
        (self.repo / "docs/.gitignore").write_bytes(b"guide.md\n")
        self.git("add", "docs/.gitignore")
        self.commit_archive()
        self.assertRaises(ReleaseVerificationError, self.verify)

    def test_hidden_tracked_drift_refuses_both_index_flags(self):
        path = self.repo / "docs/guide.md"
        saved = path.read_bytes()
        for flag in ("assume-unchanged", "skip-worktree"):
            with self.subTest(flag=flag):
                self.git("update-index", "--" + flag, "docs/guide.md")
                path.write_bytes(b"private-hidden\n")
                self.assertRaises(ReleaseVerificationError, self.verify)
                path.write_bytes(saved)
                self.git("update-index", "--no-" + flag, "docs/guide.md")
