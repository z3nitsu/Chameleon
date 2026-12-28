# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import sys
import sysconfig
from tempfile import TemporaryDirectory
import tomllib
import unittest
from unittest.mock import patch

import chameleon
from chameleon import __main__ as cli


_PROJECT = Path(__file__).resolve().parents[1] / "pyproject.toml"
_VERSION = tomllib.loads(_PROJECT.read_text(encoding="utf-8"))["project"]["version"]
_STEM = f"chameleon_research-{_VERSION}"
_PIN = "ab" * 32
_OTHER = "cd" * 32


class InstallationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.venv = self.root / "private-venv"
        self.site = Path(sysconfig.get_path(
            "purelib", scheme="venv", vars={"base": str(self.venv), "platbase": str(self.venv)}
        ))
        package = self.site / "chameleon"
        package.mkdir(parents=True)
        executable = self.venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        executable.parent.mkdir()
        executable.touch()
        self.enterContext(patch.object(sys, "prefix", str(self.venv)))
        self.enterContext(patch.object(sys, "executable", str(executable)))
        for module, name in ((chameleon, "__init__.py"), (cli, "__main__.py")):
            path = package / name
            path.touch()
            self.enterContext(patch.object(module, "__file__", str(path)))

        self.record = self.site / f"{_STEM}.dist-info" / "direct_url.json"
        self.record.parent.mkdir()
        self.archive = {"hashes": {"sha256": _PIN}, "hash": f"sha256={_PIN}"}
        self.write_record()

    def write_record(self):
        url = f"file:///private-source/{_STEM}-py3-none-any.whl"
        self.record.write_text(json.dumps({"archive_info": self.archive, "url": url}), encoding="utf-8")

    def invoke(self, pin=_PIN):
        self.stdout, self.stderr = StringIO(), StringIO()
        with redirect_stdout(self.stdout), redirect_stderr(self.stderr):
            return cli.main(["check-install", "--venv", str(self.venv), "--wheel-sha256", pin])

    def assert_refused(self, pin=_PIN):
        self.assertEqual(self.invoke(pin), 1)
        self.assertEqual(self.stdout.getvalue(), "")
        error = self.stderr.getvalue()
        self.assertIs(json.loads(error)["ok"], False)
        for private in (self.root.name, "private-venv", "private-source", _PIN, _OTHER):
            self.assertNotIn(private, error)

    def test_matching_runtime_with_optional_legacy_hash(self):
        for legacy in (True, False):
            with self.subTest(legacy=legacy):
                if not legacy:
                    del self.archive["hash"]
                    self.write_record()
                self.assertEqual(self.invoke(), 0, self.stderr.getvalue())
                self.assertEqual(self.stderr.getvalue(), "")
                result = json.loads(self.stdout.getvalue())
                self.assertIs(result["ok"], True)
                self.assertEqual(result["scope"], "installed-runtime")
                self.assertEqual(result["version"], _VERSION)
                self.assertEqual(result["wheel_sha256"], _PIN)

    def test_wrong_runtime(self):
        for owner, attr in ((sys, "prefix"), (sys, "executable"), (chameleon, "__file__"), (cli, "__file__")):
            other = self.root / ("other-" + Path(getattr(owner, attr)).name)
            if attr == "prefix":
                other.mkdir()
            else:
                other.touch()
            with self.subTest(module=owner.__name__, attr=attr), patch.object(owner, attr, str(other)):
                self.assert_refused()

    def test_wrong_pin(self):
        self.assert_refused(_OTHER)

    def test_missing_pip_record(self):
        self.record.unlink()
        self.assert_refused()

    def test_ambiguous_distribution(self):
        duplicate = self.site / "chameleon_research-0.0.1.dist-info"
        duplicate.mkdir()
        (duplicate / self.record.name).write_bytes(self.record.read_bytes())
        self.assert_refused()

    def test_duplicate_json_key_even_when_last_hash_matches(self):
        raw = self.record.read_text(encoding="utf-8")
        self.record.write_text(raw.replace('"sha256":', f'"sha256":"{_OTHER}","sha256":'), encoding="utf-8")
        self.assert_refused()

    def test_inconsistent_legacy_hash(self):
        self.archive["hash"] = f"sha256={_OTHER}"
        self.write_record()
        self.assert_refused()

    def test_wrong_wheel_source_or_filename(self):
        raw = self.record.read_text(encoding="utf-8")
        for original, replacement in (("file:///", "https://"), (_STEM, "unrelated"), ("hashes", "digests")):
            with self.subTest(original=original):
                self.record.write_text(raw.replace(original, replacement), encoding="utf-8")
                self.assert_refused()

    def test_duplicate_venv_option_does_not_expose_the_path(self):
        with redirect_stderr(StringIO()) as err, self.assertRaises(SystemExit) as caught:
            cli.main(["check-install", "--venv", str(self.venv), "--venv", "other", "--wheel-sha256", _PIN])
        self.assertEqual(caught.exception.code, 2)
        self.assertNotIn(self.venv.name, err.getvalue())

    def test_missing_required_arguments(self):
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as caught:
            cli.main(["check-install"])
        self.assertEqual(caught.exception.code, 2)
