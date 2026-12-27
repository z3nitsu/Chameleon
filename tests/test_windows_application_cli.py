# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the offline Windows application command without launching an image."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import platform
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from test_windows_application import pe_image


class WindowsApplicationCommandTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = self.directory / "private-application.exe"

    def invoke(self, *options, expected=0):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                status = main(["windows", "inspect-application", str(self.source), *options])
            except SystemExit as exc:
                status = exc.code
        self.assertEqual(status, expected, stderr.getvalue())
        self.assertNotIn("private-", stdout.getvalue() + stderr.getvalue())
        if expected:
            self.assertFalse(stdout.getvalue())
            for value in options:
                if len(value) == 64:
                    self.assertNotIn(value, stderr.getvalue())
            if status == 1:
                self.assertIs(json.loads(stderr.getvalue())["ok"], False)
        else:
            self.assertFalse(stderr.getvalue())
            return json.loads(stdout.getvalue())

    def test_binds_all_bytes_and_rejects_ambiguous_options(self):
        raw = pe_image() + b"private-trailing-data"
        self.source.write_bytes(raw)
        option = "--application-sha256"
        pin = sha256(raw).hexdigest()
        result = self.invoke(option, pin)
        self.assertEqual(result["application"]["sha256"], pin)
        self.assertEqual(result["application"]["bytes"], len(raw))
        self.assertFalse(result["execution_allowed"])
        self.assertFalse(result["guest_started"])
        self.assertEqual(tuple(self.directory.iterdir()), (self.source,))
        self.assertEqual(self.source.read_bytes(), raw)
        self.invoke(expected=2)
        self.invoke(option, pin, option, pin, expected=2)
        self.invoke("--application-sha", pin, expected=2)
        self.invoke(option, pin, "--private-option", expected=2)
        self.source.write_bytes(raw[:-1] + b"x")
        self.invoke(option, pin, expected=1)
        self.source.write_bytes(b"not an application")
        self.invoke(option, sha256(self.source.read_bytes()).hexdigest(), expected=1)

    @unittest.skipUnless(
        sys.platform == "win32" and platform.machine().lower() in ("amd64", "x86_64") and sys.maxsize > 2**32,
        "native Windows x64 interpreter",
    )
    def test_reads_a_private_copy_of_the_running_interpreter_as_data(self):
        raw = Path(sys.executable).read_bytes()
        self.source.write_bytes(raw)
        result = self.invoke("--application-sha256", sha256(raw).hexdigest())
        self.assertEqual(result["application"]["architecture"], "x86_64")
        self.assertEqual(result["application"]["bytes"], len(raw))
        self.assertEqual(self.source.read_bytes(), raw)
