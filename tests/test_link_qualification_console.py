# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.link_qualification_console import verify_link_qualification_console


_PREFIX = b"CHAMELEON_LINK_QUALIFICATION_V1 "
_RULESET = "ab" * 32
_STATUSES = (
    b"LOOPBACK_ONLY", b"RULESET_MATCHED " + _RULESET.encode("ascii"), b"ANALYSIS_TO_SIMULATOR_PASS",
    b"SIMULATOR_TO_ANALYSIS_PASS", b"HOOKS_MATCHED 11 5", b"PASS", b"POWEROFF",
)
_RECORDS = tuple(_PREFIX + status + b"\r\n" for status in _STATUSES)
_CONSOLE = b"kernel startup notice\n" + b"".join(_RECORDS) + b"reboot: Power down\r\n"


class LinkQualificationConsoleTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "bridge.raw"

    def verify(self, raw: bytes, *, ruleset: str = _RULESET):
        self.path.write_bytes(raw)
        return verify_link_qualification_console(self.path, sha256=sha256(raw).hexdigest(), ruleset_sha256=ruleset)

    def test_returns_exact_console_ranges_from_the_cli(self):
        self.path.write_bytes(_CONSOLE)
        output = StringIO()
        with redirect_stdout(output):
            code = main([
                "evidence", "verify-link-qualification", str(self.path), "--sha256", sha256(_CONSOLE).hexdigest(),
                "--ruleset-sha256", _RULESET,
            ])
        self.assertEqual(code, 0)
        report = json.loads(output.getvalue())
        self.assertTrue(report["ok"])
        self.assertEqual((report["scope"], report["ruleset_sha256"]), ("guest-link-qualification-console", _RULESET))
        self.assertEqual((report["hook_queries"], report["matched_hook_registrations"]), (11, 5))
        self.assertEqual(len(report["records"]), len(_RECORDS))
        for status, original in zip(_STATUSES, _RECORDS, strict=True):
            name = status.partition(b" ")[0].decode("ascii")
            span = report["records"][name]
            self.assertEqual(_CONSOLE[span["offset"]:span["offset"] + span["length"]], original)

    def test_requires_original_console_and_ruleset_pins(self):
        self.path.write_bytes(_CONSOLE)
        with self.assertRaisesRegex(ConfigurationError, "recorded digest"):
            verify_link_qualification_console(self.path, sha256="d" * 64, ruleset_sha256=_RULESET)
        with self.assertRaisesRegex(ConfigurationError, "ruleset"):
            self.verify(_CONSOLE, ruleset="d" * 64)

    def test_refuses_missing_reordered_malformed_or_failed_records_even_with_their_digest(self):
        cases = (
            b"".join(_RECORDS[:-1]),
            b"".join((*_RECORDS[:2], _RECORDS[3], _RECORDS[2], *_RECORDS[4:])),
            _CONSOLE.replace(b"HOOKS_MATCHED 11 5", b"HOOKS_MATCHED 11 4"),
            _CONSOLE + _PREFIX + b"FAIL POWEROFF\n",
            _CONSOLE + b"CHAMELEON_LINK_QUALIFICATION_V2 PASS\n",
            _CONSOLE + b"CHAMELEON_LINK_QUALIF",
            b"".join(_RECORDS).rstrip(b"\r\n"),
        )
        for raw in cases:
            with self.subTest(raw=raw[-60:]), self.assertRaises(ConfigurationError):
                self.verify(raw)
