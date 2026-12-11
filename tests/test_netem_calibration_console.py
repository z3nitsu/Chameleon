# SPDX-License-Identifier: GPL-3.0-or-later

from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.netem_calibration import NetemCalibrationError
from chameleon.netem_calibration_console import CALIBRATION_CONSOLE_MARKER, verify_netem_calibration_console


_PREFIX = CALIBRATION_CONSOLE_MARKER.encode("ascii") + b" "
_EVIDENCE = b'{"schema_version":1}'
_RECORD = _PREFIX + b"EVIDENCE " + _EVIDENCE + b"\r\n"
_PASS = _PREFIX + b"PASS\n"


class NetemCalibrationConsoleTests(unittest.TestCase):
    def setUp(self):
        self.console = Path(self.enterContext(TemporaryDirectory())) / "serial.raw"
        self.verify = self.enterContext(patch(
            "chameleon.netem_calibration_console.verify_netem_calibration",
            return_value={"scope": "guest-netem-calibration"},
        ))

    def report(self, raw: bytes):
        self.console.write_bytes(raw)
        return verify_netem_calibration_console(self.console, sha256=sha256(raw).hexdigest())

    def test_pins_full_console_and_preserves_canonical_evidence_bytes(self):
        raw = b"guest boot\r\n" + _RECORD + _PASS + b"guest shutdown\r\n"
        report = self.report(raw)
        self.assertEqual(report, {"scope": "guest-netem-calibration", "console_sha256": sha256(raw).hexdigest()})
        self.verify.assert_called_once_with(_EVIDENCE)
        with self.assertRaisesRegex(NetemCalibrationError, "recorded digest"):
            verify_netem_calibration_console(self.console, sha256="a" * 64)

    def test_refuses_ambiguous_or_incomplete_terminal_records(self):
        for raw in (_PASS + _RECORD, _RECORD, _RECORD * 2 + _PASS, _RECORD + _PASS * 2,
                    _RECORD + _PASS + _PREFIX + b"FAIL POWEROFF\n", _RECORD + _PASS.rstrip(b"\n")):
            with self.subTest(raw=raw), self.assertRaisesRegex(NetemCalibrationError, "terminal pass"):
                self.report(raw)
        self.verify.assert_not_called()
