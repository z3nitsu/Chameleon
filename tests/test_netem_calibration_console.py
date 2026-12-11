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
_LOOPBACK = _PREFIX + b"LOOPBACK_ONLY\r\n"
_RECORD = _PREFIX + b"EVIDENCE " + _EVIDENCE + b"\r\n"
_PASS = _PREFIX + b"PASS\n"
_POWEROFF = _PREFIX + b"POWEROFF\r\n"
_TRANSCRIPT = _LOOPBACK + _RECORD + _PASS + _POWEROFF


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
        raw = (
            b"guest boot\r\n" + _LOOPBACK + b"unrelated kernel notice\n" + _RECORD + _PASS
            + b"embedded marker text: " + _POWEROFF + _POWEROFF + b"guest shutdown\r\n"
        )
        report = self.report(raw)
        self.assertEqual(report, {"scope": "guest-netem-calibration", "console_sha256": sha256(raw).hexdigest()})
        self.verify.assert_called_once_with(_EVIDENCE)
        with self.assertRaisesRegex(NetemCalibrationError, "recorded digest"):
            verify_netem_calibration_console(self.console, sha256="a" * 64)

    def test_refuses_any_missing_duplicated_or_out_of_order_record(self):
        records = (_LOOPBACK, _RECORD, _PASS, _POWEROFF)
        for index, record in enumerate(records):
            for replacement in (b"", record * 2):
                with self.subTest(record=record, replacement=replacement):
                    changed = b"".join(records[:index] + (replacement,) + records[index + 1:])
                    with self.assertRaisesRegex(NetemCalibrationError, "records in order"):
                        self.report(changed)
        with self.assertRaisesRegex(NetemCalibrationError, "records in order"):
            self.report(_LOOPBACK + _RECORD + _POWEROFF + _PASS)
        self.verify.assert_not_called()

    def test_refuses_extra_malformed_refused_and_truncated_markers(self):
        for raw in (
            _TRANSCRIPT + _PREFIX + b"FAIL POWEROFF\n",
            _PREFIX + b"REFUSED GUEST_GUARD\n" + _TRANSCRIPT,
            _TRANSCRIPT + _PREFIX + b"UNKNOWN\n",
            _TRANSCRIPT + _PREFIX.rstrip() + b"\n",
            _TRANSCRIPT + _PREFIX.replace(b"_V1", b"_V2") + b"PASS\n",
            _TRANSCRIPT + _PREFIX + b"PASS",
            _TRANSCRIPT + b"CHAMELEON_NETEM_QUALIF",
            _TRANSCRIPT + b"CHAMELEON_NETEM_QUALIF\n",
            _TRANSCRIPT.rstrip(b"\n"),
            _LOOPBACK + _PREFIX + b"EVIDENCE \n" + _PASS + _POWEROFF,
        ):
            with self.subTest(raw=raw), self.assertRaisesRegex(NetemCalibrationError, "records in order"):
                self.report(raw)
        self.verify.assert_not_called()
