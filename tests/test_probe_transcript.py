# SPDX-License-Identifier: GPL-3.0-or-later

import unittest

from chameleon.probe_transcript import (
    MAX_PROBE_OUTPUT_BYTES,
    ProbeFinding,
    ProbeTranscriptError,
    decode_probe_transcript,
)

PREFIX = b"CHAMELEON_BLACKOUT_PROBE_V1 "


def output(result: bytes) -> bytes:
    return b"".join(PREFIX + text + b"\r\n" for text in (b"START", b"RESULT " + result, b"POWEROFF"))


class TranscriptTests(unittest.TestCase):
    def test_exact_guest_record_location_survives_other_console_text(self) -> None:
        data = b"kernel startup\n" + output(b"LOOPBACK_ONLY") + b"kernel shutdown\n"
        observation = decode_probe_transcript(data)
        self.assertIs(observation.finding, ProbeFinding.LOOPBACK_ONLY)
        self.assertEqual(data[observation.offset:observation.offset + observation.length], PREFIX + b"RESULT LOOPBACK_ONLY\r\n")

    def test_negative_and_indeterminate_are_retained_as_reported(self) -> None:
        self.assertIs(decode_probe_transcript(output(b"UNEXPECTED_INTERFACE")).finding, ProbeFinding.UNEXPECTED_INTERFACE)
        self.assertIs(decode_probe_transcript(output(b"INDETERMINATE")).finding, ProbeFinding.INDETERMINATE)

    def test_incomplete_failed_and_ambiguous_sequences_are_rejected(self) -> None:
        valid = output(b"LOOPBACK_ONLY")
        for data in (
            b"",
            valid[:-1],
            valid.replace(b"LOOPBACK_ONLY", b"SCANNED"),
            valid.replace(b"START", b"RESULT LOOPBACK_ONLY"),
            valid + PREFIX + b"POWEROFF_FAILED\n",
            valid + valid,
            valid + bytes(MAX_PROBE_OUTPUT_BYTES),
        ):
            with self.subTest(data=data[:96]), self.assertRaises(ProbeTranscriptError):
                decode_probe_transcript(data)
