# SPDX-License-Identifier: GPL-3.0-or-later

import json
import unittest
from base64 import b64encode

from chameleon.smoke_capture import MAX_WAIT_BYTES
from chameleon.smoke_wait import SmokeWaitError, WaitOutcome, decode_smoke_wait


def receipt(**fields: object) -> bytes:
    return json.dumps({
        "schema_version": 1, "wrapper": "strace", "outcome": "exited",
        "returncode": 0, "stderr_base64": "", "stderr_omission": None,
    } | fields, separators=(",", ":")).encode()


class SmokeWaitTests(unittest.TestCase):
    def test_direct_child_status_and_diagnostic_bytes_are_preserved(self) -> None:
        stderr = b"strace diagnostic \xff\n"
        result = decode_smoke_wait(receipt(returncode=1, stderr_base64=b64encode(stderr).decode()))
        self.assertIs(result.outcome, WaitOutcome.EXITED)
        self.assertEqual((result.returncode, result.stderr, result.stderr_omission), (1, stderr, None))
        self.assertFalse(hasattr(result, "fixture_exit_code"))

    def test_signal_timeout_limit_and_unavailable_remain_distinct(self) -> None:
        records = (
            (dict(outcome="signaled", returncode=-9), WaitOutcome.SIGNALED, -9),
            (dict(outcome="timed-out", returncode=None), WaitOutcome.TIMED_OUT, None),
            (dict(outcome="capture-limit", returncode=-9, stderr_base64=None, stderr_omission="limit"),
             WaitOutcome.CAPTURE_LIMIT, -9),
            (dict(outcome="unavailable", returncode=None, stderr_base64=None, stderr_omission="unavailable"),
             WaitOutcome.UNAVAILABLE, None),
        )
        for values, outcome, returncode in records:
            with self.subTest(outcome=outcome):
                result = decode_smoke_wait(receipt(**values))
                self.assertIs(result.outcome, outcome)
                self.assertEqual(result.returncode, returncode)
                self.assertEqual(result.stderr_omission, values.get("stderr_omission"))

    def test_invalid_fields_and_supervisor_inconsistencies_are_refused(self) -> None:
        for values in (
            dict(schema_version=True), dict(wrapper="python"), dict(extra=None), dict(returncode=True),
            dict(returncode=256), dict(outcome="signaled", returncode=0),
            dict(outcome="signaled", returncode=-65), dict(outcome="exited", returncode=None),
            dict(outcome="timed-out", stderr_base64=None, stderr_omission="limit"),
            dict(outcome="unavailable", returncode=None), dict(stderr_base64=None),
            dict(stderr_base64="YR=="), dict(stderr_base64="$#"),
        ):
            with self.subTest(values=values), self.assertRaises(SmokeWaitError):
                decode_smoke_wait(receipt(**values))

    def test_duplicate_fields_and_transport_caps_are_refused(self) -> None:
        duplicate = receipt().replace(b'"wrapper":', b'"wrapper":"strace","wrapper":')
        for raw in (duplicate, b" " * (MAX_WAIT_BYTES + 1), receipt(stderr_base64="YQ==" * 684)):
            with self.subTest(size=len(raw)), self.assertRaises(SmokeWaitError):
                decode_smoke_wait(raw)

    def test_unavailable_receipt_may_name_a_known_failure_stage(self) -> None:
        fields = dict(outcome="unavailable", returncode=None, stderr_base64=None, stderr_omission="unavailable")
        failure = dict(stage="launch", kind="os-error", errno=2)
        self.assertIsNone(decode_smoke_wait(receipt(**fields)).failure)
        result = decode_smoke_wait(receipt(**fields, failure=failure))
        self.assertEqual((result.failure.stage, result.failure.kind, result.failure.errno), ("launch", "os-error", 2))
        for raw in (
            receipt(failure=failure),
            receipt(**fields, failure=dict(failure, stage="unreviewed")),
            receipt(**fields, failure=dict(failure, errno=True)),
            receipt(**fields, failure=dict(failure, kind="layout")),
            receipt(**fields, failure=None),
        ):
            with self.subTest(raw=raw), self.assertRaises(SmokeWaitError):
                decode_smoke_wait(raw)
