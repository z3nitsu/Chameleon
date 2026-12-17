# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only admission checks on a separately provisioned, powered-off domain."""

from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.device_refusal_capture import check_device_refusal
from chameleon.device_refusal_evidence import validate_reviewed_provider
from chameleon.direct_log_provider import MONOLITHIC_ARGV_SHA256
from chameleon.evidence_manifest import EvidenceError


def _provider(raw: str) -> tuple[int, int, str, str]:
    pins = json.loads(raw)
    if type(pins) is not list:
        raise EvidenceError("The native device test requires a provider pin array")
    return validate_reviewed_provider(tuple(pins))


class ProviderInputTests(unittest.TestCase):
    def test_native_check_requires_the_independent_daemon_pins(self):
        valid = [411, 567, "a" * 64, MONOLITHIC_ARGV_SHA256]
        self.assertEqual(_provider(json.dumps(valid)), tuple(valid))
        for invalid in (None, {}, [], valid[:-1], ["411", *valid[1:]], [*valid[:3], "c" * 64]):
            with self.assertRaises(EvidenceError):
                _provider(json.dumps(invalid))


@unittest.skipUnless(
    sys.platform == "linux" and os.environ.get("CHAMELEON_NATIVE_DEVICE_BASELINE"),
    "requires one authorized powered-off domain on a private monolithic provider",
)
class NativeDeviceRefusalTests(unittest.TestCase):
    def test_enrolled_device_case(self):
        retain = os.environ.get("CHAMELEON_NATIVE_DEVICE_RECEIPT") == "1"
        if retain:
            self.assertFalse(sys.stdout.isatty(), "Redirect the private receipt to a protected file")
        case = os.environ["CHAMELEON_NATIVE_DEVICE_CASE"]
        provider = _provider(os.environ["CHAMELEON_NATIVE_DEVICE_PROVIDER"])
        with TemporaryDirectory() as temporary:
            path = Path(temporary).resolve() / "observation.json"
            summary = check_device_refusal(
                baseline_path=os.environ["CHAMELEON_NATIVE_DEVICE_BASELINE"],
                endpoint_path=os.environ["CHAMELEON_NATIVE_DEVICE_ENDPOINT"],
                socket_id=os.environ["CHAMELEON_NATIVE_DEVICE_SOCKET_ID"], case=case,
                domain_sha256=os.environ["CHAMELEON_NATIVE_DEVICE_XML_SHA256"],
                share_path=os.environ.get("CHAMELEON_NATIVE_DEVICE_SHARE"),
                receipt_path=str(path), operator_authorized=True, reviewed_provider=provider,
            )
            receipt = path.read_bytes()
        self.assertIs(summary["ok"], True)
        self.assertIs(summary["live_containment_verified"], False)
        self.assertEqual(summary["receipt_sha256"], sha256(receipt).hexdigest())
        self.assertIs(summary["reviewed_provider_verified"], True)
        row = json.loads(receipt)
        self.assertEqual(row["schema_version"], 2)
        self.assertEqual(tuple(row["provider"][key] for key in (
            "pid", "start_ticks", "executable_sha256", "argv_sha256",
        )), provider)
        self.assertEqual((row["case"], row["domain_sha256"]), (case, os.environ["CHAMELEON_NATIVE_DEVICE_XML_SHA256"]))
        self.assertEqual(len(row["rejected"]), 0 if case == "clean" else 2)
        if retain:
            sys.stdout.buffer.write(receipt)
