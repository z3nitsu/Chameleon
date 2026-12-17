# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise interruption receipt admission and the read-only command boundary."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import paired_cli, paired_interruption_receipt as verifier, paired_lab_config
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.controller_status import _CONTROLLER_DB
from chameleon.network_smoke_store import TRANSPORT_PCAP_ARTIFACT
from chameleon.paired_state import _ANALYSIS_DB, _PAIRED_RUN_DB, _SIMULATOR_DB
import test_paired_interruption_integration as scripted
import test_paired_interruption_prefix as packets
import test_paired_lab_config as enrollment


class ReceiptAdmissionTests(unittest.TestCase):
    def setUp(self):
        fixture = packets.PairedInterruptionPrefixTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.lab = fixture.lab
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.receipt = self.root / "receipt.json"
        self.receipt.touch(mode=0o600)
        self.report = {
            "schema_version": 1, "scope": "paired-packet-interruption", "ok": True,
            "deployment_sha256": self.lab.sha256, "fixture_sha256": self.lab.run_spec.fixture_sha256,
            "world_sha256": self.lab.world.sha256, "reference": "a" * 32, "reference_manifest_sha256": "b" * 64,
            "reference_verified_after_cleanup": True, "idle_verified_after_cleanup": True,
            "run_id": "c" * 32, "manifest_sha256": "d" * 64,
        }
        self.enterContext(patch.object(verifier, "_protected_directory", side_effect=AssertionError("read state")))

    def refuse(self, raw, *, pin=None, path=None):
        self.receipt.write_bytes(raw)
        digest = sha256(raw).hexdigest() if pin is None else pin
        with self.assertRaises(ConfigurationError) as caught:
            verifier.verify_paired_interruption(
                self.root, self.lab, receipt=path or self.receipt, receipt_sha256=digest,
            )
        self.assertNotIn("private-marker", str(caught.exception))
        self.assertNotIn(str(self.root), str(caught.exception))

    def test_rejects_invalid_pins_unsafe_framing_and_malformed_reports_before_inspecting_state(self):
        raw = verifier._frame(self.report)
        for pin in ("", "z" * 64, "A" * 64, "0" * 64, True):
            with self.subTest(pin=pin):
                self.refuse(raw, pin=pin)
        for payload in (
            b"", b"\xff", b"[]", b" " * (verifier._LIMIT + 1), b'{"private-marker":0,"private-marker":1}',
            b'{"private-marker":1e309}', raw[:-1], raw + b"\n", raw[:-1] + b"\r\n", b" " + raw,
        ):
            with self.subTest(size=len(payload)):
                self.refuse(payload)

    def test_rejects_wrong_deployment_aliases_and_ambiguous_versions_before_reading_journals(self):
        for change in (
            {"scope": "other"}, {"ok": 1}, {"schema_version": True}, {"schema_version": 2}, {"schema_version": 3},
            {"tap_features": {}}, {"reference": self.report["run_id"]}, {"reference": "../private-marker"},
            {"reference_manifest_sha256": self.report["manifest_sha256"]}, {"manifest_sha256": None},
            {"world_sha256": "a" * 64}, {"deployment_sha256": "a" * 64}, {"fixture_sha256": "a" * 64},
            {"reference_verified_after_cleanup": False}, {"idle_verified_after_cleanup": 1},
        ):
            with self.subTest(change=change):
                self.refuse(verifier._frame(self.report | change))

    def test_required_tap_observations_refuse_legacy_receipts_before_opening_state(self):
        raw = verifier._frame(self.report)
        self.receipt.write_bytes(raw)
        for value in (True, 1, None, "true"):
            message = "lacks required TAP" if value is True else "boolean"
            with self.subTest(value=value), self.assertRaisesRegex(ConfigurationError, message):
                verifier.verify_paired_interruption(
                    self.root, self.lab, receipt=self.receipt, receipt_sha256=sha256(raw).hexdigest(),
                    require_tap_features=value,
                )

    def test_rejects_linked_receipts(self):
        alias = self.root / "private-marker"
        alias.hardlink_to(self.receipt)
        self.refuse(verifier._frame(self.report), path=alias)

    @unittest.skipUnless(sys.platform == "linux", "Linux operator-file protection")
    def test_rejects_writable_and_redirected_receipts(self):
        raw = verifier._frame(self.report)
        self.receipt.chmod(0o666)
        self.refuse(raw)
        self.receipt.chmod(0o600)
        alias = self.root / "private-marker"
        alias.symlink_to(self.receipt)
        self.refuse(raw, path=alias)
        self.root.chmod(0o777)
        self.refuse(raw)


class InterruptionCommandTests(unittest.TestCase):
    def test_command_reads_quiescent_backup_and_detects_in_place_changes(self):
        case = scripted.PairedInterruptionIntegrationTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        report = case._qualify(observe_taps=True)
        receipt, pin = case._receipt(report)
        inputs = enrollment.PairedLabConfigTests()
        inputs.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        inputs.reads = []
        inputs._populate(lab=case.scenario.lab, native=sys.platform == "linux")
        if sys.platform != "linux":
            self.enterContext(patch.object(paired_lab_config, "_require_linux"))
            self.enterContext(patch.object(paired_lab_config, "_read_operator_file", side_effect=inputs._read))
        self.enterContext(patch.object(paired_cli, "PairedNetworkSmokeSession", side_effect=AssertionError("live session")))
        backup = Path(self.enterContext(TemporaryDirectory())).resolve()
        for name in (_CONTROLLER_DB, _PAIRED_RUN_DB, _ANALYSIS_DB, _SIMULATOR_DB):
            (backup / name).write_bytes((case.scenario.root / name).read_bytes())
            (backup / name).chmod(0o600)
        argv = [
            "paired", "verify-interruption", "--lab", str(Path(inputs.prefix) / "pair.json"), "--state", str(backup),
            "--evidence-root", str(case.scenario.evidence), "--receipt", str(receipt), "--receipt-sha256", pin,
        ]

        def invoke(options, expected):
            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = main(options)
            self.assertEqual(code, expected, stderr.getvalue())
            output, empty = (stdout, stderr) if not expected else (stderr, stdout)
            self.assertEqual(empty.getvalue(), "")
            self.assertNotIn(str(backup), output.getvalue())
            result = json.loads(output.getvalue())
            self.assertIs(result["ok"], expected == 0)
            return result

        reference = [
            "paired", "verify-startup", "--require-interruption-reference", "--lab", str(Path(inputs.prefix) / "pair.json"),
            "--state", str(backup), "--evidence-root", str(case.scenario.evidence), "--run", report["reference"],
            "--manifest-sha256", report["reference_manifest_sha256"],
        ]
        checked = invoke(reference, 0)
        self.assertIs(checked["live_provider_checked"], False)
        self.assertEqual(checked["run_id"], report["reference"])
        self.assertEqual(checked["manifest_sha256"], report["reference_manifest_sha256"])
        capture = checked["interruption_reference"]
        self.assertEqual(capture["dns"], "corroborated")
        self.assertIs(capture["include_tcp"], True)
        self.assertGreater(capture["packet_records"], 2)
        self.assertEqual(capture["packet_records"], capture["kernel_packets"])
        self.assertEqual(capture["kernel_drops"], 0)
        pcap = case.scenario.evidence / report["reference"] / f"artifact-{TRANSPORT_PCAP_ARTIFACT}.raw"
        self.assertEqual(capture["pcap_sha256"], sha256(pcap.read_bytes()).hexdigest())
        invoke(reference[:-1] + ["0" * 64], 1)
        invoke(reference[:-3] + [report["run_id"], "--manifest-sha256", report["manifest_sha256"]], 1)
        result = invoke(argv, 0)
        strict = invoke([*argv, "--require-tap-features"], 0)
        self.assertEqual(strict, result | {"tap_features_required": True})
        legacy = report.copy()
        legacy.pop("tap_features")
        legacy["schema_version"] = 1
        plain_path, plain_pin = case._receipt(legacy)
        plain = argv[:-3] + [str(plain_path), "--receipt-sha256", plain_pin]
        self.assertIs(invoke(plain, 0)["tap_features_recorded"], False)
        self.assertIn("lacks required TAP", invoke([*plain, "--require-tap-features"], 1)["error"])
        self.assertEqual(result["reference"], report["reference"])
        self.assertEqual(result["run_id"], report["run_id"])
        self.assertEqual(result["tap_features"], report["tap_features"])
        self.assertLess(result["reference_last_sequence"], result["interruption_first_sequence"])
        self.assertIs(result["live_provider_checked"], False)
        self.assertNotIn("idle_verified_after_cleanup", result)
        invoke(argv[:-1] + ["0" * 64], 1)

        def changed(*args):
            path = backup / _ANALYSIS_DB
            info = path.stat()
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + 2_000_000_000))
            return result

        with patch.object(verifier, "_corroborate", side_effect=changed):
            self.assertIn("journals changed", invoke(argv, 1)["error"])
        (backup / (_SIMULATOR_DB + "-wal")).touch()
        invoke(argv, 1)
