# SPDX-License-Identifier: GPL-3.0-or-later
"""Check one-shot dispatch boundaries separately from packet and journal verification."""

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch, sentinel

from chameleon.config import ConfigurationError
from chameleon.controller import Budget, RunCancelled
from chameleon.controller_status import ControllerStatus
from chameleon.paired_idle_preflight import PairedIdlePreflight
from chameleon.paired_network_smoke_session import PairedEvidenceLocation
from tools import qualify_paired_interruption as tool
from test_libvirt_control import STORAGE
import test_paired_interruption_prefix as packets


class PairedInterruptionQualificationTests(unittest.TestCase):
    def setUp(self):
        fixture = packets.PairedInterruptionPrefixTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        self.lab, self.prefix = fixture.lab, fixture.sample
        self.reference, self.pin = "b" * 32, "c" * 64
        self.state, self.path = Path("state"), Path("lab.json")
        self.cli = ["--lab", str(self.path), "--state", str(self.state), "--reference", self.reference,
                    "--manifest-sha256", self.pin, "--authorize-packet-interruption"]
        self.record = SimpleNamespace(run_id=self.prefix.run_id)
        self.location = PairedEvidenceLocation(self.state / "evidence", sentinel.state, sentinel.directory)
        self.idle = PairedIdlePreflight(
            self.lab.sha256, sentinel.provider, sentinel.link, STORAGE, replace(STORAGE, inode=STORAGE.inode + 1),
            sentinel.analysis_boot, sentinel.simulator_boot,
        )
        self.settled = ControllerStatus("no-pending-run", "not-observed", None, None)
        self.enterContext(patch.object(tool, "sys", SimpleNamespace(platform="linux")))
        self.load = self.enterContext(patch.object(tool, "load_paired_lab", return_value=self.lab))
        self.session = self.enterContext(patch.object(tool, "PairedNetworkSmokeSession", autospec=True))
        self.active = self.session.return_value
        self.active.existing_evidence.return_value = self.location
        self.active.run.side_effect = self.dispatch
        self.inspect = self.enterContext(patch.object(tool, "inspect_controller_status", return_value=self.settled))
        self.probe = self.enterContext(patch.object(tool, "inspect_idle_paired_lab", return_value=self.idle))
        self.read = self.enterContext(patch.object(tool, "_verify_reference"))
        self.verify = self.enterContext(patch.object(tool, "_verify_run", return_value={"run_id": self.record.run_id}))

    def dispatch(self, *, cancellation, on_packet_checkpoint):
        with self.assertRaises(RunCancelled):
            on_packet_checkpoint(self.prefix, Budget(self.prefix.run_id, monotonic() + 60, cancellation))
        return self.record

    def qualify(self, **changes):
        options = dict(reference=self.reference, manifest_sha256=self.pin, operator_authorized=True)
        return tool.qualify(self.path, self.state, **(options | changes))

    def test_dispatch_once_bracketed_by_reference_and_idle_checks(self):
        final = replace(self.idle.analysis_storage, allocated_bytes=STORAGE.allocated_bytes + 4096)
        self.probe.side_effect = [self.idle, replace(self.idle, analysis_storage=final)]
        report = self.qualify()
        self.assertTrue(report["ok"])
        self.assertEqual(report["reference_manifest_sha256"], self.pin)
        self.session.assert_called_once_with(self.lab, self.state, operator_authorized=True, capture_dns=True)
        self.active.run.assert_called_once()
        self.verify.assert_called_once_with(self.state, self.location.root, self.lab, self.record, self.prefix)
        self.assertEqual(self.read.call_count, 2)
        for call in self.read.call_args_list:
            self.assertEqual(call.args, (self.state, self.location.root, self.lab, self.reference, self.pin))
        self.assertEqual(self.probe.call_count, 2)
        for call in self.probe.call_args_list:
            self.assertIs(call.kwargs["operator_authorized"], True)
            call.args[1].check()

    def test_authorization_platform_and_pin_checked_before_reading_enrollment(self):
        for options in ({"operator_authorized": False}, {"operator_authorized": 1}, {"reference": "../run"},
                        {"manifest_sha256": None}, {"manifest_sha256": "C" * 64}):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.qualify(**options)
        with patch.object(tool.sys, "platform", "win32"), self.assertRaises(ConfigurationError):
            self.qualify()
        with redirect_stderr(StringIO()):
            for flag in ([], ["--authorize"]):
                with self.assertRaises(SystemExit):
                    tool.main(self.cli[:-1] + flag)
        self.load.assert_not_called()

    def test_legacy_fixture_and_disputed_controller_lease_prevent_provider_access(self):
        self.load.return_value = self.fixture.legacy
        with self.assertRaises(ConfigurationError):
            self.qualify()
        self.session.assert_not_called()
        self.load.return_value = self.lab
        for status in (replace(self.settled, lease="unavailable"), replace(self.settled, lease="observed"),
                       replace(self.settled, status="publication-pending", record=self.record)):
            self.inspect.return_value = status
            with self.assertRaises(ConfigurationError):
                self.qualify()
        self.read.assert_not_called()
        self.probe.assert_not_called()
        self.active.run.assert_not_called()

    def test_failed_reference_or_replaced_evidence_prevents_dispatch(self):
        self.read.side_effect = ConfigurationError("unmatched reply")
        with self.assertRaises(ConfigurationError):
            self.qualify()
        self.probe.assert_not_called()
        self.read.side_effect = None
        self.active.existing_evidence.side_effect = [self.location, replace(self.location, evidence_identity=sentinel.other)]
        with self.assertRaises(ConfigurationError):
            self.qualify()
        self.active.run.assert_not_called()

    def test_interruption_rejects_wrong_budget_deadline_external_signal_and_reuse(self):
        event = Event()
        hook = tool._InterruptAfterExchange(self.lab, event)
        current = Budget(self.prefix.run_id, monotonic() + 60, event)
        for budget, error in (
            (replace(current, cancellation=Event()), ConfigurationError),
            (replace(current, run_id=self.reference), ConfigurationError),
            (replace(current, deadline=0), TimeoutError),
        ):
            with self.assertRaises(error):
                hook(self.prefix, budget)
        event.set()
        with self.assertRaises(RunCancelled):
            hook(self.prefix, current)
        self.assertIsNone(hook.prefix)
        event.clear()
        with self.assertRaises(RunCancelled):
            hook(self.prefix, current)
        self.assertIs(hook.prefix, self.prefix)
        with self.assertRaises(ConfigurationError):
            hook(self.prefix, current)

    def test_wrong_role_disk_or_changed_provider_fails_readback_without_retry(self):
        for final in (
            replace(self.idle, simulator_storage=self.idle.analysis_storage),
            replace(self.idle, analysis_storage=replace(STORAGE, qcow2=replace(STORAGE.qcow2, snapshot_id="other"))),
            replace(self.idle, provider=sentinel.other),
        ):
            self.active.run.reset_mock()
            self.probe.side_effect = [self.idle, final]
            with self.assertRaises(tool._ReadbackFailure) as failed:
                self.qualify()
            self.assertEqual(failed.exception.run_id, self.record.run_id)
            self.active.run.assert_called_once()
            self.verify.assert_not_called()

    def test_no_trigger_still_checks_idle_and_reference_without_claiming_success(self):
        self.active.run.side_effect = None
        self.active.run.return_value = self.record
        with self.assertRaises(tool._ReadbackFailure):
            self.qualify()
        self.assertEqual((self.read.call_count, self.probe.call_count), (2, 2))
        self.verify.assert_not_called()
        self.active.run.assert_called_once()

    def test_readback_error_exposes_only_the_run_id_and_failure_category(self):
        self.read.side_effect = [None, ConfigurationError("private data")]
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(tool.main(self.cli), 1)
        self.assertEqual(json.loads(output.getvalue()), {
            "ok": False, "stage": "readback", "error": "ConfigurationError", "run_id": self.record.run_id,
        })
        self.active.run.assert_called_once()
