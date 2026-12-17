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
import test_paired_admission as admission
from test_paired_controller_cli import LINK_REQUIREMENTS, QUALIFICATION, QUALIFICATION_FLAGS, incomplete_qualification_flags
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
        self.base_cli = ["--lab", str(self.path), "--state", str(self.state), "--reference", self.reference,
                         "--manifest-sha256", self.pin, "--authorize-packet-interruption"]
        self.cli = [*QUALIFICATION_FLAGS, *self.base_cli]
        self.record = SimpleNamespace(run_id=self.prefix.run_id)
        topology = self.lab.analysis.topology
        feature = ("tx-checksum-ip-generic",)
        self.features = tool.PairedTapFeatures(
            topology.namespace, tool.TapFeatures(topology.analysis_ifindex, (), feature, (), ()),
            tool.TapFeatures(topology.simulator_ifindex, feature, feature, feature, ()),
        )
        self.sample = tool.LiveTapSample(self.record.run_id, 112, 115, 0, self.features)
        self.location = PairedEvidenceLocation(self.state / "evidence", sentinel.state, sentinel.directory)
        pair = admission.PairedAdmissionTests()
        self.addCleanup(pair.doCleanups)
        pair.setUp()
        self.idle = PairedIdlePreflight(
            self.lab.sha256, pair.provider, pair.before, STORAGE, replace(STORAGE, inode=STORAGE.inode + 1),
            pair.analysis.boot, pair.simulator.boot,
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
        self.tap = self.enterContext(patch.object(tool, "inspect_paired_tap_features", return_value=self.features))
        self.read = self.enterContext(patch.object(tool, "_verify_reference"))
        self.order = self.enterContext(patch.object(tool, "verify_interruption_order"))
        self.verify = self.enterContext(patch.object(tool, "_verify_run", return_value={"run_id": self.record.run_id}))

    def dispatch(self, *, cancellation, on_packet_checkpoint, on_tap_sample=None):
        if on_tap_sample is not None:
            self.assertEqual(self.tap.call_count, 1)
            on_tap_sample(self.sample)
            on_tap_sample(replace(self.sample, before_ns=132, after_ns=135, drained_records=2))
        with self.assertRaises(RunCancelled):
            on_packet_checkpoint(self.prefix, Budget(self.prefix.run_id, monotonic() + 60, cancellation))
        return self.record

    def qualify(self, **changes):
        options = dict(reference=self.reference, manifest_sha256=self.pin, operator_authorized=True, qualification=QUALIFICATION)
        return tool.qualify(self.path, self.state, **(options | changes))

    def test_dispatch_once_bracketed_by_reference_and_idle_checks(self):
        final = replace(self.idle.analysis_storage, allocated_bytes=STORAGE.allocated_bytes + 4096)
        self.probe.side_effect = [self.idle, replace(self.idle, analysis_storage=final)]
        report = self.qualify()
        self.assertTrue(report["ok"])
        self.assertEqual(report["schema_version"], 1)
        self.assertNotIn("tap_features", report)
        self.tap.assert_not_called()
        self.assertEqual(report["reference_manifest_sha256"], self.pin)
        self.session.assert_called_once_with(
            self.lab, self.state, operator_authorized=True, capture_dns=True, qualification=QUALIFICATION,
        )
        self.active.run.assert_called_once()
        self.verify.assert_called_once_with(
            self.state, self.location.root, self.lab, self.record, self.prefix, expected_idle=self.idle,
            reference_startup=self.read.return_value,
        )
        self.order.assert_called_once_with(self.state, self.reference, self.record.run_id)
        self.assertEqual(self.read.call_count, 2)
        for call in self.read.call_args_list:
            self.assertEqual(call.args, (self.state, self.location.root, self.lab, self.reference, self.pin))
        self.assertEqual(self.probe.call_count, 2)
        for call in self.probe.call_args_list:
            self.assertIs(call.kwargs["operator_authorized"], True)
            call.args[1].check()

    def test_opt_in_cli_preserves_role_masks_and_both_live_windows(self):
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(tool.main(self.cli + ["--observe-tap-features"]), 0)
        report = json.loads(output.getvalue())
        self.session.assert_called_once_with(
            self.lab, self.state, operator_authorized=True, capture_dns=True, qualification=QUALIFICATION,
        )
        self.assertEqual(report["schema_version"], 2)
        taps = report["tap_features"]
        self.assertEqual(taps["scope"], "host-tap-features")
        self.assertEqual([row["drained_records"] for row in taps["live"]], [0, 2])
        self.assertEqual(taps["live"][0]["analysis"]["active"], [])
        self.assertEqual(taps["idle_before"]["simulator"]["active"], ["tx-checksum-ip-generic"])
        self.assertEqual(taps["idle_after"], taps["idle_before"])
        self.assertNotIn(self.features.namespace.boot_id, output.getvalue())
        self.assertEqual(self.tap.call_count, 2)
        self.active.run.assert_called_once()

    def test_interruption_cli_forwards_independent_link_requirements(self):
        for flags, quiet, stable in LINK_REQUIREMENTS:
            with self.subTest(flags=flags), redirect_stdout(StringIO()):
                self.session.reset_mock()
                self.assertEqual(tool.main([*self.cli, *flags]), 0)
                self.session.assert_called_once_with(
                    self.lab, self.state, operator_authorized=True, capture_dns=True,
                    qualification=replace(QUALIFICATION, require_quiet_link=quiet, require_stable_framing=stable),
                )
                self.active.run.assert_called_once()

    def test_cli_requires_all_qualification_inputs_even_with_authorization(self):
        for missing, flags in incomplete_qualification_flags():
            with self.subTest(missing=missing), redirect_stderr(StringIO()) as errors:
                with self.assertRaises(SystemExit) as refused:
                    tool.main([*self.base_cli, *flags])
                self.assertEqual(refused.exception.code, 2)
                self.assertIn(missing, errors.getvalue())
        self.load.assert_not_called()
        self.session.assert_not_called()

    def test_unavailable_early_or_late_idle_features_never_retry(self):
        self.tap.side_effect = [OSError("unavailable"), self.features, OSError("unavailable")]
        with self.assertRaises(OSError):
            self.qualify(observe_tap_features=True)
        self.active.run.assert_not_called()
        self.tap.reset_mock()
        with self.assertRaises(tool._ReadbackFailure):
            self.qualify(observe_tap_features=True)
        self.active.run.assert_called_once()

    def test_live_report_requires_original_capture_order_scope_and_both_devices(self):
        feature = self.features
        other = replace(feature, analysis=feature.simulator)
        changed = replace(feature, namespace=replace(feature.namespace, inode=feature.namespace.inode + 1))
        sample = self.sample
        for series in (
            [], [sample, sample], [sample] * 3, [replace(sample, run_id=self.reference)],
            [replace(sample, before_ns=109)], [replace(sample, after_ns=112)], [replace(sample, after_ns=121)],
            [replace(sample, drained_records=2)], [replace(sample, drained_records=True)],
            [replace(sample, features=other)], [replace(sample, features=changed)],
            [replace(sample, drained_records=1), replace(sample, before_ns=131, after_ns=132, drained_records=2)],
            [sample, replace(sample, before_ns=114, after_ns=116, drained_records=1)],
        ):
            with self.subTest(samples=len(series)), self.assertRaises(ConfigurationError):
                tool._tap_report(self.lab, self.prefix, feature, series, feature)
        with self.assertRaises(ConfigurationError):
            tool._tap_report(self.lab, self.prefix, feature, [sample], changed)

    def test_authorization_platform_and_pin_checked_before_reading_enrollment(self):
        for options in ({"operator_authorized": False}, {"operator_authorized": 1}, {"reference": "../run"},
                        {"manifest_sha256": None}, {"manifest_sha256": "C" * 64}, {"observe_tap_features": 1}):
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
            replace(self.idle, link=replace(self.idle.link, ruleset_generation=22)),
        ):
            self.active.run.reset_mock()
            self.probe.side_effect = [self.idle, final]
            with self.assertRaises(tool._ReadbackFailure) as failed:
                self.qualify()
            self.assertEqual(failed.exception.run_id, self.record.run_id)
            self.active.run.assert_called_once()
            self.verify.assert_not_called()

    def test_restoration_requires_the_same_link_policy_and_original_boot_files(self):
        changed = replace(self.idle.link, ruleset_generation=self.idle.link.ruleset_generation + 1)
        with self.subTest(field="ruleset_generation"), self.assertRaises(ConfigurationError):
            tool._check_restored(self.idle, replace(self.idle, link=changed), self.lab)
        for role in ("analysis_boot", "simulator_boot"):
            boot = getattr(self.idle, role)
            for name in ("kernel", "initrd"):
                artifact = getattr(boot, name)
                for field in ("inode", "modified_ns", "group_gid"):
                    altered = replace(artifact, **{field: getattr(artifact, field) + 1})
                    final = replace(self.idle, **{role: replace(boot, **{name: altered})})
                    with self.subTest(role=role, file=name, field=field), self.assertRaises(ConfigurationError):
                        tool._check_restored(self.idle, final, self.lab)

    def test_normal_post_shutdown_metadata_changes_and_new_link_samples_are_allowed(self):
        boot = self.idle.analysis_boot
        final = replace(
            self.idle, link=admission.host_facts(500, 520, attached=False),
            analysis_boot=replace(boot, kernel=replace(boot.kernel, changed_ns=boot.kernel.changed_ns + 1)),
        )
        tool._check_restored(self.idle, final, self.lab)

    def test_no_trigger_still_checks_idle_and_reference_without_claiming_success(self):
        self.active.run.side_effect = None
        self.active.run.return_value = self.record
        with self.assertRaises(tool._ReadbackFailure):
            self.qualify()
        self.assertEqual((self.read.call_count, self.probe.call_count), (2, 2))
        self.verify.assert_not_called()
        self.active.run.assert_called_once()

    def test_conflicting_role_history_blocks_a_live_success_receipt_without_retry(self):
        self.order.side_effect = ConfigurationError("private journal details")
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(tool.main(self.cli), 1)
        self.assertEqual(json.loads(output.getvalue()), {
            "ok": False, "stage": "readback", "error": "ConfigurationError", "run_id": self.record.run_id,
        })
        self.active.run.assert_called_once()
        self.verify.assert_called_once()
        self.order.assert_called_once_with(self.state, self.reference, self.record.run_id)

    def test_readback_error_exposes_only_the_run_id_and_failure_category(self):
        self.read.side_effect = [None, ConfigurationError("private data")]
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(tool.main(self.cli), 1)
        self.assertEqual(json.loads(output.getvalue()), {
            "ok": False, "stage": "readback", "error": "ConfigurationError", "run_id": self.record.run_id,
        })
        self.active.run.assert_called_once()
