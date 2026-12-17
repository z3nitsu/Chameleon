# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the DNS study CLI's authorization, lifecycle and output routing."""

from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from hashlib import sha256
import io
import json
import os
from pathlib import Path, PurePosixPath
import sys
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon import qemu_dns_frontend_cli as cli, qemu_dns_frontend_lab as lab
from chameleon.__main__ import main
from chameleon.controller import Budget, RecoveryRequired, RunCancelled
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_batch_journal import NATIVE_PAUSED_REPORT_SCOPE, BatchMember, DnsPacketPublicationReceipt
from chameleon.qemu_dns_frontend_config import _configuration, load_native_dns_frontend_config
from chameleon.qemu_dns_frontend_study import NativeDnsFrontendActiveRun, dns_paused_enrollment_sha256
from chameleon.qemu_executable import _native_abi
from chameleon.qemu_native_firmware import NATIVE_QEMU_FIRMWARE_FILES
from chameleon.qemu_native_state import create_native_qemu_state
from chameleon.route_netlink import RouteNetlinkError, require_loopback_only
from test_qemu_dns_frontend_config import dns_study_documents
from test_qemu_udp_probe_config import _firmware_document


_ACTIVE = "8" * 32
_LAB = Path("private-lab.json")
_OUTPUT = Path("evidence")
_PAUSED_ACTION = "qualify-dns-frontend-study-paused"
_PAUSED_SCOPE = "managed-dns-frontend-study-paused"
_SHOW_PAUSED = "show-dns-frontend-study-paused"
_RESUME_PUBLICATION = "resume-dns-frontend-study-publication"


def _command(*args):
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(["network", *args])
    return code, json.loads(stdout.getvalue() or stderr.getvalue())


class NativeDnsFrontendCliTests(unittest.TestCase):
    def setUp(self):
        domain = SimpleNamespace(instance_id="alpha", plan=SimpleNamespace(sha256="1" * 64))
        self.config = SimpleNamespace(state=object(), policy=SimpleNamespace(uid=108), namespace=object(),
                                      groups=(SimpleNamespace(environment=domain),))
        self.namespace = object()
        self.load = self.enterContext(patch.object(cli, "load_native_dns_frontend_config", return_value=self.config))
        self.pin = self.enterContext(patch.object(cli, "pin_network_namespace", side_effect=lambda **_: nullcontext(self.namespace)))

    def select_typed_enrollment(self):
        topology, document = dns_study_documents()
        document["policy"]["firmware"] = _firmware_document()
        topology_path = Path(document["environments"][0]["topology"])
        self.config = _configuration(document, {topology_path: validate_network_environment(topology)})
        self.load.return_value = self.config
        return dns_paused_enrollment_sha256(self.config.state, self.config.groups,
                                            policy=self.config.policy, namespace=self.config.namespace)

    def test_enrollment_uses_exact_document_and_reports_original_active_run(self):
        with patch.object(lab, "enroll_dns_frontend_study_command", return_value={"version": 1}) as enroll:
            args = ("enroll-dns-frontend-study", "--recipe", "private-recipe.json", "--operator-authorized", "--timeout", "7")
            self.assertEqual(_command(*args), (0, {"version": 1}))
            enroll.assert_called_once_with(recipe=Path("private-recipe.json"), operator_authorized=True, timeout=7)
            enroll.side_effect = NativeDnsFrontendActiveRun(_ACTIVE)
            code, report = _command(*args)
            self.assertEqual((code, report["ok"], report["run_id"]), (1, False, _ACTIVE))

    def test_enrollment_requires_paired_image_options_and_forwards_the_pin(self):
        with patch.object(lab, "enroll_dns_frontend_study_command", return_value={"version": 1}) as enroll:
            args = ("enroll-dns-frontend-study", "--recipe", "recipe.json", "--operator-authorized", "--timeout", "7")
            code, report = _command(*args, "--images", "complete.json")
            self.assertEqual(code, 1)
            self.assertIn("Supply --images and --images-sha256 together", report["error"])
            enroll.assert_not_called()
            self.assertEqual(_command(*args, "--images", "complete.json", "--images-sha256", "a" * 64), (0, {"version": 1}))
            enroll.assert_called_once_with(recipe=Path("recipe.json"), operator_authorized=True, timeout=7,
                                           images=Path("complete.json"), images_sha256="a" * 64)

    def test_check_routes_the_original_namespace_and_discloses_readiness_scope(self):
        enrollment = self.select_typed_enrollment()
        with patch.object(cli, "check_native_dns_frontend_study") as check:
            code, report = _command("check-dns-frontend-study", "--lab", str(_LAB), "--operator-authorized", "--timeout", "8")
        self.assertEqual((code, report["ok"], report["live_containment_verified"]), (0, True, False))
        self.assertEqual(report["enrollment_sha256"], enrollment)
        self.load.assert_called_once_with(_LAB)
        self.pin.assert_called_once_with(expected=self.config.namespace)
        self.assertEqual(check.call_args.args, (self.config.state, self.config.groups))
        self.assertIs(check.call_args.kwargs["namespace"], self.namespace)

    def test_failed_readiness_omits_the_enrollment_pin(self):
        self.select_typed_enrollment()
        for error in (NativeDnsFrontendActiveRun(_ACTIVE), RecoveryRequired("readiness refused")):
            with self.subTest(error=type(error).__name__), patch.object(cli, "check_native_dns_frontend_study", side_effect=error):
                code, report = _command("check-dns-frontend-study", "--lab", str(_LAB), "--operator-authorized")
                self.assertEqual((code, report["ok"], report["error"]), (1, False, str(error)))
                self.assertNotIn("enrollment_sha256", report)

    def test_qualification_reserves_before_return_and_publishes_after_retirement(self):
        enrollment = self.select_typed_enrollment()
        order = []
        packet, retained = object(), object()

        def bind(*pin):
            self.assertEqual(pin, ("a" * 64, 7, 12))
            order.append("bound")

        @contextmanager
        def output(*args, **kwargs):
            self.assertEqual((args, kwargs["owner_uid"]), ((_OUTPUT.absolute(),), self.config.policy.uid))
            order.append("reserved")
            try:
                yield packet
            finally:
                order.append("closed")

        def run(*args, **kwargs):
            self.assertEqual(args, (self.config.state, self.config.groups))
            self.assertIs(kwargs["namespace"], self.namespace)
            self.assertEqual(kwargs["cleanup_seconds"], 12)
            kwargs["reserve_output"]()
            order.append("retired")
            kwargs["publish_retired"](retained, bind)
            return retained

        def publish(handle, groups, result, *, bind_publication, budget):
            self.assertEqual((handle, groups, result), (packet, self.config.groups, retained))
            self.assertRegex(budget.run_id, r"\A[0-9a-f]{32}\Z")
            bind_publication("a" * 64, 7, 12)
            order.append("published")
            return {"scope": "retained-native-dns-frontend-study"}

        args = ("qualify-dns-frontend-study", "--lab", str(_LAB), "--output", str(_OUTPUT),
                "--operator-authorized", "--timeout", "8", "--cleanup-timeout", "12")
        with patch.object(cli, "open_dns_frontend_study_output", side_effect=output), patch.object(
            cli, "run_native_dns_frontend_study", side_effect=run,
        ) as start, patch.object(cli, "publish_dns_frontend_study_packet", side_effect=publish) as publish_call:
            self.assertEqual(_command(*args, "--enrollment-sha256", enrollment),
                             (0, {"ok": True, "scope": "retained-native-dns-frontend-study"}))
            self.assertEqual(order, ["reserved", "retired", "bound", "published", "closed"])

            def fail_retirement(*args, **kwargs):
                kwargs["reserve_output"]()
                raise RecoveryRequired("retirement proof unavailable")

            order.clear()
            start.side_effect = fail_retirement
            code, report = _command(*args)
            self.assertEqual((code, report["ok"], report["error"]), (1, False, "retirement proof unavailable"))
            self.assertEqual(report["attempt_id"], start.call_args.kwargs["budget"].run_id)
            self.assertNotIn("run_id", report)
            self.assertEqual(order, ["reserved", "closed"])
            publish_call.assert_called_once()

    def test_stale_or_invalid_enrollment_pin_refuses_both_qualifications_before_any_action(self):
        self.select_typed_enrollment()
        with patch.object(cli, "check_native_dns_frontend_study"):
            code, readiness = _command("check-dns-frontend-study", "--lab", str(_LAB), "--operator-authorized")
        self.assertEqual(code, 0)
        enrollment = readiness["enrollment_sha256"]
        self.pin.reset_mock()
        changed = replace(self.config, policy=replace(self.config.policy, executable_sha256="3" * 64))
        self.assertEqual(changed.groups, self.config.groups)
        self.assertNotEqual(dns_paused_enrollment_sha256(changed.state, changed.groups, policy=changed.policy,
                                                        namespace=changed.namespace), enrollment)
        self.load.return_value = changed
        with (
            patch.object(cli, "uuid4") as run_id,
            patch.object(cli, "_cancellation_signals") as signals,
            patch.object(cli, "open_native_qemu_state") as state,
            patch.object(cli, "run_native_dns_frontend_study") as run,
            patch.object(cli, "qualify_native_dns_frontend_study_paused") as paused,
            patch.object(cli, "open_dns_frontend_study_output") as reserve,
            patch.object(cli, "publish_dns_frontend_study_packet") as publish,
        ):
            for action, options in (("qualify-dns-frontend-study", ("--output", str(_OUTPUT))), (_PAUSED_ACTION, ())):
                for pin, error in ((enrollment, "differs from the supplied SHA-256 pin"),
                                   ("invalid", "must be a lowercase SHA-256 digest")):
                    with self.subTest(action=action, error=error):
                        args = (action, *options, "--lab", str(_LAB), "--operator-authorized", "--enrollment-sha256", pin)
                        with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
                            code = main(["network", *args])
                        self.assertEqual((code, stdout.getvalue()), (1, ""))
                        report = json.loads(stderr.getvalue())
                        self.assertEqual((report["ok"], set(report)), (False, {"ok", "error"}))
                        self.assertIn(error, report["error"])
        for operation in (run_id, signals, self.pin, state, run, paused, reserve, publish):
            operation.assert_not_called()

    def test_resume_publication_holds_original_state_without_opening_namespace(self):
        enrollment = self.select_typed_enrollment()
        digest = "b" * 64
        read = Mock(return_value=DnsPacketPublicationReceipt(
            manifest_sha256=digest, directory_device=7, directory_inode=123, enrollment_verification="exact-enrollment",
        ))
        lease = SimpleNamespace(journal=SimpleNamespace(dns_packet_publication=read), recheck=Mock())
        retained = {"scope": "retained-native-dns-frontend-study", "run_id": _ACTIVE, "manifest_sha256": digest}

        @contextmanager
        def state_scope(*args, **kwargs):
            self.assertEqual(args, (self.config.state,))
            self.assertEqual(kwargs, {"operator_authorized": True})
            try:
                yield lease
            finally:
                resume.assert_called_once()

        with (
            patch.object(cli, "open_native_qemu_state", side_effect=state_scope),
            patch.object(cli, "resume_dns_frontend_study_packet", return_value=retained) as resume,
            patch.object(cli, "run_native_dns_frontend_study") as run,
            patch.object(cli, "monotonic", return_value=200.0),
            patch("chameleon.controller.monotonic", return_value=200.0),
        ):
            code, report = _command(_RESUME_PUBLICATION, _ACTIVE, "--lab", str(_LAB),
                                    "--output", str(_OUTPUT), "--operator-authorized", "--timeout", "8")
        self.assertEqual((code, report), (0, {"ok": True, **retained, "enrollment_verification": "exact-enrollment"}))
        read.assert_called_once_with(
            _ACTIVE, enrollment_sha256=enrollment, legacy_manifest_sha256=None, native_namespace=self.config.namespace,
        )
        lease.recheck.assert_called_once_with()
        self.assertEqual(resume.call_args.args, (_OUTPUT.absolute(),))
        self.assertEqual(resume.call_args.kwargs, {
            "owner_uid": self.config.policy.uid, "run_id": _ACTIVE, "manifest_sha256": digest,
            "directory_device": 7, "directory_inode": 123,
            "budget": Budget(_ACTIVE, 208.0, resume.call_args.kwargs["budget"].cancellation),
        })
        self.pin.assert_not_called()
        run.assert_not_called()

    def test_resume_publication_refuses_unbound_or_unapproved_packet(self):
        args = (_RESUME_PUBLICATION, _ACTIVE, "--lab", str(_LAB), "--output", str(_OUTPUT))
        self.assertEqual(_command(*args)[0], 1)
        self.assertEqual(_command(args[0], "../other", *args[2:], "--operator-authorized")[0], 1)
        self.load.assert_not_called()
        self.select_typed_enrollment()
        lease = SimpleNamespace(journal=SimpleNamespace(dns_packet_publication=Mock(return_value=None)))
        with (
            patch.object(cli, "open_native_qemu_state", return_value=nullcontext(lease)),
            patch.object(cli, "resume_dns_frontend_study_packet") as resume,
        ):
            code, report = _command(*args, "--operator-authorized")
        self.assertEqual((code, report["ok"], report["run_id"]), (1, False, _ACTIVE))
        self.assertIn("no durable publication receipt", report["error"])
        self.pin.assert_not_called()
        resume.assert_not_called()

    def test_resume_publication_stale_enrollment_does_not_reach_the_packet(self):
        original = self.select_typed_enrollment()
        changed = replace(self.config, policy=replace(self.config.policy, executable_sha256="3" * 64))
        current = dns_paused_enrollment_sha256(changed.state, changed.groups, policy=changed.policy, namespace=changed.namespace)
        self.assertNotEqual(original, current)
        self.load.return_value = changed
        mismatch = RecoveryRequired("The DNS publication receipt differs from the original enrollment")
        read = Mock(side_effect=mismatch)
        lease = SimpleNamespace(journal=SimpleNamespace(dns_packet_publication=read), recheck=Mock())
        with (
            patch.object(cli, "open_native_qemu_state", return_value=nullcontext(lease)),
            patch.object(cli, "resume_dns_frontend_study_packet") as resume,
            patch.object(cli, "open_dns_frontend_study_output") as output,
            patch.object(cli, "run_native_dns_frontend_study") as run,
        ):
            code, report = _command(_RESUME_PUBLICATION, _ACTIVE, "--lab", str(_LAB),
                                    "--output", str(_OUTPUT), "--operator-authorized")
        self.assertEqual((code, report["ok"], report["run_id"], report["error"]), (1, False, _ACTIVE, str(mismatch)))
        self.assertNotIn("enrollment_verification", report)
        read.assert_called_once_with(
            _ACTIVE, enrollment_sha256=current, legacy_manifest_sha256=None, native_namespace=self.config.namespace,
        )
        for operation in (lease.recheck, resume, output, run, self.pin):
            operation.assert_not_called()

    def test_resume_publication_requires_explicit_legacy_pin_and_reports_legacy_scope(self):
        enrollment = self.select_typed_enrollment()
        digest = "b" * 64
        legacy = DnsPacketPublicationReceipt(
            manifest_sha256=digest, directory_device=7, directory_inode=123, enrollment_verification="legacy-generations-only",
        )
        explicit = RecoveryRequired("The original legacy DNS receipt requires its saved manifest SHA-256")
        read = Mock(side_effect=[explicit, legacy])
        lease = SimpleNamespace(journal=SimpleNamespace(dns_packet_publication=read), recheck=Mock())
        args = (_RESUME_PUBLICATION, _ACTIVE, "--lab", str(_LAB), "--output", str(_OUTPUT), "--operator-authorized")
        with (
            patch.object(cli, "open_native_qemu_state", return_value=nullcontext(lease)),
            patch.object(cli, "resume_dns_frontend_study_packet", return_value={"manifest_sha256": digest}) as resume,
        ):
            code, rejected = _command(*args)
            self.assertEqual((code, rejected["ok"], rejected["error"]), (1, False, str(explicit)))
            read.assert_called_once_with(
                _ACTIVE, enrollment_sha256=enrollment, legacy_manifest_sha256=None, native_namespace=self.config.namespace,
            )
            lease.recheck.assert_not_called()
            resume.assert_not_called()
            code, report = _command(*args, "--legacy-manifest-sha256", digest)
        self.assertEqual((code, report), (0, {
            "ok": True, "manifest_sha256": digest, "enrollment_verification": "legacy-generations-only",
        }))
        read.assert_called_with(
            _ACTIVE, enrollment_sha256=enrollment, legacy_manifest_sha256=digest, native_namespace=self.config.namespace,
        )
        resume.assert_called_once()
        self.assertEqual(resume.call_args.kwargs["manifest_sha256"], digest)
        self.pin.assert_not_called()

    def test_resume_publication_rejects_invalid_legacy_pin_before_accessing_lab(self):
        args = (_RESUME_PUBLICATION, _ACTIVE, "--lab", str(_LAB), "--output", str(_OUTPUT), "--operator-authorized")
        with (
            patch.object(cli, "open_native_qemu_state") as open_state,
            patch.object(cli, "resume_dns_frontend_study_packet") as resume,
        ):
            for pin in ("A" * 64, "b" * 63, ""):
                with self.subTest(pin=pin):
                    code, report = _command(*args, "--legacy-manifest-sha256", pin)
                    self.assertEqual((code, report["ok"]), (1, False))
                    self.assertIn("lowercase", report["error"])
        for operation in (self.load, self.pin, open_state, resume):
            operation.assert_not_called()

    def test_paused_qualification_uses_original_namespace_and_reserves_no_packet(self):
        enrollment = self.select_typed_enrollment()
        observation, digest = {"version": 2, "enrollment_sha256": enrollment}, "a" * 64
        cancellation = Event()
        with (
            patch.object(cli, "qualify_native_dns_frontend_study_paused", return_value=(observation, digest)) as qualify,
            patch.object(cli, "open_dns_frontend_study_output") as output,
            patch.object(cli, "publish_dns_frontend_study_packet") as publish,
            patch.object(cli, "run_native_dns_frontend_study") as run,
            patch.object(cli, "_cancellation_signals", return_value=nullcontext(cancellation)),
            patch.object(cli, "monotonic", return_value=200.0),
        ):
            code, report = _command(_PAUSED_ACTION, "--lab", str(_LAB), "--operator-authorized",
                                    "--timeout", "8", "--cleanup-timeout", "12", "--enrollment-sha256", enrollment)

        run_id = qualify.call_args.kwargs["budget"].run_id
        self.assertRegex(run_id, r"\A[0-9a-f]{32}\Z")
        self.assertEqual((code, report), (0, {
            "scope": _PAUSED_SCOPE, "ok": True, "run_id": run_id,
            "enrollment_verification": "exact-enrollment",
            "paused_observation": observation, "paused_report_sha256": digest,
        }))
        self.load.assert_called_once_with(_LAB)
        self.pin.assert_called_once_with(expected=self.config.namespace)
        qualify.assert_called_once_with(
            self.config.state, self.config.groups, policy=self.config.policy, namespace=self.namespace,
            budget=Budget(run_id, 208.0, cancellation), cleanup_seconds=12, operator_authorized=True,
        )
        for operation in (output, publish, run):
            operation.assert_not_called()

    def test_paused_qualification_attributes_failures_to_existing_run_or_current_attempt(self):
        args = (_PAUSED_ACTION, "--lab", str(_LAB), "--operator-authorized")
        for error, id_field in (
            (NativeDnsFrontendActiveRun(_ACTIVE), "run_id"),
            (RecoveryRequired("retirement unverified"), "attempt_id"),
            (RunCancelled("cancelled"), "attempt_id"),
        ):
            with self.subTest(error=type(error).__name__), patch.object(
                cli, "qualify_native_dns_frontend_study_paused", side_effect=error,
            ) as qualify:
                code, report = _command(*args)
                expected_id = _ACTIVE if id_field == "run_id" else qualify.call_args.kwargs["budget"].run_id
                self.assertEqual((code, report), (1, {
                    "scope": _PAUSED_SCOPE, "ok": False, "error": str(error), id_field: expected_id,
                }))

    def test_paused_qualification_refuses_invalid_authority_timeout_and_output_before_loading(self):
        args = (_PAUSED_ACTION, "--lab", str(_LAB))
        self.assertEqual(_command(*args)[0], 1)
        self.assertEqual(_command(*args, "--operator-authorized", "--cleanup-timeout", "0")[0], 1)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as failure:
            main(["network", *args, "--operator-authorized", "--output", str(_OUTPUT)])
        self.assertEqual(failure.exception.code, 2)
        self.load.assert_not_called()
        self.pin.assert_not_called()

    def retained_report(self):
        instances = [
            {"instance_id": "alpha", "environment_sha256": "1" * 64, "machine_ids": ["address", "nxdomain"]},
            {"instance_id": "beta", "environment_sha256": "2" * 64, "machine_ids": ["address", "nxdomain"]},
        ]
        self.config.groups = tuple(SimpleNamespace(environment=SimpleNamespace(
            instance_id=entry["instance_id"], plan=SimpleNamespace(sha256=entry["environment_sha256"]),
            attachments=(SimpleNamespace(machine_id="nxdomain"), SimpleNamespace(machine_id="address")),
        )) for entry in reversed(instances))
        return {
            "version": 1, "scope": NATIVE_PAUSED_REPORT_SCOPE, "run_id": _ACTIVE,
            "deployment_sha256": "3" * 64, "instances": instances,
        }

    def test_show_paused_reads_only_the_original_state_and_returns_exact_report(self):
        retained, digest = self.retained_report(), "a" * 64
        read = Mock(return_value=(retained, digest))
        lease = SimpleNamespace(journal=SimpleNamespace(paused_report=read))
        with (
            patch.object(cli, "open_native_qemu_state", return_value=nullcontext(lease)) as state,
            patch.object(cli, "dns_paused_enrollment_sha256") as enrollment_hash,
            patch("chameleon.qemu_dns_frontend_study.open_native_qemu_ethernet_batch") as provider,
            patch.object(cli, "open_dns_frontend_study_output") as output,
            patch.object(cli, "publish_dns_frontend_study_packet") as publish,
            patch.object(cli, "recover_native_dns_frontend_study") as recover,
        ):
            code, report = _command(_SHOW_PAUSED, _ACTIVE, "--lab", str(_LAB), "--operator-authorized")

        self.assertEqual((code, report), (0, {
            "scope": _PAUSED_SCOPE, "ok": True, "run_id": _ACTIVE,
            "enrollment_verification": "legacy-plan-only",
            "paused_observation": retained, "paused_report_sha256": digest,
        }))
        self.load.assert_called_once_with(_LAB)
        state.assert_called_once_with(self.config.state, operator_authorized=True)
        read.assert_called_once_with(_ACTIVE, native_namespace=self.config.namespace)
        for operation in (self.pin, provider, output, publish, recover, enrollment_hash):
            operation.assert_not_called()

    def test_show_paused_checks_a_current_enrollment_before_exposing_the_observation(self):
        retained = {**self.retained_report(), "version": 2, "enrollment_sha256": "c" * 64}
        digest = "a" * 64
        lease = SimpleNamespace(journal=SimpleNamespace(paused_report=Mock(return_value=(retained, digest))))
        args = (_SHOW_PAUSED, _ACTIVE, "--lab", str(_LAB), "--operator-authorized")
        with (
            patch.object(cli, "open_native_qemu_state", return_value=nullcontext(lease)),
            patch.object(cli, "dns_paused_enrollment_sha256", return_value="c" * 64) as enrollment_hash,
        ):
            self.assertEqual(_command(*args), (0, {
                "scope": _PAUSED_SCOPE, "ok": True, "run_id": _ACTIVE, "enrollment_verification": "exact-enrollment",
                "paused_observation": retained, "paused_report_sha256": digest,
            }))
            enrollment_hash.assert_called_once_with(
                self.config.state, self.config.groups, policy=self.config.policy, namespace=self.config.namespace,
            )
            enrollment_hash.return_value = "d" * 64
            code, rejected = _command(*args)
        self.assertEqual((code, rejected["ok"], rejected["run_id"]), (1, False, _ACTIVE))
        self.assertIn("exact enrolled native configuration", rejected["error"])
        self.assertNotIn("paused_observation", rejected)
        self.assertNotIn("paused_report_sha256", rejected)
        self.pin.assert_not_called()

    def test_show_paused_rejects_invalid_authority_and_run_before_loading(self):
        paths = ("--lab", str(_LAB))
        self.assertEqual(_command(_SHOW_PAUSED, _ACTIVE, *paths)[0], 1)
        code, response = _command(_SHOW_PAUSED, "../other", *paths, "--operator-authorized")
        self.assertEqual((code, response), (1, {"ok": False, "error": "Invalid experiment ID"}))
        self.load.assert_not_called()
        self.pin.assert_not_called()

    def test_show_paused_reports_absent_unfinished_and_foreign_observations(self):
        retained = self.retained_report()
        read = Mock()
        lease = SimpleNamespace(journal=SimpleNamespace(paused_report=read))
        args = (_SHOW_PAUSED, _ACTIVE, "--lab", str(_LAB), "--operator-authorized")
        summary = {"scope": _PAUSED_SCOPE, "ok": False, "run_id": _ACTIVE}
        with patch.object(cli, "open_native_qemu_state", return_value=nullcontext(lease)):
            read.return_value = None
            self.assertEqual(_command(*args), (1, {**summary, "status": "no-paused-report"}))
            read.side_effect = RecoveryRequired("The QEMU paused qualification report requires the original finished run")
            self.assertEqual(_command(*args), (1, {**summary, "error": str(read.side_effect)}))
            read.side_effect = None

            first, second = retained["instances"]
            for change in ({"instance_id": "other"}, {"environment_sha256": "5" * 64}, {"machine_ids": ["address"]}):
                with self.subTest(change=change):
                    read.return_value = ({**retained, "instances": [first | change, second]}, "a" * 64)
                    self.assertEqual(_command(*args), (1, {
                        **summary, "error": "The paused report differs from the enrolled DNS environment plans",
                    }))

    def test_recovery_validates_the_id_and_operator_before_accessing_the_lab(self):
        args = ("recover-dns-frontend-study", "../other", "--lab", str(_LAB), "--operator-authorized")
        self.assertEqual(_command(*args)[0], 1)
        self.assertEqual(_command("check-dns-frontend-study", "--lab", str(_LAB))[0], 1)
        self.load.assert_not_called()
        with patch.object(cli, "recover_native_dns_frontend_study") as recover:
            code, report = _command("recover-dns-frontend-study", _ACTIVE, "--lab", str(_LAB), "--operator-authorized")
        self.assertEqual((code, report["retired"], report["run_id"]), (0, True, _ACTIVE))
        self.assertEqual(recover.call_args.kwargs["budget"].run_id, _ACTIVE)


@unittest.skipUnless(sys.platform == "linux" and _native_abi(), "Requires native x86-64 Linux")
class NativeDnsFrontendEnrollmentIntegrationTests(unittest.TestCase):
    def test_cli_enrolls_real_private_state_console_and_boot_files_in_the_original_namespace(self):
        uid = os.getuid()
        if uid == 0 or os.getresuid() != (uid,) * 3:
            self.skipTest("Requires a stable unprivileged user")
        try:
            require_loopback_only()
        except RouteNetlinkError as exc:
            self.skipTest(f"Requires a disposable loopback-only namespace ({exc})")
        executable = Path("/usr/bin/true").resolve()
        if not executable.is_file():
            self.skipTest("Requires an installed harmless ELF fixture")

        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        topology, recipe = dns_study_documents()
        recipe.pop("namespace")
        topology_path = root / "topology.json"
        self.write_private_json(topology_path, topology)
        firmware = self.write_firmware_inputs(root, uid)
        recipe["policy"].update(
            uid=uid, executable_path=str(executable), executable_sha256=sha256(executable.read_bytes()).hexdigest(),
            firmware=firmware,
        )
        members = []
        for environment in recipe["environments"]:
            environment.pop("topology_sha256")
            environment["topology"] = str(topology_path)
            for client in environment["clients"]:
                port = client["port"]
                member = BatchMember(port["instance_id"], port["attachment"]["machine_id"], client["domain_uuid"])
                members.append(member)
                self.write_client_inputs(root, member, client, uid)

        enrollment = create_native_qemu_state(
            PurePosixPath(root / "state"), deployment_sha256="b" * 64, members=tuple(members), operator_authorized=True,
        )
        recipe["state"] = {key: value for key, value in asdict(enrollment).items() if key != "members"}
        recipe["state"]["root"] = enrollment.root.as_posix()
        journal = Path(enrollment.root) / "batch.sqlite3"
        before = journal.read_bytes()
        recipe_path = root / "recipe.json"
        self.write_private_json(recipe_path, recipe)
        code, manifest = _command("enroll-dns-frontend-study", "--recipe", str(recipe_path), "--operator-authorized")
        self.assertEqual(code, 0, manifest)
        lab_path = root / "lab.json"
        self.write_private_json(lab_path, manifest)
        config = load_native_dns_frontend_config(lab_path)
        self.assertEqual(config.state, enrollment)
        self.assertEqual(config.policy.executable_path, str(executable))
        self.assertEqual(config.policy.firmware.to_dict(), firmware)
        ns = os.stat("/proc/thread-self/ns/net")
        self.assertEqual((config.namespace.device, config.namespace.inode), (ns.st_dev, ns.st_ino))
        for group in config.groups:
            for client in group.clients:
                info = Path(client.console.path).stat()
                self.assertEqual((client.console.identity.device, client.console.identity.inode), (info.st_dev, info.st_ino))
                self.assertEqual(info.st_size, 0)
        self.assertEqual(journal.read_bytes(), before)

    @staticmethod
    def write_private_json(path, value):
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as stream:
            json.dump(value, stream)

    @staticmethod
    def write_firmware_inputs(root, uid):
        directory = root / "firmware"
        directory.mkdir(mode=0o700)
        files = {}
        for name in NATIVE_QEMU_FIRMWARE_FILES:
            content = b"B" * (256 * 1024) if name == "bios-256k.bin" else name.encode("ascii")
            path = directory / name
            path.write_bytes(content)
            path.chmod(0o444)
            files[name] = sha256(content).hexdigest()
        return {"directory": str(directory), "owner_uid": uid, "files": files}

    @staticmethod
    def write_client_inputs(root, member, client, uid):
        directory = root / f"{member.instance_id}-{member.machine_id}"
        directory.mkdir(mode=0o700)
        console = directory / "serial"
        console.touch(mode=0o600, exist_ok=False)
        client.pop("console")
        client["console_path"] = str(console)
        client["boot_artifacts"] = {"directory": str(directory), "directory_owner_uid": uid}
        # Only the reviewed x86-64 bzImage header is needed for this offline enrollment fixture.
        kernel = bytearray(4096)
        kernel[0x1f1] = 4
        kernel[0x1fe:0x208] = b"\x55\xaa\xeb\x66HdrS\x0f\x02"
        kernel[0x211] = 1
        kernel[0x236] = 1
        for kind, content in (("kernel", kernel), ("initrd", member.domain_uuid.encode("ascii"))):
            path = directory / kind
            path.write_bytes(content)
            path.chmod(0o444)
            digest = sha256(content).hexdigest()
            client["boot_artifacts"][kind] = {"path": str(path), "owner_uid": uid, "sha256": digest}
            if kind == "initrd":
                client["image"].update(archive_sha256=digest, archive_bytes=len(content))
