# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the native UDP command, recovery and packet publication boundary."""

from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from dataclasses import replace
from errno import EPERM
import io
import json
from pathlib import Path
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon.__main__ import main
from chameleon.controller import Budget, RecoveryRequired, RunCancelled
from chameleon.evidence_manifest import EvidenceError
from chameleon.network_environment import validate_network_environment
from chameleon.qemu_transport_preflight import NativeTransportReadinessError
from chameleon.qemu_udp_peer_qualification import NativeUdpProbeActiveRun, udp_probe_publication_enrollment_sha256
from chameleon.qemu_udp_probe_config import _configuration
from test_qemu_udp_probe_config import _document


_RUN = "4" * 32
_OTHER_RUN = "5" * 32
_ENVIRONMENT = "8" * 64
_MODULE = "chameleon.qemu_udp_probe_cli"
_RESUME_PUBLICATION = "resume-udp-probe-publication"


class NativeUdpProbeCliTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.config = SimpleNamespace(
            state=object(), environment=SimpleNamespace(plan=SimpleNamespace(sha256=_ENVIRONMENT)),
            policy=SimpleNamespace(uid=1234), namespace=object(),
            sender=SimpleNamespace(guest=SimpleNamespace(port=object())),
            receiver=SimpleNamespace(guest=SimpleNamespace(port=object())),
        )
        self.namespace = object()
        self.cancellation = Event()
        self.packet = Mock()
        self.result = object()
        self.packet.publish.side_effect = self.publish
        self.batch = Mock()
        self.batch.active_run_id.return_value = _RUN
        self.load = self.enterContext(patch(f"{_MODULE}.load_native_udp_probe_config", return_value=self.config))
        self.pin = self.enterContext(patch(f"{_MODULE}.pin_network_namespace", side_effect=self.pinned_namespace))
        self.open_packet = self.enterContext(patch(f"{_MODULE}.open_udp_probe_packet_output", side_effect=self.output_packet))
        self.check_pair = self.enterContext(patch(f"{_MODULE}.check_native_udp_peer_probe"))
        self.native = self.enterContext(patch(f"{_MODULE}.run_native_udp_peer_probe", side_effect=self.run_guest_pair))
        self.recover = self.enterContext(patch(f"{_MODULE}.open_native_qemu_ethernet_batch", side_effect=self.native_batch))
        self.enterContext(patch(f"{_MODULE}._cancellation_signals", side_effect=self.cancel_scope))
        self.allocate_run = self.enterContext(patch(f"{_MODULE}.uuid4", return_value=SimpleNamespace(hex=_RUN)))
        self.enterContext(patch(f"{_MODULE}.monotonic", return_value=200.0))
        self.enterContext(patch("chameleon.controller.monotonic", return_value=200.0))

    @contextmanager
    def cancel_scope(self):
        yield self.cancellation

    @contextmanager
    def pinned_namespace(self, *, expected):
        self.assertIs(expected, self.config.namespace)
        self.events.append("namespace pinned")
        try:
            yield self.namespace
        finally:
            self.events.append("namespace checked")

    @contextmanager
    def output_packet(self, output, *, owner_uid, run_id):
        self.assertEqual((output, owner_uid, run_id), (Path("private-output").absolute(), self.config.policy.uid, _RUN))
        self.events.append("output reserved")
        try:
            yield self.packet
        finally:
            self.events.append("output closed")

    def run_guest_pair(self, state, environment, **options):
        self.assertIs(state, self.config.state)
        self.assertIs(environment, self.config.environment)
        self.assertIs(options["namespace"], self.namespace)
        self.assertIs(options["sender"], self.config.sender)
        self.assertIs(options["receiver"], self.config.receiver)
        self.assertEqual(options["budget"], Budget(_RUN, 270.0, self.cancellation))
        self.assertEqual(options["cleanup_seconds"], 20)
        self.assertIs(options["operator_authorized"], True)
        options["reserve_output"]()
        self.events.append("guest pair retired")
        options["publish_retired"](self.result, self.bind_publication)
        return self.result

    def bind_publication(self, digest, device, inode):
        self.assertEqual((digest, device, inode), ("a" * 64, 24, 32))
        self.events.append("publication bound")

    def publish(self, environment, *, sender, receiver, result, bind_publication, budget):
        self.assertIs(environment, self.config.environment)
        self.assertIs(sender, self.config.sender.guest.port)
        self.assertIs(receiver, self.config.receiver.guest.port)
        self.assertIs(result, self.result)
        self.assertEqual(budget, Budget(_RUN, 270.0, self.cancellation))
        bind_publication("a" * 64, 24, 32)
        self.events.append("packet published")
        return {"scope": "retained-udp-peer-probe", "run_id": _RUN}

    @contextmanager
    def native_batch(self, *_args, **_kwargs):
        yield self.batch

    def command(self, action, *options):
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["network", action, *options])
        if code:
            self.assertEqual(stdout.getvalue(), "")
        else:
            self.assertEqual(stderr.getvalue(), "")
        return code, json.loads(stderr.getvalue() if code else stdout.getvalue())

    def qualify(self, *, authorize=True, timeout="70", enrollment=None):
        args = ["topology.json", "--lab", "private.json", "--output", "private-output",
                "--timeout", timeout, "--cleanup-timeout", "20"]
        if authorize:
            args.append("--operator-authorized")
        if enrollment is not None:
            args.extend(("--enrollment-sha256", enrollment))
        return self.command("qualify-udp-probe", *args)

    def test_check_reports_prerequisites_in_intended_namespace_without_running_or_publishing(self):
        with patch(f"{_MODULE}.udp_probe_publication_enrollment_sha256", return_value="b" * 64) as digest:
            code, report = self.command("check-udp-probe", "topology.json", "--lab", "private.json",
                                        "--timeout", "70", "--operator-authorized")
        digest.assert_called_once_with(
            self.config.state, self.config.environment, sender=self.config.sender, receiver=self.config.receiver,
            policy=self.config.policy, namespace=self.config.namespace,
        )
        self.assertEqual((code, report), (0, {
            "ok": True, "scope": "managed-udp-peer-probe-readiness", "environment_sha256": _ENVIRONMENT,
            "live_containment_verified": False, "enrollment_sha256": "b" * 64,
        }))
        self.check_pair.assert_called_once_with(
            self.config.state, self.config.environment, sender=self.config.sender, receiver=self.config.receiver,
            policy=self.config.policy, namespace=self.namespace, budget=Budget(_RUN, 270.0, self.cancellation),
            operator_authorized=True,
        )
        self.assertEqual(self.events, ["namespace pinned", "namespace checked"])
        self.native.assert_not_called()
        self.open_packet.assert_not_called()

    def test_check_reports_original_active_id_and_never_attributes_an_error_to_a_new_run(self):
        args = ("topology.json", "--lab", "private.json", "--operator-authorized")
        self.check_pair.side_effect = NativeUdpProbeActiveRun(_OTHER_RUN)
        code, report = self.command("check-udp-probe", *args)
        self.assertEqual((code, report["ok"], report["run_id"]), (1, False, _OTHER_RUN))
        self.assertNotIn("enrollment_sha256", report)
        self.check_pair.side_effect = RecoveryRequired("prerequisite unavailable")
        code, report = self.command("check-udp-probe", *args)
        self.assertEqual((code, report["ok"], report["error"]), (1, False, "prerequisite unavailable"))
        self.assertNotIn("run_id", report)
        self.assertNotIn("enrollment_sha256", report)
        self.open_packet.assert_not_called()

    def test_check_reports_the_failed_transport_stage_without_a_run_id(self):
        self.check_pair.side_effect = NativeTransportReadinessError(
            "pidfd_getfd", PermissionError(EPERM, "private kernel error"),
        )
        code, report = self.command("check-udp-probe", "topology.json", "--lab", "private.json", "--operator-authorized")
        self.assertEqual((code, report["ok"], report["failed_stage"]), (1, False, "pidfd_getfd"))
        self.assertNotIn("run_id", report)
        self.assertNotIn("enrollment_sha256", report)
        self.assertIn("EPERM", report["error"])
        self.assertNotIn("private kernel error", report["error"])
        self.native.assert_not_called()
        self.open_packet.assert_not_called()

    def test_qualify_publishes_after_retirement_under_the_original_lease(self):
        code, report = self.qualify()
        self.assertEqual((code, report["ok"], report["run_id"]), (0, True, _RUN))
        self.load.assert_called_once_with(Path("topology.json"), Path("private.json"))
        self.assertEqual(self.events, [
            "namespace pinned", "output reserved", "guest pair retired", "publication bound", "packet published",
            "namespace checked", "output closed",
        ])

    def test_check_pin_binds_policy_before_qualification_allocates_any_resources(self):
        topology, document = _document()
        config = _configuration(document, validate_network_environment(topology))
        self.config = self.load.return_value = config
        code, report = self.command("check-udp-probe", "topology.json", "--lab", "private.json", "--operator-authorized")
        self.assertEqual(code, 0)
        pin = udp_probe_publication_enrollment_sha256(
            config.state, config.environment, sender=config.sender, receiver=config.receiver,
            policy=config.policy, namespace=config.namespace,
        )
        self.assertEqual(report["enrollment_sha256"], pin)
        self.pin.reset_mock()
        self.allocate_run.reset_mock()
        self.events.clear()

        changed = replace(config, policy=replace(config.policy, apparmor_profile="chameleon-different-reviewed-profile"))
        self.assertIs(changed.environment, config.environment)
        for selected, expected, reason in (
            (config, "A" * 64, "lowercase SHA-256"), (changed, pin, "differs from the supplied SHA-256 pin"),
        ):
            self.load.return_value = selected
            code, refusal = self.qualify(enrollment=expected)
            self.assertEqual((code, refusal["ok"]), (1, False))
            self.assertIn(reason, refusal["error"])
            self.assertNotIn("run_id", refusal)
            self.assertNotIn("enrollment_sha256", refusal)
        for operation in (self.allocate_run, self.pin, self.open_packet, self.native, self.recover):
            operation.assert_not_called()

        self.load.return_value = config
        with patch(f"{_MODULE}.udp_probe_publication_enrollment_sha256", wraps=udp_probe_publication_enrollment_sha256) as digest:
            code, result = self.qualify(enrollment=pin)
        self.assertEqual((code, result["ok"], result["run_id"]), (0, True, _RUN))
        digest.assert_called_once()
        self.open_packet.assert_called_once()
        self.native.assert_called_once()

    def test_invalid_authority_timeout_and_output_never_reach_guest_start(self):
        for changes in ({"authorize": False}, {"timeout": "301"}, {"timeout": "0"}):
            with self.subTest(changes=changes):
                code, report = self.qualify(**changes)
                self.assertEqual((code, report["ok"]), (1, False))
        self.load.assert_not_called()
        self.open_packet.side_effect = EvidenceError("output is unsafe")
        code, report = self.qualify()
        self.assertEqual((code, report["run_id"], report["error"]), (1, _RUN, "output is unsafe"))
        self.assertEqual(self.events, ["namespace pinned", "namespace checked"])
        self.native.assert_called_once()
        self.packet.publish.assert_not_called()

    def test_existing_active_run_reports_original_id_without_opening_output(self):
        self.native.side_effect = NativeUdpProbeActiveRun(_OTHER_RUN)
        code, report = self.qualify()
        self.assertEqual((code, report["ok"], report["run_id"]), (1, False, _OTHER_RUN))
        self.open_packet.assert_not_called()
        self.packet.publish.assert_not_called()

    def test_failure_keeps_the_exact_run_id_and_leaves_packet_unpublished(self):
        for error in (RunCancelled("cancelled"), RecoveryRequired("retirement needs recovery")):
            with self.subTest(error=type(error).__name__):
                def fail_after_reservation(*_args, **options):
                    options["reserve_output"]()
                    raise error

                self.native.side_effect = fail_after_reservation
                code, report = self.qualify()
                self.assertEqual((code, report["run_id"], report["error"]), (1, _RUN, str(error)))
        self.packet.publish.assert_not_called()

    def test_late_cancellation_prevents_publication(self):
        def cancel_before_publication(*args, **options):
            self.cancellation.set()
            return self.run_guest_pair(*args, **options)

        self.native.side_effect = cancel_before_publication
        code, report = self.qualify()
        self.assertEqual((code, report["run_id"], report["error"]), (1, _RUN, "cancellation requested"))
        self.assertNotIn("publication_receipt_recorded", report)
        self.packet.publish.assert_not_called()
        self.assertEqual(self.events[-3:], ["guest pair retired", "namespace checked", "output closed"])

    def test_failed_marker_install_reports_the_original_durable_binding(self):
        def fail_after_binding(*_args, **options):
            options["bind_publication"]("a" * 64, 24, 32)
            raise OSError("completion marker failed")

        self.packet.publish.side_effect = fail_after_binding
        code, report = self.qualify()
        self.assertEqual((code, report["run_id"], report["publication_receipt_recorded"], report["error"]),
                         (1, _RUN, True, "completion marker failed"))

    def test_publication_resume_uses_only_the_original_state_and_evidence(self):
        enrollment, pin = "b" * 64, "a" * 64
        lease = Mock()
        lease.journal.udp_probe_packet_publication.return_value = (pin, 24, 32)
        with (
            patch(f"{_MODULE}.udp_probe_publication_enrollment_sha256", return_value=enrollment) as digest,
            patch(f"{_MODULE}.open_native_qemu_state", return_value=nullcontext(lease)) as open_state,
            patch(f"{_MODULE}.resume_udp_probe_packet", return_value={"run_id": _RUN, "manifest_sha256": pin}) as resume,
        ):
            options = ("topology.json", _RUN, "--lab", "private.json", "--output", "private-output",
                       "--timeout", "8", "--operator-authorized")
            self.assertEqual(self.command(_RESUME_PUBLICATION, *options), (0, {"ok": True, "run_id": _RUN, "manifest_sha256": pin}))
            digest.assert_called_once_with(
                self.config.state, self.config.environment, sender=self.config.sender, receiver=self.config.receiver,
                policy=self.config.policy, namespace=self.config.namespace,
            )
            self.load.assert_called_once_with(Path("topology.json"), Path("private.json"))
            open_state.assert_called_once_with(self.config.state, operator_authorized=True)
            lease.journal.udp_probe_packet_publication.assert_called_once_with(
                _RUN, enrollment_sha256=enrollment, native_namespace=self.config.namespace,
            )
            resume.assert_called_once_with(
                Path("private-output").absolute(), owner_uid=self.config.policy.uid, run_id=_RUN, manifest_sha256=pin,
                directory_device=24, directory_inode=32, budget=Budget(_RUN, 208.0, self.cancellation),
            )
            lease.journal.udp_probe_packet_publication.return_value = None
            resume.reset_mock()
            code, report = self.command(_RESUME_PUBLICATION, *options)
            self.assertEqual((code, report["ok"], report["run_id"]), (1, False, _RUN))
            self.assertIn("no durable publication receipt", report["error"])
            resume.assert_not_called()
        for operation in (self.pin, self.native, self.recover, self.open_packet):
            operation.assert_not_called()

    def test_publication_resume_requires_authority_and_canonical_run_id_before_loading(self):
        common = ("--lab", "private.json", "--output", "private-output")
        for args in ((_RUN, *common), ("invalid", *common, "--operator-authorized"),
                     (_RUN, *common, "--operator-authorized", "--timeout", "0")):
            with self.subTest(args=args):
                code, report = self.command(_RESUME_PUBLICATION, "topology.json", *args)
                self.assertEqual((code, report["ok"]), (1, False))
        self.load.assert_not_called()
        self.pin.assert_not_called()

    def test_recovery_refuses_a_foreign_run_and_opens_retirement_only_for_original(self):
        args = ("--lab", "private.json", "--operator-authorized")
        code, report = self.command("recover-udp-probe", "topology.json", _OTHER_RUN, *args)
        self.assertEqual((code, report["ok"]), (1, False))
        self.batch.stop.assert_not_called()
        code, report = self.command("recover-udp-probe", "topology.json", _RUN, *args)
        self.assertEqual((code, report["retired"]), (0, True))
        options = self.recover.call_args.kwargs
        self.assertIs(options["recover"], True)
        self.assertIs(options["namespace"], self.namespace)
        with self.assertRaises(RecoveryRequired):
            options["open_console"](Mock(), Mock())
        self.batch.stop.assert_called_once_with(budget=Budget(_RUN, 230.0))
        self.open_packet.assert_not_called()

    def test_packet_verifier_uses_only_the_completed_packet_directory(self):
        with patch("chameleon.udp_peer_probe_packet.verify_udp_probe_packet", return_value={"run_id": _RUN}) as verify:
            code, report = self.command("verify-udp-probe-packet", "retained")
        self.assertEqual((code, report), (0, {"ok": True, "run_id": _RUN}))
        verify.assert_called_once_with(Path("retained"))
        self.load.assert_not_called()
        self.native.assert_not_called()
