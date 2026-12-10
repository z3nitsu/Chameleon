# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the native UDP command, recovery and packet publication boundary."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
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
from chameleon.qemu_udp_peer_qualification import NativeUdpProbeActiveRun


_RUN = "4" * 32
_OTHER_RUN = "5" * 32
_ENVIRONMENT = "8" * 64
_MODULE = "chameleon.qemu_udp_probe_cli"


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
        self.enterContext(patch(f"{_MODULE}.uuid4", return_value=SimpleNamespace(hex=_RUN)))
        self.enterContext(patch(f"{_MODULE}.monotonic", return_value=200.0))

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
        return self.result

    def publish(self, environment, *, sender, receiver, result):
        self.assertIs(environment, self.config.environment)
        self.assertIs(sender, self.config.sender.guest.port)
        self.assertIs(receiver, self.config.receiver.guest.port)
        self.assertIs(result, self.result)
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

    def qualify(self, *, authorize=True, timeout="70"):
        args = ["topology.json", "--lab", "private.json", "--output", "private-output",
                "--timeout", timeout, "--cleanup-timeout", "20"]
        if authorize:
            args.append("--operator-authorized")
        return self.command("qualify-udp-probe", *args)

    def test_check_reports_prerequisites_in_intended_namespace_without_running_or_publishing(self):
        code, report = self.command("check-udp-probe", "topology.json", "--lab", "private.json",
                                    "--timeout", "70", "--operator-authorized")
        self.assertEqual((code, report), (0, {
            "ok": True, "scope": "managed-udp-peer-probe-readiness", "environment_sha256": _ENVIRONMENT,
            "live_containment_verified": False,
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
        self.check_pair.side_effect = RecoveryRequired("prerequisite unavailable")
        code, report = self.command("check-udp-probe", *args)
        self.assertEqual((code, report["ok"], report["error"]), (1, False, "prerequisite unavailable"))
        self.assertNotIn("run_id", report)
        self.open_packet.assert_not_called()

    def test_qualify_publishes_only_after_the_run_and_namespace_close(self):
        code, report = self.qualify()
        self.assertEqual((code, report["ok"], report["run_id"]), (0, True, _RUN))
        self.load.assert_called_once_with(Path("topology.json"), Path("private.json"))
        self.assertEqual(self.events, [
            "namespace pinned", "output reserved", "guest pair retired", "namespace checked", "packet published", "output closed",
        ])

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
