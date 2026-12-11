# SPDX-License-Identifier: GPL-3.0-or-later
"""Native UDP batch command routing without host, console or VM operations."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
from io import StringIO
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


_MODULE = "chameleon.qemu_udp_probe_batch_cli"
_LAB = "private-batch.json"
_RUN = "4" * 32
_OTHER_RUN = "5" * 32
_ARGS = ("--lab", _LAB, "--operator-authorized")
_PAUSED_ACTION = "qualify-udp-probe-batch-paused"
_PAUSED_SCOPE = "managed-udp-peer-probe-batch-paused-qualification"


class NativeUdpProbeBatchCliTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        pairs = tuple(SimpleNamespace(
            environment=SimpleNamespace(instance_id=label, plan=SimpleNamespace(sha256="8" * 64)),
            sender=SimpleNamespace(guest=object()), receiver=SimpleNamespace(guest=object()),
        ) for label in ("north", "south"))
        self.config = SimpleNamespace(state=object(), pairs=pairs, policy=SimpleNamespace(uid=1234), namespace=object())
        self.namespace = object()
        self.cancellation = Event()
        self.result = object()
        self.packet = object()
        self.batch = Mock()
        self.batch.active_run_id.return_value = _RUN
        self.load = self.enterContext(patch(f"{_MODULE}.load_native_udp_probe_batch_config", return_value=self.config))
        self.pin = self.enterContext(patch(f"{_MODULE}.pin_network_namespace", side_effect=self.pinned_namespace))
        self.open_packet = self.enterContext(patch(f"{_MODULE}.open_udp_probe_packet_output", side_effect=self.output_packet))
        self.publish = self.enterContext(patch(f"{_MODULE}.publish_udp_probe_batch_packet", side_effect=self.publish_packet))
        self.check = self.enterContext(patch(f"{_MODULE}.check_native_udp_peer_probe_batch"))
        self.pause_batch = self.enterContext(patch(f"{_MODULE}.qualify_native_udp_peer_probe_batch_paused"))
        self.run_batch = self.enterContext(patch(f"{_MODULE}.run_native_udp_peer_probe_batch", side_effect=self.run_native))
        self.recover_batch = self.enterContext(patch(f"{_MODULE}.open_native_qemu_ethernet_batch", side_effect=self.recovery_scope))
        self.enterContext(patch(f"{_MODULE}._cancellation_signals", side_effect=self.cancellation_scope))
        self.enterContext(patch(f"{_MODULE}.uuid4", return_value=SimpleNamespace(hex=_RUN)))
        self.enterContext(patch(f"{_MODULE}.monotonic", return_value=200.0))

    @contextmanager
    def cancellation_scope(self):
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
        self.assertEqual((output, owner_uid, run_id), (Path("retained").absolute(), self.config.policy.uid, _RUN))
        self.assertEqual(self.events[-1], "batch lease held")
        self.events.append("output reserved")
        try:
            yield self.packet
        finally:
            self.events.append("output closed")

    def run_native(self, state, pairs, **options):
        self.assertIs(state, self.config.state)
        self.assertIs(pairs, self.config.pairs)
        self.assertIs(options["namespace"], self.namespace)
        self.assertIs(options["policy"], self.config.policy)
        self.assertEqual(options["budget"], Budget(_RUN, 270.0, self.cancellation))
        self.assertEqual(options["cleanup_seconds"], 21)
        self.assertIs(options["operator_authorized"], True)
        self.events.append("batch lease held")
        options["reserve_output"]()
        self.events.append("batch retired")
        return self.result

    def publish_packet(self, packet, pairs, result):
        self.assertIs(packet, self.packet)
        self.assertIs(pairs, self.config.pairs)
        self.assertIs(result, self.result)
        self.events.append("packet published")
        return {"scope": "retained-native-udp-peer-batch", "run_id": _RUN}

    @contextmanager
    def recovery_scope(self, *_args, **_kwargs):
        yield self.batch

    def command(self, action, *args):
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main(["network", action, *args])
        self.assertEqual((stdout if code else stderr).getvalue(), "")
        return code, json.loads((stderr if code else stdout).getvalue())

    def qualify_command(self, *extra_args):
        return self.command("qualify-udp-probe-batch", *_ARGS, "--output", "retained", "--timeout", "70", "--cleanup-timeout", "21",
                            *extra_args)

    def test_readiness_reports_all_instances_without_output_or_live_claim(self):
        code, report = self.command("check-udp-probe-batch", *_ARGS, "--timeout", "70")
        self.assertEqual((code, report), (0, {
            "ok": True, "scope": "managed-udp-peer-probe-batch-readiness", "live_containment_verified": False,
            "instances": [{"instance_id": label, "environment_sha256": "8" * 64} for label in ("north", "south")],
        }))
        self.load.assert_called_once_with(Path(_LAB))
        self.check.assert_called_once_with(
            self.config.state, self.config.pairs, policy=self.config.policy, namespace=self.namespace,
            budget=Budget(_RUN, 270.0, self.cancellation), operator_authorized=True,
        )
        self.run_batch.assert_not_called()
        self.open_packet.assert_not_called()
        self.publish.assert_not_called()

    def test_qualification_publishes_only_after_retirement_and_namespace_close(self):
        code, report = self.qualify_command()
        self.assertEqual((code, report), (0, {"ok": True, "scope": "retained-native-udp-peer-batch", "run_id": _RUN}))
        self.assertEqual(self.events, [
            "namespace pinned", "batch lease held", "output reserved", "batch retired", "namespace checked",
            "packet published", "output closed",
        ])
        self.assertIs(self.run_batch.call_args.kwargs["measure_workload_cgroup"], False)
        self.publish.assert_called_once()

    def test_qualification_routes_the_explicit_workload_measurement(self):
        code, _ = self.qualify_command("--measure-workload-cgroup")
        self.assertEqual(code, 0)
        self.assertIs(self.run_batch.call_args.kwargs["measure_workload_cgroup"], True)

    def test_paused_qualification_calls_only_the_scoped_workflow_without_output(self):
        observation = {"run_id": _RUN, "retired": True}
        digest = "7" * 64
        self.pause_batch.return_value = observation, digest
        code, report = self.command(_PAUSED_ACTION, *_ARGS, "--timeout", "70", "--cleanup-timeout", "21")
        self.assertEqual((code, report), (0, {
            "ok": True, "scope": _PAUSED_SCOPE, "run_id": _RUN,
            "paused_observation": observation, "paused_report_sha256": digest,
        }))
        self.load.assert_called_once_with(Path(_LAB))
        self.pause_batch.assert_called_once_with(
            self.config.state, self.config.pairs, policy=self.config.policy, namespace=self.namespace,
            budget=Budget(_RUN, 270.0, self.cancellation), cleanup_seconds=21, operator_authorized=True,
        )
        self.assertEqual(self.events, ["namespace pinned", "namespace checked"])
        for operation in (self.check, self.run_batch, self.open_packet, self.publish, self.recover_batch):
            operation.assert_not_called()

    def test_paused_failure_reports_the_run_for_original_recovery_without_a_receipt(self):
        for refusal, expected_run in ((NativeUdpProbeActiveRun(_OTHER_RUN), _OTHER_RUN),
                                      (RecoveryRequired("batch needs retirement"), _RUN)):
            with self.subTest(error=type(refusal).__name__):
                self.pause_batch.side_effect = refusal
                self.assertEqual(self.command(_PAUSED_ACTION, *_ARGS), (1, {
                    "ok": False, "scope": _PAUSED_SCOPE, "run_id": expected_run, "error": str(refusal),
                }))
        self.open_packet.assert_not_called()
        self.publish.assert_not_called()

    def test_paused_qualification_refuses_packet_output_arguments(self):
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as exc:
            main(["network", _PAUSED_ACTION, *_ARGS, "--output", "retained"])
        self.assertEqual(exc.exception.code, 2)
        self.load.assert_not_called()

    def test_original_active_run_preempts_output_and_readiness_uses_no_new_id(self):
        self.run_batch.side_effect = NativeUdpProbeActiveRun(_OTHER_RUN)
        self.check.side_effect = NativeUdpProbeActiveRun(_OTHER_RUN)
        for operation in (self.qualify_command, lambda: self.command("check-udp-probe-batch", *_ARGS)):
            code, report = operation()
            self.assertEqual((code, report["ok"], report["run_id"]), (1, False, _OTHER_RUN))
        self.check.side_effect = RecoveryRequired("prerequisite unavailable")
        code, report = self.command("check-udp-probe-batch", *_ARGS)
        self.assertEqual((code, report["error"]), (1, "prerequisite unavailable"))
        self.assertNotIn("run_id", report)
        self.open_packet.assert_not_called()
        self.publish.assert_not_called()

    def test_failed_or_cancelled_qualification_leaves_the_reserved_packet_incomplete(self):
        for reason in (RunCancelled("cancelled"), RecoveryRequired("batch needs retirement")):
            with self.subTest(error=type(reason).__name__):
                def fail_after_reservation(*_args, **options):
                    self.events.append("batch lease held")
                    options["reserve_output"]()
                    raise reason

                self.run_batch.side_effect = fail_after_reservation
                code, report = self.qualify_command()
                self.assertEqual((code, report["run_id"], report["error"]), (1, _RUN, str(reason)))
                self.assertEqual(self.events[-2:], ["namespace checked", "output closed"])
        self.publish.assert_not_called()

    def test_recovery_checks_original_id_and_never_attaches_a_console(self):
        code, report = self.command("recover-udp-probe-batch", _OTHER_RUN, *_ARGS)
        self.assertEqual((code, report["ok"]), (1, False))
        self.batch.stop.assert_not_called()

        code, report = self.command("recover-udp-probe-batch", _RUN, *_ARGS, "--cleanup-timeout", "33")
        self.assertEqual((code, report["run_id"], report["retired"]), (0, _RUN, True))
        state, environments = self.recover_batch.call_args.args
        self.assertIs(state, self.config.state)
        self.assertEqual(environments, tuple(pair.environment for pair in self.config.pairs))
        options = self.recover_batch.call_args.kwargs
        self.assertIs(options["recover"], True)
        self.assertIs(options["namespace"], self.namespace)
        self.assertEqual(options["guests"], tuple(role.guest for pair in self.config.pairs for role in (pair.sender, pair.receiver)))
        with self.assertRaises(RecoveryRequired):
            options["open_console"](Mock(), Mock())
        self.batch.stop.assert_called_once_with(budget=Budget(_RUN, 233.0))
        self.open_packet.assert_not_called()

    def test_invalid_authority_timeouts_and_run_id_preempt_enrollment(self):
        for action, args in (
            ("check-udp-probe-batch", ("--lab", _LAB)),
            ("check-udp-probe-batch", (*_ARGS, "--timeout", "0")),
            (_PAUSED_ACTION, ("--lab", _LAB)),
            (_PAUSED_ACTION, (*_ARGS, "--timeout", "0")),
            (_PAUSED_ACTION, (*_ARGS, "--cleanup-timeout", "301")),
            ("qualify-udp-probe-batch", (*_ARGS, "--output", "retained", "--cleanup-timeout", "301")),
            ("recover-udp-probe-batch", ("bad-id", *_ARGS)),
        ):
            with self.subTest(action=action, args=args):
                code, report = self.command(action, *args)
                self.assertEqual((code, report["ok"]), (1, False))
        self.load.assert_not_called()
        self.pin.assert_not_called()
        self.pause_batch.assert_not_called()
        self.open_packet.assert_not_called()

    def test_offline_packet_verification_only_reads_the_requested_packet(self):
        with patch("chameleon.udp_peer_probe_batch_packet.verify_udp_probe_batch_packet") as verify:
            verify.return_value = {"run_id": _RUN}
            self.assertEqual(self.command("verify-udp-probe-batch-packet", "retained"), (0, {"ok": True, "run_id": _RUN}))
            verify.assert_called_once_with(Path("retained"))
            verify.side_effect = EvidenceError("packet incomplete")
            self.assertEqual(self.command("verify-udp-probe-batch-packet", "retained"), (1, {
                "ok": False, "error": "packet incomplete",
            }))
        self.load.assert_not_called()
        self.run_batch.assert_not_called()
        self.pin.assert_not_called()


if __name__ == "__main__":
    unittest.main()
