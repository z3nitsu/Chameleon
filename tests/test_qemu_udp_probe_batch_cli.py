# SPDX-License-Identifier: GPL-3.0-or-later
"""Native UDP batch command routing without host, console or VM operations."""

from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
import os
from pathlib import Path, PurePosixPath
import sys
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.controller import Budget, RecoveryRequired, RunCancelled
from chameleon.evidence_manifest import EvidenceError
from chameleon.network_environment import validate_network_environment
from chameleon.paused_report import encode_paused_report
from chameleon.qemu_batch_journal import (
    NATIVE_PAUSED_REPORT_SCOPE, BatchGeneration, BatchMember, BatchOperation, QemuBatchJournal,
)
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.qemu_managed_batch import QemuPausedStartFailure, QemuPausedStartStage
from chameleon.qemu_native_state import create_native_qemu_state, open_native_qemu_state
from chameleon.qemu_udp_peer_batch import udp_paused_enrollment_sha256
from chameleon.qemu_udp_peer_qualification import NativeUdpProbeActiveRun
from chameleon.qemu_udp_probe_batch_config import _batch_configuration
from native_journal_fixture import record_guarded_start
from test_qemu_udp_probe_batch_config import batch_document
from test_qemu_udp_probe_config import _firmware_document


_MODULE = "chameleon.qemu_udp_probe_batch_cli"
_LAB = "private-batch.json"
_RUN = "4" * 32
_OTHER_RUN = "5" * 32
_ARGS = ("--lab", _LAB, "--operator-authorized")
_PAUSED_ACTION = "qualify-udp-probe-batch-paused"
_SHOW_PAUSED_ACTION = "show-udp-probe-batch-paused"
_PAUSED_SCOPE = "managed-udp-peer-probe-batch-paused-qualification"
_RESUME_PUBLICATION = "resume-udp-probe-batch-publication"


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
        self.allocate_run = self.enterContext(patch(f"{_MODULE}.uuid4", return_value=SimpleNamespace(hex=_RUN)))
        self.enterContext(patch(f"{_MODULE}.monotonic", return_value=200.0))
        self.enterContext(patch("chameleon.controller.monotonic", return_value=200.0))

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
        options["publish_retired"](self.result, self.bind_packet)
        return self.result

    def bind_packet(self, digest, device, inode):
        self.assertEqual((digest, device, inode), ("a" * 64, 24, 32))
        self.events.append("publication bound")

    def publish_packet(self, packet, pairs, result, *, bind_publication, budget):
        self.assertIs(packet, self.packet)
        self.assertIs(pairs, self.config.pairs)
        self.assertIs(result, self.result)
        self.assertEqual(budget, Budget(_RUN, 270.0, self.cancellation))
        bind_publication("a" * 64, 24, 32)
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
        with patch(f"{_MODULE}.udp_paused_enrollment_sha256", return_value="b" * 64) as digest:
            code, report = self.command("check-udp-probe-batch", *_ARGS, "--timeout", "70")
        digest.assert_called_once_with(self.config.state, self.config.pairs, policy=self.config.policy, namespace=self.config.namespace)
        self.assertEqual((code, report), (0, {
            "ok": True, "scope": "managed-udp-peer-probe-batch-readiness", "live_containment_verified": False,
            "enrollment_sha256": "b" * 64,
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

    def test_qualification_publishes_after_retirement_under_the_original_lease(self):
        code, report = self.qualify_command()
        self.assertEqual((code, report), (0, {"ok": True, "scope": "retained-native-udp-peer-batch", "run_id": _RUN}))
        self.assertEqual(self.events, [
            "namespace pinned", "batch lease held", "output reserved", "batch retired", "publication bound",
            "packet published", "namespace checked", "output closed",
        ])
        self.assertIs(self.run_batch.call_args.kwargs["measure_workload_cgroup"], False)
        self.assertIsNone(self.run_batch.call_args.kwargs.get("required_leaf_memory_bytes"))
        self.publish.assert_called_once()

    def test_readiness_pin_controls_both_batch_qualification_modes_before_any_effect(self):
        topology, document = batch_document()
        document["policy"]["firmware"] = _firmware_document()
        config = _batch_configuration(document, {Path(document["pairs"][0]["topology"]): validate_network_environment(topology)})
        self.config = self.load.return_value = config
        code, readiness = self.command("check-udp-probe-batch", *_ARGS, "--timeout", "70")
        self.assertEqual(code, 0)
        pin = udp_paused_enrollment_sha256(config.state, config.pairs, policy=config.policy, namespace=config.namespace)
        self.assertEqual(readiness["enrollment_sha256"], pin)
        self.pin.reset_mock()
        self.allocate_run.reset_mock()
        self.events.clear()

        def pause_with_pin(value):
            return self.command(_PAUSED_ACTION, *_ARGS, "--timeout", "70", "--cleanup-timeout", "21", "--enrollment-sha256", value)

        changed = replace(config, policy=replace(config.policy, apparmor_profile="chameleon-different-reviewed-profile"))
        self.assertIs(changed.pairs, config.pairs)
        for select in (lambda value: self.qualify_command("--enrollment-sha256", value), pause_with_pin):
            for selected, expected, reason in (
                (config, "A" * 64, "lowercase SHA-256"), (changed, pin, "differs from the supplied SHA-256 pin"),
            ):
                self.load.return_value = selected
                code, refusal = select(expected)
                self.assertEqual((code, refusal["ok"]), (1, False))
                self.assertIn(reason, refusal["error"])
                self.assertNotIn("run_id", refusal)
                self.assertNotIn("enrollment_sha256", refusal)
        for operation in (self.allocate_run, self.pin, self.run_batch, self.pause_batch, self.open_packet, self.publish, self.recover_batch):
            operation.assert_not_called()

        self.load.return_value = config
        self.pause_batch.return_value = {"version": 2, "run_id": _RUN, "enrollment_sha256": pin}, "7" * 64
        with patch(f"{_MODULE}.udp_paused_enrollment_sha256", wraps=udp_paused_enrollment_sha256) as digest:
            self.assertEqual(pause_with_pin(pin)[0], 0)
            digest.assert_called_once()
            digest.reset_mock()
            self.assertEqual(self.qualify_command("--enrollment-sha256", pin)[0], 0)
            digest.assert_called_once()
        self.pause_batch.assert_called_once()
        self.run_batch.assert_called_once()
        self.open_packet.assert_called_once()

    def test_qualification_routes_the_explicit_workload_measurement(self):
        code, _ = self.qualify_command("--measure-workload-cgroup")
        self.assertEqual(code, 0)
        self.assertIs(self.run_batch.call_args.kwargs["measure_workload_cgroup"], True)
        self.assertIsNone(self.run_batch.call_args.kwargs.get("required_leaf_memory_bytes"))

    def test_measured_batch_forwards_the_exact_requested_leaf_limit(self):
        for limit in (1, 2**64 - 1):
            with self.subTest(limit=limit):
                code, report = self.qualify_command("--measure-workload-cgroup", "--require-leaf-memory-bytes", str(limit))
                self.assertEqual((code, report["ok"]), (0, True))
                options = self.run_batch.call_args.kwargs
                self.assertIs(options["measure_workload_cgroup"], True)
                self.assertIs(type(options["required_leaf_memory_bytes"]), int)
                self.assertEqual(options["required_leaf_memory_bytes"], limit)

    def test_invalid_leaf_limit_fails_before_batch_enrollment_or_output(self):
        from chameleon.qemu_udp_probe_batch_cli import qualify_udp_probe_batch_command

        for measure, limit in (
            (False, 4096), (True, 0), (True, -1), (True, 2**64), (True, True), (True, False), (True, 1.0), (True, "1"),
        ):
            with self.subTest(measure=measure, limit=limit):
                with self.assertRaises(ConfigurationError):
                    qualify_udp_probe_batch_command(
                        lab=Path(_LAB), output=Path("retained"), operator_authorized=True, timeout=70, cleanup_timeout=21,
                        measure_workload_cgroup=measure, required_leaf_memory_bytes=limit,
                    )
        measured, pin = "--measure-workload-cgroup", "--require-leaf-memory-bytes"
        invalid = ("0", "-1", str(2**64), "01", "1_0", "+1", "１", "max", "1" * 21)
        for flags in ((pin, "4096"), (measured, pin, "1", pin, "2"), *((measured, pin, value) for value in invalid)):
            with self.subTest(flags=flags):
                code, report = self.qualify_command(*flags)
                self.assertEqual((code, report["ok"]), (1, False))
                self.assertIn("memory", report["error"])
                self.assertNotIn("run_id", report)
        for operation in (self.load, self.allocate_run, self.pin, self.run_batch, self.open_packet, self.publish):
            operation.assert_not_called()

    def test_leaf_limit_is_unsupported_outside_full_batch_qualification(self):
        for action, args in (("check-udp-probe-batch", ()), (_PAUSED_ACTION, ()), ("recover-udp-probe-batch", (_RUN,))):
            with self.subTest(action=action):
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as exc:
                    main(["network", action, *args, *_ARGS, "--require-leaf-memory-bytes", "4096"])
                self.assertEqual(exc.exception.code, 2)
        self.load.assert_not_called()

    def test_late_cancellation_prevents_publication(self):
        def cancel_before_publication(*args, **kwargs):
            self.cancellation.set()
            return self.run_native(*args, **kwargs)

        self.run_batch.side_effect = cancel_before_publication
        code, report = self.qualify_command()
        self.assertEqual((code, report["run_id"], report["error"]), (1, _RUN, "cancellation requested"))
        self.assertNotIn("publication_receipt_recorded", report)
        self.publish.assert_not_called()
        self.assertEqual(self.events[-3:], ["batch retired", "namespace checked", "output closed"])

    def test_failed_marker_install_reports_durable_publication_binding(self):
        def fail_after_binding(*_args, **kwargs):
            kwargs["bind_publication"]("a" * 64, 24, 32)
            raise OSError("completion marker failed")

        self.publish.side_effect = fail_after_binding
        code, report = self.qualify_command()
        self.assertEqual((code, report["run_id"], report["publication_receipt_recorded"], report["error"]),
                         (1, _RUN, True, "completion marker failed"))

    def test_publication_resume_uses_original_state_without_guest_or_network_access(self):
        enrollment, pin = "b" * 64, "a" * 64
        lease = Mock()
        lease.journal.udp_batch_packet_publication.return_value = (pin, 24, 32)
        with (
            patch(f"{_MODULE}.udp_paused_enrollment_sha256", return_value=enrollment) as digest,
            patch(f"{_MODULE}.open_native_qemu_state", return_value=nullcontext(lease)) as state,
            patch(f"{_MODULE}.resume_udp_probe_batch_packet", return_value={"run_id": _RUN, "manifest_sha256": pin}) as resume,
        ):
            options = _RUN, *_ARGS, "--output", "retained", "--timeout", "8"
            self.assertEqual(self.command(_RESUME_PUBLICATION, *options), (0, {"ok": True, "run_id": _RUN, "manifest_sha256": pin}))
            digest.assert_called_once_with(
                self.config.state, self.config.pairs, policy=self.config.policy, namespace=self.config.namespace,
            )
            state.assert_called_once_with(self.config.state, operator_authorized=True)
            lease.journal.udp_batch_packet_publication.assert_called_once_with(
                _RUN, enrollment_sha256=enrollment, native_namespace=self.config.namespace,
            )
            resume.assert_called_once_with(
                Path("retained").absolute(), owner_uid=self.config.policy.uid, run_id=_RUN, manifest_sha256=pin,
                directory_device=24, directory_inode=32, budget=Budget(_RUN, 208.0, self.cancellation),
            )
            lease.journal.udp_batch_packet_publication.return_value = None
            resume.reset_mock()
            code, report = self.command(_RESUME_PUBLICATION, *options)
            self.assertEqual((code, report["ok"]), (1, False))
            self.assertIn("no durable publication receipt", report["error"])
            resume.assert_not_called()
        for operation in (self.pin, self.run_batch, self.recover_batch, self.open_packet, self.publish):
            operation.assert_not_called()

    def test_paused_qualification_calls_only_the_scoped_workflow_without_output(self):
        observation = {"version": 2, "run_id": _RUN, "enrollment_sha256": "3" * 64}
        digest = "7" * 64
        self.pause_batch.return_value = observation, digest
        code, report = self.command(_PAUSED_ACTION, *_ARGS, "--timeout", "70", "--cleanup-timeout", "21")
        self.assertEqual((code, report), (0, {
            "ok": True, "scope": _PAUSED_SCOPE, "run_id": _RUN,
            "paused_observation": observation, "paused_report_sha256": digest,
            "enrollment_verification": "exact-enrollment",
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

    def test_paused_failure_reports_typed_stage_through_cleanup_without_private_details(self):
        def interrupted_admission(*_args, **_kwargs):
            try:
                try:
                    raise OSError("private process details /enrolled/private/file")
                except OSError as exc:
                    raise QemuPausedStartFailure(QemuPausedStartStage.QMP_ADMISSION) from exc
            finally:
                raise RecoveryRequired("QEMU Ethernet batch cleanup remains unresolved") from OSError(
                    "private retirement details /enrolled/private/state",
                )

        self.pause_batch.side_effect = interrupted_admission
        self.assertEqual(self.command(_PAUSED_ACTION, *_ARGS), (1, {
            "ok": False, "scope": _PAUSED_SCOPE, "run_id": _RUN, "failed_stage": "qmp-admission",
            "error": "QEMU Ethernet batch cleanup remains unresolved",
        }))
        self.open_packet.assert_not_called()
        self.publish.assert_not_called()

    def test_paused_qualification_refuses_packet_output_arguments(self):
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as exc:
            main(["network", _PAUSED_ACTION, *_ARGS, "--output", "retained"])
        self.assertEqual(exc.exception.code, 2)
        self.load.assert_not_called()

    def test_show_paused_reopens_only_exact_finished_report_in_local_sqlite(self):
        environments = tuple(pair.environment for pair in self.config.pairs)
        for environment in environments:
            environment.attachments = (SimpleNamespace(machine_id="sender"), SimpleNamespace(machine_id="receiver"))
        self.config.pairs = tuple(reversed(self.config.pairs))
        roster = [(environment.instance_id, attachment.machine_id)
                  for environment in environments for attachment in environment.attachments]
        members = tuple(BatchMember(
            instance, machine, f"4e0b8fe6-eb46-46d1-b42b-fb8e1ff2110{index}",
        ) for index, (instance, machine) in enumerate(roster))
        deployment = "d" * 64
        boot = "a35cf345-23f7-4bf5-a902-98211777bb41"
        self.config.namespace = NetworkNamespaceIdentity(boot_id=boot, device=4, inode=500)
        native = (sys.platform == "linux" and hasattr(os, "getresuid") and os.getuid() > 0
                  and os.getresuid() == (os.getuid(),) * 3)
        parent = Path(self.enterContext(TemporaryDirectory(dir="/tmp" if native else None))).resolve(strict=True)
        reader = nullcontext()
        if native:
            self.config.state = create_native_qemu_state(
                PurePosixPath(parent / "state"), deployment_sha256=deployment, members=members, operator_authorized=True,
            )
            path = Path(self.config.state.root) / "batch.sqlite3"
            open_state = open_native_qemu_state
        else:
            path = parent / "batch.sqlite3"
            QemuBatchJournal(path, deployment_sha256=deployment, members=members)

            def open_state(state, *, operator_authorized):
                self.assertIs(state, self.config.state)
                self.assertIs(operator_authorized, True)
                return nullcontext(SimpleNamespace(journal=QemuBatchJournal(
                    path, deployment_sha256=deployment, members=members, existing_only=True,
                )))

            reader = patch(f"{_MODULE}.open_native_qemu_state", side_effect=open_state)

        def retire(journal, run_id):
            owners = journal.reserve(run_id, boot, paused_only=True)
            for pid, owner in enumerate(owners, 100):
                start = journal.begin(owner, BatchOperation.START_PAUSED)
                journal.acknowledge(start, generation=BatchGeneration(pid, 44, "b" * 64))
            for owner in owners:
                journal.acknowledge(journal.begin(owner, BatchOperation.STOP))

        report = {
            "version": 1, "scope": NATIVE_PAUSED_REPORT_SCOPE, "run_id": _RUN, "deployment_sha256": deployment,
            "instances": [{"instance_id": environment.instance_id, "environment_sha256": environment.plan.sha256,
                           "machine_ids": ["receiver", "sender"]} for environment in environments],
        }
        expected = {"ok": False, "scope": _PAUSED_SCOPE, "run_id": _RUN}
        with open_state(self.config.state, operator_authorized=True) as lease:
            retire(lease.journal, _RUN)
        pending_bytes = path.read_bytes()
        with reader:
            code, pending = self.command(_SHOW_PAUSED_ACTION, _RUN, *_ARGS)
            self.assertEqual((code, pending), (1, {**expected,
                "error": "The QEMU paused qualification report requires the original finished run",
            }))
            self.assertEqual(path.read_bytes(), pending_bytes)

            encoded = encode_paused_report(report)
            with open_state(self.config.state, operator_authorized=True) as lease:
                lease.journal.finish(_RUN, paused_report=encoded)
                retire(lease.journal, _OTHER_RUN)
                lease.journal.finish(_OTHER_RUN)
            original = path.read_bytes()

            if native:
                with open_state(self.config.state, operator_authorized=True):
                    self.assertEqual(self.command(_SHOW_PAUSED_ACTION, _RUN, *_ARGS), (1, {
                        **expected, "error": "The native QEMU state directory already has a lease",
                    }))
            self.assertEqual(self.command(_SHOW_PAUSED_ACTION, _RUN, *_ARGS), (0, {
                **expected, "ok": True, "paused_observation": report, "paused_report_sha256": encoded[1],
                "enrollment_verification": "legacy-plan-only",
            }))
            self.assertEqual(self.command(_SHOW_PAUSED_ACTION, _OTHER_RUN, *_ARGS), (1, {
                **expected, "run_id": _OTHER_RUN, "status": "no-paused-report",
            }))
            environments[0].plan.sha256 = "9" * 64
            self.assertEqual(self.command(_SHOW_PAUSED_ACTION, _RUN, *_ARGS), (1, {
                **expected, "error": "The paused report differs from the enrolled UDP environment plans",
            }))
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(set(path.parent.iterdir()), {path})
        for operation in (self.pin, self.check, self.recover_batch, self.pause_batch, self.run_batch, self.open_packet, self.publish):
            operation.assert_not_called()

    def test_show_pinned_report_requires_the_exact_enrollment_without_touching_state(self):
        topology, document = batch_document()
        document["policy"]["firmware"] = _firmware_document()
        config = _batch_configuration(document, {Path(document["pairs"][0]["topology"]): validate_network_environment(topology)})
        enrollment = udp_paused_enrollment_sha256(config.state, config.pairs, policy=config.policy, namespace=config.namespace)
        directory = Path(self.enterContext(TemporaryDirectory()))
        path = directory / "batch.sqlite3"
        deployment = config.state.deployment_sha256
        members = config.state.members
        journal = QemuBatchJournal(path, deployment_sha256=deployment, members=members)
        owners = journal.reserve(
            _RUN, config.namespace.boot_id, paused_only=True, enrollment_sha256=enrollment,
            native_guard_required=True, native_namespace=config.namespace,
        )
        for pid, owner in enumerate(owners, 100):
            record_guarded_start(journal, owner, BatchGeneration(pid, 44, owner.launch_id * 2), config.namespace)
        for owner in owners:
            journal.acknowledge(journal.begin(owner, BatchOperation.STOP))
        report = {
            "version": 2, "scope": NATIVE_PAUSED_REPORT_SCOPE, "run_id": _RUN, "deployment_sha256": deployment,
            "enrollment_sha256": enrollment,
            "instances": [{
                "instance_id": pair.environment.instance_id, "environment_sha256": pair.environment.plan.sha256,
                "machine_ids": sorted(attachment.machine_id for attachment in pair.environment.attachments),
            } for pair in config.pairs],
        }
        payload, digest = encode_paused_report(report)
        journal.finish(_RUN, paused_report=(payload, digest), native_namespace=config.namespace)
        original = path.read_bytes()

        def open_state(state, *, operator_authorized):
            self.assertEqual((state, operator_authorized), (config.state, True))
            return nullcontext(SimpleNamespace(journal=QemuBatchJournal(
                path, deployment_sha256=deployment, members=members, existing_only=True,
            )))

        with patch(f"{_MODULE}.open_native_qemu_state", side_effect=open_state):
            self.load.return_value = config
            self.assertEqual(self.command(_SHOW_PAUSED_ACTION, _RUN, *_ARGS), (0, {
                "ok": True, "scope": _PAUSED_SCOPE, "run_id": _RUN,
                "paused_observation": report, "paused_report_sha256": digest, "enrollment_verification": "exact-enrollment",
            }))
            changed_firmware = replace(config.policy.firmware, directory="/other-reviewed-firmware")
            first, *remaining = config.pairs
            changed_sender = replace(first.sender, image=replace(first.sender.image, runtime_manifest_sha256="f" * 64))
            alternatives = (
                replace(config, policy=replace(config.policy, firmware=changed_firmware)),
                replace(config, policy=replace(config.policy, firmware=None)),
                replace(config, pairs=(replace(first, sender=changed_sender), *remaining)),
            )
            for changed in alternatives:
                self.load.return_value = changed
                code, refusal = self.command(_SHOW_PAUSED_ACTION, _RUN, *_ARGS)
                self.assertEqual((code, refusal), (1, {
                    "ok": False, "scope": _PAUSED_SCOPE, "run_id": _RUN,
                    "error": "The paused report differs from the exact enrolled native configuration",
                }))
            self.load.return_value = replace(config, namespace=replace(config.namespace, inode=config.namespace.inode + 1))
            code, refusal = self.command(_SHOW_PAUSED_ACTION, _RUN, *_ARGS)
            self.assertEqual(code, 1)
            self.assertIn("reserved network namespace", refusal["error"])
        self.assertEqual(path.read_bytes(), original)
        for operation in (self.pin, self.check, self.recover_batch, self.pause_batch, self.run_batch, self.open_packet, self.publish):
            operation.assert_not_called()

    def test_original_active_run_preempts_output_and_readiness_uses_no_new_id(self):
        self.run_batch.side_effect = NativeUdpProbeActiveRun(_OTHER_RUN)
        self.check.side_effect = NativeUdpProbeActiveRun(_OTHER_RUN)
        for operation in (self.qualify_command, lambda: self.command("check-udp-probe-batch", *_ARGS)):
            code, report = operation()
            self.assertEqual((code, report["ok"], report["run_id"]), (1, False, _OTHER_RUN))
            self.assertNotIn("enrollment_sha256", report)
        self.check.side_effect = RecoveryRequired("prerequisite unavailable")
        code, report = self.command("check-udp-probe-batch", *_ARGS)
        self.assertEqual((code, report["error"]), (1, "prerequisite unavailable"))
        self.assertNotIn("run_id", report)
        self.assertNotIn("enrollment_sha256", report)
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
            (_SHOW_PAUSED_ACTION, (_RUN, "--lab", _LAB)),
            (_SHOW_PAUSED_ACTION, ("bad-id", *_ARGS)),
            ("qualify-udp-probe-batch", (*_ARGS, "--output", "retained", "--cleanup-timeout", "301")),
            ("recover-udp-probe-batch", ("bad-id", *_ARGS)),
            (_RESUME_PUBLICATION, (_RUN, "--lab", _LAB, "--output", "retained")),
            (_RESUME_PUBLICATION, ("bad-id", *_ARGS, "--output", "retained")),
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
