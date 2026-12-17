# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the protected native isolation manifest and public command routing."""

from contextlib import contextmanager, nullcontext, redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import qemu_isolation_config as config
from chameleon.__main__ import main
from chameleon.broker_isolation_fixture import isolation_fixture
from chameleon.config import MAX_CONFIG_BYTES, ConfigurationError
from chameleon.controller import RunCancelled
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.isolation_probe_enrollment import compile_isolation_probe
from chameleon.isolation_probe_images import MAX_ISOLATION_PROBE_IMAGES_BYTES
from chameleon.probe_profile import ISOLATION_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_isolation_study import NativeIsolationActiveRun, NativeIsolationStudyResult, isolation_paused_enrollment_sha256
from chameleon.scoped_route_probe_receipt import ScopedIsolationProbeReceipt
from chameleon.udp_peer_probe_trace import udp_probe_port_document
from test_boot_artifacts import policy as boot_policy
from test_qemu_udp_probe_config import _firmware_document


_LAB = Path("/private/isolation/lab.json")
_IMAGES = Path("/private/isolation/images/complete.json")
_OUTPUT = Path("isolation-output")
_ACTIVE = "7" * 32
_BOOT = "a35cf345-23f7-4bf5-a902-98211777bb41"
_UID = 1099


def isolation_documents():
    images = {"version": 1, "scope": "isolation-probe-images", "environments": []}
    guests = []
    for fixture in isolation_fixture():
        instance = fixture.binding.instance_id
        digest = fixture.binding.plan.sha256
        group = {"instance_id": instance, "topology": f"topology-{instance}.json", "topology_sha256": digest, "images": []}
        for port in fixture.ports:
            number = len(guests) + 1
            role = port.attachment.machine_id
            routes, probe = compile_isolation_probe(
                instance, role, environment_sha256=digest, guest_mac=port.guest_mac.hex(":"), frontend_mac=port.frontend_mac.hex(":"),
            )
            initrd = f"isolation-{instance}.{role}.cpio.gz"
            archive_digest = f"{number:064x}"
            build = ScopedIsolationProbeReceipt(
                ISOLATION_PROBE_KERNEL_COMMAND_LINE, role, digest, routes.sha256, "a" * 64, "b" * 64, "c" * 64,
                archive_digest, 1024 + number, probe.sha256,
            )
            group["images"].append({"role": role, "initrd": initrd, "guest_mac": port.guest_mac.hex(),
                                    "frontend_mac": port.frontend_mac.hex(), "image": build.to_dict()})
            guest_boot = boot_policy("/private/isolation/images", owner_uid=_UID)
            guest_boot = replace(guest_boot, initrd=replace(
                guest_boot.initrd, path=f"{guest_boot.directory}/{initrd}", sha256=archive_digest,
            ))
            admitted = replace(port, attachment=replace(port.attachment, adapter_id="native-lab", generation="epoch-1"))
            guests.append({
                "port": udp_probe_port_document(admitted), "domain_uuid": f"e2ad45ce-66ee-4997-9c86-{number:012x}",
                "boot_artifacts": asdict(guest_boot), "vcpus": 1, "memory_mib": 512, "pci_slot": 5,
                "console": {"path": f"/private/isolation/consoles/{instance}.{role}", "identity": {"device": 21, "inode": 10 + number},
                            "directory_identity": {"device": 21, "inode": 7}},
            })
        images["environments"].append(group)
    marker = canonical_json(images) + b"\n"
    lab = {
        "version": 1, "state": {"root": "/private/isolation/state", "uid": _UID, "device": 24,
                                "directory_inode": 1, "journal_inode": 2, "deployment_sha256": "d" * 64},
        "policy": {"executable_sha256": "e" * 64, "uid": _UID, "apparmor_profile": "chameleon-qemu",
                   "serial_limit_bytes": 128 * 1024, "max_vcpus": 6, "max_memory_mib": 3072, "qemu_version": [10, 2, 1],
                   "firmware": _firmware_document()},
        "namespace": {"boot_id": _BOOT, "device": 4, "inode": 55}, "images_manifest": "/private/isolation/images/complete.json",
        "images_manifest_sha256": sha256(marker).hexdigest(), "guests": guests,
    }
    return lab, marker


def _command(*args):
    stdout, stderr = StringIO(), StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(["network", *args])
    if bool(stdout.getvalue()) == bool(stderr.getvalue()):
        raise AssertionError("The command did not write to exactly one stream")
    return code, json.loads(stderr.getvalue() if code else stdout.getvalue())


class NativeIsolationConfigTests(unittest.TestCase):
    def setUp(self):
        self.lab, self.marker = isolation_documents()
        self.enterContext(patch.object(config, "sys", SimpleNamespace(platform="linux")))
        self.read = self.enterContext(patch.object(config, "_read_operator_file", side_effect=self._read))

    def _read(self, path, *, limit, label):
        if path == _LAB:
            self.assertEqual((limit, label), (MAX_CONFIG_BYTES, "native isolation study enrollment"))
            return canonical_json(self.lab)
        self.assertEqual((path, limit, label), (_IMAGES, MAX_ISOLATION_PROBE_IMAGES_BYTES, "isolation image manifest"))
        return self.marker

    def test_loads_only_the_exact_manifest_and_reorders_six_typed_guests(self):
        self.lab["guests"].reverse()

        result = config.load_native_isolation_config(_LAB)

        self.assertEqual(self.read.call_count, 2)
        self.assertEqual(tuple(group.environment.instance_id for group in result.groups), ("alpha", "beta"))
        for group, fixed in zip(result.groups, isolation_fixture(), strict=True):
            self.assertEqual(group.environment.plan, fixed.binding.plan)
            self.assertEqual(tuple(guest.member.machine_id for guest in group.guests), ("sender", "receiver", "witness"))
            for entry in group.guests:
                guest = entry.guest
                self.assertEqual((guest.kernel_cmdline, guest.initrd_bytes, guest.boot_artifacts.initrd.sha256), (
                    ISOLATION_PROBE_KERNEL_COMMAND_LINE, entry.image.archive_bytes, entry.image.archive_sha256,
                ))
                self.assertEqual(guest.port.attachment.adapter_id, "native-lab")
        self.assertEqual(len(result.state.members), 6)
        self.assertEqual(result.namespace.boot_id, _BOOT)

    def test_refuses_bad_pin_wrong_archive_and_duplicate_guests(self):
        original, _ = isolation_documents()
        for change, message in (
            (lambda lab: lab.update(images_manifest_sha256="f" * 64), "recorded SHA-256"),
            (lambda lab: lab["guests"][0]["boot_artifacts"]["initrd"].update(sha256="c" * 64), "initrd name or SHA-256"),
            (lambda lab: lab["guests"][0]["boot_artifacts"]["initrd"].update(path="/private/isolation/images/relabelled.cpio.gz"),
             "initrd name or SHA-256"),
            (lambda lab: lab["guests"][0]["port"].update(guest_mac="020000000099"), "role and MACs"),
            (lambda lab: lab["guests"].__setitem__(0, lab["guests"][1]), "repeats a fixed guest role"),
        ):
            self.lab = json.loads(json.dumps(original))
            change(self.lab)
            with self.subTest(message=message), self.assertRaisesRegex(ConfigurationError, message):
                config.load_native_isolation_config(_LAB)

    def test_refuses_unreviewed_fields_and_missing_authority_inputs_before_image_read(self):
        for update in ({"version": True}, {"topology": "elsewhere.json"}, {"guests": []}, {"images_manifest_sha256": True}):
            self.lab, _ = isolation_documents()
            self.lab.update(update)
            self.read.reset_mock()
            with self.subTest(update=tuple(update)), self.assertRaises(ConfigurationError):
                config.load_native_isolation_config(_LAB)
            self.assertEqual(self.read.call_count, 1)


class NativeIsolationCliTests(unittest.TestCase):
    def setUp(self):
        from chameleon import qemu_isolation_cli as cli

        lab, marker = isolation_documents()
        with patch.object(config, "_read_operator_file", return_value=marker):
            self.config = config._configuration(lab)
        self.enrollment = isolation_paused_enrollment_sha256(
            self.config.state, self.config.groups, self.config.policy, self.config.namespace,
        )
        self.cancellation = Event()
        self.namespace = object()
        self.packet = object()
        self.events = []
        self.load = self.enterContext(patch.object(cli, "load_native_isolation_config", return_value=self.config))
        self.pin = self.enterContext(patch.object(cli, "pin_network_namespace", side_effect=self._pin))
        self.enterContext(patch.object(cli, "_cancellation_signals", side_effect=self._cancellation))
        self.check = self.enterContext(patch.object(cli, "check_native_isolation_study"))
        self.run = self.enterContext(patch.object(cli, "run_native_isolation_study", side_effect=self._run))
        self.recover = self.enterContext(patch.object(cli, "recover_native_isolation_study"))
        self.output = self.enterContext(patch.object(cli, "open_isolation_study_output", side_effect=self._open_output))
        self.publish = self.enterContext(patch.object(cli, "publish_isolation_study_packet", side_effect=self._publish))
        self.args = "--lab", str(_LAB), "--operator-authorized"

    @contextmanager
    def _pin(self, *, expected):
        self.assertIs(expected, self.config.namespace)
        self.events.append("namespace pinned")
        yield self.namespace
        self.events.append("namespace verified and closed")

    @contextmanager
    def _cancellation(self):
        yield self.cancellation

    @contextmanager
    def _open_output(self, path, *, owner_uid, run_id):
        self.events.append("output reserved")
        try:
            yield self.packet
        finally:
            self.events.append("output closed")

    def _run(self, state, groups, **options):
        options["reserve_output"]()
        self.events.append("run retired")
        result = NativeIsolationStudyResult(options["budget"].run_id, (), (), 1, (), ())
        options["publish_retired"](result, self._bind_publication)
        return result

    def _bind_publication(self, manifest_sha256, device, inode):
        self.assertEqual((manifest_sha256, device, inode), ("a" * 64, 24, 32))
        self.events.append("bound journal receipt")

    def _publish(self, packet, groups, result, *, bind_publication, budget):
        self.assertEqual(budget.run_id, result.run_id)
        self.assertIs(budget.cancellation, self.cancellation)
        budget.check()
        bind_publication("a" * 64, 24, 32)
        self.events.append("published")
        return {"run_id": result.run_id}

    def test_qualification_publishes_after_retirement_under_the_original_lease(self):
        code, report = _command("qualify-isolation-study", *self.args, "--output", str(_OUTPUT), "--timeout", "9",
                                "--cleanup-timeout", "11", "--enrollment-sha256", self.enrollment)

        self.assertEqual((code, report["ok"]), (0, True))
        self.assertEqual(self.events, ["namespace pinned", "output reserved", "run retired", "bound journal receipt", "published",
                                      "namespace verified and closed", "output closed"])
        self.run.assert_called_once()
        self.assertEqual(self.run.call_args.args, (self.config.state, self.config.groups))
        options = self.run.call_args.kwargs
        self.assertEqual((options["budget"].run_id, options["cleanup_seconds"], options["namespace"]),
                         (report["run_id"], 11, self.namespace))
        self.assertIs(options["budget"].cancellation, self.cancellation)
        self.assertIs(options["measure_workload_cgroup"], False)
        self.assertIsNone(options.get("required_leaf_memory_bytes"))
        self.assertGreater(options["budget"].deadline, monotonic())
        self.output.assert_called_once_with(_OUTPUT.absolute(), owner_uid=_UID, run_id=report["run_id"])
        self.assertEqual(self.publish.call_args.args[:2], (self.packet, self.config.groups))

    def test_workload_measurement_requires_explicit_opt_in_and_reaches_the_runner(self):
        from chameleon.qemu_isolation_cli import qualify_isolation_study_command

        with self.assertRaisesRegex(ConfigurationError, "explicit Boolean"):
            qualify_isolation_study_command(lab=_LAB, output=_OUTPUT, operator_authorized=True, timeout=9,
                                            cleanup_timeout=11, measure_workload_cgroup=1)
        self.load.assert_not_called()
        self.run.assert_not_called()

        code, report = _command("qualify-isolation-study", *self.args, "--output", str(_OUTPUT), "--measure-workload-cgroup")
        self.assertEqual((code, report["ok"]), (0, True))
        self.assertIs(self.run.call_args.kwargs["measure_workload_cgroup"], True)
        self.assertIsNone(self.run.call_args.kwargs.get("required_leaf_memory_bytes"))

    def test_measured_isolation_study_forwards_the_exact_requested_leaf_limit(self):
        for limit in (1, 2**64 - 1):
            with self.subTest(limit=limit):
                code, report = _command("qualify-isolation-study", *self.args, "--output", str(_OUTPUT),
                                        "--measure-workload-cgroup", "--require-leaf-memory-bytes", str(limit))
                self.assertEqual((code, report["ok"]), (0, True))
                options = self.run.call_args.kwargs
                self.assertIs(options["measure_workload_cgroup"], True)
                self.assertIs(type(options["required_leaf_memory_bytes"]), int)
                self.assertEqual(options["required_leaf_memory_bytes"], limit)

    def test_invalid_leaf_limit_fails_before_isolation_enrollment_or_output(self):
        from chameleon.qemu_isolation_cli import qualify_isolation_study_command

        for measure, limit in (
            (False, 4096), (True, 0), (True, -1), (True, 2**64), (True, True), (True, False), (True, 1.0), (True, "1"),
        ):
            with self.subTest(measure=measure, limit=limit):
                with self.assertRaises(ConfigurationError):
                    qualify_isolation_study_command(
                        lab=_LAB, output=_OUTPUT, operator_authorized=True, timeout=9, cleanup_timeout=11,
                        measure_workload_cgroup=measure, required_leaf_memory_bytes=limit,
                    )
        measured, pin = "--measure-workload-cgroup", "--require-leaf-memory-bytes"
        invalid = ("0", "-1", str(2**64), "01", "1_0", "+1", "１", "max", "1" * 21)
        for flags in ((pin, "4096"), (measured, pin, "1", pin, "2"), *((measured, pin, value) for value in invalid)):
            with self.subTest(flags=flags):
                code, report = _command("qualify-isolation-study", *self.args, "--output", str(_OUTPUT), *flags)
                self.assertEqual((code, report["ok"]), (1, False))
                self.assertIn("memory", report["error"])
                self.assertNotIn("run_id", report)
        for operation in (self.load, self.pin, self.run, self.output, self.publish):
            operation.assert_not_called()

    def test_leaf_limit_is_unsupported_outside_full_isolation_qualification(self):
        for action, args in (("check-isolation-study", ()), ("qualify-isolation-study-paused", ()),
                             ("recover-isolation-study", (_ACTIVE,))):
            with self.subTest(action=action):
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as exc:
                    main(["network", action, *args, *self.args, "--require-leaf-memory-bytes", "4096"])
                self.assertEqual(exc.exception.code, 2)
        self.load.assert_not_called()

    def test_original_active_run_and_late_cancellation_withhold_publication(self):
        self.run.side_effect = NativeIsolationActiveRun(_ACTIVE)
        args = "qualify-isolation-study", *self.args, "--output", str(_OUTPUT)
        code, active = _command(*args)
        self.assertEqual((code, active["ok"], active["run_id"]), (1, False, _ACTIVE))
        self.output.assert_not_called()
        self.events.clear()

        def cancel_after_retirement(*args, **options):
            self.cancellation.set()
            return self._run(*args, **options)

        self.run.side_effect = cancel_after_retirement
        code, cancelled = _command(*args)
        self.assertEqual((code, cancelled["ok"], cancelled["error"]), (1, False, str(RunCancelled("cancellation requested"))))
        self.publish.assert_not_called()
        self.assertEqual(self.events, ["namespace pinned", "output reserved", "run retired", "output closed"])

    def test_resume_publication_checks_original_journal_without_opening_the_network_namespace(self):
        from chameleon import qemu_isolation_cli as cli

        enrollment, pin = "a" * 64, "b" * 64
        with (
            patch.object(cli, "isolation_paused_enrollment_sha256", return_value=enrollment) as digest,
            patch.object(cli, "open_native_qemu_state") as open_state,
            patch.object(cli, "resume_isolation_study_packet", return_value={"manifest_sha256": pin}) as resume,
        ):
            lease = open_state.return_value.__enter__.return_value
            lease.journal.isolation_packet_publication.return_value = (pin, 24, 32)
            args = "resume-isolation-study-publication", _ACTIVE, *self.args, "--output", str(_OUTPUT), "--timeout", "8"
            code, report = _command(*args)
            self.assertEqual((code, report), (0, {"ok": True, "manifest_sha256": pin}))
            digest.assert_called_once_with(self.config.state, self.config.groups, self.config.policy, self.config.namespace)
            open_state.assert_called_once_with(self.config.state, operator_authorized=True)
            lease.journal.isolation_packet_publication.assert_called_once_with(
                _ACTIVE, enrollment_sha256=enrollment, native_namespace=self.config.namespace,
            )
            options = resume.call_args.kwargs
            self.assertEqual(resume.call_args.args, (_OUTPUT.absolute(),))
            self.assertEqual((options["owner_uid"], options["run_id"], options["manifest_sha256"],
                              options["directory_device"], options["directory_inode"]), (_UID, _ACTIVE, pin, 24, 32))
            self.assertIs(options["budget"].cancellation, self.cancellation)

            lease.journal.isolation_packet_publication.return_value = None
            resume.reset_mock()
            code, report = _command(*args)
            self.assertEqual((code, report["ok"]), (1, False))
            self.assertIn("no durable publication receipt", report["error"])
            resume.assert_not_called()
        self.pin.assert_not_called()
        self.run.assert_not_called()
        self.recover.assert_not_called()

    def test_readiness_recovery_and_offline_verification_use_separate_entrypoints(self):
        code, readiness = _command("check-isolation-study", *self.args)
        self.assertEqual((code, readiness["ok"], readiness["live_containment_verified"]), (0, True, False))
        self.assertEqual(readiness["enrollment_sha256"], self.enrollment)
        code, retired = _command("recover-isolation-study", _ACTIVE, *self.args)
        self.assertEqual((code, retired["ok"], retired["run_id"], retired["retired"]), (0, True, _ACTIVE, True))
        self.assertEqual(self.recover.call_args.kwargs["budget"].run_id, _ACTIVE)
        self.assertIs(self.recover.call_args.kwargs["namespace"], self.namespace)
        self.output.assert_not_called()
        self.publish.assert_not_called()
        self.run.assert_not_called()
        self.pin.reset_mock()
        self.load.reset_mock()
        with patch("chameleon.isolation_study_packet.verify_isolation_study_packet", return_value={"run_id": _ACTIVE}) as verify:
            pin = "a" * 64
            self.assertEqual(_command("verify-isolation-study", "retained", "--manifest-sha256", pin), (0, {"ok": True, "run_id": _ACTIVE}))
            verify.assert_called_once_with(Path("retained"), expected_manifest_sha256=pin)
            verify.side_effect = EvidenceError("The selected packet is invalid")
            self.assertEqual(_command("verify-isolation-study", "retained"), (1, {"ok": False, "error": "The selected packet is invalid"}))
        self.pin.assert_not_called()
        self.load.assert_not_called()

    def test_paused_qualification_has_its_own_deadline_and_never_reserves_a_run_packet(self):
        receipt = {"version": 2, "enrollment_sha256": self.enrollment}
        with patch("chameleon.qemu_isolation_cli.qualify_native_isolation_study_paused", return_value=(receipt, "b" * 64)) as qualify:
            code, payload = _command("qualify-isolation-study-paused", *self.args, "--timeout", "12",
                                     "--cleanup-timeout", "14", "--enrollment-sha256", self.enrollment)

        self.assertEqual((code, payload["paused_observation"], payload["paused_report_sha256"]), (0, receipt, "b" * 64))
        self.assertEqual(payload["enrollment_verification"], "exact-enrollment")
        self.assertEqual(self.events, ["namespace pinned", "namespace verified and closed"])
        self.assertEqual(qualify.call_args.args, (self.config.state, self.config.groups))
        options = qualify.call_args.kwargs
        self.assertEqual((options["budget"].run_id, options["cleanup_seconds"], options["namespace"]),
                         (payload["run_id"], 14, self.namespace))
        self.assertIs(options["budget"].cancellation, self.cancellation)
        self.run.assert_not_called()
        self.output.assert_not_called()

    def test_readiness_failure_omits_the_enrollment_pin(self):
        self.check.side_effect = NativeIsolationActiveRun(_ACTIVE)
        code, report = _command("check-isolation-study", *self.args)
        self.assertEqual((code, report["ok"], report["run_id"]), (1, False, _ACTIVE))
        self.assertNotIn("enrollment_sha256", report)

    def test_changed_enrollment_refuses_both_qualifications_before_attempt_or_output(self):
        from chameleon import qemu_isolation_cli as cli

        self.load.return_value = replace(self.config, namespace=replace(self.config.namespace, inode=56))
        with (
            patch.object(cli, "uuid4") as start_attempt,
            patch.object(cli, "qualify_native_isolation_study_paused") as start_paused,
            patch.object(cli, "open_native_qemu_state") as journal,
        ):
            for action, extra in (("qualify-isolation-study", ("--output", str(_OUTPUT))),
                                  ("qualify-isolation-study-paused", ())):
                with self.subTest(action=action):
                    code, report = _command(action, *self.args, *extra, "--enrollment-sha256", self.enrollment)
                    self.assertEqual((code, report["ok"]), (1, False))
                    self.assertIn("differs from the supplied SHA-256 pin", report["error"])
                    self.assertNotIn("attempt_id", report)
            for operation in (start_attempt, start_paused, journal, self.pin, self.run, self.output, self.publish):
                operation.assert_not_called()

    def test_enrollment_returns_the_observed_lab_to_standard_output(self):
        recipe = _LAB.with_name("recipe.json")
        lab, _ = isolation_documents()
        with patch("chameleon.qemu_isolation_lab.enroll_isolation_study_command", return_value=lab) as enroll:
            code, observed = _command("enroll-isolation-study", "--recipe", str(recipe), "--operator-authorized", "--timeout", "22")

        self.assertEqual((code, observed), (0, lab))
        enroll.assert_called_once_with(recipe=recipe, operator_authorized=True, timeout=22)
        self.load.assert_not_called()
        self.pin.assert_not_called()

    def test_enrollment_refuses_to_print_a_lab_larger_than_the_reader_accepts(self):
        with patch("chameleon.qemu_isolation_lab.enroll_isolation_study_command", return_value={"path": "a" * MAX_CONFIG_BYTES}):
            code, failure = _command("enroll-isolation-study", "--recipe", str(_LAB), "--operator-authorized")

        self.assertEqual((code, failure["ok"]), (1, False))
        self.assertIn("lab configuration byte limit", failure["error"])

    def test_show_paused_uses_the_original_enrollment_and_protected_journal_only(self):
        selected = self.config
        expected = self.enrollment
        instances = [{"instance_id": fixture.binding.instance_id, "environment_sha256": fixture.binding.plan.sha256,
                      "machine_ids": ["receiver", "sender", "witness"]} for fixture in isolation_fixture()]
        observation = {"version": 2, "instances": instances, "enrollment_sha256": expected}

        def paused_report(run_id, *, native_namespace):
            self.assertEqual(native_namespace, self.load.return_value.namespace)
            return (observation, "b" * 64) if run_id == _ACTIVE else None

        journal = SimpleNamespace(paused_report=paused_report)

        with patch("chameleon.qemu_isolation_cli.open_native_qemu_state", return_value=nullcontext(SimpleNamespace(journal=journal))) as opened:
            self.load.return_value = selected
            code, payload = _command("show-isolation-study-paused", _ACTIVE, *self.args)
            self.assertEqual((code, payload["enrollment_verification"], payload["paused_report_sha256"]),
                             (0, "exact-enrollment", "b" * 64))
            opened.assert_called_once_with(selected.state, operator_authorized=True)

            self.load.return_value = replace(selected, namespace=replace(selected.namespace, inode=56))
            code, changed = _command("show-isolation-study-paused", _ACTIVE, *self.args)
            self.assertEqual(code, 1)
            self.assertIn("exact enrolled native configuration", changed["error"])
            self.assertNotIn("paused_observation", changed)

            observation.update(version=1)
            code, legacy = _command("show-isolation-study-paused", _ACTIVE, *self.args)
            self.assertEqual(code, 1)
            self.assertNotIn("paused_observation", legacy)
            code, absent = _command("show-isolation-study-paused", "e" * 32, *self.args)
            self.assertEqual((code, absent["status"]), (1, "no-paused-report"))
        self.pin.assert_not_called()
        self.run.assert_not_called()

    def test_requires_operator_authority_and_valid_budget_before_loading_lab(self):
        for args in (("check-isolation-study", "--lab", str(_LAB)),
                     ("qualify-isolation-study", *self.args, "--output", str(_OUTPUT), "--timeout", "0"),
                     ("qualify-isolation-study-paused", *self.args, "--cleanup-timeout", "0"),
                     ("show-isolation-study-paused", "../missing", *self.args),
                     ("recover-isolation-study", "../missing", *self.args)):
            with self.subTest(args=args):
                code, report = _command(*args)
                self.assertEqual((code, report["ok"]), (1, False))
        self.load.assert_not_called()
        self.pin.assert_not_called()


if __name__ == "__main__":
    unittest.main()
