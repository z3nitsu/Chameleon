# SPDX-License-Identifier: GPL-3.0-or-later
"""Application run storage and refusal paths. No hypervisor is started here."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import DEFAULT, Mock, patch

from chameleon import application_vm as vm
from chameleon.__main__ import main
from chameleon.application_channel import ServiceChannel
from chameleon.application_guest import GuestImage
from chameleon.application_recovery import STAGES
from chameleon.application_run import _guest_outcome, run_application, verify_run
from chameleon.application_services import ServicePort, ServicePolicy
from chameleon.application_vm import _argv, _sealed
from chameleon.config import ConfigurationError
from chameleon.controller import Budget, ContainmentRejected, RunCancelled
from chameleon.qemu_guard_identity import QemuGuardIdentity
from chameleon.qemu_native_firmware import NativeQemuFirmware, NATIVE_QEMU_FIRMWARE_FILES, QemuNativeFirmwareError


def stage_facts(boot_id="6840b104-2af1-4c25-8f53-bfea46f7876f"):
    owner = QemuGuardIdentity(43, boot_id, 156, 8, 91, 4, 123, 4, 22, 8, 1, 7, 200)
    return dict(zip(STAGES, [
        {"argv_sha256": "8" * 64}, asdict(owner),
        {"qmp": "prelaunch", "block_devices": 0, "nics": 0, "monitor_sockets": 1,
         "socket_creation": "denied", "loopback_connect": "denied-ipv4-ipv6"},
        {"acknowledged": True}, {"reaped": True},
    ], strict=True))


def image(runs=Path("/test/runs")):
    roms = NativeQemuFirmware("/test/roms", 1000, tuple((name, "1" * 64) for name in NATIVE_QEMU_FIRMWARE_FILES))
    return GuestImage(b"kernel", b"archive", roms, (10, 2, 1), "2" * 64, b'{"example":true}', runs)


class GuestCommandTests(unittest.TestCase):
    def test_preflight_refusal_is_distinct_from_execution(self):
        self.assertEqual(_guest_outcome(b"CHAMELEON REFUSED 1\n"), ("guest-refused", None))
        self.assertEqual(_guest_outcome(b"CHAMELEON REFUSED 1\nextra"), ("invalid-console", None))

    def test_rejects_implicit_or_repeated_authorization_and_freeform_args(self):
        args = ["application", "run", "--store", "private-store", "--profile", "private-profile",
                "--sha256", "a" * 64, "--plan-sha256", "b" * 64]
        with patch("chameleon.application_run.provision") as launch:
            for tail in ([], ["--authorize"], ["--authorize-guest"] * 2, ["--authorize-guest", "--store", "extra"],
                         ["--authorize-guest", "--plan-sha256", "extra"], ["--authorize-guest", "--args", "private"]):
                log = StringIO()
                with self.subTest(tail=tail), redirect_stderr(log), redirect_stdout(log):
                    try:
                        result = main(args + tail)
                    except SystemExit as exc:
                        result = exc.code
                    self.assertNotEqual(result, 0)
                    self.assertNotIn("private-", log.getvalue())
                    self.assertNotIn("a" * 64, log.getvalue())
            launch.assert_not_called()

    def test_argv_is_fixed_and_boot_inputs_use_only_descriptors(self):
        argv = _argv(image(), "a" * 32, 7, 8, 9, 10)
        current = _argv(replace(image(), version=(11, 0, 0)), "a" * 32, 7, 8, 9, 10)
        machine = argv.index("-machine") + 1
        self.assertTrue(argv[machine].startswith("pc-q35-10.2,"))
        self.assertEqual(current[machine], argv[machine].replace("pc-q35-10.2,", "pc-q35-11.0,"))
        self.assertEqual(current[:machine] + current[machine + 1:], argv[:machine] + argv[machine + 1:])
        self.assertEqual(argv[1:4], ("-S", "-nodefaults", "-no-user-config"))
        self.assertEqual(argv[-2:], ("-nic", "none"))
        self.assertEqual(argv[argv.index("-kernel") + 1], "/proc/self/fd/7")
        self.assertEqual(argv[argv.index("-initrd") + 1], "/proc/self/fd/8")
        self.assertEqual(argv.count("-device"), 1)
        self.assertTrue(argv[argv.index("-device") + 1].startswith("isa-serial,"))
        for forbidden in ("-netdev", "-net", "-drive", "-blockdev", "-fsdev", "-virtfs", "-incoming", "-daemonize"):
            self.assertNotIn(forbidden, argv)


@unittest.skipUnless(sys.platform == "linux", "Linux sealed boot inputs and private run storage")
class GuestRunTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.runs = self.root / "runs"
        self.runs.mkdir(mode=0o700)
        self.store = self.root / "objects"
        self.store.mkdir(mode=0o700)
        self.image = image(self.runs)
        self.enterContext(patch("chameleon.application_run.prepare_guest", return_value=self.image))
        self.launch = self.enterContext(patch("chameleon.application_run.provision"))

    def start(self, **changes):
        opts = dict(plan_sha256=self.image.digest, authorized=True)
        return run_application(self.root / "profile", self.store, "a" * 64, **(opts | changes))

    def test_sealed_guest_file_rejects_writes_and_truncation(self):
        from contextlib import ExitStack

        with ExitStack() as stack:
            fd = _sealed(stack, "test", b"abc")
            with self.assertRaises(OSError):
                os.write(fd, b"d")
            with self.assertRaises(OSError):
                os.ftruncate(fd, 0)
            self.assertEqual(os.read(fd, 4), b"abc")

    @unittest.skipUnless(getattr(os, "geteuid", lambda: 0)() != 0, "requires an unprivileged operator")
    def test_service_socket_lost_during_startup_prevents_resume_and_retires_child(self):
        policy = ServicePolicy("team", "alpha", "a" * 64, 0, 0, 1, False)
        guest = replace(self.image, service=policy)
        channel = ServiceChannel(ServicePort(policy, Mock()), Barrier(1), "b" * 32, "c" * 64)
        budget = Budget("d" * 32, monotonic() + 5)
        serial = os.open(self.root / "console", os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_APPEND, 0o600)
        self.addCleanup(os.close, serial)

        # Use this process's fd and fdinfo entries, exposing only the descriptors
        # of the simulated child. Preserve both socket peers across parent close.
        child = SimpleNamespace(pid=os.getpid())
        visible = [serial]
        read_entry = vm._read_entry

        def spawn(argv, *, inherited, service_fd, claim_dispatch, **kwargs):
            claim_dispatch()
            child.cmdline = "\0".join((*argv, "")).encode("ascii")
            for fd in (inherited[-1], service_fd):
                visible.append(os.dup(fd))
                self.addCleanup(os.close, visible[-1])
            return child

        def read(process, name, limit):
            return child.cmdline if name == "cmdline" else read_entry(process, name, limit)

        host = self.enterContext(patch.multiple(
            vm, pin_network_namespace=DEFAULT, require_current_qemu_guard_identity=DEFAULT,
            require_kvm_api=DEFAULT, open_qemu_launch_executable=DEFAULT, require_qemu_executable_profile=DEFAULT,
            open_native_qemu_firmware=DEFAULT, require_native_linux_boot_image=DEFAULT, _require_guest_namespace=DEFAULT,
            spawn_guarded_qemu=spawn, read_qemu_guard_identity=DEFAULT, open_qmp_monitor=DEFAULT,
            _read_entry=read, _recheck_qemu_executable=DEFAULT, _thread_ids=DEFAULT, _check_status=DEFAULT,
            _retire_owned_child=DEFAULT, _wait_child_clean_exit=DEFAULT,
        ))
        owner = QemuGuardIdentity(**stage_facts()["owner"])
        host["read_qemu_guard_identity"].return_value = replace(owner, pid=child.pid)
        host["_thread_ids"].return_value = (child.pid,)
        monitor = host["open_qmp_monitor"].return_value.__enter__.return_value
        channel.start = Mock(side_effect=lambda _: visible.pop())
        channel.finish = Mock(wraps=channel.finish)
        record = Mock()
        observed = []

        def inventory(_directory):
            observed.append(len(visible))
            return nullcontext([SimpleNamespace(name=str(fd)) for fd in visible])

        provider_os = SimpleNamespace(**vars(os))
        provider_os.pidfd_open = lambda *_: os.dup(serial)
        provider_os.waitid = Mock(return_value=None)
        provider_os.scandir = inventory
        with patch.object(vm, "os", provider_os), self.assertRaisesRegex(ContainmentRejected, "Unexpected paused socket"):
            vm.provision(guest, serial, budget, record, channel)
        self.assertEqual(observed, [3, 2])
        channel.start.assert_called_once_with(budget)
        monitor.resume_paused.assert_not_called()
        host["_retire_owned_child"].assert_called_once_with(child, provider_os.waitid.call_args.args[1])
        channel.finish.assert_called_once_with(resumed=False)
        self.assertEqual([item.args[0] for item in record.call_args_list], ["dispatch", "owner", "admitted", "retired"])

    def test_no_launch_on_unauthorized_busy_or_unsafe_directory(self):
        for changes in ({"authorized": False}, {"authorized": 1}, {"plan_sha256": "0" * 64}):
            with self.assertRaises(ConfigurationError):
                self.start(**changes)
        self.runs.chmod(0o755)
        with self.assertRaises(ConfigurationError):
            self.start()
        self.runs.chmod(0o700)
        (self.runs / "active").mkdir()
        with self.assertRaises(ConfigurationError):
            self.start()
        self.launch.assert_not_called()

    def test_collection_is_separate_from_retirement_and_exit_status(self):
        for frame, expected, success in ((b"exit 0 6162", "completed", True), (b"exit 7 -", "guest-nonzero", False),
                                         (b"timeout 0 -", "guest-timeout", False), (b"bad", "invalid-console", False),
                                         (b"error 75 -", "guest-error", False), (b"signal 9 -", "guest-signal", False)):
            raw = b"CHAMELEON READY 1\nCHAMELEON RESULT " + frame + b"\nCHAMELEON END 1\n"

            def simulate(image, fd, budget, record):
                for stage, facts in stage_facts().items():
                    if stage == "retired":
                        os.write(fd, raw)
                    record(stage, facts)

            self.launch.side_effect = simulate
            result = self.start()
            self.assertIs(result["ok"], success)
            self.assertEqual(result["outcome"], expected)
            self.assertEqual(result["cleanup"], "retired")
            directory = self.runs / result["run_id"]
            self.assertEqual((directory / "console.raw").read_bytes(), raw)
            saved = (directory / "receipt.json").read_bytes()
            self.assertEqual(sha256(saved).hexdigest(), result["receipt_sha256"])
            self.assertEqual(json.loads(saved)["console_sha256"], sha256(raw).hexdigest())
            self.assertNotIn("output_hex", json.dumps(result))
            verification = verify_run(directory, result["receipt_sha256"])
            self.assertIs(verification["ok"], True)
            self.assertIs(verification["run_ok"], success)
            self.assertEqual(verification["outcome"], expected)

    def test_verify_rejects_every_modified_record_and_inconsistent_repin(self):
        def simulate(image, fd, budget, record):
            for stage, facts in stage_facts().items():
                if stage == "retired":
                    os.write(fd, b"CHAMELEON READY 1\nCHAMELEON RESULT exit 0 -\nCHAMELEON END 1\n")
                record(stage, facts)

        self.launch.side_effect = simulate
        result = self.start()
        directory = self.runs / result["run_id"]
        for file in directory.iterdir():
            original = file.read_bytes()
            file.write_bytes(original + b"x")
            with self.subTest(name=file.name), self.assertRaises(ConfigurationError):
                verify_run(directory, result["receipt_sha256"])
            file.write_bytes(original)
        receipt = directory / "receipt.json"
        altered = receipt.read_bytes().replace(b'"completed"', b'"guest-nonzero"')
        receipt.write_bytes(altered)
        with self.assertRaises(ConfigurationError):
            verify_run(directory, sha256(altered).hexdigest())
        self.launch.assert_called_once()

    def test_failed_preflight_with_empty_console_has_verifiable_failure_receipt(self):
        self.launch.side_effect = ConfigurationError("preflight failed")
        result = self.start()
        self.assertNotIn("provider_hint", result)
        verification = verify_run(self.runs / result["run_id"], result["receipt_sha256"])
        self.assertFalse(verification["run_ok"])
        self.assertEqual(verification["cleanup"], "not-started")

    def test_firmware_failure_hint_is_sanitized_and_excluded_from_receipt(self):
        self.launch.side_effect = QemuNativeFirmwareError("cannot read /private-roms/secret.bin")
        result = self.start()
        self.assertFalse(result["ok"])
        self.assertEqual((result["outcome"], result["cleanup"]), ("provider-error", "not-started"))
        self.assertRegex(result["provider_hint"], "(?i)firmware")
        self.assertIn("0444", result["provider_hint"])
        self.assertNotIn("private-roms", json.dumps(result))
        self.assertNotIn("secret.bin", json.dumps(result))
        directory = self.runs / result["run_id"]
        receipt = json.loads((directory / "receipt.json").read_bytes())
        self.assertEqual(set(receipt), {
            "schema_version", "run_id", "plan_sha256", "console_lease", "ok", "outcome", "cleanup", "result",
            "console_bytes", "console_sha256", "stages", "started_ns", "finished_ns", "integrity",
        })
        verified = verify_run(directory, result["receipt_sha256"])
        self.assertFalse(verified["run_ok"])
        self.assertEqual((verified["outcome"], verified["cleanup"]), ("provider-error", "not-started"))

    def test_pinned_failure_receipt_cannot_hide_installed_lifecycle_entries(self):
        self.launch.side_effect = ConfigurationError("preflight failed")
        result = self.start()
        directory = self.runs / result["run_id"]
        for name in STAGES:
            with self.subTest(name=name):
                path = directory / (name + ".json")
                path.write_bytes(b"{}")
                path.chmod(0o600)
                with self.assertRaises(ConfigurationError):
                    verify_run(directory, result["receipt_sha256"])
                path.unlink()
        self.assertTrue(verify_run(directory, result["receipt_sha256"])["ok"])

    def test_cancel_and_lost_ack_do_not_retry_or_lose_partial_console(self):
        for count, (error, outcome) in enumerate(((RunCancelled(), "cancelled"), (OSError(), "provider-error"),
                                                  (TimeoutError(), "deadline")), 1):
            def simulate(image, fd, budget, record):
                for stage in ("dispatch", "owner", "admitted"):
                    record(stage, stage_facts()[stage])
                os.write(fd, b"prefix")
                record("retired", stage_facts()["retired"])
                raise error

            self.launch.side_effect = simulate
            result = self.start()
            self.assertEqual(self.launch.call_count, count)
            self.assertFalse(result["ok"])
            self.assertEqual((result["outcome"], result["cleanup"]), (outcome, "retired"))
            self.assertEqual((self.runs / result["run_id"] / "console.raw").read_bytes(), b"prefix")

    def test_uncertain_cleanup_quarantines_root(self):
        def simulate(image, fd, budget, record):
            record("dispatch", stage_facts()["dispatch"])
            raise OSError

        self.launch.side_effect = simulate
        result = self.start()
        self.assertEqual(result["cleanup"], "unconfirmed")
        self.assertTrue((self.runs / "active" / "receipt.json").is_file())
        with self.assertRaises(ConfigurationError):
            self.start()
        self.launch.assert_called_once()
