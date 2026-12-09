# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import io
import json
import signal
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from chameleon import smoke_cli
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.console_capture import LogIdentity
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome, RecoveryRequired, RunRecord
from chameleon.smoke_backend import smoke_run_spec
from chameleon.virtualization import LabBinding
from chameleon.worlds import load_world

ROOT = Path(__file__).resolve().parents[1]
XML = b'<domain type="kvm"><name>reviewed-smoke</name></domain>'
XML_SHA = hashlib.sha256(XML).hexdigest()
BASELINE_PATH = "/lab/baseline.xml"
LAB_PATH = Path("operator.json")
STATE_PATH = Path("state")
WORLD_PATH = ROOT / "examples" / "blackout.v1.json"
WORLD_BYTES = WORLD_PATH.read_bytes()
WORLD = load_world(WORLD_PATH)


def lab_data() -> dict:
    binding = {
        "domain_uuid": "12345678-1234-4234-8234-123456789abc",
        "snapshot_name": "reviewed-blank",
        "disk_path": "/lab/domain.qcow2",
        "domain_xml_sha256": XML_SHA,
        "snapshot_xml_sha256": "2" * 64,
    }
    storage = {
        "lab_binding_sha256": LabBinding.from_mapping(binding).sha256,
        "filesystem_device": 1,
        "inode": 2,
        "owner_uid": 1000,
        "max_file_bytes": 1024 * 1024,
        "max_virtual_bytes": 64 * 1024 * 1024,
    }
    return {
        "schema_version": 1,
        "lab_id": "reviewed-smoke",
        "binding": binding,
        "storage": storage,
        "baseline_xml": BASELINE_PATH,
        "boot": {
            "directory": "/lab/boot",
            "directory_owner_uid": 1000,
            "kernel": {"path": "/lab/boot/kernel", "owner_uid": 1000, "sha256": "3" * 64},
            "initrd": {"path": "/lab/boot/initrd", "owner_uid": 1000, "sha256": "4" * 64},
        },
        "qemu_uid": 107,
        "virtlogd_sha256": "5" * 64,
    }


class SmokeLabLoadingTests(unittest.TestCase):
    def load(self, data: dict | bytes, xml: bytes = XML):
        if isinstance(data, dict):
            data = json.dumps(data).encode()
        with (
            patch.object(smoke_cli.sys, "platform", "linux"),
            patch.object(smoke_cli, "_read_operator_file", side_effect=(data, xml)) as read,
        ):
            result = smoke_cli.load_smoke_lab(LAB_PATH)
        self.assertEqual(read.call_args_list[-1].args[0], Path(BASELINE_PATH))
        return result

    def test_loads_the_exact_pinned_deployment_with_separate_storage_binding(self) -> None:
        enrolled = self.load(lab_data())
        self.assertEqual(enrolled.baseline_xml, XML)
        self.assertEqual(enrolled.storage.lab_binding_sha256, enrolled.binding.sha256)
        self.assertNotEqual(enrolled.sha256, enrolled.binding.sha256)
        self.assertEqual(enrolled.boot.kernel.path, "/lab/boot/kernel")
        self.assertEqual(enrolled.qemu.uid, 107)
        self.assertEqual(enrolled.log.binary_sha256, "5" * 64)

    def test_rejects_wrong_layout_version_and_input_types(self) -> None:
        original = lab_data()
        cases = (
            (original | {"shell": "no"}, "exactly"),
            (original | {"schema_version": True}, "schema version"),
            (original | {"lab_id": "../elsewhere"}, "lab ID"),
            (original | {"baseline_xml": "relative.xml"}, "baseline XML"),
            (original | {"qemu_uid": True}, "non-root UID"),
            (original | {"storage": original["storage"] | {"lab_binding_sha256": "6" * 64}}, "different lab"),
            (original | {"boot": original["boot"] | {"extra": None}}, "boot policy"),
            (
                original | {"boot": original["boot"] | {"kernel": original["boot"]["kernel"] | {"mode": "0444"}}},
                "boot artifact pin",
            ),
        )
        for value, error in cases:
            with self.subTest(error=error), self.assertRaisesRegex(ConfigurationError, error):
                self.load(value)

    def test_duplicate_json_keys_and_baseline_digest_mismatch_are_rejected(self) -> None:
        raw = json.dumps(lab_data()).encode()
        duplicate = b'{"schema_version":1,' + raw[1:]
        with self.assertRaisesRegex(ConfigurationError, "Duplicate JSON key"):
            self.load(duplicate)
        with self.assertRaisesRegex(ConfigurationError, "baseline XML differs"):
            self.load(lab_data(), XML + b"\n")


class SmokeCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        deployment = SimpleNamespace(lab_id="reviewed-smoke", sha256="d" * 64)
        self.state = Path("/private/state")
        self.enterContext(patch.object(smoke_cli.sys, "platform", "linux"))
        self.load_lab = self.enterContext(patch.object(smoke_cli, "load_smoke_lab", return_value=deployment))
        self.read = self.enterContext(patch.object(smoke_cli, "_read_operator_file", return_value=WORLD_BYTES))
        self.enterContext(patch.object(smoke_cli, "_private_path", return_value=self.state))
        self.state_identity = LogIdentity(7, 8)
        self.prepare = self.enterContext(patch.object(smoke_cli, "_prepare_state", return_value=self.state_identity))
        self.register = self.enterContext(patch.object(smoke_cli, "_register_state"))
        self.journal = self.enterContext(patch("chameleon.smoke_journal.SmokeJournal"))
        self.control = self.enterContext(patch("chameleon.smoke_control.SmokeLibvirtControl"))
        self.evidence = self.enterContext(patch("chameleon.smoke_evidence.SmokeEvidenceStore"))
        self.backend = self.enterContext(patch("chameleon.smoke_backend.SmokeBackend"))
        self.controller = self.enterContext(patch("chameleon.controller.Controller"))
        self.record = RunRecord(
            "a" * 32, deployment.lab_id, deployment.sha256, smoke_run_spec(WORLD),
            "2026-12-08T14:00:00Z", "2026-12-08T14:00:01Z", Outcome.COMPLETED, 0,
            EvidenceStatus.COMPLETE, CleanupStatus.VERIFIED, False,
        )
        self.controller.return_value.run.return_value = self.record

    def command(self, action: str):
        return smoke_cli.run_blackout_command(action, lab_path=LAB_PATH, state_path=STATE_PATH, world_path=WORLD_PATH)

    def test_run_wires_the_publisher_and_pins_controller_to_full_deployment_digest(self) -> None:
        code, result = self.command("run")
        self.assertEqual((code, result["ok"], result["status"]), (0, True, "completed"))
        self.assertEqual(result["record"]["run_id"], self.record.run_id)
        self.prepare.assert_called_once_with(self.state, recover=False)
        self.register.assert_called_once_with(self.load_lab.return_value, self.state, self.state_identity)
        self.journal.assert_called_once_with(self.state / "mutations.sqlite3", deployment_sha256=self.record.lab_binding_sha256)
        self.control.assert_called_once_with(self.load_lab.return_value, self.journal.return_value)
        self.evidence.assert_called_once_with(self.state / "evidence")
        self.backend.assert_called_once_with(self.control.return_value, self.evidence.return_value, WORLD, replay_of=None)
        self.controller.assert_called_once_with(
            self.state / "controller.sqlite3",
            self.record.lab_id,
            self.backend.return_value,
            lab_binding_sha256=self.record.lab_binding_sha256,
            publisher=self.evidence.return_value,
        )
        self.assertEqual(self.controller.return_value.run.call_args.args, (smoke_run_spec(WORLD),))
        self.assertFalse(self.controller.return_value.run.call_args.kwargs["cancellation"].is_set())
        self.controller.return_value.recover.assert_not_called()

    def test_pending_and_nonzero_exit_are_nonzero_cli_results(self) -> None:
        for record, expected in (
            (replace(self.record, pending=True, publication_pending=True), "pending"),
            (replace(self.record, exit_code=1), "failed"),
        ):
            with self.subTest(expected=expected):
                self.controller.return_value.run.return_value = record
                code, result = self.command("run")
                self.assertEqual((code, result["ok"], result["status"]), (1, False, expected))
                self.assertEqual(result["record"]["publication_pending"], record.publication_pending)

    def test_recovery_preserves_original_failure_and_never_calls_run(self) -> None:
        self.controller.return_value.recover.return_value = replace(self.record, outcome=Outcome.FAILED, exit_code=None)
        code, result = self.command("recover")
        self.assertEqual((code, result["ok"], result["status"]), (0, True, "recovered"))
        self.assertEqual(result["record"]["outcome"], Outcome.FAILED)
        self.prepare.assert_called_once_with(self.state, recover=True)
        self.controller.return_value.recover.assert_called_once_with()
        self.controller.return_value.run.assert_not_called()

    def test_recovery_without_journal_and_world_mismatch_have_no_side_effects(self) -> None:
        self.prepare.return_value = None
        self.assertEqual(self.command("recover"), (0, {"ok": True, "status": "no-pending-run", "record": None}))
        self.register.assert_not_called()
        self.journal.assert_not_called()
        self.controller.assert_not_called()
        self.prepare.reset_mock()
        self.read.return_value = (ROOT / "examples" / "ghost-internet.v1.json").read_bytes()
        with self.assertRaisesRegex(ConfigurationError, "Blackout v1 world"):
            self.command("run")
        self.prepare.assert_not_called()

    def test_registration_failure_precedes_opening_the_controller_and_provider_journals(self) -> None:
        self.register.side_effect = ConfigurationError("VM already registered")
        with self.assertRaisesRegex(ConfigurationError, "already registered"):
            self.command("run")
        self.journal.assert_not_called()
        self.controller.assert_not_called()

    def test_replay_checks_the_sealed_source_before_registering_or_opening_journals(self) -> None:
        from chameleon.replay import ReplayError

        source = "e" * 32
        with (
            patch("chameleon.replay.prepare_replay") as prepare,
            patch("chameleon.smoke_backend.smoke_replay_spec", side_effect=ReplayError("Source collectors differ")),
        ):
            with self.assertRaisesRegex(ConfigurationError, "Source collectors differ"):
                smoke_cli.run_blackout_command("replay", lab_path=LAB_PATH, state_path=STATE_PATH, replay_source=source)
        prepare.assert_called_once_with(self.state / "evidence", source)
        self.prepare.assert_called_once_with(self.state, recover=True)
        self.register.assert_not_called()
        self.journal.assert_not_called()
        self.controller.assert_not_called()

    def test_replay_passes_recorded_world_and_source_link_without_opening_a_world_file(self) -> None:
        source = "e" * 32
        plan = SimpleNamespace(world=WORLD)
        with (
            patch("chameleon.replay.prepare_replay", return_value=plan),
            patch("chameleon.smoke_backend.smoke_replay_spec", return_value=self.record.spec) as validate,
        ):
            code, result = smoke_cli.run_blackout_command(
                "replay", lab_path=LAB_PATH, state_path=STATE_PATH, replay_source=source,
            )
        validate.assert_called_once_with(plan, self.load_lab.return_value)
        self.read.assert_not_called()
        self.backend.assert_called_once_with(self.control.return_value, self.evidence.return_value, WORLD, replay_of=source)
        self.assertEqual(self.controller.return_value.run.call_args.args, (self.record.spec,))
        self.assertEqual((code, result["replay_of"]), (0, source))

    def test_unacknowledged_provider_call_does_not_enter_controller_recovery(self) -> None:
        self.journal.return_value.require_settled.side_effect = RecoveryRequired("Provider call is unacknowledged")
        code, result = self.command("recover")
        self.assertEqual((code, result["status"]), (1, "recovery-required"))
        self.controller.assert_not_called()
        self.control.assert_not_called()

    def test_sigint_requests_cooperative_cancellation_and_restores_handler(self) -> None:
        previous = signal.getsignal(signal.SIGINT)

        def run(spec, *, cancellation):
            handler = signal.getsignal(signal.SIGINT)
            handler(signal.SIGINT, None)
            self.assertTrue(cancellation.is_set())
            return replace(self.record, outcome=Outcome.CANCELLED)

        self.controller.return_value.run.side_effect = run
        self.assertEqual(self.command("run")[0], 1)
        self.assertIs(signal.getsignal(signal.SIGINT), previous)


class SmokeCLIEntryTests(unittest.TestCase):
    def test_nonlinux_is_structured_and_checks_no_enrollment_or_state(self) -> None:
        errors = io.StringIO()
        with (
            patch.object(smoke_cli.sys, "platform", "win32"),
            patch.object(smoke_cli, "_read_operator_file") as read,
            patch.object(smoke_cli, "_prepare_state") as state,
            redirect_stderr(errors),
        ):
            status = main(["blackout", "run", "--lab", "l", "--state", "s", "--world", "w"])
        self.assertEqual(status, 1)
        self.assertIn("require the Linux lab host", json.loads(errors.getvalue())["error"])
        read.assert_not_called()
        state.assert_not_called()

    def test_recover_command_routes_flags_and_structured_exit_status(self) -> None:
        output = io.StringIO()
        with patch.object(smoke_cli, "run_blackout_command", return_value=(1, {"ok": False, "status": "pending"})) as command:
            with redirect_stdout(output):
                status = main(["blackout", "recover", "--lab", "l", "--state", "s", "--world", "w"])
        self.assertEqual(status, 1)
        command.assert_called_once_with("recover", lab_path=Path("l"), state_path=Path("s"), world_path=Path("w"))
        self.assertEqual(json.loads(output.getvalue()), {"ok": False, "status": "pending"})

    def test_replay_execute_routes_the_source_to_the_same_private_controller(self) -> None:
        output = io.StringIO()
        source = "e" * 32
        with patch.object(smoke_cli, "run_blackout_command", return_value=(0, {"ok": True})) as command:
            with redirect_stdout(output):
                status = main(["replay", "execute", source, "--lab", "l", "--state", "s"])
        self.assertEqual(status, 0)
        command.assert_called_once_with("replay", lab_path=Path("l"), state_path=Path("s"), replay_source=source)
        self.assertEqual(json.loads(output.getvalue()), {"ok": True})


class StateRegistryTests(unittest.TestCase):
    def test_existing_registry_refuses_different_identity_path_or_deployment(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            registry = root / "registry.sqlite3"
            registry.touch()
            state = root / "enrolled"
            identity = LogIdentity(7, 9)
            deployment = "d" * 64
            smoke_cli._bind_registry(registry, deployment, state, identity)
            smoke_cli._bind_registry(registry, deployment, state, identity)
            for different in (
                (deployment, state, LogIdentity(7, 10)),
                (deployment, state, LogIdentity(8, 9)),
                (deployment, root / "other", identity),
                ("e" * 64, state, identity),
            ):
                with self.subTest(different=different), self.assertRaisesRegex(ConfigurationError, "different deployment"):
                    smoke_cli._bind_registry(registry, *different)
            smoke_cli._bind_registry(registry, deployment, state, identity)


@unittest.skipUnless(sys.platform == "linux", "Native private directory inspection requires Linux")
class NativeSmokeCLIPathsTests(unittest.TestCase):
    def test_state_before_creation_requires_private_owned_directory_and_refuses_sidecar_links(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder)
            self.assertFalse(smoke_cli._prepare_state(state, recover=True))
            self.assertFalse((state / "evidence").exists())
            state.chmod(0o750)
            with self.assertRaisesRegex(ConfigurationError, "0700"):
                smoke_cli._prepare_state(state, recover=False)
            state.chmod(0o700)
            (state / "controller.sqlite3-wal").symlink_to("missing")
            with self.assertRaisesRegex(ConfigurationError, "unsafe journal"):
                smoke_cli._prepare_state(state, recover=False)
            (state / "controller.sqlite3-wal").unlink()
            self.assertTrue(smoke_cli._prepare_state(state, recover=False))
            self.assertEqual(stat.S_IMODE((state / "evidence").lstat().st_mode), 0o700)

    def test_pinned_operator_file_read_is_bounded_and_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "baseline.xml"
            path.write_bytes(XML)
            self.assertEqual(smoke_cli._read_operator_file(path, limit=len(XML), label="XML"), XML)
            with self.assertRaisesRegex(ConfigurationError, "bounded"):
                smoke_cli._read_operator_file(path, limit=len(XML) - 1, label="XML")
            alias = path.with_name("alias.xml")
            alias.symlink_to(path)
            with self.assertRaisesRegex(ConfigurationError, "protected regular file"):
                smoke_cli._read_operator_file(alias, limit=len(XML), label="XML")

    def test_actual_registry_rejects_replaced_state_root_and_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            disk = root / "owned"
            disk.mkdir(mode=0o711)
            disk.chmod(0o711)
            state = root / "state"
            state.mkdir(mode=0o700)
            binding = LabBinding.from_mapping(lab_data()["binding"] | {"disk_path": str(disk / "lab.qcow2")})
            lab = SimpleNamespace(binding=binding, sha256="d" * 64)
            info = state.lstat()
            identity = LogIdentity(info.st_dev, info.st_ino)
            registry = disk / f".chameleon-blackout-{binding.domain_uuid}.sqlite3"
            smoke_cli._register_state(lab, state, identity)
            self.assertEqual(stat.S_IMODE(registry.lstat().st_mode), 0o600)
            state.rename(root / "old-state")
            state.mkdir(mode=0o700)
            with self.assertRaisesRegex(ConfigurationError, "state root changed"):
                smoke_cli._register_state(lab, state, identity)
            replacement = state.lstat()
            with self.assertRaisesRegex(ConfigurationError, "different deployment or private state root"):
                smoke_cli._register_state(lab, state, LogIdentity(replacement.st_dev, replacement.st_ino))
            registry.unlink()
            registry.symlink_to(root / "missing")
            with self.assertRaisesRegex(ConfigurationError, "unsafe database"):
                smoke_cli._register_state(lab, state, LogIdentity(replacement.st_dev, replacement.st_ino))
