# SPDX-License-Identifier: GPL-3.0-or-later

import hashlib
import io
import json
import selectors
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext, redirect_stderr, redirect_stdout, suppress
from dataclasses import replace
from pathlib import Path
from threading import Event
from types import SimpleNamespace
from unittest.mock import ANY, Mock, patch

from chameleon import smoke_cli
from chameleon.__main__ import main
from chameleon.blackout_profile import BLACKOUT_QUIET_FIXTURE_ID, BLACKOUT_QUIET_FIXTURE_SHA256, BLACKOUT_SMOKE_FIXTURE_ID
from chameleon.config import ConfigurationError
from chameleon.console_capture import LogIdentity
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome, RecoveryRequired, RunRecord
from chameleon.controller_lifecycle_evidence import CONTROLLER_LIFECYCLE_COLLECTOR
from chameleon.evidence import EvidenceBundle
from chameleon.smoke_backend import smoke_run_spec
from chameleon.smoke_control import SmokeLibvirtControl
from chameleon.smoke_evidence import SMOKE_COLLECTORS, SMOKE_REQUIRED_COVERAGE, SMOKE_RESOURCE_COLLECTORS, SmokeEvidenceStore
from chameleon.virtualization import LabBinding
from chameleon.worlds import load_world
from test_smoke_evidence import capture, console

ROOT = Path(__file__).resolve().parents[1]
XML = b'<domain type="kvm"><name>reviewed-smoke</name></domain>'
XML_SHA = hashlib.sha256(XML).hexdigest()
BASELINE_PATH = "/lab/baseline.xml"
LAB_PATH = Path("operator.json")
STATE_PATH = Path("state")
WORLD_PATH = ROOT / "examples" / "blackout.v1.json"
WORLD_BYTES = WORLD_PATH.read_bytes()
WORLD = load_world(WORLD_PATH)
REPLAY_MANIFEST = "9" * 64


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


def evidence_storage_data() -> dict:
    return {
        "directory": "/lab-evidence/run-data",
        "directory_identity": {"device": 9, "inode": 10},
        "capacity_bytes": 16 * 1024 * 1024,
        "inode_capacity": 1024,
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
        self.assertIsNone(enrolled.evidence_storage)
        self.assertEqual(enrolled.sha256, "cb8e2ce3dc0c25db2397d550d7c53d7440dcc7fed6fda0ad28a2b3e7a07a321f")

    def test_schema_two_pins_separate_evidence_in_the_deployment_digest(self) -> None:
        directory = evidence_storage_data()
        v2 = lab_data() | {"schema_version": 2, "evidence_storage": directory}
        enrolled = self.load(v2)
        self.assertEqual(enrolled.evidence_storage.directory_identity, LogIdentity(9, 10))
        self.assertEqual(enrolled.evidence_storage.directory, directory["directory"])
        self.assertNotEqual(enrolled.sha256, self.load(lab_data()).sha256)
        self.assertNotEqual(enrolled.sha256, replace(
            enrolled, evidence_storage=replace(enrolled.evidence_storage, inode_capacity=1025),
        ).sha256)

        for invalid in (
            lab_data() | {"evidence_storage": directory}, lab_data() | {"schema_version": 2},
            v2 | {"evidence_storage": None}, v2 | {"evidence_storage": directory | {"capacity_bytes": True}},
        ):
            with self.subTest(data=invalid), self.assertRaises(ConfigurationError):
                self.load(invalid)

    def test_schema_three_enrolls_only_quiet_with_exact_boot_and_optional_evidence_storage(self) -> None:
        original = lab_data()
        quiet_data = original | {"schema_version": 3, "fixture_id": BLACKOUT_QUIET_FIXTURE_ID}
        legacy = self.load(original)
        quiet = self.load(quiet_data)
        self.assertEqual(legacy.fixture_id, BLACKOUT_SMOKE_FIXTURE_ID)
        self.assertEqual(quiet.fixture_id, BLACKOUT_QUIET_FIXTURE_ID)
        self.assertEqual((quiet.binding, quiet.boot), (legacy.binding, legacy.boot))
        self.assertNotEqual(quiet.sha256, legacy.sha256)
        self.assertIsNone(quiet.evidence_storage)

        external = self.load(quiet_data | {"evidence_storage": evidence_storage_data()})
        self.assertEqual(external.fixture_id, BLACKOUT_QUIET_FIXTURE_ID)
        self.assertEqual(external.evidence_storage.directory_identity, LogIdentity(9, 10))
        self.assertNotEqual(external.sha256, quiet.sha256)
        changed_boot = replace(quiet.boot, initrd=replace(quiet.boot.initrd, sha256="9" * 64))
        self.assertNotEqual(replace(quiet, boot=changed_boot).sha256, quiet.sha256)

        for invalid in (
            original | {"schema_version": 3},
            original | {"fixture_id": BLACKOUT_QUIET_FIXTURE_ID},
            quiet_data | {"schema_version": 2, "evidence_storage": evidence_storage_data()},
            quiet_data | {"fixture_id": BLACKOUT_SMOKE_FIXTURE_ID},
            quiet_data | {"fixture_id": True},
            quiet_data | {"evidence_storage": None},
            quiet_data | {"extra": "value"},
        ):
            with self.subTest(data=invalid), self.assertRaises(ConfigurationError):
                self.load(invalid)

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


class SmokeExternalEvidenceBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.lab = SmokeLabLoadingTests().load(lab_data() | {
            "schema_version": 2, "evidence_storage": evidence_storage_data(),
        })
        self.state = Path("/journal/state")
        self.identity = LogIdentity(8, 7)
        self.enterContext(patch.object(smoke_cli.os, "geteuid", return_value=1000, create=True))
        self.enterContext(patch.object(smoke_cli, "_blackout_state_identity", return_value=self.identity))
        self.enterContext(patch.object(smoke_cli, "_state_bootstrap_lock", return_value=nullcontext(31)))
        self.enterContext(patch.object(smoke_cli, "_require_unpaired_state"))
        self.internal = self.enterContext(patch.object(smoke_cli, "_entry_if_present", return_value=None))
        self.journals = self.enterContext(patch.object(smoke_cli, "_blackout_journal_entries", return_value=set()))
        self.mode = self.enterContext(patch.object(smoke_cli, "_blackout_evidence_mode", return_value=None))
        self.check_journals = self.enterContext(patch.object(smoke_cli, "_check_external_journals"))
        self.registry = self.enterContext(patch.object(smoke_cli, "_register_state_registry"))
        self.binding = self.enterContext(patch.object(smoke_cli, "EvidenceStorageBinding"))
        self.commit = self.enterContext(patch("chameleon.smoke_evidence._commit_once"))
        self.enterContext(patch.object(smoke_cli.os, "fsync"))
        self.mark_ready = self.enterContext(patch.object(smoke_cli.os, "rename"))

    def test_fresh_state_claims_the_preflighted_root_and_excludes_the_vm_disk(self) -> None:
        with smoke_cli._bind_blackout_evidence(self.lab, self.state, allow_new=True) as result:
            self.mark_ready.assert_not_called()
            self.commit.assert_called_once_with(
                self.state / smoke_cli._EVIDENCE_INITIALIZING, self.lab.sha256.encode("ascii") + b"\n", 65,
            )
        self.binding.assert_called_once_with(
            self.lab.evidence_storage, self.state, self.identity, self.lab.sha256,
            excluded_devices=frozenset({self.lab.storage.filesystem_device}),
        )
        result.observe.assert_called_once_with()
        self.assertEqual(self.registry.call_args.kwargs, {"registration": "establish"})
        result.bind.assert_called_once_with(allow_new=True)
        self.mark_ready.assert_called_once_with(
            smoke_cli._EVIDENCE_INITIALIZING, smoke_cli._EVIDENCE_READY, src_dir_fd=31, dst_dir_fd=31,
        )

    def test_initialized_state_only_verifies_the_existing_claim(self) -> None:
        self.journals.return_value = {"controller.sqlite3", "mutations.sqlite3"}
        self.mode.return_value = smoke_cli._EVIDENCE_READY
        with smoke_cli._bind_blackout_evidence(self.lab, self.state, allow_new=False) as result:
            pass
        self.assertEqual(self.registry.call_args.kwargs, {"registration": "existing"})
        result.verify.assert_called_once_with(require_empty=False)
        result.bind.assert_not_called()
        self.mark_ready.assert_not_called()
        self.commit.assert_not_called()

    def test_retry_with_only_one_initialized_journal_requires_the_existing_empty_claim(self) -> None:
        self.journals.return_value = {"mutations.sqlite3"}
        self.mode.return_value = smoke_cli._EVIDENCE_INITIALIZING
        with smoke_cli._bind_blackout_evidence(self.lab, self.state, allow_new=True) as result:
            result.verify.assert_called_once_with(require_empty=True)
            self.mark_ready.assert_not_called()
        result.bind.assert_not_called()
        self.assertEqual(self.registry.call_args.kwargs, {"registration": "existing"})

    def test_mixed_roots_missing_journals_and_orphaned_sidecars_refuse_claim(self) -> None:
        self.internal.return_value = object()
        with (self.assertRaisesRegex(ConfigurationError, "combined with internal"),
              smoke_cli._bind_blackout_evidence(self.lab, self.state, allow_new=True)):
            pass
        self.internal.return_value = None
        with (self.assertRaisesRegex(ConfigurationError, "complete original lifecycle journals"),
              smoke_cli._bind_blackout_evidence(self.lab, self.state, allow_new=False)):
            pass
        for entries in ({"mutations.sqlite3"}, {"controller.sqlite3-wal"}):
            self.journals.return_value = entries
            with (self.assertRaisesRegex(ConfigurationError, "complete original lifecycle journals"),
                  smoke_cli._bind_blackout_evidence(self.lab, self.state, allow_new=True)):
                pass
        self.binding.assert_not_called()
        self.registry.assert_not_called()


class SmokeCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        deployment = SimpleNamespace(
            lab_id="reviewed-smoke", sha256="d" * 64, evidence_storage=None, fixture_id=BLACKOUT_SMOKE_FIXTURE_ID,
        )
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

    def test_external_evidence_command_uses_guard_and_original_state_journals(self) -> None:
        deployment = self.load_lab.return_value
        deployment.evidence_storage = smoke_cli.EvidenceStoragePolicy.from_mapping(evidence_storage_data())
        binding = Mock(root=Path(deployment.evidence_storage.directory))
        with patch.object(smoke_cli, "_bind_blackout_evidence", return_value=nullcontext(binding)) as bound:
            self.assertEqual(self.command("run")[0], 0)
        bound.assert_called_once_with(deployment, self.state, allow_new=True)
        self.prepare.assert_not_called()
        self.register.assert_not_called()
        self.evidence.assert_called_once_with(binding.root, verify_root=binding.verify, lifecycle_reader=ANY)
        self.journal.assert_called_once_with(self.state / "mutations.sqlite3", deployment_sha256=deployment.sha256)

    def test_external_evidence_replay_reads_only_from_the_verified_original_root(self) -> None:
        deployment = self.load_lab.return_value
        deployment.evidence_storage = smoke_cli.EvidenceStoragePolicy.from_mapping(evidence_storage_data())
        binding = Mock(root=Path(deployment.evidence_storage.directory))
        source = "e" * 32
        with (
            patch.object(smoke_cli, "_bind_blackout_evidence", return_value=nullcontext(binding)) as bound,
            patch("chameleon.replay.prepare_replay",
                  return_value=SimpleNamespace(world=WORLD, source_manifest_sha256=REPLAY_MANIFEST)) as prepare,
            patch("chameleon.smoke_backend.smoke_replay_spec", return_value=self.record.spec),
            patch("chameleon.smoke_backend.smoke_replay_resources", return_value=True),
            patch("chameleon.smoke_backend.smoke_replay_lifecycle", return_value=False),
        ):
            code, result = smoke_cli.run_blackout_command(
                "replay", lab_path=LAB_PATH, state_path=STATE_PATH, replay_source=source,
            )
        self.assertEqual((code, result["replay_of"]), (0, source))
        self.assertEqual(result["replay_source_manifest_sha256"], REPLAY_MANIFEST)
        bound.assert_called_once_with(deployment, self.state, allow_new=False)
        prepare.assert_called_once_with(binding.root, source, manifest_sha256=None)
        binding.verify.assert_called_once_with()
        self.evidence.assert_called_once_with(binding.root, verify_root=binding.verify, lifecycle_reader=ANY)
        self.prepare.assert_not_called()
        self.register.assert_not_called()

    def test_run_wires_the_publisher_and_pins_controller_to_full_deployment_digest(self) -> None:
        code, result = self.command("run")
        self.assertEqual((code, result["ok"], result["status"]), (0, True, "completed"))
        self.assertEqual(result["record"]["run_id"], self.record.run_id)
        self.prepare.assert_called_once_with(self.state, recover=False)
        self.register.assert_called_once_with(self.load_lab.return_value, self.state, self.state_identity)
        self.journal.assert_called_once_with(self.state / "mutations.sqlite3", deployment_sha256=self.record.lab_binding_sha256)
        self.control.assert_called_once_with(self.load_lab.return_value, self.journal.return_value)
        self.evidence.assert_called_once_with(self.state / "evidence", lifecycle_reader=ANY)
        self.backend.assert_called_once_with(
            self.control.return_value, self.evidence.return_value, WORLD,
            replay_of=None, resource_capture=True, lifecycle_capture=True, replay_source_manifest_sha256=None,
        )
        self.assertNotIn("replay_source_manifest_sha256", result)
        self.controller.assert_called_once_with(
            self.state / "controller.sqlite3",
            self.record.lab_id,
            self.backend.return_value,
            lab_binding_sha256=self.record.lab_binding_sha256,
            publisher=self.evidence.return_value,
        )
        callback = self.evidence.call_args.kwargs["lifecycle_reader"]
        check_budget = Mock()
        read = self.controller.return_value.terminal_lifecycle
        self.assertIs(callback(self.record, check_budget), read.return_value)
        read.assert_called_once_with(self.record, check_budget)
        self.assertEqual(self.controller.return_value.run.call_args.args, (smoke_run_spec(WORLD),))
        self.assertFalse(self.controller.return_value.run.call_args.kwargs["cancellation"].is_set())
        self.controller.return_value.recover.assert_not_called()

    def test_run_qualification_factory_uses_the_registered_lab_and_settled_journal(self) -> None:
        class QualificationControl(SmokeLibvirtControl):
            pass

        self.journal.return_value.deployment_sha256 = self.record.lab_binding_sha256
        expected_control = QualificationControl(self.load_lab.return_value, self.journal.return_value)

        def enrolled_factory(lab, journal, spec):
            self.assertIs(lab, self.load_lab.return_value)
            self.assertIs(journal, self.journal.return_value)
            self.assertEqual(spec, self.record.spec)
            self.register.assert_called_once_with(lab, self.state, self.state_identity)
            journal.require_settled.assert_called_once_with()
            return expected_control

        factory = Mock(side_effect=enrolled_factory)
        with patch("chameleon.smoke_control.SmokeLibvirtControl", SmokeLibvirtControl):
            code, result = smoke_cli.run_blackout_command(
                "run", lab_path=LAB_PATH, state_path=STATE_PATH, world_path=WORLD_PATH, control_factory=factory,
            )
        self.assertEqual((code, result["status"]), (0, "completed"))
        factory.assert_called_once_with(self.load_lab.return_value, self.journal.return_value, self.record.spec)
        self.evidence.assert_called_once_with(self.state / "evidence", lifecycle_reader=ANY)
        self.backend.assert_called_once_with(
            expected_control, self.evidence.return_value, WORLD, replay_of=None, resource_capture=True, lifecycle_capture=True,
            replay_source_manifest_sha256=None,
        )
        self.controller.return_value.run.assert_called_once()

    def test_publication_observer_requires_existing_external_storage_and_an_original_run(self) -> None:
        scope = Mock(return_value=nullcontext())
        options = dict(lab_path=LAB_PATH, state_path=STATE_PATH, world_path=WORLD_PATH)
        with self.assertRaisesRegex(ConfigurationError, "qualification run"):
            smoke_cli.run_blackout_command("run", **options, publication_scope=scope)
        with self.assertRaisesRegex(ConfigurationError, "pinned recovery"):
            smoke_cli.run_blackout_command("recover", **options, verify_publication=Mock())
        with self.assertRaisesRegex(ConfigurationError, "original run"):
            smoke_cli.run_blackout_command("recover", **options, control_factory=Mock(), publication_scope=scope)
        with self.assertRaisesRegex(ConfigurationError, "independent Blackout evidence"):
            smoke_cli.run_blackout_command("run", **options, control_factory=Mock(), publication_scope=scope)
        self.controller.assert_not_called()
        scope.assert_not_called()

        lab = self.load_lab.return_value
        lab.evidence_storage = smoke_cli.EvidenceStoragePolicy.from_mapping(evidence_storage_data())
        self.journal.return_value.deployment_sha256 = lab.sha256
        binding = Mock(root=Path(lab.evidence_storage.directory))
        factory = Mock(return_value=SmokeLibvirtControl(lab, self.journal.return_value))
        with (patch.object(smoke_cli, "_bind_blackout_evidence", return_value=nullcontext(binding)) as bound,
              patch("chameleon.smoke_control.SmokeLibvirtControl", SmokeLibvirtControl)):
            smoke_cli.run_blackout_command("run", **options, control_factory=factory, publication_scope=scope)
        bound.assert_called_once_with(lab, self.state, allow_new=False)
        publisher = self.controller.call_args.kwargs["publisher"]
        original = self.evidence.return_value.publish_terminal
        original.return_value = EvidenceStatus.PARTIAL
        budget = Mock()
        self.assertIs(publisher.publish_terminal(self.record, budget), EvidenceStatus.PARTIAL)
        scope.assert_called_once_with(self.record, budget)
        original.assert_called_once_with(self.record, budget)
        original.side_effect = OSError("failed write")
        with self.assertRaises(OSError):
            publisher.publish_terminal(self.record, budget)
        scope.return_value = suppress(OSError)
        with self.assertRaisesRegex(ConfigurationError, "suppressed"):
            publisher.publish_terminal(self.record, budget)

    def test_pinned_recovery_passes_the_original_publication_to_the_controller(self) -> None:
        lab = self.load_lab.return_value
        lab.evidence_storage = smoke_cli.EvidenceStoragePolicy.from_mapping(evidence_storage_data())
        prior = replace(self.record, pending=True, publication_pending=True)
        options = dict(lab_path=LAB_PATH, state_path=STATE_PATH, world_path=WORLD_PATH, expected_publication=prior)
        for action, run_id in (("run", prior.run_id), ("recover", "b" * 32), ("recover", None)):
            with self.subTest(action=action, run_id=run_id), self.assertRaisesRegex(ConfigurationError, "same run"):
                smoke_cli.run_blackout_command(action, **options, expected_run_id=run_id)
        self.load_lab.assert_not_called()
        self.controller.return_value.recover.return_value = self.record
        binding = Mock(root=Path(lab.evidence_storage.directory))
        with patch.object(smoke_cli, "_bind_blackout_evidence", return_value=nullcontext(binding)) as bound:
            verify = Mock()
            code, result = smoke_cli.run_blackout_command(
                "recover", **options, expected_run_id=prior.run_id, verify_publication=verify,
            )
        self.assertEqual((code, result["status"]), (0, "recovered"))
        bound.assert_called_once_with(lab, self.state, allow_new=False)
        self.controller.return_value.recover.assert_called_once_with(
            expected_spec=prior.spec, expected_run_id=prior.run_id, expected_publication=prior, verify_publication=verify,
        )

    def test_qualification_factory_cannot_change_replay_or_recovery(self) -> None:
        factory = Mock()
        for action, options in (("recover", {"world_path": WORLD_PATH}), ("replay", {"replay_source": "e" * 32})):
            with self.subTest(action=action), self.assertRaisesRegex(ConfigurationError, "requires an original run"):
                smoke_cli.run_blackout_command(
                    action, lab_path=LAB_PATH, state_path=STATE_PATH, control_factory=factory, **options,
                )
        factory.assert_not_called()
        self.load_lab.assert_not_called()
        self.journal.assert_not_called()

    def test_qualification_cancellation_requires_an_enrolled_controller_factory(self) -> None:
        for cancellation, factory in ((Event(), None), (False, Mock()), (Mock(), Mock())):
            with self.subTest(cancellation=cancellation), self.assertRaisesRegex(ConfigurationError, "cancellation event"):
                smoke_cli.run_blackout_command(
                    "run", lab_path=LAB_PATH, state_path=STATE_PATH, world_path=WORLD_PATH,
                    control_factory=factory, qualification_cancellation=cancellation,
                )
        self.load_lab.assert_not_called()

    def test_qualification_factory_cannot_substitute_the_enrolled_journal(self) -> None:
        substitute = Mock(deployment_sha256=self.record.lab_binding_sha256)
        control = SmokeLibvirtControl(self.load_lab.return_value, substitute)
        with patch("chameleon.smoke_control.SmokeLibvirtControl", SmokeLibvirtControl):
            with self.assertRaisesRegex(ConfigurationError, "enrolled lab and mutation journal"):
                smoke_cli.run_blackout_command(
                    "run", lab_path=LAB_PATH, state_path=STATE_PATH, world_path=WORLD_PATH,
                    control_factory=Mock(return_value=control),
                )
        self.backend.assert_not_called()
        self.controller.assert_not_called()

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
        with patch.object(signal, "signal", side_effect=AssertionError("recovery installed a run handler")):
            code, result = self.command("recover")
        self.assertEqual((code, result["ok"], result["status"]), (0, True, "recovered"))
        self.assertEqual(result["record"]["outcome"], Outcome.FAILED)
        self.prepare.assert_called_once_with(self.state, recover=True)
        self.assertIs(self.backend.call_args.kwargs["lifecycle_capture"], False)
        self.controller.return_value.recover.assert_called_once_with(expected_spec=self.record.spec)
        self.controller.return_value.run.assert_not_called()

    def test_quiet_run_and_recovery_require_the_enrolled_quiet_fixture(self) -> None:
        self.load_lab.return_value.fixture_id = BLACKOUT_QUIET_FIXTURE_ID
        quiet = smoke_run_spec(WORLD, fixture_id=BLACKOUT_QUIET_FIXTURE_ID)
        self.assertEqual(quiet.fixture_sha256, BLACKOUT_QUIET_FIXTURE_SHA256)
        self.controller.return_value.run.return_value = replace(self.record, spec=quiet)
        self.controller.return_value.recover.return_value = replace(self.record, spec=quiet)
        self.assertEqual(self.command("run")[0], 0)
        self.assertEqual(self.controller.return_value.run.call_args.args, (quiet,))
        self.assertEqual(self.command("recover")[0], 0)
        self.controller.return_value.recover.assert_called_once_with(expected_spec=quiet)

    def test_programmatic_recovery_passes_the_expected_pending_run_identity(self) -> None:
        self.controller.return_value.recover.return_value = None
        code, result = smoke_cli.run_blackout_command(
            "recover", lab_path=LAB_PATH, state_path=STATE_PATH, world_path=WORLD_PATH,
            expected_run_id=self.record.run_id,
        )
        self.controller.return_value.recover.assert_called_once_with(
            expected_spec=self.record.spec, expected_run_id=self.record.run_id,
        )
        self.assertEqual((code, result["status"]), (0, "no-pending-run"))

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
        prepare.assert_called_once_with(self.state / "evidence", source, manifest_sha256=None)
        self.prepare.assert_called_once_with(self.state, recover=True)
        self.register.assert_not_called()
        self.journal.assert_not_called()
        self.controller.assert_not_called()

    def test_stale_pin_for_an_actual_sealed_source_refuses_before_artifacts_or_provider(self) -> None:
        source = "e" * 32
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        evidence = state / "evidence"
        evidence.mkdir()
        store = SmokeEvidenceStore(evidence)
        store.reserve(source, spec=self.record.spec, world=WORLD, lab_binding_sha256=self.record.lab_binding_sha256,
                      vm_uuid="12345678-1234-4234-8234-123456789abc", snapshot_name="reviewed-blank", baseline_sha256="4" * 64)
        store.stage_capture(source, capture(console()))
        actual = store.publish(replace(self.record, run_id=source)).manifest.sha256
        self.assertNotEqual(actual, REPLAY_MANIFEST)

        with (
            patch.object(smoke_cli, "_private_path", return_value=state),
            patch.object(EvidenceBundle, "verify", side_effect=AssertionError("Stale replay read artifacts")),
            self.assertRaisesRegex(ConfigurationError, "source manifest does not match the selected SHA-256"),
        ):
            smoke_cli.run_blackout_command(
                "replay", lab_path=LAB_PATH, state_path=STATE_PATH, replay_source=source, source_manifest_sha256=REPLAY_MANIFEST,
            )
        self.register.assert_not_called()
        self.journal.assert_not_called()
        self.control.assert_not_called()
        self.backend.assert_not_called()
        self.controller.assert_not_called()

    def test_run_and_recovery_refuse_a_source_manifest_pin_before_loading_the_lab(self) -> None:
        for action in ("run", "recover"):
            with self.subTest(action=action), self.assertRaisesRegex(ConfigurationError, "requires Blackout replay"):
                smoke_cli.run_blackout_command(
                    action, lab_path=LAB_PATH, state_path=STATE_PATH, world_path=WORLD_PATH, source_manifest_sha256=REPLAY_MANIFEST,
                )
        self.load_lab.assert_not_called()

    def test_replay_passes_recorded_world_and_source_link_without_opening_a_world_file(self) -> None:
        source = "e" * 32
        for collectors, resources, lifecycle in (
            (SMOKE_COLLECTORS, False, False),
            (SMOKE_RESOURCE_COLLECTORS, True, False),
            ((*SMOKE_COLLECTORS, CONTROLLER_LIFECYCLE_COLLECTOR), False, True),
            ((*SMOKE_RESOURCE_COLLECTORS, CONTROLLER_LIFECYCLE_COLLECTOR), True, True),
        ):
            self.backend.reset_mock()
            plan = SimpleNamespace(
                world=WORLD, fixture_id=BLACKOUT_SMOKE_FIXTURE_ID, source_manifest_sha256=REPLAY_MANIFEST,
                collectors=tuple(sorted((item.id, item.version) for item in collectors)),
                required_coverage=tuple(sorted(SMOKE_REQUIRED_COVERAGE)),
            )
            with (
                self.subTest(resource_capture=resources, lifecycle_capture=lifecycle),
                patch("chameleon.replay.prepare_replay", return_value=plan) as prepare,
                patch("chameleon.smoke_backend.smoke_replay_spec", return_value=self.record.spec) as validate,
            ):
                code, result = smoke_cli.run_blackout_command(
                    "replay", lab_path=LAB_PATH, state_path=STATE_PATH, replay_source=source,
                    source_manifest_sha256=REPLAY_MANIFEST if resources else None,
                )
                prepare.assert_called_once_with(self.state / "evidence", source, manifest_sha256=REPLAY_MANIFEST if resources else None)
                validate.assert_called_once_with(plan, self.load_lab.return_value)
                self.read.assert_not_called()
                self.backend.assert_called_once_with(
                    self.control.return_value, self.evidence.return_value, WORLD,
                    replay_of=source, resource_capture=resources, lifecycle_capture=lifecycle,
                    replay_source_manifest_sha256=REPLAY_MANIFEST,
                )
                self.assertEqual(self.controller.return_value.run.call_args.args, (self.record.spec,))
                self.assertEqual((code, result["replay_of"]), (0, source))
                self.assertEqual(result["replay_source_manifest_sha256"], REPLAY_MANIFEST)

    def test_unacknowledged_provider_call_does_not_enter_controller_recovery(self) -> None:
        self.journal.return_value.require_settled.side_effect = RecoveryRequired("Provider call is unacknowledged")
        code, result = self.command("recover")
        self.assertEqual((code, result["status"]), (1, "recovery-required"))
        self.controller.assert_not_called()
        self.control.assert_not_called()

    def test_sigint_and_sigterm_request_cooperative_cancellation_and_restore_handlers(self) -> None:
        previous = {signum: signal.getsignal(signum) for signum in (signal.SIGINT, signal.SIGTERM)}
        for signum in previous:
            def run(spec, *, cancellation):
                signal.getsignal(signum)(signum, None)
                self.assertTrue(cancellation.is_set())
                return replace(self.record, outcome=Outcome.CANCELLED, exit_code=None)

            with self.subTest(signum=signum):
                self.controller.return_value.run.side_effect = run
                code, result = self.command("run")
                self.assertEqual((code, result["record"]["outcome"]), (1, Outcome.CANCELLED))
                self.assertEqual({number: signal.getsignal(number) for number in previous}, previous)

    def test_sigterm_cancels_replay_without_losing_its_source_link(self) -> None:
        source = "e" * 32

        def run(spec, *, cancellation):
            signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
            self.assertTrue(cancellation.is_set())
            return replace(self.record, outcome=Outcome.CANCELLED, exit_code=None)

        self.controller.return_value.run.side_effect = run
        with (
            patch("chameleon.replay.prepare_replay", return_value=SimpleNamespace(world=WORLD, source_manifest_sha256=REPLAY_MANIFEST)),
            patch("chameleon.smoke_backend.smoke_replay_spec", return_value=self.record.spec),
            patch("chameleon.smoke_backend.smoke_replay_resources", return_value=False),
            patch("chameleon.smoke_backend.smoke_replay_lifecycle", return_value=False),
        ):
            code, result = smoke_cli.run_blackout_command(
                "replay", lab_path=LAB_PATH, state_path=STATE_PATH, replay_source=source,
            )
        self.assertEqual((code, result["record"]["outcome"], result["replay_of"]), (1, Outcome.CANCELLED, source))
        self.assertEqual(result["replay_source_manifest_sha256"], REPLAY_MANIFEST)

    def test_nested_signal_does_not_reenter_the_event_write(self) -> None:
        class EventOnce:
            requested = False

            def set(self):
                if self.requested:
                    raise AssertionError("reentrant cancellation event write")
                self.requested = True
                signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)

            def is_set(self):
                return self.requested

        def run(spec, *, cancellation):
            signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
            self.assertTrue(cancellation.is_set())
            return replace(self.record, outcome=Outcome.CANCELLED, exit_code=None)

        self.controller.return_value.run.side_effect = run
        with patch("chameleon.run_cancellation.Event", EventOnce):
            self.assertEqual(self.command("run")[0], 1)

    def test_restores_handlers_when_run_raises(self) -> None:
        previous = {signum: signal.getsignal(signum) for signum in (signal.SIGINT, signal.SIGTERM)}
        self.controller.return_value.run.side_effect = RuntimeError("test failure")
        with self.assertRaisesRegex(RuntimeError, "test failure"):
            self.command("run")
        self.assertEqual({signum: signal.getsignal(signum) for signum in previous}, previous)

    def test_restores_sigint_if_sigterm_handler_installation_fails(self) -> None:
        install = signal.signal
        previous = signal.getsignal(signal.SIGINT)

        def install_or_fail(signum, handler):
            if signum == signal.SIGTERM:
                raise OSError("test installation failure")
            return install(signum, handler)

        with patch.object(signal, "signal", install_or_fail), self.assertRaises(ConfigurationError):
            self.command("run")
        self.assertIs(signal.getsignal(signal.SIGINT), previous)
        self.controller.return_value.run.assert_not_called()

    def test_non_main_thread_runs_without_installing_process_handlers(self) -> None:
        with (
            patch.object(signal, "signal", side_effect=AssertionError("worker installed a process signal handler")),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            code, result = pool.submit(self.command, "run").result(timeout=5)
        self.assertEqual((code, result["status"]), (0, "completed"))
        self.assertFalse(self.controller.return_value.run.call_args.kwargs["cancellation"].is_set())


class SmokeRecoverySpecTests(unittest.TestCase):
    def test_valid_blackout_timeout_mismatch_leaves_the_original_pending_run_untouched(self) -> None:
        from test_smoke_backend import SmokeBackendTests

        fixture = SmokeBackendTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        state = fixture.journal.parent
        fixture.control.stop.side_effect = RuntimeError("scripted stop failure")
        pending = fixture.controller.run(smoke_run_spec(WORLD))
        self.assertTrue(pending.pending)
        self.assertIs(pending.cleanup, CleanupStatus.FAILED)
        self.assertIs(pending.outcome, Outcome.FAILED)
        fixture.control.stop.side_effect = None
        before = fixture.controller.events(pending.run_id)
        provider_calls = tuple(fixture.control.mock_calls)
        different = WORLD.settings()
        different["experiment"]["timeout_seconds"] = WORLD.timeout_seconds + 1

        with (
            patch.object(smoke_cli, "_require_linux"),
            patch.object(smoke_cli, "load_smoke_lab", return_value=fixture.control.lab),
            patch.object(smoke_cli, "_private_path", return_value=state),
            patch.object(smoke_cli, "_prepare_state", return_value=LogIdentity(1, 2)),
            patch.object(smoke_cli, "_register_state"),
            patch.object(smoke_cli, "_read_operator_file", return_value=json.dumps(different).encode()) as read,
            patch("chameleon.smoke_control.SmokeLibvirtControl", return_value=fixture.control),
        ):
            self.assertEqual(
                smoke_cli.run_blackout_command("recover", lab_path=LAB_PATH, state_path=state, world_path=WORLD_PATH),
                (1, {"ok": False, "status": "recovery-required", "error": "Recovery requires the original run specification"}),
            )
            self.assertEqual(fixture.controller.events(pending.run_id), before)
            self.assertEqual(fixture.controller.get(pending.run_id), pending)
            self.assertEqual(tuple(fixture.control.mock_calls), provider_calls)

            read.return_value = WORLD_BYTES
            code, result = smoke_cli.run_blackout_command("recover", lab_path=LAB_PATH, state_path=state, world_path=WORLD_PATH)
        self.assertEqual((code, result["status"], result["record"]["run_id"]), (0, "recovered", pending.run_id))
        self.assertEqual(result["record"]["outcome"], Outcome.FAILED)
        self.assertFalse(result["record"]["pending"])
        fixture.control.reset.assert_called_once()
        fixture.control.resume.assert_called_once()


class NativeSignalTests(unittest.TestCase):
    def test_nested_cancellation_scopes_restore_the_surrounding_handlers(self) -> None:
        signals = (signal.SIGINT, signal.SIGTERM)
        previous = tuple(map(signal.getsignal, signals))
        with smoke_cli._cancellation_signals() as outer:
            enclosing = tuple(map(signal.getsignal, signals))
            with smoke_cli._cancellation_signals() as inner:
                signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
                self.assertTrue(inner.is_set())
                self.assertFalse(outer.is_set())
            self.assertEqual(tuple(map(signal.getsignal, signals)), enclosing)
            signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
            self.assertTrue(outer.is_set())
        self.assertEqual(tuple(map(signal.getsignal, signals)), previous)

    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux process signals")
    def test_sigterm_delivered_to_a_subprocess_with_a_stub_controller(self) -> None:
        child_code = """
import signal
from time import sleep
from chameleon.smoke_cli import _run_cancellable

previous = signal.getsignal(signal.SIGTERM)

class StubController:
    def run(self, spec, *, cancellation):
        print('ready', flush=True)
        while not cancellation.is_set():
            sleep(0.01)
        return 'cancelled'

assert _run_cancellable(StubController(), None) == 'cancelled'
assert signal.getsignal(signal.SIGTERM) is previous
print('cancelled', flush=True)
"""
        with subprocess.Popen(
            [sys.executable, "-B", "-c", child_code], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as child:
            try:
                with selectors.DefaultSelector() as selector:
                    selector.register(child.stdout, selectors.EVENT_READ)
                    self.assertTrue(selector.select(timeout=10), "child did not install its handlers")
                self.assertEqual(child.stdout.readline(), b"ready\n")
                child.send_signal(signal.SIGTERM)
                output, errors = child.communicate(timeout=10)
                self.assertEqual(child.returncode, 0, errors.decode(errors="replace"))
                self.assertEqual(output, b"cancelled\n")
            finally:
                if child.poll() is None:
                    child.kill()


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
            smoke_cli._bind_registry(registry, deployment, state, identity, initialize=False)
            for different in (
                (deployment, state, LogIdentity(7, 10)),
                (deployment, state, LogIdentity(8, 9)),
                (deployment, root / "other", identity),
                ("e" * 64, state, identity),
            ):
                with self.subTest(different=different), self.assertRaisesRegex(ConfigurationError, "different deployment"):
                    smoke_cli._bind_registry(registry, *different)
            smoke_cli._bind_registry(registry, deployment, state, identity)

    def test_existing_only_registry_never_claims_an_empty_registration(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            registry = root / "registry.sqlite3"
            registry.touch()
            with self.assertRaises(sqlite3.OperationalError):
                smoke_cli._bind_registry(registry, "d" * 64, root / "state", LogIdentity(7, 9), initialize=False)
            self.assertEqual(registry.read_bytes(), b"")


@unittest.skipUnless(sys.platform == "linux", "Native private directory inspection requires Linux")
class NativeSmokeCLIPathsTests(unittest.TestCase):
    def test_external_state_resumes_initialized_journal_and_refuses_missing_ready_journal(self) -> None:
        from chameleon.controller import Controller
        from chameleon.smoke_journal import SmokeJournal

        lab = SmokeLabLoadingTests().load(lab_data() | {
            "schema_version": 2, "evidence_storage": evidence_storage_data(),
        })
        backend = Mock()
        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(smoke_cli, "EvidenceStorageBinding") as binding,
            patch.object(smoke_cli, "_register_state_registry"),
        ):
            state = Path(folder).resolve()
            mutations = state / "mutations.sqlite3"
            controller = state / "controller.sqlite3"
            with self.assertRaisesRegex(RuntimeError, "scripted interruption"):
                with smoke_cli._bind_blackout_evidence(lab, state, allow_new=True):
                    SmokeJournal(mutations, deployment_sha256=lab.sha256)
                    raise RuntimeError("scripted interruption")
            self.assertTrue((state / smoke_cli._EVIDENCE_INITIALIZING).is_file())
            self.assertFalse((state / smoke_cli._EVIDENCE_READY).exists())
            with (self.assertRaisesRegex(ConfigurationError, "complete original lifecycle journals"),
                  smoke_cli._bind_blackout_evidence(lab, state, allow_new=False)):
                pass

            with smoke_cli._bind_blackout_evidence(lab, state, allow_new=True):
                binding.return_value.verify.assert_called_once_with(require_empty=True)
                Controller(controller, lab.lab_id, backend, lab_binding_sha256=lab.sha256)
            self.assertFalse((state / smoke_cli._EVIDENCE_INITIALIZING).exists())
            self.assertEqual((state / smoke_cli._EVIDENCE_READY).read_bytes(), lab.sha256.encode("ascii") + b"\n")
            self.assertFalse((state / "evidence").exists())

            with smoke_cli._bind_blackout_evidence(lab, state, allow_new=False):
                pass
            controller.unlink()
            with (self.assertRaisesRegex(ConfigurationError, "complete original lifecycle journals"),
                  smoke_cli._bind_blackout_evidence(lab, state, allow_new=True)):
                pass
            backend.assert_not_called()

    def test_legacy_state_refuses_all_external_markers_before_creating_internal_evidence(self) -> None:
        for marker in smoke_cli._EVIDENCE_MODES:
            with self.subTest(marker=marker), tempfile.TemporaryDirectory() as folder:
                state = Path(folder)
                (state / marker).write_bytes(b"partial initialization or claimed evidence\n")
                with self.assertRaisesRegex(ConfigurationError, "reserved for dedicated Blackout evidence"):
                    smoke_cli._prepare_state(state, recover=False)
                self.assertFalse((state / "evidence").exists())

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
            path.chmod(0o600)
            self.assertEqual(smoke_cli._read_operator_file(path, limit=len(XML), label="XML"), XML)
            with self.assertRaisesRegex(ConfigurationError, "bounded"):
                smoke_cli._read_operator_file(path, limit=len(XML) - 1, label="XML")
            path.chmod(0o620)
            with self.assertRaisesRegex(ConfigurationError, "protected regular file"):
                smoke_cli._read_operator_file(path, limit=len(XML), label="XML")
            path.chmod(0o600)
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
            with self.assertRaisesRegex(ConfigurationError, "no existing state registration"):
                smoke_cli._register_domain_state(binding, lab.sha256, state, identity, registration="existing")
            self.assertFalse(registry.exists())
            smoke_cli._register_state(lab, state, identity)
            self.assertEqual(stat.S_IMODE(registry.lstat().st_mode), 0o600)
            for registration in ("existing", "establish"):
                with self.subTest(registration=registration), self.assertRaisesRegex(ConfigurationError, "different deployment"):
                    smoke_cli._register_domain_state(binding, "e" * 64, state, identity, registration=registration)
            with self.assertRaisesRegex(ConfigurationError, "existing journals are required"):
                smoke_cli._register_domain_state(binding, lab.sha256, state, identity, registration="new")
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
