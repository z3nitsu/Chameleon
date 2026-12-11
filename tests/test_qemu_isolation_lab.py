# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the read-only native isolation enrollment and its original file pins."""

from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon import qemu_isolation_config as config, qemu_isolation_lab as lab, qemu_udp_probe_lab as shared_lab
from chameleon.config import ConfigurationError
from chameleon.console_capture import ConsoleCaptureError, LogIdentity
from chameleon.controller import ContainmentRejected
from chameleon.evidence_manifest import canonical_json
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.qemu_batch_journal import BatchMember, QemuBatchJournal
from chameleon.qemu_udp_probe_consoles import NativeUdpProbeConsole
from test_qemu_isolation_config import _ACTIVE, _IMAGES, _LAB, _UID, isolation_documents


_RECIPE = Path("/private/isolation/recipe.json")


class NativeIsolationLabTests(unittest.TestCase):
    def setUp(self):
        self.expected, self.marker = isolation_documents()
        self.recipe = deepcopy(self.expected)
        self.recipe.pop("namespace")
        self.namespace = SimpleNamespace(identity=NetworkNamespaceIdentity(**self.expected["namespace"]), recheck=Mock())
        self.roles = {}
        self.consoles = {}
        self.held_consoles = set()
        self.events = []
        for index, row in enumerate(self.recipe["guests"]):
            wire_port = row["port"]
            member = BatchMember(wire_port["instance_id"], wire_port["attachment"]["machine_id"], row["domain_uuid"])
            self.roles[member] = self.expected["guests"][index]
            console = row.pop("console")
            path = PurePosixPath(console["path"])
            self.consoles[path] = NativeUdpProbeConsole(path, LogIdentity(**console["identity"]), LogIdentity(**console["directory_identity"]))
            row["console_path"] = path.as_posix()
            if index % 2 == 0:
                row["boot_artifacts"]["initrd"].pop("sha256")

        directory = Path(self.enterContext(TemporaryDirectory()))
        self.journal_path = directory / "batch.sqlite3"
        self.journal = QemuBatchJournal(self.journal_path, deployment_sha256=self.recipe["state"]["deployment_sha256"],
                                        members=tuple(self.roles))
        self.lease = SimpleNamespace(journal=self.journal, recheck=Mock())
        self.executable = SimpleNamespace(recheck=Mock())
        self.firmware = SimpleNamespace(recheck=Mock())
        self.boot = SimpleNamespace(recheck=Mock())
        self.late_console_check = Mock(side_effect=self.assert_all_consoles_held)
        self.enrolled = None

        for module in (lab, config):
            self.enterContext(patch.object(module, "sys", SimpleNamespace(platform="linux")))
        self.initial_read = self.enterContext(patch.object(lab, "_read_operator_file", side_effect=self.read))
        self.final_read = self.enterContext(patch.object(config, "_read_operator_file", side_effect=self.read))
        self.open_state = self.enterContext(patch.object(shared_lab, "open_native_qemu_state", side_effect=self.state_scope))
        self.pin = self.enterContext(patch.object(lab, "pin_network_namespace", side_effect=self.namespace_scope))
        self.loopback = self.enterContext(patch.object(lab, "require_loopback_only", side_effect=lambda **_: self.events.append("loopback")))
        self.final_loopback = self.enterContext(patch.object(shared_lab, "require_loopback_only", side_effect=lambda: self.events.append("final loopback")))
        self.guard = self.enterContext(patch.object(lab, "require_qemu_guard_preflight"))
        self.native = self.enterContext(patch.object(lab, "_require_native_launch", side_effect=lambda *_: self.events.append("native prerequisites")))
        self.guard_identity = self.enterContext(patch.object(lab, "require_current_qemu_guard_identity"))
        self.kvm = self.enterContext(patch.object(lab, "require_kvm_api"))
        self.observe = self.enterContext(patch.object(shared_lab, "observe_empty_udp_probe_console", side_effect=self.observe_console))
        self.open_console = self.enterContext(patch.object(shared_lab, "open_native_udp_probe_console", side_effect=self.console_scope))
        self.open_inputs = self.enterContext(patch.object(shared_lab, "_open_native_launch_inputs", side_effect=self.boot_scope))

    def read(self, path, *, limit, label):
        if path == _IMAGES:
            raw = self.marker
        elif path == _RECIPE:
            raw = canonical_json(self.recipe)
        else:
            self.assertEqual(path, _LAB)
            raw = canonical_json(self.enrolled)
        self.assertLessEqual(len(raw), limit, label)
        return raw

    @contextmanager
    def state_scope(self, state, *, operator_authorized):
        self.assertIs(operator_authorized, True)
        self.assertEqual(state.members, tuple(sorted(self.roles)))
        self.events.append("state held")
        yield self.lease

    @contextmanager
    def namespace_scope(self):
        self.assertEqual(self.events[-1], "state held")
        self.events.append("namespace pinned")
        yield self.namespace

    def observe_console(self, path, *, owner_uid):
        self.assertEqual(owner_uid, _UID)
        self.assertIn("native prerequisites", self.events)
        return self.consoles[path]

    @contextmanager
    def console_scope(self, console, *, owner_uid, max_bytes):
        self.assertEqual((owner_uid, max_bytes), (_UID, self.recipe["policy"]["serial_limit_bytes"]))
        self.held_consoles.add(console.path)
        try:
            yield SimpleNamespace(require_empty=self.late_console_check)
        finally:
            self.held_consoles.remove(console.path)

    @contextmanager
    def boot_scope(self, roster, policy, budget):
        budget.check()
        self.assertEqual(policy.firmware.to_dict(), self.recipe["policy"]["firmware"])
        self.assertEqual(set(roster), set(self.roles))
        for member, guest in roster.items():
            index = list(self.roles).index(member) + 1
            self.assertEqual(guest.initrd_bytes, 1024 + index)
            self.assertEqual(guest.boot_artifacts.initrd.sha256, self.roles[member]["boot_artifacts"]["initrd"]["sha256"])
        yield self.executable, self.firmware, {"kernel": self.boot}

    def assert_all_consoles_held(self):
        self.assertEqual(self.held_consoles, set(self.consoles))

    def enroll(self, *, expect_error=None, **options):
        original = self.journal_path.read_bytes()
        inventory = set(self.journal_path.parent.iterdir())
        kwargs = {"recipe": _RECIPE, "operator_authorized": True, "timeout": 7, **options}
        if expect_error is None:
            result = lab.enroll_isolation_study_command(**kwargs)
        else:
            with self.assertRaisesRegex(ConfigurationError, expect_error):
                lab.enroll_isolation_study_command(**kwargs)
            result = None
        self.assertEqual(self.journal_path.read_bytes(), original)
        self.assertEqual(set(self.journal_path.parent.iterdir()), inventory)
        self.assertFalse(self.held_consoles)
        return result

    def test_enrolls_exact_six_roles_from_pinned_images_and_rechecks_all_original_files(self):
        self.enrolled = self.enroll()

        self.assertEqual(self.enrolled, self.expected)
        self.assertEqual(self.events, ["state held", "namespace pinned", "loopback", "native prerequisites", "final loopback"])
        self.assertEqual([call.args[0] for call in self.initial_read.call_args_list], [_RECIPE, _IMAGES])
        self.assertEqual([call.args[0] for call in self.final_read.call_args_list], [_IMAGES])
        self.assertEqual(self.observe.call_count, 6)
        self.assertEqual(self.late_console_check.call_count, 6)
        for check in (self.executable.recheck, self.firmware.recheck, self.boot.recheck, self.lease.recheck,
                      self.guard, self.guard_identity, self.kvm, self.loopback, self.final_loopback):
            check.assert_called_once()
        self.assertEqual(len(config.load_native_isolation_config(_LAB).state.members), 6)

    def test_active_original_run_preempts_namespace_and_console_observation(self):
        self.journal.reserve(_ACTIVE, self.namespace.identity.boot_id)

        self.enroll(expect_error=_ACTIVE)

        self.pin.assert_not_called()
        self.observe.assert_not_called()
        self.native.assert_not_called()
        self.assertEqual(self.journal.active_run_id(), _ACTIVE)

    def test_invalid_pin_and_tampered_reviewed_initrd_fail_before_state_or_host_reads(self):
        correct = self.recipe["images_manifest_sha256"]
        self.recipe["images_manifest_sha256"] = "incorrect"
        self.enroll(expect_error="lowercase SHA-256 pin")
        self.assertEqual(self.initial_read.call_count, 1)
        self.recipe["images_manifest_sha256"] = correct
        self.recipe["guests"][0]["boot_artifacts"]["initrd"]["sha256"] = "f" * 64
        self.enroll(expect_error="initrd name or SHA-256")
        self.open_state.assert_not_called()
        self.pin.assert_not_called()

    def test_manifest_replacement_during_observation_withholds_enrollment(self):
        self.final_read.return_value = self.marker + b" "
        self.final_read.side_effect = None

        self.enroll(expect_error="recorded SHA-256")

        self.assertEqual(self.observe.call_count, 6)
        self.open_inputs.assert_not_called()

    def test_native_prerequisite_failure_or_late_console_change_withholds_enrollment(self):
        self.native.side_effect = ContainmentRejected("scripted native confinement missing")
        self.enroll(expect_error="scripted native confinement missing")
        self.observe.assert_not_called()
        self.open_inputs.assert_not_called()

        self.native.side_effect = lambda *_: self.events.append("native prerequisites")
        self.late_console_check.side_effect = ConsoleCaptureError("scripted console acquired output during enrollment")
        self.enroll(expect_error="scripted console acquired output")
        self.assertEqual(self.open_console.call_count, 6)
        self.final_loopback.assert_not_called()

    def test_authority_is_required_before_recipe_io(self):
        self.enroll(operator_authorized=False, expect_error="explicit operator authorization")
        self.initial_read.assert_not_called()
        self.open_state.assert_not_called()


if __name__ == "__main__":
    unittest.main()
