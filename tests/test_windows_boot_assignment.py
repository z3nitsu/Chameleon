# SPDX-License-Identifier: GPL-3.0-or-later
"""Round-trip the controller assignment through a synthetic Windows firmware table."""

from contextlib import nullcontext
from dataclasses import replace
from hashlib import sha256
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from chameleon import windows_boot_assignment as boot
from chameleon import windows_guest_export as export
from chameleon.controller import ContainmentRejected
from chameleon.evidence_manifest import EvidenceError
from chameleon.windows_observation_plan import guest_binding_sha256
from chameleon.windows_sysmon import INITIAL_PAIR_POLICY
from test_windows_export_frame import transfer
from test_windows_fixture_acl import ADMINS, FULL, SYSTEM, ace, descriptor
from test_windows_observation import SID
from test_windows_guest_machine import _END, oem, system, table


class BootAssignmentTests(unittest.TestCase):
    def setUp(self):
        self.binding, *_ = self.enterContext(transfer())
        self.plan = self.binding.expected()[1]
        lab = self.plan["lab"]
        self.wire = boot.encode_assignment(self.binding)
        trial = self.binding.trial
        self.directory = trial.application.parent / "guest-receipt"
        self.directory.mkdir(mode=0o700)
        self.params = dict(
            destination=self.directory, vm_uuid=lab["vm_uuid"], binding_sha256=lab["binding_sha256"],
            include_registry_values=False, application=trial.application, control=trial.control, changed=trial.changed,
            collector=trial.collector, collector_config=trial.collector_config, operator_authorized=True,
        )
        self.enterContext(patch.object(boot, "sys", platform="win32"))
        self.firmware = self.enterContext(patch("chameleon.windows_guest_machine._firmware"))
        self.firmware.return_value = self.table(self.wire)
        self.enterContext(patch.object(export, "sys", platform="win32"))
        api = Mock()
        api.GetDriveTypeW.return_value = 3
        self.enterContext(patch.object(export, "_api", return_value=(api, Mock())))
        self.enterContext(patch.object(export, "_hold", side_effect=lambda api, path, **kw: nullcontext(path)))
        self.enterContext(patch.object(export, "_file_id", side_effect=lambda api, path: (
            path.lstat().st_dev, path.lstat().st_ino,
        )))
        self.folder_acl = descriptor((ace(ADMINS, FULL, 3), ace(SYSTEM, FULL, 3),
                                      ace(SID, 0x1200A9), ace(SID, 0x120089, 9)))
        self.file_acl = descriptor((ace(ADMINS, FULL, 16), ace(SYSTEM, FULL, 16), ace(SID, 0x120089, 16)))
        self.acl = self.enterContext(patch.object(export, "_descriptor", side_effect=lambda *args: (
            self.folder_acl if args[-1].is_dir() else self.file_acl
        )))

    def table(self, wire):
        return table(system(UUID(self.params["vm_uuid"]).bytes_le) + oem(wire) + _END)

    def receive(self, **options):
        return boot.receive_guest_assignment(**(self.params | options))

    def reject(self, **options):
        with self.assertRaises(EvidenceError) as caught:
            self.receive(**options)
        self.assertEqual(str(caught.exception), boot._ERROR)
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_settings_can_be_enrolled_before_the_snapshot_and_copy_exist(self):
        inputs = self.plan["inputs"]
        initial = self.plan["collector_window"] == INITIAL_PAIR_POLICY
        pin = guest_binding_sha256(inputs, accept_initial_pair=initial)
        self.assertEqual(pin, self.params["binding_sha256"])
        self.assertNotEqual(pin, guest_binding_sha256(inputs, accept_initial_pair=not initial))
        for invalid in ({}, dict(inputs, unknown="0" * 64), dict(inputs, collector_sha256=True)):
            with self.assertRaises(EvidenceError):
                guest_binding_sha256(invalid, accept_initial_pair=initial)
        with self.assertRaises(EvidenceError):
            guest_binding_sha256(inputs, accept_initial_pair=1)

    def test_exact_guest_receipt_reopens_for_both_registry_policies(self):
        for values in (False, True):
            folder = self.directory / str(values)
            folder.mkdir(mode=0o700)
            original = replace(self.binding, include_registry_values=values)
            wire = boot.encode_assignment(original)
            self.firmware.return_value = self.table(wire)
            guest = self.receive(destination=folder, include_registry_values=values)
            saved = folder / "study.json"
            self.assertEqual(list(folder.iterdir()), [saved])
            self.assertEqual(guest.trial.study_plan, (saved, original.trial.study_plan[1]))
            self.assertEqual(json.loads(saved.read_bytes()), json.loads(original.trial.study_plan[0].read_bytes()))
            self.assertEqual(guest.expected(), original.expected())
            self.assertEqual(boot.encode_assignment(guest), wire)
            self.assertNotIn(str(self.directory).encode(), boot._decode(wire)[1])
            self.assertFalse(json.loads(saved.read_bytes())["execution_allowed"])
            with self.assertRaises(EvidenceError):
                self.receive(destination=folder, include_registry_values=values)

    def test_platform_approval_and_input_types_precede_firmware_read(self):
        for bad in (dict(operator_authorized=1), dict(operator_authorized=False),
                    dict(include_registry_values=1), dict(binding_sha256="bad")):
            self.reject(**bad)
        boot.sys.platform = "linux"
        self.reject()
        self.firmware.assert_not_called()

    def test_cross_enrollment_wrong_approval_and_changed_staged_input(self):
        self.reject(vm_uuid="11111111-1111-1111-1111-111111111111")
        self.reject(binding_sha256="0" * 64)
        self.reject(include_registry_values=True)
        self.reject(control=self.binding.trial.changed)
        self.reject(collector_config=self.binding.trial.application)
        with self.assertRaises(EvidenceError):
            boot.encode_assignment(replace(self.binding, prelaunch=(self.params["application"], "0" * 64)))

    def test_untrusted_folder_blocks_publication_and_acl_drift_withholds_result(self):
        self.acl.side_effect = [self.file_acl]
        self.reject()
        self.acl.side_effect = [self.folder_acl, self.file_acl, self.file_acl, self.file_acl]
        with self.assertRaises(EvidenceError):
            self.receive()
        self.assertEqual((self.directory / "study.json").read_bytes(), boot._decode(self.wire)[1])

    def test_unexpected_file_grant_preserves_bytes_without_acceptance(self):
        self.file_acl = descriptor((ace(ADMINS, FULL), ace(SYSTEM, FULL), ace(SID, FULL)))
        with self.assertRaises(EvidenceError):
            self.receive()
        self.assertEqual((self.directory / "study.json").read_bytes(), boot._decode(self.wire)[1])

    def test_rechecks_assignment_before_and_after_publication(self):
        wire = self.table(self.wire)
        changed = self.table(self.wire[:-1])
        self.firmware.side_effect = [wire, changed]
        self.reject()
        self.firmware.side_effect = [wire, wire, changed]
        with self.assertRaises(EvidenceError):
            self.receive()
        self.assertEqual((self.directory / "study.json").read_bytes(), boot._decode(self.wire)[1])

    def test_recomputed_envelope_does_not_approve_new_or_inconsistent_fields(self):
        doc, _ = boot._decode(self.wire)
        for overrides in (
            {"kind": "another"}, {"schema_version": True}, {"schema_version": 2},
            {"include_registry_values": 0}, {"experiment_id": self.plan["changed_ids"][0]},
            {"copy_sha256": "7" * 64}, {"trial_sha256": "8" * 64},
            {"plan_sha256": "9" * 64}, {"plan": dict(self.plan, extra=True)},
            {"extra": "private"}, {"destination": "untrusted"}, {"execution_allowed": True},
        ):
            self.firmware.return_value = self.table(boot._encode(doc | overrides))
            self.reject()
        for wire in (self.wire[:-5], self.wire + b"_", boot._PREFIX + b"a", boot._PREFIX + b"AA"):
            self.firmware.return_value = self.table(wire)
            self.reject()

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0
                         and tuple(map(int, os.uname().release.split(".")[:2])) >= (6, 10),
                         "Requires unprivileged Linux 6.10 or later")
    def test_sealed_provider_source_round_trip_and_recheck(self):
        with boot.hold_boot_assignment(self.binding) as source:
            option, value = source.qemu_arguments()
            self.assertEqual((option, value), ("-smbios", f"type=11,path=/proc/self/fd/{source.fd}"))
            self.assertEqual(source.sha256, sha256(self.wire).hexdigest())
            source.recheck(self.binding)
            self.assertTrue(source.matches(os.fstat(source.fd)))
            with self.assertRaises(ContainmentRejected):
                source.recheck(replace(self.binding, include_registry_values=True))
            with self.assertRaises(ContainmentRejected):
                replace(source, sha256="0" * 64).recheck()
            with self.assertRaises(ContainmentRejected):
                replace(source, identity=(*source.identity[:-1], source.identity[-1] + 1)).recheck()
            # Verify the actual inheritance and reopen path with a separate
            # interpreter. The test provider never starts a VM.
            program = (
                "import sys,os,fcntl; fd=int(sys.argv[1]); "
                "assert fcntl.fcntl(fd,fcntl.F_GETFL)&os.O_ACCMODE==os.O_RDONLY; "
                "sys.stdout.buffer.write(open('/proc/self/fd/'+str(fd),'rb').read(8206))"
            )
            child = subprocess.run(
                [sys.executable, "-I", "-S", "-B", "-c", program, str(source.fd)],
                pass_fds=(source.fd,), stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=True,
            )
            self.assertFalse(child.stderr)
            readback = child.stdout
            self.assertEqual(readback, self.wire)
            self.firmware.return_value = self.table(readback)
            self.assertEqual(self.receive().expected(), self.binding.expected())
        with self.assertRaises(OSError):
            os.fstat(source.fd)
        with self.assertRaises(EvidenceError), boot.hold_boot_assignment(self.binding) as source:
            self.binding.trial.control.write_bytes(b"changed")
        with self.assertRaises(OSError):
            os.fstat(source.fd)
