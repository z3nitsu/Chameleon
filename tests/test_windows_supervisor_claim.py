# SPDX-License-Identifier: GPL-3.0-or-later
"""Require a matching live machine reservation before acknowledging controller requests."""

from dataclasses import replace
from hashlib import sha256
import json
import os
import sys
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired
from chameleon.windows_inspection_journal import InspectionJournal
from chameleon.windows_supervision import supervise_inspection
import test_windows_supervision as peer


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class SupervisorClaimTests(unittest.TestCase):
    def setUp(self):
        self.case = case = peer.SupervisorFailureTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.active = case.root / "registry" / peer.VM_UUID / "active.json"
        self.journal = case.root / "controller"
        self.claim = self.journal / "claim.json"

    def reject_preflight(self):
        case = self.case
        os.write(case.send, case.request() + b"\n")
        with self.assertRaises(RecoveryRequired):
            case.serve()
        case.observe.assert_not_called()
        self.assertEqual(list(case.journal.iterdir()), [])
        with self.assertRaises(BlockingIOError):
            os.read(case.read, 1)

    def test_refuses_existing_retirement_even_with_active_reservation(self):
        digest = sha256(self.case.enrollment.run_id.encode("ascii")).hexdigest()
        self.active.with_name(f"retired-{digest}.json").write_bytes(self.active.read_bytes())
        self.reject_preflight()

    def test_registry_must_be_separate_from_the_restore(self):
        case = self.case
        with self.assertRaises(ContainmentRejected):
            supervise_inspection(
                requests=case.requests, replies=case.replies, enrollment=case.enrollment, journal=case.journal,
                registry=case.root / "state" / "registry", state=str(case.root / "state"),
                controller_journal=self.journal, observe=case.observe,
                budget=Budget("check", monotonic() + 4),
            )
        case.observe.assert_not_called()

    def test_pins_do_not_override_mismatched_snapshot_or_invalid_marker(self):
        case = self.case
        claim, marker = (json.loads(path.read_bytes()) for path in (self.claim, self.active))
        for change in ({"snapshot_sha256": "1" * 64}, {"inode": True}, {"run_id": "other"}):
            with self.subTest(change=change):
                digest = peer._write(self.active, marker | change)
                record = peer._write(self.claim, claim | {"claim_sha256": digest})
                case.enrollment = replace(case.enrollment, claim_sha256=digest, claim_record_sha256=record)
                self.reject_preflight()

    def test_canonical_claim_with_enrolled_policy_required_before_registry_access(self):
        case = self.case
        claim = json.loads(self.claim.read_bytes())
        for change in ({"vm_uuid": "../state"}, {"schema_version": 3}, {"inspection_policy_sha256": "0" * 64},
                       {"provider_kind": "scripted"}, {"trial_sha256": None}, {"qemu_version": [True, 2, 0]}):
            with self.subTest(change=change):
                record = peer._write(self.claim, claim | change)
                case.enrollment = replace(case.enrollment, claim_record_sha256=record)
                self.reject_preflight()

    def test_active_record_must_be_private_and_single_linked(self):
        self.active.chmod(0o640)
        self.reject_preflight()
        self.active.chmod(0o600)
        (self.case.root / "alias").hardlink_to(self.active)
        self.reject_preflight()

    def test_replacement_after_supervisor_sync_withholds_the_reply(self):
        case = self.case
        original = InspectionJournal.publish

        def publish(*args):
            original(*args)
            copied = case.root / "copied"
            copied.write_bytes(self.active.read_bytes())
            copied.chmod(0o600)
            copied.replace(self.active)

        os.write(case.send, case.request() + b"\n")
        with patch.object(InspectionJournal, "publish", publish), self.assertRaises(RecoveryRequired):
            case.serve()
        self.assertTrue((case.journal / "preflight.json").is_file())
        with self.assertRaises(BlockingIOError):
            os.read(case.read, 1)

    def test_incomplete_publication_still_invokes_cleanup_but_blocks_confirmation(self):
        case = self.case
        pending = self.journal / ".receipt-interrupted.pending"

        def observe(stage, *_):
            if stage == "retired":
                pending.write_bytes(b"partial")
            return True, "f" * 64

        case.observe.side_effect = observe
        os.write(case.send, case.request() + b"\n" + case.request("retired", nonce="b" * 32) + b"\n")
        with self.assertRaises(RecoveryRequired):
            case.serve()
        self.assertEqual([call.args[0] for call in case.observe.call_args_list], ["preflight", "retired"])
        self.assertEqual(pending.read_bytes(), b"partial")
        self.assertFalse((case.journal / "retired.json").exists())
        self.assertIs(json.loads(os.read(case.read, 2048))["approved"], True)
        with self.assertRaises(BlockingIOError):
            os.read(case.read, 1)
