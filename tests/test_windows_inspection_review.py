# SPDX-License-Identifier: GPL-3.0-or-later
"""Reopen real paused-inspection records produced by the scripted Linux provider."""

from hashlib import sha256
import json
import os
import sys
import unittest
from uuid import UUID

from chameleon.evidence_manifest import canonical_json
from test_windows_deployment import VM_UUID, invoke, replace
import test_windows_paused_inspection as paused


class WindowsInspectionArgumentTests(unittest.TestCase):
    def test_missing_or_repeated_pins_keep_private_values_out_of_diagnostics(self):
        args = [
            "verify-paused-inspection", "private-journal", "--deployment", "private-plan",
            "--run-id", "private-inspection", "--deployment-sha256", "a" * 64,
            "--snapshot-sha256", "b" * 64, "--claim-sha256", "c" * 64, "--result-sha256", "d" * 64,
        ]
        for i in range(2, len(args), 2):
            with self.subTest(option=args[i]):
                invoke(*args[:i], *args[i + 2:], expected=2)
                invoke(*args, *args[i:i + 2], expected=2)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsInspectionReviewTests(unittest.TestCase):
    def setUp(self):
        case = paused.WindowsPausedInspectionTests()
        self.addCleanup(case.doCleanups)
        case.prepare()
        self.receipt = case.inspect()
        self.journal = case.journal
        self.original = {p.name: p.read_bytes() for p in self.journal.iterdir()}
        self.active = case.active
        f = case.fixture
        self.marker = f.state / paused.restored.MARKER
        self.args = [
            "verify-paused-inspection", self.journal, *f.binding, "--snapshot-sha256", f.snapshot,
            "--run-id", "paused-test", "--claim-sha256", self.receipt["claim_sha256"],
            "--result-sha256", self.receipt["result_sha256"],
        ]

    def snapshot(self):
        return {p: (p.stat().st_ino, p.stat().st_mode, p.stat().st_mtime_ns, p.read_bytes())
                for p in (*self.journal.iterdir(), self.active, self.marker)}

    def test_read_only_receipt_does_not_certify_retirement_or_expose_process_details(self):
        before = self.snapshot()
        result = invoke(*self.args)
        self.assertEqual(self.snapshot(), before)
        expected = {
            "schema_version": 1, "action": "verify-paused-inspection", "ok": True,
            "run_id": "paused-test", "vm_uuid": VM_UUID, "provider_kind": "scripted",
            "qemu_version": list(paused.VERSION), "records_verified": True,
            "retirement_verified": False, "containment_verified": False, "guest_started": False,
            "execution_allowed": False, "reusable": False,
        }
        for field in ("claim_sha256", "result_sha256", "deployment_sha256", "snapshot_sha256"):
            expected[field] = self.receipt[field]
        self.assertEqual(canonical_json(result), canonical_json(expected))

    def test_each_external_pin_and_each_original_record_is_required(self):
        before = self.snapshot()
        for option in ("--deployment-sha256", "--snapshot-sha256", "--claim-sha256", "--result-sha256", "--run-id"):
            with self.subTest(option=option):
                invoke(*replace(self.args, option, "other-run" if option == "--run-id" else "0" * 64), expected=1)
        self.assertEqual(self.snapshot(), before)
        for name, raw in self.original.items():
            with self.subTest(name=name):
                path = self.journal / name
                path.write_bytes(raw + b"\n")
                invoke(*self.args, expected=1)
                path.write_bytes(raw)
        invoke(*self.args)

    def test_active_writer_and_oversized_records_block_review(self):
        import fcntl

        directory = os.open(self.journal, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
            invoke(*self.args, expected=1)
        finally:
            os.close(directory)
        invoke(*self.args)
        (self.journal / "result.json").write_bytes(b" " * 4097)
        invoke(*self.args, expected=1)

    def test_v2_binds_a_supervised_provider_and_rejects_missing_or_legacy_pins(self):
        provider = "b" * 64
        flags = ["--provider-sha256", provider]
        invoke(*self.args, *flags, expected=1)
        for kind in ("scripted", "supervised"):
            binding = {"schema_version": 2, "provider_kind": kind, "provider_sha256": provider}
            claim = canonical_json(json.loads(self.original["claim.json"]) | binding)
            result = json.loads(self.original["result.json"]) | binding
            result["records_sha256"]["claim.json"] = sha256(claim).hexdigest()
            terminal = canonical_json(result)
            (self.journal / "claim.json").write_bytes(claim)
            (self.journal / "result.json").write_bytes(terminal)
            args = replace(self.args, "--result-sha256", sha256(terminal).hexdigest())
            invoke(*args, expected=1)
            invoke(*args, "--provider-sha256", "a" * 64, expected=1)
            if kind == "scripted":
                invoke(*args, *flags, expected=1)
            else:
                receipt = invoke(*args, *flags)
                self.assertEqual(receipt["provider_sha256"], provider)
                self.assertIs(receipt["containment_verified"], False)

    def test_private_regular_complete_inventory_is_required(self):
        path = self.journal / "qemu.json"
        for item, unsafe, safe in ((path, 0o640, 0o600), (self.journal, 0o750, 0o700)):
            item.chmod(unsafe)
            invoke(*self.args, expected=1)
            item.chmod(safe)
        extra = self.journal / "extra"
        extra.write_bytes(b"")
        invoke(*self.args, expected=1)
        extra.unlink()
        outside = self.journal.parent / "private-record"
        outside.hardlink_to(path)
        invoke(*self.args, expected=1)
        outside.unlink()
        path.rename(outside)
        invoke(*self.args, expected=1)
        path.symlink_to(outside)
        invoke(*self.args, expected=1)
        path.unlink()
        outside.rename(path)
        invoke(*self.args)

    def test_rehashed_inconsistent_or_noncanonical_records_still_fail(self):
        peer = json.loads(self.original["swtpm.json"])
        other_boot = str(UUID(int=UUID(peer["boot_id"]).int ^ 1))
        for name, changes in (
            ("claim.json", {"provider_kind": "supervised"}),
            ("claim.json", {"schema_version": True}),
            ("qemu.json", {"role": "swtpm"}),
            ("qemu.json", {"pid": peer["pid"]}),
            ("qemu.json", {"start_ticks": peer["start_ticks"] - 1}),
            ("qemu.json", {"arguments_sha256": peer["arguments_sha256"]}),
            ("swtpm.json", {"start_ticks": True}),
            ("qemu.json", {"boot_id": other_boot}),
            ("swtpm.json", {"claim_sha256": "0" * 64}),
            ("qemu.json", {"arguments_sha256": "invalid"}),
            ("result.json", {"qemu_exit": False}),
            ("result.json", {"status": "running"}),
            ("result.json", {"resumed": True}),
            ("result.json", {"records_sha256": {}}),
            ("qemu.json", None), ("result.json", None),
        ):
            with self.subTest(name=name, changes=changes):
                raw = self.original[name]
                altered = raw + b"\n" if changes is None else canonical_json(json.loads(raw) | changes)
                terminal = altered
                if name != "result.json":
                    (self.journal / name).write_bytes(altered)
                    result = json.loads(self.original["result.json"])
                    result["records_sha256"][name] = sha256(altered).hexdigest()
                    terminal = canonical_json(result)
                (self.journal / "result.json").write_bytes(terminal)
                invoke(*replace(self.args, "--result-sha256", sha256(terminal).hexdigest()), expected=1)
                (self.journal / name).write_bytes(raw)
                (self.journal / "result.json").write_bytes(self.original["result.json"])
        invoke(*self.args)
