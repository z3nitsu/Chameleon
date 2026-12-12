# SPDX-License-Identifier: GPL-3.0-or-later
"""Enforce report compatibility and signed storage deltas without live access."""

from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.evidence_manifest import EvidenceError
from chameleon.idle_storage_comparison import compare_idle_storage
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_SHA256


def _file(size, allocation):
    return {"logical_bytes": size, "allocated_bytes": allocation}


def _report(*, after=False):
    disk = _file(262144 if after else 131072, 0 if after else 65536)
    kernel = _file(1024, 4096 if after else 0)
    initrd = _file(4095, 4096)
    total = sum(item["allocated_bytes"] for item in (disk, kernel, initrd))
    role = {
        "disk": disk, "kernel": kernel, "initrd": initrd, "total_allocated_bytes": total,
        "disk_virtual_bytes": 1 << 30, "lab_binding_sha256": "d" * 64,
        "disk_checked_at_utc": "2026-12-02T00:00:00.000001+00:00" if after else "2026-12-02T00:00:00+00:00",
    }
    return {
        "ok": True, "scope": "idle-paired-preflight", "deployment_sha256": "b" * 64,
        "live_containment_verified": False, "world_sha256": "e" * 64,
        "storage": {
            "schema_version": 1, "scope": "idle-guest-storage", "stat_block_bytes": 512,
            "roles": {"analysis": role, "simulator": deepcopy(role) | {"lab_binding_sha256": "a" * 64}},
            "total_allocated_bytes": total * 2,
        },
    }


class IdleStorageComparisonTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.before, self.after = _report(), _report(after=True)

    def compare(self):
        def write(name, data):
            path = self.root / name
            raw = json.dumps(data).encode()
            path.write_bytes(raw)
            return path, sha256(raw).hexdigest()

        before, left_pin = write("before", self.before)
        after, right_pin = write("after", self.after)
        return compare_idle_storage(before, after, before_sha256=left_pin, after_sha256=right_pin)

    def test_sparse_disk_growth_and_boot_allocation_are_distinct_from_capacity(self):
        result = self.compare()
        self.assertEqual(result["source_scope"], self.before["scope"])
        self.assertEqual(result["world_sha256"], self.before["world_sha256"])
        self.assertEqual(result["total_allocated_bytes"], {"before": 139264, "after": 16384, "delta": -122880})
        self.assertEqual(result["stat_block_bytes"], 512)
        for name, role in result["roles"].items():
            self.assertEqual(role["disk_virtual_bytes"], 1 << 30)
            self.assertEqual(role["disk"]["logical_bytes"]["delta"], 131072)
            self.assertEqual(role["disk"]["allocated_bytes"], {"before": 65536, "after": 0, "delta": -65536})
            self.assertEqual(role["kernel"]["allocated_bytes"]["delta"], 4096)
            self.assertEqual(role["initrd"]["logical_bytes"]["delta"], 0)
            for key, report in (("before", self.before), ("after", self.after)):
                self.assertEqual(role["disk_checked_at_utc"][key], report["storage"]["roles"][name]["disk_checked_at_utc"])

    def test_invalid_fields_fail_even_when_both_reports_have_the_same_change(self):
        for path, value in (
            ("scope", []), ("ok", 1), ("live_containment_verified", 0), ("deployment_sha256", "A" * 64),
            ("world_sha256", "0" * 63), ("storage.schema_version", True), ("storage.stat_block_bytes", 512.0),
            ("storage.scope", "other"), ("storage.extra", 0), ("storage.roles.extra", {}),
            ("storage.roles.analysis.lab_binding_sha256", "a" * 64),
            ("storage.roles.analysis.disk_virtual_bytes", 1025), ("storage.roles.analysis.disk_virtual_bytes", 2**63),
            ("storage.roles.analysis.kernel.logical_bytes", MAX_BOOT_ARTIFACT_BYTES),
            ("storage.roles.analysis.disk.logical_bytes", -1), ("storage.roles.analysis.disk.logical_bytes", 1023),
            ("storage.roles.analysis.initrd.logical_bytes", True),
            ("storage.roles.analysis.initrd.allocated_bytes", 4096.0), ("storage.roles.simulator.disk.extra", None),
            ("storage.roles.analysis.disk_checked_at_utc", "2026-11-31T18:00:00+00:00"),
            ("storage.roles.simulator.disk_checked_at_utc", "2026-11-30T18:00:00-05:00"),
        ):
            self.before, self.after = _report(), _report(after=True)
            for data in (self.before, self.after):
                *steps, key = path.split(".")
                for step in steps:
                    data = data[step]
                data[key] = value
            with self.subTest(path=path, value=value), self.assertRaises(EvidenceError):
                self.compare()

    def test_rejects_wrong_totals_and_misalignment_even_if_sums_balance(self):
        for level in ("global", "role", "floating", "unaligned", "negative"):
            self.before = _report()
            storage = self.before["storage"]
            role = storage["roles"]["analysis"]
            if level == "global":
                storage["total_allocated_bytes"] += 512
            elif level == "role":
                role["total_allocated_bytes"] -= 512
                storage["roles"]["simulator"]["total_allocated_bytes"] += 512
            elif level == "floating":
                role["total_allocated_bytes"] *= 1.0
            else:
                change = 1 if level == "unaligned" else -512
                role["kernel"]["allocated_bytes"] += change
                role["disk"]["allocated_bytes"] -= change
            with self.subTest(level=level), self.assertRaises(EvidenceError):
                self.compare()

    def test_rejects_reversed_identical_or_interleaved_role_samples(self):
        self.before, self.after = self.after, self.before
        with self.assertRaises(EvidenceError):
            self.compare()
        self.before = deepcopy(self.after)
        with self.assertRaises(EvidenceError):
            self.compare()
        # Each role advances independently but the report windows overlap.
        self.after = _report(after=True)
        for report, second in ((self.before, 2), (self.after, 3)):
            report["storage"]["roles"]["simulator"]["disk_checked_at_utc"] = f"2026-12-02T00:00:0{second}+00:00"
        with self.assertRaises(EvidenceError):
            self.compare()

    def test_rejects_incompatible_held_inputs_and_role_changes(self):
        for item in ("deployment_sha256", "world_sha256", "binding", "swap", "capacity", "kernel", "initrd", "missing"):
            self.after = _report(after=True)
            roles = self.after["storage"]["roles"]
            guest = roles["simulator"]
            if item in ("deployment_sha256", "world_sha256"):
                self.after[item] = "0" * 64
            elif item == "binding":
                guest["lab_binding_sha256"] = "f" * 64
            elif item == "swap":
                roles["simulator"], roles["analysis"] = roles["analysis"], roles["simulator"]
            elif item == "capacity":
                guest["disk_virtual_bytes"] *= 2
            elif item == "missing":
                del roles["analysis"]
            else:
                guest[item]["logical_bytes"] += 1
            with self.subTest(item=item), self.assertRaises(EvidenceError):
                self.compare()

    def test_requires_compatible_known_zero_nic_profiles(self):
        for report in (self.before, self.after):
            del report["world_sha256"]
            report.update(scope="idle-blackout-storage", fixture_id="blackout-quiet")
            del report["storage"]["roles"]["simulator"]
            report["storage"]["total_allocated_bytes"] //= 2
        self.assertEqual(self.compare()["fixture_id"], "blackout-quiet")
        self.after["fixture_id"] = "blackout-smoke"
        with self.assertRaises(EvidenceError):
            self.compare()
        for report in (self.after, self.before):
            del report["fixture_id"]
            report.update(
                scope="idle-zero-nic-network-smoke-preflight",
                initrd_sha256="f" * 64, fixture_sha256=NETWORK_SMOKE_FIXTURE_SHA256,
            )
            if report is self.after:
                with self.assertRaises(EvidenceError):
                    self.compare()
        self.assertEqual(self.compare()["fixture_sha256"], NETWORK_SMOKE_FIXTURE_SHA256)
        self.before["initrd_sha256"] = "b" * 64
        with self.assertRaises(EvidenceError):
            self.compare()
        self.after["initrd_sha256"] = self.before["initrd_sha256"]
        self.before["fixture_sha256"] = self.after["fixture_sha256"] = "f" * 64
        with self.assertRaises(EvidenceError):
            self.compare()

    def test_invalid_digests_precede_file_access(self):
        for bad in (None, 0, True, "a", "A" * 64):
            with self.subTest(pin=bad), self.assertRaisesRegex(EvidenceError, "SHA-256"):
                compare_idle_storage(self.root, self.root, before_sha256="0" * 64, after_sha256=bad)
