# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate the complete pinned selection before any per-session recovery."""

from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import call, patch

from chameleon import application_coordinator as coordinator
from chameleon.application_capacity import MAX_GUESTS
from chameleon.config import ConfigurationError


def group(index):
    return {
        "plan": f"/plans/plan-{index}.json", "plan_sha256": "a" * 64, "session": f"{index:032x}",
        "members": [{"root": f"/runs/{index}", "run_id": f"{index + 100:032x}",
                     "enrollment_sha256": f"{index:064x}"}],
    }


def inventory(*groups):
    return json.dumps({"version": 1, "groups": groups}).encode()


def coordinate(raw):
    return coordinator._coordinate(coordinator._inventory(raw, sha256(raw).hexdigest()))


class CoordinatorTests(unittest.TestCase):
    def setUp(self):
        self.recover = self.enterContext(patch.object(coordinator, "recover_shared"))

    def test_exact_bytes_and_strict_envelope(self):
        raw = inventory(group(1))
        with self.assertRaises(ConfigurationError):
            coordinator._inventory(raw + b"\n", sha256(raw).hexdigest())
        for bad in (inventory(), raw.replace(b": 1,", b": true,"), b'{"groups":null}',
                    raw.replace(b'"version":', b'"version":1,"version":'),
                    raw.replace(b'"version":', b'"extra":1,"version":'),
                    raw + b" " * (256 * 1024)):
            with self.subTest(size=len(bad)), self.assertRaises(ConfigurationError):
                coordinate(bad)
        self.recover.assert_not_called()

    def test_reject_late_invalid_selection_before_first_call(self):
        first, last = group(1), group(2)
        member = last["members"][0]
        invalid = [
            {"plan": "relative"}, {"plan": "/plans/../other"}, {"plan_sha256": "Z" * 64},
            {"session": first["session"]}, {"session": "a"}, {"session": None},
            {"members": []}, {"extra": True},
            {"members": [group(i)["members"][0] for i in range(10, 11 + MAX_GUESTS)]},
        ]
        for change in ({"root": "/runs/1"}, {"root": "/runs/1/sub"}, {"root": "/runs"},
                       {"root": "/runs//2"}, {"root": "relative"}, {"run_id": "A" * 32},
                       {"run_id": first["members"][0]["run_id"]}, {"enrollment_sha256": "a" * 63},
                       {"extra": 1}):
            invalid.append({"members": [member | change]})
        for change in invalid:
            with self.subTest(change=change), self.assertRaises(ConfigurationError):
                coordinate(inventory(first, last | change))
        self.recover.assert_not_called()

    def test_isolated_failures_and_forwarded_pins(self):
        first = group(1)
        first["members"].extend(group(10)["members"])
        recovered = {"ok": True, "group_ok": False, "recovered": [first["members"][0]["run_id"]]}
        verified = {"ok": True, "group_ok": True, "recovered": []}
        self.recover.side_effect = [recovered, ConfigurationError("/private"), OSError("/secret"), verified]
        result = coordinate(inventory(first, group(2), group(3), group(4)))
        self.assertEqual(self.recover.call_args_list[0], call(
            Path(first["plan"]), first["plan_sha256"], first["session"],
            [(Path(m["root"]), m["run_id"]) for m in first["members"]],
            enrollments={Path(m["root"]): m["enrollment_sha256"] for m in first["members"]},
        ))
        self.assertEqual(result, {"ok": False, "groups": [
            {"session": first["session"], "status": "recovered", "report": recovered},
            {"session": group(2)["session"], "status": "blocked"},
            {"session": group(3)["session"], "status": "blocked"},
            {"session": group(4)["session"], "status": "verified", "report": verified},
        ]})

    def test_retry_can_verify_a_failed_workload(self):
        self.recover.return_value = {"ok": True, "group_ok": False, "recovered": []}
        result = coordinate(inventory(group(1)))
        self.assertTrue(result["ok"])
        self.assertFalse(result["groups"][0]["report"]["group_ok"])

    @unittest.skipUnless(sys.platform == "linux", "Linux private operator files")
    def test_private_file_and_pin(self):
        path = Path(self.enterContext(TemporaryDirectory())).resolve() / "inventory.json"
        raw = inventory(group(1))
        path.write_bytes(raw)
        pin = sha256(raw).hexdigest()
        path.chmod(0o644)
        with self.assertRaises(ConfigurationError):
            coordinator.recover_groups(path, pin)
        path.chmod(0o600)
        with self.assertRaises(ConfigurationError):
            coordinator.recover_groups(path, "0" * 64)
        self.recover.assert_not_called()
        self.recover.return_value = {"ok": True, "group_ok": True, "recovered": []}
        self.assertTrue(coordinator.recover_groups(path, pin)["ok"])
