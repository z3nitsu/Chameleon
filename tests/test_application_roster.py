# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline checks across independently pinned shared guest journals."""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from uuid import uuid4

from chameleon.application_guest import MEMORY_MIB, plan_settings
from chameleon.application_roster import verify_shared
from chameleon.application_run import verify_run
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from test_application_group import channel, observation
from test_application_services import BASE
from test_application_trace import journal
from test_application_worlds import world_console


def records_for(machine, signal=False):
    policy = replace(BASE, machine=machine)
    raw = (world_console("blackout").replace(b"3 blackout", b"4 shared")
           .replace(b"NETWORK disabled", b"NETWORK shared").replace(b"END 3", b"END 4"))
    if signal:
        raw = raw.replace(b"exit 0", b"signal 9")
    return journal(raw, run_id=uuid4().hex, signal=signal, **plan_settings(None, policy))


def save(path, data):
    path.write_bytes(data)
    path.chmod(0o600)


@unittest.skipUnless(sys.platform == "linux", "Private Linux guest records")
class RosterTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = self.root / "review.json"
        machines = {}
        for name in ("alpha", "beta"):
            plan = records_for(name)["plan.json"]
            machines[name] = dict(plan=json.loads(plan), plan_sha256=sha256(plan).hexdigest())
        manifest = dict(version=1, environment="team", enrollment_sha256="c" * 64,
                        guest_memory_mib=2 * MEMORY_MIB, machines=machines)
        self.pin = sha256(canonical_json(manifest)).hexdigest()
        save(self.path, canonical_json(dict(ok=True, execution_allowed=False, plan_sha256=self.pin, plan=manifest)))
        self.alpha = self.member("alpha", index=0)

    def member(self, name="beta", *, index=1, signal=False, boot=None, late=False, refused=False, **admission):
        records = records_for(name, signal)
        receipt = json.loads(records["receipt.json"])
        start = json.loads(records["start.json"])
        start["console_lease"]["inode"] = receipt["console_lease"]["inode"] = 42 + index
        records["start.json"] = canonical_json(start)
        stages = receipt["stages"]
        owner = stages["owner"]["facts"]
        owner.update(pid=43 + index, process_inode=91 + index, pidfd_inode=200 + index)
        if boot:
            owner["boot_id"] = boot
        identity = channel(Barrier(2)).identity
        identity.update(group_sha256=self.pin)
        identity.update(admission)
        stages["admitted"]["facts"].update(identity)
        stages["retired"]["facts"]["services"] = dict(complete=True, attempts=[observation(BASE)])
        if refused:
            # Earlier controllers could record a clean EOF after a refused continue.
            del stages["resumed"], records["resumed.json"]
            stages["retired"]["facts"]["services"]["attempts"] = []
            records["console.raw"] = b""
            receipt.update(ok=False, result=None, outcome="provider-error",
                           console_bytes=0, console_sha256=sha256(b"").hexdigest())
        for stage, event in stages.items():
            if late and stage in ("admitted", "resumed", "retired"):
                event["time_ns"] += 2
            records[stage + ".json"] = canonical_json(event)
        records["receipt.json"] = canonical_json(receipt)
        directory = self.root / receipt["run_id"]
        directory.mkdir(mode=0o700)
        for filename, data in records.items():
            save(directory / filename, data)
        pair = directory, sha256(records["receipt.json"]).hexdigest()
        verify_run(*pair)
        return pair

    def test_shuffled_receipts_and_guest_failure(self):
        for failed in (False, True):
            with self.subTest(failed=failed):
                beta = self.member(signal=failed)
                report = verify_shared(self.path, self.pin, [beta, self.alpha])
                self.assertIs(report["ok"], True)
                self.assertIs(report["group_ok"], not failed)
                self.assertEqual(report["environment"], "team")
                self.assertEqual(report["session"], "b" * 32)
                self.assertEqual(report["plan_sha256"], self.pin)
                self.assertEqual(set(report["machines"]), {"alpha", "beta"})
                for name, pair in (("alpha", self.alpha), ("beta", beta)):
                    row = report["machines"][name]
                    self.assertEqual(row["run_id"], pair[0].name)
                    self.assertEqual(row["cleanup"], "retired")
                    success = name == "alpha" or not failed
                    self.assertIs(row["run_ok"], success)
                    self.assertEqual(row["outcome"], "completed" if success else "guest-signal")

    def test_legacy_eof_without_resume_is_incomplete_for_both_verifiers(self):
        beta = self.member(refused=True)
        self.assertFalse(verify_run(*beta)["service_complete"])
        report = verify_shared(self.path, self.pin, [self.alpha, beta])
        self.assertFalse(report["group_ok"])
        self.assertFalse(report["machines"]["beta"]["service_complete"])
        self.assertTrue(report["machines"]["alpha"]["service_complete"])

    def test_missing_duplicate_and_stale_pins(self):
        beta = self.member()
        for members in ([self.alpha], [self.alpha, self.alpha], [self.alpha, (beta[0], self.alpha[1])]):
            with self.subTest(members=members), self.assertRaises(ConfigurationError):
                verify_shared(self.path, self.pin, members)
        with self.assertRaises(ConfigurationError):
            verify_shared(self.path, "0" * 64, [self.alpha, beta])

    def test_retirement_and_installed_checkpoints_must_agree(self):
        beta = self.member()
        directory = beta[0]
        receipt = json.loads((directory / "receipt.json").read_bytes())
        record = {"run_id": directory.name, "observation": observation(BASE)}
        saved = directory / "service-1.json"
        save(saved, canonical_json(record))
        self.assertTrue(verify_shared(self.path, self.pin, [self.alpha, beta])["group_ok"])
        record["observation"]["request_sha256"] = "e" * 64
        save(saved, canonical_json(record))
        with self.assertRaises(ConfigurationError):
            verify_run(*beta)
        saved.unlink()
        start = {"attempt": 2, "started_ns": 10**10, "frame_bytes": 1, "frame_sha256": "a" * 64}
        save(directory / "tls-start-1.json", canonical_json({"run_id": receipt["run_id"], "tls_start": start}))
        with self.assertRaises(ConfigurationError):
            verify_shared(self.path, self.pin, [self.alpha, beta])

    def test_individually_valid_receipts_cannot_be_combined_across_groups(self):
        for change in (dict(session=uuid4().hex), dict(boot=str(uuid4())), dict(group_sha256="d" * 64),
                       dict(name="gamma"), dict(name="alpha"), dict(late=True)):
            with self.subTest(change=change):
                other = self.member(**change)
                with self.assertRaises(ConfigurationError):
                    verify_shared(self.path, self.pin, [self.alpha, other])
