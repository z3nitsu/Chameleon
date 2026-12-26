# SPDX-License-Identifier: GPL-3.0-or-later
"""Active campaign metadata inspection with synthetic protected journals."""

from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.application_campaign import reviewed_plan
from chameleon.application_guest import MEMORY_MIB, plan_settings
from chameleon.application_integrity import protected
from chameleon.application_recovery import STAGES, _read, lock_root
from chameleon.campaign_journals import inspect_journals
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.shared_campaign_records import campaign_plan
from test_application_roster import save
from test_application_run import stage_facts
from test_application_services import BASE
from test_application_trace import journal


def _guest(world=None, service=None):
    return json.loads(journal(b"", run_id="a" * 32, **plan_settings(world, service))["plan.json"])


def _pin(plan):
    return sha256(canonical_json(plan)).hexdigest()


def _group(delay):
    machines = {}
    for name in ("alpha", "beta"):
        guest = _guest(service=replace(BASE, machine=name, delay_ms=delay if name == "beta" else 0))
        machines[name] = {"plan": guest, "plan_sha256": _pin(guest)}
    return dict(version=1, environment=BASE.environment, enrollment_sha256="f" * 64,
                guest_memory_mib=2 * MEMORY_MIB, machines=machines)


def _change(path, *, seal=True, **changes):
    record = json.loads(path.read_bytes())
    del record["integrity"]
    record.update(changes)
    save(path, canonical_json(protected(record) if seal else record))


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "Private unprivileged Linux journals")
class CampaignJournalTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.roots = {name: self.root / name for name in ("beta", "alpha")}
        self.output, self.evidence = self.root / "output", self.root / "evidence"
        for path in (self.output, self.evidence, *self.roots.values()):
            path.mkdir(mode=0o700)
        self.plan = campaign_plan([_group(0), _group(10)], 2)

    def inspect(self, roots=None):
        with ExitStack() as stack:
            destinations = [lock_root(stack, p)[0] for p in (self.output, self.evidence)]
            return inspect_journals(stack, self.roots if roots is None else roots, self.plan, destinations)

    def install(self, machine, *, group=2, session="c" * 32, count=0):
        path = self.roots[machine] / "active"
        path.mkdir(mode=0o700)
        run_id = machine[0] * 32
        facts = stage_facts()
        if machine == "beta":
            facts["owner"].update(pid=44, process_inode=92, pidfd_inode=201)
        save(path / "console.raw", b"private console")
        info = (path / "console.raw").stat()
        start = dict(run_id=run_id, time_ns=1, console_lease=dict(device=info.st_dev, inode=info.st_ino))
        if "groups" in self.plan:
            shared = self.plan["groups"][group - 1]
            guest = shared["machines"][machine]["plan"]
            binding = dict(session=session, group_sha256=_pin(shared))
            start["service_session"] = dict(version=1, **binding)
            facts["admitted"].update(service_channels=1, **binding)
        else:
            guest = self.plan["guests"][group - 1]
        save(path / "plan.json", canonical_json(guest))
        save(path / "start.json", canonical_json(protected(dict(start, plan_sha256=_pin(guest)))))
        for i, stage in enumerate(STAGES[:count], 2):
            event = dict(run_id=run_id, time_ns=i, stage=stage, facts=facts[stage])
            save(path / (stage + ".json"), canonical_json(protected(event)))
        return path

    def test_partial_roster_constant_policy_uses_group_pin_and_reads_only_metadata(self):
        path = self.install("alpha", count=4)
        save(path / "service-1.json", b"private service data")
        (self.roots["beta"] / ("e" * 32)).symlink_to(path)
        before = {p.name: p.read_bytes() for p in path.iterdir()}
        with (patch("chameleon.campaign_journals._read", wraps=_read) as read,
              patch("os.fsync", side_effect=AssertionError),
              patch("chameleon.application_recovery.prove_qemu_guard_absent", side_effect=AssertionError)):
            self.assertEqual(self.inspect(), [
                dict(machine="alpha", active=True, group=2, run_id="a" * 32, session="c" * 32, stage="resumed"),
                dict(machine="beta", active=False),
            ])
        self.assertEqual([call.args[-1] for call in read.call_args_list],
                         ["start.json", "plan.json", "dispatch.json", "owner.json", "admitted.json", "resumed.json"])
        self.assertEqual({p.name: p.read_bytes() for p in path.iterdir()}, before)

    def test_standalone_start_and_wrong_plan(self):
        self.roots = {"application": self.roots["alpha"]}
        self.plan = reviewed_plan(dict(worlds=["ghost-internet", "blackout"], repeat=2,
                                       guests=[_guest("ghost-internet")]))
        path = self.install("application")
        self.assertEqual(self.inspect(), [
            dict(machine="application", active=True, group=2, run_id="a" * 32, session=None, stage="start"),
        ])
        other = _guest("broken-internet")
        save(path / "plan.json", canonical_json(other))
        _change(path / "start.json", plan_sha256=_pin(other))
        with self.assertRaises(ConfigurationError):
            self.inspect()

    def test_shared_earliest_stages_still_bind_one_group_and_session(self):
        self.install("alpha", count=1)
        path = self.install("beta")
        self.assertEqual([r["stage"] for r in self.inspect()], ["dispatch", "start"])
        start = path / "start.json"
        binding = json.loads(start.read_bytes())["service_session"]
        for changes in (dict(run_id="a" * 32), dict(run_id="../bad"), dict(time_ns=True),
                        dict(service_session=binding | {"session": "f" * 32}),
                        dict(service_session=binding | {"version": True}),
                        dict(service_session=binding | {"group_sha256": "f" * 64})):
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                _change(start, **(dict(run_id="b" * 32, time_ns=1, service_session=binding) | changes))
                self.inspect()

    def test_mixed_groups_and_swapped_machine_paths(self):
        self.install("alpha", group=1)
        self.install("beta")
        with self.assertRaises(ConfigurationError):
            self.inspect()
        with self.assertRaises(ConfigurationError):
            self.inspect(dict(alpha=self.roots["beta"], beta=self.roots["alpha"]))

    def test_admission_must_match_start_and_recorded_barrier(self):
        self.install("alpha", count=4)
        path = self.install("beta", count=3)
        self.assertEqual([r["stage"] for r in self.inspect()], ["resumed", "admitted"])
        admitted = path / "admitted.json"
        facts = json.loads(admitted.read_bytes())["facts"]
        for changes in (dict(time_ns=6), dict(facts=facts | {"session": "e" * 32}),
                        dict(facts=facts | {"group_sha256": "0" * 64}), dict(seal=False)):
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                _change(admitted, **(dict(time_ns=4, facts=facts) | changes))
                self.inspect()

    def test_start_and_stages_require_protection_and_a_valid_prefix(self):
        path = self.install("alpha", count=2)
        (path / "dispatch.json").unlink()
        with self.assertRaises(ConfigurationError):
            self.inspect()
        (path / "owner.json").unlink()
        _change(path / "start.json", seal=False)
        with self.assertRaises(ConfigurationError):
            self.inspect()

    def test_roster_locks_overlap_and_unsafe_locations(self):
        alpha, beta = self.roots["alpha"], self.roots["beta"]
        for roots in ({}, {"alpha": alpha}, self.roots | {"extra": beta}):
            with self.assertRaises(ConfigurationError):
                self.inspect(roots)
        with ExitStack() as stack:
            lock_root(stack, beta)
            with self.assertRaises(BlockingIOError):
                self.inspect()
        for parent in (self.output, self.evidence, alpha):
            child = parent / "nested"
            child.mkdir(mode=0o700)
            with self.assertRaises(ConfigurationError):
                self.inspect(dict(alpha=alpha, beta=child))
        (alpha / "active").symlink_to(beta)
        with self.assertRaises(ConfigurationError):
            self.inspect()

    def test_unsafe_or_replaced_metadata(self):
        path = self.install("alpha")
        manifest = path / "plan.json"
        manifest.chmod(0o644)
        with self.assertRaises(ConfigurationError):
            self.inspect()
        manifest.chmod(0o600)
        (path / "console.raw").rename(self.root / "original")
        save(path / "console.raw", b"private console")
        with self.assertRaises(ConfigurationError):
            self.inspect()
