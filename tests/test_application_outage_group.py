# SPDX-License-Identifier: GPL-3.0-or-later
"""Versioned shared enrollment and offline roster checks without guest execution."""

from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import application_group as group, application_roster as roster
from chameleon.application_guest import plan_settings
from chameleon.campaign_progress import policies
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.shared_campaign import _variant
from chameleon.shared_campaign_records import campaign_plan
from test_application_run import image
from test_application_trace import journal


def _enrollment(version=3):
    machines = [dict(id=name, profile=f"/private/{name}", application_sha256="1" * 64,
                     broken=False, delay_ms=0, loss_percent=0, seed=1) for name in ("alpha", "beta")]
    cfg = dict(version=version, environment="team", certificate="/private/cert",
               certificate_sha256="a" * 64, machines=machines)
    if version == 2:
        cfg["netem"] = {"module": None, "module_sha256": None}
    if version == 3:
        machines[0]["http_outage"] = {"first": 2, "count": 1}
        machines[1]["http_outage"] = None
    return cfg


class OutageGroupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.store = self.root / "store"
        for name in ("store", "alpha", "beta"):
            (self.root / name).mkdir()
        self.enterContext(patch.object(group, "sys", SimpleNamespace(platform="linux")))
        self.enterContext(patch.object(group.os, "geteuid", return_value=1, create=True))
        self.enterContext(patch.object(group, "GuestReservations")).return_value.other_guests.return_value = 0
        self.enterContext(patch.object(group, "_check_capacity"))
        self.enterContext(patch.object(group, "_check_storage"))
        self.enterContext(patch.object(group, "prepare_guest", side_effect=self.guest))

    def guest(self, profile, store, pin, *, service, certificate, scheduler, module):
        settings = plan_settings(None, service, scheduler)
        manifest = journal(b"", run_id="a" * 32, application_sha256=pin, **settings)["plan.json"]
        return replace(image(self.root / service.machine), service=service, scheduler=scheduler, manifest=manifest)

    def preview(self, cfg):
        with patch.object(group, "_read", side_effect=[canonical_json(cfg), b"certificate"]):
            return group.shared_applications(self.root / "group.json", self.store)

    def test_review_binds_enrollment_and_member_schedules_to_independent_pins(self):
        cfg = _enrollment()
        preview = self.preview(cfg)
        plan, pin = preview["plan"], preview["plan_sha256"]
        self.assertEqual(plan["version"], 3)
        self.assertEqual(plan["enrollment_sha256"], sha256(canonical_json(cfg)).hexdigest())
        self.assertEqual(pin, sha256(canonical_json(plan)).hexdigest())
        alpha, beta = (plan["machines"][name]["plan"] for name in ("alpha", "beta"))
        self.assertEqual(alpha["service"]["http_outage"], {"first": 2, "count": 1})
        self.assertNotIn("http_outage", beta["service"])
        for member in (alpha, beta):
            self.assertNotIn("scheduler", member)
        path = self.root / "review.json"
        with patch.object(roster, "read_operator_file", return_value=canonical_json(preview)):
            self.assertEqual(roster._reviewed_plan(path, pin), plan)
            with self.assertRaises(ConfigurationError):
                roster._reviewed_plan(path, "0" * 64)

        cfg["machines"][0]["http_outage"]["first"] = 3
        changed = self.preview(cfg)
        self.assertNotEqual(changed["plan_sha256"], pin)
        self.assertEqual(changed["plan"]["machines"]["beta"], plan["machines"]["beta"])
        plan["machines"]["alpha"]["plan"] = changed["plan"]["machines"]["alpha"]["plan"]
        with self.assertRaises(ValueError):
            roster.validate_group_plan(plan)
        plan["machines"]["alpha"] = changed["plan"]["machines"]["alpha"]
        with patch.object(roster, "read_operator_file", return_value=canonical_json(preview)):
            with self.assertRaises(ConfigurationError):
                roster._reviewed_plan(path, pin)

    def test_campaign_preserves_the_control_and_requires_explicit_groups(self):
        baseline = self.preview(_enrollment(1))["plan"]
        changed = self.preview(_enrollment())["plan"]
        plan = campaign_plan([baseline, changed], 3)
        control, candidate = policies(plan["groups"], shared=True)
        self.assertEqual(control["machines"][1], candidate["machines"][1])
        self.assertEqual(candidate["machines"][0]["http_outage"], {"first": 2, "count": 1})
        self.assertNotIn("http_outage", control["machines"][0])
        with self.assertRaises(ConfigurationError):
            _variant(changed, _enrollment(1))
        with self.assertRaises(ConfigurationError):
            campaign_plan([changed, changed], 3)

    def test_outage_may_target_the_last_member_or_both_members(self):
        cfg = _enrollment()
        cfg["machines"][1]["http_outage"] = {"first": 3, "count": 2}
        for first in (None, {"first": 2, "count": 1}):
            cfg["machines"][0]["http_outage"] = first
            plan = roster.validate_group_plan(self.preview(cfg)["plan"])
            for machine in cfg["machines"]:
                service = plan["machines"][machine["id"]]["plan"]["service"]
                self.assertEqual(service.get("http_outage"), machine["http_outage"])

    def test_enrollment_requires_explicit_choices_and_an_active_outage_without_netem(self):
        for index in (0, 1):
            cfg = _enrollment()
            del cfg["machines"][index]["http_outage"]
            with self.subTest(missing=index), self.assertRaises(ConfigurationError):
                self.preview(cfg)
        cfg = _enrollment()
        cfg["machines"][0]["http_outage"] = None
        with self.assertRaises(ConfigurationError):
            self.preview(cfg)
        with self.assertRaises(ConfigurationError):
            self.preview(dict(_enrollment(), netem=_enrollment(2)["netem"]))
        for index in (0, 1):
            for field, value in (("broken", True), ("delay_ms", 1), ("loss_percent", 1), ("seed", 2)):
                cfg = _enrollment()
                cfg["machines"][index][field] = value
                with self.subTest(index=index, field=field), self.assertRaises(ConfigurationError):
                    self.preview(cfg)

    def test_legacy_versions_reject_outage_fields_and_rosters_refuse_relabeling(self):
        outage = self.preview(_enrollment())["plan"]
        for version in (1, 2):
            legacy = self.preview(_enrollment(version))["plan"]
            self.assertEqual(roster.validate_group_plan(legacy), legacy)
            for schedule in (None, {"first": 2, "count": 1}):
                cfg = _enrollment(version)
                cfg["machines"][0]["http_outage"] = schedule
                with self.subTest(version=version, schedule=schedule), self.assertRaises(ConfigurationError):
                    self.preview(cfg)
            for plan in (dict(outage, version=version), dict(legacy, version=3)):
                with self.subTest(version=version, relabeled=plan["version"]), self.assertRaises(ValueError):
                    roster.validate_group_plan(plan)

    def test_roster_rejects_otherwise_valid_incompatible_control_machine(self):
        plan = self.preview(_enrollment())["plan"]
        for version, changes in ((1, {"broken": True}), (1, {"delay_ms": 1}), (1, {"loss_percent": 1}), (2, {})):
            cfg = _enrollment(version)
            cfg["machines"][1].update(changes)
            control = self.preview(cfg)["plan"]["machines"]["beta"]
            machines = dict(plan["machines"], beta=control)
            with self.subTest(version=version, changes=changes), self.assertRaises(ValueError):
                roster.validate_group_plan(dict(plan, machines=machines))
