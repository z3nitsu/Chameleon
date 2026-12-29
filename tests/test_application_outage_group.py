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
from chameleon.campaign_schedule import validate_schedule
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
    if version == 4:
        for machine in machines:
            del machine["broken"]
            machine.update(dns_response="address", http_status=200, https_status=200)
    return cfg


def _schedule(version=2):
    groups = []
    for changed in (False, True):
        machines = _enrollment(4 if version == 2 else 1)["machines"]
        for machine in machines:
            del machine["profile"], machine["application_sha256"]
        if changed:
            if version == 2:
                machines[0]["dns_response"] = "nxdomain"
            else:
                machines[0]["broken"] = True
        groups.append({"machines": machines})
    return dict(version=version, kind="shared", groups=groups, repeat=3)


class SharedGroupTests(unittest.TestCase):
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

    def test_explicit_dns_change_preserves_web_responses_and_control(self):
        cfg = _enrollment(4)
        base = self.preview(cfg)["plan"]
        cfg["machines"][0]["dns_response"] = "nxdomain"
        changed = self.preview(cfg)["plan"]
        self.assertEqual(changed["version"], 4)
        self.assertEqual(roster.validate_group_plan(changed), changed)
        self.assertEqual(base["machines"]["beta"], changed["machines"]["beta"])
        self.assertNotEqual(base["machines"]["alpha"]["plan_sha256"], changed["machines"]["alpha"]["plan_sha256"])
        campaign = campaign_plan([base, changed], 3)
        for plan, progress in zip(campaign["groups"], policies(campaign["groups"], shared=True), strict=True):
            self.assertEqual([entry["machine"] for entry in progress["machines"]], ["alpha", "beta"])
            for entry in progress["machines"]:
                name = entry["machine"]
                guest = plan["machines"][name]["plan"]
                dns = "nxdomain" if plan == changed and name == "alpha" else "address"
                expected = dict(dns_response=dns, http_status=200, https_status=200, delay_ms=0, loss_percent=0, seed=1)
                self.assertEqual(entry, dict(expected, machine=name, world="custom"))
                self.assertEqual(guest["world"], "custom")
                self.assertNotIn("scheduler", guest)
                self.assertEqual(guest["service"], dict(expected, machine=name, environment="team",
                                                        certificate_sha256="a" * 64))

    def test_explicit_roster_and_campaign_reject_legacy_members_and_relabeling(self):
        base = self.preview(_enrollment(4))["plan"]
        with self.assertRaises(ConfigurationError):
            campaign_plan([base, base], 3)
        for version in (1, 2, 3):
            legacy = self.preview(_enrollment(version))["plan"]
            mixed = dict(base["machines"], beta=legacy["machines"]["beta"])
            for plan in (dict(base, version=version), dict(legacy, version=4), dict(base, machines=mixed)):
                with self.subTest(version=version, label=plan["version"]), self.assertRaises(ValueError):
                    roster.validate_group_plan(plan)
            for groups in ([base, legacy], [legacy, base]):
                with self.subTest(version=version, first=groups[0]["version"]), self.assertRaises(ConfigurationError):
                    campaign_plan(groups, 3)

    def test_explicit_enrollment_and_schedule_require_complete_strict_responses(self):
        for index in (0, 1):
            for field, value in (("dns_response", "timeout"), ("http_status", "200"), ("https_status", 404),
                                 ("dns_response", None), ("http_status", None), ("https_status", None),
                                 ("broken", False), ("http_outage", None), ("delay_ms", 251)):
                cfg, schedule = _enrollment(4), _schedule()
                for machine in (cfg["machines"][index], schedule["groups"][1]["machines"][index]):
                    if value is None and field != "http_outage":
                        del machine[field]
                    else:
                        machine[field] = value
                with self.subTest(index=index, field=field, value=value):
                    with self.assertRaises(ConfigurationError):
                        self.preview(cfg)
                    with self.assertRaises(ConfigurationError):
                        validate_schedule(schedule)
        with self.assertRaises(ConfigurationError):
            self.preview(dict(_enrollment(4), netem=_enrollment(2)["netem"]))

    def test_explicit_schedule_binds_only_response_and_shaping_changes(self):
        base = self.preview(_enrollment(4))["plan"]
        original = canonical_json(base)
        schedule = _schedule()
        schedule["groups"][1]["machines"].reverse()
        review = validate_schedule(schedule)
        self.assertEqual(review["schedule"], _schedule())
        self.assertEqual((review["session_count"], review["guest_count"]), (6, 12))
        self.assertFalse(review["execution_allowed"])
        variants = [_variant(base, item) for item in review["schedule"]["groups"]]
        self.assertEqual(campaign_plan(variants, 3)["repeat"], 3)
        self.assertEqual(variants[0], base)
        self.assertEqual(variants[1]["machines"]["beta"], base["machines"]["beta"])
        self.assertEqual(variants[1]["machines"]["alpha"]["plan"]["service"]["dns_response"], "nxdomain")
        schedule = _schedule()
        schedule["groups"][1]["machines"][0].update(http_status=503, delay_ms=10, loss_percent=5, seed=2)
        schedule["groups"][1]["machines"][1]["https_status"] = 503
        group = validate_schedule(schedule)["schedule"]["groups"][1]
        changed = roster.validate_group_plan(_variant(base, group))
        self.assertEqual(changed["enrollment_sha256"], base["enrollment_sha256"])
        for entry in group["machines"]:
            name = entry["id"]
            guest = base["machines"][name]["plan"]
            candidate = changed["machines"][name]["plan"]
            service = dict(guest["service"], **{k: v for k, v in entry.items() if k != "id"})
            self.assertNotEqual(guest["world_sha256"], candidate["world_sha256"])
            self.assertEqual(candidate, dict(guest, service=service, world_sha256=candidate["world_sha256"]))
        self.assertEqual(canonical_json(base), original)

    def test_schedule_rejects_version_mismatches_and_duplicate_policies(self):
        for version in (1, 2):
            with self.subTest(version=version), self.assertRaises(ConfigurationError):
                validate_schedule(dict(_schedule(version), version=3 - version))
            group = validate_schedule(_schedule(version))["schedule"]["groups"][1]
            for enrollment in ((4,) if version == 1 else (1, 2, 3)):
                base = self.preview(_enrollment(enrollment))["plan"]
                with self.subTest(version=version, enrollment=enrollment), self.assertRaises(ConfigurationError):
                    _variant(base, group)
        schedule = _schedule()
        schedule["groups"][1]["machines"] = list(reversed(schedule["groups"][0]["machines"]))
        with self.assertRaises(ConfigurationError):
            validate_schedule(schedule)
        with self.assertRaises(ConfigurationError):
            validate_schedule(dict(version=2, kind="standalone", repeat=3, worlds=["blackout", "ghost-internet"]))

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
