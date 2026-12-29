# SPDX-License-Identifier: GPL-3.0-or-later
"""Schedule review and policy derivation without live guests."""

from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from chameleon.__main__ import _campaign, parse_arguments
from chameleon.application_guest import MEMORY_MIB, plan_settings
from chameleon.application_packets import PacketScheduler
from chameleon.application_services import ServicePolicy
from chameleon.application_trace import shared_template
from chameleon.campaign_schedule import read_schedule, validate_schedule
from chameleon.config import ConfigurationError, MAX_CONFIG_BYTES
from chameleon.evidence_manifest import canonical_json
from chameleon.shared_campaign import plan_shared_campaign, run_shared_campaign, verify_shared_campaign
from test_application_trace import journal


def standalone():
    return dict(version=1, kind="standalone", worlds=["blackout", "ghost-internet"], repeat=3)


def shared():
    return dict(version=1, kind="shared", repeat=2, groups=[
        {"machines": [dict(id=name, delay_ms=delay if name == "alpha" else 0,
                           loss_percent=0, seed=1, broken=False) for name in ("beta", "alpha")]}
        for delay in (0, 25)
    ])


class ScheduleTests(unittest.TestCase):
    def test_example_changes_one_service_or_shaping_condition_and_keeps_a_control(self):
        path = Path(__file__).resolve().parents[1] / "examples" / "campaigns" / "service-responses.v2.json"
        review = validate_schedule(json.loads(path.read_bytes()))
        self.assertEqual((review["session_count"], review["guest_count"]), (18, 36))
        self.assertIs(review["execution_allowed"], False)
        groups = review["schedule"]["groups"]
        alpha = dict(id="alpha", dns_response="address", http_status=200, https_status=200,
                     delay_ms=0, loss_percent=0, seed=1)
        changes = [{}, {"dns_response": "nxdomain"}, {"http_status": 503}, {"https_status": 503},
                   {"delay_ms": 25}, {"loss_percent": 20, "seed": 4}]
        for group, change in zip(groups, changes, strict=True):
            self.assertEqual(group["machines"], [alpha | change, dict(alpha, id="beta")])
            policy = ServicePolicy.from_machine("study", "a" * 64, group["machines"][0], 4)
            self.assertIs(policy.drops(1), "loss_percent" in change)

    def test_standalone_schedule_cli_choices(self):
        args = ["--profile", "guest", "--sha256", "a" * 64, "--store", "store", "--schedule", "schedule"]
        with patch("chameleon.campaign_schedule.read_operator_file", return_value=canonical_json(standalone())), \
                patch("chameleon.application_campaign.plan_campaign") as preview, \
                patch("chameleon.application_campaign.run_campaign") as launch:
            _campaign(parse_arguments(["campaign", "plan", *args]))
            _campaign(parse_arguments(["campaign", "run", *args, "--output", "out", "--evidence", "evidence",
                                       "--plan-sha256", "1" * 64, "--authorize-guests"]))
            for operation in (preview, launch):
                self.assertEqual(operation.call_args.kwargs["worlds"], tuple(standalone()["worlds"]))
                self.assertEqual(operation.call_args.kwargs["repeat"], 3)
            self.assertIs(launch.call_args.kwargs["authorized"], True)
        for extra in (["--repeat", "3"], ["--worlds", "blackout,ghost-internet"]):
            with self.assertRaises(SystemExit), patch("sys.stderr"):
                parse_arguments(["campaign", "plan", *args, *extra])

    def test_review_counts_and_normalization(self):
        for schedule, sessions, guests in ((standalone(), 6, 6), (shared(), 4, 8)):
            result = validate_schedule(schedule)
            self.assertEqual(result["session_count"], sessions)
            self.assertEqual(result["guest_count"], guests)
            self.assertIs(result["execution_allowed"], False)
            self.assertEqual(result["schedule_sha256"], sha256(canonical_json(result["schedule"])).hexdigest())
        self.assertEqual(result["schedule"]["groups"][0]["machines"][0]["id"], "alpha")
        self.assertEqual(schedule["groups"][0]["machines"][0]["id"], "beta")
        schedule["groups"][0]["machines"].reverse()
        self.assertEqual(validate_schedule(schedule), result)
        schedule["groups"].reverse()
        self.assertNotEqual(validate_schedule(schedule)["schedule_sha256"], result["schedule_sha256"])

    def test_closed_schedule(self):
        for value in (None, [], {}, standalone() | {"version": True}, standalone() | {"kind": "shared"},
                      standalone() | {"repeat": 2.0}, standalone() | {"worlds": ["blackout"] * 2},
                      standalone() | {"worlds": ["blackout", "slow-internet"]}, shared() | {"repeat": 9},
                      shared() | {"profile": "/tmp"}, shared() | {"groups": []}, shared() | {"groups": [{}] * 2},
                      shared() | {"groups": shared()["groups"] * 5}):
            with self.subTest(value=value), self.assertRaises(ConfigurationError):
                validate_schedule(value)

    def test_shared_roster_and_policy(self):
        for change in ({"id": "alpha"}, {"id": "gamma"}, {"id": "../alpha"}, {"loss_percent": 101},
                       {"delay_ms": True}, {"delay_ms": 251}, {"seed": 2}, {"seed": 0},
                       {"seed": 2**32, "loss_percent": 1}, {"broken": 1}, {"profile": "/tmp"}):
            schedule = shared()
            schedule["groups"][1]["machines"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ConfigurationError):
                validate_schedule(schedule)
        baseline = shared()["groups"][0]["machines"]
        for group in ({"machines": baseline[::-1]}, {"machines": []}, {"machines": baseline * 9},
                      {"machines": baseline, "certificate": "/tmp"}):
            schedule = shared()
            schedule["groups"][1] = group
            with self.assertRaises(ConfigurationError):
                validate_schedule(schedule)

    @patch("chameleon.campaign_schedule.read_operator_file")
    def test_private_schedule_reader(self, read):
        path = Path("choices.json")
        read.return_value = canonical_json(shared())
        self.assertEqual(read_schedule(path, "shared"), validate_schedule(shared())["schedule"])
        read.assert_called_once_with(path, limit=MAX_CONFIG_BYTES, label="campaign schedule", private=True)
        with self.assertRaises(ConfigurationError):
            read_schedule(path, "standalone")
        read.return_value = b'{"version":1,' + canonical_json(shared())[1:]
        with self.assertRaises(ConfigurationError):
            read_schedule(path, "shared")

    @patch("chameleon.shared_campaign._prepare")
    def test_requires_one_enrollment_and_consistent_review(self, prepare):
        base = Path("enrollment")
        for groups, repeat, schedule in (((), 2, shared()), ((base, base), 2, shared()),
                                         ((base,), 3, shared()), ((base,), 2.0, shared()),
                                         ((base,), 3, standalone())):
            with self.assertRaises(ConfigurationError):
                plan_shared_campaign(groups, Path("store"), repeat=repeat, schedule=schedule)
        prepare.assert_not_called()

    def packet_enrollment(self):
        members = {}
        for name in ("alpha", "beta"):
            service = ServicePolicy("team", name, "a" * 64, 50, 0, 1, True)
            settings = plan_settings(None, service, PacketScheduler(None))
            raw = journal(b"", run_id="a" * 32, **settings)["plan.json"]
            members[name] = {"plan": json.loads(raw), "plan_sha256": sha256(raw).hexdigest()}
        return dict(version=2, environment="team", machines=members, enrollment_sha256="b" * 64,
                    guest_memory_mib=2 * MEMORY_MIB)

    @patch("chameleon.shared_campaign._prepare")
    def test_snapshot_binds_enrollment_and_derived_packet_policies(self, prepare):
        base = self.packet_enrollment()
        prepare.return_value = base, {}, b"certificate"
        args = (Path("group"),), Path("store")
        review = plan_shared_campaign(*args, repeat=2, schedule=shared())
        prepare.assert_called_once()
        for delay, group in zip((0, 25), review["plan"]["groups"], strict=True):
            self.assertEqual(group["enrollment_sha256"], "b" * 64)
            plan = group["machines"]["alpha"]["plan"]
            self.assertEqual(shared_template(plan), shared_template(base["machines"]["alpha"]["plan"]))
            self.assertTrue(plan["kernel_arguments"].endswith(f"packets {delay} 0 1 builtin"))
            self.assertIs(plan["service"]["broken"], False)
        base["enrollment_sha256"] = "c" * 64
        changed = plan_shared_campaign(*args, repeat=2, schedule=shared())
        self.assertNotEqual(changed["plan_sha256"], review["plan_sha256"])
        wrong = shared()
        for group in wrong["groups"]:
            group["machines"][0]["id"] = "gamma"
        with self.assertRaises(ConfigurationError):
            plan_shared_campaign(*args, repeat=2, schedule=wrong)

    def test_cli_plan_and_run_recheck_schedule_pin(self):
        self.enterContext(patch("chameleon.shared_campaign._operator"))
        self.enterContext(patch("chameleon.shared_campaign.private_path", side_effect=lambda path, label: path))
        self.enterContext(patch("chameleon.shared_campaign._prepare",
                                return_value=(self.packet_enrollment(), {}, b"certificate")))
        execute = self.enterContext(patch("chameleon.shared_campaign._execute", return_value={"ok": True}))
        reader = self.enterContext(patch("chameleon.campaign_schedule.read_operator_file",
                                         return_value=canonical_json(shared())))
        args = ["--store", "objects", "--group", "template", "--schedule", "choices"]
        review = _campaign(parse_arguments(["campaign", "plan-shared", *args]))
        run = parse_arguments(["campaign", "run-shared", *args, "--authorize-guests", "--private-key", "key",
                               "--evidence", "evidence", "--output", "reports", "--plan-sha256", review["plan_sha256"]])
        changed = shared()
        changed["groups"].reverse()
        reader.return_value = canonical_json(changed)
        with self.assertRaises(ConfigurationError):
            _campaign(run)
        execute.assert_not_called()
        reader.return_value = canonical_json(shared())
        self.assertTrue(_campaign(run)["ok"])
        execute.assert_called_once()
        self.assertEqual(execute.call_args.args[0], review["plan"])

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "Unprivileged Linux guest journals")
    def test_scripted_campaign_requires_fresh_pin_and_consent(self):
        from test_shared_campaign import SharedCampaignTests

        fixture = SharedCampaignTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        groups = fixture.groups[:1]
        review = plan_shared_campaign(groups, fixture.store, repeat=2, schedule=shared())
        options = dict(repeat=2, authorized=True, key=fixture.key, output=fixture.output, evidence=fixture.evidence,
                       plan_sha256=review["plan_sha256"], schedule=shared())
        changed = shared()
        changed["groups"][1]["machines"][1]["delay_ms"] += 1
        for override in ({"authorized": False}, {"schedule": changed}, {"plan_sha256": "0" * 64}):
            with self.assertRaises(ConfigurationError):
                run_shared_campaign(groups, fixture.store, **(options | override))
        fixture.dispatch.assert_not_called()
        result = run_shared_campaign(groups, fixture.store, **options)
        self.assertTrue(result["ok"])
        self.assertEqual(fixture.dispatch.call_count, 4)
        self.assertTrue(verify_shared_campaign(fixture.output, fixture.evidence, result["campaign_sha256"])["ok"])
