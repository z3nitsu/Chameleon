# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest-only queue controls, evidence readback and response-layer separation."""

from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.application_console import parse_packet_trace, parse_shared_trace
from chameleon.application_guest import build_initramfs, plan_settings, scheduler_from_plan, with_world
from chameleon.application_packets import PacketScheduler, journal_policy, read_scheduler
from chameleon.application_run import _guest_outcome
from chameleon.application_vm import _argv
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.comparison_verification import ReportVerificationError, verify_comparison_report
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.html_report import _verified_html
from test_application_run import image
from test_application_services import BASE
from test_application_shared_trace import shared_bundle
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_netem_module import module


class PacketTests(unittest.TestCase):
    def test_non_packet_journals_also_require_matching_runtime_pins(self):
        pins = {"loader_sha256": "a" * 64, "libc_sha256": "b" * 64, "libm_sha256": "c" * 64}
        for settings in (plan_settings(None), plan_settings("ghost-internet"), plan_settings(None, BASE)):
            plan = dict(settings, schema_version=3, runtime=pins)
            self.assertIsNone(scheduler_from_plan(plan))
            for invalid in (dict(settings, schema_version=3), dict(plan, schema_version=2),
                            dict(plan, schema_version=3.0), dict(plan, runtime=dict(pins, libm_sha256="c"))):
                with self.subTest(invalid=invalid), self.assertRaises(ConfigurationError):
                    scheduler_from_plan(invalid)

    def test_packet_policy_changes_preserve_the_entire_runtime_identity(self):
        scheduler = PacketScheduler(None)
        settings = plan_settings(None, BASE, scheduler)
        libc = {"loader_sha256": "a" * 64, "libc_sha256": "b" * 64}
        math = {**libc, "libm_sha256": "c" * 64}
        for version, runtime in ((2, libc), (3, math)):
            plan = dict(settings, schema_version=version, runtime=runtime)
            changed = with_world(plan, None, replace(BASE, delay_ms=10), scheduler_from_plan(plan))
            self.assertEqual(changed["runtime"], runtime)
            self.assertEqual(changed["schema_version"], version)
            self.assertEqual(scheduler_from_plan(changed), scheduler)
            with self.assertRaises(ConfigurationError):
                scheduler_from_plan(dict(changed, runtime=math if version == 2 else libc))

    def test_mode_is_explicit_and_pinned_to_lo(self):
        scheduler = PacketScheduler(None)
        policy = replace(BASE, delay_ms=250, loss_percent=45, seed=4294967295)
        guest = replace(image(), service=policy, scheduler=scheduler)
        args = _argv(guest, "a" * 32, 4, 5, 6, 7, 8)
        plan = plan_settings(None, policy, scheduler)
        self.assertEqual(args[args.index("-append") + 1], plan["kernel_arguments"])
        self.assertTrue(plan["kernel_arguments"].endswith(" -- packets 250 45 4294967295 builtin"))
        self.assertEqual(args[-2:], ("-nic", "none"))
        self.assertEqual(guest.port, BASE)
        self.assertEqual(journal_policy(plan), BASE)
        self.assertEqual(journal_policy(plan_settings(None, policy)), policy)
        self.assertEqual(scheduler_from_plan(plan), scheduler)
        for tamper in ({"kernel_arguments": plan_settings(None, policy)["kernel_arguments"]},
                       {"scheduler": dict(plan["scheduler"], device="eth0")}, {"nics": 1},
                       {"service": dict(plan["service"], delay_ms=249)}):
            with self.assertRaises(ConfigurationError):
                scheduler_from_plan({**plan, **tamper})

    def test_module_identity_and_guest_permissions(self):
        data = module()
        scheduler = PacketScheduler(sha256(data).hexdigest())
        scheduler.verify(data)
        with self.assertRaises(ValueError):
            scheduler.verify(data + b"x")
        bad = b"arbitrary bytes"
        with self.assertRaises(ValueError):
            PacketScheduler(sha256(bad).hexdigest()).verify(bad)
        with self.assertRaises(ValueError):
            PacketScheduler(None).verify(data)
        for invalid in (None, {}, {"module": "relative", "module_sha256": "a" * 64},
                        {"module": None, "module_sha256": "a" * 64},
                        {"module": "/tmp/netem", "module_sha256": None}):
            with self.assertRaises(ConfigurationError):
                read_scheduler(invalid)
        self.assertEqual(read_scheduler({"module": None, "module_sha256": None}), (PacketScheduler(None), b""))
        program = synthetic_elf()
        entries = archive_entries(build_initramfs(program, program, resolver=True, certificate=b"public", module=data))
        self.assertEqual(entries["sch_netem.ko"][0][1] & 0o777, 0o400)
        self.assertEqual(entries["sch_netem.ko"][1], data)

    def test_console_requires_exact_control_readback_and_bounded_counters(self):
        raw = (b"CHAMELEON READY 5 packets\nCHAMELEON START 60 10\nCHAMELEON NETWORK shared\n"
               b"CHAMELEON NETEM lo 1: 128 5 50 77 42 9 2\nCHAMELEON EXIT 20 1000 2048 complete\n"
               b"CHAMELEON RESULT exit 0 -\nCHAMELEON END 5\n")
        policy = replace(BASE, delay_ms=5, loss_percent=50, seed=77)
        plan = canonical_json(plan_settings(None, policy, PacketScheduler(None)))
        self.assertEqual(parse_packet_trace(raw, policy).queue, (42, 9, 2))
        self.assertEqual(_guest_outcome(raw, plan)[1]["packet_queue"], {"sent": 42, "dropped": 9, "queued": 2})
        with self.assertRaises(ConfigurationError):
            parse_shared_trace(raw)
        for old, new in ((b"5 packets", b"4 shared"), (b"lo ", b"eth0 "), (b"1:", b"2:"),
                         (b"128", b"256"), (b"5 50", b"0 50"), (b"77", b"78"), (b"42", b"4294967296"),
                         (b"9 2", b"9 129"), (b"9 2", b"-1 2"), (b"NETEM", b"OTHER")):
            self.assertEqual(_guest_outcome(raw.replace(old, new), plan), ("invalid-console", None))

    def test_packet_loss_before_service_and_cross_layer_refusal(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        scheduler = PacketScheduler(None)
        route = {"host": "api.fixture.test", "target": "/version"}
        control = shared_bundle(root, BASE, scheduler=scheduler, route=route)
        lost = shared_bundle(root, replace(BASE, loss_percent=100), None, scheduler=scheduler, counters=(0, 1, 0))
        report = compare_bundles([control], [lost]).to_dict()
        row, = report["application_responses"]
        network = report["application_network"]
        self.assertEqual(network["layer"], "packet")
        first, last = network["runs"]
        self.assertEqual((first["written"], first["tls_starts"], first["packet_queue"]["sent"]), (1, 1, 12))
        self.assertEqual((last["requests"], last["dropped"], last["packet_queue"]["dropped"]), (0, 0, 1))
        saved = root / "report.json"
        saved.write_bytes(canonical_json(report))
        verify_comparison_report(saved, root)
        _, html = _verified_html(saved, root, None)
        self.assertIn(b"Application network", html)
        self.assertIn(b"0 sent, 1 dropped, 0 queued", html)
        last["packet_queue"]["dropped"] = 0
        saved.write_bytes(canonical_json(report))
        with self.assertRaises(ReportVerificationError):
            verify_comparison_report(saved, root)
        self.assertIsNone(row["observed_codes_differ"])
        self.assertEqual(row["candidate"], [])
        self.assertEqual(row["request"], {"method": "GET", "host": "api.fixture.test:443", "target": "/version"})
        with self.assertRaises(ValueError):
            shared_bundle(root, replace(BASE, loss_percent=100), scheduler=scheduler, counters=(0, 1, 0))
        with self.assertRaises(ComparisonError):
            compare_bundles([control], [shared_bundle(root, BASE)])
        with self.assertRaises(ComparisonError):
            compare_bundles([control], [shared_bundle(root, BASE, scheduler=PacketScheduler("a" * 64))])
