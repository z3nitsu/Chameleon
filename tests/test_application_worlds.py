# SPDX-License-Identifier: GPL-3.0-or-later
"""Closed application policies, zero-NIC launch and bounded service testimony."""

from contextlib import redirect_stderr
from dataclasses import replace
from io import StringIO
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.application_console import parse_world_trace
from chameleon.application_guest import build_initramfs, plan_settings
from chameleon.application_run import _guest_outcome
from chameleon.application_vm import _argv
from chameleon.application_worlds import APPLICATION_WORLDS, application_world
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from test_application_run import image
from test_blackout_probe_build import archive_entries, synthetic_elf


def world_console(name="ghost-internet", *, exchanges=None, files=b""):
    disabled = name == "blackout"
    if exchanges is None:
        exchanges = {
            "blackout": b"",
            "ghost-internet": b"DNS 12 fixture.test 0\nHTTP 14 fixture.test / 200\n",
            "broken-internet": b"DNS 12 fixture.test 3\nHTTP 14 fixture.test / 503\n",
        }[name]
    return (
        b"CHAMELEON READY 3 " + name.encode() + b"\nCHAMELEON START 52 10\n" + files
        + b"CHAMELEON NETWORK " + (b"disabled\n" if disabled else b"enabled\n") + exchanges
        + b"CHAMELEON EXIT 20 1000 2048 complete\nCHAMELEON RESULT exit 0 -\nCHAMELEON END 3\n"
    )


class ApplicationWorldTests(unittest.TestCase):
    def test_argv_only_changes_supervisor_mode(self):
        base = _argv(image(), "a" * 32, 7, 8, 9, 10)
        index = base.index("-append") + 1
        for world in APPLICATION_WORLDS:
            args = _argv(replace(image(), world=world), "a" * 32, 7, 8, 9, 10)
            self.assertEqual(args, (*base[:index], base[index] + " -- " + world, *base[index + 1:]))
            self.assertEqual(args[-2:], ("-nic", "none"))
            settings = plan_settings(world)
            self.assertEqual(settings["kernel_arguments"], args[index])
            self.assertEqual(settings["world_sha256"], application_world(world).sha256)
            self.assertFalse(application_world(world).settings()["network"]["external_access"])
        for invalid in ("", "ghost-internet -net user", "custom", "slow-internet", True):
            with self.assertRaises(ConfigurationError):
                _argv(replace(image(), world=invalid), "a" * 32, 7, 8, 9, 10)

    def test_resolver_is_static_and_local(self):
        program = synthetic_elf()
        entries = archive_entries(build_initramfs(program, program, resolver=True))
        self.assertEqual(entries["etc/resolv.conf"][1], b"nameserver 127.0.0.1\noptions attempts:1 timeout:1\n")
        self.assertEqual(entries["etc/resolv.conf"][0][1] & 0o777, 0o444)

    def test_cli_rejects_ambiguous_or_unapproved_world(self):
        args = ["application", "run", "--profile", "file", "--store", "store", "--sha256", "a" * 64,
                "--plan-sha256", "b" * 64, "--authorize-guest"]
        with patch("chameleon.application_run.run_application") as run, redirect_stderr(StringIO()):
            with self.assertRaises(SystemExit):
                main(args + ["--world", "bridged"])
            self.assertNotEqual(main(args + ["--world", "blackout", "--world", "ghost-internet"]), 0)
            run.assert_not_called()

    def test_console_must_confirm_the_selected_world(self):
        for selected in APPLICATION_WORLDS:
            raw = world_console(selected)
            for expected in (*APPLICATION_WORLDS, None):
                result, _ = _guest_outcome(raw, canonical_json(plan_settings(expected)))
                self.assertEqual(result, "completed" if selected == expected else "invalid-console")
        trace = parse_world_trace(world_console(), "ghost-internet")
        self.assertEqual([(event.host, event.target, event.status) for event in trace.exchanges],
                         [("fixture.test", None, 0), ("fixture.test", "/", 200)])
        self.assertEqual(parse_world_trace(world_console("blackout"), "blackout").network, "disabled")

    def test_inconsistent_or_ambiguous_service_records_are_refused(self):
        for exchanges in (
            b"DNS 9 a 0\n", b"DNS 21 a 0\n", b"DNS 12 a 0\nDNS 11 b 0\n", b"DNS 012 a 0\n",
            b"DNS 12 a 3\n", b"DNS 12 a 0\n" * 9, b"DNS 12 a..b 0\n", b"DNS 12 a- 0\n",
            b"DNS 12 " + b"a" * 64 + b" 0\n", b"HTTP 12 a / 503\n", b"HTTP 12 a /a?x 200\n",
            b"HTTP 12 a /" + b"a" * 64 + b" 200\n", b"PARTIAL\nDNS 12 a 0\n", b"PARTIAL\nPARTIAL\n",
            b"CHAMELEON NETWORK enabled\n", b"DNS 12 a 0\r\n",
        ):
            with self.subTest(exchanges=exchanges), self.assertRaises(ConfigurationError):
                parse_world_trace(world_console(exchanges=exchanges), "ghost-internet")
        with self.assertRaises(ConfigurationError):
            parse_world_trace(world_console("blackout", exchanges=b"DNS 12 a 0\n"), "blackout")
        trace = parse_world_trace(world_console(exchanges=b"DNS 12 a 0\n" * 8 + b"PARTIAL\n"), "ghost-internet")
        self.assertEqual((len(trace.exchanges), trace.network), (8, "partial"))
