# SPDX-License-Identifier: GPL-3.0-or-later
"""Non-launching host readiness checks and CLI admission."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import unittest
from unittest.mock import patch

from chameleon import application_host as host
from chameleon.__main__ import main
from chameleon.application_capacity import MAX_GUESTS
from chameleon.config import ConfigurationError


_PIN = "ab" * 32
_PAIR = ("--qemu-version", "11.0.0", "--qemu-sha256", _PIN)
_CHECKS = ("native_abi", "operator", "guard", "kvm", "memory", "loopback", "capacity", "qemu")


class ApplicationHostTests(unittest.TestCase):
    def setUp(self):
        self.probes = {}
        for name in _CHECKS:
            attr = {"capacity": "capacity_report", "qemu": "_provider"}.get(name, "_" + name)
            self.probes[name] = self.enterContext(patch.object(host, attr, return_value=None))
        self.probes["native_abi"].return_value = True
        self.probes["capacity"].return_value = {"estimated_max_guests": MAX_GUESTS}

    def cli(self, *options):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            try:
                code = main(["application", "check-host", *options])
            except SystemExit as exc:
                self.assertEqual(exc.code, 2)
                code = exc.code
        self.assertNotIn("private-marker", out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def statuses(self, report, *, ok):
        self.assertIs(report["ok"], ok)
        self.assertIs(report["execution_allowed"], False)
        self.assertIs(report["guest_started"], False)
        self.assertNotIn("private-marker", json.dumps(report))
        self.assertEqual(set(report["checks"]), set(_CHECKS))
        return {key: value["status"] for key, value in report["checks"].items()}

    def test_cli_default_checks_host_only(self):
        code, out, err = self.cli()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(self.statuses(json.loads(out), ok=True),
                         dict.fromkeys(_CHECKS, "pass") | {"qemu": "not-exercised"})
        for name in _CHECKS[:-1]:
            self.probes[name].assert_called_once_with()
        self.probes["qemu"].assert_not_called()

    def test_cli_checks_selected_provider_and_capacity_boundary(self):
        for version in ((11, 0, 0), (10, 2, 1)):
            with self.subTest(version=version):
                code, out, err = self.cli("--guests", str(MAX_GUESTS), "--qemu-version",
                                          ".".join(map(str, version)), "--qemu-sha256", _PIN)
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(self.statuses(json.loads(out), ok=True), dict.fromkeys(_CHECKS, "pass"))
                self.probes["qemu"].assert_called_once_with(version, _PIN)
                self.probes["qemu"].reset_mock()

    def test_unsupported_abi_blocks_all_other_probes(self):
        self.probes["native_abi"].return_value = False
        report = host.check_host(qemu_version="11.0.0", qemu_sha256=_PIN)
        self.assertEqual(self.statuses(report, ok=False), dict.fromkeys(_CHECKS, "blocked") | {"native_abi": "fail"})
        for name in _CHECKS[1:]:
            self.probes[name].assert_not_called()

    def test_operator_refusal_blocks_remaining_probes_and_redacts_details(self):
        self.probes["operator"].side_effect = ConfigurationError("private-marker")
        code, out, err = self.cli(*_PAIR)
        self.assertNotEqual(code, 0)
        self.assertEqual(self.statuses(json.loads(out or err), ok=False),
                         dict.fromkeys(_CHECKS, "blocked") | {"native_abi": "pass", "operator": "fail"})
        for name in _CHECKS[2:]:
            self.probes[name].assert_not_called()

    def test_requested_probe_failure_never_reports_success(self):
        for name in _CHECKS[2:]:
            with self.subTest(name=name):
                self.probes[name].side_effect = ConfigurationError("private-marker")
                report = host.check_host(qemu_version="10.2.1", qemu_sha256=_PIN)
                statuses = self.statuses(report, ok=False)
                self.assertEqual(statuses[name], "fail")
                if name in ("kvm", "capacity"):
                    self.assertEqual(statuses["qemu"], "blocked")
                    self.probes["qemu"].assert_not_called()
                self.probes[name].side_effect = None
                self.probes["qemu"].reset_mock()

    def test_insufficient_capacity_blocks_provider(self):
        self.probes["capacity"].return_value = {"estimated_max_guests": 1}
        report = host.check_host(guests=2, qemu_version="11.0.0", qemu_sha256=_PIN)
        statuses = self.statuses(report, ok=False)
        self.assertEqual((statuses["capacity"], statuses["qemu"]), ("fail", "blocked"))
        self.probes["qemu"].assert_not_called()

    def test_invalid_cli_options_refused_before_probing(self):
        for options in (
            ("--guests", "0"), ("--guests", str(MAX_GUESTS + 1)), ("--guests", "private-marker"),
            ("--guests", "1", "--guests", "1"), _PAIR[:2], _PAIR[2:],
            (*_PAIR, *_PAIR[:2]), (*_PAIR, *_PAIR[2:]),
            ("--qemu-version", "private-marker", *_PAIR[2:]),
            ("--qemu-version", "11.0.1", *_PAIR[2:]),
            (*_PAIR[:3], "private-marker"), (*_PAIR[:3], _PIN.upper()), (*_PAIR[:3], _PIN[:-1]),
        ):
            with self.subTest(options=options):
                code, _, _ = self.cli(*options)
                self.assertNotEqual(code, 0)
                self.probes["native_abi"].assert_not_called()
                self.probes["qemu"].assert_not_called()
