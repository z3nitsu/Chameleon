# SPDX-License-Identifier: GPL-3.0-or-later
"""Non-launching host readiness checks and CLI admission."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon import application_host as host
from chameleon import qemu_exec_guard
from chameleon.__main__ import main
from chameleon.application_capacity import MAX_GUESTS
from chameleon.config import ConfigurationError


_PIN = "ab" * 32
_PAIR = ("--qemu-version", "11.0.0", "--qemu-sha256", _PIN)
_CHECKS = ("native_abi", "operator", "guard", "kvm", "memory", "loopback", "capacity", "qemu")


class GuardReadinessTests(unittest.TestCase):
    def setUp(self):
        execve = Mock()
        operator = SimpleNamespace(
            execve=execve, supports_fd={execve}, geteuid=lambda: 1001,
            getresuid=lambda: (1001,) * 3, getresgid=lambda: (1002,) * 3,
        )
        self.limits = {"cpu": (1, 30), "file": (0, host.SERIAL_LIMIT)}
        self.resource = SimpleNamespace(RLIMIT_CPU="cpu", RLIMIT_FSIZE="file", RLIM_INFINITY=-1,
                                        getrlimit=self.limits.__getitem__, setrlimit=Mock())
        self.enterContext(patch.dict(sys.modules, {"resource": self.resource}))
        self.enterContext(patch.object(host, "os", operator))
        self.enterContext(patch.object(qemu_exec_guard, "os", operator))
        self.enterContext(patch.object(qemu_exec_guard, "_native_abi", return_value=True))
        self.enterContext(patch.object(host, "pin_network_namespace"))
        self.enterContext(patch.object(host, "require_current_qemu_guard_identity"))
        self.run = self.enterContext(patch.object(host.subprocess, "run"))

    def test_hard_limits_at_minimum_or_unlimited_do_not_change_caller(self):
        for limit in (30, -1):
            self.limits["cpu"] = (1, limit)
            host._guard()
        self.resource.setrlimit.assert_not_called()
        self.assertEqual(self.run.call_count, 2)
        argv, = self.run.call_args.args
        self.assertEqual(argv[:5], ("/proc/self/exe", "-I", "-S", "-B", "-c"))
        options = self.run.call_args.kwargs
        self.assertEqual((options["executable"], options["cwd"], options["env"]), ("/proc/self/exe", "/", {}))
        self.assertTrue(options["close_fds"] and options["check"])
        self.assertGreater(options["timeout"], 0)
        for stream in ("stdin", "stdout", "stderr"):
            self.assertEqual(options[stream], subprocess.DEVNULL)

    def test_low_hard_limits_block_the_library_probe(self):
        for name, minimum in (("cpu", 30), ("file", host.SERIAL_LIMIT)):
            with self.subTest(name=name), patch.dict(self.limits, {name: (0, minimum - 1)}):
                with self.assertRaises(ValueError):
                    host._guard()
        self.run.assert_not_called()
        self.resource.setrlimit.assert_not_called()

    def test_library_probe_requires_guard_symbols_and_syscalls_without_installing_a_filter(self):
        with patch("ctypes.CDLL") as library:
            lib = library.return_value
            resolve = lib.seccomp_syscall_resolve_name
            resolve.return_value = 1
            exec(host._SECCOMP_PROBE, {})
            library.assert_called_once_with("libseccomp.so.2")
            self.assertIn((b"io_uring_setup",), [item.args for item in resolve.call_args_list])
            lib.seccomp_load.assert_not_called()
            resolve.return_value = -1
            with self.assertRaises(SystemExit) as failure:
                exec(host._SECCOMP_PROBE, {})
            self.assertNotEqual(failure.exception.code, 0)
            del lib.seccomp_load
            with self.assertRaises(AttributeError):
                exec(host._SECCOMP_PROBE, {})

    def test_library_failure_and_timeout_block_pinned_provider_without_exposing_diagnostics(self):
        for name in ("native_abi", "operator", "memory", "loopback", "kvm", "provider"):
            self.enterContext(patch.object(host, "_" + name, return_value=True))
        self.enterContext(patch.object(host, "capacity_report", return_value={"estimated_max_guests": 1}))
        for failure in (subprocess.CalledProcessError(1, "private-marker"),
                        subprocess.TimeoutExpired("private-marker", 5), OSError("private-marker")):
            with self.subTest(error=type(failure).__name__):
                self.run.side_effect = failure
                report = host.check_host(qemu_version="11.0.0", qemu_sha256=_PIN)
                self.assertFalse(report["ok"])
                self.assertEqual(report["checks"]["guard"]["status"], "fail")
                self.assertEqual(report["checks"]["qemu"]["status"], "blocked")
                self.assertNotIn("private-marker", json.dumps(report))
                host._provider.assert_not_called()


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
