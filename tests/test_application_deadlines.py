# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise backup deadlines across real worker boundaries with simulated storage stalls."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
import sys
import time
import unittest
from unittest.mock import patch

from chameleon import application_backup as archive
from chameleon.application_deadline import Deadline
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
import test_application_replicas as replicas


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "unprivileged Linux operator required")
class DeadlineTests(unittest.TestCase):
    def setUp(self):
        case = replicas.ReplicaTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        case.replicate()
        self.case = case
        self.primary, self.replica = case.primary, case.replica
        self.target, self.pin = case.target, case.pin
        self.attempts = case.fixture.base / "attempts"

    def restore(self, source_timeout=1, timeout=5):
        return archive.restore_backup(self.primary, self.target, self.pin, replicas=[self.replica],
                                      source_timeout=source_timeout, timeout=timeout)

    def stall_reads(self, *paths):
        original = archive._load

        def load(path, *args, **kwargs):
            if path in paths:
                with self.attempts.open("a") as stream:
                    print(path.name, file=stream)
                time.sleep(30)
            return original(path, *args, **kwargs)

        return patch.object(archive, "_load", load)

    def test_stalled_primary_read_uses_complete_replica(self):
        with self.stall_reads(self.primary):
            result = self.restore()
        self.assertEqual(result["timed_out_sources"], [0])
        self.assertEqual(result["source_index"], 1)
        self.assertEqual(result["backup_sha256"], self.pin)
        for index in range(2):
            self.assertEqual(self.case.console(self.target, index).read_bytes(),
                             self.case.console(self.replica, index).read_bytes())

    def test_stalled_primary_open_does_not_block_cli_restore(self):
        original = archive._open

        def open_copy(stack, path, *args, **kwargs):
            if path == self.primary:
                time.sleep(30)
            return original(stack, path, *args, **kwargs)

        with patch.object(archive, "_open", open_copy), redirect_stdout(StringIO()) as out, \
                redirect_stderr(StringIO()) as err:
            code = main(["application", "restore-backup", str(self.primary), str(self.target),
                         "--replica", str(self.replica), "--sha256", self.pin,
                         "--source-timeout", "1", "--timeout", "5"])
        self.assertEqual(code, 0, err.getvalue())
        result = json.loads(out.getvalue())
        self.assertEqual(result["source_index"], 1)
        self.assertEqual(result["timed_out_sources"], [0])
        self.assertNotIn(str(self.target.parent), out.getvalue() + err.getvalue())

    def test_audit_continues_after_stalled_primary(self):
        with self.stall_reads(self.primary):
            result = archive.verify_backup(self.primary, self.pin, replicas=[self.replica],
                                           source_timeout=1, timeout=5)
        self.assertFalse(result["ok"])
        self.assertFalse(result["independent"])
        self.assertEqual(result["verified_copies"], [False, True])
        self.assertEqual(result["timed_out_sources"], [0])

    def test_all_stalled_sources_leave_no_staging_tree(self):
        with self.stall_reads(self.primary, self.replica), self.assertRaises(ConfigurationError):
            self.restore()
        self.assertEqual(self.attempts.read_text().splitlines(), [self.primary.name, self.replica.name])
        self.assertFalse(self.target.exists())
        self.assertEqual(list(self.target.parent.glob(".restor*")), [])

    def test_audit_total_timeout_cannot_claim_unexamined_replicas_failed(self):
        with self.stall_reads(self.primary), self.assertRaisesRegex(ConfigurationError, "timed out"):
            archive.verify_backup(self.primary, self.pin, replicas=[self.replica], source_timeout=10, timeout=1)
        self.assertEqual(self.attempts.read_text().splitlines(), [self.primary.name])

    def test_unknown_volume_after_open_timeout_stops_before_selection(self):
        original = archive._open

        def stalled(stack, path, *args):
            if path == self.primary:
                time.sleep(30)
            return original(stack, path, *args)

        def check(left, right):
            if os.path.samefile(left, self.primary.parent) and os.path.samefile(right, self.target.parent):
                raise ConfigurationError("unproven separation")

        with patch.object(archive, "_open", stalled), patch.object(archive.registry, "_check_devices", check):
            with self.assertRaisesRegex(ConfigurationError, "unproven separation"):
                self.restore()
        self.assertFalse(self.target.exists())

    def test_supervision_checks_complete_messages_and_child_exit(self):
        budget = Deadline(5, 2)
        report = {"inventory": "a" * (256 * 1024)}
        self.assertEqual(budget.run(lambda grant: report), report)
        with self.assertRaises(ConfigurationError):
            budget.run(lambda grant: os._exit(1))
        with self.assertRaises(ConfigurationError):
            budget.run(lambda grant: {"overflow": "b" * (512 * 1024)})

    def test_supervision_distinguishes_lost_and_reported_failures(self):
        def fail(grant):
            grant()
            raise ConfigurationError("Destination already exists")

        budget = Deadline(5, 2)
        with self.assertRaisesRegex(ConfigurationError, "Incomplete recovery worker response") as early:
            budget.run(lambda grant: os._exit(1), writable=True)
        self.assertNotIn("unconfirmed", str(early.exception))
        with self.assertRaisesRegex(ConfigurationError, "^Destination already exists$"):
            budget.run(fail, writable=True)

    def test_invalid_or_unacknowledged_write_result_is_uncertain(self):
        def invalid(grant):
            grant()
            return []

        def exit_after_reply(channel, parent, action):
            channel.sendall(b"ready")
            if channel.recv(16) == b"write":
                channel.sendall(b'+{"ok":true}')
            os._exit(1)

        budget = Deadline(5, 2)
        with self.assertRaisesRegex(ConfigurationError, "unconfirmed"):
            budget.run(invalid, writable=True)
        with patch("chameleon.application_deadline._child", exit_after_reply):
            with self.assertRaisesRegex(ConfigurationError, "unconfirmed"):
                budget.run(lambda grant: {}, writable=True)

    def test_duplicate_cli_limits_refused(self):
        for flag in ("--timeout", "--source-timeout"):
            with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()):
                code = main(["application", "restore-backup", str(self.primary), str(self.target),
                             "--sha256", self.pin, flag, "2", flag, "1"])
            self.assertEqual(code, 1)
            self.assertIn("at most once", err.getvalue())
            self.assertFalse(self.target.exists())

    def test_single_and_shared_recovery_bound_writes_without_retry(self):
        def stall(*args, **kwargs):
            with self.attempts.open("a") as stream:
                print("authorized", file=stream)
            time.sleep(30)

        calls = [
            ("chameleon.application_run.recover_application", ["recover", str(self.target)]),
            ("chameleon.application_roster.recover_shared", [
                "recover-shared", str(self.primary), "--plan-sha256", self.pin, "--session", "1" * 32,
                "--member", str(self.target), "2" * 32,
            ]),
        ]
        for path, args in calls:
            with self.subTest(path=path), patch(path, stall):
                for limits, error in ((["1", "2"], "at most once"), (["1"], "after write authorization")):
                    options = [item for value in limits for item in ("--timeout", value)]
                    with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()):
                        code = main(["application", *args, *options])
                    self.assertEqual(code, 1)
                    self.assertIn(error, err.getvalue())
        self.assertEqual(self.attempts.read_text().splitlines(), ["authorized", "authorized"])

    def test_total_deadline_caps_longer_source_timeout(self):
        start = time.monotonic()
        with self.stall_reads(self.primary, self.replica), self.assertRaises(ConfigurationError):
            self.restore(source_timeout=10, timeout=1)
        self.assertLess(time.monotonic() - start, 4)
        self.assertEqual(self.attempts.read_text().splitlines(), [self.primary.name])
        self.assertFalse(self.target.exists())

    def test_stalled_install_never_retries_with_another_copy(self):
        def install(*args, **kwargs):
            with self.attempts.open("a") as stream:
                print("install", file=stream)
            time.sleep(30)

        start = time.monotonic()
        with patch.object(archive, "_install", install), self.assertRaises(ConfigurationError):
            self.restore(timeout=2)
        self.assertLess(time.monotonic() - start, 5)
        self.assertEqual(self.attempts.read_text().splitlines(), ["install"])
        self.assertFalse(self.target.exists())

    def test_ordinary_fallback_omits_timeout_metadata(self):
        self.primary.rename(self.primary.with_suffix(".offline"))
        result = self.restore(source_timeout=3600, timeout=3600)
        self.assertEqual(result["source_index"], 1)
        self.assertNotIn("timed_out_sources", result)

    def test_invalid_deadlines_are_rejected_before_publication(self):
        for key in ("source_timeout", "timeout"):
            for value in (True, 0, -1, 3601, 1.0, "1"):
                with self.subTest(key=key, value=value):
                    with self.assertRaises(ConfigurationError):
                        self.restore(**{key: value})
                    with self.assertRaises(ConfigurationError):
                        archive.verify_backup(self.primary, self.pin, replicas=[self.replica], **{key: value})
                    self.assertFalse(self.target.exists())
