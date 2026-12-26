# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared recovery with private journals and real Linux file leases."""

from contextlib import redirect_stderr, redirect_stdout
import errno
from hashlib import sha256
from io import StringIO
import json
import os
import shutil
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import DEFAULT, Mock, patch
from uuid import uuid4

from chameleon.__main__ import main
from chameleon.application_repair import enroll_storage, storage_health
from chameleon.application_roster import recover_shared, verify_shared
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.linux_file_publication import rename_noreplace, write_private_file
import test_application_roster as roster


SESSION = "b" * 32


def capacity(blocks, inodes):
    # Both receipts together fit in 64 KiB, but each file needs its own block.
    sample = SimpleNamespace(f_flag=0, f_frsize=65536, f_bavail=blocks, f_blocks=1024,
                             f_favail=inodes, f_files=1024)
    return patch("os.fstatvfs", return_value=sample)


def pending(pair, volume=None):
    directory, _ = pair
    root = (volume or directory.parent) / ("runs-" + directory.name)
    root.mkdir(mode=0o700)
    active = root / "active"
    if volume is None:
        directory.rename(active)
    else:
        shutil.copytree(directory, active)
    (active / "receipt.json").unlink()
    facts = json.loads((active / "admitted.json").read_bytes())["facts"]
    start = json.loads((active / "start.json").read_bytes())
    start["service_session"] = dict(version=1, session=facts["session"], group_sha256=facts["group_sha256"])
    console = (active / "console.raw").stat()
    start["console_lease"] = dict(device=console.st_dev, inode=console.st_ino)
    roster.save(active / "start.json", canonical_json(start))
    return root, directory.name


@unittest.skipUnless(sys.platform == "linux", "Linux directory and console leases")
class SharedRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.fixture = roster.RosterTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.alpha = pending(self.fixture.alpha)
        self.beta = pending(self.fixture.member())
        self.members = [self.alpha, self.beta]

    def recover(self, members, session=SESSION):
        return recover_shared(self.fixture.path, self.fixture.pin, session, members)

    def refused(self, members, session=SESSION):
        with self.assertRaises(ConfigurationError):
            self.recover(members, session)
        for root, _ in members:
            self.assertTrue((root / "active").is_dir())
            self.assertFalse((root / "active" / "receipt.json").exists())

    def test_recover_interrupted_and_verify_finalized_retry(self):
        report = self.recover(self.members)
        self.assertCountEqual(report.pop("recovered"), [run for _, run in self.members])
        pins = [(root / run, sha256((root / run / "receipt.json").read_bytes()).hexdigest())
                for root, run in self.members]
        self.assertEqual(report, verify_shared(self.fixture.path, self.fixture.pin, pins))
        self.assertFalse(report["group_ok"])
        for row in report["machines"].values():
            self.assertEqual((row["outcome"], row["cleanup"]), ("interrupted", "retired"))
        self.assertEqual(self.recover(self.members[::-1]), dict(report, recovered=[]))

    def test_pinned_inventory_retries_after_one_unavailable_group(self):
        base = self.fixture.root
        state, witness, inventory = base / "state", base / "witness", base / "groups.json"
        for path in (state, witness):
            path.mkdir(mode=0o700)
        self.enterContext(patch.dict(os.environ, CHAMELEON_STORAGE_STATE=str(state),
                                     CHAMELEON_STORAGE_WITNESS=str(witness)))
        self.enterContext(patch("chameleon.application_registry._check_devices", return_value=None))

        def selection(session, members):
            return dict(plan=str(self.fixture.path), plan_sha256=self.fixture.pin, session=session,
                        members=[dict(root=str(root), run_id=run,
                                      enrollment_sha256=enroll_storage(root)["enrollment_sha256"])
                                 for root, run in members])

        session = uuid4().hex
        others = [pending(self.fixture.member("alpha", index=0, session=session)),
                  pending(self.fixture.member(session=session))]
        raw = canonical_json(dict(version=1, groups=[selection(SESSION, self.members), selection(session, others)]))
        roster.save(inventory, raw)

        def invoke(statuses):
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                result = main(["application", "recover-groups", str(inventory), "--sha256", sha256(raw).hexdigest()])
            self.assertEqual(result, int("blocked" in statuses), err.getvalue())
            self.assertNotIn(str(base), out.getvalue() + err.getvalue())
            groups = json.loads(out.getvalue())["groups"]
            self.assertEqual([g["status"] for g in groups], statuses)
            for group in groups:
                if group["status"] != "blocked":
                    self.assertFalse(group["report"]["group_ok"])
            return groups

        root = self.alpha[0]
        offline = root.rename(base / "offline")
        first = invoke(["blocked", "recovered"])
        offline.rename(root)
        self.assertTrue(storage_health(root)["quarantined"])
        second = invoke(["recovered", "verified"])
        self.assertEqual(first[1]["report"]["machines"], second[1]["report"]["machines"])
        self.assertFalse(storage_health(root)["quarantined"])
        invoke(["verified", "verified"])

    def test_preflight_refuses_crossed_rosters_before_publication(self):
        self.refused([self.alpha])
        self.refused([self.alpha, self.alpha])
        self.refused([self.alpha, (self.beta[0], uuid4().hex)])
        self.refused(self.members, uuid4().hex)
        for change in (dict(session=uuid4().hex), dict(group_sha256="d" * 64), dict(name="alpha"),
                       dict(boot=str(uuid4())), dict(index=0), dict(late=True)):
            with self.subTest(change=change):
                self.refused([self.alpha, pending(self.fixture.member(**change))])

    def test_busy_last_console_or_occupied_destination_blocks_publication(self):
        import fcntl

        root, run_id = self.beta
        with (root / "active" / "console.raw").open("rb") as console:
            fcntl.flock(console, fcntl.LOCK_EX)
            self.refused(self.members)
        (root / run_id).mkdir(mode=0o700)
        self.refused(self.members)

    def test_last_member_must_have_room_for_its_receipt_before_publication(self):
        directory = self.beta[0] / "active"
        leftovers = [directory / (".writing-" + uuid4().hex) for _ in range(32 - len(list(directory.iterdir())))]
        for path in leftovers:
            path.touch()
        self.refused(self.members)
        leftovers.pop().unlink()
        self.assertEqual(len(self.recover(self.members)["recovered"]), 2)
        self.assertEqual(self.recover(self.members)["recovered"], [])

    def journals(self):
        return {path: path.read_bytes() for root, _ in self.members for path in (root / "active").iterdir()}

    def test_two_receipts_share_available_blocks_and_inodes(self):
        original = self.journals()
        for blocks, inodes in ((0, 2), (2, 0), (1, 2), (2, 1)):
            with self.subTest(blocks=blocks, inodes=inodes), capacity(blocks, inodes):
                self.refused(self.members)
                self.assertEqual(self.journals(), original)
        with capacity(2, 2):
            self.assertEqual(len(self.recover(self.members)["recovered"]), 2)

    def test_second_receipt_creation_failure_discards_first_stage(self):
        original = self.journals()
        for code in (errno.ENOSPC, errno.EDQUOT):
            with self.subTest(code=code), capacity(1024, 1024), patch(
                "chameleon.application_recovery.write_private_file", wraps=write_private_file
            ) as write:
                write.side_effect = [DEFAULT, OSError(code, os.strerror(code))]
                self.refused(self.members)
                self.assertEqual(write.call_count, 2)
                self.assertEqual(self.journals(), original)
        self.assertCountEqual(self.recover(self.members)["recovered"], [run for _, run in self.members])

    def test_second_receipt_fsync_failure_discards_both_stages(self):
        original = self.journals()

        def fail_second_sync(*args, **kwargs):
            if write.call_count != 2:
                return write_private_file(*args, **kwargs)
            with patch("os.fsync", sync):
                return write_private_file(*args, **kwargs)

        for code in (errno.ENOSPC, errno.EDQUOT, errno.EIO):
            with self.subTest(code=code), capacity(1024, 1024), patch(
                "chameleon.application_recovery.write_private_file", side_effect=fail_second_sync
            ) as write:
                sync = Mock(side_effect=OSError(code, os.strerror(code)))
                self.refused(self.members)
                sync.assert_called_once()
                receipts = [c for c in write.call_args_list if "outcome" in json.loads(c.args[3])]
                self.assertEqual(len(receipts), 2)
                if code == errno.EIO:
                    for root, run in self.members:
                        self.assertEqual(json.loads((root / ".quarantine.json").read_bytes())["run_id"], run)
                self.assertEqual(self.journals(), original)
        self.assertCountEqual(self.recover(self.members)["recovered"], [run for _, run in self.members])
        self.assertFalse(any((root / ".quarantine.json").exists() for root, _ in self.members))

    def test_cli_rejects_duplicate_session_and_returns_idempotent_report(self):
        args = ["application", "recover-shared", str(self.fixture.path), "--plan-sha256", self.fixture.pin,
                "--session", SESSION]
        for path, run_id in self.members:
            args.extend(["--member", str(path), run_id])
        with redirect_stderr(StringIO()), redirect_stdout(StringIO()):
            self.assertNotEqual(main([*args, "--session", SESSION]), 0)
        for count in (2, 0):
            with redirect_stdout(StringIO()) as output:
                self.assertEqual(main(args), 0)
            report = json.loads(output.getvalue())
            self.assertTrue(report["ok"])
            self.assertFalse(report["group_ok"])
            self.assertEqual(len(report["recovered"]), count)
            self.assertEqual(report["session"], SESSION)

    def test_second_member_requires_matching_start_and_console(self):
        path = self.beta[0] / "active" / "start.json"
        original = path.read_bytes()
        for key in ("session", "inode", "device"):
            with self.subTest(key=key):
                start = json.loads(original)
                if key == "session":
                    start["service_session"][key] = uuid4().hex
                else:
                    start["console_lease"][key] += 1
                roster.save(path, canonical_json(start))
                self.refused(self.members)

    def test_remount_of_finalized_member_blocks_success_and_preserves_pins(self):
        first = self.alpha[0].stat()
        second = self.beta[0].stat()
        sync, capacity_of = os.fsync, os.fstatvfs
        readonly = False

        def remount_after_last_sync(fd):
            nonlocal readonly
            sync(fd)
            if os.path.samestat(os.fstat(fd), second):
                readonly = True

        def flags(fd):
            if readonly and os.path.samestat(os.fstat(fd), first):
                return SimpleNamespace(f_flag=os.ST_RDONLY)
            return capacity_of(fd)

        with patch("os.fstatvfs", side_effect=flags), patch("os.fsync", side_effect=remount_after_last_sync):
            with self.assertRaisesRegex(ConfigurationError, "read-only"):
                self.recover(self.members)
            pins = {run: sha256((root / run / "receipt.json").read_bytes()).hexdigest()
                    for root, run in self.members}
            with self.assertRaisesRegex(ConfigurationError, "read-only"):
                self.recover(self.members[::-1])
        report = self.recover(self.members)
        self.assertEqual(report["recovered"], [])
        self.assertEqual({row["run_id"]: row["receipt_sha256"] for row in report["machines"].values()}, pins)

    def test_retry_after_second_directory_rename_fails(self):
        attempts = []

        def fail_second(fd, source, destination):
            if source == "active":
                attempts.append(destination)
                if len(attempts) == 2:
                    raise OSError(errno.EROFS, "Read-only file system")
            rename_noreplace(fd, source, destination)

        with patch("chameleon.application_recovery.rename_noreplace", side_effect=fail_second):
            with self.assertRaises(ConfigurationError):
                self.recover(self.members)
        self.assertCountEqual(attempts, [run for _, run in self.members])
        roots = {run: root for root, run in self.members}
        first, second = attempts
        finalized = roots[first] / first / "receipt.json"
        original = finalized.read_bytes()
        receipt = (roots[second] / "active" / "receipt.json").read_bytes()
        with capacity(0, 0):
            report = self.recover(self.members)
        self.assertEqual(report["recovered"], [second])
        pins = {row["run_id"]: row["receipt_sha256"] for row in report["machines"].values()}
        self.assertEqual(pins[first], sha256(original).hexdigest())
        self.assertEqual(finalized.read_bytes(), original)
        self.assertEqual(pins[second], sha256(receipt).hexdigest())
        self.assertEqual((roots[second] / second / "receipt.json").read_bytes(), receipt)
