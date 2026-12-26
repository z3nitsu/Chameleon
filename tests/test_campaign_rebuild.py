# SPDX-License-Identifier: GPL-3.0-or-later
"""Rebuild interrupted report publication against an independently saved index digest."""

from contextlib import ExitStack
import errno
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import application_deadline, campaign_rebuild
from chameleon.application_campaign import verify_campaign
from chameleon.application_deadline import RecoveryTimeout, WriteTimeout
from chameleon.application_recovery import lock_root
from chameleon.campaign_diagnosis import diagnose_campaign
from chameleon.campaign_rebuild import rebuild_campaign
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.shared_campaign import verify_shared_campaign
from test_campaign_research import _snapshot, shared_fixture, standalone_fixture


def _files(directory):
    return {entry.name: entry.read_bytes() for entry in directory.iterdir()}


class InspectionInventoryTests(unittest.TestCase):
    def test_report_set_encoding_uses_publication_order_and_excludes_filesystem_metadata(self):
        pins = dict(plan="a" * 64, records="b" * 64, campaign="c" * 64)
        pending = ".receipt-" + "0" * 32 + ".pending"
        files = {"plan.json": (12, pins["plan"]), "attempt-01.json": (20, "d" * 64),
                 "campaign.json": (40, pins["campaign"])}
        expected = sha256(canonical_json({
            "schema_version": 1, "kind": "campaign-rebuild-report-set",
            "plan_sha256": pins["plan"], "records_sha256": pins["records"],
            "campaign_sha256": pins["campaign"],
            "reports": [["plan.json", 12, pins["plan"]], ["attempt-01.json", 20, "d" * 64]],
            "staging": [pending, 0],
        })).hexdigest()
        for offset in (0, 100):
            entries = {name: (7 + offset, inode + offset, 101 + offset, 102, 0o100600, 1, size, 73 + offset, 74)
                       for inode, (name, size) in enumerate(((pending, 0), ("attempt-01.json", 20), ("plan.json", 12)))}
            inventory = campaign_rebuild._Inventory(entries, 0)
            self.assertEqual(inventory.report_set_digest(files, **pins), expected)
            for key in pins:
                self.assertNotEqual(inventory.report_set_digest(files, **{**pins, key: "e" * 64}), expected)

    def test_inventory_encoding_survives_device_renumbering(self):
        pins = dict(plan="a" * 64, records="b" * 64, campaign="c" * 64, volume="d" * 64)
        pending = ".receipt-" + "0" * 32 + ".pending"
        expected = sha256(canonical_json({
            "schema_version": 1, "kind": "campaign-rebuild-inventory",
            "plan_sha256": pins["plan"], "records_sha256": pins["records"],
            "campaign_sha256": pins["campaign"], "destination_volume_sha256": pins["volume"],
            "directory": [20, 101, 102, 0o40700, 2, 4096, 73, 74],
            "entries": {pending: [21, 101, 102, 0o100600, 1, 13, 75, 76]},
        })).hexdigest()
        for device in (7, 19):
            root = SimpleNamespace(st_dev=device, st_ino=20, st_uid=101, st_gid=102, st_mode=0o40700,
                                   st_nlink=2, st_size=4096, st_mtime_ns=73, st_ctime_ns=74)
            staged = SimpleNamespace(st_dev=device, st_ino=21, st_uid=101, st_gid=102, st_mode=0o100600,
                                     st_nlink=1, st_size=13, st_mtime_ns=75, st_ctime_ns=76)
            state = campaign_rebuild.boot._state(staged, exact=True)
            inventory = campaign_rebuild._Inventory({pending: state}, 13)
            self.assertEqual(inventory.digest(root, **pins), expected)
            for key in pins:
                self.assertNotEqual(inventory.digest(root, **{**pins, key: "e" * 64}), expected)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "Unprivileged Linux campaign publication")
class CampaignRebuildTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.output = self.root / "output"
        self.evidence = self.root / "evidence"
        self.destination = self.root / "rebuilt"
        for directory in (self.output, self.evidence, self.destination):
            directory.mkdir(mode=0o700)

    def interrupt(self, fixture=standalone_fixture):
        self.plan, self.pin = fixture(self.evidence, self.output)
        self.expected = _files(self.output)
        (self.output / "campaign.json").unlink()

    def check_rebuild(self, verify, **options):
        before = _snapshot(self.output), _snapshot(self.evidence)
        result = self.rebuild(**options)
        self.assertIs(result["ok"], True)
        self.assertIs(result["execution_allowed"], False)
        self.assertEqual(result["campaign_sha256"], self.pin)
        self.assertEqual(_files(self.destination), self.expected)
        self.assertTrue(verify(self.destination, self.evidence, self.pin)["ok"])
        self.assertEqual(before, (_snapshot(self.output), _snapshot(self.evidence)))
        return result

    def refused(self, *, destination=None, **pins):
        before = _snapshot(self.output), _snapshot(self.evidence), _snapshot(self.destination)
        with self.assertRaises(ConfigurationError):
            rebuild_campaign(self.output, self.evidence, destination or self.destination, self.plan, **pins)
        self.assertEqual(before, (_snapshot(self.output), _snapshot(self.evidence), _snapshot(self.destination)))

    def test_standalone_without_reports(self):
        self.interrupt()
        for report in self.output.glob("comparison-*"):
            report.unlink()
        self.check_rebuild(verify_campaign)

    def test_shared_with_partial_reports(self):
        self.interrupt(shared_fixture)
        (self.output / "comparison-02-alpha.html").unlink()
        (self.output / "comparison-02-beta.json").unlink()
        self.check_rebuild(verify_shared_campaign)

    def test_requires_one_matching_pin(self):
        self.interrupt()
        self.refused()
        self.refused(campaign_sha256="0" * 64)
        self.refused(campaign_sha256=self.pin, records_sha256="1" * 64)
        self.refused(records_sha256="b" * 64)
        self.refused(records_sha256=True)
        self.plan = "0" * 64
        self.refused(campaign_sha256=self.pin)

    def test_complete_index_must_also_match_when_using_records_digest(self):
        self.interrupt()
        data = json.loads(self.expected["campaign.json"])
        del data["comparisons"]
        pin = sha256(canonical_json(data)).hexdigest()
        index = self.output / "campaign.json"
        index.write_bytes(b"{}")
        index.chmod(0o600)
        self.refused(records_sha256=pin)
        index.write_bytes(self.expected["campaign.json"])
        result = rebuild_campaign(self.output, self.evidence, self.destination, self.plan, records_sha256=pin)
        self.assertEqual(result["campaign_sha256"], self.pin)
        self.assertFalse(result["source_staging_file"])

    def test_one_private_staging_file_is_preserved_and_excluded(self):
        self.interrupt(shared_fixture)
        staging = self.output / (".receipt-" + "a" * 32 + ".pending")
        staging.write_bytes(b"incomplete")
        staging.chmod(0o644)
        self.refused(campaign_sha256=self.pin)
        staging.chmod(0o600)
        extra = self.output / (".receipt-" + "b" * 32 + ".pending")
        extra.hardlink_to(staging)
        self.refused(campaign_sha256=self.pin)
        extra.unlink()
        extra.write_bytes(b"incomplete")
        extra.chmod(0o600)
        self.refused(campaign_sha256=self.pin)
        extra.unlink()
        self.check_rebuild(verify_shared_campaign)

    def test_temporary_checkpoint_substitution_cannot_authorize_a_write(self):
        self.interrupt()
        path = self.output / "attempt-01.json"
        original = path.read_bytes()
        changed = canonical_json(dict(json.loads(original), receipt_sha256="0" * 64))
        path.write_bytes(changed)
        assemble = campaign_rebuild.assemble_standalone

        def substitute(*args, **kwargs):
            path.write_bytes(original)
            try:
                return assemble(*args, **kwargs)
            finally:
                path.write_bytes(changed)

        with patch.object(campaign_rebuild, "assemble_standalone", side_effect=substitute):
            with self.assertRaisesRegex(ConfigurationError, "Cannot rebuild"):
                self.rebuild()
        self.assertEqual(path.read_bytes(), changed)
        self.assertFalse(list(self.destination.iterdir()))

    def rebuild(self, **kwargs):
        return rebuild_campaign(self.output, self.evidence, self.destination, self.plan, campaign_sha256=self.pin, **kwargs)

    def test_directory_swapped_before_first_write_is_never_used(self):
        self.interrupt()
        install = campaign_rebuild._install
        old = self.root / "old"

        def swap(*args):
            self.destination.rename(old)
            self.destination.mkdir(mode=0o700)
            install(*args)

        with patch.object(campaign_rebuild, "_install", side_effect=swap):
            with self.assertRaisesRegex(ConfigurationError, "unconfirmed"):
                self.rebuild()
        self.assertFalse(list(self.destination.iterdir()))
        self.assertFalse(list(old.iterdir()))

    def test_interruption_during_reports_preserves_partial_files_and_requires_fresh_destination(self):
        self.interrupt()
        install = campaign_rebuild._install

        def fail_html(path, *args):
            if path.suffix == ".html":
                raise OSError("private details")
            install(path, *args)

        with patch.object(campaign_rebuild, "_install", side_effect=fail_html):
            with self.assertRaisesRegex(ConfigurationError, "unconfirmed") as caught:
                self.rebuild()
        self.assertNotIn("private details", str(caught.exception))
        self.assertTrue(list(self.destination.glob("comparison-*.json")))
        self.assertFalse((self.destination / "campaign.json").exists())
        self.refused(campaign_sha256=self.pin)
        self.destination = self.root / "retry"
        self.destination.mkdir(mode=0o700)
        self.check_rebuild(verify_campaign)

    def test_earlier_report_corruption_blocks_the_index(self):
        self.interrupt()
        install = campaign_rebuild._install

        def change(path, *args):
            install(path, *args)
            if path.suffix == ".html":
                path.with_suffix(".json").write_bytes(b"changed")

        with patch.object(campaign_rebuild, "_install", side_effect=change):
            with self.assertRaisesRegex(ConfigurationError, "unconfirmed"):
                self.rebuild()
        self.assertFalse((self.destination / "campaign.json").exists())

    def test_bounded_file_size_failure_preserves_a_rebuildable_checkpoint_set(self):
        import resource

        self.interrupt()
        limit = max(map(len, self.expected.values())) - 1
        self.assertGreater(limit, max(len(raw) for name, raw in self.expected.items()
                                      if name == "plan.json" or name.startswith("attempt-")))
        # Constrain only the disposable CLI process and its publication worker.
        script = (
            "import resource,sys\n"
            "limit=int(sys.argv[1])\n"
            "resource.setrlimit(resource.RLIMIT_FSIZE,(limit,limit))\n"
            "from chameleon.__main__ import main\n"
            "sys.exit(main(sys.argv[2:]))"
        )
        before = resource.getrlimit(resource.RLIMIT_FSIZE)
        proc = subprocess.run(
            [sys.executable, "-B", "-c", script, str(limit), "campaign", "rebuild", "--output", self.output,
             "--evidence", self.evidence, "--destination", self.destination,
             "--plan-sha256", self.plan, "--campaign-sha256", self.pin],
            cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=30,
        )
        self.assertEqual(resource.getrlimit(resource.RLIMIT_FSIZE), before)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("unconfirmed", json.loads(proc.stderr)["error"])
        self.assertFalse((self.destination / "campaign.json").exists())
        pending, = self.destination.glob(".receipt-*.pending")
        self.assertEqual(pending.stat().st_size, limit)
        self.output = self.destination
        self.destination = self.root / "retry"
        self.destination.mkdir(mode=0o700)
        self.check_rebuild(verify_campaign)

    def test_lost_acknowledgement_after_index_install_is_uncertain(self):
        self.interrupt()
        install = campaign_rebuild._install

        def lost_ack(path, *args):
            install(path, *args)
            if path.name == "campaign.json":
                raise OSError("private")

        with patch.object(campaign_rebuild, "_install", side_effect=lost_ack):
            with self.assertRaisesRegex(ConfigurationError, "unconfirmed"):
                self.rebuild()
        self.assertTrue(verify_campaign(self.destination, self.evidence, self.pin)["ok"])

    def test_metadata_sync_failure_leaves_insufficient_records_for_reconstruction(self):
        self.interrupt()
        sync = os.fsync
        target = self.destination.stat()

        def fail_staging_sync(fd):
            if os.path.samestat(os.fstat(fd), target) and not (self.destination / "plan.json").exists():
                raise OSError(errno.EIO, "private storage failure")
            sync(fd)

        with patch("os.fsync", fail_staging_sync), self.assertRaisesRegex(ConfigurationError, "unconfirmed"):
            self.rebuild()
        pending, = self.destination.iterdir()
        self.assertRegex(pending.name, r"^\.receipt-[0-9a-f]{32}\.pending$")
        self.assertEqual(pending.read_bytes(), self.expected["plan.json"])
        original, partial = self.output, self.destination
        self.output = partial
        self.destination = self.root / "retry"
        self.destination.mkdir(mode=0o700)
        self.refused(campaign_sha256=self.pin)
        self.output = original
        self.check_rebuild(verify_campaign)
        self.assertEqual(_files(partial), {pending.name: self.expected["plan.json"]})

    def test_failed_index_writeback_never_promotes_or_reuses_staged_bytes(self):
        self.interrupt(shared_fixture)
        install = campaign_rebuild._install

        def publish(path, data, directory, check_parent):
            if path.name != "campaign.json":
                return install(path, data, directory, check_parent)

            def fail_file_sync(fd):
                staged, = path.parent.glob(".receipt-*.pending")
                self.assertTrue(os.path.samestat(os.fstat(fd), staged.stat()))
                raise OSError(errno.EIO, "private storage failure")

            with patch("os.fsync", fail_file_sync):
                install(path, data, directory, check_parent)

        with patch.object(campaign_rebuild, "_install", publish):
            with self.assertRaisesRegex(ConfigurationError, "unconfirmed"):
                self.rebuild()
        self.assertFalse((self.destination / "campaign.json").exists())
        pending, = self.destination.glob(".receipt-*.pending")
        self.assertEqual(pending.read_bytes(), self.expected["campaign.json"])
        # A failed writeback may leave different bytes on disk after remount.
        pending.write_bytes(bytes(pending.stat().st_size))
        self.output = self.destination
        self.destination = self.root / "retry"
        self.destination.mkdir(mode=0o700)
        self.assertTrue(self.check_rebuild(verify_shared_campaign)["source_staging_file"])

    def test_index_directory_sync_failure_requires_independent_verification(self):
        self.interrupt(shared_fixture)
        sync = os.fsync
        target = self.destination.stat()

        def fail_index_sync(fd):
            if os.path.samestat(os.fstat(fd), target) and (self.destination / "campaign.json").exists():
                raise OSError(errno.EIO, "private storage failure")
            sync(fd)

        with patch("os.fsync", fail_index_sync), self.assertRaisesRegex(ConfigurationError, "unconfirmed"):
            self.rebuild()
        self.assertEqual(_files(self.destination), self.expected)
        self.assertTrue(verify_shared_campaign(self.destination, self.evidence, self.pin)["ok"])
        self.retry_preserving_destination(verify_shared_campaign)

    def exit_worker_after_install(self, filename):
        parent = os.getpid()
        install = campaign_rebuild._install
        before = _snapshot(self.output), _snapshot(self.evidence)

        def stop(path, *args):
            install(path, *args)
            if path.name == filename:
                self.assertNotEqual(os.getpid(), parent)
                os._exit(37)

        with patch.object(campaign_rebuild, "_install", stop):
            with self.assertRaisesRegex(ConfigurationError, "unconfirmed"):
                self.rebuild(timeout=30)
        self.assertEqual(before, (_snapshot(self.output), _snapshot(self.evidence)))
        self.assertEqual((self.destination / filename).read_bytes(), self.expected[filename])

    def retry_preserving_destination(self, verify, **options):
        retained = self.destination
        before = _snapshot(retained)
        self.refused(campaign_sha256=self.pin)
        self.destination = self.root / "retry"
        self.destination.mkdir(mode=0o700)
        self.check_rebuild(verify, **options)
        self.assertEqual(_snapshot(retained), before)

    def test_worker_exits_after_first_comparison_json(self):
        self.interrupt(shared_fixture)
        first = "comparison-02-alpha.json"
        self.exit_worker_after_install(first)
        self.assertEqual(_files(self.destination), {
            name: raw for name, raw in self.expected.items()
            if name.startswith(("plan", "session-", "group-")) or name == first
        })
        self.retry_preserving_destination(verify_shared_campaign)

    def test_worker_exits_after_installing_complete_index(self):
        self.interrupt()
        self.exit_worker_after_install("campaign.json")
        self.assertEqual(_files(self.destination), self.expected)
        self.assertTrue(verify_campaign(self.destination, self.evidence, self.pin)["ok"])
        self.retry_preserving_destination(verify_campaign)

    def test_cli_retry_without_access_to_interrupted_destination(self):
        self.interrupt()
        self.exit_worker_after_install("comparison-broken-internet.json")
        retained = self.destination.rename(self.root / "retained")
        self.assertFalse((retained / "campaign.json").exists())
        self.destination.write_bytes(b"unavailable")
        before = _snapshot(self.root)
        retry = Path(self.enterContext(TemporaryDirectory())).resolve()

        def cli(output, evidence, pin):
            return subprocess.run(
                [sys.executable, "-B", "-m", "chameleon", "campaign", "rebuild",
                 "--output", output, "--evidence", evidence, "--destination", retry,
                 "--plan-sha256", self.plan, "--campaign-sha256", pin],
                cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=30,
            )

        missing = self.root / "missing"
        for args in ((missing, self.evidence, self.pin), (self.output, missing, self.pin),
                     (self.output, self.evidence, "0" * 64)):
            with self.subTest(args=args):
                failed = cli(*args)
                self.assertEqual(failed.returncode, 1, failed.stderr)
                self.assertIn("error", json.loads(failed.stderr))
                self.assertEqual(_files(retry), {})
                self.assertEqual(_snapshot(self.root), before)

        result = cli(self.output, self.evidence, self.pin)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["campaign_sha256"], self.pin)
        self.assertEqual(_files(retry), self.expected)
        self.assertTrue(verify_campaign(retry, self.evidence, self.pin)["ok"])
        self.assertEqual(_snapshot(self.root), before)

    def timeout_directory_sync(self, filename, *, installed):
        parent = os.getpid()
        install, sync = campaign_rebuild._install, os.fsync
        before = _snapshot(self.output), _snapshot(self.evidence)

        def publish(path, data, directory, check_parent):
            if path.name != filename:
                return install(path, data, directory, check_parent)
            self.assertNotEqual(os.getpid(), parent)

            def stall(fd):
                if os.path.samestat(os.fstat(fd), directory) and path.exists() == installed:
                    time.sleep(30)
                sync(fd)

            with patch("os.fsync", stall):
                install(path, data, directory, check_parent)

        with patch.object(campaign_rebuild, "_install", publish):
            start = time.monotonic()
            with self.assertRaisesRegex(WriteTimeout, "unconfirmed") as timeout:
                self.rebuild(timeout=2)
            self.assertLess(time.monotonic() - start, 7)
        self.wait_for_leases(timeout.exception)
        self.assertEqual(before, (_snapshot(self.output), _snapshot(self.evidence)))

    def wait_for_leases(self, error):
        # A pending kill can outlive the supervisor's deadline. Only inspect
        # the files once the writer has released every directory lease.
        until = time.monotonic() + 3
        while True:
            try:
                with ExitStack() as stack:
                    for root in (self.output, self.evidence, self.destination):
                        lock_root(stack, root)
                break
            except BlockingIOError:
                self.assertTrue(error.cleanup_pending)
                self.assertLess(time.monotonic(), until, "Timed-out worker still holds directory leases")
                time.sleep(0.01)

    def test_blocked_volume_check_before_grant_and_around_index_rename(self):
        self.interrupt()
        parent, sync = os.getpid(), os.fsync
        before = _snapshot(self.output), _snapshot(self.evidence)

        def track_sync(fd):
            nonlocal state
            sync(fd)
            if os.path.samestat(os.fstat(fd), self.destination.stat()):
                if (self.destination / "campaign.json").exists():
                    state = "installed"
                elif any(p.read_bytes() == self.expected["campaign.json"]
                         for p in self.destination.glob(".receipt-*.pending")):
                    state = "pending"

        def identify(*_):
            if state == stage:
                self.assertNotEqual(os.getpid(), parent)
                reached.touch()
                signal.pause()
            return "a" * 64

        retained = {}
        for stage, error, reason in (("opening", RecoveryTimeout, "before publication"),
                                     ("pending", WriteTimeout, "unconfirmed"),
                                     ("installed", WriteTimeout, "unconfirmed")):
            with self.subTest(stage=stage):
                state = "opening"
                reached = self.root / f"{stage}.blocked"
                self.destination = self.root / stage
                self.destination.mkdir(mode=0o700)
                with patch("os.fsync", track_sync), patch.object(campaign_rebuild, "_volume", identify):
                    start = time.monotonic()
                    with self.assertRaisesRegex(error, reason) as timeout:
                        self.rebuild(timeout=2, destination_mount=self.root, destination_volume_sha256="a" * 64)
                    self.assertLess(time.monotonic() - start, 7)
                self.assertIs(type(timeout.exception), error)
                self.wait_for_leases(timeout.exception)
                self.assertTrue(reached.exists())
                self.assertEqual(before, (_snapshot(self.output), _snapshot(self.evidence)))
                expected = {} if stage == "opening" else self.expected
                if stage == "pending":
                    pending, = self.destination.glob(".receipt-*.pending")
                    expected = {**_files(self.output), pending.name: self.expected["campaign.json"]}
                self.assertEqual(_files(self.destination), expected)
                retained[self.destination] = _snapshot(self.destination)

        self.destination = self.root / "fresh"
        self.destination.mkdir(mode=0o700)
        with patch.object(campaign_rebuild, "_volume", return_value="b" * 64):
            self.check_rebuild(verify_campaign, destination_mount=self.root, destination_volume_sha256="b" * 64)
        for directory, snapshot in retained.items():
            self.assertEqual(_snapshot(directory), snapshot)

    def test_controller_death_during_rebuild_then_inspection_releases_leases(self):
        import ctypes
        import multiprocessing
        import select

        self.interrupt()
        before = _snapshot(self.output), _snapshot(self.evidence)

        roots = (self.output, self.evidence, self.destination)

        def supervise(operation):
            prefix = f"blocked-{operation}-"

            def identify(*_):
                if operation == "inspect":
                    # The final identity check follows both destination inventories.
                    blocked = inventory.call_count == 2
                else:
                    pending = self.destination.glob(".receipt-*.pending")
                    blocked = any(p.read_bytes() == self.expected["plan.json"] for p in pending)
                if blocked:
                    self.assertEqual(os.getppid(), owner)
                    signal.signal(signal.SIGALRM, signal.SIG_DFL)
                    signal.alarm(8)  # Bound cleanup even if the parent-death signal regresses.
                    (self.root / f"{prefix}{os.getpid()}").touch()
                    signal.pause()
                return "a" * 64

            # Only this isolated supervisor adopts and reaps the orphaned worker.
            self.assertEqual(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0), 0)  # PR_SET_CHILD_SUBREAPER
            controller = os.fork()
            if controller == 0:
                try:
                    owner = os.getpid()
                    with patch.object(campaign_rebuild, "_volume", identify):
                        if operation == "inspect":
                            with patch.object(campaign_rebuild, "_inspect_destination",
                                              wraps=campaign_rebuild._inspect_destination) as inventory:
                                self.inspect(timeout=6, campaign_sha256=self.pin)
                        else:
                            self.rebuild(timeout=6, destination_mount=self.root, destination_volume_sha256="a" * 64)
                finally:
                    os._exit(1)

            try:
                with ExitStack() as stack:
                    control = os.pidfd_open(controller)
                    stack.callback(os.close, control)
                    until = time.monotonic() + 3
                    while not (markers := list(self.root.glob(prefix + "*"))):
                        self.assertLess(time.monotonic(), until, f"{operation} never reached the volume check")
                        time.sleep(0.01)
                    marker, = markers
                    worker = int(marker.name.removeprefix(prefix))
                    child = os.pidfd_open(worker)
                    stack.callback(os.close, child)
                    self.assertIn(f"PPid:\t{controller}", Path(f"/proc/{worker}/status").read_text().splitlines())
                    self.assertFalse(select.select([control, child], [], [], 0)[0])
                    for directory in roots:
                        with ExitStack() as probe, self.assertRaises(BlockingIOError):
                            lock_root(probe, directory)
                    partial = _snapshot(self.destination)
                    signal.pidfd_send_signal(control, signal.SIGKILL)
                    for fd, pid in ((control, controller), (child, worker)):
                        self.assertTrue(select.select([fd], [], [], 2)[0], f"Process {pid} survived")
                        observed, status = os.waitpid(pid, os.WNOHANG)
                        self.assertEqual((observed, os.waitstatus_to_exitcode(status)), (pid, -signal.SIGKILL))
                    self.assertEqual(_snapshot(self.destination), partial)
            finally:
                until = time.monotonic() + 10
                while time.monotonic() < until:
                    try:
                        if not os.waitpid(-1, os.WNOHANG)[0]:
                            time.sleep(0.01)
                    except ChildProcessError:
                        break
                else:
                    self.fail(f"Owned {operation} processes did not exit")

        def lose_controller(operation):
            supervisor = multiprocessing.get_context("fork").Process(target=supervise, args=(operation,))
            supervisor.start()
            try:
                supervisor.join(20)
                self.assertEqual(supervisor.exitcode, 0)
            finally:
                if supervisor.is_alive():
                    supervisor.kill()
                    supervisor.join(3)
                supervisor.close()
            with ExitStack() as stack:
                for directory in roots:
                    lock_root(stack, directory)
            self.assertEqual(before, (_snapshot(self.output), _snapshot(self.evidence)))

        lose_controller("rebuild")
        pending, = self.destination.glob(".receipt-*.pending")
        self.assertEqual(_files(self.destination), {pending.name: self.expected["plan.json"]})

        def staged_snapshot():
            info = pending.stat()
            return _snapshot(self.destination), info.st_dev, info.st_ino, info.st_ctime_ns

        retained = staged_snapshot()
        lose_controller("inspect")
        self.assertEqual(staged_snapshot(), retained)
        with patch.object(campaign_rebuild, "_volume", return_value="a" * 64):
            result = self.inspect()
        self.assertTrue(result["ok"])
        self.assertEqual(result["destination_state"], "partial")
        self.assertTrue(result["leases_acquired"])
        self.assertIsNone(result["worker_exit_confirmed"])
        self.assertEqual(result["staging_bytes"], len(self.expected["plan.json"]))
        self.assertEqual(result["published_files"], 0)
        self.assertEqual(staged_snapshot(), retained)
        self.assertEqual(before, (_snapshot(self.output), _snapshot(self.evidence)))

    def inspect(self, *, volume="a" * 64, **options):
        return campaign_rebuild.inspect_rebuild(
            self.output, self.evidence, self.destination, self.plan, destination_mount=self.root,
            destination_volume_sha256=volume, **(options or {"campaign_sha256": self.pin}),
        )

    def test_read_only_inspection_handles_empty_partial_and_index_present(self):
        self.interrupt(shared_fixture)
        pending = self.destination / (".receipt-" + "c" * 32 + ".pending")

        def check(state, count, size=None, **options):
            before = _snapshot(self.root)
            with patch.object(campaign_rebuild, "_install", side_effect=AssertionError("unexpected publication")):
                result = self.inspect(**options)
            self.assertEqual(_snapshot(self.root), before)
            self.assertTrue(result["ok"] and result["leases_acquired"])
            self.assertIsNone(result["worker_exit_confirmed"])
            for field in ("campaign_verified", "publication_confirmed", "execution_allowed"):
                self.assertIs(result[field], False)
            self.assertEqual(result["destination_state"], state)
            self.assertEqual(result["published_files"], count)
            self.assertEqual(result["staging_bytes"], size)
            self.assertEqual(result["expected_files"], len(self.expected))
            self.assertEqual(result["expected_campaign_sha256"], self.pin)
            self.assertRegex(result["report_set_sha256"], r"^[0-9a-f]{64}$")
            self.assertNotIn(str(self.root), json.dumps(result))
            return result["records_sha256"]

        with patch.object(campaign_rebuild, "_volume", return_value="a" * 64):
            records = check("empty", 0)
            pending.touch(mode=0o600)
            check("partial", 0, 0)
            pending.write_bytes(self.expected["plan.json"][:13])
            check("partial", 0, 13, records_sha256=records)
            pending.unlink()
            self.rebuild()
            check("index-present", len(self.expected))
            (self.destination / "campaign.json").rename(pending)
            check("partial", len(self.expected) - 1, len(self.expected["campaign.json"]))

    def test_inspection_requires_all_leases_and_the_original_pins(self):
        self.interrupt()
        before = _snapshot(self.root)
        with patch.object(campaign_rebuild, "_volume", return_value="a" * 64):
            for root in (self.output, self.evidence, self.destination):
                with self.subTest(root=root), ExitStack() as stack:
                    lock_root(stack, root)
                    with self.assertRaisesRegex(ConfigurationError, "busy"):
                        self.inspect()
            for pins in (dict(campaign_sha256="0" * 64), dict(records_sha256="0" * 64)):
                with self.assertRaises(ConfigurationError):
                    self.inspect(**pins)
        for checks in (["b" * 64], ["a" * 64, "b" * 64]):
            with patch.object(campaign_rebuild, "_volume", side_effect=checks):
                with self.assertRaisesRegex(ConfigurationError, "volume differs"):
                    self.inspect()
        self.assertEqual(_snapshot(self.root), before)

    def test_inspection_rejects_damage_invalid_order_and_unsafe_staging(self):
        self.interrupt()
        with patch.object(campaign_rebuild, "_volume", return_value="a" * 64):
            for name, data in (("plan.json", b"damage"), ("campaign.json", self.expected["campaign.json"]),
                               ("other", b"unexpected"), (".receipt-" + "a" * 32 + ".pending",
                                                          b"x" * (len(self.expected["plan.json"]) + 1))):
                with self.subTest(name=name):
                    path = self.destination / name
                    path.write_bytes(data)
                    path.chmod(0o600)
                    before = _snapshot(self.root)
                    with self.assertRaises(ConfigurationError):
                        self.inspect()
                    self.assertEqual(_snapshot(self.root), before)
                    path.unlink()
            pending = self.destination / (".receipt-" + "a" * 32 + ".pending")
            pending.symlink_to(self.output / "plan.json")
            with self.assertRaises(ConfigurationError):
                self.inspect()
            self.assertTrue(pending.is_symlink())

    def test_retained_inventory_detects_loss_and_same_size_changes_between_inspections(self):
        self.interrupt(shared_fixture)
        pending = self.destination / (".receipt-" + "a" * 32 + ".pending")
        pending.touch(mode=0o600)
        pending.write_bytes(b"old")
        with patch.object(campaign_rebuild, "_volume", return_value="a" * 64):
            first = self.inspect()
            pin = first["inventory_sha256"]
            self.assertRegex(pin, r"^[0-9a-f]{64}$")
            self.assertNotIn(pending.name, json.dumps(first))
            options = dict(records_sha256=first["records_sha256"], inventory_sha256=pin)
            self.assertEqual(self.inspect(**options), first)
            pending.write_bytes(b"new")
            os.utime(pending, (1, 1))
            before = _snapshot(self.root)
            self.assertEqual(self.inspect()["staging_bytes"], first["staging_bytes"])
            with self.assertRaisesRegex(ConfigurationError, "inventory differs"):
                self.inspect(**options)
            self.assertEqual(_snapshot(self.root), before)
            pending.unlink()
            self.assertEqual(self.inspect()["destination_state"], "empty")
            with self.assertRaisesRegex(ConfigurationError, "inventory differs"):
                self.inspect(**options)

    def test_inventory_pin_rejects_wrong_directory_or_incomplete_metadata_and_never_skips_checks(self):
        self.interrupt()
        for value in ("", "F" * 64, "a" * 63, True):
            with self.assertRaisesRegex(ConfigurationError, "valid retained inventory"):
                self.inspect(campaign_sha256=self.pin, inventory_sha256=value)
            with self.assertRaisesRegex(ConfigurationError, "valid retained report set"):
                self.inspect(campaign_sha256=self.pin, report_set_sha256=value)
        with patch.object(campaign_rebuild, "_volume", return_value="a" * 64):
            self.rebuild()
            snapshot = self.inspect()
            options = dict(campaign_sha256=self.pin, inventory_sha256=snapshot["inventory_sha256"])
            with ExitStack() as stack:
                lock_root(stack, self.destination)
                with self.assertRaisesRegex(ConfigurationError, "busy"):
                    self.inspect(**options)
            with patch.object(campaign_rebuild, "_volume", side_effect=OSError(errno.EIO, "read failure")):
                with self.assertRaises(ConfigurationError):
                    self.inspect(**options)
            self.assertEqual(self.inspect(**options), snapshot)
            self.destination = self.root / "second"
            self.destination.mkdir(mode=0o700)
            self.rebuild()
            self.assertEqual(_files(self.destination), self.expected)
            with self.assertRaisesRegex(ConfigurationError, "inventory differs"):
                self.inspect(**options)

    def partial_destination(self, stage):
        plan = self.destination / "plan.json"
        pending = self.destination / (".receipt-" + "a" * 32 + ".pending")
        for path, data in ((plan, self.expected["plan.json"]), (pending, stage)):
            path.touch(mode=0o600)
            path.write_bytes(data)
        return plan, pending

    def test_report_set_survives_restore_but_requires_the_current_volume_and_any_exact_pin(self):
        self.interrupt()
        self.partial_destination(b"old")
        with patch.object(campaign_rebuild, "_volume", return_value="a" * 64):
            original = self.inspect()
        self.destination = self.root / "restored"
        self.destination.mkdir(mode=0o700)
        plan, pending = self.partial_destination(b"new")
        os.utime(plan, (1, 1))
        read = campaign_rebuild._read

        def read_published(path, limit):
            self.assertNotEqual(path, pending)
            return read(path, limit)

        options = dict(records_sha256=original["records_sha256"], report_set_sha256=original["report_set_sha256"])
        before = _snapshot(self.root)
        with patch.object(campaign_rebuild, "_volume", return_value="b" * 64):
            with self.assertRaisesRegex(ConfigurationError, "volume differs"):
                self.inspect(**options)
            with patch.object(campaign_rebuild, "_read", read_published):
                restored = self.inspect(volume="b" * 64, **options)
            self.assertEqual(restored["report_set_sha256"], original["report_set_sha256"])
            self.assertNotEqual(restored["inventory_sha256"], original["inventory_sha256"])
            with self.assertRaisesRegex(ConfigurationError, "inventory differs"):
                self.inspect(volume="b" * 64, inventory_sha256=original["inventory_sha256"], **options)
            self.assertEqual(self.inspect(volume="b" * 64, inventory_sha256=restored["inventory_sha256"],
                                          **options), restored)
        self.assertEqual(_snapshot(self.root), before)

    def test_report_set_rejects_changed_stage_shorter_prefix_and_damaged_report(self):
        self.interrupt()
        plan, pending = self.partial_destination(b"old")
        with patch.object(campaign_rebuild, "_volume", return_value="a" * 64):
            original = self.inspect()
            options = dict(campaign_sha256=self.pin, report_set_sha256=original["report_set_sha256"])

            def changed():
                current = self.inspect()
                self.assertNotEqual(current["report_set_sha256"], original["report_set_sha256"])
                with self.assertRaisesRegex(ConfigurationError, "report set differs"):
                    self.inspect(inventory_sha256=current["inventory_sha256"], **options)

            renamed = pending.rename(self.destination / (".receipt-" + "b" * 32 + ".pending"))
            changed()
            renamed.rename(pending)
            pending.write_bytes(b"x")
            changed()
            pending.unlink()
            changed()
            pending.touch(mode=0o600)
            pending.write_bytes(b"old")
            plan.write_bytes(b"x" * len(self.expected["plan.json"]))
            with self.assertRaisesRegex(ConfigurationError, "Cannot inspect rebuild"):
                self.inspect(**options)
            plan.unlink()
            changed()

    def test_final_identity_lookup_cannot_hide_an_in_place_change(self):
        self.interrupt()
        plan = self.destination / "plan.json"
        plan.touch(mode=0o600)
        plan.write_bytes(self.expected["plan.json"])
        pending = self.destination / (".receipt-" + "a" * 32 + ".pending")
        pending.touch(mode=0o600)
        pending.write_bytes(b"old")
        for path in (pending, plan, self.output / "plan.json"):
            with self.subTest(path=path):
                original = path.read_bytes()
                calls = 0

                def change(*_):
                    nonlocal calls
                    calls += 1
                    if calls == 2:
                        path.write_bytes(b"x" * len(original))
                        os.utime(path, (1, 1))
                    return "a" * 64

                with patch.object(campaign_rebuild, "_volume", change), self.assertRaises(ConfigurationError):
                    self.inspect()
                self.assertEqual(path.read_bytes(), b"x" * len(original))
                path.write_bytes(original)
                with patch.object(campaign_rebuild, "_volume", return_value="a" * 64):
                    self.assertTrue(self.inspect()["ok"])

    def test_inspection_detects_same_size_staging_change_and_times_out_without_grant(self):
        self.interrupt()
        pending = self.destination / (".receipt-" + "a" * 32 + ".pending")
        pending.touch(mode=0o600)
        pending.write_bytes(b"old")
        inventory = campaign_rebuild._inspect_destination

        def change(*args):
            snapshot = inventory(*args)
            pending.write_bytes(b"new")
            os.utime(pending, (1, 1))
            return snapshot

        with patch.object(campaign_rebuild, "_volume", return_value="a" * 64), \
                patch.object(campaign_rebuild, "_inspect_destination", change):
            with self.assertRaises(ConfigurationError):
                self.inspect()
        parent = os.getpid()

        def blocked(*_):
            self.assertNotEqual(os.getpid(), parent)
            signal.pause()

        with patch.object(campaign_rebuild, "_volume", blocked):
            with self.assertRaises(RecoveryTimeout) as error:
                self.inspect(campaign_sha256=self.pin, timeout=1)
        self.assertNotIsInstance(error.exception, WriteTimeout)
        self.wait_for_leases(error.exception)
        self.assertEqual(_files(self.destination), {pending.name: b"new"})

    def test_late_identity_reply_cannot_install_a_file_while_supervisor_is_delayed(self):
        self.interrupt()
        receive = application_deadline._receive
        ready = False
        reached = self.root / "identity-returned"

        def delayed(channel, cutoff):
            nonlocal ready
            if ready:
                # Leave the worker running beyond the deadline before processing its reply.
                time.sleep(max(0, cutoff + 0.7 - time.monotonic()))
            message = receive(channel, cutoff)
            ready = message == b"ready"
            return message

        def identify(*_):
            if not reached.exists() and any(p.stat().st_size for p in self.destination.glob(".receipt-*.pending")):
                time.sleep(max(0, start + 1.15 - time.monotonic()))
                reached.touch()
            return "a" * 64

        with patch.object(application_deadline, "_receive", delayed), patch.object(campaign_rebuild, "_volume", identify):
            start = time.monotonic()
            with self.assertRaises(WriteTimeout) as timeout:
                self.rebuild(timeout=1, destination_mount=self.root, destination_volume_sha256="a" * 64)
        self.wait_for_leases(timeout.exception)
        self.assertTrue(reached.exists())
        self.assertNotIn("plan.json", _files(self.destination))
        pending, = self.destination.glob(".receipt-*.pending")
        self.assertEqual(_files(self.destination), {pending.name: self.expected["plan.json"]})

    def test_timeout_during_staged_comparison_directory_sync(self):
        self.interrupt()
        first = "comparison-broken-internet.json"
        self.timeout_directory_sync(first, installed=False)
        pending, = self.destination.glob(".receipt-*.pending")
        metadata = {name: raw for name, raw in self.expected.items() if name.startswith(("plan", "attempt-"))}
        self.assertEqual(_files(self.destination), {**metadata, pending.name: self.expected[first]})
        self.retry_preserving_destination(verify_campaign)

    def test_timeout_during_renamed_index_directory_sync(self):
        self.interrupt(shared_fixture)
        self.timeout_directory_sync("campaign.json", installed=True)
        self.assertEqual(_files(self.destination), self.expected)
        self.assertTrue(verify_shared_campaign(self.destination, self.evidence, self.pin)["ok"])
        self.retry_preserving_destination(verify_shared_campaign)

    def test_deadline_distinguishes_stalled_reads_and_writes(self):
        self.interrupt()
        for function, error, reason in (("lock_root", RecoveryTimeout, "before publication"),
                                        ("_install", WriteTimeout, "unconfirmed")):
            with self.subTest(function=function), patch.object(campaign_rebuild, function, side_effect=lambda *_: time.sleep(30)):
                start = time.monotonic()
                with self.assertRaisesRegex(error, reason) as timeout:
                    self.rebuild(timeout=1)
                self.assertIs(type(timeout.exception), error)
                self.assertIsInstance(timeout.exception.cleanup_pending, bool)
                self.assertLess(time.monotonic() - start, 6)
        self.assertFalse(list(self.destination.iterdir()))

    def test_missing_checkpoint(self):
        self.interrupt(shared_fixture)
        (self.output / "session-04.json").unlink()
        self.refused(campaign_sha256=self.pin)

    def test_reordering_valid_repeats_breaks_both_independent_pins(self):
        for fixture, prefix in ((standalone_fixture, "attempt"), (shared_fixture, "session")):
            with self.subTest(prefix=prefix):
                root = self.root / prefix
                root.mkdir(mode=0o700)
                self.output, self.evidence = root / "reports", root / "evidence"
                self.output.mkdir(mode=0o700)
                self.evidence.mkdir(mode=0o700)
                self.interrupt(fixture)
                records = json.loads(self.expected["campaign.json"])
                del records["comparisons"]
                records.pop("kind", None)
                digest = sha256(canonical_json(records)).hexdigest()
                for path in self.output.glob("comparison-*"):
                    path.unlink()
                first, second = (self.output / f"{prefix}-{n:02}.json" for n in (1, 2))
                first.write_bytes(self.expected[second.name])
                second.write_bytes(self.expected[first.name])
                diagnosis = diagnose_campaign(self.output, self.evidence, self.plan)
                self.assertEqual(diagnosis["issues"], ["index-absent"])
                self.assertTrue(all(row["evidence"] == "matched" for row in diagnosis["sessions"]))
                self.refused(records_sha256=digest)
                self.refused(campaign_sha256=self.pin)

    def test_modified_surviving_report(self):
        self.interrupt()
        for report in self.output.glob("comparison-*"):
            with self.subTest(report=report.name):
                report.write_bytes(self.expected[report.name] + b" ")
                self.refused(campaign_sha256=self.pin)
                report.write_bytes(self.expected[report.name])

    def test_unexpected_entries(self):
        self.interrupt()
        for directory in (self.output, self.evidence, self.destination):
            with self.subTest(directory=directory.name):
                extra = directory / "unexpected"
                extra.write_bytes(b"preserve")
                self.refused(campaign_sha256=self.pin)
                extra.unlink()

    def test_corrupt_bundle(self):
        self.interrupt()
        next(self.evidence.glob("*/artifact-application-console.raw")).write_bytes(b"damaged")
        self.refused(campaign_sha256=self.pin)

    def test_busy_roots(self):
        self.interrupt()
        for directory in (self.output, self.evidence, self.destination):
            with self.subTest(directory=directory.name), ExitStack() as stack:
                lock_root(stack, directory)
                self.refused(campaign_sha256=self.pin)

    def test_required_mount_rejects_uncovered_directory_before_writes(self):
        self.interrupt()
        for mount in (self.root, self.destination, self.output, Path("/"), self.destination / "missing"):
            with self.subTest(mount=mount):
                with self.assertRaisesRegex(ConfigurationError, "required mount"):
                    self.rebuild(destination_mount=mount)
                self.assertEqual(_files(self.destination), {})

    def test_mount_check_uses_the_leased_directory_and_refuses_nested_mounts(self):
        self.interrupt()
        with patch.object(campaign_rebuild, "_mount_id", side_effect=OSError("unavailable")):
            self.refused(campaign_sha256=self.pin, destination_mount=self.root)
        with patch.object(campaign_rebuild, "_mount_id", side_effect=[4, 3, 5]):
            self.refused(campaign_sha256=self.pin, destination_mount=self.root)
        with patch.object(campaign_rebuild, "_mount_id", side_effect=[4, 3, 4]):
            self.assertEqual(self.rebuild(destination_mount=self.root)["campaign_sha256"], self.pin)
        self.assertEqual(_files(self.destination), self.expected)

    def test_identified_volume_pin_does_not_change_campaign_bytes(self):
        self.interrupt(shared_fixture)
        before = _snapshot(self.root)
        volume = "a" * 64

        def identify(target, mount):
            self.assertEqual(mount, self.root)
            self.assertTrue(os.path.samestat(os.fstat(target[-1].fd), self.destination.stat()))
            return volume

        with patch.object(campaign_rebuild, "_volume", identify):
            identity = campaign_rebuild.identify_volume(self.destination, self.root)
            self.assertIs(identity["ok"], True)
            self.assertIs(identity["execution_allowed"], False)
            self.assertEqual(identity["destination_volume_sha256"], volume)
            self.assertEqual(_snapshot(self.root), before)
            result = self.check_rebuild(verify_shared_campaign, destination_mount=self.root,
                                        destination_volume_sha256=identity["destination_volume_sha256"])
        self.assertEqual(result["destination_volume_sha256"], volume)

    def test_wrong_volume_at_open_or_before_grant_leaves_destination_empty(self):
        self.interrupt()
        pin, other = "a" * 64, "b" * 64
        before = _snapshot(self.root)
        for identities in ([other], [pin, other]):
            with self.subTest(identities=identities), patch.object(campaign_rebuild, "_volume", side_effect=identities):
                with self.assertRaisesRegex(ConfigurationError, "volume differs"):
                    self.rebuild(destination_mount=self.root, destination_volume_sha256=pin)
                self.assertEqual(_snapshot(self.root), before)

    def unconfirmed_volume(self, identify):
        before = _snapshot(self.output), _snapshot(self.evidence)
        with patch.object(campaign_rebuild, "_volume", identify):
            with self.assertRaisesRegex(ConfigurationError, "unconfirmed"):
                self.rebuild(destination_mount=self.root, destination_volume_sha256="a" * 64)
        self.assertEqual(before, (_snapshot(self.output), _snapshot(self.evidence)))

    def test_changed_volume_immediately_after_grant_prevents_staging(self):
        self.interrupt()
        rebuild = campaign_rebuild._rebuild
        volume = "a" * 64

        def change_after_grant(grant, *args):
            def authorize():
                nonlocal volume
                grant()
                volume = "b" * 64

            return rebuild(authorize, *args)

        with patch.object(campaign_rebuild, "_rebuild", change_after_grant):
            self.unconfirmed_volume(lambda *_: volume)
        self.assertEqual(_files(self.destination), {})

    def test_reopened_parent_on_another_mount_cannot_use_the_lease(self):
        self.interrupt()
        leased_fd = None

        def identify(target, mount):
            nonlocal leased_fd
            leased_fd = target[-1].fd
            return "a" * 64

        def mount_id(fd):
            self.assertTrue(os.path.samestat(os.fstat(fd), self.destination.stat()))
            return 1 if fd == leased_fd else 2

        with patch.object(campaign_rebuild, "_mount_id", mount_id):
            self.unconfirmed_volume(identify)
        self.assertEqual(_files(self.destination), {})

    def test_volume_loss_after_stage_sync_preserves_pending_file(self):
        self.interrupt()
        comparison = "comparison-broken-internet.json"
        metadata = {name: raw for name, raw in self.expected.items() if name.startswith(("plan", "attempt-"))}
        sync = os.fsync

        def sync_then_change(fd):
            nonlocal changed
            sync(fd)
            if os.path.samestat(os.fstat(fd), self.destination.stat()):
                staged = self.destination.glob(".receipt-*.pending")
                changed |= any(path.read_bytes() == self.expected[filename] for path in staged)

        def identify(*_):
            if changed and filename == comparison:
                raise campaign_rebuild.VolumeIdentityError("unreadable")
            return ("b" if changed else "a") * 64

        for filename, installed in (("plan.json", {}), (comparison, metadata), ("campaign.json", _files(self.output))):
            with self.subTest(filename=filename), patch("os.fsync", sync_then_change):
                self.destination = self.root / filename
                self.destination.mkdir(mode=0o700)
                changed = False
                self.unconfirmed_volume(identify)
                pending, = self.destination.glob(".receipt-*.pending")
                self.assertEqual(_files(self.destination), {**installed, pending.name: self.expected[filename]})

        with patch.object(campaign_rebuild, "_volume", return_value="b" * 64):
            self.retry_preserving_destination(verify_campaign, destination_mount=self.root,
                                              destination_volume_sha256="b" * 64)

    def test_changed_volume_after_metadata_reports_or_index_is_unconfirmed(self):
        self.interrupt()
        metadata = {name: raw for name, raw in self.expected.items() if name.startswith(("plan", "attempt-"))}
        for stage, expected in (("metadata", metadata), ("reports", _files(self.output)), ("index", self.expected)):
            with self.subTest(stage=stage):
                self.destination = self.root / stage
                self.destination.mkdir(mode=0o700)

                def identify(*_):
                    return ("b" if all((self.destination / name).exists() for name in expected) else "a") * 64

                self.unconfirmed_volume(identify)
                self.assertEqual(_files(self.destination), expected)

    def test_identify_volume_timeout_never_authorizes_writes(self):
        parent = os.getpid()

        def stall(*_):
            self.assertNotEqual(os.getpid(), parent)
            time.sleep(30)

        with patch.object(campaign_rebuild, "_volume", stall):
            start = time.monotonic()
            with self.assertRaisesRegex(RecoveryTimeout, "before publication") as timeout:
                campaign_rebuild.identify_volume(self.destination, self.root, timeout=1)
            self.assertLess(time.monotonic() - start, 6)
        self.assertNotIsInstance(timeout.exception, WriteTimeout)
        self.assertEqual(_files(self.destination), {})

    def test_overlapping_roots(self):
        self.interrupt()
        for directory in (self.output, self.evidence):
            with self.subTest(directory=directory.name):
                self.refused(destination=directory, campaign_sha256=self.pin)
                nested = directory / "nested"
                nested.mkdir(mode=0o700)
                self.refused(destination=nested, campaign_sha256=self.pin)
                nested.rmdir()
