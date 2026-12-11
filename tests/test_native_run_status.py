# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect recorded native run state without opening guest resources."""

from contextlib import ExitStack, closing, nullcontext, redirect_stderr, redirect_stdout
from io import StringIO
import json
from multiprocessing import get_context
import os
from pathlib import Path, PurePosixPath
import signal
import sqlite3
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import native_run_status
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.qemu_batch_journal import BatchMember, BatchOperation, QemuBatchJournal
from chameleon.qemu_native_state import create_native_qemu_state, open_native_qemu_state
from test_native_namespace_recovery_cli import _write_protected_json
from test_qemu_native_state import _leave_hot_journal_under_lease
from test_qemu_udp_probe_batch_config import batch_document


_DEPLOYMENT = "d" * 64
_BOOT = "a35cf345-23f7-4bf5-a902-98211777bb41"
_OLDER = "e" * 32
_NEWER = "2" * 32
_LAB = Path("private-lab.json")
_TOPOLOGY = Path("reviewed-topology.json")
_ROSTER = (
    BatchMember("private", "receiver", "64fa0ef7-86d7-46dc-a068-feb7fd6af890"),
    BatchMember("private", "sender", "7cffe976-3ad0-44dc-bcdb-9df4fe84407b"),
)


class NativeRunStatusTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = self.root / "batch.sqlite3"
        self.journal = QemuBatchJournal(self.path, deployment_sha256=_DEPLOYMENT, members=_ROSTER)
        self.state = SimpleNamespace(deployment_sha256=_DEPLOYMENT)
        self.access = self.enterContext(patch.object(native_run_status, "open_native_qemu_state", return_value=nullcontext(
            SimpleNamespace(journal=self.journal),
        )))
        self.config = self.enterContext(patch.object(
            native_run_status, "load_native_udp_probe_batch_config", return_value=SimpleNamespace(state=self.state),
        ))

    def report(self, **changes):
        args = {"lab": _LAB, "profile": "udp-probe-batch", "operator_authorized": True}
        code, report = native_run_status.native_run_status_command(**(args | changes))
        self.assertEqual(code, 0, report)
        return report

    def retire(self, run_id):
        for state in self.journal.states(run_id):
            self.journal.mark_retired(state)
        self.journal.finish(run_id)

    def test_reads_idle_active_and_history_in_reservation_order_without_changing_files(self):
        initial = self.path.read_bytes()
        self.assertEqual(self.report(), {
            "ok": True, "schema_version": 1, "scope": "native-run-journal-status", "profile": "udp-probe-batch",
            "rollback_enabled": False, "deployment_sha256": _DEPLOYMENT, "status": "idle", "run_id": None,
            "active_run_id": None, "boot_id": None, "paused_only": None, "members": [],
        })
        self.access.assert_called_once_with(self.state, recover=False, operator_authorized=True)
        self.assertEqual(self.path.read_bytes(), initial)

        self.journal.reserve(_OLDER, _BOOT)
        self.retire(_OLDER)
        receiver, _sender = self.journal.reserve(_NEWER, _BOOT, paused_only=True)
        self.journal.begin(receiver, BatchOperation.START_PAUSED)
        committed = self.path.read_bytes()
        active = self.report()
        self.assertEqual((active["status"], active["run_id"], active["active_run_id"], active["boot_id"], active["paused_only"]),
                         ("pending", _NEWER, _NEWER, _BOOT, True))
        self.assertEqual(active["members"], [
            {"instance_id": "private", "machine_id": "receiver", "phase": "reserved", "pending_operation": "start-paused"},
            {"instance_id": "private", "machine_id": "sender", "phase": "reserved", "pending_operation": None},
        ])
        historical = self.report(run_id=_OLDER)
        self.assertEqual((historical["status"], historical["run_id"], historical["active_run_id"], historical["paused_only"]),
                         ("retired", _OLDER, _NEWER, False))
        self.assertEqual(self.path.read_bytes(), committed)

        self.retire(_NEWER)
        retired = self.path.read_bytes()
        latest = self.report()
        self.assertEqual((latest["status"], latest["run_id"], latest["active_run_id"], latest["paused_only"]),
                         ("retired", _NEWER, None, True))
        self.assertEqual(self.path.read_bytes(), retired)
        self.assertEqual(set(self.root.iterdir()), {self.path})

    def test_all_profiles_use_only_the_selected_configuration_and_same_state_lease(self):
        loaders = {
            "udp-probe": "load_native_udp_probe_config", "udp-probe-batch": "load_native_udp_probe_batch_config",
            "dns-frontend-study": "load_native_dns_frontend_config", "isolation-study": "load_native_isolation_config",
        }
        for profile, loader in loaders.items():
            with self.subTest(profile=profile), ExitStack() as stack:
                reads = {name: stack.enter_context(patch.object(native_run_status, name, return_value=SimpleNamespace(state=self.state)))
                         for name in loaders.values()}
                topology = _TOPOLOGY if profile == "udp-probe" else None
                report = self.report(profile=profile, topology=topology, rollback_interrupted_write=True)
                self.assertEqual((report["profile"], report["rollback_enabled"]), (profile, True))
                self.access.assert_called_with(self.state, recover=True, operator_authorized=True)
                reads[loader].assert_called_once_with(*((_TOPOLOGY, _LAB) if topology else (_LAB,)))
                for other, mock in reads.items():
                    if loader != other:
                        mock.assert_not_called()

    def test_invalid_options_refuse_before_config_or_state(self):
        for changes in (
            {"operator_authorized": False}, {"rollback_interrupted_write": 1}, {"profile": "unsupported"},
            {"profile": "udp-probe"}, {"topology": _TOPOLOGY}, {"run_id": "A" * 32},
        ):
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                self.report(**changes)
        self.config.assert_not_called()
        self.access.assert_not_called()

    def test_unknown_explicit_run_returns_failure_without_reporting_idle(self):
        baseline = self.path.read_bytes()
        code, report = native_run_status.native_run_status_command(
            lab=_LAB, profile="udp-probe-batch", run_id=_NEWER, operator_authorized=True,
        )
        self.assertEqual((code, report["ok"], report["rollback_enabled"]), (1, False, False))
        self.assertIn("no exact enrolled run", report["error"])
        self.assertEqual(self.path.read_bytes(), baseline)

    def test_historical_read_refuses_an_inconsistent_active_roster(self):
        self.journal.reserve(_OLDER, _BOOT)
        self.retire(_OLDER)
        self.journal.reserve(_NEWER, _BOOT)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE batch_members SET domain_uuid = ? WHERE run_id = ? AND machine_id = 'receiver'",
                       (_ROSTER[1].domain_uuid, _NEWER))
        changed = self.path.read_bytes()
        code, report = native_run_status.native_run_status_command(
            lab=_LAB, profile="udp-probe-batch", run_id=_OLDER, operator_authorized=True,
        )
        self.assertEqual((code, report["ok"]), (1, False))
        self.assertIn("roster or generation state is inconsistent", report["error"])
        self.assertEqual(self.path.read_bytes(), changed)


@unittest.skipUnless(
    sys.platform == "linux" and hasattr(os, "getresuid") and os.getuid() > 0 and os.getresuid() == (os.getuid(),) * 3,
    "requires an unprivileged Linux process with unchanged UID",
)
class NativeRunStatusLinuxTests(unittest.TestCase):
    def test_hot_rollback_recovers_the_original_run_and_pending_operation_without_reconciliation(self):
        root = Path(self.enterContext(TemporaryDirectory(dir="/tmp"))).resolve(strict=True)
        topology, document = batch_document()
        topology_path = root / "topology.json"
        _write_protected_json(topology_path, topology)
        members = []
        for pair in document["pairs"]:
            pair["topology"] = topology_path.as_posix()
            for role in ("sender", "receiver"):
                guest = pair[role]
                port = guest["port"]
                members.append(BatchMember(port["instance_id"], port["attachment"]["machine_id"], guest["domain_uuid"]))
        state = create_native_qemu_state(
            PurePosixPath(root / "state"), deployment_sha256=document["state"]["deployment_sha256"],
            members=tuple(members), operator_authorized=True,
        )
        document["state"].update(
            root=state.root.as_posix(), uid=state.uid, device=state.device,
            directory_inode=state.directory_inode, journal_inode=state.journal_inode,
        )
        document["policy"]["uid"] = state.uid
        lab = root / "lab.json"
        _write_protected_json(lab, document)
        with open_native_qemu_state(state, operator_authorized=True) as lease:
            journal = lease.journal
            first, *_ = journal.reserve(_NEWER, _BOOT, native_guard_required=True)
            journal.begin(first, BatchOperation.START_PAUSED)
            original = journal.states(_NEWER)

        database = Path(state.root) / "batch.sqlite3"
        sidecar = database.with_name("batch.sqlite3-journal")
        committed = database.read_bytes()
        spawn = get_context("spawn")
        caller, worker = spawn.Pipe()
        with caller, worker:
            child = spawn.Process(target=_leave_hot_journal_under_lease, args=(state, worker))
            child.start()
            worker.close()
            try:
                self.assertTrue(caller.poll(15), "The owned SQLite writer missed its readiness deadline")
                self.assertEqual(caller.recv(), "dirty")
                child.kill()
                child.join(15)
                self.assertEqual(child.exitcode, -signal.SIGKILL)
            finally:
                if child.is_alive():
                    child.kill()
                    child.join(15)
                child.close()

        dirty = database.read_bytes(), sidecar.read_bytes()
        self.assertNotEqual(dirty[0], committed)
        args = ["network", "status-native-run", "--lab", str(lab), "--profile", "udp-probe-batch", "--operator-authorized"]
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(main(args), 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertFalse(json.loads(stderr.getvalue())["ok"])
        self.assertEqual((database.read_bytes(), sidecar.read_bytes()), dirty)

        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(main([*args, "--rollback-interrupted-write"]), 0, stderr.getvalue())
        self.assertEqual(stderr.getvalue(), "")
        observed = json.loads(stdout.getvalue())
        self.assertEqual((observed["status"], observed["run_id"], observed["active_run_id"], observed["rollback_enabled"]),
                         ("pending", _NEWER, _NEWER, True))
        self.assertEqual([row["pending_operation"] for row in observed["members"]], ["start-paused", None, None, None])
        self.assertEqual(database.read_bytes(), committed)
        self.assertFalse(sidecar.exists())
        with open_native_qemu_state(state, operator_authorized=True) as lease:
            self.assertEqual(lease.journal.states(_NEWER), original)


if __name__ == "__main__":
    unittest.main()
