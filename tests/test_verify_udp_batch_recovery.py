# SPDX-License-Identifier: GPL-3.0-or-later
"""Read back pinned UDP qualification reports against synthetic retired guests."""

from contextlib import nullcontext, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path, PurePosixPath
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon.network_environment import validate_network_environment
from chameleon.qemu_batch_journal import BatchGeneration, BatchOperation, QemuBatchJournal
from chameleon.qemu_native_state import create_native_qemu_state, open_native_qemu_state
from chameleon.qemu_udp_peer_batch import _member, udp_paused_enrollment_sha256
from chameleon.qemu_udp_probe_batch_config import _batch_configuration, load_native_udp_probe_batch_config
from tools import qualify_udp_batch_recovery as recovery
from tools import qualify_udp_batch_timeout as timeout
from tools import verify_udp_batch_recovery as verify
from tools.udp_batch_recovery_journal import observe_resume_cut
from test_native_namespace_recovery_cli import _write_protected_json
from test_qemu_batch_journal import _GUARD
from test_qemu_udp_probe_batch_config import _TOPOLOGY, batch_document


def _retire(journal, config, acknowledged):
    run_id = ("a" if acknowledged else "b") * 32
    network = config.namespace
    first = _member(config.pairs[0].receiver)
    owners = journal.reserve(run_id, network.boot_id, native_guard_required=True, native_namespace=network)
    for index, owner in enumerate(owners, 1):
        intent = journal.begin(owner, BatchOperation.START_PAUSED)
        journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=network)
        guard = replace(_GUARD, boot_id=network.boot_id, pid=5000 + index, start_ticks=100 + index,
                        process_inode=300 + index, pidfd_inode=600 + index)
        generation = BatchGeneration(guard.pid, guard.start_ticks, f"{index:064x}")
        journal.record_native_guard(intent, identity=guard, argv_sha256=generation.argv_sha256)
        journal.acknowledge(intent, generation=generation)
    receiver = next(owner for owner in owners if owner.member == first)
    resume = journal.begin(receiver, BatchOperation.RESUME, native_namespace=network)
    if acknowledged:
        journal.acknowledge(resume)
    cut = observe_resume_cut(
        journal, run_id=run_id, namespace=network, first_receiver=first, acknowledged=acknowledged,
        enrollment_sha256=udp_paused_enrollment_sha256(config.state, config.pairs, policy=config.policy, namespace=network),
    )
    for state in journal.states(run_id):
        journal.mark_retired(state)
    journal.finish(run_id, native_namespace=network)
    return cut


def _report(cut):
    common = {
        "ok": True, "run_id": cut.run_id, "deployment_sha256": cut.deployment_sha256,
        "resume_cut": cut.to_dict(), "resume_cut_sha256": cut.sha256, "resumed_receiver": cut.first_receiver.instance_id,
        "member_count": len(cut.members), "retired": True, "packet_published": False, "original_process_absence_verified": True,
    }
    if cut.acknowledged:
        return common | {
            "scope": timeout._SCOPE, "outcome": "timed-out", "execution_deadline_ns": 100_000_000_000,
            "timeout_observed_ns": 100_000_000_001, "cleanup_started_ns": 100_000_000_002,
            "cleanup_deadline_ns": 110_000_000_002, "cleanup_finished_ns": 101_000_000_000,
        }
    return common | {
        "scope": recovery._SCOPE, "fault": recovery._FAULT,
        "idempotent_recovery": True, "kernel_release": "6.8.0", "python_version": "3.12.1",
    }


class VerifyUdpBatchRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(dir="/tmp" if sys.platform == "linux" else None))).resolve()
        self.lab = self.root / "lab.json"
        self.report = self.root / "report.json"
        self.topology, self.document = batch_document()
        self.config = _batch_configuration(self.document, {Path(_TOPOLOGY): validate_network_environment(self.topology)})

    def invoke(self, report, *, digest=None):
        raw = report if isinstance(report, bytes) else (json.dumps(report, sort_keys=True) + "\n").encode()
        self.report.write_bytes(raw)
        with redirect_stdout(StringIO()) as stdout:
            code = verify.main([
                "--report", str(self.report), "--report-sha256", digest or sha256(raw).hexdigest(),
                "--lab", str(self.lab), "--operator-authorized",
            ])
        return code, json.loads(stdout.getvalue())

    def check_success(self, cut):
        code, result = self.invoke(_report(cut))
        self.assertEqual(code, 0, result)
        self.assertIs(result["ok"], True)
        self.assertEqual(result["run_id"], cut.run_id)
        self.assertEqual(result["report_sha256"], sha256(self.report.read_bytes()).hexdigest())
        self.assertEqual(result["resume_cut_sha256"], cut.sha256)
        self.assertEqual(result["enrollment_sha256"], cut.enrollment_sha256)
        self.assertIs(result["acknowledged"], cut.acknowledged)
        self.assertIs(result["live_checks_performed"], False)

    @unittest.skipUnless(sys.platform == "linux" and os.getuid() > 0, "requires unprivileged Linux state storage")
    def test_protected_enrollment_and_journal_verify_both_reports_without_writes(self):
        state = create_native_qemu_state(
            PurePosixPath(self.root / "state"), deployment_sha256=self.config.state.deployment_sha256,
            members=self.config.state.members, operator_authorized=True,
        )
        topology = self.root / "topology.json"
        _write_protected_json(topology, self.topology)
        for pair in self.document["pairs"]:
            pair["topology"] = topology.as_posix()
        self.document["state"].update(root=state.root.as_posix(), uid=state.uid, device=state.device,
                                      directory_inode=state.directory_inode, journal_inode=state.journal_inode)
        self.document["policy"]["uid"] = state.uid
        _write_protected_json(self.lab, self.document)
        config = load_native_udp_probe_batch_config(self.lab)
        with open_native_qemu_state(state, operator_authorized=True) as lease:
            cuts = [_retire(lease.journal, config, mode) for mode in (False, True)]
        journal = Path(state.root) / "batch.sqlite3"
        original = journal.read_bytes()
        for cut in cuts:
            with self.subTest(acknowledged=cut.acknowledged):
                self.check_success(cut)
                pin = sha256(self.report.read_bytes()).hexdigest()
                result = subprocess.run(
                    [sys.executable, "-B", "-m", "tools.verify_udp_batch_recovery", "--report", str(self.report),
                     "--report-sha256", pin, "--lab", str(self.lab), "--operator-authorized"],
                    cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=15, check=False,
                )
                self.assertEqual(result.returncode, 0, (result.stderr, result.stdout))
                self.assertEqual(json.loads(result.stdout)["report_sha256"], pin)
                self.assertEqual(journal.read_bytes(), original)
                self.assertEqual(set(journal.parent.iterdir()), {journal})

    def test_authorization_is_required_before_reading_any_file(self):
        with patch.object(verify, "read_saved_report") as read, redirect_stdout(StringIO()) as stdout:
            code = verify.main(["--report", str(self.report), "--report-sha256", "a" * 64, "--lab", str(self.lab)])
        self.assertEqual(code, 1)
        self.assertIn("authorization", json.loads(stdout.getvalue())["error"])
        read.assert_not_called()

    def test_rejects_bad_bytes_contradictory_reports_and_rehashed_foreign_cuts(self):
        state = self.config.state
        journal = QemuBatchJournal(
            self.root / "batch.sqlite3", deployment_sha256=state.deployment_sha256, members=state.members,
        )
        self.enterContext(patch.object(verify, "load_native_udp_probe_batch_config", return_value=self.config))
        lease = nullcontext(SimpleNamespace(journal=journal))
        self.enterContext(patch.object(verify, "open_native_qemu_state", return_value=lease))
        pending, ack = (_retire(journal, self.config, mode) for mode in (False, True))
        self.check_success(pending)
        self.check_success(ack)
        crash = _report(pending)
        without_newline = sha256(json.dumps(crash, sort_keys=True).encode()).hexdigest()
        first, *others = pending.members
        changed = replace(first, guard=replace(first.guard, pidfd_inode=888))
        cases = {
            "invalid JSON": b"{",
            "duplicate property": b'{"ok":true,' + json.dumps(crash).encode()[1:],
            "integer boolean": crash | {"retired": 1},
            "boolean timestamp": _report(ack) | {"execution_deadline_ns": True},
            "stale count": crash | {"member_count": len(pending.members) + 1},
            "wrong report pin": crash,
            "extra field": crash | {"unexpected": True},
            "wrong cut pin": crash | {"resume_cut_sha256": "0" * 64},
            "incomplete": crash | {"original_process_absence_verified": False},
            "legacy": _report(replace(pending, namespace=None, enrollment_sha256=None)),
            "wrong enrollment": _report(replace(ack, enrollment_sha256="f" * 64)),
            "wrong guard": _report(replace(pending, members=(changed, *others))),
            "wrong namespace": _report(replace(pending, namespace=replace(pending.namespace, inode=99))),
            "wrong receiver": _report(replace(ack, first_receiver=_member(self.config.pairs[1].receiver))),
            "wrong cut phase": crash | {"resume_cut": ack.to_dict(), "resume_cut_sha256": ack.sha256, "run_id": ack.run_id},
            "late cleanup": _report(ack) | {"cleanup_finished_ns": 120_000_000_000},
            "impossible cleanup budget": _report(ack) | {"cleanup_deadline_ns": 110_500_000_002},
        }
        for case, report in cases.items():
            with self.subTest(case=case):
                code, result = self.invoke(report, digest=without_newline if case == "wrong report pin" else None)
                self.assertEqual(code, 1)
                self.assertIs(result["ok"], False)
                self.assertTrue(result["error"])
