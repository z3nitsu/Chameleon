# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise native recovery against real namespace metadata and an owned journal."""

from contextlib import closing
from dataclasses import asdict, replace
import json
import os
from pathlib import Path, PurePosixPath
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.host_link_identity import pin_network_namespace
from chameleon.qemu_batch_journal import BatchMember, BatchPhase
from chameleon.qemu_native_state import create_native_qemu_state, open_native_qemu_state
from test_qemu_udp_probe_batch_config import batch_document


_RUN = "5" * 32


def _write_protected_json(path, value):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(value, stream)


@unittest.skipUnless(
    sys.platform == "linux" and getattr(os, "getuid", lambda: 0)() > 0 and hasattr(os, "getresuid"),
    "requires an unprivileged Linux account and native namespace metadata",
)
class NativeNamespaceRecoveryCliTests(unittest.TestCase):
    def test_retired_roster_stays_active_when_called_from_a_different_namespace(self):
        uid = os.getuid()
        if os.getresuid() != (uid,) * 3:
            self.skipTest("Requires unchanged real, effective and saved UID")
        with pin_network_namespace() as pinned:
            current = pinned.identity
        other_inode = current.inode + 1 if current.inode < (1 << 64) - 1 else current.inode - 1
        reserved = replace(current, inode=other_inode)

        root = Path(self.enterContext(TemporaryDirectory(dir="/tmp"))).resolve(strict=True)
        topology, document = batch_document()
        topology_path = root / "topology.json"
        _write_protected_json(topology_path, topology)
        members = []
        for pair in document["pairs"]:
            pair["topology"] = topology_path.as_posix()
            for role in ("sender", "receiver"):
                client = pair[role]
                port = client["port"]
                members.append(BatchMember(port["instance_id"], port["attachment"]["machine_id"], client["domain_uuid"]))
        state = create_native_qemu_state(
            PurePosixPath(root / "state"), deployment_sha256=document["state"]["deployment_sha256"],
            members=tuple(members), operator_authorized=True,
        )
        document["state"].update(
            root=state.root.as_posix(), uid=state.uid, device=state.device,
            directory_inode=state.directory_inode, journal_inode=state.journal_inode,
        )
        document["policy"]["uid"] = uid
        document["namespace"] = asdict(current)
        lab = root / "lab.json"
        _write_protected_json(lab, document)
        with open_native_qemu_state(state, operator_authorized=True) as lease:
            lease.journal.reserve(_RUN, reserved.boot_id, native_guard_required=True, native_namespace=reserved)
            for member in lease.journal.states(_RUN):
                lease.journal.mark_retired(member)
            expected = lease.journal.states(_RUN)

        journal = Path(state.root) / "batch.sqlite3"
        original = journal.read_bytes()

        def recover():
            return subprocess.run(
                [sys.executable, "-B", "-m", "chameleon", "network", "recover-udp-probe-batch", _RUN,
                 "--lab", str(lab), "--operator-authorized", "--cleanup-timeout", "3"],
                cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=10, check=False,
            )

        hold = recover()
        self.assertEqual(hold.returncode, 1, hold.stderr.decode(errors="replace"))
        self.assertEqual(hold.stdout, b"")
        report = json.loads(hold.stderr)
        self.assertEqual((report["ok"], report["run_id"]), (False, _RUN))
        self.assertIn("original network namespace", report["error"])
        self.assertEqual(journal.read_bytes(), original)
        self.assertEqual(set(journal.parent.iterdir()), {journal})
        with open_native_qemu_state(state, operator_authorized=True) as lease:
            self.assertEqual(lease.journal.active_run_id(), _RUN)
            self.assertEqual(lease.journal.native_namespace(_RUN), reserved)
            self.assertEqual(lease.journal.states(_RUN), expected)
        self.assertTrue(all(member.phase is BatchPhase.RETIRED and member.generation is None for member in expected))

        for mutation, params in (
            ("UPDATE batch_native_network_namespaces SET namespace_inode = ?", (str(current.inode),)),
            ("DELETE FROM batch_native_network_namespaces", ()),
        ):
            with self.subTest(mutation=mutation):
                with closing(sqlite3.connect(journal)) as db, db:
                    db.execute(mutation, params)
                damaged = journal.read_bytes()
                result = recover()
                self.assertEqual((result.returncode, result.stdout), (1, b""))
                self.assertIn("original reserved network namespace", json.loads(result.stderr)["error"])
                self.assertEqual(journal.read_bytes(), damaged)
                with open_native_qemu_state(state, operator_authorized=True) as lease:
                    self.assertEqual(lease.journal.active_run_id(), _RUN)
                    self.assertEqual(lease.journal.states(_RUN), expected)


if __name__ == "__main__":
    unittest.main()
