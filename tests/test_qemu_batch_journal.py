# SPDX-License-Identifier: GPL-3.0-or-later
"""Durable QEMU batch ownership using temporary SQLite and synthetic identities."""

from contextlib import closing, contextmanager
from dataclasses import asdict, replace
from hashlib import sha256
import json
from multiprocessing import get_context
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import Mock, patch

from chameleon.controller import RecoveryRequired
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.paused_report import MAX_PAUSED_REPORT_BYTES, decode_paused_report, encode_paused_report
from chameleon.qemu_batch_journal import (
    NATIVE_PAUSED_REPORT_SCOPE, BatchGeneration, BatchIntent, BatchMember, BatchOperation, BatchPhase, QemuBatchJournal,
    DnsPacketPublicationReceipt,
)
from chameleon.qemu_guard_identity import QemuGuardIdentity


RUN = "a" * 32
NEXT_RUN = "b" * 32
DEPLOYMENT = "d" * 64
ENROLLMENT = "e" * 64
BOOT = "a35cf345-23f7-4bf5-a902-98211777bb41"
NEXT_BOOT = "0455bd96-dc07-4d30-8890-05925b28e307"
NATIVE_NAMESPACE = NetworkNamespaceIdentity(boot_id=BOOT, device=2**64 - 1, inode=2**64 - 2)
INGRESS = BatchMember("left", "analysis", "64fa0ef7-86d7-46dc-a068-feb7fd6af890")
SERVICE = BatchMember("left", "fixture", "7cffe976-3ad0-44dc-bcdb-9df4fe84407b")
SIBLING = BatchMember("right", "analysis", "b6bbea84-4653-4d49-a927-eba65319286f")
ROSTER = (SIBLING, SERVICE, INGRESS)
START = BatchOperation.START_PAUSED
RESUME = BatchOperation.RESUME
STOP = BatchOperation.STOP
_GUARD = QemuGuardIdentity(
    pid=60231, boot_id=BOOT, start_ticks=2**64 - 1, process_device=17, process_inode=322,
    pid_namespace_device=4, pid_namespace_inode=906, time_namespace_device=4, time_namespace_inode=907,
    proc_mount_device=17, proc_mount_inode=1, pidfd_device=28, pidfd_inode=2**32 + 712,
)
_GUARD_ARGV = "3" * 64
_LEGACY_NATIVE_RESERVATIONS = """CREATE TABLE batch_native_launch_reservations (
    run_id TEXT PRIMARY KEY NOT NULL REFERENCES batch_runs(run_id),
    protocol INTEGER NOT NULL CHECK (protocol = 1)
)"""
_LEGACY_DNS_SQL = """CREATE TABLE batch_dns_packet_publications (
    run_id TEXT PRIMARY KEY NOT NULL REFERENCES batch_runs(run_id),
    protocol INTEGER NOT NULL CHECK (protocol = 1),
    manifest_sha256 TEXT NOT NULL,
    directory_device TEXT NOT NULL,
    directory_inode TEXT NOT NULL,
    generations_sha256 TEXT NOT NULL
)"""


def _leave_dirty_sqlite_transaction(path, ready):
    with ready, closing(sqlite3.connect(path)) as db:
        assert db.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA cache_size=2")
        db.execute("PRAGMA cache_spill=1")
        db.execute("BEGIN IMMEDIATE")
        db.execute("UPDATE batch_enrollment SET deployment_sha256 = ?", ("9" * 64,))
        db.execute("UPDATE batch_members SET pending = NULL WHERE pending = 'start-paused'")
        db.execute("CREATE TABLE rollback_probe (block BLOB)")
        db.executemany("INSERT INTO rollback_probe VALUES (?)", [(bytes(8192),)] * 40)
        ready.send("dirty")
        Event().wait(30)


class QemuBatchJournalTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "qemu-batch.sqlite3"

    def open(self, *, members=ROSTER, digest=DEPLOYMENT, existing_only=False, **options):
        return QemuBatchJournal(self.path, deployment_sha256=digest, members=members, existing_only=existing_only, **options)

    def reserve(self, *, run_id=RUN, boot=BOOT, paused_only=False):
        self.open().reserve(run_id, boot, paused_only=paused_only)
        return tuple(state.owner for state in self.open().states(run_id))

    def read(self, owner):
        return next(state for state in self.open().states(owner.run_id) if state.owner == owner)

    def generation(self, owner, pid):
        return BatchGeneration(pid, 2**64 - 1, owner.launch_id * 2)

    def pause(self, owner, pid):
        generation = self.generation(owner, pid)
        self.open().acknowledge(self.open().begin(owner, START), generation=generation)
        return generation

    def paused_report(self, **changes):
        return {
            "version": 1, "scope": NATIVE_PAUSED_REPORT_SCOPE, "run_id": RUN, "deployment_sha256": DEPLOYMENT,
            "instances": [
                {"instance_id": "left", "environment_sha256": "6" * 64, "machine_ids": ["analysis", "fixture"]},
                {"instance_id": "right", "environment_sha256": "7" * 64, "machine_ids": ["analysis"]},
            ],
        } | changes

    def retire_paused(self, *, enrollment_sha256=None):
        owners = self.open().reserve(RUN, BOOT, paused_only=True, enrollment_sha256=enrollment_sha256)
        for index, owner in enumerate(owners, 8001):
            self.pause(owner, index)
        for owner in reversed(owners):
            self.open().acknowledge(self.open().begin(owner, STOP))
        return owners

    def finish_packet_run(self, *, members=ROSTER, run_id=RUN):
        journal = self.open(members=members)
        owners = journal.reserve(run_id, BOOT)
        generations = tuple((owner, self.generation(owner, pid)) for pid, owner in enumerate(owners, 8001))
        for owner, generation in generations:
            journal.acknowledge(journal.begin(owner, START), generation=generation)
        for owner in owners:
            journal.acknowledge(journal.begin(owner, RESUME))
        for owner in reversed(owners):
            journal.acknowledge(journal.begin(owner, STOP))
        journal.finish(run_id)
        return generations

    def seed_legacy_dns_publication(self, generations):
        roster = [(asdict(owner), asdict(generation)) for owner, generation in generations]
        digest = sha256(json.dumps(roster, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(_LEGACY_DNS_SQL)
            db.execute("INSERT INTO batch_dns_packet_publications VALUES (?, 1, ?, '0', '22', ?)", (RUN, "f" * 64, digest))

    def test_dns_publication_binds_exact_retired_generations_and_full_unsigned_identity(self):
        generations = self.finish_packet_run()
        journal = self.open(existing_only=True)
        old_database = self.path.read_bytes()
        self.assertIsNone(journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT))
        self.assertEqual(self.path.read_bytes(), old_database)
        binding = {"manifest_sha256": "f" * 64, "directory_device": 2**64 - 1, "directory_inode": 2**63 + 11}
        journal.record_dns_packet_publication(RUN, generations=generations[::-1], enrollment_sha256=ENROLLMENT, **binding)

        reopened = self.open(existing_only=True)
        original = self.path.read_bytes()
        self.assertEqual(reopened.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT),
                         DnsPacketPublicationReceipt(**binding, enrollment_verification="exact-enrollment"))
        self.assertIsNone(reopened.record_dns_packet_publication(RUN, generations=generations, enrollment_sha256=ENROLLMENT,
                                                                 **binding))
        with self.assertRaisesRegex(RecoveryRequired, "original guest generations or enrollment"):
            reopened.dns_packet_publication(RUN, enrollment_sha256="7" * 64)
        with self.assertRaisesRegex(RecoveryRequired, "legacy manifest pin cannot select"):
            reopened.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT, legacy_manifest_sha256=binding["manifest_sha256"])
        for changes in ({"directory_inode": 5}, {"enrollment_sha256": "7" * 64}, {"manifest_sha256": "2" * 64}):
            with self.subTest(changes=changes), self.assertRaisesRegex(RecoveryRequired, "different DNS packet publication"):
                reopened.record_dns_packet_publication(RUN, generations=generations,
                                                       **(binding | {"enrollment_sha256": ENROLLMENT} | changes))
        self.assertEqual(self.path.read_bytes(), original)

    def test_dns_publication_rejects_missing_duplicate_or_replaced_generations_and_active_run(self):
        generations = self.finish_packet_run()
        journal = self.open(existing_only=True)
        options = {"manifest_sha256": "f" * 64, "directory_device": 0, "directory_inode": 22}
        owner, generation = generations[0]
        for bad in (generations[:-1], (generations[1], *generations[1:]),
                    ((owner, replace(generation, start_ticks=43)), *generations[1:])):
            with self.subTest(bad=bad), self.assertRaises((ValueError, RecoveryRequired)):
                journal.record_dns_packet_publication(RUN, generations=bad, enrollment_sha256=ENROLLMENT, **options)
        self.assertIsNone(journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT))
        journal.reserve(NEXT_RUN, BOOT)
        with self.assertRaisesRegex(RecoveryRequired, "idle QEMU batch journal"):
            journal.record_dns_packet_publication(RUN, generations=generations, enrollment_sha256=ENROLLMENT, **options)
        with self.assertRaisesRegex(RecoveryRequired, "idle QEMU batch journal"):
            journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT)

    def test_publication_rejects_repeated_argument_digest_even_if_the_roster_and_receipt_agree(self):
        generations = self.finish_packet_run()
        digest = generations[0][1].argv_sha256
        repeated = tuple((owner, replace(generation, argv_sha256=digest)) for owner, generation in generations)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE batch_members SET argv_sha256 = ? WHERE run_id = ?", (digest, RUN))

        journal = self.open(existing_only=True)
        with self.assertRaisesRegex(RecoveryRequired, "argument digest"):
            journal.record_dns_packet_publication(
                RUN, manifest_sha256="f" * 64, directory_device=0, directory_inode=22,
                generations=repeated, enrollment_sha256=ENROLLMENT,
            )
        self.assertIsNone(journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT))
        self.seed_legacy_dns_publication(repeated)
        with self.assertRaisesRegex(RecoveryRequired, "argument digest"):
            journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT, legacy_manifest_sha256="f" * 64)

    def test_publication_rejects_reversed_ticks_even_when_retired_rows_match(self):
        generations = self.finish_packet_run()
        owner, last = generations[-1]
        last = replace(last, start_ticks=last.start_ticks - 1)
        reversed_ticks = (*generations[:-1], (owner, last))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE batch_members SET start_ticks = ? WHERE launch_id = ?", (str(last.start_ticks), owner.launch_id))

        journal = self.open(existing_only=True)
        with self.assertRaisesRegex(RecoveryRequired, "start ticks"):
            journal.record_dns_packet_publication(
                RUN, manifest_sha256="f" * 64, directory_device=0, directory_inode=22,
                generations=reversed_ticks, enrollment_sha256=ENROLLMENT,
            )
        self.assertIsNone(journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT))
        self.seed_legacy_dns_publication(reversed_ticks)
        with self.assertRaisesRegex(RecoveryRequired, "start ticks"):
            journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT, legacy_manifest_sha256="f" * 64)

    def guarded_roster(
        self, *, paused_only=False, repeated=False, reverse=False, other_namespace=None, network=None, marked=True,
        members=ROSTER, enrollment_sha256=None,
    ):
        journal = self.open(members=members)
        owners = journal.reserve(
            RUN, BOOT, native_guard_required=marked, paused_only=paused_only, native_namespace=network,
            enrollment_sha256=enrollment_sha256,
        )
        roster = []
        for index, owner in enumerate(owners):
            intent = journal.begin(owner, START)
            journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=network)
            guard = replace(_GUARD, pid=9000 + index, process_inode=900 + index, pidfd_inode=700 + index,
                            start_ticks=500 - index if reverse else 500)
            if other_namespace and index == len(owners) - 1:
                guard = replace(guard, **{other_namespace: 999})
            digest = _GUARD_ARGV if repeated else owner.launch_id * 2
            journal.record_native_guard(intent, identity=guard, argv_sha256=digest)
            generation = BatchGeneration(guard.pid, guard.start_ticks, digest)
            journal.acknowledge(intent, generation=generation)
            roster.append((owner, generation))
        return tuple(roster)

    def remove_guard(self, owner):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM batch_native_guard_dispatch WHERE launch_id = ?", (owner.launch_id,))

    def test_native_resume_rechecks_every_guard_before_storing_intent(self):
        roster = self.guarded_roster(network=NATIVE_NAMESPACE)
        journal = self.open(existing_only=True)
        journal.require_native_admission(RUN, tuple(reversed(roster)), native_namespace=NATIVE_NAMESPACE)
        with self.assertRaisesRegex(RecoveryRequired, "settled paused roster"):
            journal.require_native_admission(RUN, roster[:-1], native_namespace=NATIVE_NAMESPACE)
        with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
            journal.begin(roster[0][0], RESUME)
        journal.acknowledge(journal.begin(roster[0][0], RESUME, native_namespace=NATIVE_NAMESPACE))
        self.remove_guard(roster[-1][0])
        with self.assertRaisesRegex(RecoveryRequired, "guard receipt"):
            journal.begin(roster[1][0], RESUME, native_namespace=NATIVE_NAMESPACE)
        self.assertTrue(all(state.pending is None for state in journal.states(RUN)))

    def test_native_admission_and_resume_require_the_namespace_even_after_row_loss(self):
        for change in ("DELETE FROM batch_native_network_namespaces",
                       "UPDATE batch_native_network_namespaces SET namespace_inode = '1'"):
            with self.subTest(change=change):
                self.path = self.path.with_name(change[:6] + ".sqlite3")
                roster = self.guarded_roster(network=NATIVE_NAMESPACE)
                journal = self.open(existing_only=True)
                journal.require_native_admission(RUN, roster, native_namespace=NATIVE_NAMESPACE)
                journal.acknowledge(journal.begin(roster[0][0], RESUME, native_namespace=NATIVE_NAMESPACE))
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute(change)
                with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
                    journal.begin(roster[1][0], RESUME, native_namespace=NATIVE_NAMESPACE)
                self.assertTrue(all(state.pending is None for state in journal.states(RUN)))

    def test_missing_namespace_refuses_paused_admission_and_report(self):
        roster = self.guarded_roster(network=NATIVE_NAMESPACE, paused_only=True)
        journal = self.open(existing_only=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM batch_native_network_namespaces")
        with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
            journal.require_native_admission(RUN, roster, native_namespace=NATIVE_NAMESPACE)
        for owner, _ in roster:
            journal.acknowledge(journal.begin(owner, STOP))
        with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
            journal.finish(RUN, paused_report=encode_paused_report(self.paused_report()), native_namespace=NATIVE_NAMESPACE)
        self.assertEqual(journal.active_run_id(), RUN)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO batch_native_network_namespaces VALUES (?, 1, ?, ?)",
                       (RUN, str(NATIVE_NAMESPACE.device), str(NATIVE_NAMESPACE.inode)))
        journal.finish(RUN, native_namespace=NATIVE_NAMESPACE)
        self.assertIsNone(journal.paused_report(RUN))

    def test_native_resume_requires_one_pid_and_time_namespace(self):
        for field in ("pid_namespace_device", "pid_namespace_inode", "time_namespace_device", "time_namespace_inode"):
            with self.subTest(field=field):
                self.path = self.path.with_name(field + ".sqlite3")
                roster = self.guarded_roster(other_namespace=field)
                with self.assertRaisesRegex(RecoveryRequired, "PID and time namespaces"):
                    self.open(existing_only=True).begin(roster[0][0], RESUME)

    def test_resume_rejects_the_network_namespace_as_a_process_clock(self):
        network = NetworkNamespaceIdentity(boot_id=BOOT, device=_GUARD.time_namespace_device,
                                           inode=_GUARD.time_namespace_inode)
        roster = self.guarded_roster(network=network)
        with self.assertRaisesRegex(RecoveryRequired, "distinct from the network namespace"):
            self.open(existing_only=True).begin(roster[0][0], RESUME, native_namespace=network)

    def test_unmarked_guarded_launch_still_requires_a_complete_roster(self):
        roster = self.guarded_roster(marked=False)
        journal = self.open(existing_only=True)
        with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
            journal.require_native_admission(RUN, roster, native_namespace=NATIVE_NAMESPACE)
        journal.acknowledge(journal.begin(roster[0][0], RESUME))
        self.remove_guard(roster[1][0])
        with self.assertRaisesRegex(RecoveryRequired, "guard receipt"):
            journal.begin(roster[-1][0], RESUME)

    def test_native_resume_rejects_repeated_arguments_but_permits_stop(self):
        roster = self.guarded_roster(repeated=True)
        journal = self.open(existing_only=True)
        with self.assertRaisesRegex(RecoveryRequired, "argument digest"):
            journal.begin(roster[0][0], RESUME)
        for owner, _ in roster:
            journal.acknowledge(journal.begin(owner, STOP))
        journal.finish(RUN)
        self.assertIsNone(journal.active_run_id())

    def test_native_report_refuses_reversed_ticks_but_allows_report_free_finish(self):
        roster = self.guarded_roster(paused_only=True, reverse=True)
        journal = self.open(existing_only=True)
        for owner, _ in roster:
            journal.acknowledge(journal.begin(owner, STOP))
        with self.assertRaisesRegex(RecoveryRequired, "start ticks"):
            journal.finish(RUN, paused_report=encode_paused_report(self.paused_report()))
        self.assertEqual(journal.active_run_id(), RUN)
        journal.finish(RUN)
        self.assertIsNone(journal.paused_report(RUN))

    def test_native_report_readback_rechecks_guard_receipts(self):
        roster = self.guarded_roster(paused_only=True)
        journal = self.open(existing_only=True)
        for owner, _ in roster:
            journal.acknowledge(journal.begin(owner, STOP))
        encoded = encode_paused_report(self.paused_report())
        journal.finish(RUN, paused_report=encoded)
        self.assertEqual(journal.paused_report(RUN), (self.paused_report(), encoded[1]))
        self.assertEqual(journal.paused_report(RUN, native_namespace=NATIVE_NAMESPACE), (self.paused_report(), encoded[1]))
        self.remove_guard(roster[-1][0])
        with self.assertRaisesRegex(RecoveryRequired, "guard receipt"):
            journal.paused_report(RUN)

    def set_reserved_namespace(self, network):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM batch_native_network_namespaces WHERE run_id = ?", (RUN,))
            if network is not None:
                db.execute("INSERT INTO batch_native_network_namespaces VALUES (?, 1, ?, ?)",
                           (RUN, str(network.device), str(network.inode)))

    def test_native_paused_readback_rechecks_reserved_namespace(self):
        roster = self.guarded_roster(network=NATIVE_NAMESPACE, paused_only=True, enrollment_sha256=ENROLLMENT)
        journal = self.open(existing_only=True)
        for owner, _ in roster:
            journal.acknowledge(journal.begin(owner, STOP))
        report = self.paused_report(version=2, enrollment_sha256=ENROLLMENT)
        encoded = encode_paused_report(report)
        journal.finish(RUN, paused_report=encoded, native_namespace=NATIVE_NAMESPACE)
        self.assertEqual(journal.paused_report(RUN, native_namespace=NATIVE_NAMESPACE), (report, encoded[1]))
        for network in (replace(NATIVE_NAMESPACE, inode=1), None):
            with self.subTest(network=network):
                self.set_reserved_namespace(network)
                with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
                    journal.paused_report(RUN, native_namespace=NATIVE_NAMESPACE)

    def test_native_packet_publication_rechecks_reserved_namespace_on_write_retry_and_readback(self):
        members = (SERVICE, INGRESS)
        roster = self.guarded_roster(network=NATIVE_NAMESPACE, members=members)
        journal = self.open(members=members, existing_only=True)
        for owner, _ in roster:
            journal.acknowledge(journal.begin(owner, RESUME, native_namespace=NATIVE_NAMESPACE))
        for owner, _ in roster:
            journal.acknowledge(journal.begin(owner, STOP))
        journal.finish(RUN, native_namespace=NATIVE_NAMESPACE)
        scope = dict(enrollment_sha256=ENROLLMENT, native_namespace=NATIVE_NAMESPACE)
        binding = dict(manifest_sha256="f" * 64, directory_device=0, directory_inode=22, generations=roster)
        for record, read in (
            (journal.record_dns_packet_publication, journal.dns_packet_publication),
            (journal.record_isolation_packet_publication, journal.isolation_packet_publication),
            (journal.record_udp_batch_packet_publication, journal.udp_batch_packet_publication),
            (journal.record_udp_probe_packet_publication, journal.udp_probe_packet_publication),
        ):
            for retry in (False, True):
                for network in (replace(NATIVE_NAMESPACE, inode=1), None):
                    with self.subTest(kind=read.__name__, retry=retry, network=network):
                        self.set_reserved_namespace(network)
                        with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
                            record(RUN, **scope, **binding)
                        if retry:
                            with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
                                read(RUN, **scope)
                self.set_reserved_namespace(NATIVE_NAMESPACE)
                if not retry:
                    self.assertIsNone(read(RUN, **scope))
                record(RUN, **scope, **binding)
                self.assertIsNotNone(read(RUN, **scope))

    def test_native_publication_rechecks_guards_on_write_and_readback(self):
        roster = self.guarded_roster(network=NATIVE_NAMESPACE)
        journal = self.open(existing_only=True)
        for owner, _ in roster:
            journal.acknowledge(journal.begin(owner, RESUME, native_namespace=NATIVE_NAMESPACE))
        for owner, _ in roster:
            journal.acknowledge(journal.begin(owner, STOP))
        journal.finish(RUN, native_namespace=NATIVE_NAMESPACE)
        options = dict(manifest_sha256="f" * 64, directory_device=0, directory_inode=22,
                       generations=roster, enrollment_sha256=ENROLLMENT, native_namespace=NATIVE_NAMESPACE)
        journal.record_dns_packet_publication(RUN, **options)
        self.assertIsNotNone(journal.dns_packet_publication(
            RUN, enrollment_sha256=ENROLLMENT, native_namespace=NATIVE_NAMESPACE,
        ))
        self.remove_guard(roster[-1][0])
        with self.assertRaisesRegex(RecoveryRequired, "guard receipt"):
            journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT, native_namespace=NATIVE_NAMESPACE)
        with self.assertRaisesRegex(RecoveryRequired, "guard receipt"):
            journal.record_dns_packet_publication(RUN, **options)

    def test_dns_publication_refuses_a_finished_paused_only_run(self):
        owners = self.retire_paused()
        journal = self.open(existing_only=True)
        journal.finish(RUN)
        generations = tuple((owner, self.read(owner).generation) for owner in owners)
        with self.assertRaisesRegex(RecoveryRequired, "without a paused-only reservation"):
            journal.record_dns_packet_publication(
                RUN, manifest_sha256="f" * 64, directory_device=0, directory_inode=22, generations=generations,
                enrollment_sha256=ENROLLMENT,
            )
        with self.assertRaisesRegex(RecoveryRequired, "without a paused-only reservation"):
            journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT)

    def test_dns_publication_rejects_noncanonical_rows_and_drift_of_original_generation(self):
        generations = self.finish_packet_run()
        journal = self.open(existing_only=True)
        journal.record_dns_packet_publication(
            RUN, manifest_sha256="f" * 64, directory_device=0, directory_inode=22, generations=generations,
            enrollment_sha256=ENROLLMENT,
        )
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE batch_dns_packet_publications_v2 SET directory_inode = '022' WHERE run_id = ?", (RUN,))
        with self.assertRaisesRegex(RecoveryRequired, "receipt is invalid"):
            journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE batch_dns_packet_publications_v2 SET directory_inode = '22' WHERE run_id = ?", (RUN,))
            db.execute("UPDATE batch_members SET start_ticks = '1' WHERE launch_id = ?", (generations[0][0].launch_id,))
        with self.assertRaisesRegex(RecoveryRequired, "differs from its original guest generations"):
            journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT)

    def test_dns_publication_refuses_an_unexpected_schema_without_migrating_it(self):
        self.finish_packet_run()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE BATCH_DNS_PACKET_PUBLICATIONS (run_id TEXT)")
        original = self.path.read_bytes()
        with self.assertRaisesRegex(RecoveryRequired, "schema differs from enrollment"):
            self.open(existing_only=True).dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT)
        self.assertEqual(self.path.read_bytes(), original)

    def test_dns_publication_legacy_requires_the_exact_manifest_and_never_upgrades_its_row(self):
        generations = self.finish_packet_run()
        self.seed_legacy_dns_publication(generations)
        journal = self.open(existing_only=True)
        original = self.path.read_bytes()
        expected = DnsPacketPublicationReceipt("f" * 64, 0, 22, "legacy-generations-only")
        with self.assertRaisesRegex(RecoveryRequired, "requires its explicit original manifest"):
            journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT)
        with self.assertRaisesRegex(RecoveryRequired, "manifest differs"):
            journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT, legacy_manifest_sha256="4" * 64)
        with self.assertRaisesRegex(ValueError, "legacy DNS packet manifest SHA-256"):
            journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT, legacy_manifest_sha256="F" * 64)
        self.assertEqual(journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT, legacy_manifest_sha256="f" * 64), expected)
        self.assertEqual(journal.dns_packet_publication(
            RUN, enrollment_sha256=ENROLLMENT, legacy_manifest_sha256="f" * 64, native_namespace=NATIVE_NAMESPACE,
        ), expected)
        with self.assertRaisesRegex(RecoveryRequired, "legacy DNS packet publication is already bound"):
            journal.record_dns_packet_publication(
                RUN, manifest_sha256="f" * 64, directory_device=0, directory_inode=22, generations=generations,
                enrollment_sha256=ENROLLMENT,
            )
        self.assertEqual(self.path.read_bytes(), original)

        newer = self.finish_packet_run(run_id=NEXT_RUN)
        journal.record_dns_packet_publication(
            NEXT_RUN, manifest_sha256="8" * 64, directory_device=1, directory_inode=23, generations=newer,
            enrollment_sha256=ENROLLMENT,
        )
        self.assertEqual(journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT, legacy_manifest_sha256="f" * 64), expected)
        self.assertEqual(journal.dns_packet_publication(NEXT_RUN, enrollment_sha256=ENROLLMENT),
                         DnsPacketPublicationReceipt("8" * 64, 1, 23, "exact-enrollment"))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE batch_members SET start_ticks='1' WHERE launch_id=?", (generations[0][0].launch_id,))
        with self.assertRaisesRegex(RecoveryRequired, "original guest generations"):
            journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT, legacy_manifest_sha256="f" * 64)

    def test_dns_publication_rejects_invalid_enrollment_protocol_and_competing_legacy_receipt(self):
        generations = self.finish_packet_run()
        journal = self.open(existing_only=True)
        options = {"manifest_sha256": "4" * 64, "directory_device": 0, "directory_inode": 22, "generations": generations}
        original = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "DNS enrollment digest"):
            journal.record_dns_packet_publication(RUN, enrollment_sha256="A" * 64, **options)
        with self.assertRaisesRegex(ValueError, "DNS enrollment digest"):
            journal.dns_packet_publication(RUN, enrollment_sha256="A" * 64)
        self.assertEqual(self.path.read_bytes(), original)

        journal.record_dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT, **options)
        with closing(sqlite3.connect(self.path)) as db, db:
            self.assertEqual(db.execute("SELECT protocol FROM batch_dns_packet_publications_v2").fetchone(), (2,))
            db.execute("PRAGMA ignore_check_constraints = ON")
            db.execute("UPDATE batch_dns_packet_publications_v2 SET protocol=1 WHERE run_id=?", (RUN,))
        corrupt = self.path.read_bytes()
        with self.assertRaisesRegex(RecoveryRequired, "receipt is invalid"):
            journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT)
        with self.assertRaisesRegex(RecoveryRequired, "receipt is invalid"):
            journal.record_dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT, **options)
        self.assertEqual(self.path.read_bytes(), corrupt)

        self.seed_legacy_dns_publication(generations)
        for pin in (None, "f" * 64):
            with self.subTest(pin=pin), self.assertRaisesRegex(RecoveryRequired, "conflicting DNS packet publication"):
                journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT, legacy_manifest_sha256=pin)

    def test_isolation_publication_binds_enrollment_separately_from_dns_without_mutating_reads(self):
        generations = self.finish_packet_run()
        journal = self.open(existing_only=True)
        original = self.path.read_bytes()
        self.assertIsNone(journal.isolation_packet_publication(RUN, enrollment_sha256=ENROLLMENT))
        self.assertEqual(self.path.read_bytes(), original)

        dns = {"manifest_sha256": "f" * 64, "directory_device": 0, "directory_inode": 22}
        journal.record_dns_packet_publication(RUN, generations=generations, enrollment_sha256=ENROLLMENT, **dns)
        self.assertIsNone(journal.isolation_packet_publication(RUN, enrollment_sha256=ENROLLMENT))
        binding = {"manifest_sha256": "4" * 64, "directory_device": 2**64 - 1, "directory_inode": 2**63 + 11}
        journal.record_isolation_packet_publication(
            RUN, generations=generations[::-1], enrollment_sha256=ENROLLMENT, **binding,
        )

        reopened = self.open(existing_only=True)
        persisted = self.path.read_bytes()
        expected = (binding["manifest_sha256"], binding["directory_device"], binding["directory_inode"])
        self.assertEqual(reopened.isolation_packet_publication(RUN, enrollment_sha256=ENROLLMENT), expected)
        self.assertEqual(reopened.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT),
                         DnsPacketPublicationReceipt("f" * 64, 0, 22, "exact-enrollment"))
        reopened.record_isolation_packet_publication(RUN, generations=generations, enrollment_sha256=ENROLLMENT, **binding)
        with self.assertRaisesRegex(RecoveryRequired, "original guest generations or enrollment"):
            reopened.isolation_packet_publication(RUN, enrollment_sha256="7" * 64)
        for changed in ({"enrollment_sha256": "7" * 64}, {"directory_inode": 5}, {"manifest_sha256": "6" * 64}):
            with self.subTest(changed=changed), self.assertRaisesRegex(RecoveryRequired, "different isolation packet"):
                reopened.record_isolation_packet_publication(
                    RUN, generations=generations, **(binding | {"enrollment_sha256": ENROLLMENT} | changed),
                )
        self.assertEqual(self.path.read_bytes(), persisted)

    def test_isolation_publication_requires_original_generation_and_valid_enrollment(self):
        generations = self.finish_packet_run()
        journal = self.open(existing_only=True)
        options = {"manifest_sha256": "4" * 64, "directory_device": 0, "directory_inode": 22}
        original = self.path.read_bytes()
        owner, generation = generations[0]
        bad = ((owner, replace(generation, start_ticks=43)), *generations[1:])
        with self.assertRaisesRegex(RecoveryRequired, "guest generations differ"):
            journal.record_isolation_packet_publication(RUN, generations=bad, enrollment_sha256=ENROLLMENT, **options)
        with self.assertRaisesRegex(ValueError, "isolation enrollment digest"):
            journal.record_isolation_packet_publication(RUN, generations=generations, enrollment_sha256="A" * 64, **options)
        self.assertEqual(self.path.read_bytes(), original)
        journal.record_isolation_packet_publication(RUN, generations=generations, enrollment_sha256=ENROLLMENT, **options)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE batch_members SET start_ticks = '43' WHERE launch_id = ?", (owner.launch_id,))
        with self.assertRaisesRegex(RecoveryRequired, "original guest generations or enrollment"):
            journal.isolation_packet_publication(RUN, enrollment_sha256=ENROLLMENT)

    def test_scoped_packet_publication_requires_no_active_run_and_no_paused_only_marker(self):
        owners = self.retire_paused()
        journal = self.open(existing_only=True)
        generations = tuple((owner, self.read(owner).generation) for owner in owners)
        options = {
            "manifest_sha256": "4" * 64, "directory_device": 0, "directory_inode": 22,
            "enrollment_sha256": ENROLLMENT, "generations": generations,
        }
        for phase, reason in (("active", "idle QEMU batch journal"), ("finished", "without a paused-only reservation")):
            for kind, record, observe in (
                ("isolation", journal.record_isolation_packet_publication, journal.isolation_packet_publication),
                ("UDP batch", journal.record_udp_batch_packet_publication, journal.udp_batch_packet_publication),
                ("UDP probe", journal.record_udp_probe_packet_publication, journal.udp_probe_packet_publication),
            ):
                with self.subTest(phase=phase, kind=kind):
                    with self.assertRaisesRegex(RecoveryRequired, reason):
                        record(RUN, **options)
                    with self.assertRaisesRegex(RecoveryRequired, reason):
                        observe(RUN, enrollment_sha256=ENROLLMENT)
            if phase == "active":
                journal.finish(RUN)

    def test_udp_batch_publication_is_idempotent_and_refuses_different_bound_inputs(self):
        generations = self.finish_packet_run()
        journal = self.open(existing_only=True)
        original = self.path.read_bytes()
        self.assertIsNone(journal.udp_batch_packet_publication(RUN, enrollment_sha256=ENROLLMENT))
        self.assertEqual(self.path.read_bytes(), original)

        options = {"manifest_sha256": "4" * 64, "directory_device": 2**64 - 1, "directory_inode": 2**63 + 11}
        journal.record_udp_batch_packet_publication(
            RUN, generations=generations[::-1], enrollment_sha256=ENROLLMENT, **options,
        )
        reopened = self.open(existing_only=True)
        persisted = self.path.read_bytes()
        self.assertEqual(reopened.udp_batch_packet_publication(RUN, enrollment_sha256=ENROLLMENT), tuple(options.values()))
        reopened.record_udp_batch_packet_publication(RUN, generations=generations, enrollment_sha256=ENROLLMENT, **options)
        with self.assertRaisesRegex(RecoveryRequired, "original guest generations or enrollment"):
            reopened.udp_batch_packet_publication(RUN, enrollment_sha256="7" * 64)
        with self.assertRaisesRegex(ValueError, "UDP batch enrollment digest"):
            reopened.udp_batch_packet_publication(RUN, enrollment_sha256="A" * 64)
        owner, generation = generations[0]
        changed_generations = ((owner, replace(generation, start_ticks=43)), *generations[1:])
        for changes, error, reason in (
            ({"generations": changed_generations}, RecoveryRequired, "guest generations differ"),
            ({"directory_inode": 32}, RecoveryRequired, "different UDP batch packet"),
            ({"enrollment_sha256": "7" * 64}, RecoveryRequired, "different UDP batch packet"),
            ({"directory_device": True}, ValueError, "bounded directory identity"),
            ({"enrollment_sha256": "A" * 64}, ValueError, "UDP batch enrollment digest"),
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(error, reason):
                reopened.record_udp_batch_packet_publication(
                    RUN, **(options | {"generations": generations, "enrollment_sha256": ENROLLMENT} | changes),
                )
        self.assertEqual(self.path.read_bytes(), persisted)

    def test_udp_batch_publication_refuses_isolation_or_dns_receipts_for_the_same_run(self):
        generations = self.finish_packet_run()
        journal = self.open(existing_only=True)
        options = {"manifest_sha256": "4" * 64, "directory_device": 0, "directory_inode": 22}
        journal.record_dns_packet_publication(RUN, generations=generations, enrollment_sha256=ENROLLMENT, **options)
        journal.record_isolation_packet_publication(RUN, generations=generations, enrollment_sha256=ENROLLMENT, **options)
        original = self.path.read_bytes()
        self.assertIsNone(journal.udp_batch_packet_publication(RUN, enrollment_sha256=ENROLLMENT))
        self.assertEqual(self.path.read_bytes(), original)

        journal.record_udp_batch_packet_publication(RUN, generations=generations, enrollment_sha256=ENROLLMENT, **options)
        with closing(sqlite3.connect(self.path)) as db:
            for table in ("batch_dns_packet_publications_v2", "batch_isolation_packet_publications"):
                with self.subTest(table=table):
                    with db:
                        digest, = db.execute(f"SELECT generations_sha256 FROM {table} WHERE run_id = ?", (RUN,)).fetchone()
                        db.execute("UPDATE batch_udp_batch_packet_publications SET generations_sha256 = ? WHERE run_id = ?",
                                   (digest, RUN))
                    with self.assertRaisesRegex(RecoveryRequired, "original guest generations or enrollment"):
                        journal.udp_batch_packet_publication(RUN, enrollment_sha256=ENROLLMENT)
        self.assertEqual(journal.dns_packet_publication(RUN, enrollment_sha256=ENROLLMENT),
                         DnsPacketPublicationReceipt("4" * 64, 0, 22, "exact-enrollment"))
        self.assertEqual(journal.isolation_packet_publication(RUN, enrollment_sha256=ENROLLMENT), ("4" * 64, 0, 22))

    def test_single_udp_publication_is_idempotent_and_distinct_from_udp_batch(self):
        members = (SERVICE, INGRESS)
        generations = self.finish_packet_run(members=members)
        journal = self.open(members=members, existing_only=True)
        options = {"manifest_sha256": "4" * 64, "directory_device": 2**64 - 1, "directory_inode": 2**63 + 11}
        journal.record_udp_batch_packet_publication(RUN, generations=generations, enrollment_sha256=ENROLLMENT, **options)
        old_database = self.path.read_bytes()
        self.assertIsNone(journal.udp_probe_packet_publication(RUN, enrollment_sha256=ENROLLMENT))
        self.assertEqual(self.path.read_bytes(), old_database)

        journal.record_udp_probe_packet_publication(RUN, generations=generations[::-1], enrollment_sha256=ENROLLMENT, **options)
        reopened = self.open(members=members, existing_only=True)
        original = self.path.read_bytes()
        expected = (options["manifest_sha256"], options["directory_device"], options["directory_inode"])
        self.assertEqual(reopened.udp_probe_packet_publication(RUN, enrollment_sha256=ENROLLMENT), expected)
        reopened.record_udp_probe_packet_publication(RUN, generations=generations, enrollment_sha256=ENROLLMENT, **options)
        with self.assertRaisesRegex(RecoveryRequired, "original guest generations or enrollment"):
            reopened.udp_probe_packet_publication(RUN, enrollment_sha256="7" * 64)
        with self.assertRaisesRegex(ValueError, "UDP probe enrollment digest"):
            reopened.udp_probe_packet_publication(RUN, enrollment_sha256="A" * 64)
        with self.assertRaisesRegex(RecoveryRequired, "different UDP probe packet publication"):
            reopened.record_udp_probe_packet_publication(
                RUN, generations=generations, enrollment_sha256=ENROLLMENT, **(options | {"directory_inode": 32}),
            )
        self.assertEqual(self.path.read_bytes(), original)

        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE batch_udp_probe_packet_publications SET generations_sha256 = ("
                       "SELECT generations_sha256 FROM batch_udp_batch_packet_publications WHERE run_id = ?) WHERE run_id = ?",
                       (RUN, RUN))
        changed = self.path.read_bytes()
        with self.assertRaisesRegex(RecoveryRequired, "original guest generations or enrollment"):
            reopened.udp_probe_packet_publication(RUN, enrollment_sha256=ENROLLMENT)
        self.assertEqual(reopened.udp_batch_packet_publication(RUN, enrollment_sha256=ENROLLMENT), expected)
        self.assertEqual(self.path.read_bytes(), changed)

    def test_single_udp_publication_refuses_a_finished_three_guest_run(self):
        generations = self.finish_packet_run()
        journal = self.open(existing_only=True)
        original = self.path.read_bytes()
        with self.assertRaisesRegex(RecoveryRequired, "exactly two retired guests"):
            journal.record_udp_probe_packet_publication(
                RUN, generations=generations, enrollment_sha256=ENROLLMENT,
                manifest_sha256="4" * 64, directory_device=0, directory_inode=22,
            )
        with self.assertRaisesRegex(RecoveryRequired, "exactly two retired guests"):
            journal.udp_probe_packet_publication(RUN, enrollment_sha256=ENROLLMENT)
        self.assertEqual(self.path.read_bytes(), original)

    def test_paused_reservation_cannot_change_mode_and_sqlite_fences_an_older_resume_writer(self):
        owners = self.reserve(paused_only=True)
        self.assertEqual(self.reserve(paused_only=True), owners)
        with self.assertRaisesRegex(RecoveryRequired, "different launch mode"):
            self.reserve()
        for index, owner in enumerate(owners, 8001):
            self.pause(owner, index)
        reopened = self.open(existing_only=True)
        with self.assertRaisesRegex(RecoveryRequired, "forbids resume"):
            reopened.begin(owners[0], RESUME)
        before = reopened.states(RUN)
        with closing(sqlite3.connect(self.path)) as old_writer, old_writer:
            old_writer.execute("PRAGMA trusted_schema = OFF")
            for statement in (
                "UPDATE batch_members SET pending='resume' WHERE launch_id=?",
                "UPDATE batch_members SET phase='running', pending=NULL WHERE launch_id=?",
            ):
                with self.subTest(statement=statement), self.assertRaisesRegex(sqlite3.IntegrityError, "forbids resume"):
                    old_writer.execute(statement, (owners[0].launch_id,))
        self.assertEqual(reopened.states(RUN), before)
        for owner in owners:
            reopened.acknowledge(reopened.begin(owner, STOP))
        reopened.finish(RUN)
        self.assertIsNone(reopened.paused_report(RUN))

        normal = self.reserve(run_id=NEXT_RUN)
        with self.assertRaisesRegex(RecoveryRequired, "different launch mode"):
            self.reserve(run_id=NEXT_RUN, paused_only=True)
        for index, owner in enumerate(normal, 8001):
            self.pause(owner, index)
        reopened.acknowledge(reopened.begin(normal[0], RESUME))
        self.assertIs(self.read(normal[0]).phase, BatchPhase.RUNNING)

    def test_report_binds_finished_run_deployment_and_qualified_roster_across_reopen(self):
        owners = self.retire_paused()
        journal = self.open(existing_only=True)
        self.assertEqual(journal.deployment_sha256, DEPLOYMENT)
        with self.assertRaisesRegex(RecoveryRequired, "finished run"):
            journal.paused_report(RUN)
        report = self.paused_report()
        for wrong in (
            report | {"version": True}, report | {"run_id": NEXT_RUN}, report | {"deployment_sha256": "f" * 64},
            report | {"instances": list(reversed(report["instances"]))},
            report | {"instances": [{"instance_id": "left", "machine_ids": ["fixture", "analysis"]}]},
        ):
            with self.subTest(wrong=wrong), self.assertRaises(RecoveryRequired):
                journal.finish(RUN, paused_report=encode_paused_report(wrong))
            self.assertEqual(journal.active_run_id(), RUN)
        encoded = encode_paused_report(report)
        journal.finish(RUN, paused_report=encoded)
        reopened = self.open(existing_only=True)
        self.assertIsNone(reopened.active_run_id())
        self.assertEqual(reopened.paused_report(RUN), (report, encoded[1]))
        self.assertEqual(tuple(state.owner for state in reopened.states(RUN)), owners)
        reopened.finish(RUN, paused_report=encoded)
        reopened.finish(RUN)
        changed = report | {"instances": [report["instances"][0] | {"environment_sha256": "8" * 64}, report["instances"][1]]}
        with self.assertRaisesRegex(RecoveryRequired, "finished QEMU run"):
            reopened.finish(RUN, paused_report=encode_paused_report(changed))
        self.assertEqual(reopened.paused_report(RUN), (report, encoded[1]))

    def test_paused_enrollment_cannot_be_added_to_active_legacy_or_removed_from_new_run(self):
        journal = self.open()
        with self.assertRaisesRegex(ValueError, "requires paused-only mode"):
            journal.reserve(RUN, BOOT, enrollment_sha256=ENROLLMENT)
        with self.assertRaisesRegex(ValueError, "paused enrollment digest"):
            journal.reserve(RUN, BOOT, paused_only=True, enrollment_sha256="E" * 64)
        self.assertIsNone(journal.active_run_id())

        journal.reserve(RUN, BOOT, paused_only=True)
        with self.assertRaisesRegex(RecoveryRequired, "different paused enrollment"):
            journal.reserve(RUN, BOOT, paused_only=True, enrollment_sha256=ENROLLMENT)
        for state in journal.states(RUN):
            journal.mark_retired(state)
        journal.finish(RUN)
        self.assertIsNone(journal.paused_report(RUN))

        new = journal.reserve(NEXT_RUN, BOOT, paused_only=True, enrollment_sha256=ENROLLMENT)
        reopened = self.open(existing_only=True)
        for digest in (None, "f" * 64):
            with self.subTest(digest=digest), self.assertRaisesRegex(RecoveryRequired, "different paused enrollment"):
                reopened.reserve(NEXT_RUN, BOOT, paused_only=True, enrollment_sha256=digest)
        self.assertEqual(reopened.reserve(NEXT_RUN, BOOT, paused_only=True, enrollment_sha256=ENROLLMENT), new)
        for state in reopened.states(NEXT_RUN):
            reopened.mark_retired(state)
        reopened.finish(NEXT_RUN)
        self.assertIsNone(reopened.paused_report(NEXT_RUN))

    def test_native_namespace_binds_original_boot_and_exact_unsigned_identity_for_finish(self):
        journal = self.open()
        with self.assertRaisesRegex(ValueError, "guarded reservation"):
            journal.reserve(RUN, BOOT, native_namespace=NATIVE_NAMESPACE)
        with self.assertRaisesRegex(ValueError, "original host boot"):
            journal.reserve(RUN, NEXT_BOOT, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)
        self.assertIsNone(journal.active_run_id())

        owners = journal.reserve(RUN, BOOT, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)
        reopened = self.open(existing_only=True)
        self.assertEqual(reopened.native_namespace(RUN), NATIVE_NAMESPACE)
        self.assertEqual(reopened.reserve(RUN, BOOT, native_guard_required=True, native_namespace=NATIVE_NAMESPACE), owners)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute(
                "SELECT namespace_device, typeof(namespace_device), namespace_inode, typeof(namespace_inode) "
                "FROM batch_native_network_namespaces WHERE run_id=?", (RUN,),
            ).fetchone(), (str(NATIVE_NAMESPACE.device), "text", str(NATIVE_NAMESPACE.inode), "text"))
        foreign = replace(NATIVE_NAMESPACE, inode=NATIVE_NAMESPACE.inode - 1)
        for scope in (None, foreign):
            with self.subTest(scope=scope), self.assertRaisesRegex(RecoveryRequired, "different native network namespace"):
                reopened.reserve(RUN, BOOT, native_guard_required=True, native_namespace=scope)

        for state in reopened.states(RUN):
            reopened.mark_retired(state)
        for scope in (None, foreign, replace(NATIVE_NAMESPACE, boot_id=NEXT_BOOT)):
            with self.subTest(scope=scope), self.assertRaisesRegex(RecoveryRequired, "original (host boot|reserved network namespace)"):
                reopened.finish(RUN, native_namespace=scope)
            self.assertEqual(reopened.active_run_id(), RUN)
        reopened.finish(RUN, native_namespace=NATIVE_NAMESPACE)
        self.assertIsNone(reopened.active_run_id())
        self.assertEqual(reopened.native_namespace(RUN), NATIVE_NAMESPACE)
        with self.assertRaisesRegex(RecoveryRequired, "original reserved network namespace"):
            reopened.finish(RUN, native_namespace=foreign)
        reopened.finish(RUN, native_namespace=NATIVE_NAMESPACE)
        reopened.require_finished_run(RUN, native_namespace=NATIVE_NAMESPACE)
        with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
            reopened.require_finished_run(RUN)
        reopened.reserve(NEXT_RUN, BOOT)
        with self.assertRaisesRegex(RecoveryRequired, "idle journal"):
            reopened.require_finished_run(RUN, native_namespace=NATIVE_NAMESPACE)

    def test_scoped_start_checks_the_namespace_without_consuming_a_mismatched_claim(self):
        journal = self.open()
        owner = journal.reserve(RUN, BOOT, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)[0]
        intent = journal.begin(owner, START)
        foreign = replace(NATIVE_NAMESPACE, inode=NATIVE_NAMESPACE.inode - 1)
        reopened = self.open(existing_only=True)
        for scope in (None, foreign, replace(NATIVE_NAMESPACE, boot_id=NEXT_BOOT)):
            with self.subTest(scope=scope), self.assertRaisesRegex(RecoveryRequired, "original (host boot|reserved network namespace)"):
                reopened.claim_start_dispatch(intent, native_guard_required=True, native_namespace=scope)
            self.assertIsNone(reopened.native_guard_dispatch(owner))
        reopened.claim_start_dispatch(intent, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)
        self.assertIsNotNone(reopened.native_guard_dispatch(owner))
        with self.assertRaisesRegex(RecoveryRequired, "already consumed"):
            reopened.claim_start_dispatch(intent, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)

    def test_missing_network_reservation_cannot_authorize_a_scoped_start_or_consume_its_claim(self):
        journal = self.open()
        owner = journal.reserve(RUN, BOOT, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)[0]
        intent = journal.begin(owner, START)
        self.set_reserved_namespace(None)
        with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
            journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)
        self.assertIsNone(journal.native_guard_dispatch(owner))
        self.set_reserved_namespace(NATIVE_NAMESPACE)
        journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)
        self.assertIsNotNone(journal.native_guard_dispatch(owner))

    def test_legacy_native_namespace_remains_absent_after_same_boot_recovery(self):
        journal = self.open()
        journal.reserve(RUN, BOOT, native_guard_required=True)
        reopened = self.open(existing_only=True)
        before = self.path.read_bytes()
        self.assertIsNone(reopened.native_namespace(RUN))
        self.assertEqual(self.path.read_bytes(), before)
        with self.assertRaisesRegex(RecoveryRequired, "different native network namespace"):
            reopened.reserve(RUN, BOOT, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)
        for state in reopened.states(RUN):
            reopened.mark_retired(state)
        with self.assertRaisesRegex(RecoveryRequired, "original host boot"):
            reopened.finish(RUN, native_namespace=replace(NATIVE_NAMESPACE, boot_id=NEXT_BOOT))
        reopened.finish(RUN, native_namespace=NATIVE_NAMESPACE)
        self.assertIsNone(reopened.native_namespace(RUN))
        with closing(sqlite3.connect(self.path)) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM sqlite_schema WHERE name='batch_native_network_namespaces'").fetchone())
        with self.assertRaisesRegex(RecoveryRequired, "no exact enrolled run"):
            reopened.native_namespace(NEXT_RUN)

    def test_retirement_requires_namespace_even_if_the_replacement_matches_the_caller(self):
        for change, observed in (
            ("DELETE FROM batch_native_network_namespaces", NATIVE_NAMESPACE),
            ("DROP TABLE batch_native_network_namespaces", NATIVE_NAMESPACE),
            ("UPDATE batch_native_network_namespaces SET namespace_inode = '55'", replace(NATIVE_NAMESPACE, inode=55)),
            ("UPDATE batch_native_launch_reservations SET namespace_sha256 = 'broken'", NATIVE_NAMESPACE),
            ("UPDATE batch_runs SET boot_id = '" + NEXT_BOOT + "'", replace(NATIVE_NAMESPACE, boot_id=NEXT_BOOT)),
        ):
            with self.subTest(change=change), TemporaryDirectory() as root:
                self.path = Path(root) / "journal.sqlite3"
                journal = self.open()
                journal.reserve(RUN, BOOT, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)
                for state in journal.states(RUN):
                    journal.mark_retired(state)
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute(change)
                before = self.path.read_bytes()
                reopened = self.open(existing_only=True)
                with self.assertRaisesRegex(RecoveryRequired, "original reserved network namespace"):
                    reopened.native_namespace(RUN)
                for scope in (observed, None):
                    with self.assertRaisesRegex(RecoveryRequired, "original reserved network namespace"):
                        reopened.finish(RUN, native_namespace=scope)
                self.assertEqual(reopened.active_run_id(), RUN)
                self.assertEqual(self.path.read_bytes(), before)

    def test_legacy_scoped_run_cannot_be_released_by_deleting_its_network_row(self):
        journal = self.open()
        journal.reserve(RUN, BOOT, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)
        for state in journal.states(RUN):
            journal.mark_retired(state)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("ALTER TABLE batch_native_launch_reservations DROP COLUMN namespace_sha256")
            self.assertEqual(db.execute("SELECT sql FROM sqlite_schema WHERE name='batch_native_launch_reservations'").fetchone(),
                             (_LEGACY_NATIVE_RESERVATIONS,))
        self.assertEqual(journal.native_namespace(RUN), NATIVE_NAMESPACE)
        self.set_reserved_namespace(None)
        for scope in (None, NATIVE_NAMESPACE):
            with self.assertRaisesRegex(RecoveryRequired, "original reserved network namespace"):
                journal.finish(RUN, native_namespace=scope)
        self.assertEqual(journal.active_run_id(), RUN)
        self.set_reserved_namespace(NATIVE_NAMESPACE)
        journal.finish(RUN, native_namespace=NATIVE_NAMESPACE)

    def test_legacy_reservation_upgrade_is_atomic_and_never_backfills_a_finished_run(self):
        journal = self.open()
        journal.reserve(RUN, BOOT)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(_LEGACY_NATIVE_RESERVATIONS)
            db.execute("INSERT INTO batch_native_launch_reservations VALUES (?, 1)", (RUN,))
        before = self.path.read_bytes()
        self.assertIsNone(self.open(existing_only=True).native_namespace(RUN))
        self.assertEqual(self.path.read_bytes(), before)
        for state in journal.states(RUN):
            journal.mark_retired(state)
        journal.finish(RUN, native_namespace=NATIVE_NAMESPACE)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TRIGGER deny_member BEFORE INSERT ON batch_members "
                       "BEGIN SELECT RAISE(ABORT, 'scripted insert failure'); END")
        with self.assertRaisesRegex(RecoveryRequired, "safely access"):
            journal.reserve(NEXT_RUN, BOOT, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)
        self.assertIsNone(journal.active_run_id())
        with closing(sqlite3.connect(self.path)) as db, db:
            self.assertEqual(db.execute("SELECT sql FROM sqlite_schema WHERE name='batch_native_launch_reservations'").fetchone(),
                             (_LEGACY_NATIVE_RESERVATIONS,))
            db.execute("DROP TRIGGER deny_member")
        journal.reserve(NEXT_RUN, BOOT, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)
        reopened = self.open(existing_only=True)
        self.assertIsNone(reopened.native_namespace(RUN))
        self.assertEqual(reopened.native_namespace(NEXT_RUN), NATIVE_NAMESPACE)
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute("SELECT run_id, length(namespace_sha256) FROM batch_native_launch_reservations ORDER BY run_id")
            self.assertEqual(rows.fetchall(), [(RUN, None), (NEXT_RUN, 64)])

    def test_native_namespace_refuses_corrupt_rows_and_tampered_schema(self):
        journal = self.open()
        journal.reserve(RUN, BOOT, native_guard_required=True, native_namespace=NATIVE_NAMESPACE)
        for state in journal.states(RUN):
            journal.mark_retired(state)
        for bad in ("01", "1\0", "0", str(2**64), bytes(21)):
            with self.subTest(bad=bad):
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute("UPDATE batch_native_network_namespaces SET namespace_inode=? WHERE run_id=?", (bad, RUN))
                with self.assertRaisesRegex(RecoveryRequired, "stored native QEMU network namespace is invalid"):
                    journal.native_namespace(RUN)
                with self.assertRaisesRegex(RecoveryRequired, "stored native QEMU network namespace is invalid"):
                    journal.finish(RUN, native_namespace=NATIVE_NAMESPACE)
                self.assertEqual(journal.active_run_id(), RUN)

        foreign = replace(NATIVE_NAMESPACE, inode=NATIVE_NAMESPACE.inode - 1)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE batch_native_network_namespaces SET namespace_inode=? WHERE run_id=?", (str(foreign.inode), RUN))
        with self.assertRaisesRegex(RecoveryRequired, "original reserved network namespace"):
            journal.finish(RUN, native_namespace=NATIVE_NAMESPACE)

        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TABLE batch_native_network_namespaces")
            db.execute("CREATE TABLE BATCH_NATIVE_NETWORK_NAMESPACES (run_id TEXT)")
        before = self.path.read_bytes()
        with self.assertRaisesRegex(RecoveryRequired, "network namespace journal schema"):
            self.open(existing_only=True).native_namespace(RUN)
        self.assertEqual(self.path.read_bytes(), before)

    def test_v2_report_must_match_original_enrollment_to_finish_and_reopen(self):
        self.retire_paused(enrollment_sha256=ENROLLMENT)
        journal = self.open(existing_only=True)
        report = self.paused_report(version=2, enrollment_sha256=ENROLLMENT)
        replaced = encode_paused_report({**report, "enrollment_sha256": "f" * 64})
        for wrong in (encode_paused_report(self.paused_report()), replaced):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(RecoveryRequired, "deployment enrollment"):
                journal.finish(RUN, paused_report=wrong)
            self.assertEqual(journal.active_run_id(), RUN)
        encoded = encode_paused_report(report)
        journal.finish(RUN, paused_report=encoded)
        reopened = self.open(existing_only=True)
        self.assertEqual(reopened.paused_report(RUN), (report, encoded[1]))
        reopened.finish(RUN, paused_report=encoded)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE batch_paused_qualifications SET report_json=?, report_sha256=? WHERE run_id=?", (*replaced, RUN))
        with self.assertRaisesRegex(RecoveryRequired, "deployment enrollment"):
            reopened.paused_report(RUN)

    def test_v2_report_rejects_corrupt_missing_or_replaced_reservation_binding(self):
        self.retire_paused(enrollment_sha256=ENROLLMENT)
        journal = self.open(existing_only=True)
        journal.finish(RUN, paused_report=encode_paused_report(self.paused_report(version=2, enrollment_sha256=ENROLLMENT)))

        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE batch_paused_enrollments SET enrollment_sha256=? WHERE run_id=?", ("E" * 64, RUN))
        with self.assertRaisesRegex(RecoveryRequired, "stored QEMU paused enrollment digest is invalid"):
            journal.paused_report(RUN)

        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM batch_paused_enrollments WHERE run_id=?", (RUN,))
        with self.assertRaisesRegex(RecoveryRequired, "deployment enrollment"):
            journal.paused_report(RUN)

        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TABLE batch_paused_enrollments")
        with self.assertRaisesRegex(RecoveryRequired, "deployment enrollment"):
            journal.paused_report(RUN)

        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("CREATE TABLE BATCH_PAUSED_ENROLLMENTS (run_id TEXT)")
        original = self.path.read_bytes()
        with self.assertRaisesRegex(RecoveryRequired, "enrollment journal schema"):
            journal.paused_report(RUN)
        self.assertEqual(self.path.read_bytes(), original)

    def test_unacknowledged_or_recovery_only_run_cannot_gain_a_paused_report(self):
        owners = self.reserve(paused_only=True)
        journal = self.open(existing_only=True)
        encoded = encode_paused_report(self.paused_report())
        for index, owner in enumerate(owners[:-1], 8001):
            self.pause(owner, index)
        with self.assertRaisesRegex(RecoveryRequired, "every member is retired"):
            journal.finish(RUN, paused_report=encoded)
        for owner in owners[:-1]:
            journal.acknowledge(journal.begin(owner, STOP))
        journal.mark_retired(self.read(owners[-1]))
        with self.assertRaisesRegex(RecoveryRequired, "original paused generation"):
            journal.finish(RUN, paused_report=encoded)
        journal.finish(RUN)
        self.assertIsNone(journal.paused_report(RUN))

    def test_report_and_finished_flag_roll_back_together_if_terminal_write_fails(self):
        self.retire_paused()
        journal = self.open(existing_only=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "CREATE TRIGGER deny_finished BEFORE UPDATE OF finished ON batch_runs "
                "BEGIN SELECT RAISE(ABORT, 'injected terminal write failure'); END"
            )
        encoded = encode_paused_report(self.paused_report())
        with self.assertRaises(RecoveryRequired):
            journal.finish(RUN, paused_report=encoded)
        self.assertEqual(journal.active_run_id(), RUN)
        with closing(sqlite3.connect(self.path)) as db, db:
            self.assertEqual(db.execute(
                "SELECT report_json, report_sha256 FROM batch_paused_qualifications WHERE run_id=?", (RUN,),
            ).fetchone(), (None, None))
            db.execute("DROP TRIGGER deny_finished")
        journal.finish(RUN)
        with self.assertRaisesRegex(RecoveryRequired, "finished QEMU run"):
            journal.finish(RUN, paused_report=encoded)
        self.assertIsNone(journal.paused_report(RUN))

    def test_report_read_rejects_corrupt_digest_or_missing_durable_fence(self):
        self.retire_paused()
        report = self.paused_report()
        self.open().finish(RUN, paused_report=encode_paused_report(report))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE batch_paused_qualifications SET report_sha256=? WHERE run_id=?", ("9" * 64, RUN))
        journal = self.open(existing_only=True)
        with self.assertRaisesRegex(RecoveryRequired, "report is invalid"):
            journal.paused_report(RUN)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TRIGGER batch_paused_qualification_no_resume")
        with self.assertRaisesRegex(RecoveryRequired, "resume fence"):
            journal.paused_report(RUN)

    def test_report_read_and_exact_retry_bound_stored_fields_before_loading_them(self):
        self.retire_paused()
        encoded = encode_paused_report(self.paused_report())
        journal = self.open(existing_only=True)
        journal.finish(RUN, paused_report=encoded)
        for payload, digest in (
            (bytes(MAX_PAUSED_REPORT_BYTES + 1), encoded[1]),
            (encoded[0], encoded[1] + "\0" + "x" * MAX_PAUSED_REPORT_BYTES),
        ):
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute(
                    "UPDATE batch_paused_qualifications SET report_json=?, report_sha256=? WHERE run_id=?",
                    (payload, digest, RUN),
                )
            with patch("chameleon.qemu_batch_journal.decode_paused_report", wraps=decode_paused_report) as decode:
                with self.assertRaisesRegex(RecoveryRequired, "stored QEMU paused qualification report is invalid"):
                    journal.paused_report(RUN)
                decode.assert_not_called()
                with self.assertRaisesRegex(RecoveryRequired, "stored QEMU paused qualification report is invalid"):
                    journal.finish(RUN, paused_report=encoded)
                decode.assert_called_once_with(*encoded)

    def test_reservation_is_canonical_durable_and_bound_to_deployment_roster_and_boot(self):
        self.assertIsNone(self.open().active_run_id())
        owners = self.reserve()
        states = self.open(members=tuple(sorted(ROSTER, key=lambda item: item.machine_id))).states(RUN)
        self.assertEqual([state.owner.member for state in states], [INGRESS, SERVICE, SIBLING])
        self.assertEqual(tuple(state.owner for state in states), owners)
        self.assertTrue(all(state.phase is BatchPhase.RESERVED and state.generation is None and state.pending is None
                            for state in states))
        self.assertTrue(all(owner.run_id == RUN and owner.boot_id == BOOT for owner in owners))
        self.assertEqual(len({owner.launch_id for owner in owners}), len(owners))
        for owner in owners:
            self.assertRegex(owner.launch_id, r"^[0-9a-f]{32}$")
        self.assertEqual(self.open().active_run_id(), RUN)
        self.assertEqual(self.reserve(), owners)

        with self.assertRaises(RecoveryRequired):
            self.open().reserve(RUN, NEXT_BOOT)
        with self.assertRaises(RecoveryRequired):
            self.open().begin(replace(owners[0], boot_id=NEXT_BOOT), START)
        with self.assertRaises(RecoveryRequired):
            self.open().reserve(NEXT_RUN, BOOT)
        with self.assertRaises(RecoveryRequired):
            self.open(digest="e" * 64)
        with self.assertRaises(RecoveryRequired):
            self.open(members=(INGRESS, SERVICE, replace(SIBLING, domain_uuid=NEXT_BOOT)))
        self.assertEqual(self.open().states(RUN), states)

    def test_independently_enrolled_instances_may_share_machine_names_but_not_physical_or_role_identity(self):
        for invalid in (
            (INGRESS, replace(SIBLING, domain_uuid=INGRESS.domain_uuid)),
            (INGRESS, replace(SIBLING, instance_id=INGRESS.instance_id, machine_id=INGRESS.machine_id)),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                self.open(members=invalid)
        owners = self.reserve()
        self.assertEqual([owner.member.machine_id for owner in owners].count("analysis"), 2)
        self.assertEqual(len({owner.member.domain_uuid for owner in owners}), 3)

    def test_existing_only_refuses_missing_storage_without_bootstrapping(self):
        with self.assertRaises(RecoveryRequired):
            self.open(existing_only=True)
        self.assertEqual(list(self.path.parent.iterdir()), [])
        empty = self.path.with_name("empty.sqlite3")
        empty.touch(exist_ok=False)
        with self.assertRaises(RecoveryRequired):
            QemuBatchJournal(empty, deployment_sha256=DEPLOYMENT, members=ROSTER, existing_only=True)
        self.assertEqual(list(self.path.parent.iterdir()), [empty])
        self.assertEqual(empty.read_bytes(), b"")

        owners = self.reserve()
        opened = self.open(existing_only=True)
        self.assertEqual(opened.active_run_id(), RUN)
        self.assertEqual(tuple(state.owner for state in opened.states(RUN)), owners)

    def test_write_recovery_requires_exact_opt_in_and_an_existing_storage_verifier(self):
        verify = Mock(return_value=None)
        for options in (
            {"recover_interrupted_write": True, "verify_storage": verify},
            {"existing_only": True, "recover_interrupted_write": True},
            {"existing_only": True, "recover_interrupted_write": True, "verify_storage": False},
            {"existing_only": True, "recover_interrupted_write": 1, "verify_storage": verify},
        ):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.open(**options)
        verify.assert_not_called()
        self.assertEqual(list(self.path.parent.iterdir()), [])

        with self.assertRaises(RecoveryRequired):
            self.open(existing_only=True, recover_interrupted_write=True, verify_storage=verify)
        verify.assert_called()
        self.assertEqual(list(self.path.parent.iterdir()), [])
        self.path.touch(exist_ok=False)
        with self.assertRaises(RecoveryRequired):
            self.open(existing_only=True, recover_interrupted_write=True, verify_storage=verify)
        self.assertEqual(self.path.read_bytes(), b"")
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])

    def test_recovery_rechecks_storage_before_sqlite_open(self):
        verify = Mock(side_effect=RecoveryRequired("scripted storage lease is unavailable"))
        with patch("chameleon.qemu_batch_journal.sqlite3.connect") as connect:
            with self.assertRaisesRegex(RecoveryRequired, "storage lease is unavailable"):
                self.open(existing_only=True, recover_interrupted_write=True, verify_storage=verify)
            connect.assert_not_called()
        verify.assert_called_once_with()

    def test_verified_existing_recovery_rolls_back_a_dead_childs_hot_delete_journal(self):
        owner, *_ = self.reserve()
        start = self.open().begin(owner, START)
        baseline = self.path.read_bytes()
        sidecar = self.path.with_name(self.path.name + "-journal")
        spawn = get_context("spawn")
        receiver, sender = spawn.Pipe(duplex=False)
        with receiver, sender:
            child = spawn.Process(target=_leave_dirty_sqlite_transaction, args=(self.path, sender))
            child.start()
            sender.close()
            try:
                self.assertTrue(receiver.poll(10), "The test writer did not reach its dirty transaction")
                self.assertEqual(receiver.recv(), "dirty")
                child.kill()
                child.join(10)
                self.assertFalse(child.is_alive())
                self.assertNotIn(child.exitcode, (None, 0))
            finally:
                if child.is_alive():
                    child.kill()
                    child.join(10)
                child.close()

        dirty_main, dirty_sidecar = self.path.read_bytes(), sidecar.read_bytes()
        self.assertNotEqual(dirty_main, baseline)
        self.assertGreater(len(dirty_sidecar), 512)
        with self.assertRaises(RecoveryRequired):
            self.open(existing_only=True)
        self.assertEqual((self.path.read_bytes(), sidecar.read_bytes()), (dirty_main, dirty_sidecar))

        directory = self.path.parent.stat()
        database = self.path.stat()
        observations = []

        def verify():
            current_directory, current_database = self.path.parent.stat(), self.path.stat()
            self.assertEqual((current_directory.st_dev, current_directory.st_ino), (directory.st_dev, directory.st_ino))
            self.assertEqual((current_database.st_dev, current_database.st_ino), (database.st_dev, database.st_ino))
            observations.append(sidecar.exists())

        recovered = self.open(existing_only=True, recover_interrupted_write=True, verify_storage=verify)
        self.assertEqual((observations[0], observations[-1]), (True, False))
        self.assertFalse(sidecar.exists())
        self.assertEqual(self.path.read_bytes(), baseline)
        self.assertEqual(recovered.states(RUN)[0].pending, start)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertIsNone(db.execute("SELECT name FROM sqlite_schema WHERE name = 'rollback_probe'").fetchone())

        before_write_checks = len(observations)
        generation = self.generation(owner, 401)
        recovered.acknowledge(start, generation=generation)
        self.assertGreater(len(observations), before_write_checks)
        self.assertEqual(self.read(owner).generation, generation)

    def test_lease_recheck_before_commit_rolls_back_but_postcommit_refusal_preserves_intent(self):
        owner, *_ = self.reserve()
        after_write = False
        checks = 0
        refuse_on_check = 1

        def verify():
            nonlocal checks
            if after_write:
                checks += 1
                if checks == refuse_on_check:
                    raise RecoveryRequired("scripted storage lease was revoked")

        journal = self.open(existing_only=True, recover_interrupted_write=True, verify_storage=verify)
        store = journal._store_state

        def store_then_invalidate(db, state):
            nonlocal after_write
            store(db, state)
            after_write = True

        with patch.object(journal, "_store_state", side_effect=store_then_invalidate):
            with self.assertRaisesRegex(RecoveryRequired, "storage lease was revoked"):
                journal.begin(owner, START)
            self.assertIsNone(self.read(owner).pending)

            after_write, checks, refuse_on_check = False, 0, 2
            with self.assertRaisesRegex(RecoveryRequired, "storage lease was revoked"):
                journal.begin(owner, START)
        self.assertEqual(self.read(owner).pending, BatchIntent(owner, START, None))

    def test_start_dispatch_is_one_shot_across_reopen_and_distinct_launches(self):
        first, second, _ = self.reserve()
        start = self.open().begin(first, START)
        self.assertIsNone(self.open().claim_start_dispatch(start))

        reopened = self.open(existing_only=True)
        self.assertEqual(self.read(first).pending, start)
        with self.assertRaisesRegex(RecoveryRequired, "already consumed"):
            reopened.claim_start_dispatch(start)
        reopened.acknowledge(start, generation=self.generation(first, 401))

        sibling_start = reopened.begin(second, START)
        self.assertIsNone(self.open(existing_only=True).claim_start_dispatch(sibling_start))
        with self.assertRaisesRegex(RecoveryRequired, "already consumed"):
            self.open(existing_only=True).claim_start_dispatch(sibling_start)
        self.assertEqual(self.read(second).pending, sibling_start)

    def test_start_dispatch_refuses_forged_intent_and_missing_member_seed(self):
        first, second, _ = self.reserve()
        journal = self.open()
        with self.assertRaises(RecoveryRequired):
            journal.claim_start_dispatch(BatchIntent(first, START, None))

        start = journal.begin(first, START)
        for forged in (replace(first, launch_id=second.launch_id), replace(first, run_id=NEXT_RUN)):
            with self.subTest(owner=forged), self.assertRaises(RecoveryRequired):
                journal.claim_start_dispatch(replace(start, owner=forged))

        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM batch_start_dispatch WHERE launch_id = ?", (first.launch_id,))
        journal.reserve(RUN, BOOT)
        with self.assertRaisesRegex(RecoveryRequired, "absent or already consumed"):
            journal.claim_start_dispatch(start)
        self.assertEqual(self.read(first).pending, start)

    def test_native_dispatch_and_exact_guard_receipt_survive_reopen_and_bind_start_ack(self):
        owner, *_ = self.reserve()
        start = self.open().begin(owner, START)
        self.assertIsNone(self.open().native_guard_dispatch(owner))
        self.open().claim_start_dispatch(start, native_guard_required=True)

        pending = self.open(existing_only=True).native_guard_dispatch(owner)
        self.assertIsNotNone(pending)
        self.assertEqual((pending.identity, pending.argv_sha256), (None, None))
        generation = BatchGeneration(_GUARD.pid, _GUARD.start_ticks, _GUARD_ARGV)
        with self.assertRaises(RecoveryRequired):
            self.open().acknowledge(start, generation=generation)
        self.assertEqual(self.read(owner).pending, start)
        self.open().record_native_guard(start, identity=_GUARD, argv_sha256=_GUARD_ARGV)

        recorded = self.open(existing_only=True).native_guard_dispatch(owner)
        self.assertEqual((recorded.identity, recorded.argv_sha256), (_GUARD, _GUARD_ARGV))
        self.assertEqual(self.read(owner).pending, start)
        for mismatched in (
            replace(generation, pid=generation.pid + 1), replace(generation, start_ticks=generation.start_ticks - 1),
            replace(generation, argv_sha256="4" * 64),
        ):
            with self.subTest(generation=mismatched), self.assertRaises(RecoveryRequired):
                self.open().acknowledge(start, generation=mismatched)
            self.assertEqual(self.read(owner).pending, start)
        self.open().acknowledge(start, generation=generation)
        self.assertEqual(self.read(owner).generation, generation)
        self.assertEqual(self.open(existing_only=True).native_guard_dispatch(owner), recorded)
        for state in self.open().states(RUN):
            self.open().mark_retired(state)
        self.open().finish(RUN)
        with self.assertRaises(RecoveryRequired):
            self.open().native_guard_dispatch(owner)

    def test_unguarded_dispatch_cannot_gain_native_authority_after_reopen(self):
        owner, *_ = self.reserve()
        start = self.open().begin(owner, START)
        with self.assertRaises(RecoveryRequired):
            self.open().record_native_guard(start, identity=_GUARD, argv_sha256=_GUARD_ARGV)
        self.open().claim_start_dispatch(start)

        reopened = self.open(existing_only=True)
        self.assertIsNone(reopened.native_guard_dispatch(owner))
        with self.assertRaises(RecoveryRequired):
            reopened.claim_start_dispatch(start, native_guard_required=True)
        with self.assertRaises(RecoveryRequired):
            reopened.record_native_guard(start, identity=_GUARD, argv_sha256=_GUARD_ARGV)
        self.assertIsNone(self.open(existing_only=True).native_guard_dispatch(owner))

    def test_native_guard_refuses_wrong_owner_boot_and_repeated_receipt(self):
        owner, sibling, _ = self.reserve()
        start = self.open().begin(owner, START)
        self.open().claim_start_dispatch(start, native_guard_required=True)
        for wrong in (replace(owner, run_id=NEXT_RUN), replace(owner, launch_id=sibling.launch_id),
                      replace(owner, boot_id=NEXT_BOOT)):
            with self.subTest(owner=wrong):
                with self.assertRaises(RecoveryRequired):
                    self.open().native_guard_dispatch(wrong)
                with self.assertRaises(RecoveryRequired):
                    self.open().record_native_guard(replace(start, owner=wrong), identity=_GUARD, argv_sha256=_GUARD_ARGV)
        self.assertIsNone(self.open().native_guard_dispatch(sibling))
        with self.assertRaises(RecoveryRequired):
            self.open().record_native_guard(start, identity=replace(_GUARD, boot_id=NEXT_BOOT), argv_sha256=_GUARD_ARGV)
        self.assertIsNone(self.open().native_guard_dispatch(owner).identity)

        self.open().record_native_guard(start, identity=_GUARD, argv_sha256=_GUARD_ARGV)
        recorded = self.open().native_guard_dispatch(owner)
        for identity, argv in (
            (_GUARD, _GUARD_ARGV), (replace(_GUARD, process_inode=_GUARD.process_inode + 1), _GUARD_ARGV), (_GUARD, "4" * 64),
        ):
            with self.subTest(identity=identity, argv=argv), self.assertRaises(RecoveryRequired):
                self.open().record_native_guard(start, identity=identity, argv_sha256=argv)
            self.assertEqual(self.open().native_guard_dispatch(owner), recorded)

    def test_malformed_persisted_guard_cannot_acknowledge_a_native_start(self):
        owner, *_ = self.reserve()
        journal = self.open()
        start = journal.begin(owner, START)
        journal.claim_start_dispatch(start, native_guard_required=True)
        journal.record_native_guard(start, identity=_GUARD, argv_sha256=_GUARD_ARGV)
        generation = BatchGeneration(_GUARD.pid, _GUARD.start_ticks, _GUARD_ARGV)
        corrupt = asdict(_GUARD) | {"process_inode": True}
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "UPDATE batch_native_guard_dispatch SET identity = ? WHERE launch_id = ?",
                (json.dumps(corrupt, sort_keys=True, separators=(",", ":")).encode("ascii"), owner.launch_id),
            )
        with self.assertRaisesRegex(RecoveryRequired, "invalid native guard receipt"):
            self.open(existing_only=True).native_guard_dispatch(owner)
        with self.assertRaisesRegex(RecoveryRequired, "invalid native guard receipt"):
            journal.acknowledge(start, generation=generation)
        self.assertEqual(self.read(owner).pending, start)

    def test_guard_dispatch_and_identity_write_failures_roll_back_atomically(self):
        owner, *_ = self.reserve()
        journal = self.open(existing_only=True)
        start = journal.begin(owner, START)
        original_database = QemuBatchJournal._database

        @contextmanager
        def interrupt_before_commit(instance, **kwargs):
            with original_database(instance, **kwargs) as db:
                yield db
                if kwargs.get("write"):
                    raise sqlite3.OperationalError("scripted guard transaction failure")

        with patch.object(QemuBatchJournal, "_database", interrupt_before_commit), self.assertRaises(RecoveryRequired):
            journal.claim_start_dispatch(start, native_guard_required=True)
        self.assertIsNone(self.open(existing_only=True).native_guard_dispatch(owner))
        self.assertEqual(self.read(owner).pending, start)
        journal.claim_start_dispatch(start, native_guard_required=True)

        with patch.object(QemuBatchJournal, "_database", interrupt_before_commit), self.assertRaises(RecoveryRequired):
            journal.record_native_guard(start, identity=_GUARD, argv_sha256=_GUARD_ARGV)

        reopened = self.open(existing_only=True)
        unsettled = reopened.native_guard_dispatch(owner)
        self.assertIsNotNone(unsettled)
        self.assertEqual((unsettled.identity, unsettled.argv_sha256), (None, None))
        self.assertEqual(self.read(owner).pending, start)
        reopened.record_native_guard(start, identity=_GUARD, argv_sha256=_GUARD_ARGV)
        self.assertEqual(self.open().native_guard_dispatch(owner).identity, _GUARD)

    def test_legacy_active_run_stays_readable_without_seed_and_next_run_can_claim(self):
        owners = self.reserve()
        # The original schema had no dispatch table. The base journal rows are identical.
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TABLE batch_start_dispatch")
        journal = self.open(existing_only=True)
        self.assertEqual(journal.reserve(RUN, BOOT), owners)
        start = journal.begin(owners[0], START)
        with self.assertRaisesRegex(RecoveryRequired, "no durable START dispatch claim"):
            journal.claim_start_dispatch(start)

        states = journal.states(RUN)
        self.assertEqual(states[0].pending, start)
        for state in states:
            journal.mark_retired(state)
        journal.finish(RUN)

        first, *_ = journal.reserve(NEXT_RUN, BOOT)
        journal.claim_start_dispatch(journal.begin(first, START))
        with closing(sqlite3.connect(self.path)) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM batch_start_dispatch WHERE run_id = ?", (RUN,)).fetchone())

    def test_each_exact_intent_and_generation_survives_independent_reopen(self):
        first, second, third = self.reserve()
        start = self.open().begin(first, START)
        waiting = self.read(first)
        self.assertEqual((waiting.owner, waiting.pending, waiting.generation, waiting.phase),
                         (first, start, None, BatchPhase.RESERVED))
        with self.assertRaises(ValueError):
            self.open().acknowledge(start)
        self.assertEqual(self.read(first).pending, start)
        generation = self.generation(first, 401)
        self.open().acknowledge(start, generation=generation)
        paused = self.read(first)
        self.assertEqual((paused.pending, paused.phase, paused.generation), (None, BatchPhase.PAUSED, generation))
        self.assertEqual(paused.generation.start_ticks, 2**64 - 1)
        with closing(sqlite3.connect(self.path)) as db:
            stored_ticks = db.execute("SELECT start_ticks, typeof(start_ticks) FROM batch_members WHERE start_ticks IS NOT NULL")
            self.assertEqual(stored_ticks.fetchall(), [("18446744073709551615", "text")])
        with self.assertRaises(RecoveryRequired):
            self.open().begin(first, RESUME)
        self.pause(second, 402)
        self.pause(third, 403)

        resume = self.open().begin(first, RESUME)
        waiting = self.read(first)
        self.assertEqual((resume.generation, waiting.pending, waiting.phase), (generation, resume, BatchPhase.PAUSED))
        with self.assertRaises(ValueError):
            self.open().acknowledge(resume, generation=generation)
        self.assertEqual(self.read(first).pending, resume)
        self.open().acknowledge(resume)
        self.assertEqual((self.read(first).phase, self.read(first).pending), (BatchPhase.RUNNING, None))

        stop = self.open().begin(first, STOP)
        waiting = self.read(first)
        self.assertEqual((stop.generation, waiting.pending, waiting.phase), (generation, stop, BatchPhase.RUNNING))
        self.open().acknowledge(stop)
        retired = self.read(first)
        self.assertEqual((retired.generation, retired.pending, retired.phase), (generation, None, BatchPhase.RETIRED))
        with self.assertRaises(RecoveryRequired):
            self.open().finish(RUN)
        for owner in (third, second):
            self.open().acknowledge(self.open().begin(owner, STOP))
        self.open().finish(RUN)
        self.assertIsNone(self.open().active_run_id())
        self.assertTrue(all(state.phase is BatchPhase.RETIRED for state in self.open().states(RUN)))

    def test_unknown_start_fences_new_provider_mutations_but_allows_exact_sibling_stop(self):
        first, second, third = self.reserve()
        first_generation = self.pause(first, 401)
        start_unknown = self.open().begin(second, START)
        for owner, op in ((third, START), (first, RESUME), (second, STOP)):
            with self.subTest(owner=owner, operation=op), self.assertRaises(RecoveryRequired):
                self.open().begin(owner, op)
        with self.assertRaises(RecoveryRequired):
            self.open().finish(RUN)

        first_stop = self.open().begin(first, STOP)
        self.assertEqual(first_stop.generation, first_generation)
        self.assertEqual(self.read(second).pending, start_unknown)
        self.open().acknowledge(first_stop)
        self.assertEqual(self.read(first).phase, BatchPhase.RETIRED)
        pending = self.read(second)
        self.assertEqual(pending.pending, start_unknown)
        self.assertEqual(self.read(third).phase, BatchPhase.RESERVED)
        with self.assertRaises(RecoveryRequired):
            self.open().mark_retired(replace(pending, pending=None))
        self.open().mark_retired(pending)
        settled = self.read(second)
        self.assertEqual((settled.phase, settled.pending, settled.generation), (BatchPhase.RETIRED, None, None))

    def test_retirement_requires_exact_observed_state_before_releasing_a_run(self):
        first, second, third = self.reserve()
        generation = self.pause(first, 401)
        pending_stop = self.open().begin(first, STOP)
        observed = self.read(first)
        self.assertEqual(observed.pending, pending_stop)
        old_generation = replace(generation, start_ticks=81)
        for stale in (
            replace(observed, pending=None), replace(observed, phase=BatchPhase.RUNNING),
            replace(observed, generation=old_generation, pending=replace(pending_stop, generation=old_generation)),
        ):
            with self.subTest(stale=stale), self.assertRaises(RecoveryRequired):
                self.open().mark_retired(stale)
        self.assertEqual(self.read(first), observed)
        with self.assertRaises(RecoveryRequired):
            self.open().finish(RUN)

        self.open().mark_retired(observed)
        self.open().mark_retired(self.read(second))
        with self.assertRaises(RecoveryRequired):
            self.open().finish(RUN)
        self.open().mark_retired(self.read(third))
        self.open().finish(RUN)
        self.open().finish(RUN)
        retired = self.read(first)
        self.assertEqual((retired.phase, retired.generation, retired.pending), (BatchPhase.RETIRED, generation, None))
        self.assertIsNone(self.open().active_run_id())
        with self.assertRaises(RecoveryRequired):
            self.open().reserve(RUN, BOOT)

        fresh = self.reserve(run_id=NEXT_RUN, boot=NEXT_BOOT)
        self.assertEqual([owner.member for owner in fresh], [first.member, second.member, third.member])
        self.assertTrue(all(owner.run_id == NEXT_RUN and owner.boot_id == NEXT_BOOT for owner in fresh))
        self.assertTrue({owner.launch_id for owner in fresh}.isdisjoint({first.launch_id, second.launch_id, third.launch_id}))
        with self.assertRaises(RecoveryRequired):
            self.open().begin(replace(fresh[0], launch_id=first.launch_id), START)
        with self.assertRaises(RecoveryRequired):
            self.open().acknowledge(pending_stop)
        self.assertEqual(self.pause(fresh[0], generation.pid).pid, generation.pid)

    def test_old_reserved_state_does_not_retire_the_same_launch_after_it_is_paused(self):
        first, _, _ = self.reserve()
        reserved = self.read(first)
        self.assertEqual((reserved.phase, reserved.pending), (BatchPhase.RESERVED, None))

        generation = self.pause(first, 401)
        paused = self.read(first)
        self.assertEqual((paused.owner, paused.phase, paused.pending, paused.generation),
                         (reserved.owner, BatchPhase.PAUSED, None, generation))
        with self.assertRaises(RecoveryRequired):
            self.open().mark_retired(reserved)
        self.assertEqual(self.read(first), paused)
        self.assertEqual(self.open().active_run_id(), RUN)

    def test_unacknowledged_resume_blocks_sibling_resume_and_stale_intents_never_settle(self):
        first, second, third = self.reserve()
        for pid, owner in enumerate((first, second, third), 401):
            self.pause(owner, pid)
        resume = self.open().begin(first, RESUME)
        self.assertEqual(self.read(first).pending, resume)
        with self.assertRaises(RecoveryRequired):
            self.open().begin(second, RESUME)
        for different in (
            replace(resume, owner=second), replace(resume, operation=STOP),
            replace(resume, generation=replace(resume.generation, start_ticks=81)),
        ):
            with self.subTest(intent=different), self.assertRaises(RecoveryRequired):
                self.open().acknowledge(different)
            self.assertEqual(self.read(first).pending, resume)
        self.open().acknowledge(resume)
        with self.assertRaises(RecoveryRequired):
            self.open().acknowledge(resume)
        self.assertEqual(self.read(first).phase, BatchPhase.RUNNING)
        self.assertIsNotNone(self.open().begin(second, RESUME))

    def test_ack_cannot_rebind_a_live_physical_pid_to_another_member(self):
        first, second, _ = self.reserve()
        first_generation = self.pause(first, 401)
        pending = self.open().begin(second, START)
        for candidate in (first_generation, BatchGeneration(401, 71, "e" * 64)):
            with self.subTest(candidate=candidate), self.assertRaises(RecoveryRequired):
                self.open().acknowledge(pending, generation=candidate)
            self.assertEqual(self.read(second).pending, pending)
            self.assertIsNone(self.read(second).generation)
        second_generation = self.generation(second, 402)
        self.open().acknowledge(pending, generation=second_generation)
        self.assertEqual(self.read(second).generation, second_generation)
        self.assertEqual(self.read(first).generation, first_generation)

    def test_generation_rejects_unrepresentable_process_id_tick_or_digest(self):
        for args in (
            (True, 1, DEPLOYMENT), (0, 1, DEPLOYMENT), (2**31, 1, DEPLOYMENT), (12, True, DEPLOYMENT),
            (12, 0, DEPLOYMENT), (12, -1, DEPLOYMENT), (12, 2**64, DEPLOYMENT), (12, "1", DEPLOYMENT), (12, 1, "A" * 64),
        ):
            with self.subTest(args=args), self.assertRaises(ValueError):
                BatchGeneration(*args)

    def test_malformed_stored_ticks_cannot_authorize_a_known_process_stop(self):
        first, _, _ = self.reserve()
        generation = self.pause(first, 401)
        for bad in ("01", str(2**64)):
            with self.subTest(bad=bad):
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute("UPDATE batch_members SET start_ticks = ? WHERE pid = ?", (bad, generation.pid))
                with self.assertRaises(RecoveryRequired):
                    self.open().begin(first, STOP)
                with self.assertRaises(RecoveryRequired):
                    self.open().states(RUN)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE batch_members SET start_ticks = ? WHERE pid = ?", (str(generation.start_ticks), generation.pid))
        self.assertEqual(self.read(first).generation, generation)
        self.assertIsNone(self.read(first).pending)


if __name__ == "__main__":
    unittest.main()
