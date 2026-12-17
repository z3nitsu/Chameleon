# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the interrupted native UDP lifecycle using real private SQLite state."""

from contextlib import closing
from dataclasses import asdict, replace
from functools import partial
from hashlib import sha256
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID

from chameleon.controller import RecoveryRequired
from chameleon.evidence_manifest import canonical_json
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.qemu_batch_journal import BatchGeneration, BatchMember, BatchOperation, QemuBatchJournal
from chameleon.qemu_guard_identity import QemuGuardIdentity
from tools.udp_batch_recovery_journal import MAX_RESUME_CUT_BYTES, decode_resume_cut, observe_resume_cut, verify_retired_resume_cut


RUN = "b" * 32
OTHER_RUN = "a" * 32
BOOT = "a35cf345-23f7-4bf5-a902-98211777bb41"
OTHER_BOOT = "0455bd96-dc07-4d30-8890-05925b28e307"
NETWORK = NetworkNamespaceIdentity(boot_id=BOOT, device=4, inode=908)
DEPLOYMENT = "d" * 64
PINS = {"namespace": NETWORK, "enrollment_sha256": "e" * 64}
MEMBERS = tuple(
    BatchMember(instance, machine, f"4e0b8fe6-eb46-46d1-b42b-fb8e1ff2110{index}")
    for index, (instance, machine) in enumerate((
        ("beta", "sender"), ("beta", "receiver"), ("alpha", "sender"), ("alpha", "receiver"),
    ))
)
FIRST = MEMBERS[-1]


class UdpBatchRecoveryJournalTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "batch.sqlite3"
        self.journal = QemuBatchJournal(self.path, deployment_sha256=DEPLOYMENT, members=MEMBERS)

    def reopen(self):
        return QemuBatchJournal(self.path, deployment_sha256=DEPLOYMENT, members=MEMBERS, existing_only=True)

    def pause(self, *, native=True, paused_only=False):
        network = NETWORK if native else None
        owners = self.journal.reserve(
            RUN, BOOT, native_guard_required=native, paused_only=paused_only, native_namespace=network,
        )
        for ordinal, owner in enumerate(owners):
            index = 101 + ordinal
            generation = BatchGeneration(index, 2**64 - len(owners) + ordinal, f"{index:064x}")
            intent = self.journal.begin(owner, BatchOperation.START_PAUSED)
            self.journal.claim_start_dispatch(intent, native_guard_required=native, native_namespace=network)
            if native:
                self.journal.record_native_guard(intent, identity=QemuGuardIdentity(
                    pid=generation.pid, boot_id=BOOT, start_ticks=generation.start_ticks,
                    process_device=17, process_inode=322 + index,
                    pid_namespace_device=4, pid_namespace_inode=0xEFFFFFFC,
                    time_namespace_device=4, time_namespace_inode=907,
                    proc_mount_device=17, proc_mount_inode=1, pidfd_device=28, pidfd_inode=2**32 + index,
                ), argv_sha256=generation.argv_sha256)
            self.journal.acknowledge(intent, generation=generation)
        return {owner.member: owner for owner in owners}

    def observe(self, **options):
        return observe_resume_cut(self.reopen(), **({"run_id": RUN, **PINS, "first_receiver": FIRST} | options))

    def pending_resume(self):
        owners = self.pause()
        return owners, self.journal.begin(owners[FIRST], BatchOperation.RESUME, native_namespace=NETWORK)

    def retire(self):
        for state in self.journal.states(RUN):
            if state.pending is not None:
                self.journal.mark_retired(state)
            else:
                self.journal.acknowledge(self.journal.begin(state.owner, BatchOperation.STOP))

    def test_exact_cut_survives_reopen_and_retirement_keeps_every_owner_and_generation(self):
        _, intent = self.pending_resume()
        cut = self.observe()
        retained, retained_digest = canonical_json(cut.to_dict()), cut.sha256
        self.assertEqual((cut.run_id, cut.boot_id, cut.first_receiver, cut.deployment_sha256),
                         (RUN, BOOT, FIRST, DEPLOYMENT))
        self.assertEqual((cut.members[0].owner, cut.members[0].generation), (intent.owner, intent.generation))
        self.assertEqual(tuple(entry.owner.member for entry in cut.members), tuple(sorted(MEMBERS)))
        self.assertEqual((self.observe(), self.observe().sha256), (cut, cut.sha256))
        first, *others = cut.members
        different_guard = replace(first.guard, pidfd_inode=first.guard.pidfd_inode + 1)
        changed = replace(cut, members=(replace(first, guard=different_guard), *others))
        self.assertNotEqual(changed.sha256, cut.sha256)

        self.retire()
        with self.assertRaisesRegex(RecoveryRequired, "still has an active run"):
            verify_retired_resume_cut(self.reopen(), cut, **PINS)
        self.journal.finish(RUN, native_namespace=NETWORK)
        original = self.path.read_bytes()
        del cut

        for _ in range(2):
            decoded = decode_resume_cut(retained, expected_sha256=retained_digest)
            self.assertIs(decoded.acknowledged, False)
            self.assertIsNone(verify_retired_resume_cut(self.reopen(), decoded, **PINS))
        self.assertEqual(self.path.read_bytes(), original)
        with self.assertRaisesRegex(RecoveryRequired, "exact active"):
            self.observe()

    def test_each_cut_and_retirement_read_uses_one_journal_transaction_for_the_roster(self):
        self.pending_resume()
        journal = self.reopen()
        with patch.object(journal, "_database", wraps=journal._database) as transaction:
            cut = observe_resume_cut(journal, run_id=RUN, first_receiver=FIRST, **PINS)
            transaction.assert_called_once_with()
        self.retire()
        self.journal.finish(RUN, native_namespace=NETWORK)
        with patch.object(journal, "_database", wraps=journal._database) as transaction:
            verify_retired_resume_cut(journal, cut, **PINS)
            transaction.assert_called_once_with()

    def test_readback_refuses_stale_digest_noncanonical_bytes_and_malformed_cut(self):
        self.pending_resume()
        cut = self.observe()
        raw = canonical_json(cut.to_dict())
        with self.assertRaisesRegex(RecoveryRequired, "pinned SHA-256"):
            decode_resume_cut(raw, expected_sha256="0" * 64)
        oversized = b" " * (MAX_RESUME_CUT_BYTES + 1)
        with self.assertRaisesRegex(RecoveryRequired, "bounded bytes"):
            decode_resume_cut(oversized, expected_sha256=sha256(oversized).hexdigest())
        noncanonical = raw + b"\n"
        with self.assertRaisesRegex(RecoveryRequired, "not canonical JSON"):
            decode_resume_cut(noncanonical, expected_sha256=sha256(noncanonical).hexdigest())
        malformed = (
            b'{"schema_version":1,' + raw[1:],
            canonical_json(cut.to_dict() | {"schema_version": True}),
            canonical_json(cut.to_dict() | {"acknowledged": False}),
            canonical_json(cut.to_dict() | {"members": list(reversed(cut.to_dict()["members"]))}),
        )
        for serialized in malformed:
            with self.subTest(serialized=serialized[:40]), self.assertRaisesRegex(RecoveryRequired, "schema or roster"):
                decode_resume_cut(serialized, expected_sha256=sha256(serialized).hexdigest())

    def test_new_digest_cannot_repair_contradictory_native_guards(self):
        self.pending_resume()
        cut = self.observe()
        for issue in ("reversed", "digest", "namespace", "collision"):
            document = cut.to_dict()
            first, *_, last = document["members"]
            if issue == "reversed":
                last["generation"]["start_ticks"] = last["guard"]["start_ticks"] = 1
            elif issue == "digest":
                last["generation"]["argv_sha256"] = first["generation"]["argv_sha256"]
            elif issue == "namespace":
                last["guard"]["time_namespace_inode"] += 1
            else:
                for row in document["members"]:
                    row["guard"]["time_namespace_inode"] = row["guard"]["pid_namespace_inode"]
            raw = canonical_json(document)
            with self.subTest(issue=issue), self.assertRaises(RecoveryRequired):
                decode_resume_cut(raw, expected_sha256=sha256(raw).hexdigest())

    def test_namespace_is_required_only_in_v2_and_must_be_disjoint_on_the_original_boot(self):
        self.pending_resume()
        document = self.observe().to_dict()
        network = document["namespace"]
        self.assertEqual(network, asdict(NETWORK))
        missing = document.copy()
        del missing["namespace"]
        for changed in (
            missing, document | {"schema_version": 1}, document | {"namespace": None},
            document | {"enrollment_sha256": "A" * 64}, document | {"enrollment_sha256": None},
            document | {"namespace": network | {"boot_id": OTHER_BOOT}},
            document | {"namespace": network | {"device": True}},
            document | {"namespace": network | {"inode": 907}},
            document | {"namespace": network | {"inode": 0xEFFFFFFC}},
            document | {"namespace": network | {"extra": 1}},
        ):
            raw = canonical_json(changed)
            with self.subTest(namespace=changed.get("namespace")), self.assertRaisesRegex(RecoveryRequired, "schema or roster"):
                decode_resume_cut(raw, expected_sha256=sha256(raw).hexdigest())

    def test_changed_or_deleted_namespace_blocks_both_resume_cuts_and_retired_readback(self):
        _, intent = self.pending_resume()
        for acknowledged in (False, True):
            if acknowledged:
                self.journal.acknowledge(intent)
            cut = self.observe(acknowledged=acknowledged)
            self.check_namespace_tampering(partial(self.observe, acknowledged=acknowledged))
        self.retire()
        self.journal.finish(RUN, native_namespace=NETWORK)
        self.check_namespace_tampering(lambda: verify_retired_resume_cut(self.reopen(), cut, **PINS))
        self.assertIsNone(verify_retired_resume_cut(self.reopen(), cut, **PINS))

    def check_namespace_tampering(self, verify):
        with closing(sqlite3.connect(self.path)) as db:
            for change in ("UPDATE batch_native_network_namespaces SET namespace_inode = '909'",
                           "DELETE FROM batch_native_network_namespaces"):
                with self.subTest(change=change):
                    with db:
                        db.execute(change)
                    with self.assertRaisesRegex(RecoveryRequired, "reserved network namespace"):
                        verify()
            with db:
                db.execute("INSERT INTO batch_native_network_namespaces VALUES (?, 1, ?, ?)",
                           (RUN, str(NETWORK.device), str(NETWORK.inode)))

    def test_rejects_other_run_boot_or_first_receiver_and_additional_pending_stop(self):
        owners, _ = self.pending_resume()
        for overrides in ({"run_id": OTHER_RUN}, {"namespace": replace(NETWORK, boot_id=OTHER_BOOT)},
                          {"namespace": replace(NETWORK, device=5)}, {"namespace": None}, {"first_receiver": MEMBERS[1]}):
            with self.subTest(overrides=overrides), self.assertRaises(RecoveryRequired):
                self.observe(**overrides)
        self.journal.begin(owners[MEMBERS[0]], BatchOperation.STOP)
        with self.assertRaisesRegex(RecoveryRequired, "only the first receiver"):
            self.observe()

    def test_acknowledged_resume_is_outside_the_interrupted_cut(self):
        _, intent = self.pending_resume()
        self.journal.acknowledge(intent)
        with self.assertRaisesRegex(RecoveryRequired, "first receiver|recorded paused"):
            self.observe()

    def test_sole_acknowledged_resume_has_distinct_hash_and_verified_retirement(self):
        launch_ids = (UUID(int=index) for index in range(1, len(MEMBERS) + 1))
        with patch("chameleon.qemu_batch_journal.uuid4", side_effect=launch_ids):
            _, intent = self.pending_resume()
        pending = self.observe()
        self.assertIs(pending.acknowledged, False)
        legacy = pending.to_dict() | {"schema_version": 1}
        del legacy["namespace"], legacy["enrollment_sha256"]
        digest = "4df8cf2c75477f0e4139d5bae34561b875015739a3471db11fc98b41a29e8524"
        original = decode_resume_cut(canonical_json(legacy), expected_sha256=digest)
        self.assertEqual(original.sha256, digest)
        self.assertIsNone(original.namespace)
        legacy_ack = canonical_json(legacy | {"acknowledged": True})
        self.assertEqual(decode_resume_cut(legacy_ack, expected_sha256=sha256(legacy_ack).hexdigest()),
                         replace(original, acknowledged=True))
        self.assertNotEqual(pending.sha256, digest)
        with self.assertRaisesRegex(RecoveryRequired, "first receiver phase"):
            self.observe(acknowledged=True)

        self.journal.acknowledge(intent)
        acknowledged = self.observe(acknowledged=True)
        self.assertEqual(acknowledged, replace(pending, acknowledged=True))
        document = {"schema_version": 2, "scope": "native-udp-batch-resume-cut", **asdict(acknowledged)}
        self.assertEqual(acknowledged.sha256, sha256(canonical_json(document)).hexdigest())
        self.assertNotEqual(acknowledged.sha256, pending.sha256)
        self.assertEqual(self.observe(acknowledged=True).sha256, acknowledged.sha256)
        with self.assertRaisesRegex(RecoveryRequired, "expected first receiver phase"):
            self.observe(acknowledged=True, first_receiver=MEMBERS[1])
        for invalid in (None, 1, "true"):
            with self.subTest(mode=invalid), self.assertRaises(RecoveryRequired):
                self.observe(acknowledged=invalid)
            with self.subTest(receipt=invalid), self.assertRaises(RecoveryRequired):
                replace(acknowledged, acknowledged=invalid)

        self.retire()
        self.journal.finish(RUN, native_namespace=NETWORK)
        with self.assertRaisesRegex(RecoveryRequired, "enrolled network namespace"):
            verify_retired_resume_cut(self.reopen(), original, **PINS)
        self.assertIsNone(verify_retired_resume_cut(self.reopen(), original))
        with self.assertRaisesRegex(RecoveryRequired, "original enrollment"):
            verify_retired_resume_cut(self.reopen(), acknowledged, namespace=NETWORK, enrollment_sha256="f" * 64)
        with self.assertRaisesRegex(RecoveryRequired, "enrolled network namespace"):
            verify_retired_resume_cut(self.reopen(), acknowledged)
        decoded = decode_resume_cut(canonical_json(acknowledged.to_dict()), expected_sha256=acknowledged.sha256)
        self.assertEqual(decoded, acknowledged)
        self.assertIsNone(verify_retired_resume_cut(self.reopen(), decoded, **PINS))

    def test_acknowledged_cut_rejects_pending_or_running_sibling(self):
        owners, intent = self.pending_resume()
        self.journal.acknowledge(intent)
        sibling = self.journal.begin(owners[MEMBERS[1]], BatchOperation.RESUME, native_namespace=NETWORK)
        with self.assertRaisesRegex(RecoveryRequired, "no pending mutation"):
            self.observe(acknowledged=True)
        self.journal.acknowledge(sibling)
        with self.assertRaisesRegex(RecoveryRequired, "sibling recorded paused"):
            self.observe(acknowledged=True)

    def test_missing_native_guard_refuses_even_with_valid_paused_roster_and_intent(self):
        owners = self.pause(native=False)
        self.journal.begin(owners[FIRST], BatchOperation.RESUME)
        with self.assertRaisesRegex(RecoveryRequired, "complete original native guard"):
            self.observe()

    def test_paused_only_run_without_a_resume_is_ineligible(self):
        owners = self.pause(paused_only=True)
        with self.assertRaisesRegex(RecoveryRequired, "paused-only.*forbids resume|Paused-only.*forbids resume"):
            self.journal.begin(owners[FIRST], BatchOperation.RESUME)
        with self.assertRaisesRegex(RecoveryRequired, "only the first receiver"):
            self.observe()

    def test_retirement_rejects_changed_generation_or_competing_active_run(self):
        self.pending_resume()
        cut = self.observe()
        self.retire()
        self.journal.finish(RUN, native_namespace=NETWORK)
        first, *others = cut.members
        generation = replace(first.generation, argv_sha256="f" * 64)
        changed = replace(cut, members=(replace(first, generation=generation), *others))
        decoded = decode_resume_cut(canonical_json(changed.to_dict()), expected_sha256=changed.sha256)
        with self.assertRaisesRegex(RecoveryRequired, "original retired owners and generations"):
            verify_retired_resume_cut(self.reopen(), decoded, **PINS)
        guard = replace(first.guard, process_inode=first.guard.process_inode + 1)
        changed = replace(cut, members=(replace(first, guard=guard), *others))
        decoded = decode_resume_cut(canonical_json(changed.to_dict()), expected_sha256=changed.sha256)
        with self.assertRaisesRegex(RecoveryRequired, "original native guard receipts"):
            verify_retired_resume_cut(self.reopen(), decoded, **PINS)
        self.journal.reserve(OTHER_RUN, BOOT, native_guard_required=True)
        with self.assertRaisesRegex(RecoveryRequired, "still has an active run"):
            verify_retired_resume_cut(self.reopen(), cut, **PINS)


if __name__ == "__main__":
    unittest.main()
