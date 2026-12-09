# SPDX-License-Identifier: GPL-3.0-or-later
"""Durable QEMU batch ownership using temporary SQLite and synthetic identities."""

from contextlib import closing
from dataclasses import replace
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from chameleon.controller import RecoveryRequired
from chameleon.qemu_batch_journal import BatchGeneration, BatchIntent, BatchMember, BatchOperation, BatchPhase, QemuBatchJournal


RUN = "a" * 32
NEXT_RUN = "b" * 32
DEPLOYMENT = "d" * 64
BOOT = "a35cf345-23f7-4bf5-a902-98211777bb41"
NEXT_BOOT = "0455bd96-dc07-4d30-8890-05925b28e307"
INGRESS = BatchMember("left", "analysis", "64fa0ef7-86d7-46dc-a068-feb7fd6af890")
SERVICE = BatchMember("left", "fixture", "7cffe976-3ad0-44dc-bcdb-9df4fe84407b")
SIBLING = BatchMember("right", "analysis", "b6bbea84-4653-4d49-a927-eba65319286f")
ROSTER = (SIBLING, SERVICE, INGRESS)
START = BatchOperation.START_PAUSED
RESUME = BatchOperation.RESUME
STOP = BatchOperation.STOP


class QemuBatchJournalTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "qemu-batch.sqlite3"

    def open(self, *, members=ROSTER, digest=DEPLOYMENT, existing_only=False):
        return QemuBatchJournal(self.path, deployment_sha256=digest, members=members, existing_only=existing_only)

    def reserve(self, *, run_id=RUN, boot=BOOT):
        self.open().reserve(run_id, boot)
        return tuple(state.owner for state in self.open().states(run_id))

    def read(self, owner):
        return next(state for state in self.open().states(owner.run_id) if state.owner == owner)

    def generation(self, owner, pid):
        return BatchGeneration(pid, 2**64 - 1, owner.launch_id * 2)

    def pause(self, owner, pid):
        generation = self.generation(owner, pid)
        self.open().acknowledge(self.open().begin(owner, START), generation=generation)
        return generation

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
