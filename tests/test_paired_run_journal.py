# SPDX-License-Identifier: GPL-3.0-or-later
"""Paired startup gates with real SQLite and synthetic paused guests."""

from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from chameleon import paired_run_journal

from chameleon.console_capture import ActiveConsolePrefix, LogIdentity
from chameleon.controller import RecoveryRequired
from chameleon.evidence_manifest import canonical_json
from chameleon.host_clock import HostClock, HostClockSample
from chameleon.paired_launch_record import PairedLaunchRecord
from chameleon.paired_run_journal import PairedBeforeStart, PairedRunJournal, read_retained_before_start
from chameleon.simulator_link import LinkRole
from chameleon.simulator_paired_console import find_paired_simulator_readiness
from chameleon.simulator_paired_observation import PairedSimulatorStartupPoll
from chameleon.smoke_journal import Mutation, ProcessGeneration, SmokeJournal
import test_paired_admission as fixture
from test_simulator_paired_console import link_frame, ready_frame


DEPLOYMENT = "d" * 64
ANALYSIS = LinkRole.ANALYSIS
SIMULATOR = LinkRole.SIMULATOR


def launch_record(boot_id: str) -> PairedLaunchRecord:
    return PairedLaunchRecord(
        before_run_id="ed" * 16, before_report_sha256="1" * 64,
        paused_run_id="ea" * 16, paused_report_sha256="2" * 64,
        after_run_id="ef" * 16, after_report_sha256="3" * 64, ruleset_sha256="4" * 64,
        finished=HostClockSample(HostClock(boot_id, 4, 12345), 20), link_started_ns=99,
    )


class PairedRunJournalTests(unittest.TestCase):
    def setUp(self):
        self.pair = fixture.PairedAdmissionTests()
        self.addCleanup(self.pair.doCleanups)
        self.pair.setUp()
        self.run_id = self.pair.budget.run_id
        self.boot, self.peer = self.pair.simulator.simulator_boot, self.pair.simulator.peer_enrollment
        self.record = PairedBeforeStart.from_observations(
            self.run_id, deployment_sha256=DEPLOYMENT, provider=self.pair.provider, link=self.pair.before,
            boot=self.boot, peer=self.peer,
        )
        self.link_raw = link_frame(boot=self.boot, peer=self.peer)
        self.service_raw = ready_frame(boot=self.boot)
        self.raw = b"Kernel boot line\n" + self.link_raw + self.service_raw
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "pair.sqlite3"
        self.analysis = SmokeJournal(self.root / "analysis.sqlite3", deployment_sha256="a" * 64)
        self.simulator = SmokeJournal(self.root / "simulator.sqlite3", deployment_sha256="b" * 64)
        self.journal = self.open()

    def open(self):
        return PairedRunJournal(
            self.path, deployment_sha256=DEPLOYMENT, analysis=self.analysis, simulator=self.simulator,
            provider_generation=(self.pair.provider.endpoint.pid, self.pair.provider.endpoint.start_ticks),
        )

    def acknowledge(self, role, operation, *, gate=True):
        if gate:
            self.journal.require_mutation(role, self.run_id, operation, boot=self.boot, peer=self.peer)
        journal = self.analysis if role is ANALYSIS else self.simulator
        journal.acknowledge(journal.begin(self.run_id, operation))

    def restore(self):
        self.analysis.bind_host_boot(self.run_id, self.record.host_boot_id)
        self.simulator.bind_host_boot(self.run_id, self.record.host_boot_id)
        self.acknowledge(ANALYSIS, Mutation.RESTORE)
        self.acknowledge(SIMULATOR, Mutation.RESTORE)

    def define(self):
        for role, journal, paused, operation in (
            (ANALYSIS, self.analysis, self.pair.a_paused, Mutation.DEFINE_NETWORK_SMOKE),
            (SIMULATOR, self.simulator, self.pair.s_paused, Mutation.DEFINE_SIMULATOR_PROBE),
        ):
            journal.enroll(self.run_id, output=paused.enrollment.output_identity, directory=paused.directory_identity)
            journal.pin_definition(self.run_id, paused.enrollment.inactive_sha256)
            self.acknowledge(role, operation)

    def pause(self):
        for role, journal, paused in ((ANALYSIS, self.analysis, self.pair.a_paused), (SIMULATOR, self.simulator, self.pair.s_paused)):
            self.acknowledge(role, Mutation.START_PAUSED)
            journal.pin_process(self.run_id, ProcessGeneration(paused.active.active_id, paused.qemu.pid, paused.qemu.start_ticks))

    def prepare(self):
        self.restore()
        self.journal.record_before_start(self.record)
        self.define()
        self.pause()

    def poll(self, raw=None):
        raw = self.raw if raw is None else raw
        paused = self.pair.s_paused
        prefix = ActiveConsolePrefix(paused.enrollment.output_identity, len(raw), raw)
        return PairedSimulatorStartupPoll(paused, prefix, find_paired_simulator_readiness(raw, boot=self.boot, peer=self.peer))

    def retain(self, poll=None, analysis=None):
        return self.journal.record_simulator_readiness(
            self.run_id, analysis_paused=analysis or self.pair.a_paused, simulator_startup=poll or self.poll(),
        )

    def readiness(self, *, journal=None, peer=None):
        return (journal or self.journal).simulator_readiness(self.run_id, boot=self.boot, peer=peer or self.peer)

    def test_legacy_recovery_opens_at_capacity_and_new_launch_rolls_back(self):
        self.restore()
        qualified = replace(self.record, qualification=launch_record(self.record.host_boot_id))
        connect = sqlite3.connect

        def capped(path):
            db = connect(path)
            if Path(path) == self.path:
                pages, = db.execute("PRAGMA page_count").fetchone()
                db.execute(f"PRAGMA max_page_count={pages}")
            return db

        with patch.object(sqlite3, "connect", side_effect=capped):
            journal = self.open()
            with self.assertRaises(RecoveryRequired) as failure:
                journal.record_before_start(qualified)
            self.assertEqual(failure.exception.__cause__.sqlite_errorcode, sqlite3.SQLITE_FULL)
            self.assertIsNone(self.open().before_start(self.run_id))
        self.open().record_before_start(qualified)
        self.assertEqual(self.open().before_start(self.run_id), qualified)

    def test_qualified_before_start_is_atomic_and_bound_to_the_original_digest(self):
        self.restore()
        launch = launch_record(self.record.host_boot_id)
        qualified = replace(self.record, qualification=launch)
        self.assertNotEqual(qualified.sha256, self.record.sha256)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute(paired_run_journal._LAUNCH_SCHEMA)
            db.execute("CREATE TRIGGER reject_launch BEFORE INSERT ON paired_launch_qualification "
                       "BEGIN SELECT RAISE(ABORT, 'interrupted'); END")
        with self.assertRaises(RecoveryRequired):
            self.journal.record_before_start(qualified)
        self.assertIsNone(self.open().before_start(self.run_id))
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("DROP TRIGGER reject_launch")
        self.journal.record_before_start(qualified)
        self.assertEqual(self.open().before_start(self.run_id), qualified)
        self.open().record_before_start(qualified)
        with self.assertRaises(RecoveryRequired):
            self.open().record_before_start(self.record)
        with closing(sqlite3.connect(self.path)) as db, db:
            changed = replace(qualified, qualification=replace(launch, after_report_sha256="7" * 64))
            db.execute("UPDATE paired_launch_qualification SET record = ?",
                       (canonical_json(changed.to_dict()["qualification"]),))
        with self.assertRaises(RecoveryRequired):
            self.open().before_start(self.run_id)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM paired_launch_qualification")
        with self.assertRaises(RecoveryRequired):
            self.open().before_start(self.run_id)

    def test_old_journal_without_launch_table_retains_its_original_read_only_digest(self):
        self.restore()
        self.journal.record_before_start(self.record)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM sqlite_schema WHERE name='paired_launch_qualification'").fetchone())
            db.execute("PRAGMA query_only=ON")
            restored = read_retained_before_start(
                db, self.run_id, deployment_sha256=DEPLOYMENT, analysis_sha256="a" * 64, simulator_sha256="b" * 64,
            )
        self.assertEqual(restored, self.record)
        self.assertNotIn("qualification", restored.to_dict())
        self.assertEqual(restored.sha256, sha256(canonical_json(restored.to_dict())).hexdigest())
        self.assertEqual(self.open().before_start(self.run_id), restored)

    def test_launch_provenance_requires_distinct_reports_a_common_boot_and_ordered_link(self):
        launch = launch_record(self.record.host_boot_id)
        for change in (
            {"before_run_id": launch.after_run_id}, {"paused_run_id": self.record.run_id},
            {"after_report_sha256": launch.paused_report_sha256}, {"ruleset_sha256": "not-a-pin"},
            {"link_started_ns": launch.finished.observed_at_ns}, {"link_started_ns": True},
            {"finished": HostClockSample(HostClock("aaaaaaaa-1111-4111-8111-111111111111", 4, 12345), 1)},
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                replace(self.record, qualification=replace(launch, **change))
        with self.assertRaises(RecoveryRequired):
            PairedBeforeStart.from_observations(
                self.run_id, deployment_sha256=DEPLOYMENT, provider=self.pair.provider, link=self.pair.before,
                boot=self.boot, peer=self.peer, qualification=replace(launch, link_started_ns=1000),
            )

    def test_before_start_is_exact_immutable_and_required_before_both_starts(self):
        self.restore()
        self.define()
        for role in (ANALYSIS, SIMULATOR):
            with self.assertRaisesRegex(RecoveryRequired, "durable before-start"):
                self.journal.require_mutation(role, self.run_id, Mutation.START_PAUSED)
        self.assertIsNone(self.open().before_start(self.run_id))
        self.journal.record_before_start(self.record)
        self.open().record_before_start(self.record)
        self.assertEqual(self.open().before_start(self.run_id), self.record)
        with self.assertRaisesRegex(RecoveryRequired, "already has a different"):
            self.open().record_before_start(replace(self.record, provider_sha256="e" * 64))
        self.pause()

    def test_before_start_refuses_missing_restore_wrong_boot_and_already_started(self):
        for journal in (self.analysis, self.simulator):
            journal.bind_host_boot(self.run_id, self.record.host_boot_id)
        self.acknowledge(ANALYSIS, Mutation.RESTORE)
        with self.assertRaisesRegex(RecoveryRequired, "both acknowledged restores"):
            self.journal.record_before_start(self.record)
        self.acknowledge(SIMULATOR, Mutation.RESTORE)
        with self.assertRaisesRegex(RecoveryRequired, "analysis run.*host boot"):
            self.journal.record_before_start(replace(self.record, host_boot_id="eeeeeeee-0000-4000-8000-000000000001"))
        self.acknowledge(ANALYSIS, Mutation.START_PAUSED, gate=False)
        with self.assertRaisesRegex(RecoveryRequired, "no prior start"):
            self.journal.record_before_start(self.record)

    def test_pair_and_both_role_digests_are_immutable_across_reopen(self):
        with self.assertRaisesRegex(RecoveryRequired, "different deployment or role"):
            PairedRunJournal(
                self.path, deployment_sha256=DEPLOYMENT, analysis=self.simulator, simulator=self.analysis,
                provider_generation=(self.pair.provider.endpoint.pid, self.pair.provider.endpoint.start_ticks),
            )
        with self.assertRaisesRegex(RecoveryRequired, "different deployment or role"):
            PairedRunJournal(
                self.path, deployment_sha256="e" * 64, analysis=self.analysis, simulator=self.simulator,
                provider_generation=(self.pair.provider.endpoint.pid, self.pair.provider.endpoint.start_ticks),
            )
        with self.assertRaisesRegex(ValueError, "distinct typed"):
            PairedRunJournal(
                self.path, deployment_sha256=DEPLOYMENT, analysis=self.analysis, simulator=self.analysis,
                provider_generation=(self.pair.provider.endpoint.pid, self.pair.provider.endpoint.start_ticks),
            )
        with self.assertRaisesRegex(ValueError, "distinct private"):
            PairedRunJournal(
                self.root / "analysis.sqlite3", deployment_sha256=DEPLOYMENT, analysis=self.analysis, simulator=self.simulator,
                provider_generation=(self.pair.provider.endpoint.pid, self.pair.provider.endpoint.start_ticks),
            )

    def test_named_pending_rpc_quarantines_other_role_without_settling_it(self):
        elsewhere = "1" * 32 if self.run_id != "1" * 32 else "2" * 32
        pending = self.simulator.begin(elsewhere, Mutation.STOP)
        for operation in (Mutation.RESTORE, Mutation.STOP, Mutation.DEFINE_BLANK, Mutation.RESET):
            with self.subTest(operation=operation), self.assertRaisesRegex(RecoveryRequired, f"simulator stop for {elsewhere}"):
                self.open().require_mutation(ANALYSIS, self.run_id, operation)
        self.assertEqual(self.simulator.pending(), pending)
        self.assertIsNone(self.analysis.pending())
        self.simulator.acknowledge(pending)
        self.journal.require_mutation(ANALYSIS, self.run_id, Mutation.RESET)
        with self.assertRaisesRegex(RecoveryRequired, "cannot issue"):
            self.journal.require_mutation(ANALYSIS, self.run_id, Mutation.DEFINE_SIMULATOR_PROBE)

    def test_cleanup_checks_stable_policy_and_provider_but_allows_later_brackets(self):
        self.journal.verify_cleanup_observations(self.run_id, provider=self.pair.provider, link=self.pair.after)
        self.restore()
        self.journal.record_before_start(self.record)
        self.open().verify_cleanup_observations(self.run_id, provider=self.pair.provider, link=self.pair.after)
        for later in (
            replace(self.pair.after, ruleset_generation=self.pair.after.ruleset_generation + 1),
            replace(self.pair.after, qdiscs=replace(self.pair.after.qdiscs, root_handles=(11, 12, 13))),
            replace(self.pair.after, packet_sockets_after=replace(
                self.pair.after.packet_sockets_after,
                namespace=replace(self.pair.after.topology.namespace, inode=self.pair.after.topology.namespace.inode + 1),
            )),
        ):
            with self.subTest(later=later), self.assertRaisesRegex(RecoveryRequired, "stable host link policy"):
                self.open().verify_cleanup_observations(self.run_id, provider=self.pair.provider, link=later)
        different = replace(self.pair.provider, config=replace(self.pair.provider.config, config_sha256="f" * 64))
        with self.assertRaisesRegex(RecoveryRequired, "cleanup provider"):
            self.open().verify_cleanup_observations(self.run_id, provider=different, link=self.pair.after)

    def test_simulator_start_requires_a_pinned_analysis_generation_after_the_provider(self):
        self.restore()
        self.journal.record_before_start(self.record)
        self.define()
        self.acknowledge(ANALYSIS, Mutation.START_PAUSED)
        with self.assertRaisesRegex(RecoveryRequired, "analysis generation"):
            self.journal.require_mutation(SIMULATOR, self.run_id, Mutation.START_PAUSED)
        paused = self.pair.a_paused
        ticks = self.pair.provider.endpoint.start_ticks - 1
        self.analysis.pin_process(self.run_id, ProcessGeneration(paused.active.active_id, paused.qemu.pid, ticks))
        with self.assertRaisesRegex(RecoveryRequired, "analysis generation"):
            self.journal.require_mutation(SIMULATOR, self.run_id, Mutation.START_PAUSED)
        self.journal.require_mutation(ANALYSIS, self.run_id, Mutation.STOP)

    def test_provider_generation_requires_exact_bounded_integers(self):
        for invalid in (None, (2,), (2, True), (True, 2), (1, 2), (2, 0), (2, 2**64), (2**31, 2)):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "daemon PID and start ticks"):
                PairedRunJournal(
                    self.path, deployment_sha256=DEPLOYMENT, analysis=self.analysis, simulator=self.simulator,
                    provider_generation=invalid,
                )

    def test_simulator_start_requires_the_acknowledged_analysis_start(self):
        self.restore()
        self.journal.record_before_start(self.record)
        self.define()
        with self.assertRaisesRegex(RecoveryRequired, "startup"):
            self.journal.require_mutation(SIMULATOR, self.run_id, Mutation.START_PAUSED)
        self.pause()

    def test_real_readiness_bytes_unlock_analysis_and_survive_reopen(self):
        self.prepare()
        with self.assertRaisesRegex(RecoveryRequired, "exact acknowledged startup order"):
            self.journal.require_mutation(ANALYSIS, self.run_id, Mutation.RESUME, boot=self.boot, peer=self.peer)
        with self.assertRaisesRegex(RecoveryRequired, "acknowledged resume while analysis is still paused"):
            self.retain()
        self.acknowledge(SIMULATOR, Mutation.RESUME)
        with self.assertRaisesRegex(RecoveryRequired, "first durable simulator readiness"):
            self.journal.require_mutation(ANALYSIS, self.run_id, Mutation.RESUME, boot=self.boot, peer=self.peer)
        self.assertIsNone(self.readiness(journal=self.open()))
        saved = self.retain()
        self.assertEqual(saved.prefix, self.raw)
        self.assertEqual(saved.prefix_sha256, sha256(self.raw).hexdigest())
        self.assertEqual(saved.before_start_sha256, self.record.sha256)
        self.assertEqual(saved.analysis, self.analysis.identity(self.run_id))
        self.assertEqual(saved.simulator, self.simulator.identity(self.run_id))
        self.assertEqual(self.raw[saved.link_offset:saved.link_offset + saved.link_length], self.link_raw)
        self.assertEqual(self.raw[saved.service_offset:saved.service_offset + saved.service_length], self.service_raw)
        self.assertEqual(self.readiness(journal=self.open()), saved)
        self.assertEqual(self.retain(), saved)
        with self.assertRaisesRegex(RecoveryRequired, "first simulator readiness observation is already retained"):
            self.retain(self.poll(self.raw + b"Additional console output\n"))
        self.acknowledge(ANALYSIS, Mutation.RESUME)
        self.assertEqual(self.readiness(journal=self.open()), saved)
        with self.assertRaisesRegex(RecoveryRequired, "while analysis is still paused"):
            self.retain()

    def test_refuses_stale_receipts_and_forged_raw_metadata_before_analysis_resume(self):
        self.prepare()
        self.acknowledge(SIMULATOR, Mutation.RESUME)
        poll = self.poll()
        for stale in (
            replace(poll, prefix=replace(poll.prefix, identity=LogIdentity(9, 99))),
            replace(poll, prefix=replace(poll.prefix, observed_size_bytes=len(self.raw) - 1)),
            replace(poll, prefix=replace(poll.prefix, data=self.raw[:-4])),
            replace(poll, ready=replace(poll.ready, link=replace(poll.ready.link, offset=0))),
            replace(poll, paused=replace(poll.paused, qemu=replace(poll.paused.qemu, start_ticks=123))),
        ):
            with self.subTest(stale=stale), self.assertRaises(RecoveryRequired):
                self.retain(stale)
        self.assertIsNone(self.readiness())
        saved = self.retain()
        with self.assertRaisesRegex(RecoveryRequired, "exact recorded paired boot, peer and world"):
            self.readiness(peer=replace(self.peer, link_policy_sha256="e" * 64))
        self.assertEqual(self.readiness(), saved)

    def test_prefix_corruption_refuses_analysis_resume_and_allows_known_cleanup(self):
        self.prepare()
        self.acknowledge(SIMULATOR, Mutation.RESUME)
        self.retain()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE paired_simulator_ready SET prefix = ?", (b"x" + self.raw[1:],))
        self.assertEqual(self.open().before_start(self.run_id), self.record)
        with self.assertRaisesRegex(RecoveryRequired, "recorded digests"):
            self.journal.require_mutation(ANALYSIS, self.run_id, Mutation.RESUME, boot=self.boot, peer=self.peer)
        self.journal.require_mutation(SIMULATOR, self.run_id, Mutation.STOP)

    def test_conflicting_definitions_refuse_resume_but_permit_stop(self):
        self.prepare()
        digest = self.analysis.identity(self.run_id).definition_sha256
        with closing(sqlite3.connect(self.root / "simulator.sqlite3")) as db, db:
            db.execute("UPDATE enrollments SET definition_sha256 = ?", (digest,))
        reopened = self.open()
        with self.assertRaisesRegex(RecoveryRequired, "definition"):
            reopened.require_mutation(SIMULATOR, self.run_id, Mutation.RESUME)
        reopened.require_mutation(SIMULATOR, self.run_id, Mutation.STOP)

    def test_readiness_requires_distinct_definitions_and_file_identities(self):
        self.prepare()
        self.acknowledge(SIMULATOR, Mutation.RESUME)
        ready = self.retain()
        for identity in (
            replace(ready.analysis, definition_sha256=ready.simulator.definition_sha256),
            replace(ready.analysis, output=ready.simulator.directory, directory=ready.simulator.output),
        ):
            with self.subTest(identity=identity), self.assertRaises(ValueError):
                replace(ready, analysis=identity)

    def test_changed_durable_generation_cannot_revalidate_original_ready_row(self):
        self.prepare()
        self.acknowledge(SIMULATOR, Mutation.RESUME)
        self.retain()
        with closing(sqlite3.connect(self.root / "analysis.sqlite3")) as db, db:
            # Keep the launch order plausible so the original digest has to reject the replacement.
            db.execute("UPDATE enrollments SET start_ticks = ?", (str(self.pair.a_paused.qemu.start_ticks - 1),))
        with self.assertRaisesRegex(RecoveryRequired, "pinned role identities"):
            self.readiness(journal=self.open())

    def test_missing_start_authorization_with_durable_start_refuses_cleanup_verification(self):
        self.prepare()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM paired_before_start")
        with self.assertRaisesRegex(RecoveryRequired, "startup without a before-start observation"):
            self.open().verify_cleanup_observations(self.run_id, provider=self.pair.provider, link=self.pair.after)
        self.journal.require_mutation(SIMULATOR, self.run_id, Mutation.STOP)

    def test_missing_simulator_ready_row_with_durable_analysis_resume_refuses_readback(self):
        self.prepare()
        self.acknowledge(SIMULATOR, Mutation.RESUME)
        self.retain()
        self.acknowledge(ANALYSIS, Mutation.RESUME)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM paired_simulator_ready")
        with self.assertRaisesRegex(RecoveryRequired, "analysis mutation history shows resume"):
            self.readiness(journal=self.open())


if __name__ == "__main__":
    unittest.main()
