# SPDX-License-Identifier: GPL-3.0-or-later

import errno
import io
import json
import sqlite3
import unittest
from contextlib import closing, contextmanager, redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import UUID

import test_controller as controller_fixture
import test_managed_evidence_publication as publication_fixture
from test_paired_controller_cli import QUALIFICATION_FLAGS
import test_paired_network_smoke_backend as paired_fixture
import test_smoke_backend as blackout_fixture
from chameleon import controller, managed_evidence, paired_cli, smoke_cli, smoke_control
from chameleon.__main__ import main
from chameleon.console_capture import LogIdentity
from chameleon.controller import CleanupStatus, Controller, Outcome, Phase
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import EvidenceError


_DIAGNOSTIC_CODE = "storage-capacity-exhausted"
_PRIVATE = "unshared-storage-name"
_OLD_RUN = "a12891e8500d40d19037e6d4afd3ec61"
_NEW_RUN = "171c858296bb49e186b0c82862512b29"


def _call_cli(*arguments):
    output, errors = io.StringIO(), io.StringIO()
    with redirect_stdout(output), redirect_stderr(errors):
        code = main(list(arguments))
    return code, output.getvalue(), errors.getvalue()


def _raise_wrapped(error):
    try:
        raise error
    except (OSError, sqlite3.Error) as cause:
        raise EvidenceError(f"Could not write a managed file under {_PRIVATE}") from cause


def _coded_sqlite_full():
    error = sqlite3.OperationalError(_PRIVATE)
    error.sqlite_errorcode = sqlite3.SQLITE_FULL
    return error


class ManagedCapacityControllerTests(unittest.TestCase):
    def make_controller(self, journal, backend, publisher):
        return Controller(journal, controller_fixture.LAB_ID, backend,
                          lab_binding_sha256=controller_fixture.LAB_BINDING_SHA256, publisher=publisher)

    def test_nested_quota_and_sqlite_full_errors_survive_restart_then_clear(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            with closing(sqlite3.connect(root / "limited.sqlite3")) as db:
                db.execute("CREATE TABLE bounded(value BLOB)")
                pages, = db.execute("PRAGMA page_count").fetchone()
                db.execute(f"PRAGMA max_page_count={pages}")
                with self.assertRaises(sqlite3.OperationalError) as raised:
                    db.execute("INSERT INTO bounded VALUES (zeroblob(?))", (65536,))
            full = raised.exception
            self.assertEqual(full.sqlite_errorcode, sqlite3.SQLITE_FULL)
            for name, error in (("quota", OSError(errno.EDQUOT, _PRIVATE)), ("sqlite", full)):
                with self.subTest(source=name):
                    journal = root / f"{name}.sqlite3"
                    backend = controller_fixture.RecordingBackend()
                    publisher = controller_fixture.RecordingPublisher()
                    publisher.hook = lambda _record, _budget: _raise_wrapped(error)
                    first = self.make_controller(journal, backend, publisher)
                    blocked = first.run(controller_fixture.SPEC)
                    self.assertEqual((blocked.outcome, blocked.cleanup), (Outcome.COMPLETED, CleanupStatus.VERIFIED))
                    self.assertTrue(blocked.publication_pending)
                    self.assertIs(blocked.storage_capacity_failure, Phase.PUBLISH)
                    mutations = tuple(backend.calls)

                    reopened = self.make_controller(journal, backend, publisher)
                    self.assertIs(reopened.get(blocked.run_id).storage_capacity_failure, Phase.PUBLISH)
                    self.assertIs(reopened.recover().storage_capacity_failure, Phase.PUBLISH)
                    self.assertEqual(tuple(backend.calls), mutations)
                    publisher.hook = None
                    succeeded = reopened.recover()
                    self.assertEqual(succeeded.run_id, blocked.run_id)
                    self.assertFalse(succeeded.pending)
                    self.assertFalse(succeeded.publication_pending)
                    self.assertIsNone(succeeded.storage_capacity_failure)
                    self.assertIsNone(reopened.get(blocked.run_id).storage_capacity_failure)
                    self.assertEqual(tuple(backend.calls), mutations)
                    errors = [event.error for event in reopened.events(blocked.run_id) if event.error]
                    self.assertEqual(errors, [_DIAGNOSTIC_CODE, _DIAGNOSTIC_CODE])

    def test_capacity_words_in_noncapacity_error_paths_are_ignored(self):
        with TemporaryDirectory() as temporary:
            journal = Path(temporary, "controller.sqlite3")
            backend = controller_fixture.RecordingBackend()
            publisher = controller_fixture.RecordingPublisher()
            publisher.hook = lambda _record, _budget: _raise_wrapped(OSError(errno.ENOSPC, _PRIVATE))
            blocked = self.make_controller(journal, backend, publisher).run(controller_fixture.SPEC)
            self.assertTrue(blocked.publication_pending)
            self.assertIs(blocked.storage_capacity_failure, Phase.PUBLISH)
            missing = FileNotFoundError(errno.ENOENT, "missing file", "ENOSPC-EDQUOT-SQLITE_FULL")
            publisher.hook = lambda _record, _budget: _raise_wrapped(missing)
            reopened = self.make_controller(journal, backend, publisher)
            retried = reopened.recover()
            self.assertTrue(retried.publication_pending)
            self.assertIsNone(retried.storage_capacity_failure)
            self.assertTrue(any(event.error == _DIAGNOSTIC_CODE for event in reopened.events(blocked.run_id)))

    def test_failure_during_fixture_collection_records_execute_phase_and_cleans_up(self):
        with TemporaryDirectory() as temporary:
            journal = Path(temporary, "controller.sqlite3")
            backend = controller_fixture.RecordingBackend()
            backend.hooks["observe"] = lambda _budget: _raise_wrapped(OSError(errno.EDQUOT, _PRIVATE))
            active = self.make_controller(journal, backend, controller_fixture.RecordingPublisher())
            record = active.run(controller_fixture.SPEC)
            self.assertEqual((record.outcome, record.cleanup), (Outcome.FAILED, CleanupStatus.VERIFIED))
            self.assertIs(record.storage_capacity_failure, Phase.EXECUTE)
            self.assertEqual((backend.calls.count("stop"), backend.calls.count("reset")), (1, 1))
            self.assertIn((Phase.EXECUTE, _DIAGNOSTIC_CODE), [
                (event.phase, event.error) for event in active.events(record.run_id)
            ])

    def test_sqlite_full_after_publication_keeps_the_acknowledgement_pending(self):
        fixture = blackout_fixture.SmokeBackendTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        spec = blackout_fixture.smoke_run_spec(fixture.world)
        baseline = fixture.controller.run(spec)
        self.assertFalse(baseline.publication_pending)
        baseline_directory = fixture.evidence_root / baseline.run_id
        baseline_files = publication_fixture._snapshot(baseline_directory)
        baseline_events = EvidenceBundle.open(fixture.evidence_root, baseline.run_id).verify()
        fixture.control.reset.reset_mock()

        actual_database = fixture.controller._database
        published = []
        failures = []

        def publish_then_enable_limit(record, budget):
            result = fixture._after_cleanup(record, budget)
            published.append(record.run_id)
            return result

        @contextmanager
        def limited_database():
            with actual_database() as db:
                if published:
                    pages, = db.execute("PRAGMA page_count").fetchone()
                    free_pages, = db.execute("PRAGMA freelist_count").fetchone()
                    self.assertEqual(free_pages, 0)
                    self.assertEqual(db.execute(f"PRAGMA max_page_count = {pages}").fetchone()[0], pages)
                    # Force the acknowledgement to need a new page on the same
                    # connection. The trigger and the page limit are local to it.
                    db.execute("""CREATE TEMP TRIGGER grow_journal_on_ack BEFORE UPDATE OF publication_pending ON main.runs
                    WHEN OLD.publication_pending = 1 AND NEW.publication_pending = 0 BEGIN
                        INSERT INTO events (run_id, phase, timestamp_utc, error)
                        VALUES (NEW.run_id, 'publish', NEW.end_utc, zeroblob(65536));
                    END""")
                try:
                    yield db
                except sqlite3.Error as error:
                    failures.append(error.sqlite_errorcode)
                    raise

        with (
            patch.object(fixture.publisher, "side_effect", new=publish_then_enable_limit),
            patch.object(fixture.controller, "_database", side_effect=limited_database),
        ):
            blocked = fixture.controller.run(spec)
        self.assertEqual(published, [blocked.run_id])
        self.assertEqual(failures, [sqlite3.SQLITE_FULL])
        self.assertIs(blocked.storage_capacity_failure, Phase.PUBLISH)
        code, failure = smoke_cli._record_result(blocked, recover=False)
        self.assertEqual((code, failure["diagnostic"]), (1, {"code": _DIAGNOSTIC_CODE, "phase": "publish"}))
        self.assertTrue(blocked.publication_pending)
        self.assertIs(blocked.cleanup, CleanupStatus.VERIFIED)
        stored = fixture.controller.get(blocked.run_id)
        self.assertTrue(stored.publication_pending)
        self.assertIsNone(stored.storage_capacity_failure)
        bundle_directory = fixture.evidence_root / blocked.run_id
        original_files = publication_fixture._snapshot(bundle_directory)
        original_events = EvidenceBundle.open(fixture.evidence_root, blocked.run_id).verify()
        capture = fixture.evidence_root / ".blackout-smoke" / blocked.run_id / "console.stage"
        retained_capture = capture.read_bytes()
        cleanup_history = tuple(fixture.control.mock_calls)
        self.assertEqual(publication_fixture._snapshot(baseline_directory), baseline_files)

        reopened = Controller(
            fixture.journal, fixture.control.lab.lab_id, fixture.backend,
            lab_binding_sha256=fixture.control.lab.sha256, publisher=blackout_fixture.SmokeEvidenceStore(fixture.evidence_root),
        )
        recovered = reopened.recover(expected_spec=spec, expected_run_id=blocked.run_id)
        self.assertEqual(recovered.run_id, blocked.run_id)
        self.assertEqual((recovered.end_utc, recovered.cleanup), (blocked.end_utc, CleanupStatus.VERIFIED))
        self.assertFalse(recovered.pending)
        self.assertFalse(recovered.publication_pending)
        self.assertIsNone(recovered.storage_capacity_failure)
        self.assertEqual(tuple(fixture.control.mock_calls), cleanup_history)
        self.assertEqual(publication_fixture._snapshot(bundle_directory), original_files)
        self.assertEqual(EvidenceBundle.open(fixture.evidence_root, blocked.run_id).verify(), original_events)
        self.assertEqual(capture.read_bytes(), retained_capture)
        self.assertEqual(publication_fixture._snapshot(baseline_directory), baseline_files)
        self.assertEqual(EvidenceBundle.open(fixture.evidence_root, baseline.run_id).verify(), baseline_events)


class ManagedCapacityCliTests(unittest.TestCase):
    def assert_pending_capacity(self, response, *, run_id):
        code, output, errors = response
        self.assertEqual((code, errors), (1, ""))
        record = json.loads(output)
        self.assertEqual((record["ok"], record["status"]), (False, "pending"))
        self.assertEqual(record["diagnostic"], {"code": _DIAGNOSTIC_CODE, "phase": "publish"})
        self.assertEqual((record["record"]["run_id"], record["record"]["cleanup"]), (run_id, "verified"))
        self.assertTrue(record["record"]["publication_pending"])
        self.assertNotIn("storage_capacity_failure", record["record"])
        self.assertNotIn(_PRIVATE, output)

    def assert_recovered(self, response, *, run_id):
        code, output, errors = response
        self.assertEqual((code, errors), (0, ""))
        record = json.loads(output)
        self.assertEqual((record["ok"], record["status"]), (True, "recovered"))
        self.assertEqual(record["record"]["run_id"], run_id)
        self.assertFalse(record["record"]["publication_pending"])
        self.assertNotIn("storage_capacity_failure", record["record"])
        self.assertNotIn("diagnostic", record)

    def test_cli_allocation_failure_before_a_run_has_no_run_or_phase(self):
        for command, module, loader, error in (
            ("blackout", smoke_cli, "load_smoke_lab", OSError(errno.EDQUOT, _PRIVATE)),
            ("paired", paired_cli, "load_paired_lab", _coded_sqlite_full()),
        ):
            arguments = [command, "run", "--lab", "unused-lab", "--state", "unused-state"]
            if command == "blackout":
                arguments.extend(("--world", "unused-world"))
            else:
                arguments.extend(QUALIFICATION_FLAGS)
            with (
                self.subTest(command=command),
                patch.object(smoke_cli, "_require_linux"),
                patch.object(module, loader, side_effect=error),
            ):
                code, output, errors = _call_cli(*arguments)
                self.assertEqual((code, errors), (1, ""))
                record = json.loads(output)
                self.assertEqual((record["ok"], record["status"], record["record"]), (False, "failed", None))
                self.assertEqual(record["diagnostic"], {"code": _DIAGNOSTIC_CODE, "phase": None})
                self.assertNotIn(_PRIVATE, output)

    def test_paired_cli_reports_durable_enospc_until_the_same_run_is_published(self):
        scenario = paired_fixture.PairedNetworkSmokeBackendTests()
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        lab_and_state = ("--lab", str(scenario.root / "lab.json"), "--state", str(scenario.root))
        candidate = scenario.evidence / ".network-smoke" / managed_evidence.PUBLICATION_DIRECTORY / scenario.run_id
        with patch.object(paired_cli, "load_paired_lab", return_value=scenario.lab):
            with publication_fixture._manifest_capacity_error(candidate):
                self.assert_pending_capacity(
                    _call_cli("paired", "run", *lab_and_state, *QUALIFICATION_FLAGS), run_id=scenario.run_id,
                )
                cleanup_history = tuple(scenario.mutations)
                self.assert_pending_capacity(_call_cli("paired", "recover", *lab_and_state), run_id=scenario.run_id)
                self.assertEqual(tuple(scenario.mutations), cleanup_history)
            self.assert_recovered(_call_cli("paired", "recover", *lab_and_state), run_id=scenario.run_id)
        self.assertEqual(tuple(scenario.mutations), cleanup_history)
        self.assertTrue(scenario.bundle().verify())

    def test_blackout_cli_preserves_prior_sealed_evidence_during_capacity_recovery(self):
        fixture = blackout_fixture.SmokeBackendTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        state = fixture.journal.parent
        lab_state_world = (
            "--lab", str(state / "lab.json"), "--state", str(state), "--world", str(blackout_fixture.WORLD),
        )
        candidate = fixture.evidence_root / ".blackout-smoke" / managed_evidence.PUBLICATION_DIRECTORY / _NEW_RUN
        with (
            patch.object(smoke_cli, "_require_linux"),
            patch.object(smoke_cli, "load_smoke_lab", return_value=fixture.control.lab),
            patch.object(smoke_cli, "_private_path", side_effect=lambda path, _label: path),
            patch.object(smoke_cli, "_prepare_state", return_value=LogIdentity(1, 2)),
            patch.object(smoke_cli, "_register_state"),
            patch.object(smoke_cli, "_read_operator_file", return_value=blackout_fixture.WORLD.read_bytes()),
            patch.object(smoke_control, "SmokeLibvirtControl", return_value=fixture.control),
            patch.object(controller, "uuid4", side_effect=(UUID(_OLD_RUN), UUID(_NEW_RUN))),
        ):
            code, output, errors = _call_cli("blackout", "run", *lab_state_world)
            self.assertEqual((code, errors), (0, ""))
            self.assertEqual(json.loads(output)["record"]["run_id"], _OLD_RUN)
            before = publication_fixture._snapshot(fixture.evidence_root / _OLD_RUN)
            original = EvidenceBundle.open(fixture.evidence_root, _OLD_RUN).verify()

            with publication_fixture._manifest_capacity_error(candidate):
                self.assert_pending_capacity(_call_cli("blackout", "run", *lab_state_world), run_id=_NEW_RUN)
                cleanup_history = tuple(fixture.control.mock_calls)
                self.assert_pending_capacity(_call_cli("blackout", "recover", *lab_state_world), run_id=_NEW_RUN)
                self.assertEqual(tuple(fixture.control.mock_calls), cleanup_history)
                self.assertEqual(publication_fixture._snapshot(fixture.evidence_root / _OLD_RUN), before)
            self.assert_recovered(_call_cli("blackout", "recover", *lab_state_world), run_id=_NEW_RUN)
        self.assertEqual(tuple(fixture.control.mock_calls), cleanup_history)
        self.assertEqual(fixture.control.reset.call_count, 2)
        self.assertEqual(publication_fixture._snapshot(fixture.evidence_root / _OLD_RUN), before)
        self.assertEqual(EvidenceBundle.open(fixture.evidence_root, _OLD_RUN).verify(), original)
        self.assertTrue(EvidenceBundle.open(fixture.evidence_root, _NEW_RUN).verify())


if __name__ == "__main__":
    unittest.main()
