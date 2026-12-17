# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import signal
import sqlite3
import sys
import unittest
from contextlib import ExitStack, closing, redirect_stderr, redirect_stdout
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from unittest.mock import patch, sentinel

import test_connected_link_observation as scripted_link
import test_paired_lab_config as scripted_enrollment
import test_paired_network_smoke_backend as scripted_pair
from chameleon import paired_cli, paired_lab_config, paired_qualification
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.controller import CleanupStatus, ContainmentRejected, EvidenceStatus, LabBusy, Outcome, RecoveryRequired, RunRecord, RunSpec
from chameleon.controller_status import RetainedPausedReport
from chameleon.evidence_manifest import canonical_json
from chameleon.events import EventType
from chameleon.fixture_receipts import FixtureId
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_SHA256
from chameleon.link_firewall import render_link_firewall
from chameleon.paired_launch import PairedQualification
from chameleon.paired_paused_links import verify_idle_link_observation
from chameleon.paused_report import encode_paused_report
from chameleon.simulator_link import LinkRole
from chameleon.smoke_journal import Mutation


LAB = Path.cwd() / "private-paired-enrollment.json"
STATE = Path.cwd() / "private-paired-state"
QUALIFICATION = PairedQualification(
    run_id="a44e941935d54ee5ae4696edb407e040", report_sha256="9" * 64,
    ruleset=STATE / "ruleset.json", link_controls=(STATE / "before.json", "6" * 64, STATE / "after.json", "8" * 64),
)
_QUALIFICATION_GROUPS = (
    ("--qualification", QUALIFICATION.run_id, QUALIFICATION.report_sha256),
    ("--ruleset", str(QUALIFICATION.ruleset)),
    ("--link-controls", *map(str, QUALIFICATION.link_controls)),
)
QUALIFICATION_FLAGS = tuple(value for group in _QUALIFICATION_GROUPS for value in group)
LINK_REQUIREMENTS = (
    ((), False, False),
    (("--require-quiet-link",), True, False),
    (("--require-stable-framing",), False, True),
    (("--require-quiet-link", "--require-stable-framing"), True, True),
)

SOURCE_ID = "6dba08609a2f468aa7381d71e74bbf59"
RECORD = RunRecord(
    "22467bd78ad849088b539c76178d31ff", "reviewed-pair", "a" * 64,
    RunSpec(FixtureId.NETWORK, NETWORK_SMOKE_FIXTURE_SHA256, "b" * 64),
    "2026-12-09T14:00:00Z", "2026-12-09T14:00:01Z", Outcome.COMPLETED, 1,
    EvidenceStatus.COMPLETE, CleanupStatus.VERIFIED, False,
)


def incomplete_qualification_flags():
    for missing in _QUALIFICATION_GROUPS:
        yield missing[0], tuple(value for group in _QUALIFICATION_GROUPS if group != missing for value in group)


class PairedControllerCliTests(unittest.TestCase):
    def setUp(self):
        self.load = self.enterContext(patch.object(paired_cli, "load_paired_lab", return_value=sentinel.lab))
        self.session_type = self.enterContext(patch.object(paired_cli, "PairedNetworkSmokeSession"))
        self.session = self.session_type.return_value
        self.session.run.return_value = RECORD
        self.session.replay.return_value = RECORD
        for target in ("sqlite3.connect", "chameleon.libvirt_control.subprocess.Popen"):
            self.enterContext(patch(target, side_effect=AssertionError(f"Unexpected CLI side effect {target}")))

    def invoke(self, operation, *flags, source=None):
        arguments = ["paired", operation]
        if source is not None:
            arguments.append(source)
        arguments.extend(("--lab", str(LAB), "--state", str(STATE), *flags))
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            try:
                code = main(arguments)
            except SystemExit as exc:
                code = exc.code
        return code, output.getvalue(), errors.getvalue()

    def assert_session(self, *, dns=False, tcp=False, http=False, resources=False, qualified=False):
        self.load.assert_called_once_with(LAB)
        self.session_type.assert_called_once_with(
            sentinel.lab, STATE, operator_authorized=True, capture_dns=dns, capture_tcp=tcp, capture_http=http,
            capture_resources=resources, **({"qualification": QUALIFICATION} if qualified else {}),
        )

    def assert_cancellable(self, operation, *args, **options):
        operation.assert_called_once()
        self.assertEqual(operation.call_args.args, args)
        self.assertEqual(set(operation.call_args.kwargs), {"cancellation", *options})
        self.assertEqual({key: operation.call_args.kwargs[key] for key in options}, options)
        event = operation.call_args.kwargs["cancellation"]
        self.assertIsInstance(event, Event)
        self.assertFalse(event.is_set())

    def test_run_forwards_capture_selection_and_preserves_a_nonzero_fixture_exit(self):
        code, output, errors = self.invoke(
            "run", *QUALIFICATION_FLAGS, "--capture-dns", "--capture-tcp", "--capture-http", "--capture-resources",
        )
        self.assertEqual((code, errors), (0, ""))
        report = json.loads(output)
        self.assertIs(report["ok"], True)
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["record"]["exit_code"], 1)
        self.assertEqual(report["record"]["outcome"], "completed")
        self.assert_session(dns=True, tcp=True, http=True, resources=True, qualified=True)
        self.assert_cancellable(self.session.run)
        self.session.recover.assert_not_called()
        self.session.replay.assert_not_called()

    def test_replay_forwards_exact_source_and_independent_capture_flags(self):
        digest = "3" * 64
        code, output, errors = self.invoke(
            "replay", *QUALIFICATION_FLAGS, "--capture-http", "--capture-resources", "--manifest-sha256", digest, source=SOURCE_ID,
        )
        self.assertEqual((code, errors), (0, ""))
        self.assertEqual(json.loads(output)["replay_of"], SOURCE_ID)
        self.assert_session(http=True, resources=True, qualified=True)
        self.assert_cancellable(self.session.replay, SOURCE_ID, manifest_sha256=digest)
        self.session.run.assert_not_called()
        self.session.recover.assert_not_called()

    def test_run_and_replay_forward_independent_link_requirements(self):
        for operation, source in (("run", None), ("replay", SOURCE_ID)):
            for flags, quiet, stable in LINK_REQUIREMENTS:
                with self.subTest(operation=operation, flags=flags):
                    self.session_type.reset_mock()
                    code, _, errors = self.invoke(operation, *QUALIFICATION_FLAGS, *flags, source=source)
                    self.assertEqual((code, errors), (0, ""))
                    self.session_type.assert_called_once()
                    qualification = self.session_type.call_args.kwargs["qualification"]
                    self.assertIs(qualification.require_quiet_link, quiet)
                    self.assertIs(qualification.require_stable_framing, stable)
                    self.assertEqual(qualification, replace(
                        QUALIFICATION, require_quiet_link=quiet, require_stable_framing=stable,
                    ))
                    getattr(self.session, operation).assert_called_once()

    def test_recovery_cannot_select_launch_link_requirements(self):
        for flag in ("--require-quiet-link", "--require-stable-framing"):
            with self.subTest(flag=flag):
                code, output, errors = self.invoke("recover", flag)
                self.assertEqual((code, output), (2, ""))
                self.assertIn(flag, errors)
        self.load.assert_not_called()
        self.session_type.assert_not_called()

    def test_recovery_preserves_the_previous_outcome_and_installs_no_run_handler(self):
        self.session.recover.return_value = replace(RECORD, outcome=Outcome.INTERRUPTED, exit_code=None)
        with patch.object(signal, "signal", side_effect=AssertionError("Recovery installed a run signal handler")):
            code, output, errors = self.invoke("recover")
        self.assertEqual((code, errors), (0, ""))
        report = json.loads(output)
        self.assertEqual((report["status"], report["record"]["outcome"]), ("recovered", "interrupted"))
        self.assert_session()
        self.session.recover.assert_called_once_with()
        self.session.run.assert_not_called()
        self.session.replay.assert_not_called()

    def test_recovery_reports_an_empty_journal(self):
        self.session.recover.return_value = None
        code, output, errors = self.invoke("recover")
        self.assertEqual((code, errors), (0, ""))
        self.assertEqual(json.loads(output), {"ok": True, "status": "no-pending-run", "record": None})
        self.assert_session()
        self.session.recover.assert_called_once_with()

    def test_pending_busy_and_quarantine_do_not_report_success(self):
        self.session.run.return_value = replace(RECORD, cleanup=CleanupStatus.FAILED, pending=True)
        code, output, errors = self.invoke("run", *QUALIFICATION_FLAGS)
        self.assertEqual((code, errors), (1, ""))
        report = json.loads(output)
        self.assertEqual((report["ok"], report["status"], report["record"]["cleanup"]), (False, "pending", "failed"))

        for error, expected in (
            (LabBusy("active lease"), "busy"),
            (RecoveryRequired("unacknowledged provider call"), "recovery-required"),
        ):
            with self.subTest(status=expected):
                self.session.recover.side_effect = error
                code, output, errors = self.invoke("recover")
                self.assertEqual((code, errors), (1, ""))
                report = json.loads(output)
                self.assertEqual((report["ok"], report["status"]), (False, expected))
                self.assertIn(str(error), report["error"])
        self.session.replay.assert_not_called()

    def test_run_and_replay_require_all_qualification_inputs_before_loading_the_lab(self):
        for operation, source in (("run", None), ("replay", SOURCE_ID)):
            for missing, flags in incomplete_qualification_flags():
                with self.subTest(operation=operation, missing=missing):
                    code, output, errors = self.invoke(operation, *flags, source=source)
                    self.assertEqual((code, output), (2, ""))
                    self.assertIn(missing, errors)
        self.load.assert_not_called()
        self.session_type.assert_not_called()

    def test_invalid_options_and_replay_ids_do_not_open_the_lab_or_state(self):
        for operation, flags, source in (
            ("run", ("--capture-tcp",), None),
            ("recover", ("--capture-dns",), None),
            ("recover", ("--capture-http",), None),
            ("recover", ("--capture-resources",), None),
            ("recover", QUALIFICATION_FLAGS, None),
            ("qualify-paused", (), None),
            ("qualify-paused", ("--operator-authorized", "--capture-dns"), None),
            ("qualify-paused", ("--operator-authorized", *QUALIFICATION_FLAGS), None),
            ("run", ("--world", "other-world.json"), None),
            ("replay", ("--capture-tcp",), SOURCE_ID),
            ("replay", (), None),
            ("replay", (), "../outside"),
            ("replay", (), SOURCE_ID.upper()),
        ):
            with self.subTest(operation=operation, flags=flags, source=source):
                pins = QUALIFICATION_FLAGS if operation in ("run", "replay") else ()
                code, output, errors = self.invoke(operation, *pins, *flags, source=source)
                self.assertIn(code, (1, 2))
                self.assertEqual(output, "")
                self.assertTrue(errors)
        self.load.assert_not_called()
        self.session_type.assert_not_called()

    def test_rejected_enrollment_does_not_create_a_session(self):
        self.load.side_effect = ConfigurationError("Unsafe enrollment path")
        code, output, errors = self.invoke("run", *QUALIFICATION_FLAGS)
        self.assertEqual((code, output), (1, ""))
        self.assertEqual(json.loads(errors), {"ok": False, "error": "Unsafe enrollment path"})
        self.session_type.assert_not_called()

    def test_programmatic_dispatch_only_accepts_qualification_for_execution(self):
        for operation, options in (
            ("run", {}), ("run", {"qualification": sentinel.untyped}),
            ("replay", {"source_experiment_id": SOURCE_ID}),
            ("replay", {"source_experiment_id": SOURCE_ID, "qualification": sentinel.untyped}),
            ("recover", {"qualification": QUALIFICATION}),
            ("qualify-paused", {"operator_authorized": True, "qualification": QUALIFICATION}),
        ):
            with self.subTest(operation=operation, options=options), self.assertRaisesRegex(ConfigurationError, "qualification"):
                paired_cli.run_paired_command(operation, lab_path=LAB, state_path=STATE, **options)
        self.load.assert_not_called()
        self.session_type.assert_not_called()

    def test_programmatic_recovery_cannot_override_the_staged_collector_profile(self):
        for flag in ("capture_http", "capture_resources"):
            with self.subTest(flag=flag), self.assertRaisesRegex(ConfigurationError, "staged collector profile"):
                paired_cli.run_paired_command("recover", lab_path=LAB, state_path=STATE, **{flag: True})
        self.load.assert_not_called()
        self.session_type.assert_not_called()

    def test_paused_report_must_belong_to_the_completed_qualification(self):
        record = replace(RECORD, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        self.session.qualify_paused.return_value = record, {
            "scope": "paired-paused-qualification", "run_id": SOURCE_ID, "deployment_sha256": record.lab_binding_sha256,
            "world_sha256": record.spec.world_sha256,
        }
        code, output, errors = self.invoke("qualify-paused", "--operator-authorized")
        self.assertEqual((code, errors), (1, ""))
        report = json.loads(output)
        self.assertEqual((report["ok"], report["status"]), (False, "failed"))
        self.assertNotIn("paused_observation", report)
        self.assert_session()
        self.assert_cancellable(self.session.qualify_paused)
        self.session.run.assert_not_called()

    def test_show_paused_refuses_an_observation_from_another_scope(self):
        retained = RetainedPausedReport(RECORD, {"scope": "other"}, "c" * 64)
        output, errors = io.StringIO(), io.StringIO()
        with (
            patch.object(paired_qualification, "inspect_paused_report", return_value=retained) as inspect,
            redirect_stdout(output), redirect_stderr(errors),
        ):
            code = main(["paired", "show-paused", "--state", str(STATE), "--run", SOURCE_ID])
        self.assertEqual((code, output.getvalue()), (1, ""))
        self.assertIn("valid paired paused qualification", json.loads(errors.getvalue())["error"])
        inspect.assert_called_once_with(STATE, run_id=SOURCE_ID)
        self.load.assert_not_called()
        self.session_type.assert_not_called()


class PairedLinkCliTests(unittest.TestCase):
    def setUp(self):
        self.link = self.enterContext(patch.object(
            paired_cli, "load_paired_link", return_value=(scripted_link.POLICY, scripted_link.VIEW),
        ))
        for target in ("sqlite3.connect", "chameleon.libvirt_control.subprocess.Popen", "chameleon.paired_cli.load_paired_lab"):
            self.enterContext(patch(target, side_effect=AssertionError(f"Unexpected link check side effect {target}")))

    def invoke(self, *flags):
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            code = main(["paired", "check-link", "--enrollment", str(LAB), *flags])
        return code, output.getvalue(), errors.getvalue()

    def test_link_only_report_runs_the_full_inspector(self):
        case = scripted_link.ConnectedLinkObservationTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        code, output, errors = self.invoke("--operator-authorized")
        self.assertEqual((code, errors), (0, ""))
        self.link.assert_called_once_with(LAB)
        case.calls.pin_network_namespace.assert_called_once_with(expected=scripted_link.POLICY.namespace)
        case.calls.read_tcx_observation.assert_called_once()
        self.assertEqual([call.kwargs["taps_attached"] for call in case.calls._snapshot.call_args_list], [False, False])
        self.assertEqual(case.calls.inspect_packet_socket_absence.call_count, 2)
        report = json.loads(output)
        self.assertRegex(report.pop("link_observation_sha256"), r"^[0-9a-f]{64}$")
        self.assertEqual(report, {
            "ok": True, "scope": "paired-host-link", "link_policy_sha256": scripted_link.LINK.sha256,
            "live_containment_verified": False,
        })

    def test_retains_idle_driver_replies_for_both_ports_in_snapshot_order(self):
        case = scripted_link.ConnectedLinkObservationTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        code, output, errors = self.invoke("--operator-authorized", "--include-channels")
        self.assertEqual((code, errors), (0, ""))
        observed = json.loads(output)
        self.assertIs(observed["live_containment_verified"], False)
        channels = observed["tap_channels"]
        self.assertEqual((channels["before_ns"], channels["after_ns"]), (200, 220))
        for stage in ("before", "after"):
            for role in ("analysis", "simulator"):
                item = channels[stage][role]
                self.assertEqual(item["ifindex"], getattr(scripted_link.POLICY, role + "_ifindex"))
                self.assertEqual((item["combined_count"], item["max_combined"]), (0, 1))
                self.assertEqual(bytes.fromhex(item["reply_hex"]), b"\x3c" + bytes(15) + b"\x01" + bytes(19))

    def test_opt_in_complete_observation_matches_the_reported_digest_and_enrollment(self):
        case = scripted_link.ConnectedLinkObservationTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        rendered = sha256(render_link_firewall(scripted_link.LINK)).hexdigest()
        case.calls.read_link_firewall_observation.return_value = replace(
            case.firewall, facts=replace(case.firewall.facts, rendered_policy_sha256=rendered),
        )
        code, output, errors = self.invoke("--operator-authorized", "--include-observation")
        self.assertEqual((code, errors), (0, ""))
        report = json.loads(output)
        self.assertNotIn("tap_channels", report)
        self.assertIs(report["live_containment_verified"], False)
        raw = report["link_observation"]
        digest = report["link_observation_sha256"]
        self.assertEqual(sha256(canonical_json(raw)).hexdigest(), digest)
        facts = verify_idle_link_observation(raw, scripted_link.POLICY, scripted_link.VIEW, expected_sha256=digest)
        self.assertEqual(facts.ruleset_generation, 8)
        self.assertEqual(facts.tcx, case.tcx)
        self.assertEqual(facts.tap_channels.after.simulator.combined_count, 0)
        with self.assertRaises(ConfigurationError):
            verify_idle_link_observation(raw, scripted_link.POLICY, replace(scripted_link.VIEW, mount_id=77),
                                         expected_sha256=digest)
        with self.assertRaises(ConfigurationError):
            verify_idle_link_observation(raw, scripted_link.POLICY, scripted_link.VIEW, expected_sha256="b" * 64)

    def test_conflicting_fields_and_nonboolean_requests_are_rejected_before_inspection(self):
        for flags in ({"include_channels": True, "include_observation": True},
                      {"include_channels": 1}, {"include_observation": 0}):
            with self.subTest(flags=flags), self.assertRaises(ConfigurationError):
                paired_cli.run_paired_link_check(LAB, operator_authorized=True, **flags)
        with self.assertRaises(SystemExit):
            self.invoke("--operator-authorized", "--include-observation", "--include-channels")
        self.link.assert_not_called()

    def test_missing_authorization_and_timeout_do_not_emit_a_report(self):
        with patch.object(paired_cli, "inspect_connected_link_before_capture") as inspect:
            code, output, errors = self.invoke()
            self.assertEqual((code, output), (1, ""))
            self.assertIn("explicit operator authorization", json.loads(errors)["error"])
            self.link.assert_not_called()
            inspect.assert_not_called()
            inspect.side_effect = TimeoutError()
            code, output, errors = self.invoke("--operator-authorized")
            self.assertEqual((code, output), (1, ""))
            self.assertIn("deadline elapsed", json.loads(errors)["error"])


class PairedControllerCliIntegrationTests(unittest.TestCase):
    def test_run_seals_verified_evidence_and_recover_finds_no_pending_work(self):
        scenario = scripted_pair.PairedNetworkSmokeBackendTests()
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        with patch.object(paired_cli, "load_paired_lab", return_value=scenario.lab) as load:
            report = self.invoke("run", scenario.root, *QUALIFICATION_FLAGS)
            record = report["record"]
            self.assertEqual((report["ok"], report["status"]), (True, "completed"))
            self.assertEqual(
                (record["run_id"], record["outcome"], record["cleanup"], record["evidence"], record["exit_code"],
                 record["pending"], record["publication_pending"]),
                (scenario.run_id, "completed", "verified", "complete", 0, False, False),
            )
            self.assertEqual(scenario.states, {LinkRole.ANALYSIS: "blank", LinkRole.SIMULATOR: "blank"})
            self.assertEqual(scenario.mutations[-4:], [
                (LinkRole.ANALYSIS, Mutation.DEFINE_BLANK), (LinkRole.ANALYSIS, Mutation.RESET),
                (LinkRole.SIMULATOR, Mutation.DEFINE_BLANK), (LinkRole.SIMULATOR, Mutation.RESET),
            ])
            bundle = scenario.bundle()
            self.assertEqual([event.event_type for event in bundle.verify()], [
                EventType.PROCESS_START, EventType.PROCESS_EXIT, EventType.FIXTURE_EXIT,
            ])
            self.assertEqual((bundle.manifest.outcome, bundle.manifest.exit_code), (Outcome.COMPLETED, 0))

            mutations = tuple(scenario.mutations)
            self.assertEqual(self.invoke("recover", scenario.root), {
                "ok": True, "status": "no-pending-run", "record": None,
            })
            self.assertEqual(tuple(scenario.mutations), mutations)
            self.assertEqual([call.args for call in load.call_args_list], [(LAB,), (LAB,)])
            self.assertEqual([call.kwargs["existing_only"] for call in scenario.registration.call_args_list], [False, True])

    def test_paused_qualification_returns_observed_roles_after_both_original_resets(self):
        path_type = type(Path())
        real_lstat = path_type.lstat
        scenario = scripted_pair.PairedNetworkSmokeBackendTests()
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        with patch.object(paired_cli, "load_paired_lab", return_value=scenario.lab):
            report = self.invoke("qualify-paused", scenario.root, "--operator-authorized")
            record = report["record"]
            paused = report["paused_observation"]
            self.assertEqual((report["ok"], report["status"]), (True, "paused-verified"))
            self.assertEqual((record["cleanup"], record["evidence"], record["exit_code"], record["pending"]),
                             ("verified", "unavailable", None, False))
            self.assertEqual((paused["run_id"], paused["deployment_sha256"], paused["world_sha256"]),
                             (record["run_id"], scenario.lab.sha256, scenario.lab.world.sha256))
            self.assertEqual(set(paused["roles"]), {"analysis", "simulator"})
            self.assertEqual(paused["schema_version"], 4)
            legacy = {key: value for key, value in paused.items()
                      if key not in ("clock_before", "link_enrollment", "before_start_link", "paused_link", "cleanup")}
            legacy["schema_version"] = 2
            with patch.object(path_type, "lstat", real_lstat):
                retained = paired_qualification.inspect_paused_report(scenario.root, run_id=record["run_id"])
            with patch.object(paired_cli.PairedNetworkSmokeSession, "qualify_paused", return_value=(retained.record, legacy)):
                refused = self.invoke("qualify-paused", scenario.root, "--operator-authorized", expected_code=1)
                self.assertFalse(refused["ok"])
                self.assertNotIn("paused_observation", refused)
            for role in (LinkRole.ANALYSIS, LinkRole.SIMULATOR):
                self.assertEqual(paused["roles"][role.value]["state"], "paused")
                self.assertEqual(scenario.states[role], "blank")
                with self.assertRaisesRegex(ContainmentRejected, "forbids domain resume"):
                    scenario.roles[role].require_mutation(role, scenario.run_id, Mutation.RESUME)
            self.assertEqual(scenario.mutations[-6:], [
                (LinkRole.ANALYSIS, Mutation.STOP), (LinkRole.SIMULATOR, Mutation.STOP),
                (LinkRole.ANALYSIS, Mutation.DEFINE_BLANK), (LinkRole.ANALYSIS, Mutation.RESET),
                (LinkRole.SIMULATOR, Mutation.DEFINE_BLANK), (LinkRole.SIMULATOR, Mutation.RESET),
            ])
            self.assertFalse(any(mutation is Mutation.RESUME for _, mutation in scenario.mutations))
            self.assertEqual(list(scenario.evidence.iterdir()), [])
            self.assertEqual(scenario.captures, [])
            self.assertEqual(scenario.startup_checks, [])
            self.assertEqual(self.invoke("recover", scenario.root), {"ok": True, "status": "no-pending-run", "record": None})

        with (
            patch.object(path_type, "lstat", real_lstat),
            patch.object(paired_qualification, "load_paired_lab", side_effect=AssertionError("unexpected enrollment read")),
            patch.object(paired_cli, "PairedNetworkSmokeSession", side_effect=AssertionError("unexpected provider setup")),
        ):
            self.assertEqual(self.invoke("show-paused", scenario.root), report)
            self.assertEqual(self.invoke("show-paused", scenario.root, "--run", record["run_id"]), report)
            self.assertEqual(self.invoke("show-paused", scenario.root, "--run", SOURCE_ID, expected_code=1), {
                "ok": False, "status": "no-paused-report", "record": None,
            })
        self.assertRegex(report["paused_report_sha256"], r"^[0-9a-f]{64}$")

    def test_verify_paused_binds_original_retained_run_and_report_to_separately_read_lab(self):
        path_type = type(Path())
        original_lstat = path_type.lstat
        scenario = scripted_pair.PairedNetworkSmokeBackendTests()
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        with patch.object(paired_cli, "load_paired_lab", return_value=scenario.lab):
            source = self.invoke("qualify-paused", scenario.root, "--operator-authorized")
        digest = source["paused_report_sha256"]
        run_id = source["record"]["run_id"]
        mutations = tuple(scenario.mutations)
        database = scenario.root / "controller.sqlite3"
        enrollment = scripted_enrollment.PairedLabConfigTests()
        enrollment.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        enrollment.reads = []
        enrollment._populate(lab=scenario.lab, native=sys.platform == "linux")
        lab = Path(f"{enrollment.prefix}/pair.json")

        def rewrite(statement, *values):
            with closing(sqlite3.connect(database)) as db, db:
                self.assertEqual(db.execute(statement, values).rowcount, 1)

        def verify(*, run=run_id, pin=digest, state=scenario.root):
            return self.invoke_result("verify-paused", state, "--run", run, "--report-sha256", pin, lab=lab)

        def assert_refused(message, *, run=run_id, pin=digest):
            before = database.read_bytes()
            code, output, error = verify(run=run, pin=pin)
            self.assertEqual((code, output), (1, ""))
            problem = json.loads(error)
            self.assertIs(problem["ok"], False)
            self.assertIn(message, problem["error"])
            self.assertEqual(database.read_bytes(), before)

        with ExitStack() as stack:
            stack.enter_context(patch.object(path_type, "lstat", original_lstat))
            stack.enter_context(patch.object(
                paired_cli, "PairedNetworkSmokeSession", side_effect=AssertionError("unexpected provider setup"),
            ))
            if sys.platform != "linux":
                stack.enter_context(patch.object(paired_lab_config, "_require_linux"))
                stack.enter_context(patch.object(paired_lab_config, "_read_operator_file", side_effect=enrollment._read))

            before = database.read_bytes()
            code, output, error = verify()
            self.assertEqual((code, error), (0, ""))
            self.assertEqual(json.loads(output), {**source, "enrollment_verified": True})
            self.assertEqual(self.invoke("show-paused", scenario.root, "--run", run_id), source)
            self.assertEqual(database.read_bytes(), before)

            backup = Path(self.enterContext(TemporaryDirectory())).resolve()
            restored = backup / database.name
            restored.write_bytes(before)
            restored.chmod(0o600)
            self.assertEqual(verify(state=backup), (0, output, ""))
            self.assertEqual(list(backup.iterdir()), [restored])
            self.assertEqual(restored.read_bytes(), before)

            assert_refused("requires a lowercase report SHA-256 digest", pin="D" * 64)
            assert_refused("differs from the expected digest", pin="d" * 64)
            assert_refused("Invalid recorded run ID", run="invalid-run")
            assert_refused("No successful paired paused qualification was retained for the selected run", run=SOURCE_ID)

            enrollment._json("pair.json", enrollment.document | {"deployment_sha256": "d" * 64})
            assert_refused("differs from the selected paired lab enrollment")
            enrollment._json("pair.json", enrollment.document)

            rewrite("UPDATE lab SET lab_id = ? WHERE singleton = 1", "other-pair")
            assert_refused("differs from the selected paired lab enrollment")
            rewrite("UPDATE lab SET lab_id = ? WHERE singleton = 1", scenario.lab.lab_id)
            rewrite("UPDATE runs SET timeout_seconds = timeout_seconds + 1 WHERE run_id = ?", run_id)
            assert_refused("differs from the selected paired lab enrollment")
            rewrite("UPDATE runs SET timeout_seconds = timeout_seconds - 1 WHERE run_id = ?", run_id)

            observation = deepcopy(source["paused_observation"])
            roles = observation["roles"]
            roles["analysis"], roles["simulator"] = roles["simulator"], roles["analysis"]
            changed, changed_digest = encode_paused_report(observation)
            rewrite("UPDATE paused_reports SET report_json = ?, report_sha256 = ? WHERE run_id = ?",
                    changed, changed_digest, run_id)
            self.assertEqual(self.invoke_result("show-paused", scenario.root, "--run", run_id)[:2], (1, ""))
            assert_refused("not a valid paired paused qualification", pin=changed_digest)

            # Version 2 has no embedded link enrollment. Only the selected lab can identify swapped roles.
            for field in ("clock_before", "link_enrollment", "before_start_link", "paused_link", "cleanup"):
                del observation[field]
            observation["schema_version"] = 2
            changed, changed_digest = encode_paused_report(observation)
            rewrite("UPDATE paused_reports SET report_json = ?, report_sha256 = ? WHERE run_id = ?",
                    changed, changed_digest, run_id)
            historical = self.invoke("show-paused", scenario.root, "--run", run_id)
            self.assertEqual(historical["paused_observation"], observation)
            self.assertEqual(historical["paused_report_sha256"], changed_digest)
            assert_refused("role UUIDs differ", pin=changed_digest)

            changed, changed_digest = encode_paused_report(observation | {"unreviewed": True})
            rewrite("UPDATE paused_reports SET report_json = ?, report_sha256 = ? WHERE run_id = ?",
                    changed, changed_digest, run_id)
            assert_refused("not a valid paired paused qualification", pin=changed_digest)
        self.assertEqual(tuple(scenario.mutations), mutations)

    def invoke_result(self, operation, state, *flags, lab=LAB):
        output, errors = io.StringIO(), io.StringIO()
        enrollment = [] if operation == "show-paused" else ["--lab", str(lab)]
        with redirect_stdout(output), redirect_stderr(errors):
            code = main(["paired", operation, *enrollment, "--state", str(state), *flags])
        return code, output.getvalue(), errors.getvalue()

    def invoke(self, operation, state, *flags, expected_code=0):
        code, output, errors = self.invoke_result(operation, state, *flags)
        self.assertEqual((code, errors), (expected_code, ""))
        return json.loads(output)


if __name__ == "__main__":
    unittest.main()
