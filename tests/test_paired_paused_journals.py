# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the retained lifecycle using real journals from the scripted paired controller."""

from contextlib import closing, redirect_stderr, redirect_stdout
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
from io import StringIO
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID

from chameleon import paired_cli, paired_lab_config, paired_qualification
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.controller import CleanupStatus, Outcome, Phase
from chameleon.controller_status import _CONTROLLER_DB
from chameleon.evidence_manifest import canonical_json
from chameleon.link_firewall import MAX_FIREWALL_JSON_BYTES, inspect_link_firewall, render_link_firewall
from chameleon.paired_launch import PairedQualification
from chameleon.paired_link_controls import MAX_CONTROL_REPORT_BYTES, enrolled_controls, verify_link_controls
from chameleon.paired_run_journal import PairedBeforeStart
from chameleon.paired_state import _ANALYSIS_DB, _PAIRED_RUN_DB, _SIMULATOR_DB
from chameleon.paused_report import encode_paused_report
from chameleon.simulator_link import LinkRole
from test_controller_status import append_validation_refusal, place_validation_refusal
from test_link_firewall import _encode, _saved_fixture
from test_paired_admission import host_facts
import test_paired_lab_config as scripted_enrollment
import test_paired_link_controls as transfers
import test_paired_network_smoke_backend as scripted_pair


_DATABASES = (_CONTROLLER_DB, _PAIRED_RUN_DB, _ANALYSIS_DB, _SIMULATOR_DB)
_LINK_FIELDS = {"link_enrollment", "clock_before", "before_start_link", "paused_link", "cleanup"}
_TIME = "2026-12-09T14:00:00Z"


def _with_listing(link, raw: bytes):
    facts = replace(link.firewall.facts, ruleset_sha256=sha256(raw).hexdigest())
    return replace(link, firewall=replace(link.firewall, facts=facts))


class PairedPausedJournalTests(unittest.TestCase):
    def setUp(self) -> None:
        path_type = type(Path())
        real_lstat = path_type.lstat
        self.scenario = scripted_pair.PairedNetworkSmokeBackendTests()
        self.addCleanup(self.scenario.doCleanups)
        self.scenario.setUp()
        self.policy = self.scenario.lab.analysis.topology.link
        self.clock = {
            "boot_id": self.scenario.lab.analysis.topology.namespace.boot_id,
            "time_namespace_device": 4, "time_namespace_inode": 12345,
        }
        self.listing = _encode(_saved_fixture(self.policy))
        fixture = self.scenario.fixture
        # Leave room for a complete transfer series ahead of paused startup.
        start = 30_000_000_000
        fixture.before = _with_listing(host_facts(start, start + 20, attached=False), self.listing)
        fixture.after = _with_listing(host_facts(start + 40, start + 70), self.listing)
        self.scenario.reset_link = _with_listing(host_facts(start + 140, start + 165, attached=False), self.listing)
        record, self.observation = self.scenario.session().qualify_paused()
        self.assertEqual((record.outcome, record.cleanup), (Outcome.COMPLETED, CleanupStatus.VERIFIED))
        self.assertIsNotNone(self.observation)
        self.run_id = record.run_id
        _, self.report_digest = encode_paused_report(self.observation)
        self.mutations = tuple(self.scenario.mutations)
        self.identities = {
            role.value: self.scenario.roles[role].journal.identity(self.run_id)
            for role in (LinkRole.ANALYSIS, LinkRole.SIMULATOR)
        }
        self.original = {name: (self.scenario.root / name).read_bytes() for name in _DATABASES}

        enrollment = scripted_enrollment.PairedLabConfigTests()
        enrollment.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        enrollment.reads = []
        enrollment._populate(lab=self.scenario.lab, native=sys.platform == "linux")
        self.ruleset = enrollment.root / "private-listing.json"
        enrollment._write(self.ruleset.name, self.listing)
        self.lab_path = Path(f"{enrollment.prefix}/pair.json")
        self.scripted_lstat = path_type.lstat
        self.enterContext(patch.object(path_type, "lstat", real_lstat))
        self.enterContext(patch.object(
            paired_cli, "PairedNetworkSmokeSession", side_effect=AssertionError("unexpected provider setup"),
        ))
        if sys.platform != "linux":
            self.enterContext(patch.object(paired_lab_config, "_require_linux"))
            self.enterContext(patch.object(paired_lab_config, "_read_operator_file", side_effect=enrollment._read))
            self.enterContext(patch.object(paired_qualification, "_read_operator_file", side_effect=self._read_listing))

    def _read_listing(self, path: Path, *, limit: int, label: str) -> bytes:
        if label == "paired control report":
            self.assertEqual((path.parent, limit), (self.ruleset.parent, MAX_CONTROL_REPORT_BYTES))
            return path.read_bytes()
        self.assertEqual((path, limit), (self.ruleset, MAX_FIREWALL_JSON_BYTES))
        return path.read_bytes()

    def backup(self, names: tuple[str, ...] = _DATABASES) -> Path:
        target = Path(self.enterContext(TemporaryDirectory())).resolve()
        for name in names:
            path = target / name
            path.write_bytes(self.original[name])
            path.chmod(0o600)
        return target

    @staticmethod
    def files(state: Path) -> dict[str, bytes]:
        return {entry.name: entry.read_bytes() for entry in state.iterdir() if entry.is_file()}

    def invoke(
        self, state: Path, *, corroborate: bool = True, report_digest: str | None = None, ruleset: bool = False,
        link_controls: tuple[Path, str, Path, str] | None = None, require_quiet_link: bool = False,
        require_transfer_clock: bool = False, require_stable_framing: bool = False,
    ) -> tuple[int, str, str]:
        arguments = [
            "paired", "verify-paused", "--lab", str(self.lab_path), "--state", str(state),
            "--run", self.run_id, "--report-sha256", self.report_digest if report_digest is None else report_digest,
        ]
        if corroborate:
            arguments.append("--corroborate-journals")
        if ruleset:
            original = self.ruleset.read_bytes()
            arguments.extend(("--ruleset", str(self.ruleset)))
        if link_controls is not None:
            arguments.extend(("--link-controls", *map(str, link_controls)))
        if require_transfer_clock:
            arguments.append("--require-transfer-clock")
        if require_quiet_link:
            arguments.append("--require-quiet-link")
        if require_stable_framing:
            arguments.append("--require-stable-framing")
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(arguments)
        if ruleset:
            self.assertEqual(self.ruleset.read_bytes(), original)
            self.assertNotIn(self.ruleset.name, stdout.getvalue() + stderr.getvalue())
        return code, stdout.getvalue(), stderr.getvalue()

    def verified(
        self, state: Path, *, corroborate: bool = True, report_digest: str | None = None, ruleset: bool = False,
        link_controls: tuple[Path, str, Path, str] | None = None, require_quiet_link: bool = False,
        require_transfer_clock: bool = False, require_stable_framing: bool = False,
    ) -> dict:
        before = self.files(state)
        code, output, error = self.invoke(
            state, corroborate=corroborate, report_digest=report_digest, ruleset=ruleset,
            link_controls=link_controls, require_quiet_link=require_quiet_link, require_transfer_clock=require_transfer_clock,
            require_stable_framing=require_stable_framing,
        )
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(self.files(state), before)
        self.assertEqual(tuple(self.scenario.mutations), self.mutations)
        return json.loads(output)

    def refused(
        self, state: Path, *, corroborate: bool = True, report_digest: str | None = None, ruleset: bool = False,
        link_controls: tuple[Path, str, Path, str] | None = None, require_quiet_link: bool = False,
        require_transfer_clock: bool = False, require_stable_framing: bool = False,
    ) -> str:
        before = self.files(state)
        code, output, error = self.invoke(
            state, corroborate=corroborate, report_digest=report_digest, ruleset=ruleset,
            link_controls=link_controls, require_quiet_link=require_quiet_link, require_transfer_clock=require_transfer_clock,
            require_stable_framing=require_stable_framing,
        )
        self.assertEqual((code, output), (1, ""))
        result = json.loads(error)
        self.assertIs(result["ok"], False)
        self.assertTrue(result["error"])
        self.assertEqual(self.files(state), before)
        self.assertEqual(tuple(self.scenario.mutations), self.mutations)
        return result["error"]

    def change(self, state: Path, journal: str, statement: str, *params) -> None:
        with closing(sqlite3.connect(state / journal)) as db, db:
            self.assertEqual(db.execute(statement, (*params, self.run_id)).rowcount, 1)

    def replace_report(self, state: Path, report: dict) -> str:
        payload, digest = encode_paused_report(report)
        self.change(state, _CONTROLLER_DB,
                    "UPDATE paused_reports SET report_json = ?, report_sha256 = ? WHERE run_id = ?", payload, digest)
        return digest

    def test_exact_lifecycle_and_identity_digest_without_requiring_the_old_filesystem(self) -> None:
        original = self.verified(self.scenario.root, corroborate=False)
        self.assertTrue(original["enrollment_verified"])
        self.assertNotIn("journal_corroboration", original)
        self.assertEqual(original["paused_observation"], self.observation)
        self.assertEqual(original["paused_report_sha256"], self.report_digest)

        verified = self.verified(self.scenario.root)
        corroboration = verified.pop("journal_corroboration")
        self.assertEqual(verified, original)
        self.assertEqual(corroboration["scope"], "paired-paused-lifecycle")
        self.assertIs(corroboration["role_identities_pinned"], True)
        self.assertEqual(set(corroboration["roles"]), {"analysis", "simulator"})
        for role, definition in (("analysis", "define-network-smoke"), ("simulator", "define-simulator-probe")):
            result = corroboration["roles"][role]
            self.assertEqual(result["acknowledged_operations"], [
                "restore", definition, "start-paused", "stop", "define-blank", "reset",
            ])
            self.assertEqual(result["identity_sha256"], sha256(canonical_json(asdict(self.identities[role]))).hexdigest())
            self.assertEqual(result["identity_sha256"], self.observation["roles"][role]["identity_sha256"])
        self.assertEqual(self.verified(self.backup())["journal_corroboration"], corroboration)

    def test_rejects_a_different_valid_generation_under_a_pinned_role_digest(self) -> None:
        backup = self.backup()
        ticks = str(self.identities["simulator"].process.start_ticks + 1)
        self.change(backup, _SIMULATOR_DB, "UPDATE enrollments SET start_ticks = ? WHERE run_id = ?", ticks)
        self.assertTrue(self.verified(backup, corroborate=False)["enrollment_verified"])
        self.refused(backup)

    def test_distinct_role_pins_are_required_without_role_journals(self) -> None:
        state = self.backup((_CONTROLLER_DB,))
        for version in (2, 3, 4):
            with self.subTest(version=version):
                report = deepcopy(self.observation)
                report["schema_version"] = version
                if version == 2:
                    for field in _LINK_FIELDS:
                        del report[field]
                elif version == 3:
                    del report["clock_before"], report["cleanup"]["clock_after"]
                pin = self.replace_report(state, report)
                self.verified(state, corroborate=False, report_digest=pin)
                roles = report["roles"]
                roles["analysis"]["identity_sha256"] = roles["simulator"]["identity_sha256"]
                pin = self.replace_report(state, report)
                self.refused(state, corroborate=False, report_digest=pin)
                with self.assertRaises(ConfigurationError):
                    paired_qualification.show_paired_paused_report(state, run_id=self.run_id)

    def test_original_listing_matches_all_phases_with_or_without_journal_corroboration(self) -> None:
        digest = sha256(self.listing).hexdigest()
        for phase in (
            self.observation["before_start_link"], self.observation["paused_link"], self.observation["cleanup"]["link"],
        ):
            self.assertEqual(phase["firewall"]["facts"]["ruleset_sha256"], digest)
        for corroborate in (False, True):
            with self.subTest(corroborate=corroborate):
                state = self.backup(_DATABASES if corroborate else (_CONTROLLER_DB,))
                original = self.verified(state, corroborate=corroborate)
                self.assertNotIn("ruleset_verification", original)
                report = self.verified(state, corroborate=corroborate, ruleset=True)
                self.assertEqual(report.pop("ruleset_verification"), {
                    "scope": "paired-paused-ruleset", "exclusive": True, "live_containment_verified": False,
                    "ruleset_sha256": digest, "rendered_policy_sha256": sha256(render_link_firewall(self.policy)).hexdigest(),
                    "nftables_version": "1.1.6", "ruleset_generation": self.observation["paused_link"]["ruleset_generation"],
                })
                self.assertEqual(report, original)
                self.ruleset.write_bytes(self.listing + b"\n")
                self.refused(state, corroborate=corroborate, ruleset=True)
                self.ruleset.write_bytes(self.listing)

    @staticmethod
    def _offset_transfer_counters(report, increments):
        for row in report["controls"]:
            for edge in ("before", "after"):
                for device, counters in increments.items():
                    totals = row["bridge_" + edge] if device == "bridge" else row[edge][device]
                    for name, delta in counters.items():
                        totals[name] += delta
        for edge, row in (("before", report["controls"][0]), ("after", report["controls"][-1])):
            report["idle_counters"][edge] = deepcopy({**row[edge], "bridge": row["bridge_" + edge]})

    def _add_transfer_clock(self, report: dict) -> None:
        first = report["idle_before"]["tap_channels"]["before"]["analysis"]["observed_at_ns"]
        last = report["idle_after"]["topology"]["after_ns"]
        report.update(
            schema_version=3,
            clock_before={"clock": self.clock.copy(), "observed_at_ns": first - 1},
            clock_after={"clock": self.clock.copy(), "observed_at_ns": last + 1},
        )

    def _transfer_report(self, *, after: bool, clocked: bool = True) -> dict:
        report, *_ = transfers.control_report()
        topology = self.scenario.lab.analysis.topology
        offset = 40_000_000_000 if after else 0
        if after:
            report["run_id"] = "89ebd91b38754946b02b027afa601a17"
            self._offset_transfer_counters(report, deepcopy(report["idle_counters"]["after"]))
        report["enrollment"] = self.observation["link_enrollment"]
        for stage in transfers._STAGES:
            source = "paused_link" if stage.startswith("attached") else "before_start_link"
            link = deepcopy(self.observation[source])
            link["run_id"] = report["run_id"]
            transfers._shift(link, offset + report[stage]["topology"]["before_ns"] - link["topology"]["before_ns"])
            report[stage] = link
        controls = (
            control for role in ("analysis", "simulator")
            for control in enrolled_controls(topology, report["host_macs"], role)
        )
        for row, control in zip(report["controls"], controls, strict=True):
            row.update(
                analysis_ifindex=topology.analysis_ifindex, simulator_ifindex=topology.simulator_ifindex,
                bridge_ifindex=topology.link.bridge.ifindex, sent=control.frame.hex(),
                received=control.frame.hex() if control.allowed else None,
            )
            for field in ("before_ns", "sent_ns", "after_ns"):
                row[field] += offset
        if clocked:
            self._add_transfer_clock(report)
        return report

    def _transfer_files(self, before: dict, after: dict) -> tuple[Path, str, Path, str]:
        def save(name, document):
            path = self.ruleset.with_name(name)
            raw = canonical_json(document) + b"\n"
            path.write_bytes(raw)
            path.chmod(0o600)
            return path, sha256(raw).hexdigest()

        return (*save("before.json", before), *save("after.json", after))

    def _launch_inputs(self) -> PairedQualification:
        controls = self._transfer_files(self._transfer_report(after=False), self._transfer_report(after=True))
        return PairedQualification(self.run_id, self.report_digest, self.ruleset, controls)

    def test_launch_refuses_a_reset_withdrawn_after_role_corroboration(self):
        state = self.backup()
        inputs = self._launch_inputs()
        check = paired_qualification.corroborate_paused_journals

        def withdraw_reset(*args):
            result = check(*args)
            self.change(state, _SIMULATOR_DB,
                        "UPDATE mutations SET acknowledged_utc = NULL WHERE operation = 'reset' AND run_id = ?")
            return result

        with patch.object(paired_qualification, "corroborate_paused_journals", side_effect=withdraw_reset) as read:
            with self.assertRaisesRegex(ConfigurationError, "journals changed"):
                paired_qualification.verify_launch_qualification(self.scenario.lab, state, inputs)
            read.assert_called_once()
        self.assertEqual(tuple(self.scenario.mutations), self.mutations)

    def test_launch_rechecks_independent_pins_and_journals_before_controller_setup(self):
        scenario = self.scenario
        inputs = self._launch_inputs()
        scenario.qualification.side_effect = paired_qualification.verify_launch_qualification
        session = scripted_pair.session.PairedNetworkSmokeSession
        with patch.object(session, "_controller", side_effect=AssertionError("unexpected controller")):
            for bad in (
                None, replace(inputs, report_sha256="0" * 64),
                replace(inputs, link_controls=(*inputs.link_controls[:3], "1" * 64)),
            ):
                with self.subTest(inputs=bad), self.assertRaises(ConfigurationError):
                    session(scenario.lab, scenario.root, operator_authorized=True, qualification=bad).run()
            with self.assertRaises(ConfigurationError):
                session(scenario.lab, self.backup(_DATABASES[:-1]), operator_authorized=True, qualification=inputs).run()
        self.assertEqual(tuple(scenario.mutations), self.mutations)

    def test_launch_enforces_selected_counter_and_framing_checks_before_controller_setup(self):
        scenario = self.scenario
        scenario.qualification.side_effect = paired_qualification.verify_launch_qualification
        session = scripted_pair.session.PairedNetworkSmokeSession
        inputs = self._launch_inputs()
        before = self._transfer_report(after=False)
        with patch.object(session, "_controller", side_effect=AssertionError("unexpected controller")):
            for option, message in (("require_quiet_link", "counter increased"), ("require_stable_framing", "header size")):
                after = self._transfer_report(after=True)
                if option == "require_quiet_link":
                    self._offset_transfer_counters(after, {"bridge": {"tx_dropped": 1}})
                else:
                    after["vnet_header_bytes"]["analysis"] = 12
                changed = replace(inputs, link_controls=self._transfer_files(before, after))
                paired_qualification.verify_launch_qualification(scenario.lab, scenario.root, changed)
                with self.subTest(option=option), self.assertRaisesRegex(ConfigurationError, message):
                    session(
                        scenario.lab, scenario.root, operator_authorized=True,
                        qualification=replace(changed, **{option: True}),
                    ).run()
                with self.subTest(option=option), self.assertRaisesRegex(ConfigurationError, "boolean"):
                    paired_qualification.verify_launch_qualification(
                        scenario.lab, scenario.root, replace(changed, **{option: 1}),
                    )
        self.assertEqual(tuple(scenario.mutations), self.mutations)

    def test_clocked_controls_admit_a_fresh_run_and_replay_using_the_original_journals(self):
        inputs = replace(self._launch_inputs(), require_quiet_link=True, require_stable_framing=True)
        scenario = self.scenario
        scenario.qualification.side_effect = paired_qualification.verify_launch_qualification
        session = scripted_pair.session.PairedNetworkSmokeSession(
            scenario.lab, scenario.root, operator_authorized=True, qualification=inputs,
        )

        def current_link(start, stop, *, attached=True):
            return _with_listing(host_facts(offset + start, offset + stop, attached=attached), self.listing)

        with (
            patch.object(scripted_pair.fixture, "host_facts", side_effect=current_link),
            patch.object(session, "_state_identity", side_effect=self._scripted_state_identity),
        ):
            offset = 70_000_000_000
            scenario.next_run()
            source = session.run()
            self.assertEqual((source.outcome, source.cleanup), (Outcome.COMPLETED, CleanupStatus.VERIFIED))
            pin = scenario.bundle().manifest.sha256
            offset += 10_000_000_000
            scenario.next_run(run_id="3" * 32)
            replay = session.replay(source.run_id, manifest_sha256=pin)
            self.assertEqual((replay.outcome, replay.cleanup), (Outcome.COMPLETED, CleanupStatus.VERIFIED))
            self.assertEqual(len({self.run_id, source.run_id, replay.run_id}), 3)
            self.assertTrue(scenario.bundle().verify())
        self.assertEqual(scenario.qualification.call_count, 2)

        def verify(run_id, digest, *args, expected=0):
            command = [
                "paired", "verify-startup", "--lab", str(self.lab_path), "--state", str(scenario.root),
                "--run", run_id, "--manifest-sha256", digest, *args,
            ]
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                code = main(command)
            self.assertEqual(code, expected, err.getvalue())
            self.assertNotIn(str(self.ruleset), out.getvalue() + err.getvalue())
            if expected:
                self.assertEqual(out.getvalue(), "")
                return json.loads(err.getvalue())["error"]
            return json.loads(out.getvalue())

        flags = [
            "--qualification", inputs.run_id, inputs.report_sha256, "--ruleset", str(self.ruleset),
            "--link-controls", *map(str, inputs.link_controls),
        ]
        backup = self.files(scenario.root)
        original = verify(source.run_id, pin)
        self.assertEqual(original["schema_version"], 2)
        self.assertIs(original["qualification"]["reports_verified"], False)
        self.assertIn("together", verify(source.run_id, pin, *flags[:3], expected=1))
        for option in ("--require-quiet-link", "--require-stable-framing"):
            self.assertIn("together", verify(source.run_id, pin, option, expected=1))
        checked = verify(source.run_id, pin, *flags, "--require-quiet-link", "--require-stable-framing")["qualification"]
        self.assertEqual(checked["report_requirements"], {"quiet_link": True, "stable_framing": True})
        self.assertNotIn("report_requirements", original["qualification"])
        self.assertIs(checked["reports_verified"], True)
        self.assertIs(checked["live_containment_verified"], False)
        record = checked["record"]
        self.assertEqual(record["paused_run_id"], self.run_id)
        self.assertEqual(record["paused_report_sha256"], self.report_digest)
        self.assertEqual(record["ruleset_sha256"], sha256(self.listing).hexdigest())
        self.assertEqual(record["before_report_sha256"], inputs.link_controls[1])
        self.assertEqual(record["after_report_sha256"], inputs.link_controls[3])
        self.assertEqual(record["finished"]["clock"], self.clock)
        later = verify(replay.run_id, scenario.bundle().manifest.sha256, *flags)["qualification"]["record"]
        self.assertGreater(later["link_started_ns"], record["link_started_ns"])
        self.assertEqual(later, record | {"link_started_ns": later["link_started_ns"]})

        # Equivalent JSON bytes can be independently pinned, but were not used by this launch.
        path = inputs.link_controls[2]
        raw = path.read_bytes() + b"\n"
        path.write_bytes(raw)
        different = sha256(raw).hexdigest()
        self.assertIn("differs from the sealed launch", verify(source.run_id, pin, *flags[:-1], different, expected=1))
        self.assertEqual(self.files(scenario.root), backup)

    def test_live_host_drift_after_corroboration_refuses_launch_before_restore(self):
        inputs = self._launch_inputs()
        scenario = self.scenario
        scenario.run_id = "9" * 32
        self.enterContext(patch.object(scripted_pair.controller, "uuid4", return_value=UUID(scenario.run_id)))
        scenario.qualification.side_effect = paired_qualification.verify_launch_qualification
        scenario.fixture.before = replace(
            _with_listing(host_facts(70_000_000_000, 70_000_000_020, attached=False), self.listing),
            run_id=scenario.run_id, ruleset_generation=scenario.fixture.before.ruleset_generation + 1,
        )
        session = scripted_pair.session.PairedNetworkSmokeSession(
            scenario.lab, scenario.root, operator_authorized=True, qualification=inputs,
        )
        # Only the scripted controller account needs the synthetic UID.
        with patch.object(session, "_state_identity", side_effect=self._scripted_state_identity):
            record = session.run()
        self.assertEqual((record.outcome, record.cleanup), (Outcome.REJECTED, CleanupStatus.FAILED))
        self.assertTrue(record.pending)
        self.assertEqual(tuple(scenario.mutations), self.mutations)
        with closing(sqlite3.connect(scenario.root / _CONTROLLER_DB)) as db:
            self.assertEqual(db.execute(
                "SELECT phase, error FROM events WHERE run_id = ? AND error IS NOT NULL", (scenario.run_id,),
            ).fetchall(), [("verify-idle", "ContainmentRejected")])

        recovery = scenario.session()
        with patch.object(recovery, "_state_identity", side_effect=self._scripted_state_identity):
            recovered = recovery.recover()
        self.assertEqual(recovered.run_id, record.run_id)
        self.assertFalse(recovered.pending)
        self.assertEqual(recovered.cleanup, CleanupStatus.VERIFIED)
        scenario.qualification.assert_called_once()
        self.assertEqual(tuple(scenario.mutations), self.mutations)

    def _scripted_state_identity(self):
        with patch.object(type(self.scenario.root), "lstat", self.scripted_lstat):
            return self.scenario.session()._state_identity()

    def test_transfer_controls_bind_the_entire_paused_qualification(self) -> None:
        state = self.backup()
        before, after = self._transfer_report(after=False), self._transfer_report(after=True)
        controls = self._transfer_files(before, after)
        original = self.verified(state, ruleset=True)
        report = self.verified(state, ruleset=True, link_controls=controls)
        bracket = report.pop("link_controls")
        self.assertEqual(report, original)
        self.assertEqual(bracket["scope"], "paired-paused-link-controls")
        self.assertIs(bracket["live_containment_verified"], False)
        self.assertEqual(bracket["clock"], self.clock)
        self.assertIs(bracket["counters_unchanged"], True)
        self.assertIs(bracket["vnet_headers_unchanged"], True)
        self.assertIs(bracket["quiet_required"], False)
        self.assertEqual(bracket["counter_deltas"], {
            role: dict.fromkeys(counters, 0) for role, counters in before["idle_counters"]["after"].items()
        })
        strict = self.verified(state, ruleset=True, link_controls=controls, require_quiet_link=True)
        self.assertEqual(strict["link_controls"], bracket | {"quiet_required": True})
        stable = self.verified(state, ruleset=True, link_controls=controls, require_stable_framing=True)
        self.assertIs(bracket["stable_framing_required"], False)
        self.assertEqual(stable["link_controls"], bracket | {"stable_framing_required": True})
        for stage, raw, path, digest in (("before", before, *controls[:2]), ("after", after, *controls[2:])):
            summary = bracket[stage]
            self.assertEqual(summary["started_ns"], raw["clock_before"]["observed_at_ns"])
            self.assertEqual(summary["finished_ns"], raw["clock_after"]["observed_at_ns"])
            self.assertEqual((summary["delivered"], summary["not_delivered"]), (4, 12))
            self.assertIs(summary["live_containment_verified"], False)
            self.assertIs(summary["idle_counters_verified"], True)
            self.assertEqual(summary["run_id"], raw["run_id"])
            self.assertEqual(summary["ruleset_sha256"], report["ruleset_verification"]["ruleset_sha256"])
            self.assertEqual(summary["report_sha256"], digest)
            self.assertEqual(sha256(path.read_bytes()).hexdigest(), digest)
        self.assertEqual(bracket["before"]["host_policy_sha256"], bracket["after"]["host_policy_sha256"])
        self.refused(state, ruleset=True, corroborate=False, link_controls=controls)
        self.refused(state, link_controls=controls)
        self.refused(self.backup((_CONTROLLER_DB,)), ruleset=True, link_controls=controls)
        self.refused(state, ruleset=True, link_controls=(*controls[2:], *controls[:2]))
        self.refused(state, ruleset=True, link_controls=(*controls[:2], *controls[:2]))
        self.refused(state, ruleset=True, link_controls=(controls[0], "0" * 64, *controls[2:]))
        controls[2].write_bytes(controls[2].read_bytes() + b"\n")
        self.refused(state, ruleset=True, link_controls=controls)
        for invalid in ((), list(controls), controls[:2], (str(controls[0]), *controls[1:]), (*controls[:3], None)):
            with self.subTest(selection=invalid), self.assertRaises(ConfigurationError):
                paired_qualification.verify_paired_paused_report(
                    self.lab_path, state, run_id=self.run_id, report_sha256=self.report_digest,
                    corroborate_journals=True, ruleset=self.ruleset, link_controls=invalid,
                )

    def test_consistent_clocks_cannot_identify_the_enrolled_network_namespace(self) -> None:
        state = self.backup()
        net = self.scenario.lab.analysis.topology.namespace
        paused = deepcopy(self.observation)
        before, after = self._transfer_report(after=False), self._transfer_report(after=True)
        for device, inode in ((net.device + 1, net.inode), (net.device, net.inode + 1), (net.device, net.inode)):
            for report in (before, paused, after):
                end = report["cleanup"] if report is paused else report
                for sample in (report["clock_before"], end["clock_after"]):
                    sample["clock"].update(time_namespace_device=device, time_namespace_inode=inode)
            pin = self.replace_report(state, paused)
            check = self.refused if (device, inode) == (net.device, net.inode) else self.verified
            with self.subTest(device=device, inode=inode, combined=False):
                check(state, report_digest=pin, corroborate=False)
            with self.subTest(device=device, inode=inode, combined=True):
                check(state, report_digest=pin, ruleset=True, link_controls=self._transfer_files(before, after))

    def test_transfer_and_paused_clocks_must_agree_even_when_each_report_is_valid(self) -> None:
        state = self.backup()
        lab = self.scenario.lab
        firewall = inspect_link_firewall(self.policy, ruleset_json=self.listing, exclusive=True)
        for field in ("time_namespace_device", "time_namespace_inode"):
            for stage in ("before", "paused", "after"):
                with self.subTest(field=field, stage=stage):
                    before, after = self._transfer_report(after=False), self._transfer_report(after=True)
                    paused = deepcopy(self.observation)
                    target = {"before": before, "paused": paused, "after": after}[stage]
                    end = target["cleanup"] if stage == "paused" else target
                    target["clock_before"]["clock"][field] += 1
                    end["clock_after"]["clock"][field] += 1
                    for document in (before, after):
                        verify_link_controls(document, lab.analysis.topology, lab.view, firewall=firewall)
                    pin = self.replace_report(state, paused)
                    self.verified(state, report_digest=pin, ruleset=True)
                    self.refused(state, report_digest=pin, ruleset=True, link_controls=self._transfer_files(before, after))

    def test_transfer_clocks_must_strictly_bracket_paused_clocks_even_with_ordered_link_inspections(self) -> None:
        state = self.backup()
        lab = self.scenario.lab
        firewall = inspect_link_firewall(self.policy, ruleset_json=self.listing, exclusive=True)
        start = self.observation["clock_before"]["observed_at_ns"]
        finish = self.observation["cleanup"]["clock_after"]["observed_at_ns"]
        for stage in ("before", "after"):
            for gap in (1, 0, -1):
                with self.subTest(stage=stage, gap_ns=gap):
                    before, after = self._transfer_report(after=False), self._transfer_report(after=True)
                    if stage == "before":
                        before["clock_after"]["observed_at_ns"] = start - gap
                    else:
                        after["clock_before"]["observed_at_ns"] = finish + gap
                    for document in (before, after):
                        verify_link_controls(document, lab.analysis.topology, lab.view, firewall=firewall)
                    check = self.verified if gap > 0 else self.refused
                    check(state, ruleset=True, link_controls=self._transfer_files(before, after))

    def test_clock_readings_must_enclose_the_link_inspections_in_each_report(self) -> None:
        state = self.backup()
        for stage in ("before", "paused", "after"):
            for edge in ("start", "finish"):
                with self.subTest(stage=stage, edge=edge):
                    before, after = self._transfer_report(after=False), self._transfer_report(after=True)
                    paused = deepcopy(self.observation)
                    target = {"before": before, "paused": paused, "after": after}[stage]
                    if edge == "start":
                        first = target["before_start_link"] if stage == "paused" else target["idle_before"]
                        start = first["tap_channels"]["before"]["analysis"]["observed_at_ns"]
                        target["clock_before"]["observed_at_ns"] = start + 1
                    else:
                        end = target["cleanup"] if stage == "paused" else target
                        last = end["link"] if stage == "paused" else end["idle_after"]
                        end["clock_after"]["observed_at_ns"] = last["topology"]["after_ns"] - 1
                    pin = self.replace_report(state, paused)
                    self.refused(state, report_digest=pin, ruleset=True, link_controls=self._transfer_files(before, after))
                    if stage == "paused":
                        self.refused(state, corroborate=False, report_digest=pin)

    def test_paused_clock_identity_and_types_are_verified_without_transfer_reports(self) -> None:
        state = self.backup((_CONTROLLER_DB,))
        paused = deepcopy(self.observation)
        first = paused["clock_before"]
        last = paused["cleanup"]["clock_after"]
        first["observed_at_ns"] = paused["before_start_link"]["tap_channels"]["before"]["analysis"]["observed_at_ns"]
        last["observed_at_ns"] = paused["cleanup"]["link"]["topology"]["after_ns"]
        self.verified(state, corroborate=False, report_digest=self.replace_report(state, paused))
        for sample in (first, last):
            for field in ("time_namespace_device", "time_namespace_inode"):
                with self.subTest(field=field), patch.dict(sample["clock"], {field: self.clock[field] + 1}):
                    self.refused(state, corroborate=False, report_digest=self.replace_report(state, paused))
            for changes in ({"observed_at_ns": True}, {"extra": 0}, {"clock": None}):
                with self.subTest(changes=changes), patch.dict(sample, changes):
                    self.refused(state, corroborate=False, report_digest=self.replace_report(state, paused))
        for sample in (first, last):
            sample["clock"]["boot_id"] = "22222222-2222-4222-8222-222222222222"
        self.refused(state, corroborate=False, report_digest=self.replace_report(state, paused))

    def test_legacy_link_reports_stay_readable_without_mixing_clock_formats(self) -> None:
        state = self.backup()
        legacy = deepcopy(self.observation)
        legacy["schema_version"] = 3
        del legacy["clock_before"], legacy["cleanup"]["clock_after"]
        pin = self.replace_report(state, legacy)
        before = self._transfer_report(after=False, clocked=False)
        after = self._transfer_report(after=True, clocked=False)
        report = self.verified(state, report_digest=pin, ruleset=True, link_controls=self._transfer_files(before, after))
        self.assertEqual(report["paused_observation"], legacy)
        self.assertIs(report["journal_corroboration"]["role_identities_pinned"], True)
        bracket = report["link_controls"]
        self.assertNotIn("clock", bracket)
        self.refused(
            state, report_digest=pin, ruleset=True, link_controls=self._transfer_files(before, after),
            require_transfer_clock=True,
        )
        self.assertIs(bracket["counters_unchanged"], True)
        self.refused(
            state, report_digest=pin, ruleset=True, link_controls=self._transfer_files(before, after), require_quiet_link=True,
        )
        for stage, raw in (("before", before), ("after", after)):
            self.assertNotIn("clock", bracket[stage])
            first_read = raw["idle_before"]["tap_channels"]["before"]["analysis"]
            self.assertEqual(bracket[stage]["started_ns"], first_read["observed_at_ns"])
            self.assertEqual(bracket[stage]["finished_ns"], raw["idle_after"]["topology"]["after_ns"])
        for first, clocked, last in product((False, True), repeat=3):
            if first == clocked == last:
                continue
            with self.subTest(before=first, paused=clocked, after=last):
                pin = self.replace_report(state, self.observation if clocked else legacy)
                before = self._transfer_report(after=False, clocked=first)
                after = self._transfer_report(after=True, clocked=last)
                self.refused(state, report_digest=pin, ruleset=True, link_controls=self._transfer_files(before, after))
        for changed in (
            legacy | {"schema_version": 4}, self.observation | {"schema_version": 3},
            legacy | {"clock_before": self.observation["clock_before"]},
            self.observation | {"cleanup": legacy["cleanup"]},
        ):
            self.refused(state, report_digest=self.replace_report(state, changed))

    def test_transfer_checks_require_all_inputs_before_opening_state(self) -> None:
        state = self.backup()
        controls = self._transfer_files(self._transfer_report(after=False), self._transfer_report(after=True))
        with patch.object(paired_qualification, "_retained_paired_pause", side_effect=AssertionError("unexpected state read")):
            for option in ("require_transfer_clock", "require_quiet_link", "require_stable_framing"):
                with self.subTest(option=option):
                    self.refused(state, ruleset=True, **{option: True})
                    self.refused(state, link_controls=controls, **{option: True})
                    self.refused(state, ruleset=True, link_controls=controls, corroborate=False, **{option: True})
                for invalid in (None, 0, 1, "false"):
                    with self.subTest(option=option, value=invalid), self.assertRaises(ConfigurationError):
                        paired_qualification.verify_paired_paused_report(
                            self.lab_path, state, run_id=self.run_id, report_sha256=self.report_digest,
                            corroborate_journals=True, ruleset=self.ruleset, link_controls=controls, **{option: invalid},
                        )

    def test_link_deltas_keep_exact_totals_across_all_devices_and_counters(self) -> None:
        state = self.backup()
        before, after = self._transfer_report(after=False), self._transfer_report(after=True)
        increments = {
            role: {name: 2**53 + 10 * index + offset for offset, name in enumerate(sorted(counters))}
            for index, (role, counters) in enumerate(before["idle_counters"]["after"].items())
        }
        self._offset_transfer_counters(after, increments)
        controls = self._transfer_files(before, after)
        result = self.verified(state, ruleset=True, link_controls=controls)["link_controls"]
        clocked = self.verified(state, ruleset=True, link_controls=controls, require_transfer_clock=True)
        self.assertEqual(clocked["link_controls"], result)
        self.refused(state, ruleset=True, link_controls=controls, require_transfer_clock=True, require_quiet_link=True)
        self.assertEqual(result["counter_deltas"], increments)
        self.assertIs(result["counters_unchanged"], False)
        self.assertIs(result["quiet_required"], False)
        self.assertIs(result["live_containment_verified"], False)
        self.refused(state, ruleset=True, link_controls=controls, require_quiet_link=True)

    def test_changed_tap_header_widths_fail_only_when_stable_framing_is_required(self) -> None:
        state = self.backup()
        before = self._transfer_report(after=False)
        for analysis, simulator in ((12, 12), (10, 10), (12, 10)):
            after = self._transfer_report(after=True)
            widths = {"analysis": analysis, "simulator": simulator}
            after["vnet_header_bytes"] = widths
            controls = self._transfer_files(before, after)
            with self.subTest(widths=widths, stable=True):
                self.refused(state, ruleset=True, link_controls=controls, require_stable_framing=True)
            for options in ({}, {"require_transfer_clock": True}, {"require_quiet_link": True}):
                with self.subTest(widths=widths, options=options):
                    bracket = self.verified(state, ruleset=True, link_controls=controls, **options)["link_controls"]
                    self.assertIs(bracket["counters_unchanged"], True)
                    self.assertIs(bracket["vnet_headers_unchanged"], False)
                    self.assertEqual(bracket["before"]["vnet_header_bytes"], before["vnet_header_bytes"])
                    self.assertEqual(bracket["after"]["vnet_header_bytes"], widths)

    def test_idle_counters_can_increase_across_qualification_and_cannot_roll_back(self) -> None:
        state = self.backup()
        lab = self.scenario.lab
        firewall = inspect_link_firewall(self.policy, ruleset_json=self.listing, exclusive=True)
        before, after = self._transfer_report(after=False), self._transfer_report(after=True)
        self.assertEqual(before["idle_counters"]["after"], after["idle_counters"]["before"])
        for device, name in (("analysis", "rx_packets"), ("simulator", "tx_bytes"), ("bridge", "tx_dropped")):
            with self.subTest(device=device, counter=name):
                earlier, later = deepcopy(before), deepcopy(after)
                self._offset_transfer_counters(earlier, {device: {name: 1}})
                verify_link_controls(earlier, lab.analysis.topology, lab.view, firewall=firewall)
                self.refused(state, ruleset=True, link_controls=self._transfer_files(earlier, after))
                self._offset_transfer_counters(later, {device: {name: 1}})
                controls = self._transfer_files(before, later)
                bracket = self.verified(state, ruleset=True, link_controls=controls)["link_controls"]
                self.assertIs(bracket["counters_unchanged"], False)
                self.assertEqual(bracket["counter_deltas"][device][name], 1)
                self.refused(state, ruleset=True, link_controls=controls, require_quiet_link=True)

    def test_resealed_transfers_must_share_the_host_policy_and_bracket_both_idle_reads(self) -> None:
        state = self.backup()
        lab = self.scenario.lab
        firewall = inspect_link_firewall(self.policy, ruleset_json=self.listing, exclusive=True)
        start = self.observation["before_start_link"]["tap_channels"]["before"]["analysis"]["observed_at_ns"]
        finish = self.observation["cleanup"]["link"]["topology"]["after_ns"]
        for case in ("generation", "incomplete", "legacy", "reused", "mac", "touch-start", "touch-finish", "overlap"):
            with self.subTest(case=case):
                before = self._transfer_report(after=False)
                after = self._transfer_report(after=True, clocked=case != "legacy")
                if case == "generation":
                    for report in (before, after):
                        for stage in transfers._STAGES:
                            report[stage]["ruleset_generation"] += 1
                elif case == "incomplete":
                    before["controls"].pop()
                elif case == "legacy":
                    after["schema_version"] = 1
                    del after["idle_counters"]
                elif case == "reused":
                    after["run_id"] = before["run_id"]
                    for stage in transfers._STAGES:
                        after[stage]["run_id"] = before["run_id"]
                elif case == "mac":
                    after["host_macs"]["simulator"] = "02:00:00:00:90:23"
                elif case == "touch-start":
                    link = before["idle_after"]
                    transfers._shift(link, start - link["topology"]["after_ns"])
                    self._add_transfer_clock(before)
                else:
                    link = after["idle_before"]
                    current = link["tap_channels"]["before"]["analysis"]["observed_at_ns"]
                    transfers._shift(link, finish - current - int(case == "overlap"))
                    self._add_transfer_clock(after)
                if case != "incomplete":
                    for report in (before, after):
                        verify_link_controls(report, lab.analysis.topology, lab.view, firewall=firewall)
                self.refused(state, ruleset=True, link_controls=self._transfer_files(before, after))

    @unittest.skipUnless(sys.platform == "linux", "requires protected Linux operator file reads")
    def test_both_transfer_reports_require_protected_operator_files(self) -> None:
        controls = self._transfer_files(self._transfer_report(after=False), self._transfer_report(after=True))
        state = self.backup()
        for path in (controls[0], controls[2]):
            with self.subTest(report=path.name):
                path.chmod(0o622)
                self.refused(state, ruleset=True, link_controls=controls)
                path.chmod(0o600)
        self.verified(state, ruleset=True, link_controls=controls)

    def test_fresh_link_and_report_digests_cannot_replace_exclusive_firewall_validation(self) -> None:
        # Give the controller report and pre-start commitment the same listing
        # digest. Only reading the original bytes reveals a policy mismatch.
        state = self.backup((_CONTROLLER_DB,))
        lab = self.scenario.lab
        fixture = self.scenario.fixture
        entries = _saved_fixture(self.policy)
        different = replace(self.policy, analysis=replace(self.policy.analysis, tap_name="other_analysis"))
        extra = {"table": {"family": "inet", "name": "other", "handle": 999}}
        version = deepcopy(entries)
        version[0]["metainfo"]["version"] = "1.1.7"
        for name, raw in (
            ("other-enrollment", _encode(_saved_fixture(different))),
            ("incomplete", _encode(entries[:-1])), ("unrelated", _encode([*entries, extra])),
            ("wrong-version", _encode(version)), ("malformed", self.listing[:-1]),
        ):
            with self.subTest(case=name):
                self.ruleset.write_bytes(raw)
                report = deepcopy(self.observation)
                for parent, field, digest in (
                    (report, "before_start_link", "link_sha256"),
                    (report, "paused_link", "paused_link_sha256"),
                    (report["cleanup"], "link", "link_sha256"),
                ):
                    parent[field]["firewall"]["facts"]["ruleset_sha256"] = sha256(raw).hexdigest()
                    parent[digest] = sha256(canonical_json(parent[field])).hexdigest()
                before = PairedBeforeStart.from_observations(
                    self.run_id, deployment_sha256=lab.sha256, provider=fixture.provider,
                    link=_with_listing(fixture.before, raw), boot=lab.simulator.simulator_boot,
                    peer=lab.simulator.peer_enrollment,
                )
                report["before_start_sha256"] = before.sha256
                pin = self.replace_report(state, report)
                self.verified(state, corroborate=False, report_digest=pin)
                self.refused(state, corroborate=False, report_digest=pin, ruleset=True)

    @unittest.skipUnless(sys.platform == "linux", "requires protected Linux operator file reads")
    def test_ruleset_must_be_a_protected_regular_file_with_one_link(self) -> None:
        state = self.backup()
        self.ruleset.chmod(0o622)
        self.refused(state, ruleset=True)
        self.ruleset.chmod(0o600)
        self.ruleset.with_suffix(".alias").hardlink_to(self.ruleset)
        self.refused(state, ruleset=True)

    def test_retained_links_pin_both_taps_before_start_while_paused_and_after_reset(self) -> None:
        report = self.verified(self.backup())["paused_observation"]
        self.assertEqual(report["schema_version"], 4)
        topology, view = paired_lab_config.parse_paired_link_enrollment(report["link_enrollment"])
        self.assertEqual((topology, view), (self.scenario.lab.analysis.topology, self.scenario.lab.view))
        self.assertEqual(set(report["cleanup"]), {"clock_after", "link", "link_sha256"})
        self.assertEqual(report["clock_before"]["clock"], self.clock)
        self.assertEqual(report["cleanup"]["clock_after"]["clock"], self.clock)
        first = report["before_start_link"]["tap_channels"]["before"]["analysis"]["observed_at_ns"]
        self.assertLessEqual(report["clock_before"]["observed_at_ns"], first)
        previous = -1
        for link, digest, count in (
            (report["before_start_link"], report["link_sha256"], 0),
            (report["paused_link"], report["paused_link_sha256"], 1),
            (report["cleanup"]["link"], report["cleanup"]["link_sha256"], 0),
        ):
            self.assertEqual(link["run_id"], self.run_id)
            self.assertEqual(sha256(canonical_json(link)).hexdigest(), digest)
            channels = link["tap_channels"]
            for stage in ("before", "after"):
                for role, index in (("analysis", topology.analysis_ifindex), ("simulator", topology.simulator_ifindex)):
                    reading = channels[stage][role]
                    self.assertEqual(reading["ifindex"], index)
                    self.assertEqual((reading["max_combined"], reading["combined_count"]), (1, count))
                    self.assertEqual(reading["reply_hex"], pack("<9I", 0x3C, 0, 0, 0, 1, 0, 0, 0, count).hex())
                    self.assertGreater(reading["observed_at_ns"], previous)
                    previous = reading["observed_at_ns"]
                completed = channels[stage + "_ns"]
                self.assertEqual(completed, link["topology"][stage + "_ns"])
                self.assertGreaterEqual(completed, previous)
                previous = completed
        self.assertGreaterEqual(report["cleanup"]["clock_after"]["observed_at_ns"], previous)

    def test_rehashed_link_samples_must_match_role_phase_and_observation_order(self) -> None:
        backup = self.backup((_CONTROLLER_DB,))
        report = deepcopy(self.observation)
        paused, cleanup = report["paused_link"], report["cleanup"]
        after = paused["tap_channels"]["after"]
        idle = cleanup["link"]["tap_channels"]
        for case, target, changes in (
            ("idle-while-paused", after["analysis"], {
                "combined_count": 0, "reply_hex": idle["after"]["analysis"]["reply_hex"],
            }),
            ("wrong-port", after["analysis"], {"ifindex": after["simulator"]["ifindex"]}),
            ("reply", idle["after"]["simulator"], {"reply_hex": "00" * 36}),
            ("time", after["analysis"], {"observed_at_ns": after["simulator"]["observed_at_ns"]}),
            ("count", after["analysis"], {"combined_count": True}),
            ("stale-cleanup", cleanup, {"link": report["before_start_link"]}),
            ("overlap", idle["before"]["analysis"], {"observed_at_ns": paused["topology"]["after_ns"]}),
            ("socket-interval", paused["packet_sockets_after"], {"after_ns": after["simulator"]["observed_at_ns"]}),
            ("policy-change", cleanup["link"], {"ruleset_generation": cleanup["link"]["ruleset_generation"] + 1}),
            ("other-run", cleanup["link"], {"run_id": "f" * 32}),
        ):
            with self.subTest(case=case), patch.dict(target, changes):
                report["paused_link_sha256"] = sha256(canonical_json(paused)).hexdigest()
                cleanup["link_sha256"] = sha256(canonical_json(cleanup["link"])).hexdigest()
                self.refused(backup, corroborate=False, report_digest=self.replace_report(backup, report))

    def test_rehashed_consistent_link_views_must_still_match_the_supplied_lab(self) -> None:
        backup = self.backup((_CONTROLLER_DB,))
        report = deepcopy(self.observation)
        report["link_enrollment"]["sysfs_view"]["mount_id"] += 1
        for source, key, digest in (
            (report, "before_start_link", "link_sha256"),
            (report, "paused_link", "paused_link_sha256"),
            (report["cleanup"], "link", "link_sha256"),
        ):
            source[key]["view"]["mount_id"] += 1
            source[digest] = sha256(canonical_json(source[key])).hexdigest()
        self.refused(backup, corroborate=False, report_digest=self.replace_report(backup, report))

    def test_repinned_report_must_bind_each_link_digest_and_enrollment(self) -> None:
        backup = self.backup((_CONTROLLER_DB,))
        report = deepcopy(self.observation)
        view = report["link_enrollment"]["sysfs_view"]
        for case, target, changes in (
            ("before", report, {"link_sha256": report["cleanup"]["link_sha256"]}),
            ("paused", report, {"paused_link_sha256": report["cleanup"]["link_sha256"]}),
            ("cleanup", report["cleanup"], {"link_sha256": report["link_sha256"]}),
            ("view", view, {"mount_id": view["mount_id"] + 1}),
        ):
            with self.subTest(case=case), patch.dict(target, changes):
                self.refused(backup, corroborate=False, report_digest=self.replace_report(backup, report))

    def test_rehashed_policy_must_remain_in_scope_and_match_the_pre_start_commitment(self) -> None:
        backup = self.backup((_CONTROLLER_DB,))
        for case in ("firewall", "socket", "qdisc", "hook", "program", "generation", "revision", "view", "policy", "extra"):
            with self.subTest(case=case):
                report = deepcopy(self.observation)
                for parent, name, digest in (
                    (report, "before_start_link", "link_sha256"),
                    (report, "paused_link", "paused_link_sha256"),
                    (report["cleanup"], "link", "link_sha256"),
                ):
                    link = parent[name]
                    if case == "firewall":
                        link["firewall"]["facts"]["rendered_policy_sha256"] = "e" * 64
                    elif case == "socket":
                        link["packet_sockets_after"]["after_ns"] = link["topology"]["after_ns"]
                    elif case == "qdisc":
                        link["qdiscs"]["root_handles"][1] = 1
                    elif case == "hook":
                        link["hooks"]["matched_registrations"] += 1
                    elif case == "program":
                        link["tcx"]["slots"][3]["program_count"] = 1
                    elif case == "generation":
                        link["ruleset_generation"] = 0
                    elif case == "revision":
                        link["tcx"]["slots"][2]["revision"] = True
                    elif case == "view":
                        link["view"]["mount_id"] += 1
                    elif case == "policy":
                        link["ruleset_generation"] += 1
                    else:
                        link["qdiscs"]["private"] = "extra"
                    parent[digest] = sha256(canonical_json(link)).hexdigest()
                if case == "view":
                    report["link_enrollment"]["sysfs_view"]["mount_id"] += 1
                pin = self.replace_report(backup, report)
                code, output, error = self.invoke(backup, corroborate=False, report_digest=pin)
                self.assertEqual((code, output), (1, ""))
                expected = {
                    "policy": "before-start observation",
                    "view": "retained link differs from the selected paired lab enrollment",
                }.get(case, "not a valid paired paused qualification")
                self.assertIn(expected, json.loads(error)["error"])

    def test_verified_link_samples_cannot_override_pending_recovery(self) -> None:
        backup = self.backup()
        self.change(backup, _CONTROLLER_DB,
                    "UPDATE runs SET outcome = 'failed', cleanup = 'failed', pending = 1 WHERE run_id = ?")
        self.refused(backup)

    def test_version_two_still_pins_roles_without_link_samples(self) -> None:
        backup = self.backup()
        older = {key: value for key, value in self.observation.items() if key not in _LINK_FIELDS}
        older["schema_version"] = 2
        digest = self.replace_report(backup, older)
        result = self.verified(backup, report_digest=digest)
        self.assertEqual(result["paused_observation"], older)
        self.assertIs(result["journal_corroboration"]["role_identities_pinned"], True)
        self.refused(backup, report_digest=digest, ruleset=True)
        ticks = str(self.identities["analysis"].process.start_ticks + 1)
        self.change(backup, _ANALYSIS_DB, "UPDATE enrollments SET start_ticks = ? WHERE run_id = ?", ticks)
        self.refused(backup, report_digest=digest)

    def _legacy_report(self) -> dict:
        legacy = {key: value for key, value in self.observation.items() if key not in _LINK_FIELDS | {"schema_version"}}
        legacy["roles"] = {
            name: {key: value for key, value in role.items() if key != "identity_sha256"}
            for name, role in self.observation["roles"].items()
        }
        return legacy

    def test_complete_link_controls_cannot_override_impossible_role_start_times(self) -> None:
        options = {
            "ruleset": True, "require_transfer_clock": True, "require_quiet_link": True, "require_stable_framing": True,
            "link_controls": self._transfer_files(self._transfer_report(after=False), self._transfer_report(after=True)),
        }
        daemon = self.scenario.lab.analysis.log.provider.daemon
        analysis = self.identities["analysis"].process
        for role, journal, ticks in (
            ("analysis", _ANALYSIS_DB, daemon.start_ticks - 1),
            ("simulator", _SIMULATOR_DB, analysis.start_ticks - 1),
            ("analysis", _ANALYSIS_DB, daemon.start_ticks),
        ):
            with self.subTest(role=role, ticks=ticks):
                state = self.backup()
                self.change(state, journal, "UPDATE enrollments SET start_ticks = ? WHERE run_id = ?", str(ticks))
                original = self.identities[role]
                changed = replace(original, process=replace(original.process, start_ticks=ticks))
                report = deepcopy(self.observation)
                report["roles"][role]["identity_sha256"] = sha256(canonical_json(asdict(changed))).hexdigest()
                pin = self.replace_report(state, report)
                if ticks == daemon.start_ticks:
                    self.verified(state, report_digest=pin, **options)
                else:
                    self.assertIn("start order", self.refused(state, report_digest=pin, **options))

    def test_paused_guests_cannot_share_the_enrolled_provider_pid_even_when_repinned(self) -> None:
        daemon = self.scenario.lab.analysis.log.provider.daemon
        options = {
            "ruleset": True, "require_transfer_clock": True, "require_quiet_link": True, "require_stable_framing": True,
            "link_controls": self._transfer_files(self._transfer_report(after=False), self._transfer_report(after=True)),
        }
        self.verified(self.backup(), **options)
        for role, journal in (("analysis", _ANALYSIS_DB), ("simulator", _SIMULATOR_DB)):
            with self.subTest(role=role):
                state = self.backup()
                self.change(state, journal, "UPDATE enrollments SET pid = ? WHERE run_id = ?", daemon.pid)
                original = self.identities[role]
                identity = replace(original, process=replace(original.process, pid=daemon.pid))
                report = deepcopy(self.observation)
                report["roles"][role]["identity_sha256"] = sha256(canonical_json(asdict(identity))).hexdigest()
                pin = self.replace_report(state, report)
                self.verified(state, report_digest=pin, corroborate=False)
                self.assertRegex(self.refused(state, report_digest=pin, **options), "(?i)provider|daemon")
                legacy_pin = self.replace_report(state, self._legacy_report())
                self.assertRegex(self.refused(state, report_digest=legacy_pin), "(?i)provider|daemon")

    def test_paused_definitions_cannot_match_either_blank_or_the_peer_even_when_repinned(self) -> None:
        lab = self.scenario.lab
        for role, peer, journal in (("analysis", "simulator", _ANALYSIS_DB), ("simulator", "analysis", _SIMULATOR_DB)):
            for source, definition in (
                ("analysis blank", lab.analysis.binding.domain_xml_sha256),
                ("simulator blank", lab.simulator.binding.domain_xml_sha256),
                ("peer", self.identities[peer].definition_sha256),
            ):
                backup = self.backup()
                self.change(backup, journal, "UPDATE enrollments SET definition_sha256 = ? WHERE run_id = ?", definition)
                identity = replace(self.identities[role], definition_sha256=definition)
                current = deepcopy(self.observation)
                current["roles"][role]["identity_sha256"] = sha256(canonical_json(asdict(identity))).hexdigest()
                for report in (current, self._legacy_report()):
                    with self.subTest(role=role, source=source, version=report.get("schema_version")):
                        self.refused(backup, report_digest=self.replace_report(backup, report))

    def test_legacy_reports_corroborate_without_role_pins_and_mixed_shapes_fail(self) -> None:
        backup = self.backup()
        legacy = self._legacy_report()
        digest = self.replace_report(backup, legacy)
        self.assertIs(self.verified(backup, report_digest=digest)["journal_corroboration"]["role_identities_pinned"], False)
        self.refused(backup, report_digest=digest, ruleset=True)

        for version in (2, 3, 4):
            with self.subTest(version=version):
                self.refused(backup, report_digest=self.replace_report(backup, legacy | {"schema_version": version}))
        for key in sorted(_LINK_FIELDS):
            with self.subTest(missing=key):
                partial = self.observation.copy()
                del partial[key]
                self.refused(backup, report_digest=self.replace_report(backup, partial))
        self.refused(backup, report_digest=self.replace_report(backup, self.observation | {"schema_version": 2}))

    def test_controller_only_backup_keeps_default_behavior_but_cannot_corroborate(self) -> None:
        backup = self.backup((_CONTROLLER_DB,))
        self.assertEqual(self.verified(backup, corroborate=False), self.verified(self.scenario.root, corroborate=False))
        self.refused(backup)

    def test_corroborates_already_satisfied_steps_and_ignores_a_later_run(self) -> None:
        backup = self.backup()
        self.change(backup, _ANALYSIS_DB, "DELETE FROM mutations WHERE operation = 'stop' AND run_id = ?")
        self.change(backup, _SIMULATOR_DB, "DELETE FROM mutations WHERE operation = 'define-blank' AND run_id = ?")
        later_run = "1" * 32 if self.run_id != "1" * 32 else "2" * 32
        with closing(sqlite3.connect(backup / _ANALYSIS_DB)) as db, db:
            db.execute("INSERT INTO mutations (run_id, operation, started_utc) VALUES (?, 'restore', ?)", (later_run, _TIME))
        roles = self.verified(backup)["journal_corroboration"]["roles"]
        self.assertEqual(roles["analysis"]["acknowledged_operations"], [
            "restore", "define-network-smoke", "start-paused", "define-blank", "reset",
        ])
        self.assertEqual(roles["simulator"]["acknowledged_operations"], [
            "restore", "define-simulator-probe", "start-paused", "stop", "reset",
        ])

    def test_paused_controller_allows_gaps_and_refuses_interleaved_runs(self) -> None:
        backup = self.backup()
        journal = backup / _CONTROLLER_DB
        other = append_validation_refusal(journal)
        self.verified(backup)
        place_validation_refusal(journal, other, self.run_id, Phase.VERIFY_PAUSED)
        self.refused(backup, corroborate=False)
        self.refused(backup)

    def test_paused_controller_refuses_an_enclosing_reservation(self) -> None:
        backup = self.backup()
        append_validation_refusal(backup / _CONTROLLER_DB, enclosing=True)
        self.refused(backup, corroborate=False)
        self.refused(backup)

    def test_role_refuses_an_enclosing_run_or_an_earlier_outstanding_call(self) -> None:
        other = "1" * 32
        for name in (_ANALYSIS_DB, _SIMULATOR_DB):
            with self.subTest(journal=name):
                backup = self.backup()
                path = backup / name
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute("UPDATE mutations SET sequence = sequence + 100")
                    db.execute(
                        "INSERT INTO mutations SELECT sequence - 100, ?, operation, started_utc, acknowledged_utc "
                        "FROM mutations WHERE run_id = ?", (other, self.run_id),
                    )
                self.verified(backup)
                with closing(sqlite3.connect(path)) as db, db:
                    self.assertEqual(db.execute(
                        "UPDATE mutations SET acknowledged_utc = NULL WHERE run_id = ? AND operation = 'reset'",
                        (other,),
                    ).rowcount, 1)
                self.refused(backup)
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute("UPDATE mutations SET acknowledged_utc = started_utc WHERE acknowledged_utc IS NULL")
                    self.assertGreater(db.execute(
                        "UPDATE mutations SET sequence = sequence + 200 WHERE run_id = ? AND sequence > 3", (other,),
                    ).rowcount, 0)
                self.refused(backup)
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute(
                        "UPDATE mutations SET sequence = sequence + 200 WHERE run_id = ? AND sequence <= 3", (other,),
                    )
                    db.execute(
                        "UPDATE mutations SET acknowledged_utc = NULL WHERE run_id = ? AND operation = 'reset'", (other,),
                    )
                self.verified(backup)

    def test_role_history_bounds_keys_for_the_overlap_check(self) -> None:
        backup = self.backup()
        with closing(sqlite3.connect(backup / _ANALYSIS_DB)) as db, db:
            db.execute("UPDATE mutations SET sequence = sequence + 100")
            db.execute("INSERT INTO mutations VALUES (1, ?, 'reset', ?, ?)", ("1" * 32, _TIME, _TIME))
            db.execute("INSERT INTO mutations VALUES (200, ?, 'restore', ?, ?)", ("2" * 32, _TIME, _TIME))
        with patch("chameleon.paired_run_journal._MUTATION_KEY_BUDGET", 64):
            self.verified(backup)
        with patch("chameleon.paired_run_journal._MUTATION_KEY_BUDGET", 63):
            self.refused(backup)

    def test_role_journals_allow_sequence_gaps_and_refuse_interleaved_runs(self) -> None:
        earlier, other = "1" * 32, "2" * 32
        for name in (_ANALYSIS_DB, _SIMULATOR_DB):
            with self.subTest(journal=name):
                backup = self.backup()
                with closing(sqlite3.connect(backup / name)) as db, db:
                    last = db.execute("SELECT MAX(sequence) FROM mutations").fetchone()[0]
                    db.execute("UPDATE mutations SET sequence = 2 * sequence + ?", (last,))
                    db.execute("INSERT INTO mutations VALUES (1, ?, 'reset', ?, ?)", (earlier, _TIME, _TIME))
                self.verified(backup)

                with closing(sqlite3.connect(backup / name)) as db, db:
                    self.assertEqual(db.execute(
                        "INSERT INTO mutations (sequence, run_id, operation, started_utc, acknowledged_utc) "
                        "SELECT sequence + 1, ?, 'restore', acknowledged_utc, acknowledged_utc FROM mutations "
                        "WHERE run_id = ? AND operation = 'start-paused'", (other, self.run_id),
                    ).rowcount, 1)
                self.refused(backup)
                with closing(sqlite3.connect(backup / name)) as db, db:
                    self.assertEqual(db.execute(
                        "UPDATE mutations SET acknowledged_utc = NULL WHERE run_id = ?", (other,),
                    ).rowcount, 1)
                self.refused(backup)

    def test_refuses_unacknowledged_rpc_resume_readiness_and_missing_reset_for_selected_run(self) -> None:
        for case, journal, statement, params in (
            ("pending", _ANALYSIS_DB,
             "INSERT INTO mutations (operation, started_utc, run_id) VALUES ('stop', ?, ?)", (_TIME,)),
            ("resume", _SIMULATOR_DB,
             "UPDATE mutations SET operation = 'resume' WHERE operation = 'stop' AND run_id = ?", ()),
            ("reset", _ANALYSIS_DB, "DELETE FROM mutations WHERE operation = 'reset' AND run_id = ?", ()),
            ("readiness", _SIMULATOR_DB,
             "INSERT INTO simulator_ready_records (boot_enrollment_sha256, world_sha256, prefix, prefix_sha256, "
             "frame_offset, frame_length, run_id) VALUES (?, ?, ?, ?, 0, 1, ?)",
             (self.scenario.lab.simulator.simulator_boot.sha256, self.scenario.lab.world.sha256,
              b"q", sha256(b"q").hexdigest())),
        ):
            with self.subTest(case=case):
                backup = self.backup()
                self.change(backup, journal, statement, *params)
                self.refused(backup)

    def test_refuses_crossed_role_journals_and_substituted_host_or_identity(self) -> None:
        backup = self.backup()
        (backup / _ANALYSIS_DB).write_bytes(self.original[_SIMULATOR_DB])
        self.refused(backup)
        for case, statement, value in (
            ("boot", "UPDATE simulator_host_boots SET boot_id = ? WHERE run_id = ?",
             "22222222-2222-4222-8222-222222222222"),
            ("process", "UPDATE enrollments SET pid = ? WHERE run_id = ?", self.identities["analysis"].process.pid),
            ("serial", "UPDATE enrollments SET directory_inode = ? WHERE run_id = ?", "6144"),
        ):
            with self.subTest(case=case):
                backup = self.backup()
                self.change(backup, _SIMULATOR_DB, statement, value)
                self.refused(backup)

    def test_refuses_coherently_rehashed_before_start_different_from_pinned_observation(self) -> None:
        backup = self.backup()
        with closing(sqlite3.connect(backup / _PAIRED_RUN_DB)) as db, db:
            db.row_factory = sqlite3.Row
            row = dict(db.execute("SELECT * FROM paired_before_start WHERE run_id = ?", (self.run_id,)).fetchone())
            self.assertEqual(row.pop("observation_sha256"), self.observation["before_start_sha256"])
            changed = replace(PairedBeforeStart(**row), provider_sha256="7" * 64)
            self.assertEqual(db.execute(
                "UPDATE paired_before_start SET provider_sha256 = ?, observation_sha256 = ? WHERE run_id = ?",
                (changed.provider_sha256, changed.sha256, self.run_id),
            ).rowcount, 1)
        self.refused(backup)


if __name__ == "__main__":
    unittest.main()
