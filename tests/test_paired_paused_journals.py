# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the retained lifecycle using real journals from the scripted paired controller."""

from contextlib import closing, redirect_stderr, redirect_stdout
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
from struct import pack
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import paired_cli, paired_lab_config
from chameleon.__main__ import main
from chameleon.controller import CleanupStatus, Outcome
from chameleon.controller_status import _CONTROLLER_DB
from chameleon.evidence_manifest import canonical_json
from chameleon.paired_run_journal import PairedBeforeStart
from chameleon.paired_state import _ANALYSIS_DB, _PAIRED_RUN_DB, _SIMULATOR_DB
from chameleon.paused_report import encode_paused_report
from chameleon.simulator_link import LinkRole
import test_paired_lab_config as scripted_enrollment
import test_paired_network_smoke_backend as scripted_pair


_DATABASES = (_CONTROLLER_DB, _PAIRED_RUN_DB, _ANALYSIS_DB, _SIMULATOR_DB)
_LINK_FIELDS = {"link_enrollment", "before_start_link", "paused_link", "cleanup"}
_TIME = "2026-12-09T14:00:00Z"


class PairedPausedJournalTests(unittest.TestCase):
    def setUp(self) -> None:
        path_type = type(Path())
        real_lstat = path_type.lstat
        self.scenario = scripted_pair.PairedNetworkSmokeBackendTests()
        self.addCleanup(self.scenario.doCleanups)
        self.scenario.setUp()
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
        self.lab_path = Path(f"{enrollment.prefix}/pair.json")
        self.enterContext(patch.object(path_type, "lstat", real_lstat))
        self.enterContext(patch.object(
            paired_cli, "PairedNetworkSmokeSession", side_effect=AssertionError("unexpected provider setup"),
        ))
        if sys.platform != "linux":
            self.enterContext(patch.object(paired_lab_config, "_require_linux"))
            self.enterContext(patch.object(paired_lab_config, "_read_operator_file", side_effect=enrollment._read))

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

    def invoke(self, state: Path, *, corroborate: bool = True, report_digest: str | None = None) -> tuple[int, str, str]:
        arguments = [
            "paired", "verify-paused", "--lab", str(self.lab_path), "--state", str(state),
            "--run", self.run_id, "--report-sha256", self.report_digest if report_digest is None else report_digest,
        ]
        if corroborate:
            arguments.append("--corroborate-journals")
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(arguments)
        return code, stdout.getvalue(), stderr.getvalue()

    def verified(self, state: Path, *, corroborate: bool = True, report_digest: str | None = None) -> dict:
        before = self.files(state)
        code, output, error = self.invoke(state, corroborate=corroborate, report_digest=report_digest)
        self.assertEqual((code, error), (0, ""))
        self.assertEqual(self.files(state), before)
        self.assertEqual(tuple(self.scenario.mutations), self.mutations)
        return json.loads(output)

    def refused(self, state: Path, *, corroborate: bool = True, report_digest: str | None = None) -> None:
        before = self.files(state)
        code, output, error = self.invoke(state, corroborate=corroborate, report_digest=report_digest)
        self.assertEqual((code, output), (1, ""))
        result = json.loads(error)
        self.assertIs(result["ok"], False)
        self.assertTrue(result["error"])
        self.assertEqual(self.files(state), before)
        self.assertEqual(tuple(self.scenario.mutations), self.mutations)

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

    def test_retained_links_pin_both_taps_before_start_while_paused_and_after_reset(self) -> None:
        report = self.verified(self.backup())["paused_observation"]
        self.assertEqual(report["schema_version"], 3)
        topology, view = paired_lab_config.parse_paired_link_enrollment(report["link_enrollment"])
        self.assertEqual((topology, view), (self.scenario.lab.analysis.topology, self.scenario.lab.view))
        self.assertEqual(set(report["cleanup"]), {"link", "link_sha256"})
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
        ticks = str(self.identities["analysis"].process.start_ticks + 1)
        self.change(backup, _ANALYSIS_DB, "UPDATE enrollments SET start_ticks = ? WHERE run_id = ?", ticks)
        self.refused(backup, report_digest=digest)

    def test_legacy_reports_corroborate_without_role_pins_and_mixed_shapes_fail(self) -> None:
        backup = self.backup()
        legacy = {key: value for key, value in self.observation.items() if key not in _LINK_FIELDS | {"schema_version"}}
        legacy["roles"] = {
            name: {key: value for key, value in role.items() if key != "identity_sha256"}
            for name, role in self.observation["roles"].items()
        }
        digest = self.replace_report(backup, legacy)
        self.assertIs(self.verified(backup, report_digest=digest)["journal_corroboration"]["role_identities_pinned"], False)

        for version in (2, 3):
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
