# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline descriptive comparisons of Linux consoles and selected Sysmon records."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import test_research_http as http_fixture
from chameleon.__main__ import main
from chameleon.application_guest import plan_settings
from chameleon.comparison_verification import ReportVerificationError, verify_comparison_report
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import canonical_json
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.windows_bundle import import_windows_trace
from test_application_console_v2 import console
from test_application_forks import _PIN, _RUN, _console
from test_application_trace import write_bundle
from test_windows_bundle import digest
from test_windows_comparison import BEFORE, sources
from test_windows_sysmon import FILE, GUID, sysmon_context, sysmon_event, sysmon_trace
from test_windows_trace import line


LINUX, WINDOWS = "11" * 16, "22" * 16
OTHER_GUID = GUID.replace("0123", "abcd")
FIELDS = ("experiment_id", "event_id", "source_sequence", "observed_at", "raw_ref", "event_type")


def selection(root, run_id, *records, guid=GUID, computer="LAB.example"):
    trace = sysmon_trace(sysmon_event(1, 7), *records)
    trace = trace.replace(GUID.encode(), guid.encode()).replace(b"LAB.example", computer.encode())
    context = line(sysmon_context(trace, experiment_id=run_id, root_process_guid=guid, computer=computer))
    import_windows_trace(root, context, trace, context_sha256=digest(context))
    return EvidenceBundle.open(root, run_id)


def observed(event, coverage):
    row = event.to_dict()
    return {"coverage": coverage, "status": "observed", "example": {k: row[k] for k in FIELDS}}


class PlatformObservationTests(unittest.TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = self.directory / "primary"
        self.root.mkdir(mode=0o700)

    def test_fork_child_is_excluded_and_only_source_references_are_projected(self):
        plan = plan_settings("blackout", inputs_version=4, inputs_sha256=_PIN)
        linux = write_bundle(self.root, _console(), run_id=_RUN, **plan)
        start, _, _, reap, removal, end = linux.verify()
        self.assertNotEqual(reap.payload.pid, end.payload.pid)
        api = ResearchAPI(self.root)
        for kind in (23, 26):
            with self.subTest(kind=kind):
                run_id = str(kind) * 16
                windows = selection(self.root, run_id, sysmon_event(3, 8), sysmon_event(kind, 15), sysmon_event(5, 16))
                launched, _, deleted, exited = windows.verify()
                report = api.platform_observations([_RUN], [run_id])
                self.assertEqual((report["schema_version"], report["scope"]), (2, "descriptive-platform-observations"))
                self.assertEqual(len(report["limitations"]), 6)
                for side, platform, bundle, coverage, events in (
                    ("baseline", "linux", linux, "complete", (start, end, removal)),
                    ("candidate", "windows", windows, "partial", (launched, exited, deleted)),
                ):
                    group = report[side]
                    self.assertEqual(group["platform"], platform)
                    self.assertEqual(group["application_sha256"], bundle.manifest.run.to_dict()["fixture"]["sha256"])
                    run, = group["runs"]
                    self.assertEqual(run["experiment_id"], bundle.manifest.run.experiment_id)
                    self.assertEqual(run["manifest_sha256"], bundle.manifest.sha256)
                    self.assertEqual(run["observations"], {
                        "root-start": observed(events[0], coverage),
                        "root-exit": observed(events[1], coverage),
                        "file-removal": observed(events[2], coverage),
                    })

    def test_order_and_run_denominators_preserve_unknowns_even_with_complete_linux_coverage(self):
        second, other = "33" * 16, "44" * 16
        write_bundle(self.root, console(), run_id=LINUX)
        write_bundle(self.root, console(b"delete 12 61", b"delete 13 62"), run_id=second)
        selection(self.root, WINDOWS, sysmon_event(11, 8, TargetFilename=FILE))
        selection(self.root, other, sysmon_event(26, 9), sysmon_event(5, 10), guid=OTHER_GUID)
        api = ResearchAPI(self.root)
        report = api.platform_observations([second, LINUX], [other, WINDOWS])
        self.assertEqual(report, api.platform_observations([LINUX, second], [WINDOWS, other]))
        for side, ids, coverage, exits in (
            ("baseline", [LINUX, second], "complete", 2), ("candidate", [WINDOWS, other], "unavailable", 1),
        ):
            group = report[side]
            self.assertEqual([run["experiment_id"] for run in group["runs"]], ids)
            self.assertEqual(group["summary"], {
                "root-start": {"observed_runs": 2, "total_runs": 2},
                "root-exit": {"observed_runs": exits, "total_runs": 2},
                "file-removal": {"observed_runs": 1, "total_runs": 2},
            })
            unknown = {"coverage": coverage, "status": "unknown", "example": None}
            observations = group["runs"][0]["observations"]
            self.assertEqual(observations["file-removal"], unknown)
            if side == "candidate":
                self.assertEqual(observations["root-exit"], unknown)

    def test_reimported_or_overlapping_sysmon_selections_are_not_independent_runs(self):
        write_bundle(self.root, console(), run_id=LINUX)
        api = ResearchAPI(self.root)
        deletion = sysmon_event(26, 9)
        selection(self.root, WINDOWS, deletion)
        selection(self.root, "33" * 16, deletion)
        selection(self.root, "44" * 16, deletion, sysmon_event(5, 10))
        selection(self.root, "55" * 16, computer="lab.EXAMPLE")
        selection(self.root, "66" * 16, computer="Straße.example")
        selection(self.root, "77" * 16, computer="STRASSE.example")
        for ids in (
            [WINDOWS, "33" * 16], [WINDOWS, "44" * 16], [WINDOWS, "55" * 16], ["66" * 16, "77" * 16],
        ):
            with self.subTest(ids=ids):
                with self.assertRaises(ResearchAPIError) as refused:
                    api.platform_observations([LINUX], ids)
                self.assertEqual(refused.exception.problem, ResearchProblem.INCOMPATIBLE)

    def test_distinct_computer_guid_pairs_can_share_a_pid_without_publishing_private_identity(self):
        write_bundle(self.root, console(), run_id=LINUX)
        selection(self.root, WINDOWS)
        selection(self.root, "33" * 16, guid=OTHER_GUID)
        selection(self.root, "44" * 16, computer="SECOND.example")
        api = ResearchAPI(self.root)
        report = api.platform_observations([LINUX], [WINDOWS, "33" * 16, "44" * 16])
        self.assertEqual(report["candidate"]["summary"]["root-start"], {"observed_runs": 3, "total_runs": 3})
        raw = canonical_json(report)
        for private in (GUID, OTHER_GUID, "LAB.example", "SECOND.example"):
            self.assertNotIn(private.casefold(), raw.decode().casefold())
        self.assertEqual(api.verify_saved_report(raw)["report"], report)

    def test_saved_v1_repeated_selection_reproduces_but_cannot_be_relabelled_v2(self):
        write_bundle(self.root, console(), run_id=LINUX)
        other = "33" * 16
        selection(self.root, WINDOWS)
        selection(self.root, other)
        api = ResearchAPI(self.root)
        # Reconstruct the original two-run document from individually valid selections.
        # The digest was recorded with the v1 writer at dbc9454.
        legacy = api.platform_observations([LINUX], [WINDOWS])
        second = api.platform_observations([LINUX], [other])
        legacy["schema_version"] = 1
        legacy["limitations"] = legacy["limitations"][:5]
        legacy["candidate"]["runs"].extend(second["candidate"]["runs"])
        legacy["candidate"]["summary"] = {
            "root-start": {"observed_runs": 2, "total_runs": 2},
            "root-exit": {"observed_runs": 0, "total_runs": 2},
            "file-removal": {"observed_runs": 0, "total_runs": 2},
        }
        raw = canonical_json(legacy)
        self.assertEqual(digest(raw), "fb41dfed9091f19b6907582d6590458400b892642ce4c2f9bb96a24d0ff47de6")
        path = self.directory / "legacy.json"
        path.write_bytes(raw)
        verified = verify_comparison_report(path, self.root)
        self.assertEqual(verified.report_sha256, digest(raw))
        self.assertIs(verified.repeated_sysmon_selection, True)
        self.assertIn("more than once", verified.to_dict()["warning"])
        self.assertEqual(api.verify_saved_report(raw)["report"], legacy)
        upgraded = dict(legacy, schema_version=2, limitations=second["limitations"])
        with self.assertRaises(ResearchAPIError):
            api.verify_saved_report(canonical_json(upgraded))

    def test_strict_comparison_and_mixed_or_json_lines_profiles_stay_incompatible(self):
        write_bundle(self.root, console(), run_id=LINUX)
        different = "33" * 16
        write_bundle(self.root, console(), run_id=different, application_sha256="b" * 64)
        selection(self.root, WINDOWS)
        context, trace = sources(BEFORE)
        import_windows_trace(self.root, context, trace, context_sha256=digest(context))
        api = ResearchAPI(self.root)
        with self.assertRaises(ResearchAPIError):
            api.compare([LINUX], [WINDOWS])
        for baseline, candidate in (
            ([LINUX], [BEFORE]), ([LINUX], [WINDOWS, BEFORE]), ([LINUX, BEFORE], [WINDOWS]),
            ([LINUX, different], [WINDOWS]), ([WINDOWS], [LINUX]),
            ([LINUX, LINUX], [WINDOWS]), ([LINUX], [WINDOWS, WINDOWS]),
        ):
            with self.subTest(baseline=baseline, candidate=candidate), self.assertRaises(ResearchAPIError):
                api.platform_observations(baseline, candidate)

    def test_http_uses_enrolled_roots_and_requires_authorized_cohort_lists(self):
        secondary = self.directory / "secondary"
        secondary.mkdir(mode=0o700)
        write_bundle(self.root, console(), run_id=LINUX)
        selection(secondary, WINDOWS)
        http = http_fixture.ResearchHTTPTests()
        http.api = ResearchAPI(self.root, candidate_root=secondary)
        for source, collector in (("primary", "application-trace"), ("candidate", "windows-trace")):
            run, = http.api.list_runs(source=source).to_dict()["runs"]
            self.assertEqual(run["collectors"], [{"id": collector, "version": "2"}])
        http.root = self.root
        http.server = http._server_without_socket()
        http.host = f"127.0.0.1:{http.server.port}"
        http.authorization = f"Bearer {http.server.bearer_token}"
        route = "/api/v1/platform-observations"
        cohorts = {"baseline": [LINUX], "candidate": [WINDOWS]}
        status, _, body = http.exchange("POST", route, body=cohorts)
        self.assertEqual((status, body), (200, http.api.platform_observations(**cohorts)))
        http.assert_error(http.exchange("POST", route, body=cohorts, authorize=False), 401, "unauthorized")
        for changes in ({"root": "outside"}, {"candidate": WINDOWS}, {"baseline": []}, {"schema_version": 1}):
            with self.subTest(changes=changes):
                http.assert_error(http.exchange("POST", route, body={**cohorts, **changes}), 400, "invalid_request")

    def test_cli_split_roots_recompute_and_reject_changed_reports_and_retained_bytes(self):
        secondary = self.directory / "secondary"
        secondary.mkdir(mode=0o700)
        write_bundle(self.root, console(), run_id=LINUX)
        selection(secondary, WINDOWS, sysmon_event(5, 8))
        api = ResearchAPI(self.root, candidate_root=secondary)
        report = api.platform_observations([LINUX], [WINDOWS])
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(["compare", str(self.root), "--baseline", LINUX, "--candidate", WINDOWS,
                         "--candidate-root", str(secondary), "--platform-observations"])
        self.assertEqual((code, err.getvalue()), (0, ""))
        raw = out.getvalue().encode("utf-8")
        self.assertEqual(json.loads(raw), {"ok": True, **report})
        path = self.directory / "saved.json"
        path.write_bytes(raw)
        verified = verify_comparison_report(path, self.root, candidate_root=secondary)
        self.assertEqual((verified.kind, verified.report_sha256), ("platform-observations", digest(raw)))
        self.assertEqual(api.verify_saved_report(raw), {
            "kind": "platform-observations", "candidate_source": "candidate",
            "report_sha256": digest(raw), "report": report,
        })
        with self.assertRaises(ReportVerificationError):
            verify_comparison_report(path, self.root)
        with self.assertRaises(ResearchAPIError):
            api.verify_saved_report(raw, candidate_source="primary")

        with self.assertRaises(ResearchAPIError):
            api.verify_saved_report(canonical_json(dict(report, schema_version=1)))
        changed = json.loads(raw)
        changed["candidate"]["runs"][0]["observations"]["root-start"]["example"]["raw_ref"]["offset"] += 1
        with self.assertRaises(ResearchAPIError):
            api.verify_saved_report(canonical_json(changed))
        for artifact in (
            self.root / LINUX / "artifact-application-console.raw",
            secondary / WINDOWS / "artifact-windows-trace.raw",
        ):
            with self.subTest(artifact=artifact.name):
                original = artifact.read_bytes()
                artifact.write_bytes(original[:-1] + b"!")
                with self.assertRaises(ReportVerificationError):
                    verify_comparison_report(path, self.root, candidate_root=secondary)
                with self.assertRaises(ResearchAPIError):
                    api.platform_observations([LINUX], [WINDOWS])
                artifact.write_bytes(original)
