# SPDX-License-Identifier: GPL-3.0-or-later
"""Review paired synthetic guest exports against independently pinned study selections."""

import json
from pathlib import Path
from time import monotonic
import unittest

from chameleon import windows_guest_prelaunch as guest
from chameleon.evidence_manifest import canonical_json
from chameleon.windows_export_channel import send_body
from chameleon.windows_export_frame import ExportBinding
from chameleon.windows_export_receiver import _session_receipt
from chameleon.windows_guest_capture import TrialExport
from chameleon.windows_observation_plan import check_prelaunch_archive
from chameleon.windows_study_trial import StudyTrialPin
from test_windows_bundle import digest
from test_windows_observation_study import CHANGE, FIRST, SECOND
import test_windows_study_preflight as suite


_RUNS = (FIRST, SECOND, CHANGE)
# test_windows_sysmon.sysmon_event uses PID 42 at 2026-12-08 15:00:00.125 UTC.
_CREATED = 134412156001250000


class WindowsStudyExportTests(unittest.TestCase):
    render_xml = suite.WindowsStudyPreflightTests.render_xml
    review = suite.WindowsStudyPreflightTests.review

    def prepare(self, *, handoffs=(), missing_exit=False, inconsistent=False, values=False,
                dispatched=(), fault=None):
        suite.WindowsStudyPreflightTests.prepare(self, missing_exit=missing_exit, values=values)
        study = Path(self.plan[1]), self.plan[2]
        self.exports = {}
        self.dispatch_pins = {}
        for run, row in self.rows.items():
            _, _, saved_path, saved_pin, start_pin, capture, _, trial_pin, copy_pin = self.captures[run]
            trial = StudyTrialPin(
                study_plan=study, experiment_id=run, trial_sha256=trial_pin,
                application=Path(self.args[self.args.index("--windows-application") + 1]),
                control=Path(self.args[self.args.index("--control-invocation") + 1]),
                changed=Path(self.args[self.args.index("--changed-invocation") + 1]),
                collector=Path(self.collector[1]), collector_config=Path(self.collector[2]),
            )
            binding = ExportBinding(trial=trial, copy_sha256=copy_pin, include_registry_values=values)
            common, plan, _ = binding.expected()
            _, assignment = trial.verify_inputs_for_copy(copy_pin)
            folder = self.root / f"private-session-{run}"
            folder.mkdir(mode=0o700)
            for stem, source in (("before", Path(saved_path)), ("trial", Path(row[4]))):
                archive = folder / f"{stem}.evtx"
                archive.write_bytes(source.read_bytes())
                self.xml[archive] = self.xml[source]
            archive = folder / "trial.evtx"
            row[4] = str(archive)
            computer = json.loads(Path(row[2]).read_bytes())["computer"]
            saved = check_prelaunch_archive(
                folder / "before.evtx", saved_pin, computer, study_plan=study, experiment_id=run,
                application=(trial.application, plan["inputs"]["application_sha256"]),
                include_registry_values=values,
            )
            collector = json.loads(Path(capture).read_bytes())["running_collector"]
            before = guest.prelaunch_receipt(saved, copy_pin, trial_pin, collector)
            self.assertEqual(suite.receipt_pin(before), start_pin)
            dispatch = None
            if run in dispatched:
                condition = common["condition"]
                receipt = {
                    "ok": True, "schema_version": 1, "action": "dispatch-windows-observation",
                    "experiment_id": run, "condition": condition, "pid": 42, "exit_code": 0,
                    "created_filetime": str(_CREATED), "plan_sha256": study[1], "trial_sha256": trial_pin,
                    "copy_sha256": copy_pin, "preflight_sha256": self.pins[run][2],
                    "prelaunch_receipt_sha256": start_pin,
                    "invocation_sha256": plan["inputs"][condition + "_invocation_sha256"],
                    "application_sha256": plan["inputs"]["application_sha256"],
                    "live_verified": False, "execution_allowed": False,
                }
                dispatch = canonical_json(receipt) + b"\n"
                self.dispatch_pins[run] = digest(dispatch)
            options = {"dispatch": dispatch} if dispatch is not None else {}
            after = TrialExport(directory=folder, prelaunch_receipt_sha256=start_pin, **options).review(
                trial, assignment, before, (archive, digest(archive.read_bytes())),
                computer=computer, include_registry_values=values, initial=self.xml[archive],
            )
            if inconsistent and run == CHANGE:
                after["rendered_xml_sha256"] = digest(b"different rendering")
            if dispatch is not None:
                self.assertEqual(after["schema_version"], 2)
                self.assertEqual(after["dispatch"], json.loads(dispatch))
                self.assertEqual(after["dispatch_sha256"], self.dispatch_pins[run])
                if run == CHANGE and fault:
                    # Rebuild the frame, session and external pins around the changed receipt.
                    if fault == "pin":
                        after["dispatch_sha256"] = digest(dispatch[:-1])
                    else:
                        after["dispatch"].update(fault)
                        after["dispatch_sha256"] = suite.receipt_pin(after["dispatch"])
            for stem, receipt in (("before", before), ("trial", after)):
                (folder / f"{stem}.json").write_bytes(canonical_json(receipt) + b"\n")
                with (folder / f"{stem}.bin").open("wb") as stream:
                    stream.write(send_body(stream.write, folder / f"{stem}.evtx", receipt, monotonic() + 30))
            artifacts = {p.name: {"bytes": p.stat().st_size, "sha256": digest(p.read_bytes())}
                         for p in folder.iterdir()}
            handoff = digest(b"handoff " + run.encode()) if run in handoffs else None
            session = canonical_json(_session_receipt(common, artifacts, handoff))
            (folder / "session.json").write_bytes(session)
            for path in folder.iterdir():
                path.chmod(0o600)
            self.exports[run] = ["--trial-export", run, str(folder), digest(session), start_pin,
                                 suite.receipt_pin(after), trial_pin, copy_pin, handoff or "none"]
        self.sources = [*self.rows.values(), *self.strict]
        self.render.reset_mock()

    def test_complete_exports_reproduce_each_trial_without_upgrading_coverage(self):
        for handoffs in ((), (FIRST, SECOND, CHANGE)):
            with self.subTest(handoffs=bool(handoffs)):
                self.prepare(handoffs=handoffs, missing_exit=not handoffs, values=bool(handoffs))
                result = self.review(*self.sources, *reversed(self.exports.values()), success=True)
                self.assertEqual({call.kwargs["include_registry_values"] for call in self.render.call_args_list},
                                 {bool(handoffs)})
                self.assertEqual(result["schema_version"], 6)
                self.assertEqual(result["archive_selections"], self.selections)
                self.assertEqual(result["guest_exports"].keys(), self.rows.keys())
                self.assertEqual(result["evidence_status"], "partial")
                self.assertIs(result["execution_allowed"], False)
                for key in ("containment", "cleanup", "outcome"):
                    self.assertEqual(result[key], "unverified")
                for run, row in self.exports.items():
                    entry = result["guest_exports"][run]
                    self.assertEqual(entry["session_sha256"], row[3])
                    self.assertEqual(entry["prelaunch_receipt_sha256"], row[4])
                    self.assertEqual(entry["trial_receipt_sha256"], row[5])
                    self.assertNotIn("dispatch_sha256", entry)
                    self.assertEqual(entry["handoff_sha256"], row[8] if handoffs else None)
                    self.assertEqual(entry["preflight_sha256"], self.pins[run][2])
                    self.assertEqual(entry["account_receipt_sha256"], self.accounts[run])
                    self.assertIs(entry["exit_recorded"], bool(handoffs) or run != CHANGE)
                    self.assertEqual(entry["coverage_status"], "partial")
                    self.assertIs(entry["sender_verified"], False)

    def test_dispatched_exports_reproduce_only_the_dispatch_pin(self):
        self.prepare(dispatched=_RUNS, handoffs=_RUNS)
        result = self.review(*self.sources, *reversed(self.exports.values()), success=True)
        self.assertEqual(result["schema_version"], 7)
        self.assertIs(result["execution_allowed"], False)
        for run, pin in self.dispatch_pins.items():
            entry = result["guest_exports"][run]
            self.assertEqual(entry["dispatch_sha256"], pin)
            self.assertIs(entry["sender_verified"], False)
            for key in ("dispatch", "pid", "created_filetime"):
                self.assertNotIn(key, entry)

    def test_dispatched_exports_require_matching_sysmon_start_and_canonical_pin(self):
        for fault in ({"pid": 43}, {"created_filetime": str(_CREATED + 10_000)}, "pin"):
            with self.subTest(fault=fault):
                self.prepare(dispatched=_RUNS, handoffs=_RUNS, fault=fault)
                self.review(*self.sources, *self.exports.values())

    def test_mixed_dispatch_and_legacy_receipts_fail_review(self):
        self.prepare(dispatched=(CHANGE,), handoffs=_RUNS)
        self.review(*self.sources, *self.exports.values())

    def test_exports_require_complete_distinct_assignments_and_matching_preflights(self):
        self.prepare()
        first, second, changed = self.exports.values()
        self.review(*self.sources, first, second)
        self.review(*self.sources, first, second, changed, first)
        self.review(*self.sources, first[:2] + second[2:], second[:2] + first[2:], changed)
        self.review(*self.sources, first, second, self.captures[CHANGE])
        self.review(*self.sources, first, second, changed, *self.captures.values())
        self.review(*self.sources[:-1], *self.exports.values())
        self.review(*self.rows.values(), *self.pins.values(), *self.exports.values())
        self.review(*self.strict, *self.exports.values())

    def test_mixed_handoff_versions_are_not_one_study_policy(self):
        self.prepare(handoffs=(CHANGE,))
        self.review(*self.sources, *self.exports.values())

    def test_valid_session_does_not_replace_independent_receipt_and_handoff_pins(self):
        self.prepare(handoffs=(FIRST, SECOND, CHANGE))
        first, second, changed = self.exports.values()
        for index in (3, 4, 5, 8):
            with self.subTest(pin=index):
                wrong = changed.copy()
                wrong[index] = "ab" * 32
                self.review(*self.sources, first, second, wrong)

    def test_external_archive_copy_tampered_frame_or_extra_artifact_fails_review(self):
        self.prepare()
        args = [*self.sources, *self.exports.values()]
        row = self.rows[FIRST]
        original = row[4]
        row[4] = str(self.root / f"private-{FIRST}.evtx")
        self.assertEqual(Path(row[4]).read_bytes(), Path(original).read_bytes())
        self.review(*args)
        row[4] = original
        folder = Path(original).parent
        frame = folder / "trial.bin"
        raw = frame.read_bytes()
        frame.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        self.review(*args)
        frame.write_bytes(raw)
        (folder / "extra").write_bytes(b"unexpected")
        self.review(*args)

    def test_repinned_guest_rendering_must_agree_with_the_actual_trial_archive(self):
        self.prepare(inconsistent=True)
        self.review(*self.sources, *self.exports.values())

    def test_identical_frame_replacement_during_another_trial_invalidates_review(self):
        self.prepare()
        first = Path(self.exports[FIRST][2]) / "before.bin"
        changed = Path(self.exports[CHANGE][2]) / "before.evtx"
        original = first.stat()

        def replace_frame(path, **kwargs):
            if path == changed:
                substitute = first.with_suffix(".tmp")
                substitute.write_bytes(first.read_bytes())
                substitute.replace(first)
            return self.render_xml(path, **kwargs)

        self.render.side_effect = replace_frame
        self.review(*self.sources, *self.exports.values())
        self.assertNotEqual(original.st_ino, first.stat().st_ino)
