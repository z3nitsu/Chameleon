# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind synthetic Sysmon preview and import to an independently pinned Windows study."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import WINDOWS_CONTEXT, WINDOWS_TRACE, canonical_json
from test_windows_application import pe_image
from test_windows_bundle import context_for, digest
from test_windows_collector_profile import configuration
from test_windows_observation import FOLDER
from test_windows_observation_review import IMAGE, event
from test_windows_observation_study import CHANGE, FIRST, study_receipt
from test_windows_source_link import collector_event
from test_windows_sysmon import GUID, sysmon_context, sysmon_trace
from test_windows_trace import line, record


class WindowsStudyImportTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(TemporaryDirectory(prefix="private-study-"))).resolve()
        self.root = self.base / "evidence"
        self.root.mkdir(mode=0o700)
        self.use_plan(study_receipt())

    def use_plan(self, receipt):
        self.plan = receipt["plan"]
        self.pin = receipt["plan_sha256"]
        self.study = ["--study-plan", self.write("plan", canonical_json(receipt) + b"\n"), self.pin]

    def write(self, name, raw):
        path = self.base / ("private-" + name)
        path.write_bytes(raw)
        return str(path)

    def prepare(self, run=FIRST, condition="control", *, computer="LAB.example", image=None, ending=b"\n", **edits):
        image = pe_image(3) if image is None else image
        pin = digest(image)
        command, folder = f'"{IMAGE}" --{condition}', FOLDER + "\\"
        invocation = line(dict(schema_version=1, application_sha256=pin, image=IMAGE,
                               command_line=command, current_directory=folder), ending)
        self.app = ["--windows-application", self.write("app.exe", image), pin]
        self.launch = ["--windows-invocation", self.write("launch", invocation), digest(invocation)]
        guid = GUID.replace("0123", run[:4])
        start = event(1, 1, Hashes="SHA256=" + pin, ProcessGuid=guid, CommandLine=command, CurrentDirectory=folder)
        self.trace = sysmon_trace(start).replace(b"LAB.example", computer.encode())
        data = sysmon_context(self.trace, experiment_id=run, application_sha256=pin, computer=computer,
                              root_process_guid=guid, lab=self.plan["lab"], world=self.plan["world"])
        self.set_source(data | edits, self.trace)
        self.options = self.study + self.app + self.launch

    def set_source(self, data, trace, *flags):
        self.context = line(data | {"trace_sha256": digest(trace)}, b"\r\n")
        self.source = [self.write("context", self.context), self.write("trace", trace),
                       "--context-sha256", digest(self.context), *flags]

    def invoke(self, seal, options, expected=0):
        command = ["import-windows-trace", str(self.root)] if seal else ["preview-windows-import"]
        before = {p: p.stat().st_mtime_ns for p in self.base.rglob("*")}
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(["evidence", *command, *self.source, *options])
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, expected, err.getvalue())
        self.assertEqual((out if expected else err).getvalue(), "")
        raw = (err if expected else out).getvalue()
        for private in ("private-", "lab.example", "chameleonfixture", "windows_observation.exe", GUID[6:]):
            self.assertNotIn(private.casefold(), raw.casefold())
        if expected or not seal:
            self.assertEqual({p: p.stat().st_mtime_ns for p in self.base.rglob("*")}, before)
        if expected == 2:
            self.assertTrue(raw)
            return
        result = json.loads(raw)
        self.assertIs(result["ok"], not expected)
        self.assertNotIn("raw_base64", result)
        return result

    def reject(self, options=None, expected=1):
        for seal in (False, True):
            self.invoke(seal, self.options if options is None else options, expected)
            self.assertEqual(list(self.root.iterdir()), [])

    def test_conditions_keep_partial_coverage_and_original_artifacts(self):
        for run, condition in ((FIRST, "control"), (CHANGE, "changed")):
            with self.subTest(condition=condition):
                self.prepare(run, condition)
                preview = self.invoke(False, self.options)
                receipt = self.invoke(True, self.options)
                for result in (preview, receipt):
                    self.assertEqual(result["study_check"], {"plan_sha256": self.pin, "condition": condition})
                    self.assertEqual(result["experiment_id"], run)
                self.assertEqual(preview["coverage"]["process-start"]["status"], "partial")
                self.assertEqual(receipt["evidence_status"], "partial")
                bundle = EvidenceBundle.open(self.root, run)
                bundle.verify()
                for name, original in ((WINDOWS_CONTEXT, self.context), (WINDOWS_TRACE, self.trace)):
                    with bundle.open_artifact(name) as stream:
                        self.assertEqual(stream.read(), original)

    def test_missing_mismatched_and_duplicate_inputs_never_allocate_a_run(self):
        self.prepare()
        self.reject(self.study + self.launch)
        self.reject(self.study + self.app)
        self.reject(self.study + self.app + self.launch + self.study, expected=2)
        self.reject(self.study[:2] + self.app + self.launch, expected=2)
        self.reject(["--study-plan", str(self.base / "private-absent"), self.pin] + self.app + self.launch)
        for index in (2, 5, 8):
            self.reject(self.options[:index] + ["0" * 64] + self.options[index + 1:])

    def test_valid_but_unplanned_sources_and_launches_are_rejected(self):
        world = self.plan["world"] | {"experiment": {"restore_snapshot": True, "timeout_seconds": 59}}
        for changes in (
            {"run": "44" * 16}, {"run": CHANGE}, {"condition": "changed"}, {"computer": "private-host"},
            {"lab": self.plan["lab"] | {"snapshot_name": "private-other"}}, {"world": world},
            {"ending": b"\r\n"}, {"image": pe_image(3)[:-1] + b"x"},
        ):
            with self.subTest(fields=tuple(changes)):
                self.prepare(**changes)
                self.assertNotIn("study_check", self.invoke(False, self.app + self.launch))
                self.reject()

    def test_plan_cannot_upgrade_a_json_lines_context_to_sysmon(self):
        self.prepare()
        trace = line(record() | {"experiment_id": FIRST})
        data = context_for(trace) | {"experiment_id": FIRST, "application_sha256": self.app[-1],
                                     "lab": self.plan["lab"], "world": self.plan["world"]}
        self.set_source(data, trace)
        self.assertEqual(self.invoke(False, [])["collector_version"], "1")
        self.reject()

    def test_profile_plan_refuses_weaker_sources_before_render_or_publication(self):
        self.use_plan(study_receipt(require_collector_profile=True))
        with patch("chameleon.windows_evtx.render_archive") as render:
            self.prepare()
            self.reject()
            self.source.append("--select-process")
            self.reject()
            data = json.loads(self.context) | {"source_format": "sysmon-evtx"}
            self.set_source(data, b"archive", "--saved-evtx")
            self.reject()
            self.set_source(data | {"collector_window": "sysmon-v1"}, b"archive", "--saved-evtx")
            self.reject()
            render.assert_not_called()

    def test_initial_configuration_requires_explicit_enrollment_in_both_plan_and_archive(self):
        with patch("chameleon.windows_evtx.render_archive") as render:
            def source(receipt, policy):
                self.use_plan(receipt)
                self.prepare()
                pin = self.plan["inputs"]["collector_config_sha256"]
                data = json.loads(self.context) | dict(source_format="sysmon-evtx", collector_config_sha256=pin,
                                                       collector_window=policy)
                self.set_source(data, b"archive", "--saved-evtx")
                return pin

            current = study_receipt(require_collector_profile=True, accept_initial_pair=True)
            for receipt, policy in ((study_receipt(), "sysmon-v3"),
                                    (study_receipt(require_collector_profile=True), "sysmon-v3"),
                                    (current, "sysmon-v2")):
                source(receipt, policy)
                self.reject()
            render.assert_not_called()
            pin = source(current, "sysmon-v3")
            start = self.trace.replace(b"<EventRecordID>1<", b"<EventRecordID>3<")
            prefix = configuration(1, "SHA256=" + pin) + collector_event(4, 2)
            render.return_value = start.replace(b"<Events>", b"<Events>" + prefix)
            preview = self.invoke(False, self.options)
            receipt = self.invoke(True, self.options)
            self.assertEqual(preview["selection"], receipt["selection"])
            self.assertEqual(receipt["selection"]["collector_window"]["policy"], "sysmon-v3")
            self.assertEqual(receipt["evidence_status"], "partial")

    def check_prelaunch_import(self, policy, initial):
        self.use_plan(study_receipt(require_collector_profile=True, require_prelaunch=True,
                                    accept_initial_pair=initial))
        self.assertEqual(self.plan["schema_version"], 4)
        self.prepare()
        pin = self.plan["inputs"]["collector_config_sha256"]
        data = json.loads(self.context) | dict(source_format="sysmon-evtx", collector_window=policy,
                                               collector_config_sha256=pin)
        if initial:
            prefix = configuration(1, "SHA256=" + pin) + collector_event(4, 2)
        else:
            prefix = collector_event(4, 1) + configuration(2, "SHA256=" + pin)
        prelaunch = {"source_records": 2, "rendered_xml_sha256": digest(b"<Events>" + prefix + b"</Events>")}
        start = self.trace.replace(b"<EventRecordID>1<", b"<EventRecordID>3<").replace(b"\r\n", b"")
        rendered = start.replace(b"<Events>", b"<Events>" + prefix)
        with patch("chameleon.windows_evtx.render_archive", return_value=rendered) as render:
            self.set_source(data, b"archive", "--saved-evtx")
            self.reject()
            render.assert_not_called()

            wrong = prelaunch | {"rendered_xml_sha256": digest(rendered)}
            self.set_source(data | {"prelaunch": wrong}, b"archive", "--saved-evtx")
            self.reject()
            self.assertEqual(render.call_count, 2)

            self.set_source(data | {"prelaunch": prelaunch}, b"archive", "--saved-evtx")
            preview = self.invoke(False, self.options)
            receipt = self.invoke(True, self.options)
        self.assertEqual(preview["selection"], receipt["selection"])
        self.assertEqual(receipt["study_check"], {"condition": "control", "plan_sha256": self.pin})
        window = receipt["selection"]["collector_window"]
        self.assertEqual(window["policy"], policy)
        self.assertEqual(window["prelaunch"], prelaunch)
        self.assertEqual(receipt["evidence_status"], "partial")

    def test_prelaunch_plan_requires_prefix_for_service_then_configuration(self):
        self.check_prelaunch_import("sysmon-v2", initial=False)

    def test_prelaunch_plan_requires_prefix_for_initial_configuration_pair(self):
        self.check_prelaunch_import("sysmon-v3", initial=True)

    def test_archive_configuration_is_bound_to_the_plan_before_rendering(self):
        self.use_plan(study_receipt(require_collector_profile=True))
        self.prepare()
        data = json.loads(self.context) | dict(source_format="sysmon-evtx", collector_window="sysmon-v2")
        pin = self.plan["inputs"]["collector_config_sha256"]
        self.set_source(data | {"collector_config_sha256": "ab" * 32}, b"archive", "--saved-evtx")
        with patch("chameleon.windows_evtx.render_archive") as render:
            self.reject()
            render.assert_not_called()
            self.set_source(data | {"collector_config_sha256": pin}, b"archive", "--saved-evtx")
            start = self.trace.replace(b"<EventRecordID>1<", b"<EventRecordID>3<")
            prefix = collector_event(4, 1) + configuration(2, "SHA256=" + pin)
            render.return_value = start.replace(b"<Events>", b"<Events>" + prefix)
            preview = self.invoke(False, self.options)
            receipt = self.invoke(True, self.options)
            self.assertEqual(preview["selection"], receipt["selection"])
            self.assertEqual(receipt["selection"]["collector_window"]["collector_config_sha256"], pin)
            self.assertEqual(receipt["evidence_status"], "partial")

    def test_mixed_sources_keep_both_selection_and_plan_receipts(self):
        for archive, run in ((False, FIRST), (True, CHANGE)):
            condition = "changed" if archive else "control"
            self.prepare(run, condition)
            data = json.loads(self.context)
            mixed = self.trace.replace(b"</Events>", event(5, 2) + b"</Events>")
            if archive:
                data["source_format"] = "sysmon-evtx"
                data["collector_window"] = "sysmon-v1"
                self.set_source(data, b"synthetic archive", "--saved-evtx")
            else:
                self.set_source(data, mixed, "--select-process")
            with patch("chameleon.windows_evtx.render_archive", return_value=mixed) as render:
                preview = self.invoke(False, self.options)
                receipt = self.invoke(True, self.options)
                self.assertEqual(render.call_count, 2 if archive else 0)
            self.assertEqual(preview["selection"], receipt["selection"])
            self.assertEqual(receipt["selection"]["excluded_records"], 1)
            self.assertEqual(preview["study_check"], receipt["study_check"])
            self.assertEqual(receipt["study_check"], {"condition": condition, "plan_sha256": self.pin})
            self.assertEqual(receipt["evidence_status"], "partial")

    def test_wrong_condition_rejected_before_render_and_wrong_record_rejected_after_render(self):
        with patch("chameleon.windows_evtx.render_archive") as render:
            self.prepare(CHANGE, source_format="sysmon-evtx", collector_window="sysmon-v1")
            self.source.append("--saved-evtx")
            self.reject()
            render.assert_not_called()
            self.prepare(source_format="sysmon-evtx")
            self.source.append("--saved-evtx")
            self.reject()
            render.assert_not_called()
            self.prepare(source_format="sysmon-evtx", collector_window="sysmon-v1")
            self.source.append("--saved-evtx")
            render.return_value = self.trace.replace(b"--control", b"--changed")
            self.reject()
            self.assertEqual(render.call_count, 2)
