# SPDX-License-Identifier: GPL-3.0-or-later
"""Check a private invocation against the selected Sysmon process start."""

from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import windows_sysmon
from chameleon.__main__ import main
from chameleon.evidence import EvidenceBundle, EvidenceError
from chameleon.windows_bundle import check_retained_invocation, check_sysmon_invocation
from test_windows_application import pe_image
from test_windows_bundle import context_for, digest
from test_windows_sysmon import GUID, sysmon_context, sysmon_event, sysmon_trace
from test_windows_trace import RUN, line, record


IMAGE = r"C:\private-image\Démo & Test.exe"
COMMAND = f'"{IMAGE}" --private-argument "a & b"'
DIRECTORY = "D:\\private-directory\\"


class WindowsInvocationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-invocation-"))).resolve()
        exe = self.root / "private-app.exe"
        exe.write_bytes(pe_image())
        self.pin = digest(pe_image())
        self.application = ("--windows-application", str(exe), self.pin)
        self.path = self.root / "private-launch.json"
        self.launch = {
            "schema_version": 1, "application_sha256": self.pin, "image": IMAGE,
            "command_line": COMMAND, "current_directory": DIRECTORY,
        }
        self.check = self.write_launch(line(self.launch, b"\r\n"))
        self.verify = ("verify", str(self.root), RUN)
        self.prepare(sysmon_trace(self.start()))

    def write_launch(self, raw):
        self.path.write_bytes(raw)
        return ("--windows-invocation", str(self.path), digest(raw))

    def start(self, sequence=17, **changes):
        fields = dict(Hashes="SHA256=" + self.pin, Image=IMAGE, CommandLine=COMMAND, CurrentDirectory=DIRECTORY)
        return sysmon_event(1, sequence, **(fields | changes))

    def prepare(self, trace, *, version=2):
        context = (sysmon_context if version == 2 else context_for)(trace)
        raw = line(context | {"application_sha256": self.pin})
        source, log = self.root / "private-context", self.root / "private-trace"
        source.write_bytes(raw)
        log.write_bytes(trace)
        inputs = (str(source), str(log), "--context-sha256", digest(raw))
        self.preview = ("preview-windows-import", *inputs)
        self.seal = ("import-windows-trace", str(self.root), *inputs)

    def invoke(self, *args, expected=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(["evidence", *args])
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, expected, err.getvalue())
        self.assertEqual((out if expected else err).getvalue(), "")
        if expected or "--sequence" not in args:
            self.assertNotIn("private-", (out.getvalue() + err.getvalue()).lower())
        if expected == 2:
            self.assertTrue(err.getvalue())
            return
        result = json.loads((err if expected else out).getvalue())
        self.assertIs(result["ok"], expected == 0)
        if "--sequence" not in args:
            self.assertNotIn("raw_base64", result)
        if expected:
            self.assertEqual(set(result), {"ok", "error"})
        return result

    def reject(self, *options):
        for operation in (self.preview, self.seal):
            self.invoke(*operation, *self.application, *options, expected=1)
            self.assertFalse((self.root / RUN).exists())

    def test_preview_import_and_verification_reference_the_same_retained_start(self):
        options = (*self.application, *self.check)
        preview = self.invoke(*self.preview, *options)
        ordinary = self.invoke(*self.preview, *self.application)
        self.assertNotIn("invocation_check", ordinary)
        self.assertFalse((self.root / RUN).exists())
        receipt = self.invoke(*self.seal, *options)
        pinned = (*self.verify, "--manifest-sha256", receipt["manifest_sha256"])
        verified = self.invoke(*pinned, *options)
        bundle = EvidenceBundle.open(self.root, RUN)
        start, = bundle.verify()
        self.assertEqual(bundle.inspect(start.raw_ref), self.start())
        self.assertEqual({a.artifact_id for a in bundle.manifest.artifacts}, {"windows-context", "windows-trace"})
        expected = {
            "invocation_sha256": self.check[-1], "start_event_id": "windows-17", "raw_ref": start.raw_ref.to_dict(),
        }
        self.assertEqual(preview, ordinary | {"invocation_check": expected})
        for result in (receipt, verified):
            self.assertEqual(result["invocation_check"], expected)
            self.assertEqual(result["evidence_status"], "partial")
        self.assertEqual((receipt["outcome"], receipt["cleanup"]), ("unverified", "unverified"))
        self.invoke(*self.verify, *options, expected=1)
        self.invoke(*self.verify, "--manifest-sha256", "0" * 64, *options, expected=1)
        self.invoke(*pinned, *self.check, expected=1)
        changed = self.write_launch(line(self.launch | {"command_line": COMMAND + " --private-extra"}))
        self.invoke(*pinned, *options, expected=1)
        self.invoke(*pinned, *self.application, *changed, expected=1)
        self.assertNotIn("invocation_check", self.invoke(*pinned, *self.application))

    def test_check_can_be_added_to_an_existing_bundle(self):
        receipt = self.invoke(*self.seal, *self.application)
        self.assertNotIn("invocation_check", receipt)
        result = self.invoke(*self.verify, "--manifest-sha256", receipt["manifest_sha256"],
                             *self.application, *self.check)
        self.assertEqual(result["invocation_check"]["invocation_sha256"], self.check[-1])

    def test_matching_invocation_still_rejects_an_invalid_later_event(self):
        tail = sysmon_event(3, 18, Image=IMAGE, DestinationPort="private-invalid-port")
        self.prepare(sysmon_trace(self.start(), tail))
        self.reject(*self.check)

    def test_standalone_and_retained_checks_preserve_the_same_receipt(self):
        trace = sysmon_trace(self.start(), sysmon_event(5, 21, Image=IMAGE))
        self.prepare(trace)
        context = Path(self.preview[1]).read_bytes()
        expected = check_sysmon_invocation(context, trace, digest(context), self.path, self.check[-1])
        receipt = self.invoke(*self.seal, *self.application, *self.check)
        self.assertEqual(receipt["invocation_check"], expected)
        bundle = EvidenceBundle.open(self.root, RUN)
        self.assertEqual(check_retained_invocation(bundle, self.path, self.check[-1]), expected)
        start, end = bundle.verify()
        with self.assertRaises(EvidenceError):
            check_retained_invocation(bundle, self.path, self.check[-1], verified_start=end)
        # Reusing a verified start must still check the bytes outside its range.
        raw = self.root / RUN / "artifact-windows-trace.raw"
        raw.write_bytes(trace.replace(b"<EventID>5<", b"<EventID>3<"))
        with self.assertRaisesRegex(EvidenceError, "integrity"):
            check_retained_invocation(bundle, self.path, self.check[-1], verified_start=start)

    def test_invocation_adds_no_full_trace_parses(self):
        trace = sysmon_trace(self.start(), sysmon_event(3, 18, Image=IMAGE), sysmon_event(5, 19, Image=IMAGE))
        self.prepare(trace)

        def measure(root, *check):
            root.mkdir(mode=0o700)
            counts = {}

            def run(*operation):
                with patch.object(windows_sysmon, "_walk_xml", wraps=windows_sysmon._walk_xml) as walk:
                    result = self.invoke(*operation, *self.application, *check)
                self.assertEqual("invocation_check" in result, bool(check))
                counts[operation[0]] = sum(call.args[0] == trace for call in walk.call_args_list)
                return result

            run(*self.preview)
            receipt = run("import-windows-trace", str(root), *self.preview[1:])
            run("verify", str(root), RUN, "--manifest-sha256", receipt["manifest_sha256"])
            return counts

        ordinary = measure(self.root / "ordinary")
        checked = measure(self.root / "checked", *self.check)
        for action in ordinary:
            with self.subTest(action=action):
                self.assertGreater(ordinary[action], 0)
                self.assertEqual(checked[action], ordinary[action])

    def test_only_the_selected_guid_can_supply_the_invocation(self):
        other = GUID.replace("0123", "2345")
        excluded = self.start(3, ProcessGuid=other)
        self.prepare(sysmon_trace(excluded, self.start(CommandLine=COMMAND + " --private-extra")))
        self.reject("--select-process", *self.check)
        self.prepare(sysmon_trace(self.start(3, ProcessGuid=other, CommandLine="-"), self.start(),
                                  sysmon_event(5, 23, Image=IMAGE)))
        options = ("--select-process", *self.application, *self.check)
        preview = self.invoke(*self.preview, *options, "--sequence", "17")
        self.assertEqual(b64decode(preview["raw_base64"], validate=True), self.start())
        receipt = self.invoke(*self.seal, *options)
        self.assertEqual(receipt["invocation_check"], preview["invocation_check"])
        ref = receipt["invocation_check"]["raw_ref"]
        self.assertEqual(ref, preview["event"]["raw_ref"])
        self.assertNotEqual(ref["offset"], preview["source_ref"]["offset"])
        verified = self.invoke(*self.verify, "--manifest-sha256", receipt["manifest_sha256"],
                               *self.application, *self.check)
        self.assertEqual(verified["invocation_check"], receipt["invocation_check"])

    def test_invocation_is_literal_including_case_quoting_and_whitespace(self):
        for changes in ({"image": IMAGE.lower()}, {"current_directory": DIRECTORY.rstrip("\\")},
                        {"command_line": COMMAND.replace('"', "")}, {"command_line": COMMAND + " "},
                        {"command_line": COMMAND.replace(" --", "  --")}, {"application_sha256": "b" * 64}):
            with self.subTest(changes=changes):
                self.reject(*self.write_launch(line(self.launch | changes)))

    def test_saved_archive_checks_the_retained_start_and_independent_rendering(self):
        archive = b"synthetic archive"
        context = line(sysmon_context(archive, application_sha256=self.pin, source_format="sysmon-evtx"))
        source, log = self.root / "private-context", self.root / "private-archive.evtx"
        source.write_bytes(context)
        log.write_bytes(archive)
        inputs = (str(source), str(log), "--context-sha256", digest(context), "--saved-evtx")
        options = (*self.application, *self.check)
        rendered = sysmon_trace(self.start())
        with patch("chameleon.windows_evtx.render_archive", return_value=rendered) as render:
            preview = self.invoke("preview-windows-import", *inputs, *options)
            receipt = self.invoke("import-windows-trace", str(self.root), *inputs, *options)
            self.assertEqual(preview["invocation_check"], receipt["invocation_check"])
            pinned = (*self.verify, "--manifest-sha256", receipt["manifest_sha256"], *options)
            verify = (*pinned, "--windows-evtx", str(source), digest(context), str(log), digest(rendered))
            self.assertEqual(self.invoke(*verify)["invocation_check"], receipt["invocation_check"])
            render.return_value = sysmon_trace(self.start(CurrentDirectory=DIRECTORY.lower()))
            self.invoke(*verify, expected=1)
            render.reset_mock()
            self.assertEqual(self.invoke(*pinned)["invocation_check"], receipt["invocation_check"])
            render.assert_not_called()

    def test_modified_retained_start_is_never_accepted_with_a_new_launch_record(self):
        receipt = self.invoke(*self.seal, *self.application, *self.check)
        altered = COMMAND + " --private-extra"
        changed = self.write_launch(line(self.launch | {"command_line": altered}))
        trace = self.root / RUN / "artifact-windows-trace.raw"
        trace.write_bytes(sysmon_trace(self.start(CommandLine=altered)))
        self.invoke(*self.verify, "--manifest-sha256", receipt["manifest_sha256"],
                    *self.application, *changed, expected=1)

    def test_missing_or_placeholder_start_fields_do_not_match(self):
        for name in ("Image", "CommandLine", "CurrentDirectory"):
            for value in (None, "", "  ", "-"):
                with self.subTest(name=name, value=value):
                    self.prepare(sysmon_trace(self.start(**{name: value})))
                    self.reject(*self.check)

    def test_invalid_launch_record_cannot_be_sealed_even_with_a_matching_digest(self):
        for name in self.launch:
            with self.subTest(missing=name):
                self.reject(*self.write_launch(line({k: v for k, v in self.launch.items() if k != name})))
        for changes in ({"schema_version": True}, {"schema_version": 2}, {"private-extra": "private-data"},
                        {"command_line": None}, {"current_directory": []}):
            with self.subTest(changes=changes):
                self.reject(*self.write_launch(line(self.launch | changes)))
        duplicate = b'{"schema_version":1,' + line(self.launch)[1:]
        self.reject(*self.write_launch(duplicate))
        for key, field in (("image", "Image"), ("command_line", "CommandLine"),
                           ("current_directory", "CurrentDirectory")):
            for value in (" ", "-"):
                with self.subTest(key=key, value=value):
                    self.prepare(sysmon_trace(self.start(**{field: value})))
                    self.reject(*self.write_launch(line(self.launch | {key: value})))

    def test_private_record_and_application_are_both_required_and_pinned(self):
        for operation in (self.preview, self.seal):
            self.invoke(*operation, *self.check, expected=1)
            self.invoke(*operation, *self.application[:-1], "0" * 64, *self.check, expected=1)
            self.assertFalse((self.root / RUN).exists())
        for pin in ("private-pin", "0" * 64, self.check[-1].upper()):
            self.reject(*self.check[:-1], pin)
        self.invoke(*self.preview, *self.application, *self.check)
        self.path.write_bytes(line(self.launch))
        self.reject(*self.check)
        self.reject("--windows-invocation", str(self.root / "private-missing"), self.check[-1])

    def test_json_lines_version_one_cannot_supply_a_sysmon_invocation(self):
        self.prepare(line(record()), version=1)
        self.reject(*self.check)
        receipt = self.invoke(*self.seal)
        self.invoke(*self.verify, "--manifest-sha256", receipt["manifest_sha256"],
                    *self.application, *self.check, expected=1)

    def test_duplicate_or_incomplete_options_are_private_syntax_errors(self):
        self.invoke(*self.check, expected=2)
        for operation in (self.preview, self.seal, self.verify):
            self.invoke(*operation, *self.application, *self.check, *self.check, expected=2)
            self.invoke(*operation, *self.application, *self.check[:-1], expected=2)
        self.assertFalse((self.root / RUN).exists())
