# SPDX-License-Identifier: GPL-3.0-or-later
"""Portable checks of staged collector bytes against a separately pinned study."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence_manifest import canonical_json
from test_windows_application import pe_image
from test_windows_bundle import digest
from test_windows_observation_review import IMAGE
from test_windows_observation_study import study_inputs, study_receipt


PROFILE = Path(__file__).resolve().parents[1] / "fixtures/windows_observation_sysmon.xml"
COLLECTOR = pe_image(3) + b"private-collector"


class WindowsStudyCollectorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-study-"))).resolve()
        (self.app, self.app_pin), launches, _ = study_inputs(self.root, controls=(), candidates=())
        self.control, self.changed = (launches[k][0].read_bytes() for k in ("control", "changed"))
        self.xml = PROFILE.read_bytes().replace(b"\r\n", b"\n")

    def write(self, name, raw):
        path = self.root / ("private-" + name)
        path.write_bytes(raw)
        return str(path)

    def prepare(self, *, collector=COLLECTOR, config=None, control=None, changed=None):
        config = self.xml if config is None else config
        control = self.control if control is None else control
        changed = self.changed if changed is None else changed
        self.pins = dict(collector_sha256=digest(collector), collector_config_sha256=digest(config))
        inputs = study_receipt()["plan"]["inputs"]
        inputs.update(self.pins, control_invocation_sha256=digest(control), changed_invocation_sha256=digest(changed))
        receipt = study_receipt(inputs=inputs)
        self.pins["plan_sha256"] = receipt["plan_sha256"]
        return [
            "--study-plan", self.write("plan.json", canonical_json(receipt)), receipt["plan_sha256"],
            "--collector", self.write("collector.exe", collector),
            "--collector-config", self.write("config.xml", config),
            "--control-invocation", self.write("control.json", control), digest(control),
            "--changed-invocation", self.write("changed.json", changed), digest(changed),
        ]

    def invoke(self, action, args, expected=0):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(["windows", action, *map(str, args)])
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, expected, err.getvalue())
        self.assertEqual((out if expected else err).getvalue(), "")
        raw = (err if expected else out).getvalue()
        for private in ("private-", "chameleonfixture", "windows_observation.exe", "<image", "command_line"):
            self.assertNotIn(private, raw.casefold())
        if expected == 2:
            self.assertTrue(raw)
            return
        result = json.loads(raw)
        self.assertIs(result["ok"], not expected)
        if not expected:
            self.assertEqual(result["action"], action)
            for name in ("guest_started", "live_verified", "execution_allowed"):
                self.assertIs(result[name], False)
        return result

    def check(self, args, expected=0):
        before = {p: p.read_bytes() for p in self.root.iterdir()}
        result = self.invoke("verify-study-collector", args, expected)
        self.assertEqual({p: p.read_bytes() for p in self.root.iterdir()}, before)
        if not expected:
            for name, pin in self.pins.items():
                self.assertEqual(result[name], pin)

    def test_prepare_exact_observation_inputs_for_a_pinned_collector(self):
        for drive, flags in (("C", ()), ("D", ("--drive-letter", "D")),
                             ("Z", ("--drive-letter", "Z", "--unquoted-image"))):
            with self.subTest(drive=drive):
                folder = self.root / ("private-" + drive)
                folder.mkdir(mode=0o700)
                args = [folder, "--windows-application", self.app, self.app_pin, *flags]
                result = self.invoke("prepare-observation-inputs", args)
                self.assertEqual(result["application_sha256"], self.app_pin)
                image = drive + IMAGE[1:]
                command = image if "--unquoted-image" in flags else f'"{image}"'
                expected = {"sysmon.xml": self.xml.replace(b"C:", (drive + ":").encode())}
                for condition in ("control", "changed"):
                    expected[condition + ".json"] = canonical_json({
                        "schema_version": 1, "application_sha256": self.app_pin, "image": image,
                        "current_directory": image.rsplit("\\", 1)[0] + "\\",
                        "command_line": f"{command} --{condition}",
                    }) + b"\n"
                self.assertEqual({p.name: p.read_bytes() for p in folder.iterdir()}, expected)
                inputs = study_receipt()["plan"]["inputs"]
                inputs["collector_sha256"] = digest(COLLECTOR)
                for field, name in (("collector_config", "sysmon.xml"), ("control_invocation", "control.json"),
                                    ("changed_invocation", "changed.json")):
                    key = field + "_sha256"
                    self.assertEqual(result[key], digest(expected[name]))
                    inputs[key] = result[key]
                receipt = study_receipt(inputs=inputs, require_collector_profile=True)
                verified = self.invoke("verify-study-collector", [
                    "--study-plan", self.write("plan.json", canonical_json(receipt)), receipt["plan_sha256"],
                    "--collector", self.write("collector.exe", COLLECTOR), "--collector-config", folder / "sysmon.xml",
                    "--control-invocation", folder / "control.json", result["control_invocation_sha256"],
                    "--changed-invocation", folder / "changed.json", result["changed_invocation_sha256"],
                ])
                self.assertEqual(verified["plan_sha256"], receipt["plan_sha256"])
                self.assertEqual(verified["collector_config_sha256"], result["collector_config_sha256"])

    def test_prepare_observation_inputs_refuses_invalid_inputs_and_nonempty_directories(self):
        folder = self.root / "private-output"
        folder.mkdir(mode=0o700)
        action = "prepare-observation-inputs"
        args = [folder, "--windows-application", self.app, self.app_pin]
        for drive in ("", "c", "C:", "DD", "1", "É", "../private-invalid"):
            with self.subTest(drive=drive):
                self.invoke(action, [*args, "--drive-letter", drive], 1)
                self.assertEqual(list(folder.iterdir()), [])
        for binary, pin in ((pe_image(2), digest(pe_image(2))), (pe_image(3), "0" * 64)):
            self.invoke(action, [*args[:2], self.write("other.exe", binary), pin], 1)
        for option in (["--drive-letter", "D"], ["--unquoted-image"]):
            self.invoke(action, args + option * 2, 2)
        self.assertEqual(list(folder.iterdir()), [])
        for name in ("private-unrelated", "sysmon.xml", "changed.json", "control.json"):
            with self.subTest(name=name):
                target = self.root / ("private-existing-" + name)
                target.mkdir(mode=0o700)
                (target / name).write_bytes(b"private-existing")
                self.invoke(action, [target, *args[1:]], 1)
                self.assertEqual({p.name: p.read_bytes() for p in target.iterdir()}, {name: b"private-existing"})

    def test_interrupted_preparation_preserves_first_record_and_refuses_reuse(self):
        from chameleon.windows_study_collector import _publish_input

        folder = self.root / "private-partial"
        folder.mkdir(mode=0o700)
        args = [folder, "--windows-application", self.app, self.app_pin]
        action = "prepare-observation-inputs"

        def interrupted(path, data, parent):
            if path.name == "changed.json":
                raise OSError("private-interrupted")
            _publish_input(path, data, parent)

        with patch("chameleon.windows_study_collector._publish_input", interrupted):
            self.invoke(action, args, 1)
        partial = {p.name: p.read_bytes() for p in folder.iterdir()}
        self.assertEqual(set(partial), {"control.json"})
        self.assertEqual(json.loads(partial["control.json"])["application_sha256"], self.app_pin)
        self.invoke(action, args, 1)
        self.assertEqual({p.name: p.read_bytes() for p in folder.iterdir()}, partial)

    def test_approved_filter_and_launch_drive_with_exact_line_endings(self):
        self.assertEqual(self.xml.count(b'<Image condition="is">' + IMAGE.encode() + b"</Image>"), 6)
        self.check(self.prepare())
        crlf = self.xml.replace(b"\n", b"\r\n").replace(b"C:", b"D:")
        self.check(self.prepare(config=crlf, control=self.control.replace(b"C:", b"D:"),
                                changed=self.changed.replace(b"C:", b"D:")))

    def test_independent_plan_launch_and_file_pins(self):
        args = self.prepare()
        for option in ("--study-plan", "--control-invocation", "--changed-invocation"):
            invalid = args.copy()
            invalid[args.index(option) + 2] = "0" * 64
            self.check(invalid, 1)
        for option, replacement in (("--collector", COLLECTOR + b"x"),
                                    ("--collector-config", self.xml.replace(b"\n", b"\r\n"))):
            args = self.prepare()
            Path(args[args.index(option) + 1]).write_bytes(replacement)
            self.check(args, 1)
        args = self.prepare()
        args[-2:] = [self.write("different.json", self.changed + b" "), digest(self.changed + b" ")]
        self.check(args, 1)

    def test_repinned_unapproved_or_malformed_filters(self):
        for old, new in (
            (b"SHA256", b"SHA1"), (b"<DnsLookup>false", b"<DnsLookup>true"),
            (b"FileDeleteDetected", b"FileDelete"), (b"NetworkConnect", b"ImageLoad"),
            (b'condition="is"', b'condition="contains"'), (b"C:", b"D:"), (b"\n", b"\r\n"),
            (b"</Sysmon>", b""), (b"</Sysmon>", b"<private-extra/></Sysmon>"),
        ):
            with self.subTest(old=old):
                config = self.xml.replace(old, new, 1 if old in (b"\n", b'condition="is"') else -1)
                self.assertNotEqual(config, self.xml)
                self.check(self.prepare(config=config), 1)

    def test_repinned_fixture_gui_or_drifted_launch(self):
        for image in (pe_image(3), pe_image(2), b"private-invalid"):
            self.check(self.prepare(collector=image), 1)
        self.check(self.prepare(control=self.changed, changed=self.control), 1)
        self.check(self.prepare(changed=self.changed.replace(b"C:", b"D:")), 1)
        self.check(self.prepare(changed=self.changed.replace(b'\\"', b"")), 1)

    def test_duplicate_options(self):
        args = self.prepare()
        for option in ("--study-plan", "--collector", "--collector-config",
                       "--control-invocation", "--changed-invocation"):
            index = args.index(option)
            self.check(args + args[index:index + (2 if option.startswith("--collector") else 3)], 2)
