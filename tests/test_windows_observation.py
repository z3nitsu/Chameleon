# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare simulated guest observations, optionally using an actual unexecuted MSVC build."""

from base64 import b64decode
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.evidence_manifest import canonical_json
from chameleon.research_api import ResearchAPI
from chameleon.windows_bundle import check_sysmon_application, import_windows_trace
from chameleon.windows_observation import review_observation
from test_windows_application import pe_image
from test_windows_bundle import digest
from test_windows_sysmon import GUID, sysmon_context, sysmon_event, sysmon_trace
from test_windows_trace import line


SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "windows_observation.c"
SOURCE_SHA256 = "22da2618aea63b76aa1b26b7e1d8eecc16d550912328f21752de692c831dbfb3"
FOLDER = r"C:\ChameleonFixture"
SID = "S-1-5-21-11-22-33-1001"
CONTROL = FOLDER + r"\chameleon-control.tmp"
CHANGED = FOLDER + r"\chameleon-changed.tmp"


class WindowsObservationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()

    def test_control_and_change_with_partial_synthetic_coverage(self):
        self.assertEqual(digest(SOURCE.read_bytes()), SOURCE_SHA256)
        image = self.root / "inert.bin"
        image.write_bytes(pe_image())
        self.compare_observations(image)

    @unittest.skipUnless(sys.platform == "win32" and os.getenv("CHAMELEON_BUILD_WINDOWS_FIXTURE") == "1",
                         "requires the opted-in x64 MSVC build environment")
    def test_rebuild_and_inspect_without_running_the_fixture(self):
        compiler = shutil.which("cl.exe")
        self.assertIsNotNone(compiler)
        self.assertEqual(digest(SOURCE.read_bytes()), SOURCE_SHA256)
        images = []
        for name in ("a", "b"):
            build = self.root / name
            build.mkdir()
            shutil.copyfile(SOURCE, build / SOURCE.name)
            subprocess.run(
                [compiler, "/nologo", "/std:c17", "/W4", "/WX", "/O2", "/MT", "/utf-8", SOURCE.name,
                 "/link", "/Brepro", "/INCREMENTAL:NO", "advapi32.lib", "ws2_32.lib"],
                cwd=build, check=True, timeout=60, stdin=subprocess.DEVNULL,
            )
            images.append(build / "windows_observation.exe")
        self.assertEqual(digest(images[0].read_bytes()), digest(images[1].read_bytes()))
        self.compare_observations(images[0])

    def compare_observations(self, image):
        application_pin = digest(image.read_bytes())
        api = ResearchAPI(self.root)
        control, repeat, changed, incomplete = runs = [f"{i:032x}" for i in range(1, 5)]
        for number, run in enumerate(runs):
            guid = GUID.replace("0123", f"{number:04x}")
            identity = dict(Image=FOLDER + r"\windows_observation.exe", ProcessGuid=guid, ProcessId=str(40 + number))
            condition = "changed" if run == changed else "control"
            command = f'"{identity["Image"]}" --{condition}'
            invocation = self.root / f"{run}.json"
            invocation.write_bytes(line({
                "schema_version": 1, "application_sha256": application_pin, "image": identity["Image"],
                "command_line": command, "current_directory": FOLDER + "\\",
            }))
            records = [
                sysmon_event(1, 1, Hashes="SHA256=" + application_pin, CommandLine=command,
                             CurrentDirectory=FOLDER + "\\", **identity),
                sysmon_event(11, 3, TargetFilename=CONTROL, **identity),
                sysmon_event(26, 4, TargetFilename=CONTROL, **identity),
                sysmon_event(12, 5, TargetObject=rf"HKU\{SID}\Software\ChameleonFixtureProbe", **identity),
            ]
            if run != incomplete:
                records.append(sysmon_event(3, 7, Protocol="udp", DestinationIp="127.0.0.1", DestinationPort="43172",
                                            SourceIp="127.0.0.1", SourcePort="54321", **identity))
                if run == changed:
                    difference = sysmon_event(11, 9, TargetFilename=CHANGED, **identity)
                    records.extend([difference, sysmon_event(26, 10, TargetFilename=CHANGED, **identity)])
                records.append(sysmon_event(5, 11, **identity))
            trace = sysmon_trace(*records)
            context = line(sysmon_context(trace, experiment_id=run, application_sha256=application_pin,
                                          root_process_guid=guid, registry_views={"5": "64-bit"}))
            manifest = import_windows_trace(self.root, context, trace, context_sha256=digest(context))
            check = check_sysmon_application(manifest.run, image, application_pin)
            self.assertEqual(check["application"]["subsystem"], "console")
            self.assertEqual(manifest.evidence_status.value, "partial")
            review = review_observation(
                self.root, run, manifest_sha256=manifest.sha256, application=image, application_sha256=application_pin,
                invocation=invocation, invocation_sha256=digest(invocation.read_bytes()), condition=condition,
                user_sid_sha256=digest(SID.encode("ascii")),
            )
            self.assertEqual(review["profile_status"], "incomplete" if run == incomplete else "matching")
            if run == changed:
                changed_pin = manifest.sha256

        unchanged = api.compare([control], [repeat]).to_dict()
        self.assertTrue(all(f["classification"] == "observed-in-both" for f in unchanged["findings"]))
        report = api.compare([control, repeat], [changed]).to_dict()
        self.assertEqual(api.verify_saved_report(canonical_json(report))["report"], report)
        extras = [f for f in report["findings"] if f["classification"] != "observed-in-both"]
        self.assertCountEqual([f["event_type"] for f in extras], ["file-create-or-overwrite", "file-delete"])
        extra, = [f for f in extras if f["event_type"] == "file-create-or-overwrite"]
        self.assertEqual(extra["normalized"]["path"], CHANGED)
        self.assertEqual(extra["classification"], "indeterminate")
        self.assertEqual(extra["baseline"]["indeterminate_runs"], 2)
        reference, = extra["candidate"]["runs"][0]["references"]
        raw = api.inspect(changed, reference["event_id"], manifest_sha256=changed_pin)
        self.assertEqual(b64decode(raw.data), difference)

        partial = api.compare([control], [incomplete]).to_dict()
        absent = {f["event_type"] for f in partial["findings"] if f["classification"] == "indeterminate"}
        self.assertEqual(absent, {"connection-attempt", "process-exit"})
