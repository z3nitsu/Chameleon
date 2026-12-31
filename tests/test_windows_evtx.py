# SPDX-License-Identifier: GPL-3.0-or-later
"""Check native Windows archive handles using only private synthetic files."""

from hashlib import sha256
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon.evidence_manifest import EvidenceError
from chameleon.windows_evtx import render_archive


def digest(raw):
    return sha256(raw).hexdigest()


class ArchivePlatformTests(unittest.TestCase):
    def test_non_windows_rejects_before_reading_a_file(self):
        with patch.object(sys, "platform", "linux"), patch.object(Path, "lstat") as stat:
            with self.assertRaisesRegex(EvidenceError, "requires Windows"):
                render_archive(Path("private.evtx"), sha256_pin="a" * 64)
            stat.assert_not_called()


@unittest.skipUnless(sys.platform == "win32", "Windows file sharing and event API")
class WindowsArchiveTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = self.root / "private-archive.evtx"
        self.raw = b"synthetic input, not an event log"
        self.path.write_bytes(self.raw)
        self.pin = digest(self.raw)

    def test_shared_readers_allowed_but_no_writer_during_render(self):
        def render(path, *, include_registry_values, include_collector_events):
            self.assertIs(include_collector_events, False)
            self.assertIs(include_registry_values, True)
            self.assertEqual(path, self.path)
            self.assertEqual(path.read_bytes(), self.raw)
            with self.assertRaises(PermissionError), path.open("r+b"):
                self.fail("write access during rendering")
            return b"<Events/>"

        with patch("chameleon.windows_event_reader.read_sysmon_xml", side_effect=render) as reader:
            self.assertEqual(render_archive(self.path, sha256_pin=self.pin, include_registry_values=True), b"<Events/>")
            reader.assert_called_once()
        self.path.write_bytes(b"closed")

    def test_path_and_handle_change_times_are_checked_against_their_own_baselines(self):
        fstat = os.fstat
        changed = False

        def handle_info(fd):
            info = fstat(fd)
            state = SimpleNamespace(**{key: getattr(info, key) for key in dir(info) if key.startswith("st_")})
            state.st_ctime_ns += 2 if changed else 1
            return state

        def render(path, *, include_registry_values, include_collector_events):
            nonlocal changed
            self.assertIs(include_collector_events, False)
            self.assertIs(include_registry_values, False)
            changed = True
            return b"<Events/>"

        with (
            patch("chameleon.windows_locked_input.os.fstat", side_effect=handle_info),
            patch("chameleon.windows_event_reader.read_sysmon_xml", return_value=b"<Events/>") as reader,
        ):
            self.assertEqual(render_archive(self.path, sha256_pin=self.pin), b"<Events/>")
            reader.side_effect = render
            with self.assertRaises(EvidenceError):
                render_archive(self.path, sha256_pin=self.pin)
            self.assertTrue(changed)

    def test_concurrent_writer_wrong_pin_invalid_size_and_aliases_never_reach_renderer(self):
        with patch("chameleon.windows_event_reader.read_sysmon_xml") as reader:
            with self.path.open("r+b"), self.assertRaises(EvidenceError):
                render_archive(self.path, sha256_pin=self.pin)
            for pin in ("a" * 64, self.pin.upper(), self.pin[:-1], None, False):
                with self.subTest(pin=pin), self.assertRaises(EvidenceError):
                    render_archive(self.path, sha256_pin=pin)
            with patch("chameleon.windows_evtx.MAX_ARCHIVE_BYTES", len(self.raw) - 1), self.assertRaises(EvidenceError):
                render_archive(self.path, sha256_pin=self.pin)
            self.path.write_bytes(b"")
            with self.assertRaises(EvidenceError):
                render_archive(self.path, sha256_pin=digest(b""))
            self.path.write_bytes(self.raw)
            link = self.root / "alias.evtx"
            link.hardlink_to(self.path)
            for path in (link, self.path):
                with self.subTest(path=path.name), self.assertRaises(EvidenceError):
                    render_archive(path, sha256_pin=self.pin)
            reader.assert_not_called()

    def test_unc_mapped_drive_and_stream_paths_never_reach_stat(self):
        with patch("ctypes.windll.kernel32.GetDriveTypeW", return_value=4), patch.object(Path, "lstat") as probe:
            for name in ("Z:/private.evtx", "//server/share/private.evtx", "private.xml", "../private.evtx"):
                with self.subTest(name=name), self.assertRaises(EvidenceError):
                    render_archive(Path(name), sha256_pin=self.pin)
            probe.assert_not_called()
        with patch.object(Path, "lstat") as probe, self.assertRaises(EvidenceError):
            render_archive(self.root / "private:stream.evtx", sha256_pin=self.pin)
        probe.assert_not_called()

    def test_second_digest_is_required_and_failure_releases_the_handle(self):
        calls = []

        def checksum():
            calls.append(True)
            return sha256() if len(calls) == 1 else sha256(b"different")

        with (
            patch("chameleon.windows_locked_input.sha256", side_effect=checksum),
            patch("chameleon.windows_event_reader.read_sysmon_xml", return_value=b"<Events/>") as renderer,
            self.assertRaises(EvidenceError),
        ):
            render_archive(self.path, sha256_pin=self.pin)
        renderer.assert_called_once()
        self.assertEqual(len(calls), 2)
        self.path.write_bytes(b"closed")

    def test_real_file_lock_with_synthetic_event_api_preserves_value_record_and_query_pin(self):
        from chameleon.windows_bundle import select_saved_archive
        from test_windows_event_reader import SyntheticEvents, rendered
        from test_windows_sysmon import sysmon_context, sysmon_event
        from test_windows_trace import line

        write = sysmon_event(13, 22, EventType="SetValue", TargetObject=r"HKU\Demo\Mode", Details="private-value")
        start = sysmon_event(1, 7)
        for extended in (False, True):
            rows = [start, write] if extended else [start]
            api = SyntheticEvents([rendered(row) for row in rows])
            metadata = {"registry_views": {"22": "64-bit"}, "registry_value_names": {"22": "Mode"}} if extended else {}
            context = line(sysmon_context(self.raw, source_format="sysmon-evtx", **metadata))
            with (
                patch("chameleon.windows_event_reader._wevtapi", return_value=api),
                patch("chameleon.windows_event_reader._last_error", new=lambda: api.error),
            ):
                selection = select_saved_archive(context, self.path, context_sha256=digest(context))
            self.assertEqual(len(api.queries), 1)
            self.assertEqual("EventID=13" in api.queries[0][2], extended)
            expected = b"<Events>" + b"".join(rows) + b"</Events>"
            self.assertEqual(selection.trace, expected)
            self.assertEqual(selection.rendered_xml_sha256, digest(expected))
            self.assertEqual(selection.source_trace_sha256, self.pin)
            self.assertEqual(selection.include_registry_values, extended)
            self.assertNotIn("private-", str(selection.receipt(None)))
        self.path.write_bytes(b"closed")

    def test_real_archive_lock_with_synthetic_collector_events(self):
        from chameleon.windows_bundle import select_saved_archive
        from test_windows_event_reader import SyntheticEvents, rendered
        from test_windows_source_link import collector_event
        from test_windows_sysmon import sysmon_context, sysmon_event
        from test_windows_trace import line

        context = line(sysmon_context(self.raw, source_format="sysmon-evtx", collector_window="sysmon-v1"))
        for position in (6, 8):
            rows = [sysmon_event(1, 7), sysmon_event(5, 9)]
            rows.insert(int(position > 7), collector_event(4, position))
            api = SyntheticEvents([rendered(row) for row in rows])
            with (
                patch("chameleon.windows_event_reader._wevtapi", return_value=api),
                patch("chameleon.windows_event_reader._last_error", new=lambda: api.error),
            ):
                if position == 6:
                    selection = select_saved_archive(context, self.path, context_sha256=digest(context))
                    self.assertEqual(selection.receipt(None)["selection"]["collector_window"]["outside_records"], 1)
                    self.assertNotIn(b"SchemaVersion", selection.trace)
                else:
                    with self.assertRaisesRegex(EvidenceError, "collector change or error"):
                        select_saved_archive(context, self.path, context_sha256=digest(context))
            self.assertIn("EventID=255", api.queries[0][2])
            self.assertEqual(self.path.read_bytes(), self.raw)
            with self.path.open("r+b"):
                pass

    def test_locked_prelaunch_archive_preserves_crlf_for_later_trial_selection(self):
        from chameleon.windows_bundle import select_saved_archive
        from chameleon.windows_observation_plan import check_prelaunch_archive
        from test_windows_application import pe_image
        from test_windows_collector_profile import configuration
        from test_windows_event_reader import SyntheticEvents, rendered
        from test_windows_observation_study import FIRST, study_receipt
        from test_windows_source_link import collector_event
        from test_windows_sysmon import sysmon_context, sysmon_event
        from test_windows_trace import line

        receipt = study_receipt(require_collector_profile=True, require_prelaunch=True)
        plan = receipt["plan"]
        study = self.root / "study.json"
        study.write_bytes(line(receipt))
        application = self.root / "fixture.exe"
        application.write_bytes(pe_image(3))
        app_pin = plan["inputs"]["application_sha256"]
        config_pin = plan["inputs"]["collector_config_sha256"]
        rows = [collector_event(4, 2) + b"\r\n", configuration(5, "SHA256=" + config_pin) + b"\r\n"]
        before = SyntheticEvents([rendered(row) for row in rows])

        def locked_api():
            with self.assertRaises(PermissionError), self.path.open("r+b"):
                self.fail("write access during prelaunch rendering")
            return before

        with (
            patch("chameleon.windows_event_reader._wevtapi", side_effect=locked_api),
            patch("chameleon.windows_event_reader._last_error", new=lambda: before.error),
        ):
            result = check_prelaunch_archive(
                self.path, self.pin, "LAB.example", study_plan=(study, receipt["plan_sha256"]),
                experiment_id=FIRST, application=(application, app_pin),
            )
        expected = b"<Events>" + b"".join(rows) + b"</Events>"
        self.assertEqual(result["prelaunch"], {"source_records": 2, "rendered_xml_sha256": digest(expected)})
        with self.path.open("r+b"):
            pass

        later = self.root / "trial.evtx"
        later.write_bytes(b"synthetic trial archive")
        context = line(sysmon_context(
            later.read_bytes(), source_format="sysmon-evtx", application_sha256=app_pin, experiment_id=FIRST,
            lab=plan["lab"], world=plan["world"], collector_window="sysmon-v2", collector_config_sha256=config_pin,
            prelaunch=result["prelaunch"],
        ))
        rows.append(sysmon_event(1, 7, Hashes="SHA256=" + app_pin))
        after = SyntheticEvents([rendered(row) for row in rows])
        with (
            patch("chameleon.windows_event_reader._wevtapi", return_value=after),
            patch("chameleon.windows_event_reader._last_error", new=lambda: after.error),
        ):
            selection = select_saved_archive(context, later, context_sha256=digest(context), planned_trial=FIRST)
        self.assertEqual(selection.collector_window["prelaunch"], result["prelaunch"])
        self.assertEqual(before.queries[0][2], after.queries[0][2])

    def test_native_query_refuses_a_pinned_non_archive_without_disclosing_its_path(self):
        from chameleon.windows_event_reader import read_sysmon_xml

        with (
            patch("chameleon.windows_event_reader.read_sysmon_xml", wraps=read_sysmon_xml) as reader,
            self.assertRaises(EvidenceError) as rejected,
        ):
            render_archive(self.path, sha256_pin=self.pin)
        reader.assert_called_once_with(self.path, include_registry_values=False, include_collector_events=False)
        self.assertNotIn("private-", str(rejected.exception))
        self.assertIn("archive", str(rejected.exception))
        self.path.write_bytes(b"closed")
