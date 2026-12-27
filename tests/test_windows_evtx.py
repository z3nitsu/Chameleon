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
        def render(path):
            self.assertEqual(path, self.path)
            self.assertEqual(path.read_bytes(), self.raw)
            with self.assertRaises(PermissionError), path.open("r+b"):
                self.fail("write access during rendering")
            return b"<Events/>"

        with patch("chameleon.windows_event_reader.read_sysmon_xml", side_effect=render) as reader:
            self.assertEqual(render_archive(self.path, sha256_pin=self.pin), b"<Events/>")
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

        def render(path):
            nonlocal changed
            changed = True
            return b"<Events/>"

        with (
            patch("chameleon.windows_evtx.os.fstat", side_effect=handle_info),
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
            patch("chameleon.windows_evtx.sha256", side_effect=checksum),
            patch("chameleon.windows_event_reader.read_sysmon_xml", return_value=b"<Events/>") as renderer,
            self.assertRaises(EvidenceError),
        ):
            render_archive(self.path, sha256_pin=self.pin)
        renderer.assert_called_once()
        self.assertEqual(len(calls), 2)
        self.path.write_bytes(b"closed")

    def test_native_query_refuses_a_pinned_non_archive_without_disclosing_its_path(self):
        from chameleon.windows_event_reader import read_sysmon_xml

        with (
            patch("chameleon.windows_event_reader.read_sysmon_xml", wraps=read_sysmon_xml) as reader,
            self.assertRaises(EvidenceError) as rejected,
        ):
            render_archive(self.path, sha256_pin=self.pin)
        reader.assert_called_once_with(self.path)
        self.assertNotIn("private-", str(rejected.exception))
        self.assertIn("archive", str(rejected.exception))
        self.path.write_bytes(b"closed")
