# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise export isolation without invoking a live event log."""

from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from chameleon import windows_guest_export as export
from chameleon.evidence_manifest import EvidenceError
from chameleon.windows_event_reader import _query
from chameleon.windows_fixture_acl import check_export_acl
from test_windows_fixture_acl import ADMINS, FULL, PROTECTED, SYSTEM, USER, ace, descriptor


def permissions(flags):
    return ace(ADMINS, FULL, flags), ace(SYSTEM, FULL, flags)


class WindowsExportTests(unittest.TestCase):
    def test_only_private_collector_grants_and_owner(self):
        for directory, flags in ((True, 3), (False, 16), (False, 0)):
            entries = permissions(flags)
            control = PROTECTED if directory else PROTECTED ^ 0x1000
            for owner in (ADMINS, SYSTEM):
                check_export_acl(descriptor(entries, control=control, owner=owner), directory=directory)
            for raw in (
                descriptor(entries, owner=USER),
                descriptor(entries + (ace(USER, FULL),)),
                descriptor((entries[0], entries[0])),
                descriptor((entries[0], ace(SYSTEM, FULL ^ 1, flags))),
                descriptor((entries[0], ace(SYSTEM, FULL, flags, 1))),
                descriptor(permissions(0 if directory else 3)),
            ):
                with self.assertRaises(EvidenceError):
                    check_export_acl(raw, directory=directory)
        with self.assertRaises(EvidenceError):
            check_export_acl(descriptor(permissions(3), control=PROTECTED ^ 0x1000), directory=True)

    def test_fixed_local_source_and_flags_without_overwrite_or_error_tolerance(self):
        for invalid in (0, -1, True, 2**53, "1"):
            with self.assertRaises(EvidenceError):
                _query(False, True, last_record=invalid)
        path = Path("before.evtx")
        for include in (True, False):
            query = _query(include, True, last_record=17)
            self.assertIn("EventRecordID <= 17", query)
            self.assertIn("EventID=255", query)
            self.assertEqual("EventID=13" in query, include)
            api = Mock()
            with patch.object(export, "_wevtapi", return_value=api):
                export._export_file(path, query)
                api.EvtExportLog.assert_called_once_with(None, "Microsoft-Windows-Sysmon/Operational", query, str(path), 1)
                api.EvtExportLog.return_value = False
                with self.assertRaises(EvidenceError):
                    export._export_file(path, query)
                api.EvtExportLog.side_effect = OSError("private failure")
                with self.assertRaises(EvidenceError) as caught:
                    export._export_file(path, query)
                self.assertNotIn("private", str(caught.exception))

    def test_missing_or_oversized_bytes_never_produce_an_archive_pin(self):
        path = Path(self.enterContext(TemporaryDirectory())) / "before.evtx"
        path.touch()
        with self.assertRaises(EvidenceError):
            export._archive_pin(path)
        path.write_bytes(b"sample")
        with patch.object(export, "MAX_ARCHIVE_BYTES", 5), self.assertRaises(EvidenceError):
            export._archive_pin(path)
        self.assertEqual(path.read_bytes(), b"sample")

    def test_unapproved_exports_never_open_a_directory_or_call_the_native_api(self):
        with (
            patch.object(export, "_wevtapi") as api,
            patch.object(export, "export_directory") as directory,
        ):
            for permission, values in ((1, False), (False, True), (True, 0), (True, False)):
                with self.assertRaises(EvidenceError), export.export_sample(
                    Path("output"), "before.evtx", b"<Events></Events>", "LAB.example",
                    include_registry_values=values, operator_authorized=permission, deadline=1,
                ):
                    self.fail("unapproved or empty query")
            directory.assert_not_called()
            api.assert_not_called()


@unittest.skipUnless(sys.platform == "win32", "Windows file sharing and directory handles")
class NativeExportDirectoryTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.parent = self.root / "parent"
        self.target = self.parent / "archive"
        self.target.mkdir(parents=True)

    def test_assignment_locks_hold_but_archive_grants_remain_separate(self):
        sid_pin = "0" * 64
        with self.assertRaises(EvidenceError), export.export_directory(self.target, "study.json"):
            self.fail("Archive access admitted an assignment")
        with self.assertRaises(EvidenceError), export._private_directory(
            self.target, "trial.evtx", assignment_sid=sid_pin,
        ):
            self.fail("Assignment access admitted an archive")
        with (
            patch.object(export, "check_assignment_acl") as acl,
            export._private_directory(self.target, "study.json", assignment_sid=sid_pin) as path,
        ):
            with self.assertRaises(PermissionError):
                self.parent.rename(self.root / "moved")
            path.write_bytes(b"test study")
            with export._output_access(path, assignment_sid=sid_pin):
                with self.assertRaises(PermissionError), path.open("r+b"):
                    self.fail("Unexpected writer")
                with self.assertRaises(PermissionError):
                    path.rename(path.with_name("moved.json"))
        self.assertEqual([(item.args[1], item.kwargs["directory"]) for item in acl.call_args_list],
                         [(sid_pin, True), (sid_pin, False), (sid_pin, False), (sid_pin, True)])

    def test_parent_and_output_locks_during_simulated_export(self):
        # Observe native handles and sharing semantics. The temporary directory has a test user's ACL.
        with (
            patch.object(export, "check_export_acl") as acl,
            export.export_directory(self.target, "before.evtx") as path,
        ):
            for folder in (self.parent, self.target):
                with self.assertRaises(PermissionError):
                    folder.rename(folder.with_name("moved"))
            path.write_bytes(b"only test bytes")
            with export._output_access(path):
                pin = export._archive_pin(path)
                with self.assertRaises(PermissionError), path.open("r+b"):
                    self.fail("unexpected writer")
                with self.assertRaises(PermissionError):
                    path.rename(path.with_name("moved.evtx"))
                self.assertEqual(export._archive_pin(path), pin)
        self.assertEqual([call.kwargs["directory"] for call in acl.call_args_list], [True, False, False, True])
        path.rename(path.with_name("released.evtx"))
        self.parent.rename(self.root / "released")

    def test_untrusted_paths_and_nonempty_inventory_never_export(self):
        for directory, name in (
            (Path("relative"), "before.evtx"), (self.target, "unexpected.evtx"),
            (self.target / "..", "before.evtx"), (Path("//server/share/folder"), "before.evtx"),
            (self.target, "before.evtx:stream"),
        ):
            with self.assertRaises(EvidenceError), export.export_directory(directory, name):
                self.fail("unexpected export")
        destination = self.target / "before.evtx"
        destination.write_bytes(b"retain")
        with patch.object(export, "check_export_acl"), self.assertRaises(EvidenceError), export.export_directory(
            self.target, "before.evtx",
        ):
            self.fail("nonempty directory")
        self.assertEqual(destination.read_bytes(), b"retain")

    def test_directory_acl_change_or_an_additional_file_prevents_success(self):
        with (
            patch.object(export, "_descriptor", side_effect=[descriptor(permissions(3)), descriptor(permissions(0))]),
            self.assertRaises(EvidenceError),
            export.export_directory(self.target, "before.evtx") as path,
        ):
            path.write_bytes(b"preserve")
        self.assertEqual(path.read_bytes(), b"preserve")
        other = self.parent / "another"
        other.mkdir()
        with patch.object(export, "check_export_acl"), self.assertRaises(EvidenceError), export.export_directory(
            other, "before.evtx",
        ) as path:
            path.write_bytes(b"preserve")
            (other / "extra").touch()
        self.assertEqual(path.read_bytes(), b"preserve")
