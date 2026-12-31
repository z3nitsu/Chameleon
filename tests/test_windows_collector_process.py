# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe a private process and synthetic service records without querying any installed service."""

from contextlib import nullcontext
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, call, patch

from chameleon import windows_collector_process as collector
from chameleon.evidence_manifest import EvidenceError


class CollectorProcessTests(unittest.TestCase):
    def setUp(self):
        self.image = Path("private-collector.exe")
        self.pid = 8123
        self.pin = "c" * 64
        self.api = Mock()
        self.api.OpenProcess.return_value = 100
        self.api.WaitForSingleObject.return_value = 258
        self.api.QueryFullProcessImageNameW.side_effect = self.query
        self.api.GetProcessTimes.side_effect = self.times
        self.api.CloseHandle.return_value = 1
        self.load = self.enterContext(patch.object(collector, "_kernel", return_value=self.api))
        self.enterContext(patch.object(collector.sys, "platform", "win32"))

    def query(self, handle, flags, buffer, size):
        self.assertEqual((handle, flags), (100, 0))
        self.assertGreater(size._obj.value, len(str(self.image)))
        buffer.value = str(self.image)
        size._obj.value = len(buffer.value)
        return True

    def times(self, handle, creation, *unused):
        self.assertEqual(handle, 100)
        creation._obj.dwLowDateTime = 9
        creation._obj.dwHighDateTime = 7
        return True

    def test_pinned_process_is_sampled_around_the_observation(self):
        with collector._process(self.pid, self.image) as started:
            self.assertEqual(started, (7 << 32) + 9)
            self.api.OpenProcess.assert_called_once_with(0x101000, False, self.pid)
            self.api.CloseHandle.assert_not_called()
        self.assertEqual(self.api.WaitForSingleObject.call_args_list, [call(100, 0)] * 4)
        self.assertEqual(self.api.QueryFullProcessImageNameW.call_count, 2)
        self.assertEqual(self.api.GetProcessTimes.call_count, 2)
        self.api.CloseHandle.assert_called_once_with(100)

    def test_process_exit_mapping_drift_and_clock_changes_close_the_handle(self):
        for kind in ("exit", "wait-failed", "image", "epoch", "close", "error"):
            with self.subTest(kind=kind):
                self.api.reset_mock()
                self.api.WaitForSingleObject.return_value = 258
                self.api.GetProcessTimes.side_effect = self.times
                self.api.CloseHandle.return_value = 1
                expected = self.image
                with self.assertRaises(EvidenceError) as caught, collector._process(self.pid, expected):
                    if kind in ("exit", "wait-failed"):
                        self.api.WaitForSingleObject.return_value = 0 if kind == "exit" else 0xffffffff
                    elif kind == "image":
                        self.image = Path("private-other.exe")
                    elif kind == "epoch":
                        self.api.GetProcessTimes.side_effect = lambda h, c, *_: setattr(c._obj, "dwLowDateTime", 12) or 1
                    elif kind == "close":
                        self.api.CloseHandle.return_value = 0
                    else:
                        self.api.GetProcessTimes.side_effect = OSError("private detail")
                self.assertNotIn("private", str(caught.exception))
                self.api.CloseHandle.assert_called_once_with(100)

    def test_pid_and_access_failures_never_enter_the_observation(self):
        for pid in (None, 4, 1 << 32, True, "321"):
            with self.assertRaises(EvidenceError), collector._process(pid, self.image):
                self.fail("Invalid process ID accepted")
        self.load.assert_not_called()
        self.api.OpenProcess.return_value = None
        with self.assertRaises(EvidenceError), collector._process(self.pid, self.image):
            self.fail("Missing handle accepted")
        self.api.CloseHandle.assert_not_called()

    def test_service_pid_changes_before_or_after_query_invalidate_the_sample(self):
        for rows in ([88, 89], [88, 88, 89], [88, 88, 88]):
            with (
                self.subTest(rows=rows),
                patch.object(collector, "open_sysmon_service", return_value=nullcontext(Mock(side_effect=rows))),
                patch.object(collector, "locked_windows_input", return_value=nullcontext(self.image)) as lock,
            ):
                entered = False
                with self.assertRaises(EvidenceError) if rows[-1] != 88 else nullcontext():
                    with collector.observe_collector("Sysmon", self.image, self.pin, operator_authorized=True) as entry:
                        entered = True
                        self.assertEqual(entry.pid, 88)
                        self.assertEqual(set(entry.summary()), {"service", "image_sha256", "instance_sha256"})
                self.assertEqual(entered, len(rows) == 3)
                lock.assert_called_once_with(
                    self.image, self.pin, limit=collector.MAX_APPLICATION_BYTES, installed_image=True,
                )


@unittest.skipUnless(sys.platform == "win32", "Windows process and file APIs")
class NativeCollectorProcessTests(unittest.TestCase):
    def test_native_handle_detects_exit_of_same_generation(self):
        # The venv redirector can start a different interpreter. Use the running interpreter's base executable.
        image = Path(sys._base_executable).resolve(strict=True)
        with subprocess.Popen(
            [str(image), "-I", "-S", "-B", "-c", "import sys; sys.stdin.buffer.read(1)"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ) as child:
            try:
                with collector._process(child.pid, image) as started:
                    self.assertGreater(started, 0)
                with self.assertRaises(EvidenceError), collector._process(child.pid, image.with_name("other.exe")):
                    self.fail("Wrong image accepted")
                with self.assertRaises(EvidenceError), collector._process(child.pid, image) as same:
                    self.assertEqual(started, same)
                    child.stdin.close()
                    self.assertEqual(child.wait(timeout=8), 0)
                self.assertIsNotNone(child.returncode)
            finally:
                if child.poll() is None:
                    child.kill()
