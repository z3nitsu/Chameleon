# SPDX-License-Identifier: GPL-3.0-or-later
"""Windows job and handle checks. These tests never run the observation fixture."""

from contextlib import ExitStack, nullcontext
import ctypes as c
from ctypes import wintypes as win
import os
from pathlib import Path
from subprocess import list2cmdline
import sys
import unittest
from unittest.mock import Mock, call, patch

from chameleon import windows_guest_process as process
from chameleon.evidence_manifest import EvidenceError


_DIR = "C:\\ChameleonFixture\\"
_IMAGE = Path(_DIR + "windows_observation.exe")
_COMMAND = f'"{_IMAGE}" --control'
_MARKER = b'{"schema_version":1,"fixture":"windows-observation","condition":"control"}\r\n'


class SupervisionTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(process, "sys", platform="win32"))
        self.api = Mock()
        self.load = self.enterContext(patch.object(process, "_api", return_value=self.api))
        self.enterContext(patch.object(process, "_environment", return_value=b"env"))
        self.enterContext(patch.object(process, "_pipes", side_effect=lambda: nullcontext((12, 13, 14))))
        self.start = self.enterContext(patch.object(
            process, "_startup", side_effect=lambda *args: nullcontext(process._Startup()),
        ))
        self.identity = self.enterContext(patch.object(process, "_identity", return_value=(81, 3, 3)))
        self.api.CreateJobObjectW.return_value = 51
        self.api.CreateProcessW.side_effect = self.create
        self.api.ResumeThread.return_value = 1
        self.api.WaitForSingleObject.return_value = 0
        self.api.PeekNamedPipe.side_effect = self.emit
        self.data = _MARKER

    def create(self, image, command, ps, ts, inherit, flags, env, directory, startup, info):
        self.assertEqual((image, command.value, ps, ts, inherit), (str(_IMAGE), _COMMAND, None, None, True))
        self.assertEqual((flags, directory, env), (0x8080404, _DIR, b"env"))
        proc = info._obj
        proc.process, proc.thread, proc.pid, proc.tid = 52, 53, 412, 413
        return 1

    def emit(self, reader, buffer, size, count, available, unused):
        self.assertEqual((reader, size, unused), (14, 256, None))
        buffer.raw = self.data[:size]
        count._obj.value = min(size, len(self.data))
        available._obj.value = len(self.data)
        return 1

    def fixture(self, command=_COMMAND, directory=_DIR, image=_IMAGE):
        return process._suspended_fixture(image, command, directory, "3" * 64)

    def closed(self):
        self.assertEqual(self.api.CloseHandle.call_args_list, [call(53), call(52), call(51)])

    def test_rechecks_identity_and_resumes_once(self):
        with self.fixture() as child:
            self.start.assert_called_once_with(self.api, 51, 12, 13)
            self.api.ResumeThread.assert_not_called()
            self.assertEqual(child.pid, 412)
            self.assertEqual(child.run(deadline=process.monotonic() + 60), 0)
            with self.assertRaises(EvidenceError):
                child.run(deadline=process.monotonic() + 60)
        self.assertEqual(self.identity.call_count, 2)
        self.api.ResumeThread.assert_called_once_with(53)
        self.assertEqual(self.api.WaitForSingleObject.call_args_list, [call(52, 5000), call(52, 0)])
        self.api.TerminateJobObject.assert_not_called()
        self.closed()

    def test_non_fixture_and_command_suffixes_fail_before_native_access(self):
        for kwargs in (dict(command=_COMMAND + " extra"), dict(command=_COMMAND + "\0"),
                       dict(command=_COMMAND.upper()), dict(directory="C:\\"),
                       dict(image=Path(_DIR + "another.exe"))):
            with self.assertRaises(EvidenceError), self.fixture(**kwargs):
                self.fail("Accepted a different launch")
        self.load.assert_not_called()

    def test_job_failure_or_create_failure_releases_only_owned_handles(self):
        self.api.SetInformationJobObject.return_value = False
        with self.assertRaises(EvidenceError), self.fixture():
            self.fail("No job limits")
        self.api.CreateProcessW.assert_not_called()
        self.api.SetInformationJobObject.return_value = True
        self.api.CreateProcessW.side_effect = OSError("private image")
        with self.assertRaises(EvidenceError) as caught, self.fixture():
            self.fail("No process")
        self.assertNotIn("private", str(caught.exception))
        self.api.TerminateJobObject.assert_not_called()
        self.assertEqual(self.api.CloseHandle.call_args_list, [call(51), call(51)])

    def test_unreleased_child_and_expired_reference_cannot_run(self):
        self.api.WaitForSingleObject.side_effect = [258, 0]
        with self.fixture() as child:
            pass
        with self.assertRaises(EvidenceError):
            child.run(deadline=process.monotonic() + 60)
        self.api.ResumeThread.assert_not_called()
        self.api.TerminateJobObject.assert_called_once_with(51, 1)
        self.closed()

    def test_identity_drift_and_wrong_thread_block_resume(self):
        self.identity.side_effect = [(81, 3, 3), (82, 3, 3), (81, 3, 3)]
        self.api.WaitForSingleObject.side_effect = [258, 0, 258, 0]
        with self.assertRaises(EvidenceError), self.fixture() as child:
            child.run(deadline=process.monotonic() + 60)
        with self.assertRaises(EvidenceError), self.fixture() as child, patch.object(process, "get_native_id", return_value=-1):
            child.run(deadline=process.monotonic() + 60)
        self.api.ResumeThread.assert_not_called()
        self.assertEqual(self.api.TerminateJobObject.call_count, 2)

    def test_last_identity_read_cannot_extend_the_deadline(self):
        with self.assertRaises(EvidenceError), self.fixture() as child, patch.object(process, "monotonic", return_value=42):
            self.assertEqual(child.created_filetime, 81)
            child.run(deadline=42)
        self.assertEqual(self.identity.call_count, 2)
        self.api.ResumeThread.assert_not_called()
        self.closed()

    def test_suspension_count_must_be_exactly_one(self):
        for count in (0, 2, 0xffffffff):
            self.api.ResumeThread.return_value = count
            self.api.WaitForSingleObject.side_effect = [258, 0]
            with self.subTest(count=count), self.assertRaises(EvidenceError), self.fixture() as child:
                child.run(deadline=process.monotonic() + 60)
        self.assertEqual(self.api.TerminateJobObject.call_count, 3)

    def test_timeout_terminates_only_this_job_and_requires_retirement(self):
        self.api.WaitForSingleObject.side_effect = [258, 258, 0]
        with self.assertRaises(EvidenceError), self.fixture() as child:
            child.run(deadline=process.monotonic() + 60)
        self.api.TerminateJobObject.assert_called_once_with(51, 1)
        self.assertEqual(self.api.WaitForSingleObject.call_args_list, [call(52, 5000), call(52, 0), call(52, 5000)])
        self.api.GetExitCodeProcess.assert_not_called()
        self.closed()

    def test_cleanup_errors_never_hide_a_pending_retirement(self):
        self.api.WaitForSingleObject.side_effect = [258, 258]
        with self.assertRaises(EvidenceError), self.fixture():
            pass
        self.closed()
        self.api.CloseHandle.reset_mock()
        self.api.WaitForSingleObject.side_effect = [258]
        self.api.TerminateJobObject.return_value = False
        with self.assertRaises(EvidenceError), self.fixture():
            pass
        self.closed()

    def test_bad_or_excess_output_cannot_confirm_exit(self):
        for data in (b"", _MARKER[:-1], _MARKER + b"extra", _MARKER.replace(b"control", b"changed"),
                     _MARKER + b"x" * 500):
            self.data = data
            with self.assertRaises(EvidenceError), self.fixture() as child:
                child.run(deadline=process.monotonic() + 60)
        self.data = _MARKER.replace(b"control", b"changed")
        process._marker(self.api, 14, "changed")

    def test_close_failure_invalidates_clean_exit_and_releases_remaining_handles(self):
        self.api.CloseHandle.side_effect = [False, True, True]
        with self.assertRaises(EvidenceError), self.fixture() as child:
            self.assertEqual(child.run(deadline=process.monotonic() + 60), 0)
        self.closed()


class ChildIdentityTests(unittest.TestCase):
    def test_out_of_range_sysmon_pid_blocks_the_suspended_child(self):
        api = Mock()
        proc = process._Process(52, 53, process.MAX_PID + 1, 413)
        with self.assertRaises(EvidenceError):
            process._identity(api, 51, proc, _IMAGE, "3" * 64)
        api.GetProcessId.assert_not_called()

    def test_job_process_thread_and_account_must_all_match(self):
        api, parent, child, security = Mock(), Mock(session=5), Mock(session=5), Mock()
        api.GetProcessId.return_value = api.GetProcessIdOfThread.return_value = 412
        api.GetThreadId.return_value = 413

        def assign(*args):
            args[-1]._obj.value = 1
            return True

        api.IsProcessInJob.side_effect = security.OpenProcessToken.side_effect = assign
        self.enterContext(patch.object(process.processes, "_sample", return_value=123))
        self.enterContext(patch.object(process.accounts, "_api", return_value=(None, security)))
        self.enterContext(patch.object(process.accounts, "_current", return_value=parent))
        self.enterContext(patch.object(process.accounts, "_sample", return_value=child))
        args = api, 51, process._Process(52, 53, 412, 413), _IMAGE, "3" * 64
        self.assertEqual(process._identity(*args), (123, parent, child))
        parent.require.assert_called_once_with("3" * 64)
        child.require.assert_called_once_with("3" * 64)
        child.session = 6
        with self.assertRaises(EvidenceError):
            process._identity(*args)
        self.assertEqual([entry.args[0].value for entry in api.CloseHandle.call_args_list], [1, 1])
        child.session = 5
        for query in (api.GetProcessId, api.GetProcessIdOfThread, api.GetThreadId, api.IsProcessInJob):
            with patch.object(api, query._mock_name, return_value=0), self.assertRaises(EvidenceError):
                process._identity(*args)


@unittest.skipUnless(sys.platform == "win32" and c.sizeof(c.c_void_p) == 8, "Windows x64 job control")
class NativeJobTests(unittest.TestCase):
    def test_suspended_interpreter_with_private_pipes_and_job_limits(self):
        # Exercise the OS plumbing with only the running test interpreter. No application inputs.
        api = process._api()
        self.assertEqual([c.sizeof(cls) for cls in (process._Limits, process._Startup, process._Process)],
                         [144, 112, 24])
        query = api.QueryInformationJobObject
        query.argtypes = win.HANDLE, c.c_int, win.LPVOID, win.DWORD, win.LPDWORD
        query.restype = win.BOOL
        with process._job(api) as job, process._pipes() as (stdin, stdout, reader), ExitStack() as handles:
            limits = process._Limits()
            self.assertTrue(query(job, 9, c.byref(limits), c.sizeof(limits), None))
            self.assertEqual((limits.flags, limits.active, limits.process_memory), (0x2108, 1, 128 << 20))
            proc = process._Process()
            args = [sys.executable, "-I", "-S", "-B", "-c",
                    "import sys; assert sys.stdin.buffer.read(1)==b''; sys.stdout.buffer.write(b'pipe-check')"]
            with process._startup(api, job, stdin, stdout) as startup:
                self.assertTrue(os.get_handle_inheritable(stdin) and os.get_handle_inheritable(stdout))
                self.assertFalse(os.get_handle_inheritable(reader))
                self.assertTrue(api.CreateProcessW(
                    sys.executable, c.create_unicode_buffer(list2cmdline(args)), None, None,
                    True, process._FLAGS, process._environment(api), None, c.byref(startup), c.byref(proc),
                ))
                handles.callback(process._retire, api, job, proc)
            self.assertFalse(os.get_handle_inheritable(stdin) or os.get_handle_inheritable(stdout))
            member = win.BOOL()
            self.assertTrue(api.IsProcessInJob(proc.process, job, c.byref(member)) and member.value)
            self.assertEqual(api.GetProcessIdOfThread(proc.thread), proc.pid)
            self.assertEqual(api.WaitForSingleObject(proc.process, 0), 258)
            self.assertEqual(api.ResumeThread(proc.thread), 1)
            self.assertEqual(api.WaitForSingleObject(proc.process, 5000), 0)
            code = win.DWORD()
            self.assertTrue(api.GetExitCodeProcess(proc.process, c.byref(code)))
            self.assertEqual(code.value, 0)
            count, available, data = win.DWORD(), win.DWORD(), c.create_string_buffer(32)
            self.assertTrue(api.PeekNamedPipe(reader, data, len(data), c.byref(count), c.byref(available), None))
            self.assertEqual((count.value, available.value, data.value), (10, 10, b"pipe-check"))
