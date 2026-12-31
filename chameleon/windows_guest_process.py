# SPDX-License-Identifier: GPL-3.0-or-later
"""Own a single suspended Windows observation process for the lifetime of a guest dispatch."""

from collections.abc import Iterator
from contextlib import contextmanager, ExitStack
import ctypes as c
from ctypes import wintypes as win
from dataclasses import dataclass
import os
from pathlib import Path
import sys
from threading import get_native_id
from time import monotonic

from . import windows_account_token as accounts
from . import windows_collector_process as processes
from .events import MAX_PID
from .evidence_manifest import EvidenceError
from .windows_observation import launch_setting


_ERROR = "Cannot supervise the Windows observation process"
_JOB_LIST = 0x2000D
_HANDLE_LIST = 0x20002
_EXTENDED_LIMITS = 9
_LIMIT_FLAGS = 0x2000 | 0x100 | 0x8  # Kill on close, process memory and active process count.
_FLAGS = 0x08000000 | 0x80000 | 0x400 | 4  # No window, extended startup, Unicode environment, suspended.
_WAIT_MS = 5000


def _require(ok) -> None:
    if not ok:
        raise EvidenceError(_ERROR)


class _Limits(c.Structure):
    _fields_ = [
        ("user_times", c.c_int64 * 2), ("flags", win.DWORD), ("working_sets", c.c_size_t * 2),
        ("active", win.DWORD), ("affinity", c.c_size_t), ("priority", win.DWORD), ("scheduling", win.DWORD),
        ("io", c.c_uint64 * 6), ("process_memory", c.c_size_t), ("other_memory", c.c_size_t * 3),
    ]


class _Startup(c.Structure):
    _fields_ = [
        ("size", win.DWORD), ("strings", win.LPWSTR * 3), ("window", win.DWORD * 7),
        ("flags", win.DWORD), ("show", win.WORD), ("length", win.WORD), ("reserved", win.LPVOID),
        ("stdin", win.HANDLE), ("stdout", win.HANDLE), ("stderr", win.HANDLE), ("attributes", win.LPVOID),
    ]


class _Process(c.Structure):
    _fields_ = [("process", win.HANDLE), ("thread", win.HANDLE), ("pid", win.DWORD), ("tid", win.DWORD)]


def _api():
    _require(sys.platform == "win32" and c.sizeof(win.HANDLE) == 8)
    api = processes._kernel()
    size, handle, ptr, dword = c.c_size_t, win.HANDLE, win.LPVOID, win.DWORD

    def bind(function, result, *types):
        function.argtypes, function.restype = types, result

    bind(api.CreateJobObjectW, handle, ptr, win.LPCWSTR)
    bind(api.SetInformationJobObject, win.BOOL, handle, c.c_int, ptr, dword)
    bind(api.TerminateJobObject, win.BOOL, handle, win.UINT)
    bind(api.IsProcessInJob, win.BOOL, handle, handle, c.POINTER(win.BOOL))
    bind(api.InitializeProcThreadAttributeList, win.BOOL, ptr, dword, dword, c.POINTER(size))
    bind(api.UpdateProcThreadAttribute, win.BOOL, ptr, dword, size, ptr, size, ptr, ptr)
    bind(api.DeleteProcThreadAttributeList, None, ptr)
    bind(api.GetSystemWindowsDirectoryW, win.UINT, win.LPWSTR, win.UINT)
    bind(api.CreateProcessW, win.BOOL, win.LPCWSTR, win.LPWSTR, ptr, ptr, win.BOOL, dword,
         ptr, win.LPCWSTR, c.POINTER(_Startup), c.POINTER(_Process))
    bind(api.GetProcessId, dword, handle)
    bind(api.GetProcessIdOfThread, dword, handle)
    bind(api.GetThreadId, dword, handle)
    bind(api.ResumeThread, dword, handle)
    bind(api.GetExitCodeProcess, win.BOOL, handle, win.LPDWORD)
    bind(api.PeekNamedPipe, win.BOOL, handle, ptr, dword, win.LPDWORD, win.LPDWORD, win.LPDWORD)
    return api


@contextmanager
def _job(api) -> Iterator[int]:
    job = api.CreateJobObjectW(None, None)
    _require(job)
    try:
        limits = _Limits(flags=_LIMIT_FLAGS, active=1, process_memory=128 * 1024 * 1024)
        _require(api.SetInformationJobObject(job, _EXTENDED_LIMITS, c.byref(limits), c.sizeof(limits)))
        yield job
    finally:
        _require(api.CloseHandle(job))


@contextmanager
def _pipes() -> Iterator[tuple[int, int, int]]:
    import msvcrt

    # Use a dedicated dispatcher with no concurrent launches. Only the two
    # child ends are inheritable, and only while constructing the process.
    with ExitStack() as stack:
        def pipe():
            reader, writer = os.pipe()
            stack.callback(os.close, reader)
            stack.callback(os.close, writer)
            return msvcrt.get_osfhandle(reader), msvcrt.get_osfhandle(writer)

        reader, writer = pipe()
        empty, end = os.pipe()
        stack.callback(os.close, empty)
        os.close(end)
        yield msvcrt.get_osfhandle(empty), writer, reader


@contextmanager
def _startup(api, job: int, stdin: int, stdout: int) -> Iterator[_Startup]:
    size = c.c_size_t()
    _require(not api.InitializeProcThreadAttributeList(None, 2, 0, c.byref(size))
             and c.get_last_error() == 122 and 0 < size.value <= 65536)
    raw = c.create_string_buffer(size.value)
    _require(api.InitializeProcThreadAttributeList(raw, 2, 0, c.byref(size)))
    try:
        jobs = win.HANDLE(job)
        handles = (win.HANDLE * 2)(stdin, stdout)
        for key, values in ((_JOB_LIST, jobs), (_HANDLE_LIST, handles)):
            _require(api.UpdateProcThreadAttribute(raw, 0, key, c.byref(values), c.sizeof(values), None, None))
        with ExitStack() as stack:
            for handle in (stdin, stdout):
                _require(not os.get_handle_inheritable(handle))
                os.set_handle_inheritable(handle, True)
                stack.callback(os.set_handle_inheritable, handle, False)
            yield _Startup(size=c.sizeof(_Startup), flags=0x100, stdin=stdin, stdout=stdout, stderr=stdout,
                           attributes=c.addressof(raw))
    finally:
        api.DeleteProcThreadAttributeList(raw)


def _environment(api):
    root = c.create_unicode_buffer(512)
    length = api.GetSystemWindowsDirectoryW(root, len(root))
    _require(3 < length < len(root) and len(root.value) == length and root.value[1:3] == ":\\")
    return c.create_unicode_buffer(f"SystemRoot={root.value}\0WINDIR={root.value}\0")


def _identity(api, job: int, proc: _Process, image: Path, sid: str) -> tuple:
    _require(4 < proc.pid <= MAX_PID and proc.tid and api.GetProcessId(proc.process) == proc.pid
             and api.GetProcessIdOfThread(proc.thread) == proc.pid and api.GetThreadId(proc.thread) == proc.tid)
    member = win.BOOL()
    _require(api.IsProcessInJob(proc.process, job, c.byref(member)) and member.value)
    created = processes._sample(api, proc.process, image)
    parent = accounts._current()
    parent.require(sid)
    _, security = accounts._api()
    token = win.HANDLE()
    _require(security.OpenProcessToken(proc.process, accounts._TOKEN_QUERY, c.byref(token)))
    try:
        account = accounts._sample(security, token, None)
        account.require(sid)
        _require(parent.session == account.session)
    finally:
        _require(api.CloseHandle(token))
    return created, parent, account


def _marker(api, reader: int, condition: str) -> None:
    expected = (b'{"schema_version":1,"fixture":"windows-observation","condition":"' +
                condition.encode("ascii") + b'"}\r\n')
    data = c.create_string_buffer(256)
    count, available = win.DWORD(), win.DWORD()
    _require(api.PeekNamedPipe(reader, data, len(data), c.byref(count), c.byref(available), None))
    _require(count.value == available.value == len(expected) and data.raw[:count.value] == expected)


@dataclass(slots=True, repr=False)
class _Child:
    api: object
    job: int
    proc: _Process
    image: Path
    sid: str
    condition: str
    reader: int
    owner: int
    identity: tuple
    pending: bool = True

    @property
    def pid(self) -> int:
        return self.proc.pid

    @property
    def created_filetime(self) -> int:
        return self.identity[0]

    def run(self, *, deadline: float) -> int:
        _require(self.pending and get_native_id() == self.owner)
        self.pending = False
        _require(_identity(self.api, self.job, self.proc, self.image, self.sid) == self.identity)
        _require(monotonic() < deadline)
        _require(self.api.ResumeThread(self.proc.thread) == 1)
        _require(self.api.WaitForSingleObject(self.proc.process, _WAIT_MS) == 0)
        code = win.DWORD()
        _require(self.api.GetExitCodeProcess(self.proc.process, c.byref(code)))
        if code.value == 0:
            _marker(self.api, self.reader, self.condition)
        return code.value


def _retire(api, job: int, proc: _Process) -> None:
    try:
        if api.WaitForSingleObject(proc.process, 0) != 0:
            _require(api.TerminateJobObject(job, 1))
            _require(api.WaitForSingleObject(proc.process, _WAIT_MS) == 0)
    finally:
        try:
            _require(api.CloseHandle(proc.thread))
        finally:
            _require(api.CloseHandle(proc.process))


@contextmanager
def _suspended_fixture(image: Path, command: str, directory: str, sid: str) -> Iterator[_Child]:
    """Create only the reviewed fixture while dispatch still holds the verified image."""
    _require(sys.platform == "win32" and type(command) is str and type(directory) is str)
    condition = "control" if command.endswith(" --control") else "changed"
    launch_setting({"Image": str(image), "CurrentDirectory": directory, "CommandLine": command}, condition)
    try:
        api = _api()
        env = _environment(api)
        proc = _Process()
        with _job(api) as job, _pipes() as (stdin, stdout, reader), ExitStack() as handles:
            with _startup(api, job, stdin, stdout) as startup:
                _require(api.CreateProcessW(str(image), c.create_unicode_buffer(command), None, None,
                                            True, _FLAGS, env, directory, c.byref(startup), c.byref(proc)))
                handles.callback(_retire, api, job, proc)
            identity = _identity(api, job, proc, image, sid)
            child = _Child(api, job, proc, image, sid, condition, reader, get_native_id(), identity)
            try:
                yield child
            finally:
                child.pending = False
    except EvidenceError:
        raise
    except (OSError, AttributeError, TypeError, ValueError, OverflowError, c.ArgumentError):
        raise EvidenceError(_ERROR) from None
