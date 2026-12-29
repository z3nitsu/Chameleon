# SPDX-License-Identifier: GPL-3.0-or-later
"""Render selected events from a caller-pinned, write- and delete-locked EVTX archive."""

from pathlib import Path, PureWindowsPath
import re
import sys
import time
from xml.parsers import expat

from .evidence_manifest import MAX_EVENT_BYTES, MAX_WINDOWS_TRACE_BYTES, MAX_WINDOWS_TRACE_EVENTS, EvidenceError
from .windows_sysmon import COLLECTOR_EVENT_IDS


_PROCESS_IDS = (1, 3, 5, 11, 12, 23, 26)
_QUERY_FILE_FORWARD = 0x002 | 0x100  # EvtQueryFilePath | EvtQueryForwardDirection
_RENDER_EVENT_XML = 1
_NO_MORE_ITEMS = 259
_TIMEOUT_SECONDS = 30


def _wevtapi():
    import ctypes
    from ctypes import wintypes as win

    api = ctypes.WinDLL("wevtapi.dll", use_last_error=True, winmode=0x800)  # LOAD_LIBRARY_SEARCH_SYSTEM32
    api.EvtQuery.argtypes = (win.HANDLE, win.LPCWSTR, win.LPCWSTR, win.DWORD)
    api.EvtQuery.restype = win.HANDLE
    api.EvtNext.argtypes = (win.HANDLE, win.DWORD, ctypes.POINTER(win.HANDLE), win.DWORD, win.DWORD, win.LPDWORD)
    api.EvtNext.restype = win.BOOL
    api.EvtRender.argtypes = (win.HANDLE, win.HANDLE, win.DWORD, win.DWORD, win.LPVOID, win.LPDWORD, win.LPDWORD)
    api.EvtRender.restype = win.BOOL
    api.EvtClose.argtypes = (win.HANDLE,)
    api.EvtClose.restype = win.BOOL
    return api


def _last_error() -> int:
    import ctypes

    return ctypes.get_last_error()


def _remaining_ms(deadline: float) -> int:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise EvidenceError("Windows archive read timed out")
    return min(1000, max(1, int(remaining * 1000)))


def _render(api, event: int) -> bytes:
    import ctypes
    from ctypes import wintypes as win

    # Each UTF-8 byte can account for at most one UTF-16 code unit, plus the terminator.
    capacity = 2 * (MAX_EVENT_BYTES + 1)
    buffer = ctypes.create_string_buffer(capacity)
    used, properties = win.DWORD(), win.DWORD()
    if not api.EvtRender(
        None, event, _RENDER_EVENT_XML, capacity, buffer, ctypes.byref(used), ctypes.byref(properties),
    ):
        raise EvidenceError("Cannot render a Windows archive record within the size limit")
    if not 2 < used.value <= capacity or used.value % 2:
        raise EvidenceError("Invalid Windows archive record size")
    text = buffer[:used.value].decode("utf-16-le")
    if not text.endswith("\0") or "\0" in text[:-1]:
        raise EvidenceError("Invalid Windows archive record terminator")
    raw = text[:-1].encode("utf-8")
    # Check one element per native handle without reserializing its XML or normalizing newlines.
    if len(raw) > MAX_EVENT_BYTES or not re.match(rb"<Event(?=[\t\r\n />])", raw) or b"<!" in raw or b"<?" in raw:
        raise EvidenceError("Invalid Windows archive event framing")
    expat.ParserCreate(encoding="UTF-8").Parse(raw, True)
    return raw


def _query(include_registry_values: bool, include_collector_events: bool) -> str:
    ids = _PROCESS_IDS
    if include_registry_values:
        ids += (13,)
    if include_collector_events:
        ids += COLLECTOR_EVENT_IDS
    events = " or ".join(f"EventID={kind}" for kind in sorted(ids))
    return f"*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and ({events})]]"


def _read(api, path: str, deadline: float, query_text: str) -> bytes:
    import ctypes
    from ctypes import wintypes as win

    _remaining_ms(deadline)
    query = api.EvtQuery(None, path, query_text, _QUERY_FILE_FORWARD)
    if not query:
        raise EvidenceError("Cannot query the Windows archive")
    try:
        result = bytearray(b"<Events>")
        count = 0
        while True:
            handles, returned = (win.HANDLE * 1)(), win.DWORD()
            try:
                if not api.EvtNext(query, 1, handles, _remaining_ms(deadline), 0, ctypes.byref(returned)):
                    if _last_error() == _NO_MORE_ITEMS and not handles[0] and not returned.value:
                        break
                    raise EvidenceError("Cannot enumerate the Windows archive")
                _remaining_ms(deadline)
                if returned.value != 1 or not handles[0]:
                    raise EvidenceError("Invalid Windows archive result")
                if count >= MAX_WINDOWS_TRACE_EVENTS:
                    raise EvidenceError("Windows archive selection exceeds the event limit")
                raw = _render(api, handles[0])
                if len(result) + len(raw) + len(b"</Events>") > MAX_WINDOWS_TRACE_BYTES:
                    raise EvidenceError("Windows archive selection exceeds the byte limit")
                result.extend(raw)
                count += 1
            finally:
                if handles[0] and not api.EvtClose(handles[0]):
                    raise EvidenceError("Cannot close a Windows archive event")
    finally:
        if not api.EvtClose(query):
            raise EvidenceError("Cannot close the Windows archive query")
    _remaining_ms(deadline)
    if not count:
        raise EvidenceError("No matching Windows archive events")
    result.extend(b"</Events>")
    return bytes(result)


def read_sysmon_xml(
    path: Path, *, include_registry_values: bool = False, include_collector_events: bool = False,
) -> bytes:
    """Read only an archived file. The caller holds its pin and lock throughout this call."""
    if sys.platform != "win32":
        raise EvidenceError("Windows archive rendering requires Windows")
    if (
        type(include_registry_values) is not bool or type(include_collector_events) is not bool
        or not isinstance(path, PureWindowsPath) or not path.is_absolute()
        or not re.fullmatch("[A-Za-z]:", path.drive) or path.suffix.lower() != ".evtx"
        or any(":" in part or "\0" in part or part.rstrip(" .") != part for part in path.parts[1:])
    ):
        raise EvidenceError("Choose an absolute local Windows archive file")
    import ctypes

    deadline = time.monotonic() + _TIMEOUT_SECONDS
    try:
        return _read(_wevtapi(), str(path), deadline, _query(include_registry_values, include_collector_events))
    except EvidenceError:
        raise
    except (OSError, ValueError, TypeError, AttributeError, OverflowError, ctypes.ArgumentError, expat.ExpatError):
        raise EvidenceError("Cannot read Windows archive records") from None
