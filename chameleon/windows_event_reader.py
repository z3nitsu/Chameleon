# SPDX-License-Identifier: GPL-3.0-or-later
"""Render bounded Sysmon XML from a pinned EVTX archive or the authorized local guest channel."""

from pathlib import Path, PureWindowsPath
import re
import sys
import time
from xml.parsers import expat

from .evidence_manifest import MAX_EVENT_BYTES, MAX_WINDOWS_TRACE_BYTES, MAX_WINDOWS_TRACE_EVENTS, EvidenceError
from .windows_sysmon import COLLECTOR_EVENT_IDS


_PROCESS_IDS = (1, 3, 5, 11, 12, 23, 26)
_SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
_QUERY_CHANNEL_FORWARD = 0x001 | 0x100  # EvtQueryChannelPath | EvtQueryForwardDirection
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


def _remaining_ms(deadline: float, source: str) -> int:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise EvidenceError(f"{source} read timed out")
    return min(1000, max(1, int(remaining * 1000)))


def _render(api, event: int, source: str) -> bytes:
    import ctypes
    from ctypes import wintypes as win

    # Each UTF-8 byte can account for at most one UTF-16 code unit, plus the terminator.
    capacity = 2 * (MAX_EVENT_BYTES + 1)
    buffer = ctypes.create_string_buffer(capacity)
    used, properties = win.DWORD(), win.DWORD()
    if not api.EvtRender(
        None, event, _RENDER_EVENT_XML, capacity, buffer, ctypes.byref(used), ctypes.byref(properties),
    ):
        raise EvidenceError(f"Cannot render a {source} record within the size limit")
    if not 2 < used.value <= capacity or used.value % 2:
        raise EvidenceError(f"Invalid {source} record size")
    text = buffer[:used.value].decode("utf-16-le")
    if not text.endswith("\0") or "\0" in text[:-1]:
        raise EvidenceError(f"Invalid {source} record terminator")
    raw = text[:-1].encode("utf-8")
    # Check one element per native handle without reserializing its XML or normalizing newlines.
    if len(raw) > MAX_EVENT_BYTES or not re.match(rb"<Event(?=[\t\r\n />])", raw) or b"<!" in raw or b"<?" in raw:
        raise EvidenceError(f"Invalid {source} event framing")
    expat.ParserCreate(encoding="UTF-8").Parse(raw, True)
    return raw


def _query(include_registry_values: bool, include_collector_events: bool, *, last_record: int | None = None) -> str:
    ids = _PROCESS_IDS
    if include_registry_values:
        ids += (13,)
    if include_collector_events:
        ids += COLLECTOR_EVENT_IDS
    events = " or ".join(f"EventID={kind}" for kind in sorted(ids))
    if last_record is not None and (type(last_record) is not int or not 0 < last_record < 2**53):
        raise EvidenceError("Invalid Sysmon export boundary")
    boundary = "" if last_record is None else f" and EventRecordID <= {last_record}"
    return f"*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and ({events}){boundary}]]"


def _events(api, query, deadline: float, source: str) -> bytes:
    import ctypes
    from ctypes import wintypes as win

    if not query:
        raise EvidenceError(f"Cannot query the {source}")
    try:
        result = bytearray(b"<Events>")
        count = 0
        while True:
            handles, returned = (win.HANDLE * 1)(), win.DWORD()
            try:
                if not api.EvtNext(query, 1, handles, _remaining_ms(deadline, source), 0, ctypes.byref(returned)):
                    if _last_error() == _NO_MORE_ITEMS and not handles[0] and not returned.value:
                        break
                    raise EvidenceError(f"Cannot enumerate the {source}")
                _remaining_ms(deadline, source)
                if returned.value != 1 or not handles[0]:
                    raise EvidenceError(f"Invalid {source} result")
                if count >= MAX_WINDOWS_TRACE_EVENTS:
                    raise EvidenceError(f"{source} selection exceeds the event limit")
                raw = _render(api, handles[0], source)
                if len(result) + len(raw) + len(b"</Events>") > MAX_WINDOWS_TRACE_BYTES:
                    raise EvidenceError(f"{source} selection exceeds the byte limit")
                result.extend(raw)
                count += 1
            finally:
                if handles[0] and not api.EvtClose(handles[0]):
                    raise EvidenceError(f"Cannot close a {source} event")
    finally:
        if not api.EvtClose(query):
            raise EvidenceError(f"Cannot close the {source} query")
    _remaining_ms(deadline, source)
    if not count:
        raise EvidenceError(f"No matching {source} events")
    result.extend(b"</Events>")
    return bytes(result)


def _read(query_text: str, *, archive: PureWindowsPath | None) -> bytes:
    import ctypes

    source = "Windows archive" if archive is not None else "Windows Sysmon channel"
    deadline = time.monotonic() + _TIMEOUT_SECONDS
    try:
        api = _wevtapi()
        _remaining_ms(deadline, source)
        if archive is None:
            query = api.EvtQuery(None, _SYSMON_CHANNEL, query_text, _QUERY_CHANNEL_FORWARD)
        else:
            query = api.EvtQuery(None, str(archive), query_text, _QUERY_FILE_FORWARD)
        return _events(api, query, deadline, source)
    except EvidenceError:
        raise
    except (OSError, ValueError, TypeError, AttributeError, OverflowError, ctypes.ArgumentError, expat.ExpatError):
        raise EvidenceError(f"Cannot read {source} records") from None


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
    return _read(_query(include_registry_values, include_collector_events), archive=path)


def read_guest_sysmon_xml(*, operator_authorized: bool, include_registry_values: bool = False) -> bytes:
    """Read the local guest's fixed channel, including collector health events, without changing it."""
    if sys.platform != "win32":
        raise EvidenceError("Reading the local Sysmon channel requires Windows")
    if operator_authorized is not True:
        raise EvidenceError("Reading the local Sysmon channel requires explicit operator authorization")
    if type(include_registry_values) is not bool:
        raise EvidenceError("Invalid Sysmon channel registry value option")
    return _read(_query(include_registry_values, True), archive=None)
