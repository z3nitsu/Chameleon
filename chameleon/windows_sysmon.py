# SPDX-License-Identifier: GPL-3.0-or-later
"""Project a pinned, single-process selection of Sysmon Event XML into offline evidence."""

from datetime import datetime
from hashlib import sha256
import re
from xml.etree.ElementTree import Element, TreeBuilder
from xml.parsers import expat

from .events import MAX_PID, Event, EventType
from .evidence_manifest import (
    MAX_EVENT_BYTES, MAX_WINDOWS_TRACE_BYTES, MAX_WINDOWS_TRACE_EVENTS, SYSMON_COLLECTOR, WINDOWS_TRACE, EvidenceError,
)


_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
_PROVIDER = "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"
_GUID = re.compile(r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}")
_SYSTEM_FIELDS = {
    "Provider", "EventID", "Version", "Level", "Task", "Opcode", "Keywords", "TimeCreated",
    "EventRecordID", "Correlation", "Execution", "Channel", "Computer", "Security",
}


def _number(value: str) -> int:
    if not re.fullmatch(r"0|[1-9][0-9]{0,15}", value):
        raise ValueError
    return int(value)


def _fields(record: Element, computer: str) -> tuple[int, int, dict[str, str]]:
    if [item.tag for item in record] != ["System", "EventData"]:
        raise ValueError
    system, data = record
    if system.attrib or data.attrib or any((node.text or "").strip() for node in (record, system, data)):
        raise ValueError
    if any((node.tail or "").strip() for node in record.iter()):
        raise ValueError
    header = {item.tag: item for item in system}
    if len(header) != len(system) or not header.keys() <= _SYSTEM_FIELDS:
        raise ValueError
    provider = header["Provider"]
    if (
        provider.get("Name") != "Microsoft-Windows-Sysmon" or provider.get("Guid", "").lower() != _PROVIDER
        or header["Channel"].text != "Microsoft-Windows-Sysmon/Operational" or header["Computer"].text != computer
        or any(header[key].attrib for key in ("EventID", "EventRecordID", "Channel", "Computer"))
    ):
        raise ValueError
    values = {}
    names = set()
    for item in data:
        key = item.get("Name", "")
        if (
            item.tag != "Data" or item.attrib.keys() != {"Name"} or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*", key)
            or key.lower() in names
        ):
            raise ValueError
        names.add(key.lower())
        values[key] = item.text or ""
    return _number(header["EventID"].text or ""), _number(header["EventRecordID"].text or ""), values


def _check_application(hashes: str, expected: str) -> None:
    seen = {}
    for pair in hashes.split(","):
        name, separator, value = pair.partition("=")
        if not separator or not re.fullmatch(r"[A-Za-z0-9]+", name) or not value or name.upper() in seen:
            raise ValueError
        seen[name.upper()] = value
    if not re.fullmatch(r"[A-Fa-f0-9]{64}", seen.get("SHA256", "")) or seen["SHA256"].lower() != expected:
        raise ValueError


def _operation(
    kind: int, sequence: int, fields: dict[str, str], views: dict[str, str],
) -> tuple[EventType, dict[str, object]]:
    if kind == 1:
        return EventType.PROCESS_START, {"parent_pid": _number(fields["ParentProcessId"]), "executable": fields["Image"]}
    if kind == 5:
        return EventType.PROCESS_EXIT, {}
    if kind == 3 and fields["Initiated"] == "true":
        return EventType.CONNECTION_ATTEMPT, {
            "protocol": fields["Protocol"], "destination_ip": fields["DestinationIp"],
            "destination_port": _number(fields["DestinationPort"]),
        }
    if kind == 11:
        return EventType.FILE_CREATE_OR_OVERWRITE, {"path": fields["TargetFilename"]}
    if kind in (23, 26):
        return EventType.FILE_DELETE, {"path": fields["TargetFilename"]}
    if kind == 12:
        operation = {"CreateKey": EventType.REGISTRY_KEY_CREATE, "DeleteKey": EventType.REGISTRY_KEY_DELETE}
        hive, subkey = fields["TargetObject"].split("\\", 1)
        resolved = {"HKLM": "HKEY_LOCAL_MACHINE", "HKU": "HKEY_USERS"}[hive]
        return operation[fields["EventType"]], {
            "key_path": resolved + "\\" + subkey, "view": views.pop(str(sequence)),
        }
    raise ValueError


def parse_sysmon(raw: bytes, context: dict) -> tuple[Event, ...]:
    """Strict input for a single process. Do not filter during bundle verification."""
    events, _ = _parse(raw, context, mixed=False)
    return events


def select_process(raw: bytes, context: dict) -> tuple[bytes, dict[int, tuple[int, int]], int]:
    """Keep the exact selected elements and their coordinates in the pinned source."""
    events, total = _parse(raw, context, mixed=True)
    ranges = {event.source_sequence: (event.raw_ref.offset, event.raw_ref.length) for event in events}
    records = (raw[offset:offset + length] for offset, length in ranges.values())
    return b"<Events>" + b"".join(records) + b"</Events>", ranges, total


def validate_selection_context(context: dict) -> tuple[str, str]:
    """Reject invalid identity and registry metadata before rendering or parsing."""
    computer, guid = context["computer"], context["root_process_guid"]
    if (
        not isinstance(computer, str) or not 1 <= len(computer) <= 255 or any(c.isspace() for c in computer)
        or not isinstance(guid, str) or not _GUID.fullmatch(guid) or not guid.strip("{}0-")
        or not isinstance(context["registry_views"], dict)
        or len(context["registry_views"]) > MAX_WINDOWS_TRACE_EVENTS
        or any(
            not isinstance(key, str) or not re.fullmatch(r"[1-9][0-9]{0,15}", key)
            or int(key) >= 2**53 or value not in ("32-bit", "64-bit", "shared")
            for key, value in context["registry_views"].items()
        )
    ):
        raise EvidenceError("Invalid Sysmon selection context")
    return computer, guid


def _parse(raw: bytes, context: dict, *, mixed: bool) -> tuple[tuple[Event, ...], int]:
    """Track record order and input limits across every process in the file."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_WINDOWS_TRACE_BYTES:
        raise EvidenceError("Invalid Sysmon selection size")
    if sha256(raw).hexdigest() != context["trace_sha256"]:
        raise EvidenceError("Windows trace does not match the expected SHA-256")
    computer, guid = validate_selection_context(context)
    views = context["registry_views"].copy()
    # No declarations, entity definitions, processing instructions or alternate encodings.
    if any(token in raw for token in (b"\0", b"<!", b"<?")):
        raise EvidenceError("Unsupported Sysmon XML framing")
    # Bound a single start tag before Expat constructs its attribute dictionary.
    if re.search(rb"<[^<>]{%d}" % MAX_EVENT_BYTES, raw):
        raise EvidenceError("Sysmon XML markup exceeds the event size limit")
    parser = expat.ParserCreate(encoding="UTF-8")
    builder = TreeBuilder()
    depth = offset = elements = 0
    previous = records = 0
    events: list[Event] = []
    identity = None

    def start(tag: str, attributes: dict[str, str]) -> None:
        nonlocal depth, offset, elements, builder
        depth += 1
        if depth == 1:
            if tag != "Events" or attributes:
                raise ValueError
            return
        if depth == 2:
            if tag != "Event" or attributes != {"xmlns": _NAMESPACE} or records >= MAX_WINDOWS_TRACE_EVENTS:
                raise ValueError
            offset = parser.CurrentByteIndex
            elements = 0
            builder = TreeBuilder()
        elif any(key == "xmlns" or ":" in key for key in attributes):
            raise ValueError
        elements += 1
        if depth > 4 or elements > 256 or len(attributes) > 16 or parser.CurrentByteIndex - offset >= MAX_EVENT_BYTES:
            raise ValueError
        builder.start(tag, attributes)

    def text(value: str) -> None:
        if depth >= 2:
            builder.data(value)
        elif value.strip():
            raise ValueError

    def end(tag: str) -> None:
        nonlocal depth, identity, previous, records
        depth -= 1
        if not depth:
            return
        builder.end(tag)
        if depth != 1:
            return
        closing = parser.CurrentByteIndex
        if not raw.startswith(b"</Event", closing):
            raise ValueError
        length = raw.index(b">", closing) + 1 - offset
        if length > MAX_EVENT_BYTES:
            raise ValueError
        kind, sequence, fields = _fields(builder.close(), computer)
        if not previous < sequence < 2**53:
            raise ValueError
        previous = sequence
        pid = _number(fields["ProcessId"])
        process = fields["ProcessGuid"].lower()
        if not _TIME.fullmatch(fields["UtcTime"]):
            raise ValueError
        if process != guid:
            # Only an explicit selection can discard a record. Never guess
            # its owner from the PID or from the event provider's own PID.
            if (
                not mixed or kind not in (1, 3, 5, 11, 12, 23, 26) or not _GUID.fullmatch(process)
                or not process.strip("{}0-") or not 1 <= pid <= MAX_PID or not fields["Image"].strip()
            ):
                raise ValueError
            datetime.fromisoformat(fields["UtcTime"])
            records += 1
            return
        if not events:
            if kind != 1 or fields["ParentProcessId"] == fields["ProcessId"]:
                raise ValueError
            _check_application(fields["Hashes"], context["application_sha256"])
            identity = pid, fields["Image"]
        elif kind == 1 or identity != (pid, fields["Image"]) or events[-1].event_type == EventType.PROCESS_EXIT:
            raise ValueError
        operation, details = _operation(kind, sequence, fields, views)
        events.append(Event.from_mapping({
            "schema_version": 1, "experiment_id": context["experiment_id"], "event_id": f"windows-{sequence}",
            "source_sequence": sequence, "event_type": operation.value, "payload": {"pid": pid, **details},
            "collector": SYSMON_COLLECTOR.to_dict(),
            "observed_at": {
                "clock_domain": "windows-guest", "basis": "utc", "timestamp": fields["UtcTime"].replace(" ", "T") + "Z",
            },
            "raw_ref": {"artifact_id": WINDOWS_TRACE, "offset": offset, "length": length},
        }))
        records += 1

    parser.StartElementHandler = start
    parser.CharacterDataHandler = text
    parser.EndElementHandler = end
    try:
        parser.Parse(raw, True)
    except (expat.ExpatError, KeyError, ValueError):
        raise EvidenceError(f"Invalid Sysmon selection near record {records + 1}") from None
    if not events or views:
        raise EvidenceError("Empty Sysmon selection or unused registry views")
    return tuple(events), records
