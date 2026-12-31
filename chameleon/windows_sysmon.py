# SPDX-License-Identifier: GPL-3.0-or-later
"""Discover reviewed processes and project pinned Sysmon XML into offline evidence."""

from bisect import bisect_left, bisect_right
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from hashlib import sha256
import re
from xml.etree.ElementTree import Element, TreeBuilder
from xml.parsers import expat

from .events import MAX_PID, ConnectionAttempt, Event, EventType, FileActivity, ProcessStart
from .evidence_manifest import (
    MAX_EVENT_BYTES, MAX_WINDOWS_TRACE_BYTES, MAX_WINDOWS_TRACE_EVENTS, SYSMON_COLLECTOR, WINDOWS_TRACE, EvidenceError,
    _SHA256,
)


_NAMESPACE = "http://schemas.microsoft.com/win/2004/08/events/event"
COLLECTOR_POLICY = "sysmon-v1"
PROFILE_POLICY = "sysmon-v2"
INITIAL_PAIR_POLICY = "sysmon-v3"
_COLLECTOR_FIELDS = {
    4: {"UtcTime", "State", "Version", "SchemaVersion"},
    16: {"UtcTime", "Configuration", "ConfigurationFileHash"},
    255: {"UtcTime", "ID", "Description"},
}
COLLECTOR_EVENT_IDS = tuple(_COLLECTOR_FIELDS)
_CollectorVisitor = Callable[[int, int, dict[str, str]], None]
_PROVIDER = "{5770385f-c22a-43e0-bf4c-06f5698ffbd9}"
_GUID = re.compile(r"\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}")
_SYSTEM_FIELDS = {
    "Provider", "EventID", "Version", "Level", "Task", "Opcode", "Keywords", "TimeCreated",
    "EventRecordID", "Correlation", "Execution", "Channel", "Computer", "Security",
}
# A case variant must never turn a contradictory optional field into missing evidence.
_DATA_NAMES = {name.lower(): name for name in (
    "UtcTime", "ProcessGuid", "ProcessId", "Image", "ParentProcessGuid", "ParentProcessId",
    "Hashes", "CommandLine", "CurrentDirectory", "Initiated", "Protocol", "SourceIp", "SourcePort",
    "SourceIsIpv6", "DestinationIp", "DestinationPort", "DestinationIsIpv6", "TargetFilename",
    "EventType", "TargetObject", "IsExecutable",
)}
_REGISTRY_OPERATIONS = {
    (12, "CreateKey"): EventType.REGISTRY_KEY_CREATE,
    (12, "DeleteKey"): EventType.REGISTRY_KEY_DELETE,
    (12, "DeleteValue"): EventType.REGISTRY_VALUE_DELETE,
    (13, "SetValue"): EventType.REGISTRY_VALUE_SET,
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
        folded = key.lower()
        if (
            item.tag != "Data" or item.attrib.keys() != {"Name"} or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]*", key)
            or folded in names or _DATA_NAMES.get(folded, key) != key
        ):
            raise ValueError
        names.add(folded)
        values[key] = item.text or ""
    return _number(header["EventID"].text or ""), _number(header["EventRecordID"].text or ""), values


def _recorded_sha256(hashes: str) -> str | None:
    if hashes in ("", "-"):
        return None
    seen = {}
    for pair in hashes.split(","):
        name, separator, value = pair.partition("=")
        if not separator or not re.fullmatch(r"[A-Za-z0-9]+", name) or not value or name.upper() in seen:
            raise ValueError
        seen[name.upper()] = value
    if "SHA256" not in seen:
        return None
    if not re.fullmatch(r"[A-Fa-f0-9]{64}", seen["SHA256"]):
        raise ValueError
    return seen["SHA256"].lower()


def _registry_target(kind: int, fields: dict[str, str]) -> tuple[EventType, str, str]:
    operation = _REGISTRY_OPERATIONS[kind, fields["EventType"]]
    hive, subkey = fields["TargetObject"].split("\\", 1)
    if not subkey:
        raise ValueError
    return operation, {"HKLM": "HKEY_LOCAL_MACHINE", "HKU": "HKEY_USERS"}[hive], subkey


def _operation(
    kind: int, sequence: int, fields: dict[str, str], views: dict[str, str], value_names: dict[str, str],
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
    if kind == 3 and fields["Initiated"] == "false":
        for side in ("Source", "Destination"):
            flag = side + "IsIpv6"
            if flag in fields and fields[flag] != ("true" if ":" in fields[side + "Ip"] else "false"):
                raise ValueError
        return EventType.CONNECTION_INBOUND, {
            "protocol": fields["Protocol"], "source_ip": fields["SourceIp"],
            "source_port": _number(fields["SourcePort"]), "destination_ip": fields["DestinationIp"],
            "destination_port": _number(fields["DestinationPort"]),
        }
    if kind == 11:
        return EventType.FILE_CREATE_OR_OVERWRITE, {"path": fields["TargetFilename"]}
    if kind in (23, 26):
        return EventType.FILE_DELETE, {"path": fields["TargetFilename"]}
    if kind in (12, 13):
        operation, resolved, subkey = _registry_target(kind, fields)
        details: dict[str, object] = {"view": views.pop(str(sequence))}
        if operation in (EventType.REGISTRY_VALUE_SET, EventType.REGISTRY_VALUE_DELETE):
            # Value names can contain backslashes. Only the recorded name disambiguates the boundary.
            name = value_names.pop(str(sequence))
            suffix = "\\" + (name or "(Default)")
            if not subkey.endswith(suffix):
                raise ValueError
            subkey = subkey.removesuffix(suffix)
            details["value_name"] = name
        details["key_path"] = resolved + "\\" + subkey
        return operation, details
    raise ValueError


def parse_sysmon(
    raw: bytes, context: dict, *, invocation: dict[str, str] | None = None,
) -> tuple[Event, ...]:
    """Strict input for a single process. Do not filter during bundle verification."""
    events, _ = _parse(raw, context, mixed=False, invocation=invocation)
    return events


def _invocation_status(fields: dict[str, str], invocation: dict[str, str]) -> str:
    status = "matching"
    for name in ("Image", "CommandLine", "CurrentDirectory"):
        observed = fields.get(name, "")
        if observed.strip() in ("", "-"):
            status = "incomplete"
        elif observed != invocation[name]:
            return "different"
    return status


def _check_invocation(fields: dict[str, str], invocation: dict[str, str]) -> None:
    if _invocation_status(fields, invocation) != "matching":
        raise EvidenceError("The selected Sysmon start does not match the reviewed Windows invocation")


def _retained_fields(raw: bytes, event: Event, identity: tuple[str, str], *kinds: int) -> dict[str, str]:
    """Recover fields omitted by normalization from one verified, bounded event range."""
    computer, guid = identity
    if (
        event.collector != SYSMON_COLLECTOR or event.event_id != f"windows-{event.source_sequence}"
        or event.raw_ref.artifact_id != WINDOWS_TRACE or not 0 < len(raw) == event.raw_ref.length <= MAX_EVENT_BYTES
        or not isinstance(event.payload, (ProcessStart, ConnectionAttempt, FileActivity))
    ):
        raise EvidenceError("Invalid retained Sysmon record")

    records: list[_Record] = []
    if _walk_xml(b"<Events>" + raw + b"</Events>", computer, records.append) != 1:
        raise EvidenceError("Expected one retained Sysmon record")
    record = records[0]
    if (
        record.kind not in kinds or record.sequence != event.source_sequence or record.process != guid
        or record.pid != event.payload.pid or record.length != len(raw)
    ):
        raise EvidenceError("Retained Sysmon record does not match the verified event")
    return record.fields


def check_start_record(raw: bytes, start: Event, context: dict, invocation: dict[str, str]) -> dict[str, str]:
    """Check a retained process start and return optional private launch observations."""
    if start.event_type != EventType.PROCESS_START or not isinstance(start.payload, ProcessStart):
        raise EvidenceError("Invalid retained Sysmon process start")
    fields = _retained_fields(raw, start, validate_selection_context(context), 1)
    try:
        digest = _recorded_sha256(fields["Hashes"])
    except (KeyError, ValueError):
        raise EvidenceError("Invalid retained Sysmon application hash") from None
    if fields.get("Image") != start.payload.executable or digest != context["application_sha256"]:
        raise EvidenceError("Retained Sysmon application does not match the selected process")
    _check_invocation(fields, invocation)
    # _fields enforces uniqueness ignoring case. Retain extension fields from older
    # records regardless of their capitalization, without changing the sealed XML.
    names = {"user": "User", "integritylevel": "IntegrityLevel"}
    return {names[key.lower()]: value for key, value in fields.items()
            if key.lower() in names and value.strip() not in ("", "-")}


def retained_deletion_facts(
    raw: bytes, event: Event, identity: tuple[str, str],
) -> tuple[str | None, bool | None]:
    """Read the optional target digest and executable flag from one verified deletion."""
    if event.event_type != EventType.FILE_DELETE or not isinstance(event.payload, FileActivity):
        raise EvidenceError("Invalid retained Sysmon file deletion")
    fields = _retained_fields(raw, event, identity, 23, 26)
    if fields.get("TargetFilename") != event.payload.path:
        raise EvidenceError("Retained Sysmon deletion does not match the verified target")
    flag = fields.get("IsExecutable")
    if flag not in (None, "true", "false"):
        raise EvidenceError("Invalid retained Sysmon deletion executable flag")
    try:
        digest = _recorded_sha256(fields.get("Hashes", ""))
    except ValueError:
        raise EvidenceError("Invalid retained Sysmon deletion hashes") from None
    return digest, None if flag is None else flag == "true"


def retained_attempt_fields(raw: bytes, event: Event, identity: tuple[str, str]) -> dict[str, str]:
    """Read the source endpoint and address-family flags of a verified outgoing connection."""
    if event.event_type != EventType.CONNECTION_ATTEMPT or not isinstance(event.payload, ConnectionAttempt):
        raise EvidenceError("Invalid retained Sysmon connection attempt")
    fields = _retained_fields(raw, event, identity, 3)
    if fields.get("Initiated") != "true":
        raise EvidenceError("Expected an outgoing Sysmon connection")
    return fields


def validate_collector_pin(pin: object) -> None:
    if type(pin) is not str or not _SHA256.fullmatch(pin):
        raise EvidenceError("Expected a Sysmon collector window and pinned configuration SHA-256")


def validate_profile_options(
    pin: str | None, check_window: bool, accept_initial_pair: bool, report_final_profile: bool = False,
    report_collector_errors: bool = False,
) -> None:
    if type(report_collector_errors) is not bool or (report_collector_errors and not check_window):
        raise EvidenceError("Reporting Sysmon errors requires a collector window")
    if type(accept_initial_pair) is not bool or (accept_initial_pair and pin is None):
        raise EvidenceError("An initial Sysmon pair requires the pinned configuration")
    if type(report_final_profile) is not bool or (report_final_profile and pin is None):
        raise EvidenceError("A final Sysmon profile requires the pinned configuration")
    if pin is not None:
        if not check_window:
            raise EvidenceError("A Sysmon configuration check requires a collector window")
        validate_collector_pin(pin)


@dataclass(slots=True)
class _RecordedProfile:
    """Latest collector observations in channel order, shared by lookup and selection."""

    status: str = "missing-service-start"
    service_sequence: int | None = None
    configuration_sequence: int | None = None
    _initial_time: datetime | None = None

    def snapshot(self) -> dict[str, object]:
        return {"status": self.status, "service_sequence": self.service_sequence,
                "configuration_sequence": self.configuration_sequence}

    def observe(self, kind: int, sequence: int, fields: dict[str, str], pin: str, accept_initial_pair: bool) -> None:
        # Installation can record the profile just before the first service start.
        # Require absolute record IDs, even when the saved query omits other records.
        initial, self._initial_time = self._initial_time, None
        if accept_initial_pair and kind == 16 and sequence == 1:
            if fields["ConfigurationFileHash"].lower() == "sha256=" + pin:
                self._initial_time = datetime.fromisoformat(fields["UtcTime"])
            return
        # Every service transition or error invalidates earlier configuration evidence.
        if kind != 16:
            started = kind == 4 and fields["State"] == "Started"
            self.service_sequence = sequence if started else None
            self.configuration_sequence = None
            self.status = "missing-configuration" if started else "missing-service-start"
            if initial is not None and started and sequence == 2:
                elapsed = datetime.fromisoformat(fields["UtcTime"]) - initial
                if timedelta(0) <= elapsed <= timedelta(seconds=1):
                    self.configuration_sequence = 1
                    self.status = "matching"
        elif self.service_sequence is not None:
            self.configuration_sequence = sequence
            digest = fields["ConfigurationFileHash"].lower()
            if not re.fullmatch("sha256=[0-9a-f]{64}", digest):
                self.status = "unverified-configuration"
            else:
                self.status = "matching" if digest == "sha256=" + pin else "different-configuration"


@dataclass(frozen=True, slots=True)
class Prelaunch:
    """Independently retained lookup fields for the same saved query before launch."""

    source_records: int
    rendered_xml_sha256: str

    @classmethod
    def from_mapping(cls, value: object) -> "Prelaunch":
        if (
            type(value) is not dict or value.keys() != {"source_records", "rendered_xml_sha256"}
            or type(value["source_records"]) is not int or not 2 <= value["source_records"] < MAX_WINDOWS_TRACE_EVENTS
            or type(value["rendered_xml_sha256"]) is not str or not _SHA256.fullmatch(value["rendered_xml_sha256"])
        ):
            raise EvidenceError("Invalid Sysmon prelaunch record count or rendering digest")
        return cls(**value)


@dataclass(slots=True)
class CollectorWindow:
    """Record boundaries use channel sequence numbers, independent of the guest clock."""

    start_sequence: int | None = None
    exit_sequence: int | None = None
    outside_records: int = 0
    collector_config_sha256: str | None = None
    accept_initial_pair: bool = False
    prelaunch: Prelaunch | None = None
    _matched_prefix: bool = field(default=False, init=False)
    profile: _RecordedProfile = field(default_factory=_RecordedProfile, init=False)

    def __post_init__(self) -> None:
        validate_profile_options(self.collector_config_sha256, True, self.accept_initial_pair)
        if self.prelaunch is not None and self.collector_config_sha256 is None:
            raise EvidenceError("A Sysmon prelaunch check requires a pinned configuration")

    def check_prefix(self, raw: bytes, count: int, end: int) -> None:
        if self.prelaunch is None or count != self.prelaunch.source_records:
            return
        # Each native record starts at '<Event'. Include any trailing whitespace from the previous handle.
        digest = sha256(memoryview(raw)[:end])
        digest.update(b"</Events>")
        if digest.hexdigest() != self.prelaunch.rendered_xml_sha256 or self.profile.status != "matching":
            raise EvidenceError("The archive does not reproduce the matching Sysmon prelaunch profile and records")
        self._matched_prefix = True

    def observe(self, kind: int, sequence: int, fields: dict[str, str]) -> None:
        if self._matched_prefix:
            raise EvidenceError("Sysmon collector change or error after the prelaunch check")
        if self.start_sequence is not None and self.exit_sequence is None:
            raise EvidenceError(f"Sysmon collector change or error during the selected process at record {sequence}")
        self.outside_records += 1
        if self.collector_config_sha256 is not None and self.exit_sequence is None:
            self.profile.observe(kind, sequence, fields, self.collector_config_sha256, self.accept_initial_pair)

    def start(self, sequence: int) -> None:
        if self.prelaunch is not None and not self._matched_prefix:
            raise EvidenceError("Selected Sysmon start must follow the verified prelaunch records")
        if self.collector_config_sha256 is not None and self.profile.status != "matching":
            raise EvidenceError("Missing Sysmon service start and matching configuration before the selected process")
        self.start_sequence = sequence

    def receipt(self) -> dict[str, object]:
        result: dict[str, object] = {
            "policy": COLLECTOR_POLICY, "start_sequence": self.start_sequence,
            "exit_sequence": self.exit_sequence, "outside_records": self.outside_records,
        }
        if self.collector_config_sha256 is not None:
            result.update(policy=INITIAL_PAIR_POLICY if self.accept_initial_pair else PROFILE_POLICY,
                          collector_config_sha256=self.collector_config_sha256,
                          service_sequence=self.profile.service_sequence,
                          configuration_sequence=self.profile.configuration_sequence)
        if self.prelaunch is not None:
            result["prelaunch"] = asdict(self.prelaunch)
        return result


def check_trial_window(
    raw: bytes, *, experiment_id: str, computer: str, trace_sha256: str, application_sha256: str, invocation: dict[str, str],
    collector_config_sha256: str, accept_initial_pair: bool, prelaunch: Prelaunch,
    dispatch_generation: tuple[int, str] | None = None,
) -> tuple[int, dict[str, object]]:
    """Check the sole planned start before an operator supplies process and registry metadata."""
    window = CollectorWindow(
        collector_config_sha256=collector_config_sha256, accept_initial_pair=accept_initial_pair, prelaunch=prelaunch,
    )
    seen = set()
    launch: _Record | None = None

    def observe(record: _Record) -> None:
        nonlocal launch
        if record.kind == 1:
            digest = _recorded_sha256(record.fields.get("Hashes", ""))
            if (digest is None or (launch is not None and record.process == launch.process)
                    or (digest == application_sha256 and (launch is not None or record.process in seen))):
                raise EvidenceError("Ambiguous application start in the Sysmon trial records")
            if digest == application_sha256:
                _check_invocation(record.fields, invocation)
                if dispatch_generation is not None and dispatch_generation != (record.pid, record.fields["UtcTime"]):
                    raise EvidenceError("The Sysmon start differs from the Windows dispatch process")
                window.start(record.sequence)
                launch = record
        elif launch is not None and record.process == launch.process:
            if (window.exit_sequence is not None or record.pid != launch.pid
                    or record.fields["Image"] != launch.fields["Image"]):
                raise EvidenceError("Inconsistent Windows trial process lifetime")
            if record.kind == 5:
                window.exit_sequence = record.sequence
        if launch is not None and record.process == launch.process:
            if record.kind in (12, 13):
                # Registry views and value names require independent operator metadata.
                _registry_target(record.kind, record.fields)
            else:
                _event(record, experiment_id, {}, {})
        seen.add(record.process)

    count = _walk(raw, computer, trace_sha256, observe, collector=window.observe, before_record=window.check_prefix)
    if launch is None:
        raise EvidenceError("No planned Windows trial start was recorded")
    return count, window.receipt()


def select_process(
    raw: bytes, context: dict, *, window: CollectorWindow | None = None,
) -> tuple[bytes, dict[int, tuple[int, int]], int]:
    """Keep the exact selected elements and their coordinates in the pinned source."""
    if window is not None and window != CollectorWindow(
        collector_config_sha256=window.collector_config_sha256, accept_initial_pair=window.accept_initial_pair,
        prelaunch=window.prelaunch,
    ):
        raise EvidenceError("Use a new collector window for each Windows selection")
    events, total = _parse(raw, context, mixed=True, window=window)
    ranges = {event.source_sequence: (event.raw_ref.offset, event.raw_ref.length) for event in events}
    records = (raw[offset:offset + length] for offset, length in ranges.values())
    return b"<Events>" + b"".join(records) + b"</Events>", ranges, total


def validate_computer(computer: str) -> None:
    if not isinstance(computer, str) or not 1 <= len(computer) <= 255 or any(c.isspace() for c in computer):
        raise EvidenceError("Invalid Sysmon selection context")


def validate_selection_context(context: dict) -> tuple[str, str]:
    """Reject invalid identity and registry metadata before rendering or parsing."""
    computer, guid = context["computer"], context["root_process_guid"]
    names = context.get("registry_value_names", {})
    validate_computer(computer)
    if (
        not isinstance(guid, str) or not _GUID.fullmatch(guid) or not guid.strip("{}0-")
        or not isinstance(context["registry_views"], dict)
        or len(context["registry_views"]) > MAX_WINDOWS_TRACE_EVENTS
        or not isinstance(names, dict) or not names.keys() <= context["registry_views"].keys()
        or any(not isinstance(name, str) for name in names.values())
        or any(
            not isinstance(key, str) or not re.fullmatch(r"[1-9][0-9]{0,15}", key)
            or int(key) >= 2**53 or value not in ("32-bit", "64-bit", "shared")
            for key, value in context["registry_views"].items()
        )
    ):
        raise EvidenceError("Invalid Sysmon selection context")
    return computer, guid


@dataclass(frozen=True, slots=True)
class _Record:
    kind: int
    sequence: int
    fields: dict[str, str]
    pid: int
    process: str
    offset: int
    length: int

    def check_identity(self) -> None:
        if (
            self.kind not in (1, 3, 5, 11, 12, 13, 23, 26) or not _GUID.fullmatch(self.process)
            or not self.process.strip("{}0-") or not 1 <= self.pid <= MAX_PID or self.fields["Image"].strip() in ("", "-")
        ):
            raise ValueError
        if self.kind == 1:
            parent = self.fields.get("ParentProcessGuid", "").lower()
            if parent not in ("", "-") and (not _GUID.fullmatch(parent) or parent == self.process):
                raise ValueError
            if "ParentProcessId" in self.fields:
                pid = _number(self.fields["ParentProcessId"])
                if pid > MAX_PID or pid == self.pid:
                    raise ValueError
        datetime.fromisoformat(self.fields["UtcTime"])


def _walk(
    raw: bytes, computer: str, trace_sha256: str, visit: Callable[[_Record], None],
    *, collector: _CollectorVisitor | None = None, before_record: Callable[[bytes, int, int], None] | None = None,
) -> int:
    """Apply bounds, provider and record ordering checks to every input record."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_WINDOWS_TRACE_BYTES:
        raise EvidenceError("Invalid Sysmon selection size")
    if sha256(raw).hexdigest() != trace_sha256:
        raise EvidenceError("Windows trace does not match the expected SHA-256")
    return _walk_xml(raw, computer, visit, collector=collector, before_record=before_record)


def _walk_xml(
    raw: bytes, computer: str, visit: Callable[[_Record], None], *, collector: _CollectorVisitor | None = None,
    before_record: Callable[[bytes, int, int], None] | None = None,
) -> int:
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
            if before_record is not None:
                before_record(raw, records, offset)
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
        nonlocal depth, previous, records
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
        if not _TIME.fullmatch(fields["UtcTime"]):
            raise ValueError
        if collector is not None and kind in _COLLECTOR_FIELDS:
            # These records describe the collector on this computer, without a process GUID.
            if fields.keys() != _COLLECTOR_FIELDS[kind]:
                raise ValueError
            datetime.fromisoformat(fields["UtcTime"])
            collector(kind, sequence, fields)
            records += 1
            return
        pid = _number(fields["ProcessId"])
        process = fields["ProcessGuid"].lower()
        record = _Record(kind, sequence, fields, pid, process, offset, length)
        record.check_identity()
        visit(record)
        records += 1

    parser.StartElementHandler = start
    parser.CharacterDataHandler = text
    parser.EndElementHandler = end
    try:
        parser.Parse(raw, True)
    except EvidenceError:
        raise
    except (expat.ExpatError, KeyError, ValueError):
        raise EvidenceError(f"Invalid Sysmon selection near record {records + 1}") from None
    return records


def _event(record: _Record, experiment_id: str, views: dict[str, str], value_names: dict[str, str]) -> Event:
    operation, details = _operation(record.kind, record.sequence, record.fields, views, value_names)
    return Event.from_mapping({
        "schema_version": 1, "experiment_id": experiment_id, "event_id": f"windows-{record.sequence}",
        "source_sequence": record.sequence, "event_type": operation.value, "payload": {"pid": record.pid, **details},
        "collector": SYSMON_COLLECTOR.to_dict(),
        "observed_at": {
            "clock_domain": "windows-guest", "basis": "utc", "timestamp": record.fields["UtcTime"].replace(" ", "T") + "Z",
        },
        "raw_ref": {"artifact_id": WINDOWS_TRACE, "offset": record.offset, "length": record.length},
    })


def _parse(
    raw: bytes, context: dict, *, mixed: bool, invocation: dict[str, str] | None = None,
    window: CollectorWindow | None = None,
) -> tuple[tuple[Event, ...], int]:
    computer, guid = validate_selection_context(context)
    views = context["registry_views"].copy()
    value_names = context.get("registry_value_names", {}).copy()
    events: list[Event] = []
    identity = None

    def collect(record: _Record) -> None:
        nonlocal identity
        kind, sequence, fields, pid = record.kind, record.sequence, record.fields, record.pid
        if record.process != guid:
            # Only explicit selection can discard records. PIDs may be reused.
            if not mixed:
                raise ValueError
            if kind == 1 and window is not None and window.prelaunch is not None:
                other = _recorded_sha256(fields.get("Hashes", ""))
                if other is None or other == context["application_sha256"]:
                    raise EvidenceError("Ambiguous application start in the Sysmon prelaunch or trial records")
            return
        if not events:
            if kind != 1:
                raise ValueError
            digest = _recorded_sha256(fields["Hashes"])
            if digest is None or digest != context["application_sha256"]:
                raise ValueError
            if invocation is not None:
                _check_invocation(fields, invocation)
            identity = pid, fields["Image"]
        elif kind == 1 or identity != (pid, fields["Image"]) or events[-1].event_type == EventType.PROCESS_EXIT:
            raise ValueError
        events.append(_event(record, context["experiment_id"], views, value_names))

        if window is not None:
            if kind == 1:
                window.start(sequence)
            elif kind == 5:
                window.exit_sequence = sequence

    records = _walk(raw, computer, context["trace_sha256"], collect, collector=window.observe if window else None,
                    before_record=window.check_prefix if window and window.prelaunch else None)
    if not events or views or value_names:
        raise EvidenceError("Empty Sysmon selection or unused registry metadata")
    return tuple(events), records


@dataclass(slots=True)
class _Candidate:
    root_process_guid: str
    pid: int
    start_sequence: int
    utc_time: str
    exit_sequence: int | None = None
    registry_sequences: list[int] = field(default_factory=list)


def find_processes(
    raw: bytes, *, computer: str, trace_sha256: str, application_sha256: str,
    invocation: dict[str, str] | None = None, rendered: bool = False,
    check_collector_window: bool = False, collector_config_sha256: str | None = None,
    accept_initial_pair: bool = False, report_final_profile: bool = False,
    report_collector_errors: bool = False,
) -> dict[str, object]:
    """List matching starts without returning unrelated paths, arguments or record bodies."""
    validate_computer(computer)
    if type(check_collector_window) is not bool or (check_collector_window and rendered is not True):
        raise EvidenceError("Collector window checks require a rendered Windows archive")
    validate_profile_options(collector_config_sha256, check_collector_window, accept_initial_pair,
                             report_final_profile, report_collector_errors)
    if type(application_sha256) is not str or not re.fullmatch("[0-9a-f]{64}", application_sha256):
        raise EvidenceError("Invalid Windows application digest")
    seen: set[str] = set()
    matches: dict[str, _Candidate] = {}
    launches: dict[str, dict[str, object]] = {}
    images: dict[str, str] = {}
    profile = _RecordedProfile()
    missing = 0

    def observe(record: _Record) -> None:
        nonlocal missing
        process, fields = record.process, record.fields
        if record.kind == 1:
            if process in seen or "ParentProcessId" not in fields:
                raise ValueError
            digest = _recorded_sha256(fields.get("Hashes", ""))
            if digest is None:
                missing += 1
            elif digest == application_sha256:
                matches[process] = _Candidate(process, record.pid, record.sequence, fields["UtcTime"])
                images[process] = fields["Image"]
                if invocation is not None:
                    ref = "rendered_xml_ref" if rendered else "source_ref"
                    launches[process] = {
                        "invocation_status": _invocation_status(fields, invocation),
                        ref: {"offset": record.offset, "length": record.length},
                    }
                if collector_config_sha256 is not None:
                    launches.setdefault(process, {})["profile_at_start"] = profile.snapshot()
        elif process in matches:
            match = matches[process]
            if match.exit_sequence is not None or match.pid != record.pid or fields["Image"] != images[process]:
                raise ValueError
            if record.kind == 5:
                match.exit_sequence = record.sequence
            elif record.kind in (12, 13):
                match.registry_sequences.append(record.sequence)
        seen.add(process)

    signals: list[int] = []
    error_count = 0
    first_error = last_error = None

    def signal(kind: int, sequence: int, fields: dict[str, str]) -> None:
        nonlocal error_count, first_error, last_error
        signals.append(sequence)
        if report_collector_errors and kind == 255:
            if not error_count:
                first_error = sequence
            last_error = sequence
            error_count += 1
        if collector_config_sha256 is not None:
            profile.observe(kind, sequence, fields, collector_config_sha256, accept_initial_pair)

    count = _walk(raw, computer, trace_sha256, observe, collector=signal if check_collector_window else None)
    if not count:
        raise EvidenceError("No Sysmon records to inspect")
    candidates = []
    for guid, row in matches.items():
        candidate = asdict(row) | launches.get(guid, {})
        if check_collector_window:
            # Record order is strict. An event may interrupt several overlapping processes.
            end = len(signals) if row.exit_sequence is None else bisect_left(signals, row.exit_sequence)
            candidate["collector_interruptions"] = end - bisect_right(signals, row.start_sequence)
        candidates.append(candidate)
    result = {"source_records": count, "starts_without_sha256": missing, "candidates": candidates}
    if check_collector_window:
        result["collector_records"] = len(signals)
    if report_final_profile:
        result["profile_at_end"] = profile.snapshot()
    if report_collector_errors:
        result["collector_errors"] = {
            "count": error_count, "first_sequence": first_error, "last_sequence": last_error,
        }
    return result
