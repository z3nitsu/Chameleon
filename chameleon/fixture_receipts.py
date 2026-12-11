# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode statements emitted by the reviewed fixtures from raw stdout bytes.

Receipt completeness describes the supplied byte stream. A statement retains
its fixture origin even when it conforms to the expected receipt sequence.
"""

from dataclasses import dataclass
from enum import StrEnum
from typing import ClassVar

from .config import ConfigurationError, decode_json_object
from .events import RawReference
from .evidence_manifest import artifact_id as validate_artifact_id


MAX_RECEIPT_LINE_BYTES = 512
MAX_FIXTURE_STDOUT_BYTES = 7 * MAX_RECEIPT_LINE_BYTES
SCHEMA_VERSION = 1


class FixtureId(StrEnum):
    BLACKOUT = "blackout-smoke"
    BLACKOUT_QUIET = "blackout-quiet"
    NETWORK = "network-smoke"


class ReceiptStatus(StrEnum):
    MISSING = "missing"
    INCOMPLETE = "incomplete"
    INVALID = "invalid"
    COMPLETE = "complete"


class ReceiptEvent(StrEnum):
    FILE_CREATED = "file_created"
    FILE_MODIFIED = "file_modified"
    FILE_DELETED = "file_deleted"
    CHILD_COMPLETED = "child_completed"
    CHILD_RECEIPT_INVALID = "child_receipt_invalid"
    CHILD_EXITED = "child_exited"
    FIXTURE_ERROR = "fixture_error"
    PARENT_COMPLETED = "parent_completed"
    DNS_REPLY = "dns_reply"
    HTTP_REPLY = "http_reply"
    FIXTURE_COMPLETED = "fixture_completed"
    INVALID_ARGUMENTS = "invalid_arguments"


class ProbeOutcome(StrEnum):
    OBSERVED = "observed"
    UNAVAILABLE = "unavailable"


class ReceiptIssueCode(StrEnum):
    INVALID_JSON = "invalid-json"
    INVALID_SCHEMA = "invalid-schema"
    UNEXPECTED_RECEIPT = "unexpected-receipt"
    TRUNCATED_LINE = "truncated-line"
    MISSING_TERMINAL = "missing-terminal"
    LINE_LIMIT = "line-limit"


@dataclass(frozen=True, slots=True)
class FixtureReceipt:
    source: ClassVar[str] = "fixture"
    schema_version: ClassVar[int] = SCHEMA_VERSION

    fixture_id: FixtureId
    event: ReceiptEvent
    raw_ref: RawReference
    name: str | None = None
    outcome: ProbeOutcome | None = None
    rcode: int | None = None
    status_code: int | None = None
    error: str | None = None
    exit_code: int | None = None
    error_type: str | None = None

    def to_dict(self) -> dict[str, object]:
        data: dict[str, object] = {
            "schema_version": self.schema_version,
            "source": self.source,
            "fixture_id": self.fixture_id.value,
            "event": self.event.value,
            "raw_ref": self.raw_ref.to_dict(),
        }
        data.update({
            name: value for name, value in (
                ("name", self.name),
                ("outcome", self.outcome.value if self.outcome is not None else None),
                ("rcode", self.rcode),
                ("status_code", self.status_code),
                ("error", self.error),
                ("exit_code", self.exit_code),
                ("error_type", self.error_type),
            ) if value is not None
        })
        return data


@dataclass(frozen=True, slots=True)
class ReceiptIssue:
    code: ReceiptIssueCode
    raw_ref: RawReference | None = None

    def to_dict(self) -> dict[str, object]:
        return {"code": self.code.value, "raw_ref": self.raw_ref.to_dict() if self.raw_ref is not None else None}


@dataclass(frozen=True, slots=True)
class FixtureReceiptReport:
    fixture_id: FixtureId
    artifact_id: str
    status: ReceiptStatus
    receipts: tuple[FixtureReceipt, ...]
    issues: tuple[ReceiptIssue, ...]

    @property
    def reported_exit_code(self) -> int | None:
        """Return the fixture's own terminal claim for a complete receipt stream."""
        return self.receipts[-1].exit_code if self.status is ReceiptStatus.COMPLETE else None

    def to_dict(self) -> dict[str, object]:
        return {
            "schema_version": SCHEMA_VERSION,
            "source": FixtureReceipt.source,
            "fixture_id": self.fixture_id.value,
            "artifact_id": self.artifact_id,
            "status": self.status.value,
            "receipts": [receipt.to_dict() for receipt in self.receipts],
            "issues": [issue.to_dict() for issue in self.issues],
            "reported_exit_code": self.reported_exit_code,
        }


_BASE_FIELDS = {"schema_version", "source", "fixture_id", "event"}
_FILE_EVENTS = {ReceiptEvent.FILE_CREATED, ReceiptEvent.FILE_MODIFIED, ReceiptEvent.FILE_DELETED}
_TERMINAL_EVENTS = {ReceiptEvent.INVALID_ARGUMENTS, ReceiptEvent.PARENT_COMPLETED, ReceiptEvent.FIXTURE_COMPLETED}
_NETWORK_SEQUENCE = (ReceiptEvent.DNS_REPLY, ReceiptEvent.HTTP_REPLY, ReceiptEvent.FIXTURE_COMPLETED)
_UNAVAILABLE_REASONS = ("timeout", "socket-error", "invalid-reply")
_FIXTURE_ERRORS = (
    "BlockingIOError", "BrokenPipeError", "ChildProcessError", "ConnectionAbortedError",
    "ConnectionError", "ConnectionRefusedError", "ConnectionResetError", "FileExistsError",
    "FileNotFoundError", "InterruptedError", "IsADirectoryError", "NotADirectoryError", "OSError",
    "PermissionError", "ProcessLookupError", "TimeoutError", "TimeoutExpired", "UnicodeDecodeError",
    "UnicodeEncodeError", "UnicodeError", "UnicodeTranslateError", "UnsupportedOperation",
)


def _exact(data: dict[str, object], *fields: str) -> None:
    if data.keys() != _BASE_FIELDS.union(fields):
        raise ValueError("Receipt fields differ from the event schema")


def _number(value: object, minimum: int, maximum: int) -> int:
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("Receipt number is out of bounds")
    return value


def _probe_receipt(
    data: dict[str, object], fixture: FixtureId, event: ReceiptEvent, reference: RawReference
) -> FixtureReceipt:
    outcome = ProbeOutcome(data.get("outcome"))
    if outcome is ProbeOutcome.UNAVAILABLE:
        _exact(data, "outcome", "error")
        error = data["error"]
        if not isinstance(error, str) or error not in _UNAVAILABLE_REASONS:
            raise ValueError("Unknown probe error category")
        return FixtureReceipt(fixture, event, reference, outcome=outcome, error=error)
    if event is ReceiptEvent.DNS_REPLY:
        _exact(data, "outcome", "rcode")
        return FixtureReceipt(fixture, event, reference, outcome=outcome, rcode=_number(data["rcode"], 0, 15))
    _exact(data, "outcome", "status_code")
    status_code = _number(data["status_code"], 100, 599)
    return FixtureReceipt(fixture, event, reference, outcome=outcome, status_code=status_code)


def _parse_receipt(data: dict[str, object], fixture: FixtureId, reference: RawReference) -> FixtureReceipt:
    _number(data.get("schema_version"), SCHEMA_VERSION, SCHEMA_VERSION)
    if data.get("source") != FixtureReceipt.source or data.get("fixture_id") != fixture:
        raise ValueError("Receipt source or fixture identity differs from expectations")
    event = ReceiptEvent(data.get("event"))
    if event in (ReceiptEvent.DNS_REPLY, ReceiptEvent.HTTP_REPLY):
        return _probe_receipt(data, fixture, event, reference)
    if event in _FILE_EVENTS:
        _exact(data, "name")
        if data["name"] != "activity.txt":
            raise ValueError("Fixture receipt names an unexpected artifact")
        return FixtureReceipt(fixture, event, reference, name="activity.txt")
    if event is ReceiptEvent.FIXTURE_ERROR:
        _exact(data, "error_type")
        error_type = data["error_type"]
        if not isinstance(error_type, str) or error_type not in _FIXTURE_ERRORS:
            raise ValueError("Unknown fixture error type")
        return FixtureReceipt(fixture, event, reference, error_type=error_type)
    if event in _TERMINAL_EVENTS or event is ReceiptEvent.CHILD_EXITED:
        _exact(data, "exit_code")
        if event is ReceiptEvent.CHILD_EXITED:
            exit_code = _number(data["exit_code"], -(2**31), 2**31 - 1)
        elif event is ReceiptEvent.INVALID_ARGUMENTS:
            exit_code = _number(data["exit_code"], 2, 2)
        else:
            exit_code = _number(data["exit_code"], 0, 1)
        return FixtureReceipt(fixture, event, reference, exit_code=exit_code)
    _exact(data)
    return FixtureReceipt(fixture, event, reference)


def _network_next(prefix: list[FixtureReceipt], receipt: FixtureReceipt) -> bool:
    if len(prefix) >= len(_NETWORK_SEQUENCE) or receipt.event is not _NETWORK_SEQUENCE[len(prefix)]:
        return False
    if receipt.event is ReceiptEvent.FIXTURE_COMPLETED:
        successful = all(result.outcome is ProbeOutcome.OBSERVED for result in prefix)
        return receipt.exit_code == (0 if successful else 1)
    return True


def _blackout_next(prefix: list[FixtureReceipt], receipt: FixtureReceipt) -> bool:
    event = receipt.event
    previous = prefix[-1].event if prefix else None
    if previous is ReceiptEvent.FIXTURE_ERROR:
        return event is ReceiptEvent.PARENT_COMPLETED and receipt.exit_code == 1
    if event is ReceiptEvent.FIXTURE_ERROR:
        return True
    if previous is None:
        return event is ReceiptEvent.FILE_CREATED
    if previous is ReceiptEvent.FILE_CREATED:
        return event is ReceiptEvent.FILE_MODIFIED
    if previous is ReceiptEvent.FILE_MODIFIED:
        return event in (ReceiptEvent.CHILD_COMPLETED, ReceiptEvent.CHILD_RECEIPT_INVALID)
    if previous in (ReceiptEvent.CHILD_COMPLETED, ReceiptEvent.CHILD_RECEIPT_INVALID):
        return event is ReceiptEvent.CHILD_EXITED
    if previous is ReceiptEvent.CHILD_EXITED:
        child_success = prefix[-1].exit_code == 0 and prefix[-2].event is ReceiptEvent.CHILD_COMPLETED
        if child_success:
            return event is ReceiptEvent.FILE_DELETED
        return event is ReceiptEvent.PARENT_COMPLETED and receipt.exit_code == 1
    return previous is ReceiptEvent.FILE_DELETED and event is ReceiptEvent.PARENT_COMPLETED and receipt.exit_code == 0


def _expected_next(prefix: list[FixtureReceipt], receipt: FixtureReceipt) -> bool:
    if prefix and prefix[-1].event in _TERMINAL_EVENTS:
        return False
    if receipt.event is ReceiptEvent.INVALID_ARGUMENTS:
        return not prefix
    if receipt.fixture_id is FixtureId.BLACKOUT_QUIET:
        return not prefix and receipt.event is ReceiptEvent.PARENT_COMPLETED and receipt.exit_code == 0
    if receipt.fixture_id is FixtureId.NETWORK:
        return _network_next(prefix, receipt)
    return _blackout_next(prefix, receipt)


def decode_fixture_receipts(payload: bytes, *, fixture_id: str, artifact_id: str) -> FixtureReceiptReport:
    """Read a bounded prefix of a fixture's stdout, with byte offsets including line endings."""
    if not isinstance(payload, bytes):
        raise TypeError("Fixture stdout must be bytes")
    fixture = FixtureId(fixture_id)
    artifact = validate_artifact_id(artifact_id)
    receipts: list[FixtureReceipt] = []
    issues: list[ReceiptIssue] = []
    offset = 0
    while offset < len(payload):
        limit = min(offset + MAX_RECEIPT_LINE_BYTES, len(payload), MAX_FIXTURE_STDOUT_BYTES)
        newline = payload.find(b"\n", offset, limit)
        if newline < 0:
            bounded_end = min(len(payload), offset + MAX_RECEIPT_LINE_BYTES)
            code = (
                ReceiptIssueCode.LINE_LIMIT if limit < len(payload) or limit - offset == MAX_RECEIPT_LINE_BYTES
                else ReceiptIssueCode.TRUNCATED_LINE
            )
            issues.append(ReceiptIssue(code, RawReference(artifact, offset, bounded_end - offset)))
            break
        reference = RawReference(artifact, offset, newline + 1 - offset)
        try:
            data = decode_json_object(payload[offset:newline])
        except ConfigurationError:
            issues.append(ReceiptIssue(ReceiptIssueCode.INVALID_JSON, reference))
            break
        try:
            receipt = _parse_receipt(data, fixture, reference)
        except ValueError:
            issues.append(ReceiptIssue(ReceiptIssueCode.INVALID_SCHEMA, reference))
            break
        if not _expected_next(receipts, receipt):
            issues.append(ReceiptIssue(ReceiptIssueCode.UNEXPECTED_RECEIPT, reference))
            break
        receipts.append(receipt)
        offset = newline + 1

    terminated = bool(receipts and receipts[-1].event in _TERMINAL_EVENTS)
    if not payload:
        status = ReceiptStatus.MISSING
    elif issues:
        if issues[0].code is ReceiptIssueCode.TRUNCATED_LINE and not terminated:
            status = ReceiptStatus.INCOMPLETE
        else:
            status = ReceiptStatus.INVALID
    elif terminated:
        status = ReceiptStatus.COMPLETE
    else:
        status = ReceiptStatus.INCOMPLETE
        issues.append(ReceiptIssue(ReceiptIssueCode.MISSING_TERMINAL))
    return FixtureReceiptReport(fixture, artifact, status, tuple(receipts), tuple(issues))
