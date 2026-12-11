# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode the paired DNS workload's original, bounded guest stdout."""

from base64 import b64decode, b64encode
from dataclasses import dataclass
import json
from typing import Literal, cast

from .events import MAX_COUNTER, RawReference
from .evidence_manifest import EvidenceError, artifact_id as validate_artifact_id
from .fixture_receipts import MAX_FIXTURE_STDOUT_BYTES, MAX_RECEIPT_LINE_BYTES
from .paired_dns_measurement_protocol import (
    ATTEMPT_COUNT, ATTEMPT_WINDOW_NS, FAILURE_STAGES, MAX_REPLY_BYTES, MAX_TERMINAL_NS, PROFILE, WORKLOAD_LIMIT_NS,
    attempt_identity, encode_line,
)


class PairedDnsMeasurementReceiptError(ValueError):
    """The supplied stdout does not contain a valid measurement transcript."""


@dataclass(frozen=True, slots=True)
class PairedDnsMeasurementHeader:
    origin_ns: int
    raw_ref: RawReference


@dataclass(frozen=True, slots=True)
class PairedDnsMeasurementAttempt:
    index: int
    client_port: int
    transaction_id: int
    send_started_ns: int
    send_finished_ns: int
    receive_cutoff_ns: int
    receive_started_ns: int
    observed_ns: int
    outcome: Literal["datagram", "late", "deadline"]
    reply: bytes | None
    raw_ref: RawReference


@dataclass(frozen=True, slots=True)
class PairedDnsMeasurementTerminal:
    completed_ns: int
    exit_code: int
    attempts: int
    error: str | None
    raw_ref: RawReference


@dataclass(frozen=True, slots=True)
class PairedDnsMeasurementReceipts:
    header: PairedDnsMeasurementHeader
    attempts: tuple[PairedDnsMeasurementAttempt, ...]
    terminal: PairedDnsMeasurementTerminal

    @property
    def reported_exit_code(self) -> int:
        return self.terminal.exit_code


def _line(raw: bytes) -> object:
    if len(raw) > MAX_RECEIPT_LINE_BYTES:
        raise PairedDnsMeasurementReceiptError("A DNS measurement receipt exceeds its line bound")
    try:
        value = json.loads(raw.decode("ascii"))
        canonical = encode_line(value)
    except (ValueError, RecursionError) as exc:
        raise PairedDnsMeasurementReceiptError("A DNS measurement receipt is not canonical ASCII JSON") from exc
    if canonical != raw:
        raise PairedDnsMeasurementReceiptError("A DNS measurement receipt is not canonical ASCII JSON")
    return value


def _uint(value: object, maximum: int, label: str) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise PairedDnsMeasurementReceiptError(f"The DNS measurement {label} is outside its integer bound")
    return value


def _reply(value: object) -> bytes:
    if type(value) is not str or len(value) > 4 * ((MAX_REPLY_BYTES + 2) // 3):
        raise PairedDnsMeasurementReceiptError("A DNS measurement reply must contain bounded canonical base64")
    try:
        raw = b64decode(value, validate=True)
    except ValueError as exc:
        raise PairedDnsMeasurementReceiptError("A DNS measurement reply is not canonical base64") from exc
    if len(raw) > MAX_REPLY_BYTES or b64encode(raw).decode("ascii") != value:
        raise PairedDnsMeasurementReceiptError("A DNS measurement reply is not canonical base64 within the byte bound")
    return raw


def _attempt(
    value: object, raw_ref: RawReference, *, index: int, previous_observed: int, maximum: int,
) -> PairedDnsMeasurementAttempt:
    if type(value) is not list or len(value) != 10:
        raise PairedDnsMeasurementReceiptError("A DNS measurement attempt has the wrong shape")
    port, transaction = attempt_identity(index)
    if any(type(field) is not int for field in value[:3]) or value[:3] != [index, port, transaction]:
        raise PairedDnsMeasurementReceiptError("A DNS measurement attempt differs from its scheduled index or tuple")
    sent_start, sent_end, cutoff, receiving, observed = (
        _uint(field, maximum, "attempt timestamp") for field in value[3:8]
    )
    if (
        not previous_observed <= sent_start <= sent_end <= receiving < cutoff
        or observed < receiving or cutoff != sent_start + ATTEMPT_WINDOW_NS
    ):
        raise PairedDnsMeasurementReceiptError("DNS measurement attempt clocks overlap or do not establish the receive window")
    outcome, payload = value[8:]
    reply = None
    if outcome == "deadline":
        valid = observed >= cutoff and payload is None
    elif outcome in ("datagram", "late"):
        valid = (observed < cutoff) == (outcome == "datagram")
        reply = _reply(payload)
    else:
        valid = False
    if not valid:
        raise PairedDnsMeasurementReceiptError("A DNS measurement attempt outcome differs from the receive cutoff or reply")
    return PairedDnsMeasurementAttempt(
        index, port, transaction, sent_start, sent_end, cutoff, receiving, observed,
        cast(Literal["datagram", "late", "deadline"], outcome), reply, raw_ref,
    )


def _terminal(
    value: object, raw_ref: RawReference, *, attempts: int, previous_observed: int, maximum: int,
) -> PairedDnsMeasurementTerminal:
    if type(value) is not dict or value.keys() != {"end_ns", "exit_code", "attempts", "error"}:
        raise PairedDnsMeasurementReceiptError("DNS measurement stdout requires its exact terminal receipt")
    count = _uint(value["attempts"], ATTEMPT_COUNT, "terminal count")
    completed = _uint(value["end_ns"], maximum, "terminal timestamp")
    exit_code = _uint(value["exit_code"], 1, "terminal status")
    error = value["error"]
    if completed < previous_observed or count != attempts:
        raise PairedDnsMeasurementReceiptError("The DNS measurement terminal count or clock differs from its attempt rows")
    if exit_code == 0:
        valid = error is None and count == ATTEMPT_COUNT and completed < WORKLOAD_LIMIT_NS
    elif error == "workload-deadline":
        required_elapsed = WORKLOAD_LIMIT_NS if count == ATTEMPT_COUNT else WORKLOAD_LIMIT_NS - ATTEMPT_WINDOW_NS
        valid = completed >= required_elapsed
    else:
        valid = (
            type(error) is str and error in FAILURE_STAGES
            and count < ATTEMPT_COUNT
            and (error != "arguments" or count == 0)
        )
    if not valid:
        raise PairedDnsMeasurementReceiptError("The DNS measurement terminal status disagrees with the transcript")
    return PairedDnsMeasurementTerminal(completed, exit_code, count, error, raw_ref)


def decode_paired_dns_measurement_receipts(
    raw: bytes, *, artifact_id: str = "fixture-stdout",
) -> PairedDnsMeasurementReceipts:
    """Check canonical rows and timing on the workload's guest monotonic clock.

    A complete transcript records the guest's statements. It carries no host
    packet observations or verification of the DNS messages themselves.
    """
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_FIXTURE_STDOUT_BYTES or not raw.endswith(b"\n"):
        raise PairedDnsMeasurementReceiptError("DNS measurement stdout must be bounded and end at a complete receipt")
    try:
        artifact = validate_artifact_id(artifact_id)
    except EvidenceError as exc:
        raise PairedDnsMeasurementReceiptError("DNS measurement stdout requires a valid artifact ID") from exc
    lines = raw.splitlines(keepends=True)
    if not 2 <= len(lines) <= ATTEMPT_COUNT + 2:
        raise PairedDnsMeasurementReceiptError("DNS measurement stdout has the wrong number of receipt lines")
    first = lines[0]
    value = _line(first)
    if type(value) is not dict or value.keys() != {"profile", "origin_ns"} or value["profile"] != PROFILE:
        raise PairedDnsMeasurementReceiptError("DNS measurement stdout requires the reviewed profile header")
    origin = _uint(value["origin_ns"], MAX_COUNTER, "guest clock origin")
    maximum = min(WORKLOAD_LIMIT_NS - 1, MAX_COUNTER - origin)
    header = PairedDnsMeasurementHeader(origin, RawReference(artifact, 0, len(first)))
    attempts: list[PairedDnsMeasurementAttempt] = []
    offset = len(first)
    previous_observed = -1
    for index, line in enumerate(lines[1:-1]):
        attempt = _attempt(
            _line(line), RawReference(artifact, offset, len(line)),
            index=index, previous_observed=previous_observed, maximum=maximum,
        )
        attempts.append(attempt)
        previous_observed = attempt.observed_ns
        offset += len(line)
    last = lines[-1]
    terminal = _terminal(
        _line(last), RawReference(artifact, offset, len(last)),
        attempts=len(attempts), previous_observed=previous_observed, maximum=min(MAX_TERMINAL_NS, MAX_COUNTER - origin),
    )
    return PairedDnsMeasurementReceipts(header, tuple(attempts), terminal)
