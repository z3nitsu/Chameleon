# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate the independent supervisor's wait status for the tracer."""

from base64 import b64decode, b64encode
from dataclasses import dataclass
from enum import StrEnum

from .config import ConfigurationError, decode_json_object
from .smoke_capture import MAX_WAIT_BYTES


_STDERR_BYTES = 2048
_FIELDS = {"schema_version", "wrapper", "outcome", "returncode", "stderr_base64", "stderr_omission"}
_FAILURE_STAGES = ("invocation", "guest-layout", "guest-limits", "trace-pipe", "launch", "trace-read")
_FAILURE_KINDS = ("layout", "missing-import", "os-error", "subprocess-error")


class WaitOutcome(StrEnum):
    EXITED = "exited"
    SIGNALED = "signaled"
    TIMED_OUT = "timed-out"
    CAPTURE_LIMIT = "capture-limit"
    UNAVAILABLE = "unavailable"


class SmokeWaitError(ValueError):
    """The supervisor status did not match the bounded wire format."""


@dataclass(frozen=True, slots=True)
class SupervisorFailure:
    stage: str
    kind: str
    errno: int | None


@dataclass(frozen=True, slots=True)
class SmokeWait:
    """The guest supervisor's observation of its direct child, strace."""

    outcome: WaitOutcome
    returncode: int | None
    stderr: bytes | None
    stderr_omission: str | None
    failure: SupervisorFailure | None


def _decode_stderr(encoded: object, omission: object) -> tuple[bytes | None, str | None]:
    if isinstance(omission, str) and omission in ("limit", "unavailable") and encoded is None:
        return None, omission
    if omission is not None or not isinstance(encoded, str) or len(encoded) > 4 * ((_STDERR_BYTES + 2) // 3):
        raise SmokeWaitError("Supervisor stderr has invalid encoding or bounds")
    try:
        decoded = b64decode(encoded, validate=True)
    except ValueError as exc:
        raise SmokeWaitError("Supervisor stderr has invalid Base64") from exc
    if len(decoded) > _STDERR_BYTES or b64encode(decoded).decode("ascii") != encoded:
        raise SmokeWaitError("Supervisor stderr has invalid encoding or bounds")
    return decoded, None


def _decode_failure(value: object) -> SupervisorFailure:
    if not isinstance(value, dict) or set(value) != {"stage", "kind", "errno"}:
        raise SmokeWaitError("Supervisor failure must have a stage, kind and errno")
    stage, kind, errno = value["stage"], value["kind"], value["errno"]
    if stage not in _FAILURE_STAGES or kind not in _FAILURE_KINDS:
        raise SmokeWaitError("Supervisor failure has an unsupported stage or kind")
    if errno is not None and (kind != "os-error" or type(errno) is not int or not 1 <= errno <= 4095):
        raise SmokeWaitError("Supervisor failure has an invalid Linux errno")
    return SupervisorFailure(stage, kind, errno)


def decode_smoke_wait(data: bytes) -> SmokeWait:
    """Decode a wait receipt without promoting a wrapper status to fixture exit."""
    if not isinstance(data, bytes) or len(data) > MAX_WAIT_BYTES:
        raise SmokeWaitError("Supervisor wait receipt exceeds the supported byte limit")
    try:
        value = decode_json_object(data)
    except ConfigurationError as exc:
        raise SmokeWaitError("Supervisor wait receipt must be strict UTF-8 JSON") from exc
    if (
        set(value) - {"failure"} != _FIELDS or type(value["schema_version"]) is not int
        or value["schema_version"] != 1 or value["wrapper"] != "strace"
    ):
        raise SmokeWaitError("Supervisor wait receipt has an unsupported identity or schema")
    try:
        outcome = WaitOutcome(value["outcome"])
    except ValueError as exc:
        raise SmokeWaitError("Supervisor wait outcome is unsupported") from exc
    returncode = value["returncode"]
    if returncode is not None and (type(returncode) is not int or not -64 <= returncode <= 255):
        raise SmokeWaitError("Supervisor wait status is outside the Linux exit and signal range")
    if (
        (outcome is WaitOutcome.EXITED and (returncode is None or returncode < 0))
        or (outcome is WaitOutcome.SIGNALED and (returncode is None or returncode >= 0))
        or (outcome is WaitOutcome.UNAVAILABLE and returncode is not None)
    ):
        raise SmokeWaitError("Supervisor wait outcome and status disagree")
    stderr, omission = _decode_stderr(value["stderr_base64"], value["stderr_omission"])
    if (outcome is WaitOutcome.UNAVAILABLE) != (omission == "unavailable"):
        raise SmokeWaitError("Supervisor wait outcome and stderr availability disagree")
    if omission == "limit" and outcome is not WaitOutcome.CAPTURE_LIMIT:
        raise SmokeWaitError("Supervisor stderr limit requires a capture-limit outcome")
    failure: SupervisorFailure | None = None
    if "failure" in value:
        if outcome is not WaitOutcome.UNAVAILABLE:
            raise SmokeWaitError("Supervisor failure requires an unavailable outcome")
        failure = _decode_failure(value["failure"])
    return SmokeWait(outcome, returncode, stderr, omission, failure)
