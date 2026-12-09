# SPDX-License-Identifier: GPL-3.0-or-later
"""Select a simulator readiness frame from bounded startup console bytes."""

from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from pathlib import Path

from .console_capture import ActiveConsolePrefix, ConsoleCaptureError, LogIdentity, read_active_console_prefix
from .controller import Budget
from .evidence_manifest import EvidenceError, experiment_id
from .simulator_readiness import (
    MAX_SIMULATOR_READINESS_BYTES,
    SIMULATOR_READINESS_PREFIX,
    SimulatorReadiness,
    SimulatorReadinessError,
    decode_simulator_readiness,
)
from .worlds import WorldPlan


MAX_SIMULATOR_STARTUP_BYTES = 256 * 1024


class SimulatorConsoleError(SimulatorReadinessError):
    """The startup prefix cannot establish a unique, valid readiness frame."""


@dataclass(frozen=True, slots=True)
class SimulatorConsoleReadiness:
    """Parsed observations and their locator in the hashed, unchanged prefix."""

    readiness: SimulatorReadiness
    offset: int
    length: int
    prefix_sha256: str


@dataclass(frozen=True, slots=True)
class SimulatorConsolePoll:
    """The retained prefix and any verified local replies for one startup poll."""

    run_id: str
    world_sha256: str
    prefix: ActiveConsolePrefix
    ready: SimulatorConsoleReadiness | None


def find_simulator_readiness(prefix: bytes, *, world: WorldPlan) -> SimulatorConsoleReadiness | None:
    """Find the unique complete readiness line within the captured prefix.

    Return None while there is no complete frame. The caller establishes the
    console's provenance and the startup read deadline.
    """
    if type(prefix) is not bytes or len(prefix) > MAX_SIMULATOR_STARTUP_BYTES:
        raise SimulatorConsoleError("A bounded simulator startup byte prefix is required")

    found = None
    offset = 0
    while offset < len(prefix):
        newline = prefix.find(b"\n", offset)
        end = newline if newline >= 0 else len(prefix)
        if prefix.startswith(SIMULATOR_READINESS_PREFIX, offset):
            if found is not None:
                raise SimulatorConsoleError("The simulator startup prefix contains multiple readiness markers")

            # The canonical frame includes LF but excludes an optional serial CR.
            body_end = end
            if prefix.endswith(b"\r", offset, end):
                body_end -= 1
            if body_end - offset + 1 > MAX_SIMULATOR_READINESS_BYTES:
                raise SimulatorConsoleError("The simulator startup frame exceeds its byte limit")
            if newline < 0:
                return None

            try:
                readiness = decode_simulator_readiness(prefix[offset:body_end] + b"\n", world=world)
            except SimulatorReadinessError as exc:
                raise SimulatorConsoleError("The simulator startup readiness frame is invalid") from exc
            found = SimulatorConsoleReadiness(readiness, offset, newline + 1 - offset, sha256(prefix).hexdigest())

        if newline < 0:
            break
        offset = newline + 1
    return found


def poll_simulator_readiness(
    path: Path, *, run_id: str, world: WorldPlan, expected_identity: LogIdentity, directory_identity: LogIdentity,
    owner_uid: int, budget: Budget, previous: SimulatorConsolePoll | None = None,
) -> SimulatorConsolePoll:
    """Poll the same run's private output-only startup log once within its deadline.

    The caller supplies the fresh console enrollment, verifies provider and boot
    identity around the poll, and controls retries and the transition to analysis.
    """
    if type(budget) is not Budget or not isfinite(budget.deadline) or budget.run_id != run_id:
        raise SimulatorConsoleError("Simulator startup requires a finite deadline for the enrolled run")
    if not isinstance(world, WorldPlan):
        raise SimulatorConsoleError("Simulator startup requires a validated world plan")
    try:
        experiment_id(run_id)
    except EvidenceError:
        raise SimulatorConsoleError("The simulator startup run identity is invalid") from None
    if previous is not None and (
        type(previous) is not SimulatorConsolePoll or previous.run_id != run_id or previous.world_sha256 != world.sha256
    ):
        raise SimulatorConsoleError("The previous startup poll belongs to another run or world")

    budget.check()
    try:
        prefix = read_active_console_prefix(
            path, expected_identity=expected_identity, directory_identity=directory_identity, owner_uid=owner_uid,
            max_bytes=MAX_SIMULATOR_STARTUP_BYTES, previous=None if previous is None else previous.prefix,
        )
    except ConsoleCaptureError as exc:
        raise SimulatorConsoleError("The simulator startup prefix failed its console enrollment checks") from exc
    budget.check()
    ready = find_simulator_readiness(prefix.data, world=world)
    if ready is None and len(prefix.data) == MAX_SIMULATOR_STARTUP_BYTES:
        raise SimulatorConsoleError("The simulator startup prefix reached its limit before readiness")
    budget.check()
    return SimulatorConsolePoll(run_id, world.sha256, prefix, ready)
