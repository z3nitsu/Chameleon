# SPDX-License-Identifier: GPL-3.0-or-later
"""Collect sequential probe observations from the calibration guest's owned endpoints."""

import os
import select
from time import monotonic_ns

from chameleon.netem_calibration import CALIBRATION_CASES, CalibrationCase, calibration_frame
from tools.qualify_link_guest import QualificationError


MAX_CALIBRATION_NS = 45_000_000_000
_NANOSECONDS_PER_SECOND = 1_000_000_000
_QUIET_SECONDS = 0.025
_FRAME_READ_LIMIT = 2048


def _require_quiet(receiver: int, timeout: float = 0) -> None:
    if select.select([receiver], [], [], timeout)[0]:
        raise QualificationError("The calibration receiver had an unexpected queued frame")


def _read_sample(receiver: int, frame: bytes, expires_ns: int) -> tuple[int, str | None]:
    while (remaining_ns := expires_ns - monotonic_ns()) > 0:
        if select.select([receiver], [], [], remaining_ns / _NANOSECONDS_PER_SECOND)[0]:
            observed = os.read(receiver, _FRAME_READ_LIMIT)
            observed_ns = monotonic_ns()
            if observed_ns > expires_ns:
                raise QualificationError("A calibration frame was read outside its observation window")
            if observed != frame:
                raise QualificationError("The calibration receiver observed a different frame")
            return observed_ns, observed.hex()
    _require_quiet(receiver)
    return monotonic_ns(), None


def observe_case(
    sender: int, receiver: int, case: CalibrationCase, *, deadline_ns: int,
) -> list[dict[str, object]]:
    """Record each write and its exact receive or expired observation window."""
    if type(case) is not CalibrationCase or case not in CALIBRATION_CASES:
        raise QualificationError("Unknown netem calibration case")
    now = monotonic_ns()
    if type(deadline_ns) is not int or not now < deadline_ns <= now + MAX_CALIBRATION_NS:
        raise QualificationError("The calibration requires a bounded monotonic deadline")

    samples = []
    for index in range(case.count):
        _require_quiet(receiver)
        frame = calibration_frame(case, index)
        sent_before_ns = monotonic_ns()
        if sent_before_ns + case.wait_ns > deadline_ns:
            raise QualificationError("The calibration stage has insufficient time for the next frame")
        if os.write(sender, frame) != len(frame):
            raise QualificationError("The calibration sender wrote an incomplete frame")
        sent_after_ns = monotonic_ns()
        expires_ns = sent_after_ns + case.wait_ns
        if expires_ns > deadline_ns:
            raise QualificationError("The calibration write exceeded its stage budget")
        observed_ns, received = _read_sample(receiver, frame, expires_ns)
        samples.append({
            "sent_before_ns": sent_before_ns, "sent_after_ns": sent_after_ns,
            "observed_ns": observed_ns, "received_frame_hex": received,
        })

    if monotonic_ns() + int(_QUIET_SECONDS * _NANOSECONDS_PER_SECOND) > deadline_ns:
        raise QualificationError("The calibration stage has insufficient time to check the receiver queue")
    _require_quiet(receiver, _QUIET_SECONDS)
    if monotonic_ns() >= deadline_ns:
        raise QualificationError("The calibration stage exceeded its deadline")
    return samples
