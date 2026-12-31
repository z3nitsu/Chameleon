# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain the two Windows trial exports while a single provider keeps its writer open."""

from collections.abc import Callable
from dataclasses import replace
import os
from pathlib import Path
import select
from threading import Event

from .controller import Budget
from .windows_export_frame import ExportBinding
from .windows_export_receiver import _capture, _extract, _receive, _require
from .windows_export_writer import ExportWriter
from .windows_inspection_journal import InspectionJournal
from .windows_supervisor_pipe import _pipe


def receive_guest_session(
    *, reader: int | ExportWriter, destination: Path, binding: ExportBinding, budget: Budget, operator_authorized: bool,
    retain: Callable[[str, str, Budget], bool], prelaunch_retained: Event,
) -> dict:
    """Submit each synchronized receipt digest to a trusted host observer, then require real EOF.

    The observer must only preserve the pin outside this directory within the
    budget. Waiting for guest output here can deadlock the writer. The one-shot
    event signals retention only and grants no execution permission.
    """
    _require(type(binding) is ExportBinding and binding.prelaunch is None and callable(retain))
    _require(type(prelaunch_retained) is Event and not prelaunch_retained.is_set()
             and type(budget) is Budget and prelaunch_retained is not budget.cancellation)
    handoff = reader if type(reader) is ExportWriter else None
    if handoff is not None:
        _require(handoff.run_id == budget.run_id)

    def pair(
        fd: int, journal: InspectionJournal, first: ExportBinding, scope: Budget, check: Callable[[], None],
    ) -> None:
        # Check the receiver's held duplicate before reading even the first byte.
        if handoff is not None:
            _require(_pipe(fd, os.O_RDONLY) == handoff.reader_identity)
        poll = select.poll()
        poll.register(fd, select.POLLIN)

        def capture(current: ExportBinding, phase: str, stem: str) -> None:
            check()
            raw = _capture(fd, journal, scope, framed=True, name=stem + ".bin")
            check()
            _extract(raw, journal, current, scope)
            check()
            # The first writer must remain open and quiet until the host sees the first pin.
            # The last writer can already have exited, but no subsequent byte is admissible.
            ready = poll.poll(0)
            _require(not ready or (phase == "trial" and ready == [(fd, select.POLLHUP)]))
            _require(retain(phase, journal.digests[stem + ".json"], scope) is True)
            check()

        capture(first, "prelaunch", "before")
        prelaunch = destination / "before.json", journal.digests["before.json"]
        second = replace(first, prelaunch=prelaunch)
        expected = second.expected()
        check()
        _require(not prelaunch_retained.is_set() and not poll.poll(0))
        prelaunch_retained.set()
        capture(second, "trial", "trial")
        while True:
            check()
            ready = poll.poll(25)
            if ready:
                check()
                _require(ready == [(fd, select.POLLHUP)] and os.read(fd, 1) == b"")
                break
        # The observer and retirement can outlast either frame's initial readback.
        for name, item in journal.records.items():
            check()
            _require(item.digest(scope) == journal.digests[name])
        _require(second.expected() == expected)
        check()

    return _receive(reader=handoff.reader if handoff is not None else reader,
                    destination=destination, binding=binding, budget=budget,
                    operator_authorized=operator_authorized, pair=pair)
