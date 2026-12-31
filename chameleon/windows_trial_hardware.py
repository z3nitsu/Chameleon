# SPDX-License-Identifier: GPL-3.0-or-later
"""Closed hardware contract for inspecting a paused Windows trial with one export UART."""

from dataclasses import dataclass

from .windows_boot_assignment import AssignmentSource
from .windows_installer import INSTALLER_QUERIES, RestoredProfile, _index, _number, _require


UART_PROPERTIES = ("type", "index", "iobase", "irq", "chardev")


def _check_fdset(sets: object, slots: tuple[int, int]) -> None:
    # QEMU can renumber the launch descriptor. Match the observed aliases instead.
    _require(type(slots) is tuple and len(slots) == 2 and all(type(fd) is int for fd in slots)
             and 3 <= slots[0] < slots[1] < 2**31)
    _require(type(sets) is list and len(sets) == 1)
    group = sets[0]
    _require(type(group) is dict and group.keys() == {"fdset-id", "fds"} and _number(group["fdset-id"], 0))
    fds = group["fds"]
    _require(type(fds) is list and len(fds) == 1)
    source = fds[0]
    _require(type(source) is dict and source.keys() == {"fd", "opaque"} and source["opaque"] == "serial0-source"
             and type(source["fd"]) is int and source["fd"] in slots)


@dataclass(frozen=True, slots=True)
class TrialProfile:
    """A separate inspection profile, ineligible for either Windows first-start gate."""

    restored: RestoredProfile
    writer_fd: int
    assignment: AssignmentSource | None = None

    def __post_init__(self) -> None:
        _require(type(self.restored) is RestoredProfile and type(self.writer_fd) is int and 3 <= self.writer_fd < 2**31)
        _require(self.assignment is None or type(self.assignment) is AssignmentSource)
        slots = (*self.retained_slots(), self.writer_fd)
        _require(len(set(slots)) == len(slots))

    def retained_slots(self) -> tuple[int, ...]:
        """Slots QEMU must keep separate from both aliases of the export writer."""
        base = self.restored
        slots = (base.monitor_fd, base.tpm_fd, base.code_fd, base.vars_fd, base.disk_fd)
        return slots if self.assignment is None else (*slots, self.assignment.fd)

    def qemu_arguments(self) -> tuple[str, ...]:
        """Keep the UART output-only. An enrolled assignment uses a separate firmware source."""
        arguments = self.restored.qemu_arguments() + (
            "-add-fd", f"set=0,fd={self.writer_fd},opaque=serial0-source",
            "-chardev", "file,id=charserial0,path=/dev/fdset/0,append=on",
            "-device", "isa-serial,id=serial0,index=0,chardev=charserial0",
        )
        return arguments if self.assignment is None else arguments + self.assignment.qemu_arguments()

    def check_inventory(self, replies: dict, *, writer_slots: tuple[int, int]) -> None:
        """Match the COM1 registers and backend before checking the unchanged restore inventory."""
        _require(type(replies) is dict and replies.keys() == {*INSTALLER_QUERIES, "query-fdsets", "qom-get"})
        _check_fdset(replies["query-fdsets"], writer_slots)
        _require(set(writer_slots).isdisjoint(self.retained_slots()))
        uart = replies["qom-get"]
        _require(type(uart) is dict and uart.keys() == set(UART_PROPERTIES))
        _require(uart["type"] == "isa-serial" and _number(uart["index"], 0) and _number(uart["iobase"], 0x3F8)
                 and _number(uart["irq"], 4) and uart["chardev"] == "charserial0")
        channels = _index(replies["query-chardev"], "label", 3)
        serial = channels.pop("charserial0", None)
        _require(serial is not None and serial.keys() == {"label", "filename", "frontend-open"}
                 and serial["filename"] == "file" and serial["frontend-open"] is True)
        base = {name: replies[name] for name in INSTALLER_QUERIES}
        base["query-chardev"] = list(channels.values())
        self.restored.check_inventory(base)
