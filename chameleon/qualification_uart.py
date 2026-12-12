# SPDX-License-Identifier: GPL-3.0-or-later
"""Output-only ttyS0 for Linux qualification guests with a host deadline."""

import os
import stat
import sys
from types import ModuleType


class QualificationUartError(RuntimeError):
    """The guest could not establish or drain the reviewed serial output."""


def _terminal(fd: int) -> ModuleType:
    if sys.platform != "linux" or type(fd) is not int or not 0 <= fd < 2**31:
        raise QualificationUartError("The fixture requires a Linux console descriptor")
    try:
        import termios
    except ImportError as exc:
        raise QualificationUartError("The fixture requires terminal control support") from exc
    return termios


def configure_output_console(fd: int) -> None:
    """Require a write-only serial descriptor and configure unmodified output."""
    termios = _terminal(fd)
    try:
        import fcntl

        info = os.fstat(fd)
        if (
            not stat.S_ISCHR(info.st_mode) or (os.major(info.st_rdev), os.minor(info.st_rdev)) != (4, 64)
            or fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_WRONLY
        ):
            raise QualificationUartError("The fixture requires output-only ttyS0")
        attrs = termios.tcgetattr(fd)
        attrs[0] &= ~(termios.IXON | termios.IXOFF | termios.IXANY)
        attrs[1] &= ~termios.OPOST
        attrs[2] &= ~(termios.CRTSCTS | termios.CSIZE | termios.PARENB | termios.CSTOPB)
        attrs[2] |= termios.CLOCAL | termios.CS8
        attrs[3] &= ~(termios.ECHO | termios.ECHONL)
        attrs[4] = attrs[5] = termios.B115200
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        if termios.tcgetattr(fd)[5] != termios.B115200:
            raise QualificationUartError("The fixture requires a 115200 baud console")
    except (ImportError, OSError, termios.error) as exc:
        raise QualificationUartError("Could not configure the fixture console") from exc


def drain_output_console(fd: int) -> None:
    """Drain the configured UART after flushing the last record, before poweroff."""
    termios = _terminal(fd)
    try:
        # The provider's external deadline also bounds a stalled UART.
        termios.tcdrain(fd)
    except (OSError, termios.error) as exc:
        raise QualificationUartError("Could not drain the fixture console") from exc
