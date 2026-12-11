# SPDX-License-Identifier: GPL-3.0-or-later
"""Cooperative cancellation from the operation's calling process."""

import signal
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from threading import Event, current_thread, main_thread

from .config import ConfigurationError


@contextmanager
def cancellation_signals() -> Iterator[Event]:
    """Give the caller a cooperative cancellation event for one managed operation."""
    cancellation = Event()
    if current_thread() is not main_thread():
        # Process signal handlers can only be installed from the main thread.
        yield cancellation
        return

    requested = False

    def request_cancellation(*_args: object) -> None:
        nonlocal requested
        # Mark the request before set() takes its lock to avoid reentrant writes.
        if not requested:
            requested = True
            cancellation.set()

    with ExitStack() as handlers:
        for signum in (signal.SIGINT, signal.SIGTERM):
            previous = signal.getsignal(signum)
            if previous is None:
                raise ConfigurationError("Cannot preserve a native cancellation signal handler")
            signal.signal(signum, request_cancellation)
            handlers.callback(signal.signal, signum, previous)
        yield cancellation
