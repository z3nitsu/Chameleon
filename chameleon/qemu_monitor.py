# SPDX-License-Identifier: GPL-3.0-or-later
"""Bounded QMP on one already verified and exclusively held connected stream."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from enum import StrEnum
import json
from math import ceil, inf
import select
import socket
from threading import Event, Lock
from time import monotonic
from typing import TYPE_CHECKING

from .config import ConfigurationError, decode_json_object
from .controller import Budget, RunCancelled

if TYPE_CHECKING:
    from .windows_export_writer import ExportWriter
    from .windows_installer import InstallerProfile, RestoredProfile
    from .windows_trial_hardware import TrialProfile


_MAX_RECORD_BYTES = 16 * 1024
_MAX_EVENTS_PER_COMMAND = 64
_MAX_INTEGER = 2**63 - 1
_MAX_BUDGET_SECONDS = 3600
_POLL = getattr(select, "poll", None)
_CANCELLATION_INTERVAL = 0.05
_RUN_STATES = frozenset((
    "debug", "inmigrate", "internal-error", "io-error", "paused", "postmigrate", "prelaunch", "finish-migrate",
    "restore-vm", "running", "save-vm", "shutdown", "suspended", "watchdog", "guest-panicked", "colo",
))


class QmpMonitorError(OSError):
    """The enrolled QMP stream could not verify a protocol operation."""


@dataclass(frozen=True, slots=True)
class QmpStatus:
    running: bool
    status: str


class _Command(StrEnum):
    CAPABILITIES = "qmp_capabilities"
    QUERY_STATUS = "query-status"
    QUERY_PCI = "query-pci"
    QUERY_BLOCK = "query-block"
    QUERY_NAMED_BLOCK_NODES = "query-named-block-nodes"
    QUERY_TPM = "query-tpm"
    QUERY_CHARDEV = "query-chardev"
    QUERY_UUID = "query-uuid"
    QUERY_KVM = "query-kvm"
    QUERY_CPUS_FAST = "query-cpus-fast"
    QUERY_MEMORY = "query-memory-size-summary"
    QUERY_RX_FILTER = "query-rx-filter"
    QUERY_FDSETS = "query-fdsets"
    QOM_GET = "qom-get"
    CONTINUE = "cont"
    QUIT = "quit"


def _check_budget(budget: Budget) -> None:
    if (
        type(budget) is not Budget or type(budget.deadline) not in (int, float)
        or not -inf < budget.deadline <= monotonic() + _MAX_BUDGET_SECONDS
        or (budget.cancellation is not None and type(budget.cancellation) is not Event)
    ):
        raise QmpMonitorError("QMP requires a bounded monotonic budget")


def _wait_ready(channel: socket.socket, budget: Budget, *, writing: bool) -> None:
    poll = None if _POLL is None else _POLL()
    if poll is not None:
        poll.register(channel, select.POLLOUT if writing else select.POLLIN)
    while True:
        budget.check()
        remaining = budget.deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("QMP stage deadline elapsed")
        interval = min(remaining, _CANCELLATION_INTERVAL)
        if poll is None:
            readers, writers = ((), (channel,)) if writing else ((channel,), ())
            readable, writable, _ = select.select(readers, writers, (), interval)
            ready = bool(readable or writable)
        else:
            ready_events = poll.poll(ceil(interval * 1000))
            if any(flags & select.POLLNVAL for _, flags in ready_events):
                raise QmpMonitorError("QMP socket readiness could not be verified")
            ready = bool(ready_events)
        if ready:
            budget.check()
            return


def _check_greeting(message: dict[str, object], expected_version: tuple[int, int, int]) -> None:
    qmp = message.get("QMP")
    if message.keys() != {"QMP"} or type(qmp) is not dict or qmp.keys() != {"version", "capabilities"}:
        raise QmpMonitorError("QMP greeting does not match the reviewed envelope")
    if qmp["capabilities"] not in ([], ["oob"]):
        raise QmpMonitorError("QMP greeting advertises an unsupported capability")
    version = qmp["version"]
    if type(version) is not dict or version.keys() != {"qemu", "package"} or type(version["package"]) is not str:
        raise QmpMonitorError("QMP greeting contains invalid version metadata")
    qemu = version["qemu"]
    fields = ("major", "minor", "micro")
    if (
        type(qemu) is not dict or qemu.keys() != set(fields)
        or any(type(qemu[field]) is not int for field in fields)
        or tuple(qemu[field] for field in fields) != expected_version
    ):
        raise QmpMonitorError("QMP greeting version differs from the enrolled version")


def _check_event(message: dict[str, object]) -> None:
    name, timestamp = message["event"], message.get("timestamp")
    if (
        message.keys() - {"event", "timestamp", "data"}
        or type(name) is not str or not 1 <= len(name) <= 128 or not name.isascii() or not name.isprintable()
        or ("data" in message and type(message["data"]) is not dict)
        or type(timestamp) is not dict or timestamp.keys() != {"seconds", "microseconds"}
    ):
        raise QmpMonitorError("QMP asynchronous event has an invalid envelope")
    seconds, microseconds = timestamp["seconds"], timestamp["microseconds"]
    if type(seconds) is not int or type(microseconds) is not int or not (
        (seconds, microseconds) == (-1, -1) or (0 <= seconds <= _MAX_INTEGER and 0 <= microseconds <= 999_999)
    ):
        raise QmpMonitorError("QMP asynchronous event has an invalid timestamp")


class _QmpMonitor:
    def __init__(self, channel: socket.socket) -> None:
        self._channel = channel
        self._open = True
        self._lock = Lock()
        self._received = bytearray()
        self._request_id = 0
        self._guarded_start = False
        self._windows: InstallerProfile | RestoredProfile | TrialProfile | None = None
        self._event_seen = False
        self._start_invalidated = False

    def _close(self) -> None:
        if self._open:
            self._open = False
            self._received.clear()
            try:
                self._channel.close()
            except OSError:
                pass  # Do not replace a verified reply or the original stream failure.

    @contextmanager
    def _operation(self, budget: Budget) -> Iterator[None]:
        if not self._lock.acquire(blocking=False):
            raise QmpMonitorError("A QMP operation is already active on the owned stream")
        try:
            if not self._open:
                raise QmpMonitorError("The QMP monitor stream is closed")
            _check_budget(budget)
            budget.check()
            yield
        except (QmpMonitorError, TimeoutError, RunCancelled):
            self._close()
            raise
        except (OSError, OverflowError, ValueError) as exc:
            self._close()
            raise QmpMonitorError("QMP stream operation failed") from exc
        except BaseException:
            self._close()
            raise
        finally:
            self._lock.release()

    def _buffered_record(self) -> dict[str, object] | None:
        newline = self._received.find(b"\n")
        if newline < 0:
            if len(self._received) == _MAX_RECORD_BYTES:
                raise QmpMonitorError("QMP record exceeds its byte limit")
            return None
        if newline == 0 or self._received[newline - 1] != 13:
            raise QmpMonitorError("QMP record is missing its CRLF delimiter")
        body = bytes(self._received[:newline - 1])
        del self._received[:newline + 1]
        if not body.isascii() or b"\r" in body:
            raise QmpMonitorError("QMP record is outside the reviewed ASCII framing")
        try:
            return decode_json_object(body)
        except ConfigurationError:
            raise QmpMonitorError("QMP record is not a strict JSON object") from None

    def _read(self, budget: Budget) -> dict[str, object]:
        while (record := self._buffered_record()) is None:
            _wait_ready(self._channel, budget, writing=False)
            try:
                chunk = self._channel.recv(min(4096, _MAX_RECORD_BYTES - len(self._received)))
            except BlockingIOError:
                continue
            if not chunk:
                raise QmpMonitorError("QMP stream ended before a complete reply")
            self._received.extend(chunk)
        return record

    def _write(self, data: bytes, budget: Budget) -> None:
        remaining = memoryview(data)
        while remaining:
            _wait_ready(self._channel, budget, writing=True)
            try:
                sent = self._channel.send(remaining)
            except BlockingIOError:
                continue
            if sent == 0:
                raise QmpMonitorError("QMP stream ended during a command write")
            remaining = remaining[sent:]

    def _command(self, command: _Command, budget: Budget) -> dict[str, object]:
        result = self._request(command, budget)
        if type(result) is not dict:
            raise QmpMonitorError("QMP reply does not contain a valid success object")
        return result

    def _require_quiet_prelaunch(self) -> None:
        if self._start_invalidated or self._received:
            raise QmpMonitorError("Unexpected event or partial reply before first guest start")
        # The last read may have ended at an exact record boundary.
        try:
            self._channel.recv(1, socket.MSG_PEEK)
        except BlockingIOError:
            return
        raise QmpMonitorError("Pending QMP traffic or disconnect before first guest start")

    def _request(self, command: _Command, budget: Budget, *, uart_property: str | None = None) -> object:
        if type(command) is not _Command or self._request_id == _MAX_INTEGER:
            raise QmpMonitorError("QMP command or request sequence is outside the reviewed profile")
        events = 0
        # Only events may be buffered before the next request is sent.
        while (buffered := self._buffered_record()) is not None:
            if "event" not in buffered:
                raise QmpMonitorError("QMP sent a response without an outstanding request")
            events = self._count_event(buffered, events)

        if command is _Command.CONTINUE and self._guarded_start:
            self._require_quiet_prelaunch()
            self._start_invalidated = True
        elif command is _Command.QUIT and self._windows is not None and not self._start_invalidated:
            self._require_quiet_prelaunch()
        self._request_id += 1
        request: dict[str, object] = {"execute": command.value, "id": self._request_id}
        if command is _Command.QOM_GET:
            from .windows_trial_hardware import UART_PROPERTIES

            if type(uart_property) is not str or uart_property not in UART_PROPERTIES:
                raise QmpMonitorError("Unsupported Windows serial property")
            request["arguments"] = {"path": "/machine/peripheral/serial0", "property": uart_property}
        elif uart_property is not None:
            raise QmpMonitorError("Unexpected QMP command arguments")
        self._write(json.dumps(request, separators=(",", ":")).encode("ascii") + b"\r\n", budget)
        while True:
            reply = self._read(budget)
            if "event" in reply:
                events = self._count_event(reply, events, quitting=command is _Command.QUIT)
                continue
            if type(reply.get("id")) is not int or reply["id"] != self._request_id:
                raise QmpMonitorError("QMP reply does not match the outstanding request")
            if reply.keys() == {"error", "id"}:
                raise QmpMonitorError("QMP rejected the requested operation")
            if reply.keys() != {"return", "id"}:
                raise QmpMonitorError("QMP reply does not contain a valid success object")
            # Keep a fully parsed matching ACK even if cancellation arrives now.
            return reply["return"]

    def _count_event(self, message: dict[str, object], events: int, *, quitting: bool = False) -> int:
        if events == _MAX_EVENTS_PER_COMMAND:
            raise QmpMonitorError("QMP command exceeds its asynchronous event limit")
        _check_event(message)
        self._event_seen = True
        if self._windows is not None and not self._start_invalidated:
            # A paused quit can generate a host shutdown before its reply. Keep
            # guarding the stream until the ACK, even after that notification.
            data = message.get("data")
            if (
                quitting and events == 0 and message["event"] == "SHUTDOWN"
                and isinstance(data, dict) and data.keys() == {"guest", "reason"}
                and data["guest"] is False and data["reason"] == "host-qmp-quit"
            ):
                return events + 1
            raise QmpMonitorError("Unexpected QMP event before Windows first start")
        if message["event"] in ("RESUME", "STOP", "RESET", "SHUTDOWN", "SUSPEND", "WAKEUP"):
            self._start_invalidated = True
        return events + 1

    def _expect_empty_ack(self, command: _Command, budget: Budget) -> None:
        if self._command(command, budget):
            raise QmpMonitorError("QMP command did not return its empty acknowledgement")

    def _handshake(self, expected_version: tuple[int, int, int], budget: Budget) -> None:
        with self._operation(budget):
            self._channel.setblocking(False)
            _check_greeting(self._read(budget), expected_version)
            self._expect_empty_ack(_Command.CAPABILITIES, budget)

    def _status(self, budget: Budget) -> QmpStatus:
        status = self._command(_Command.QUERY_STATUS, budget)
        if status.keys() != {"running", "status"}:
            raise QmpMonitorError("QMP query-status does not match the reviewed schema")
        running, name = status["running"], status["status"]
        if type(running) is not bool or type(name) is not str or name not in _RUN_STATES or running != (name == "running"):
            raise QmpMonitorError("QMP query-status contains an invalid run state")
        if self._windows is not None and not self._start_invalidated and name != "prelaunch":
            raise QmpMonitorError("Windows machine left prelaunch before first start")
        return QmpStatus(running, name)

    def query_status(self, budget: Budget) -> QmpStatus:
        """Return the monitor's reported run state."""
        with self._operation(budget):
            return self._status(budget)

    def require_diskless_q35(self, budget: Budget) -> None:
        """Require just the Q35 host, ISA, SATA and SMBus controllers on bus zero."""
        with self._operation(budget):
            if self._windows is not None:
                raise QmpMonitorError("QMP first-start profile already selected")
            if self._status(budget).status != "prelaunch" or self._request(_Command.QUERY_BLOCK, budget) != []:
                raise QmpMonitorError("Expected a prelaunch guest without block devices")
            buses = self._request(_Command.QUERY_PCI, budget)
            if (
                type(buses) is not list or len(buses) != 1 or type(buses[0]) is not dict
                or type(buses[0].get("bus")) is not int or buses[0]["bus"] != 0
                or type(buses[0].get("devices")) is not list
            ):
                raise QmpMonitorError("Unexpected guest PCI bus inventory")
            remaining = {(0, 0, 0x0600), (31, 0, 0x0601), (31, 2, 0x0106), (31, 3, 0x0c05)}
            for entry in buses[0]["devices"]:
                if type(entry) is not dict or type(entry.get("class_info")) is not dict or "pci_bridge" in entry:
                    raise QmpMonitorError("Unexpected guest PCI device")
                key = (entry.get("slot"), entry.get("function"), entry["class_info"].get("class"))
                if any(type(n) is not int for n in key) or key not in remaining:
                    raise QmpMonitorError("Unexpected guest PCI function")
                remaining.remove(key)
            if remaining:
                raise QmpMonitorError("Incomplete guest PCI inventory")
            if self._request(_Command.QUERY_RX_FILTER, budget) != []:
                raise QmpMonitorError("Unexpected guest receive filters")
            self._require_quiet_prelaunch()
            self._guarded_start = True

    def _check_windows(self, profile: "InstallerProfile | RestoredProfile", budget: Budget) -> None:
        from .windows_installer import INSTALLER_QUERIES

        if self._start_invalidated or self._event_seen:
            raise QmpMonitorError("Expected a quiet Windows guest in prelaunch")
        self._status(budget)
        replies = {name: self._request(_Command(name), budget) for name in INSTALLER_QUERIES}
        try:
            profile.check_inventory(replies)
        except ValueError:
            raise QmpMonitorError("Unexpected Windows machine inventory") from None
        self._status(budget)
        self._require_quiet_prelaunch()

    def _require_windows(
        self, profile: "InstallerProfile | RestoredProfile", budget: Budget, *, restored: bool,
    ) -> None:
        from .windows_installer import InstallerProfile, RestoredProfile

        with self._operation(budget):
            if self._guarded_start:
                raise QmpMonitorError("QMP first-start profile already selected")
            if type(profile) is not (RestoredProfile if restored else InstallerProfile):
                raise QmpMonitorError("Unexpected Windows first-start profile")
            self._windows = profile
            self._check_windows(profile, budget)
            self._guarded_start = True

    def require_windows_installer(self, profile: "InstallerProfile", budget: Budget) -> None:
        """Bind this stream to one disconnected installer and check the paused devices."""
        self._require_windows(profile, budget, restored=False)

    def require_windows_restore(self, profile: "RestoredProfile", budget: Budget) -> None:
        """Bind this stream to one disconnected restore with no optical drives."""
        self._require_windows(profile, budget, restored=True)

    def _inspect_trial(
        self, profile: "TrialProfile", handoff: "ExportWriter", observed_sha256: str,
        qemu_task_ids: frozenset[int], budget: Budget,
    ) -> None:
        from .connected_qemu_runtime import _MAX_THREADS
        from .windows_export_writer import ExportWriter, recheck_export_writer
        from .windows_installer import INSTALLER_QUERIES
        from .windows_trial_hardware import TrialProfile, UART_PROPERTIES

        with self._operation(budget):
            if self._guarded_start or self._event_seen or self._start_invalidated:
                raise QmpMonitorError("Expected a fresh Windows trial monitor")
            if type(profile) is not TrialProfile or type(handoff) is not ExportWriter:
                raise QmpMonitorError("Unexpected Windows trial profile or handoff")
            if (
                type(qemu_task_ids) is not frozenset or not profile.restored.vcpus <= len(qemu_task_ids) < _MAX_THREADS
                or any(type(tid) is not int or not 1 < tid < 2**31 for tid in qemu_task_ids)
                or handoff.provider_pid in qemu_task_ids
            ):
                raise QmpMonitorError("Expected enrolled QEMU worker threads for the Windows trial")
            self._windows = profile
            recheck_export_writer(handoff, observed_sha256=observed_sha256, budget=budget, operator_authorized=True)
            self._status(budget)
            replies = {name: self._request(_Command(name), budget) for name in INSTALLER_QUERIES}
            replies["query-fdsets"] = self._request(_Command.QUERY_FDSETS, budget)
            replies["qom-get"] = {
                name: self._request(_Command.QOM_GET, budget, uart_property=name) for name in UART_PROPERTIES
            }
            profile.check_inventory(replies, writer_slots=handoff.writer_slots)
            if any(cpu["thread-id"] not in qemu_task_ids for cpu in replies["query-cpus-fast"]):
                raise QmpMonitorError("Windows trial vCPU is outside the observed QEMU thread group")
            self._status(budget)
            recheck_export_writer(handoff, observed_sha256=observed_sha256, budget=budget, operator_authorized=True)
            budget.check()
            self._require_quiet_prelaunch()
            self._guarded_start = True

    def resume_paused(self, budget: Budget, *, before_continue: Callable[[], bool | None] | None = None) -> None:
        """Recheck guarded guests immediately before the one permitted first start."""
        with self._operation(budget):
            if self._windows is not None:
                from .windows_installer import InstallerProfile, RestoredProfile

                if type(self._windows) not in (InstallerProfile, RestoredProfile):
                    raise QmpMonitorError("Windows trial inspection cannot start a guest")
                if not callable(before_continue):
                    raise QmpMonitorError("Windows first start requires a host preflight callback")
                self._check_windows(self._windows, budget)
            else:
                status = self._status(budget)
                if self._guarded_start and status.status != "prelaunch":
                    raise QmpMonitorError("Diskless guest left prelaunch before first start")
                if status.running or status.status not in ("paused", "prelaunch"):
                    raise QmpMonitorError("QMP did not report a resumable paused state")
            if before_continue is not None:
                if self._guarded_start:
                    self._require_quiet_prelaunch()
                result = before_continue()
                if self._windows is not None and result is not True:
                    from inspect import iscoroutine

                    if iscoroutine(result):
                        result.close()
                    raise QmpMonitorError("Windows host preflight did not explicitly approve first start")
            self._expect_empty_ack(_Command.CONTINUE, budget)

    def request_quit(self, budget: Budget) -> None:
        """Request process termination and require an ACK separate from exit proof."""
        with self._operation(budget):
            self._expect_empty_ack(_Command.QUIT, budget)
            self._close()


@contextmanager
def open_qmp_monitor(
    channel: socket.socket, *, expected_version: tuple[int, int, int], budget: Budget, operator_authorized: bool,
) -> Iterator[_QmpMonitor]:
    """Own and close a connected stream after independent provider verification.

    The caller verifies peer identity, containment, and exclusive control before
    adoption. QMP version and run state describe protocol observations only.
    """
    if operator_authorized is not True:
        raise QmpMonitorError("QMP monitor access requires operator authorization")
    _check_budget(budget)
    if (
        type(expected_version) is not tuple or len(expected_version) != 3
        or any(type(field) is not int or not 0 <= field <= _MAX_INTEGER for field in expected_version)
    ):
        raise QmpMonitorError("QMP requires an exact three-part enrolled version")
    if not isinstance(channel, socket.socket):
        raise QmpMonitorError("QMP requires an already connected stream socket")
    try:
        stream = channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
        channel.getpeername()
    except OSError as exc:
        raise QmpMonitorError("QMP requires an already connected stream socket") from exc
    if not stream:
        raise QmpMonitorError("QMP requires an already connected stream socket")

    monitor = _QmpMonitor(channel)
    try:
        monitor._handshake(expected_version, budget)
        yield monitor
    finally:
        monitor._close()


@contextmanager
def open_installer_monitor(
    channel: socket.socket, *, profile: "InstallerProfile", expected_version: tuple[int, int, int],
    budget: Budget, operator_authorized: bool,
) -> Iterator[_QmpMonitor]:
    """Expose the installer monitor only after it has inspected the paused machine.

    The caller verifies the host processes, arguments, descriptors and isolation
    independently before adoption. The final synchronous check must return True.
    """
    with open_qmp_monitor(
        channel, expected_version=expected_version, budget=budget, operator_authorized=operator_authorized,
    ) as monitor:
        monitor.require_windows_installer(profile, budget)
        yield monitor


@contextmanager
def open_restored_monitor(
    channel: socket.socket, *, profile: "RestoredProfile", expected_version: tuple[int, int, int],
    budget: Budget, operator_authorized: bool,
) -> Iterator[_QmpMonitor]:
    """Inspect a paused disk-only restore after independent host and snapshot verification."""
    with open_qmp_monitor(
        channel, expected_version=expected_version, budget=budget, operator_authorized=operator_authorized,
    ) as monitor:
        monitor.require_windows_restore(profile, budget)
        yield monitor


@contextmanager
def open_trial_monitor(
    channel: socket.socket, *, profile: "TrialProfile", handoff: "ExportWriter", observed_sha256: str,
    qemu_task_ids: frozenset[int], expected_version: tuple[int, int, int], budget: Budget, operator_authorized: bool,
) -> Iterator[_QmpMonitor]:
    """Inspect an independently verified trial provider. Only status and paused quit are available.

    The caller must match the QMP peer to the observed writer process, verify
    both provider commands and supply the independent handoff digest and
    the QEMU task IDs observed outside the guest, excluding its leader.
    """
    with open_qmp_monitor(
        channel, expected_version=expected_version, budget=budget, operator_authorized=operator_authorized,
    ) as monitor:
        monitor._inspect_trial(profile, handoff, observed_sha256, qemu_task_ids, budget)
        yield monitor
