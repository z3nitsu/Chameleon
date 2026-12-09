# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the reviewed simulator services under a bounded guest supervisor."""

from __future__ import annotations

import os
import re
import signal
import stat
import subprocess
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from math import isfinite
from pathlib import Path
from threading import get_native_id
from time import monotonic, sleep
from typing import BinaryIO

from .console_capture import LogIdentity
from .controller import Budget
from .host_link_identity import PinnedNetworkNamespace, _descend, _open_directory, _read_entry, _require_procfs
from .link_topology import LinkTopologyError
from .paired_http_console import MAX_PAIRED_HTTP_BYTES
from .simulator_listeners import SimulatorListenersPending, require_clean_simulator_listeners, require_simulator_listeners
from .simulator_local_probe import SimulatorLocalUnready, probe_local_simulator
from .simulator_provider import SimulatorProvider, launch_simulator_provider, open_simulator_provider
from .simulator_readiness import decode_simulator_readiness
from .simulator_service_plan import SimulatorServicePlan, open_simulator_workspace, stage_simulator_service_plan
from .worlds import WorldPlan


_CREDENTIALS = re.compile(rb"^(CapInh|CapPrm|CapEff|CapAmb|NoNewPrivs):\t([^\n]*)$", re.MULTILINE)
_REQUIRED_CREDENTIALS = {
    b"CapInh": b"0" * 16, b"CapPrm": b"0" * 16, b"CapEff": b"0" * 16, b"CapAmb": b"0" * 16,
    b"NoNewPrivs": b"1",
}
_MAX_STATUS_BYTES = 16 * 1024
_STARTUP_SECONDS = 12.0
_POLL_SECONDS = 0.1
_STOP_SECONDS = 2.0
_HTTP_ACCESS_LOG = "http-access.log"
_PROVIDER_LOGS = {
    SimulatorProvider.DNS: ("dns.log", "dns-error.log"),
    SimulatorProvider.HTTP: (_HTTP_ACCESS_LOG, "http-error.log"),
}


class SimulatorSupervisorError(RuntimeError):
    """The reviewed providers could not be started, monitored, or reaped safely."""


@dataclass(frozen=True, slots=True)
class SimulatorProviderPins:
    """Executable digests enrolled with the reviewed simulator guest image."""

    dns_sha256: str | None = None
    http_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class _Child:
    role: SimulatorProvider
    executable: int
    process: subprocess.Popen


@dataclass(slots=True)
class _HttpAccessLog:
    workspace: int
    workspace_identity: LogIdentity
    reader: int
    identity: LogIdentity
    owner_uid: int
    _previous: bytes = field(default=b"", init=False, repr=False)
    _extent: int = field(default=0, init=False)

    def _verify_inode(self, info: os.stat_result) -> None:
        if (
            not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1 or info.st_uid != self.owner_uid
            or LogIdentity(info.st_dev, info.st_ino) != self.identity
            or info.st_dev != self.workspace_identity.device
        ):
            raise SimulatorSupervisorError("The simulator HTTP access log differs from the private enrolled inode")

    def _size(self) -> int:
        workspace = os.fstat(self.workspace)
        if (
            not stat.S_ISDIR(workspace.st_mode) or stat.S_IMODE(workspace.st_mode) != 0o700
            or workspace.st_uid != self.owner_uid or LogIdentity(workspace.st_dev, workspace.st_ino) != self.workspace_identity
        ):
            raise SimulatorSupervisorError("The simulator HTTP access log workspace changed")
        info = os.fstat(self.reader)
        self._verify_inode(info)
        self._verify_inode(os.stat(_HTTP_ACCESS_LOG, dir_fd=self.workspace, follow_symlinks=False))
        return info.st_size

    def read_prefix(self) -> bytes:
        try:
            initial_extent = self._size()
            if initial_extent < self._extent:
                raise SimulatorSupervisorError("The simulator HTTP access log was truncated")
            extent = min(initial_extent, MAX_PAIRED_HTTP_BYTES + 1)
            prefix = os.pread(self.reader, extent, 0)
            confirmed = os.pread(self.reader, extent, 0)
            final_extent = self._size()
        except OSError as exc:
            raise SimulatorSupervisorError("The simulator HTTP access log could not be safely sampled") from exc
        if (
            len(prefix) != extent or confirmed != prefix or final_extent < initial_extent
            or not prefix.startswith(self._previous)
        ):
            raise SimulatorSupervisorError("The simulator HTTP access log was rewritten or truncated")
        self._previous = prefix
        self._extent = final_extent
        return prefix


@dataclass(frozen=True, slots=True)
class SimulatorServices:
    """Verified startup record and state of the owned provider children."""

    plan: SimulatorServicePlan
    readiness_frame: bytes = field(repr=False)
    _pinned: PinnedNetworkNamespace = field(repr=False)
    _children: tuple[_Child, ...] = field(repr=False)
    _http_access: _HttpAccessLog | None = field(default=None, repr=False)

    def check_running(self) -> None:
        """Verify provider liveness, executable identity and listener ownership."""
        self._pinned.recheck()
        if not _executables_ready(self._children):
            raise SimulatorSupervisorError("An active simulator provider changed executable identity")
        _require_provider_listeners(self._pinned, self._children)

    def http_access_prefix(self) -> bytes:
        """Read the bounded original append stream from the owned HTTP child."""
        if self._http_access is None:
            raise SimulatorSupervisorError("The simulator HTTP access log is not enrolled")
        return self._http_access.read_prefix()


def _require_service_credentials(uid: int, gid: int) -> None:
    if (
        type(uid) is not int or not 0 < uid < 2**32 - 1 or type(gid) is not int or not 0 < gid < 2**32 - 1
        or os.getresuid() != (uid, uid, uid) or os.getresgid() != (gid, gid, gid) or os.getgroups()
    ):
        raise SimulatorSupervisorError("The simulator supervisor requires the enrolled unprivileged UID and GID")
    with ExitStack() as stack:
        proc = _open_directory(stack, "/proc")
        _require_procfs(proc)
        current = _descend(stack, proc, str(os.getpid()), "task", str(get_native_id()))
        entries = _CREDENTIALS.findall(_read_entry(current, "status", _MAX_STATUS_BYTES))
    if len(entries) != len(_REQUIRED_CREDENTIALS) or dict(entries) != _REQUIRED_CREDENTIALS:
        raise SimulatorSupervisorError("The simulator supervisor must have no new privileges or process capabilities")


@contextmanager
def _open_log(workspace: int, name: str) -> Iterator[BinaryIO]:
    flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open(name, flags, 0o600, dir_fd=workspace)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb", closefd=False) as stream:
            yield stream
    finally:
        os.close(fd)


@contextmanager
def _open_http_access_reader(
    workspace: int, stdout: BinaryIO, workspace_identity: LogIdentity, owner_uid: int,
) -> Iterator[_HttpAccessLog]:
    """Hold a read descriptor for the exact new stdout before provider launch."""
    with ExitStack() as stack:
        try:
            output = os.fstat(stdout.fileno())
            flags = os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOFOLLOW
            reader = os.open(_HTTP_ACCESS_LOG, flags, dir_fd=workspace)
            stack.callback(os.close, reader)
            log = _HttpAccessLog(workspace, workspace_identity, reader, LogIdentity(output.st_dev, output.st_ino), owner_uid)
            log._verify_inode(output)
            if output.st_size != 0 or log._size() != 0:
                raise SimulatorSupervisorError("The simulator HTTP access log must be empty before provider launch")
        except OSError as exc:
            raise SimulatorSupervisorError("The simulator HTTP access log could not be enrolled") from exc
        yield log


def _require_alive(children: tuple[_Child, ...]) -> None:
    for child in children:
        if child.process.poll() is not None:
            raise SimulatorSupervisorError(f"The simulator {child.role.value} provider exited")


def _executables_ready(children: tuple[_Child, ...]) -> bool:
    _require_alive(children)
    with ExitStack() as stack:
        proc = _open_directory(stack, "/proc")
        _require_procfs(proc)
        matches = []
        for child in children:
            process = _open_directory(stack, str(child.process.pid), parent=proc)
            # Follow this proc magic link only for the owned child.
            image = os.stat("exe", dir_fd=process)
            matches.append(os.path.samestat(image, os.fstat(child.executable)))
    _require_alive(children)
    return all(matches)


def _require_provider_listeners(pinned: PinnedNetworkNamespace, children: tuple[_Child, ...]) -> None:
    pids = {child.role: child.process.pid for child in children}
    require_simulator_listeners(pinned, dns_pid=pids.get(SimulatorProvider.DNS), http_pid=pids.get(SimulatorProvider.HTTP))


def _stop_children(children: list[_Child]) -> None:
    """Stop every owned foreground process even if the launch was partial."""
    failures = False
    for child in reversed(children):
        try:
            if child.process.poll() is not None:
                continue
            if child.role is SimulatorProvider.HTTP:
                child.process.send_signal(signal.SIGQUIT)
            else:
                child.process.terminate()
        except ProcessLookupError:
            continue
        except OSError:
            failures = True

    deadline = monotonic() + _STOP_SECONDS
    for child in reversed(children):
        try:
            child.process.wait(timeout=max(0.0, deadline - monotonic()))
        except subprocess.TimeoutExpired:
            try:
                child.process.kill()
            except ProcessLookupError:
                continue
            except OSError:
                failures = True
        except OSError:
            failures = True

    deadline = monotonic() + _STOP_SECONDS
    for child in reversed(children):
        try:
            child.process.wait(timeout=max(0.0, deadline - monotonic()))
        except (OSError, subprocess.TimeoutExpired):
            failures = True
    if failures:
        raise SimulatorSupervisorError("Simulator provider cleanup could not be verified")


def _probe_if_started(
    world: WorldPlan, pinned: PinnedNetworkNamespace, children: tuple[_Child, ...], deadline: float,
) -> bytes | None:
    pinned.recheck()
    if not _executables_ready(children):
        return None
    try:
        _require_provider_listeners(pinned, children)
        frame = probe_local_simulator(world, pinned=pinned, operator_authorized=True, deadline=deadline)
    except (SimulatorListenersPending, SimulatorLocalUnready):
        _require_alive(children)
        return None
    decode_simulator_readiness(frame, world=world)
    pinned.recheck()
    if not _executables_ready(children):
        raise SimulatorSupervisorError("A simulator provider changed during its readiness checks")
    _require_provider_listeners(pinned, children)
    return frame


def _await_readiness(
    world: WorldPlan, pinned: PinnedNetworkNamespace, children: tuple[_Child, ...], budget: Budget,
) -> bytes:
    startup = Budget(budget.run_id, min(budget.deadline, monotonic() + _STARTUP_SECONDS), budget.cancellation)
    while True:
        startup.check()
        frame = _probe_if_started(world, pinned, children, startup.deadline)
        startup.check()
        if frame is not None:
            return frame
        sleep(min(_POLL_SECONDS, max(0.0, startup.deadline - monotonic())))


@contextmanager
def supervise_simulator(
    world: WorldPlan, *, workspace: Path, pins: SimulatorProviderPins, pinned: PinnedNetworkNamespace,
    expected_uid: int, expected_gid: int, operator_authorized: bool, budget: Budget,
) -> Iterator[SimulatorServices]:
    """Stage and run a world inside its approved and independently contained simulator guest.

    The caller enrolls a fresh workspace and namespace, freezes their writers,
    and owns guest shutdown and the dedicated boot and output provenance. Emit
    readiness on the separate startup stream, check child liveness during the
    run, and use a new workspace for each startup attempt.
    """
    if operator_authorized is not True or sys.platform != "linux":
        raise SimulatorSupervisorError("Simulator service startup requires authorized Linux guest operation")
    if type(pinned) is not PinnedNetworkNamespace or type(pins) is not SimulatorProviderPins:
        raise SimulatorSupervisorError("The simulator requires enrolled provider pins and a namespace")
    if type(budget) is not Budget or not isfinite(budget.deadline):
        raise SimulatorSupervisorError("The simulator requires a finite deadline")

    budget.check()
    try:
        pinned.recheck()
        _require_service_credentials(expected_uid, expected_gid)
    except (OSError, LinkTopologyError) as exc:
        raise SimulatorSupervisorError("The simulator guest credentials or namespace could not be verified") from exc

    with ExitStack() as owners:
        workspace_fd = owners.enter_context(open_simulator_workspace(workspace))
        plan = stage_simulator_service_plan(world, workspace)
        info = os.fstat(workspace_fd)
        if plan.workspace_identity != LogIdentity(info.st_dev, info.st_ino):
            raise SimulatorSupervisorError("The compiled simulator configuration belongs to another workspace")
        roles = (
            (SimulatorProvider.DNS, plan.dns_enabled, pins.dns_sha256),
            (SimulatorProvider.HTTP, plan.http_enabled, pins.http_sha256),
        )
        executables = []
        for role, enabled, digest in roles:
            if enabled:
                budget.check()
                if digest is None:
                    raise SimulatorSupervisorError(f"The simulator {role.value} provider needs an executable pin")
                descriptor = owners.enter_context(open_simulator_provider(role, digest))
                executables.append((role, descriptor))

        budget.check()
        require_clean_simulator_listeners(pinned)
        children: list[_Child] = []
        http_access = None
        try:
            for role, descriptor in executables:
                budget.check()
                pinned.recheck()
                output, errors = _PROVIDER_LOGS[role]
                with _open_log(workspace_fd, output) as stdout, _open_log(workspace_fd, errors) as stderr:
                    if role is SimulatorProvider.HTTP:
                        http_access = owners.enter_context(_open_http_access_reader(
                            workspace_fd, stdout, plan.workspace_identity, expected_uid,
                        ))
                    process = launch_simulator_provider(role, descriptor, workspace_fd, stdout=stdout, stderr=stderr)
                    children.append(_Child(role, descriptor, process))
            active = tuple(children)
            frame = _await_readiness(world, pinned, active, budget)
            if http_access is not None and http_access.read_prefix():
                raise SimulatorSupervisorError("The simulator HTTP access log was not empty after local readiness")
            yield SimulatorServices(plan, frame, pinned, active, http_access)
        finally:
            _stop_children(children)
