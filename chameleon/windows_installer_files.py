# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the exact open files selected for a disconnected Windows Setup launch."""

from dataclasses import dataclass, replace
from hashlib import sha256
from math import inf
import os
from pathlib import Path
import socket
import stat
import struct
from threading import Event
from time import monotonic

from .boot_artifacts import _state
from .config import ConfigurationError
from .controller import Budget
from .windows_deployment import read_deployment
from .windows_installer import InstallerProfile, RestoredProfile, SetupDisc


_ERROR = "Windows installer descriptors are unsafe, changed or inconsistent with the deployment"


def _require(condition: bool) -> None:
    if not condition:
        raise ConfigurationError(_ERROR)


def _check_budget(budget: Budget) -> None:
    _require(type(budget) is Budget and type(budget.deadline) in (int, float)
             and -inf < budget.deadline <= monotonic() + 7200
             and (budget.cancellation is None or type(budget.cancellation) is Event))
    budget.check()


def _channel(fd: int) -> tuple[int, int]:
    """Expect a quiet, anonymous local endpoint created by this controller."""
    info = os.fstat(fd)
    _require(stat.S_ISSOCK(info.st_mode) and not os.get_inheritable(fd))
    with socket.fromfd(fd, socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        _require(channel.getsockopt(socket.SOL_SOCKET, socket.SO_DOMAIN) == socket.AF_UNIX)
        _require(channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM)
        _require(channel.getsockname() == channel.getpeername() == "")
        peer = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
        _require(struct.unpack("iII", peer) == (os.getpid(), os.geteuid(), os.getegid()))
        try:
            channel.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT)
        except BlockingIOError:
            return info.st_dev, info.st_ino
        raise ConfigurationError(_ERROR)


def _file_states(profile: InstallerProfile | RestoredProfile) -> tuple[tuple[int, ...], ...]:
    import fcntl

    states = []
    expected = [
        (profile.code_fd, profile.code_bytes, False), (profile.vars_fd, profile.vars_bytes, True),
        (profile.disk_fd, profile.disk_bytes, True),
    ]
    expected.extend((fd, size, False) for _, _, fd, size in profile._optical())
    for fd, size, writable in expected:
        info = os.fstat(fd)
        flags = fcntl.fcntl(fd, fcntl.F_GETFL)
        _require(not os.get_inheritable(fd) and not flags & (os.O_PATH | os.O_APPEND | os.O_DIRECT))
        _require(flags & os.O_ACCMODE == (os.O_RDWR if writable else os.O_RDONLY))
        _require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1)
        _require(stat.S_IMODE(info.st_mode) in ((0o600,) if writable else (0o400, 0o444)))
        _require(info.st_size == size)
        states.append(_state(info, exact=True))
    _require(len({s[:2] for s in states}) == len(states))
    return tuple(states)


@dataclass(frozen=True, slots=True)
class InstallerFiles:
    """A point-in-time binding. The caller keeps the original files open and exclusive."""

    profile: InstallerProfile
    _states: tuple[tuple[int, ...], ...]
    _channels: tuple[tuple[int, int], tuple[int, int]]

    def recheck(self) -> None:
        """Revalidate all six descriptors immediately before handing them to the children."""
        try:
            _require((_channel(self.profile.monitor_fd), _channel(self.profile.tpm_fd)) == self._channels)
        except OSError:
            raise ConfigurationError(_ERROR) from None
        self.recheck_files()

    def recheck_files(self) -> None:
        """Recheck file identity and access before resume, after handing off the channels."""
        try:
            _require(_file_states(self.profile) == self._states)
        except OSError:
            raise ConfigurationError(_ERROR) from None


def _verify_bytes(fd: int, size: int, expected: str | None, budget: Budget) -> None:
    digest = sha256()
    offset = 0
    while offset < size:
        budget.check()
        data = os.pread(fd, min(1024 * 1024, size - offset), offset)
        _require(bool(data))
        if expected is None:
            _require(data.count(0) == len(data))
        else:
            digest.update(data)
        offset += len(data)
    budget.check()
    _require(not os.pread(fd, 1, size) and (expected is None or digest.hexdigest() == expected))


def pin_installer_files(
    deployment: Path, deployment_sha256: str, *, code_fd: int, vars_fd: int, disk_fd: int, media_fd: int,
    monitor_fd: int, tpm_fd: int, budget: Budget, answer: SetupDisc | None = None,
) -> InstallerFiles:
    """Verify pre-opened Setup inputs without taking ownership or changing file offsets."""
    _check_budget(budget)
    plan = read_deployment(deployment, deployment_sha256)["deployment"]
    try:
        profile = InstallerProfile._from_plan(
            plan, code_fd=code_fd, vars_fd=vars_fd, disk_fd=disk_fd, media_fd=media_fd,
            monitor_fd=monitor_fd, tpm_fd=tpm_fd,
        )
        if answer is not None:
            _require(type(answer) is SetupDisc)
            _require(all(item["sha256"] != answer.sha256 for item in plan["inputs"].values()))
            profile = replace(profile, answer=answer)
        channels = (_channel(monitor_fd), _channel(tpm_fd))
        _require(channels[0] != channels[1])
        pinned = InstallerFiles(profile, _file_states(profile), channels)
        inputs = plan["inputs"]
        _verify_bytes(code_fd, profile.code_bytes, inputs["uefi_code"]["sha256"], budget)
        _verify_bytes(vars_fd, profile.vars_bytes, inputs["uefi_vars"]["sha256"], budget)
        if answer is not None:
            _verify_bytes(answer.fd, answer.size, answer.sha256, budget)
        _verify_bytes(media_fd, profile.media_bytes, inputs["media"]["sha256"], budget)
        _verify_bytes(disk_fd, profile.disk_bytes, None, budget)
        pinned.recheck()
        budget.check()
        return pinned
    except TimeoutError:
        raise
    except (OSError, OverflowError, ValueError):
        raise ConfigurationError(_ERROR) from None
