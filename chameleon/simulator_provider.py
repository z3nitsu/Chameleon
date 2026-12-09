# SPDX-License-Identifier: GPL-3.0-or-later
"""Pin and launch the enrolled simulator providers inside the reviewed Linux guest."""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from enum import StrEnum
from pathlib import PurePosixPath
from typing import BinaryIO

from .boot_artifacts import (
    BootArtifactError,
    _check_chain,
    _directory_chain,
    _entry_stat,
    _hash_file,
    _linux_flags,
    _state,
)


class SimulatorProvider(StrEnum):
    DNS = "dns"
    HTTP = "http"


class SimulatorProviderError(ValueError):
    """A fixed simulator provider could not be pinned or launched."""


_COMMAND = {
    SimulatorProvider.DNS: ("/usr/bin/coredns", "-conf", "Corefile"),
    SimulatorProvider.HTTP: (
        "/usr/sbin/nginx", "-e", "stderr", "-p", "./", "-c", "nginx.conf", "-g", "master_process off;",
    ),
}
_MAX_EXECUTABLE_BYTES = 128 * 1024 * 1024
_ELF_HEADER_BYTES = 64
_ELF_MACHINE_X86_64 = 62
_SHA256 = re.compile(r"[0-9a-f]{64}")
_ENVIRONMENT = {"LC_ALL": "C", "TZ": "UTC"}

# This code is passed verbatim to the trusted guest interpreter. Only the two
# inherited descriptor numbers and the closed provider argv vary per launch.
_EXEC_SHIM = """\
import os
import resource
import sys

try:
    executable = int(sys.argv[1])
    workspace = int(sys.argv[2])
    os.fchdir(workspace)
    os.close(workspace)
    os.set_inheritable(executable, False)
    for key, limit in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_FSIZE, 4 * 1024 * 1024)):
        soft, hard = resource.getrlimit(key)
        bound = min(value for value in (limit, soft, hard) if value != resource.RLIM_INFINITY)
        resource.setrlimit(key, (bound, bound))
    os.execve(executable, sys.argv[3:], dict(os.environ))
except (OSError, ValueError, NotImplementedError):
    try:
        os.write(2, b"Chameleon simulator provider setup failed.\\n")
    finally:
        os._exit(126)
"""


def _command(provider: SimulatorProvider) -> tuple[str, ...]:
    if type(provider) is not SimulatorProvider:
        raise SimulatorProviderError("An enrolled simulator provider is required")
    return _COMMAND[provider]


def _check_executable(info: os.stat_result, directory_device: int) -> None:
    mode = info.st_mode
    if (
        not stat.S_ISREG(mode) or info.st_nlink != 1 or info.st_uid != 0 or info.st_dev != directory_device
        or not mode & stat.S_IXOTH or mode & (stat.S_IWGRP | stat.S_IWOTH | stat.S_ISUID | stat.S_ISGID)
        or not _ELF_HEADER_BYTES <= info.st_size <= _MAX_EXECUTABLE_BYTES
    ):
        raise SimulatorProviderError("Simulator provider ownership, executable mode, type, or extent is invalid")


def _check_elf(fd: int) -> None:
    header = os.pread(fd, _ELF_HEADER_BYTES, 0)
    if (
        len(header) != _ELF_HEADER_BYTES or header[:7] != b"\x7fELF\x02\x01\x01"
        or int.from_bytes(header[18:20], "little") != _ELF_MACHINE_X86_64
        or int.from_bytes(header[20:24], "little") != 1
        or int.from_bytes(header[52:54], "little") != _ELF_HEADER_BYTES
    ):
        raise SimulatorProviderError("Simulator provider lacks a native x86-64 ELF header")
    if int.from_bytes(header[16:18], "little") not in (2, 3):
        raise SimulatorProviderError("Simulator provider ELF object is outside the executable profile")


@contextmanager
def open_simulator_provider(provider: SimulatorProvider, executable_sha256: str) -> Iterator[int]:
    """Yield a checked read-only provider FD under the immutable guest image policy."""
    path = PurePosixPath(_command(provider)[0])
    if type(executable_sha256) is not str or _SHA256.fullmatch(executable_sha256) is None:
        raise SimulatorProviderError("A canonical enrolled simulator executable digest is required")
    with ExitStack() as stack:
        try:
            directory_flags, file_flags = _linux_flags()
            chain = _directory_chain(str(path.parent), 0, directory_flags, stack)
            if any(item.initial.st_mode & (stat.S_IWGRP | stat.S_IWOTH) for item in chain):
                raise SimulatorProviderError("Simulator provider ancestors must deny group and other write access")
            directory = chain[-1]
            initial = _entry_stat(path.name, directory.fd)
            _check_executable(initial, directory.initial.st_dev)
            fd = os.open(path.name, file_flags, dir_fd=directory.fd)
            stack.callback(os.close, fd)
            expected = _state(initial, exact=True)
            if _state(os.fstat(fd), exact=True) != expected:
                raise SimulatorProviderError("Simulator provider changed while opening")
            _check_elf(fd)
            if _hash_file(fd, initial.st_size) != executable_sha256:
                raise SimulatorProviderError("Simulator provider digest differs from its enrollment")
            if (
                _state(os.fstat(fd), exact=True) != expected
                or _state(_entry_stat(path.name, directory.fd), exact=True) != expected
            ):
                raise SimulatorProviderError("Simulator provider changed during digest verification")
            _check_chain(chain)
        except (OSError, BootArtifactError) as exc:
            raise SimulatorProviderError("Could not pin the enrolled simulator executable") from exc
        yield fd


def launch_simulator_provider(
    provider: SimulatorProvider, descriptor: int, workspace_fd: int, *, stdout: BinaryIO, stderr: BinaryIO,
) -> subprocess.Popen:
    """Start the fixed provider under the supervisor's already verified guest confinement.

    The caller retains both checked descriptors through launch, supplies separate
    supervised logs, and owns the child timeout, teardown and exit assessment.
    The immutable image also pins the trusted interpreter and the provider's
    loader and libraries. This function does not determine service readiness.
    """
    command = _command(provider)
    if (
        sys.platform != "linux" or sys.version_info[:2] != (3, 14) or os.execve not in os.supports_fd
        or not sys.executable or not PurePosixPath(sys.executable).is_absolute() or os.geteuid() == 0
    ):
        raise SimulatorProviderError("Simulator provider launch requires the unprivileged enrolled Linux Python 3.14")
    if type(descriptor) is not int or type(workspace_fd) is not int or min(descriptor, workspace_fd) < 3:
        raise SimulatorProviderError("Simulator launch requires the enrolled provider and workspace descriptors")
    try:
        workspace = os.fstat(workspace_fd)
        if (
            descriptor == workspace_fd or not stat.S_ISDIR(workspace.st_mode) or workspace.st_uid != os.geteuid()
            or stat.S_IMODE(workspace.st_mode) != 0o700
        ):
            raise SimulatorProviderError("Simulator launch requires a private workspace owned by the supervisor")
        stdout_fd, stderr_fd = stdout.fileno(), stderr.fileno()
        if len({descriptor, workspace_fd, stdout_fd, stderr_fd}) != 4:
            raise SimulatorProviderError("Simulator provider requires separate console and diagnostic streams")
        first, second = os.fstat(stdout_fd), os.fstat(stderr_fd)
        if (first.st_dev, first.st_ino) == (second.st_dev, second.st_ino):
            raise SimulatorProviderError("Simulator provider output streams share the same underlying file")
        return subprocess.Popen(
            (sys.executable, "-I", "-S", "-B", "-c", _EXEC_SHIM, str(descriptor), str(workspace_fd), *command),
            cwd="/", stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
            close_fds=True, pass_fds=(descriptor, workspace_fd), env=_ENVIRONMENT.copy(),
        )
    except SimulatorProviderError:
        raise
    except (AttributeError, OSError, OverflowError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        raise SimulatorProviderError("Could not start the enrolled simulator child") from exc
