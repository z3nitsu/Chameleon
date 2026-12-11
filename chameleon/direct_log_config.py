# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe the reviewed on-disk configuration for the enrolled libvirt provider."""

import os
import re
import stat
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite

from .boot_artifacts import _check_chain, _directory_chain, _entry_stat, _linux_flags, _state
from .connected_qemu_runtime import _require_caller_pid_namespace
from .console_capture import LogIdentity
from .controller import Budget
from .host_link_identity import _boot_id, _open_directory, _read_entry, _require_procfs
from .virtlogd import _boot_seconds, _check_root_status, _earliest_start, _start_ticks
from .virtualization import PreflightError, _UUID


_DIRECTORY = "/etc/libvirt"
_FILE = "qemu.conf"
_MONOLITHIC_FILE = "libvirtd.conf"
MONOLITHIC_DAEMON_CONFIG_PATH = f"{_DIRECTORY}/{_MONOLITHIC_FILE}"
_MAX_CONFIG_BYTES = 64 * 1024
_MAX_PROC_STAT_BYTES = 1024 * 1024
_MAX_PROCESS_BYTES = 16 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")
_FILE_SETTING = re.compile(rb'stdio_handler[ \t]*=[ \t]*"file"')
_MONOLITHIC_SETTINGS = {
    b"auth_unix_rw": rb'"none"',
    b"auth_unix_ro": rb'"none"',
    b"unix_sock_rw_perms": rb'"0600"',
    b"unix_sock_ro_perms": rb'"0600"',
    b"unix_sock_admin_perms": rb'"0600"',
    b"listen_tcp": rb"0",
    b"listen_tls": rb"0",
    b"access_drivers": rb'\[[ \t]*"none"[ \t]*\]',
}


class DirectLogConfigError(PreflightError):
    """The on-disk setting or its process-time relationship is unavailable."""


@dataclass(frozen=True, slots=True)
class DirectLogConfigFacts:
    """Protected, exact config bytes observed with an enrolled root leader."""

    pid: int
    start_ticks: int
    host_boot_id: str
    config_sha256: str
    config_identity: LogIdentity
    config_bytes: int
    config_mode: int
    config_mtime_ns: int
    config_ctime_ns: int


def _require_direct_file(raw: bytes) -> None:
    setting_seen = False
    for line in raw.split(b"\n"):
        if any((byte < 32 and byte != 9) or byte == 127 for byte in line):
            raise DirectLogConfigError("The direct-file configuration contains unsupported control bytes")
        content = line.strip(b" \t")
        if not content or content.startswith(b"#"):
            continue
        if setting_seen or not _FILE_SETTING.fullmatch(content):
            raise DirectLogConfigError("The reviewed configuration permits only one active direct-file setting")
        setting_seen = True
    if not setting_seen:
        raise DirectLogConfigError("The reviewed configuration lacks its active direct-file setting")


def _require_monolithic_daemon(raw: bytes) -> None:
    seen = set()
    for line in raw.split(b"\n"):
        if any((byte < 32 and byte != 9) or byte == 127 for byte in line):
            raise DirectLogConfigError("The monolithic daemon configuration contains unsupported control bytes")
        content = line.partition(b"#")[0].strip(b" \t")
        if not content:
            continue
        key, operator, value = content.partition(b"=")
        key = key.strip(b" \t")
        pattern = _MONOLITHIC_SETTINGS.get(key)
        if not operator or pattern is None or not re.fullmatch(pattern, value.strip(b" \t")):
            raise DirectLogConfigError("The monolithic daemon configuration contains an unreviewed assignment")
        if key in seen:
            raise DirectLogConfigError("The monolithic daemon configuration repeats an assignment")
        seen.add(key)
    if seen != _MONOLITHIC_SETTINGS.keys():
        raise DirectLogConfigError("The monolithic daemon configuration lacks a required assignment")


def _read_config(name: str, parent: int, flags: int, budget: Budget, stack: ExitStack) -> tuple[int, bytes, os.stat_result]:
    initial = _entry_stat(name, parent)
    if (
        not stat.S_ISREG(initial.st_mode) or initial.st_nlink != 1 or initial.st_uid != 0 or initial.st_gid != 0
        or stat.S_IMODE(initial.st_mode) not in (0o600, 0o640, 0o644)
        or not 0 < initial.st_size <= _MAX_CONFIG_BYTES
    ):
        raise DirectLogConfigError("The enrolled driver configuration must be a protected single-link root file")
    fd = os.open(name, flags, dir_fd=parent)
    stack.callback(os.close, fd)
    if _state(os.fstat(fd), exact=True) != _state(initial, exact=True):
        raise DirectLogConfigError("The driver configuration changed while opening")
    raw = bytearray()
    while len(raw) <= initial.st_size:
        budget.check()
        chunk = os.read(fd, initial.st_size + 1 - len(raw))
        if not chunk:
            break
        raw.extend(chunk)
    if len(raw) != initial.st_size:
        raise DirectLogConfigError("The driver configuration changed length while reading")
    return fd, bytes(raw), initial


def _sample_start(proc: int, process: int, pid: int, start_ticks: int, host_boot_id: str) -> tuple[int, int]:
    if _boot_id(proc) != host_boot_id:
        raise DirectLogConfigError("The current Linux boot differs from direct-file enrollment")
    boot_seconds = _boot_seconds(_read_entry(proc, "stat", _MAX_PROC_STAT_BYTES))
    if _start_ticks(_read_entry(process, "stat", _MAX_PROCESS_BYTES), pid) != start_ticks:
        raise DirectLogConfigError("The enrolled libvirt provider generation changed during inspection")
    _check_root_status(_read_entry(process, "status", _MAX_PROCESS_BYTES), pid)
    return boot_seconds, _earliest_start(boot_seconds, start_ticks)


def inspect_direct_log_config(
    *, pid: int, start_ticks: int, host_boot_id: str, config_sha256: str, budget: Budget, operator_authorized: bool,
) -> DirectLogConfigFacts:
    """Check the exact configuration for an operator-owned provider launch.

    The caller independently verifies the system provider's identity, loaded
    executable, argv, and matching root and mount view. It excludes provider
    rebuilds, re-exec, and privileged configuration changes. The age check
    supports startup provenance under a stable wall-clock history. It supplies
    no direct observation of the daemon's in-memory configuration.
    """
    return _inspect_config(
        _FILE, _require_direct_file, pid=pid, start_ticks=start_ticks, host_boot_id=host_boot_id,
        config_sha256=config_sha256, budget=budget, operator_authorized=operator_authorized,
    )


def inspect_monolithic_daemon_config(
    *, pid: int, start_ticks: int, host_boot_id: str, config_sha256: str, budget: Budget, operator_authorized: bool,
) -> DirectLogConfigFacts:
    """Check the dedicated daemon's pinned local-socket and access settings.

    The caller verifies the daemon's launch selected this file and brackets its
    root and mount view. This observes protected on-disk bytes and startup age.
    """
    return _inspect_config(
        _MONOLITHIC_FILE, _require_monolithic_daemon, pid=pid, start_ticks=start_ticks, host_boot_id=host_boot_id,
        config_sha256=config_sha256, budget=budget, operator_authorized=operator_authorized,
    )


def _inspect_config(
    name: str, require_settings: Callable[[bytes], None], *, pid: int, start_ticks: int, host_boot_id: str,
    config_sha256: str, budget: Budget, operator_authorized: bool,
) -> DirectLogConfigFacts:
    if operator_authorized is not True:
        raise DirectLogConfigError("Direct-file config inspection requires explicit operator authorization")
    if (
        type(pid) is not int or not 1 < pid < 2**31 or type(start_ticks) is not int or not 0 < start_ticks < 2**64
        or type(host_boot_id) is not str or not _UUID.fullmatch(host_boot_id) or host_boot_id.replace("-", "") == "0" * 32
        or type(config_sha256) is not str or not _SHA256.fullmatch(config_sha256)
        or type(budget) is not Budget or type(budget.deadline) not in (int, float)
        or (type(budget.deadline) is float and not isfinite(budget.deadline))
    ):
        raise DirectLogConfigError("Direct-file config inspection requires exact enrollment and a finite deadline")
    budget.check()
    try:
        directory_flags, file_flags = _linux_flags()
        with ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            _require_caller_pid_namespace(proc)
            process = _open_directory(stack, str(pid), parent=proc)
            clock = _sample_start(proc, process, pid, start_ticks, host_boot_id)
            budget.check()
            chain = _directory_chain(_DIRECTORY, 0, directory_flags, stack)
            if any(item.initial.st_mode & 0o022 for item in chain):
                raise DirectLogConfigError("The driver configuration has a writable ancestor directory")
            parent = chain[-1].fd
            fd, raw, config = _read_config(name, parent, file_flags, budget, stack)
            require_settings(raw)
            if sha256(raw).hexdigest() != config_sha256:
                raise DirectLogConfigError("The driver configuration bytes differ from enrollment")
            if max(config.st_mtime_ns, config.st_ctime_ns) >= clock[1]:
                raise DirectLogConfigError("The exact driver configuration must predate the enrolled provider start")
            expected = _state(config, exact=True)
            budget.check()
            if _sample_start(proc, process, pid, start_ticks, host_boot_id) != clock:
                raise DirectLogConfigError("The Linux boot clock changed during direct-file config inspection")
            if any(_state(info, exact=True) != expected for info in (os.fstat(fd), _entry_stat(name, parent))):
                raise DirectLogConfigError("The driver configuration metadata changed during inspection")
            _check_chain(chain)
            budget.check()
    except (DirectLogConfigError, TimeoutError):
        raise
    except (OSError, PreflightError) as exc:
        raise DirectLogConfigError("Could not establish the protected libvirt configuration and clock facts") from exc
    return DirectLogConfigFacts(
        pid, start_ticks, host_boot_id, config_sha256, LogIdentity(config.st_dev, config.st_ino), config.st_size,
        stat.S_IMODE(config.st_mode), config.st_mtime_ns, config.st_ctime_ns,
    )
