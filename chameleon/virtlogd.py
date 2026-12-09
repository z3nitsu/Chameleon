# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect the pinned system virtlogd defaults without contacting its socket."""

import os
import re
import selectors
import stat
import subprocess
import sys
import time
from contextlib import ExitStack
from dataclasses import asdict, dataclass, field
from hashlib import sha256

from .virtualization import PreflightError


_SYSTEMCTL = (
    "/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password", "show", "virtlogd.service",
    "--property=MainPID,LoadState,ActiveState,SubState",
)
_DAEMON = "virtlogd"
_CONFIG = "virtlogd.conf"
_SOCKET = "virtlogd-sock"
_UNIT_TIMEOUT = 2.0
_MAX_UNIT_BYTES = 1024
_MAX_BINARY_BYTES = 8 * 1024 * 1024
_MAX_CONFIG_BYTES = 64 * 1024
_MAX_PROC_STAT_BYTES = 1024 * 1024
_MAX_PROCESS_BYTES = 16 * 1024
_MAX_PID = 2**31 - 1
_NANOSECONDS = 1_000_000_000
_SHA256 = re.compile(r"[0-9a-f]{64}")

# These are the reviewed libvirt 12.0.0 rotation defaults for one log path.
_FILE_LIMIT_BYTES = 2 * 1024 * 1024
_BACKUPS = 3
_Directory = tuple[int | None, str, int, tuple[int, ...]]


class VirtlogdError(PreflightError):
    """The system log daemon could not be matched to its enrolled profile."""


@dataclass(frozen=True, slots=True)
class VirtlogdPolicy:
    """Digest of the operator-reviewed libvirt 12.0.0 distribution binary."""

    binary_sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.binary_sha256, str) or not _SHA256.fullmatch(self.binary_sha256):
            raise VirtlogdError("Virtlogd policy requires a reviewed lowercase SHA-256 digest")


@dataclass(frozen=True, slots=True)
class VirtlogdFacts:
    pid: int
    start_ticks: int
    socket_device: int
    socket_inode: int
    binary_sha256: str
    config_sha256: str
    retained_limit_bytes: int = field(default=_FILE_LIMIT_BYTES * (1 + _BACKUPS), init=False)
    executable_identity_verified: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _show_unit() -> bytes:
    deadline = time.monotonic() + _UNIT_TIMEOUT
    with selectors.DefaultSelector() as selector:
        process = subprocess.Popen(
            _SYSTEMCTL,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd="/",
            env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"},
        )
        assert process.stdout is not None
        try:
            selector.register(process.stdout, selectors.EVENT_READ)
            output = bytearray()
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise VirtlogdError("The read-only systemd query timed out")
                data = os.read(process.stdout.fileno(), _MAX_UNIT_BYTES + 1 - len(output))
                if not data:
                    break
                output.extend(data)
                if len(output) > _MAX_UNIT_BYTES:
                    raise VirtlogdError("The systemd unit facts exceed their byte limit")
            remaining = deadline - time.monotonic()
            if remaining <= 0 or process.wait(timeout=remaining) != 0:
                raise VirtlogdError("Could not confirm the systemd virtlogd unit")
            return bytes(output)
        finally:
            try:
                if process.poll() is None:
                    process.kill()
                    try:
                        process.wait(timeout=0.1)
                    except subprocess.TimeoutExpired:
                        pass
            finally:
                process.stdout.close()


def _positive_decimal(value: bytes, maximum: int) -> int:
    if not re.fullmatch(rb"[1-9][0-9]{0,19}", value) or int(value) > maximum:
        raise VirtlogdError("Virtlogd inspection returned an invalid numeric identity")
    return int(value)


def _unit_pid(raw: bytes) -> int:
    if not 0 < len(raw) <= _MAX_UNIT_BYTES:
        raise VirtlogdError("Missing or oversized systemd unit facts")
    fields: dict[bytes, bytes] = {}
    for line in raw.removesuffix(b"\n").split(b"\n"):
        key, separator, value = line.partition(b"=")
        if not separator or key in fields:
            raise VirtlogdError("Systemd returned malformed or duplicate unit properties")
        fields[key] = value
    pid = _positive_decimal(fields.pop(b"MainPID", b""), _MAX_PID)
    if pid <= 1 or fields != {b"LoadState": b"loaded", b"ActiveState": b"active", b"SubState": b"running"}:
        raise VirtlogdError("The system virtlogd unit is outside the reviewed running profile")
    return pid


def _start_ticks(raw: bytes, pid: int) -> int:
    header, delimiter, remaining = raw.rpartition(b") ")
    fields = remaining.split()
    if (
        not delimiter or not header.startswith(f"{pid} (".encode("ascii")) or len(fields) < 20
        or fields[0] not in (b"R", b"S", b"D")
    ):
        raise VirtlogdError("Virtlogd has no stable live process identity")
    return _positive_decimal(fields[19], 2**64 - 1)


def _check_root_status(raw: bytes, pid: int) -> None:
    fields: dict[bytes, list[bytes]] = {}
    for line in raw.split(b"\n"):
        name, separator, value = line.partition(b":")
        if name in (b"Pid", b"Tgid", b"Uid"):
            if not separator or name in fields:
                raise VirtlogdError("Virtlogd process status contains ambiguous identity fields")
            fields[name] = value.split()
    pid_field = str(pid).encode("ascii")
    if fields != {b"Pid": [pid_field], b"Tgid": [pid_field], b"Uid": [b"0"] * 4}:
        raise VirtlogdError("Virtlogd MainPID does not match the expected root process identity")


def _boot_seconds(raw: bytes) -> int:
    entries = [line.split() for line in raw.split(b"\n") if line.startswith((b"btime ", b"btime\t"))]
    if len(entries) != 1 or len(entries[0]) != 2:
        raise VirtlogdError("The kernel did not report a unique boot time")
    return _positive_decimal(entries[0][1], 2**63 - 1)


def _earliest_start(boot: int, ticks: int) -> int:
    rate = os.sysconf("SC_CLK_TCK")
    if type(rate) is not int or not 0 < rate <= _NANOSECONDS:
        raise VirtlogdError("The kernel did not report a supported process clock tick rate")
    age_ns = ticks * _NANOSECONDS // rate
    boot_age = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    if age_ns > boot_age:
        raise VirtlogdError("Virtlogd process start ticks are outside the current boot")
    if abs(time.time_ns() - boot_age - boot * _NANOSECONDS) > 2 * _NANOSECONDS:
        raise VirtlogdError("Host wall clock and kernel boot time disagree")
    # Leave one boot-time second and one tick for the integer clock representations.
    return (boot - 1) * _NANOSECONDS + (ticks - 1) * _NANOSECONDS // rate


def _metadata(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink,
        info.st_size, info.st_mtime_ns, info.st_ctime_ns,
    )


def _entry(parent: int | None, name: str) -> os.stat_result:
    return os.stat(name, dir_fd=parent, follow_symlinks=False)


def _directory(stack: ExitStack, parent: int | None, name: str, enrolled: list[_Directory]) -> int:
    descriptor = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    stack.callback(os.close, descriptor)
    info = os.fstat(descriptor)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise VirtlogdError("Virtlogd inspection path has an untrusted directory")
    identity = _metadata(info)[:5]
    enrolled.append((parent, name, descriptor, identity))
    return descriptor


def _socket_metadata(parent: int) -> os.stat_result:
    info = _entry(parent, _SOCKET)
    if (
        not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
        or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise VirtlogdError("The virtlogd socket differs from the reviewed root-owned local endpoint")
    return info


def _read(parent: int, name: str, limit: int, *, mode: int | None = None) -> tuple[bytes, os.stat_result]:
    before = _entry(parent, name)
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise VirtlogdError("Virtlogd inspection requires a single-link regular input file")
    if mode is not None and (
        before.st_uid != 0 or before.st_gid != 0 or stat.S_IMODE(before.st_mode) != mode or before.st_size > limit
    ):
        raise VirtlogdError("Virtlogd binary or configuration differs from its reviewed file policy")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY
    descriptor = os.open(name, flags, dir_fd=parent)
    try:
        fields = slice(None) if mode is not None else slice(6)
        if _metadata(os.fstat(descriptor))[fields] != _metadata(before)[fields]:
            raise VirtlogdError("A virtlogd inspection file changed while opening")
        data = bytearray()
        while len(data) <= limit:
            chunk = os.read(descriptor, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if len(data) > limit:
            raise VirtlogdError("A virtlogd inspection file exceeds its byte limit")
        if mode is not None and (len(data) != before.st_size or _metadata(os.fstat(descriptor)) != _metadata(before)):
            raise VirtlogdError("A virtlogd inspection file changed while reading")
        return bytes(data), before
    finally:
        os.close(descriptor)


def _require_default_config(raw: bytes) -> None:
    for line in raw.split(b"\n"):
        if any((byte < 32 and byte != 9) or byte == 127 for byte in line):
            raise VirtlogdError("Virtlogd configuration contains unsupported control bytes")
        content = line.strip(b" \t")
        if content and not content.startswith(b"#"):
            raise VirtlogdError("The reviewed virtlogd profile requires a comments-only default configuration")


def _process_snapshot(process: int, pid: int) -> int:
    ticks = _start_ticks(_read(process, "stat", _MAX_PROCESS_BYTES)[0], pid)
    if _read(process, "cmdline", _MAX_PROCESS_BYTES)[0] != b"/usr/sbin/virtlogd\0":
        raise VirtlogdError("Virtlogd does not have the reviewed single-argument command line")
    _check_root_status(_read(process, "status", _MAX_PROCESS_BYTES)[0], pid)
    return ticks


def inspect_virtlogd(policy: VirtlogdPolicy) -> VirtlogdFacts:
    """Check the reviewed rotation profile for a fresh, dedicated log path.

    These facts rely on the operator-pinned system package and stable host
    clock and deployment. The binary digest identifies the file on disk.
    """
    if sys.platform != "linux":
        raise VirtlogdError("Virtlogd inspection requires the Linux lab host")
    if not isinstance(policy, VirtlogdPolicy):
        raise VirtlogdError("Virtlogd inspection requires an enrolled policy")
    try:
        pid = _unit_pid(_show_unit())
        with ExitStack() as stack:
            enrolled: list[_Directory] = []
            root = _directory(stack, None, "/", enrolled)
            proc = _directory(stack, root, "proc", enrolled)
            process = _directory(stack, proc, str(pid), enrolled)
            sbin = _directory(stack, _directory(stack, root, "usr", enrolled), "sbin", enrolled)
            config_dir = _directory(stack, _directory(stack, root, "etc", enrolled), "libvirt", enrolled)
            run_dir = _directory(stack, _directory(stack, root, "run", enrolled), "libvirt", enrolled)
            boot = _boot_seconds(_read(proc, "stat", _MAX_PROC_STAT_BYTES)[0])
            ticks = _process_snapshot(process, pid)
            socket = _socket_metadata(run_dir)
            binary, binary_info = _read(sbin, _DAEMON, _MAX_BINARY_BYTES, mode=0o755)
            config, config_info = _read(config_dir, _CONFIG, _MAX_CONFIG_BYTES, mode=0o644)
            digest = sha256(binary).hexdigest()
            if not binary or digest != policy.binary_sha256:
                raise VirtlogdError("The on-disk virtlogd binary does not match its reviewed digest")
            _require_default_config(config)
            start = _earliest_start(boot, ticks)
            if any(max(info.st_mtime_ns, info.st_ctime_ns) >= start for info in (binary_info, config_info)):
                raise VirtlogdError("Virtlogd binary and configuration must predate the running daemon")

            if (
                _unit_pid(_show_unit()) != pid or _process_snapshot(process, pid) != ticks
                or _boot_seconds(_read(proc, "stat", _MAX_PROC_STAT_BYTES)[0]) != boot
                or _metadata(_socket_metadata(run_dir)) != _metadata(socket)
                or _metadata(_entry(sbin, _DAEMON)) != _metadata(binary_info)
                or _metadata(_entry(config_dir, _CONFIG)) != _metadata(config_info)
            ):
                raise VirtlogdError("Virtlogd process or enrolled paths changed during inspection")
            for parent, name, descriptor, identity in enrolled:
                if _metadata(_entry(parent, name))[:5] != identity or _metadata(os.fstat(descriptor))[:5] != identity:
                    raise VirtlogdError("A virtlogd inspection directory changed during inspection")
    except VirtlogdError:
        raise
    except (OSError, subprocess.SubprocessError, ValueError):
        raise VirtlogdError("Virtlogd facts could not be collected safely") from None
    return VirtlogdFacts(pid, ticks, socket.st_dev, socket.st_ino, digest, sha256(config).hexdigest())
