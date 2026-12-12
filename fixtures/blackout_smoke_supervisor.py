# SPDX-License-Identifier: GPL-3.0-or-later
"""Supervise the reviewed smoke fixtures inside their dedicated Linux guests."""

from base64 import b64encode
from contextlib import ExitStack
from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
from typing import BinaryIO


PYTHON = "/usr/bin/python3.14"
STRACE = "/usr/bin/strace"
FIXTURE = "/fixture/blackout_smoke.py"
FIXTURE_SHA256 = "cad5434f660e6a19f28fe762d29e24f6139c1ce52266b45499e9fda2811bd11d"
_QUIET_FIXTURE = "/fixture/blackout_quiet.py"
_QUIET_FIXTURE_SHA256 = "b9f506d5e8bf37c81e88fd1afd482df27f989582dc532ab8530f65f0ead0932c"
SCRATCH = Path("/tmp")
GUEST_UID = 65534
GUEST_GID = 65534
TIMEOUT_SECONDS = 12
STOP_TIMEOUT_SECONDS = 1
STDOUT_LIMIT = 3584
TRACE_LIMIT = 131072
WAIT_LIMIT = 4096
STDERR_LIMIT = 2048
_FIXTURE_SOURCE_LIMIT = 16384
_PREFIX = b"CHAMELEON_BLACKOUT_SMOKE_V1 "
_NETWORK_PREFIX = b"CHAMELEON_NETWORK_SMOKE_V1 "
_NETWORK_FIXTURE = "/fixture/network_smoke.py"
_NETWORK_FIXTURE_SHA256 = "123c5139036b523dd4801eebf775ccafd42703a6519178bae40b5a9f4283091c"
_NETWORK_FILES_FIXTURE = "/fixture/network_smoke_files.py"
_NETWORK_FILES_FIXTURE_SHA256 = "c60e310bb9ba417181d3cdfd2b7ff9a3c613046f7c84767d5a84ee588522f6ac"
_MEASUREMENT_FIXTURE = "/fixture/paired_dns_measurement.py"
_MEASUREMENT_FIXTURE_SHA256 = "d24db2fce2d2de9c6702eac7a9524b9379402672b4b2393e2d59a619711b89d8"
_DNS_QDISC_FIXTURE = "/fixture/paired_dns_qdisc_measurement.py"
_DNS_QDISC_FIXTURE_SHA256 = "2ad6c010387c272fc72bc50ca7f9a0418a3222957d3db6de43c77593421214ed"
_DNS_GUEST_WORKLOAD = "/usr/lib/python3.14/chameleon/paired_dns_guest_workload.py"
_NETWORK_PROTOCOL = "/usr/lib/python3.14/chameleon/network_smoke_protocol.py"
_SYSCALLS = "execve,clone,clone3,fork,vfork,openat,write,unlink,unlinkat,exit,exit_group"
_QUIET_SYSCALLS = (
    "execve,execveat,clone,clone3,fork,vfork,open,openat,openat2,creat,write,writev,pwrite64,pwritev,pwritev2,"
    "unlink,unlinkat,rename,renameat,renameat2,truncate,ftruncate,link,linkat,symlink,symlinkat,mkdir,mkdirat,rmdir,exit,exit_group"
)
_FIXTURE_SYSCALLS = {
    FIXTURE: _SYSCALLS,
    _QUIET_FIXTURE: _QUIET_SYSCALLS,
    _NETWORK_FIXTURE: _SYSCALLS,
    _NETWORK_FILES_FIXTURE: _SYSCALLS + ",close",
    _MEASUREMENT_FIXTURE: _SYSCALLS,
    _DNS_QDISC_FIXTURE: _SYSCALLS,
}


class SupervisionError(ValueError):
    """Required guest preparation or evidence collection failed."""


@dataclass
class _Stream:
    limit: int
    buffer: bytearray = field(default_factory=bytearray)
    omission: str | None = None

    def append(self, data: bytes) -> None:
        if len(self.buffer) + len(data) > self.limit:
            self.buffer.clear()
            self.omission = "limit"
        else:
            self.buffer.extend(data)


@dataclass
class _Failure:
    stage: str
    kind: str
    errno: int | None = None

    @classmethod
    def from_error(cls, stage: str, error: Exception) -> "_Failure":
        if isinstance(error, OSError):
            errno = error.errno
            return cls(stage, "os-error", errno if type(errno) is int and 0 < errno <= 4095 else None)
        if isinstance(error, ImportError):
            return cls(stage, "missing-import")
        if isinstance(error, subprocess.SubprocessError):
            return cls(stage, "subprocess-error")
        return cls(stage, "layout")


@dataclass
class _Capture:
    stdout: _Stream = field(default_factory=lambda: _Stream(STDOUT_LIMIT))
    trace: _Stream = field(default_factory=lambda: _Stream(TRACE_LIMIT))
    stderr: _Stream = field(default_factory=lambda: _Stream(STDERR_LIMIT))
    outcome: str = "unavailable"
    returncode: int | None = None
    failure: _Failure | None = None

    @classmethod
    def unavailable(cls, failure: _Failure, *, retained: "_Capture | None" = None) -> "_Capture":
        # A failed wait cannot certify an exit. Preserve bounded bytes already
        # read from the two observation streams, including an explicit overflow.
        # The v1 wait frame has one failure slot. Keep the first observation
        # even if later stop or descriptor cleanup encounters another error.
        if retained is not None and retained.failure is not None:
            return retained
        capture = cls(failure=failure)
        if retained is not None:
            capture.stdout, capture.trace = retained.stdout, retained.trace
        for stream in (capture.stdout, capture.trace):
            if not stream.buffer and stream.omission is None:
                stream.omission = "unavailable"
        capture.stderr.omission = "unavailable"
        return capture


def _check_program(path: Path, *, required_mode: int) -> None:
    for directory in reversed(path.parents):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise SupervisionError("Program directory is outside the reviewed root-owned layout")
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o6022
        or not info.st_mode & required_mode
    ):
        raise SupervisionError("Program file is outside the reviewed root-owned layout")


def _check_fixture_source(path: Path, digest: str) -> None:
    _check_program(path, required_mode=stat.S_IROTH)
    with path.open("rb") as source:
        data = source.read(_FIXTURE_SOURCE_LIMIT + 1)
    if len(data) > _FIXTURE_SOURCE_LIMIT or sha256(data).hexdigest() != digest:
        raise SupervisionError("Fixture bytes do not match the reviewed digest")


def _check_guest_layout(fixture_path: str = FIXTURE, digest: str = FIXTURE_SHA256) -> None:
    _check_program(Path(PYTHON), required_mode=stat.S_IXOTH)
    _check_program(Path(STRACE), required_mode=stat.S_IXOTH)
    _check_fixture_source(Path(fixture_path), digest)
    if fixture_path == _NETWORK_FILES_FIXTURE:
        _check_fixture_source(Path(_NETWORK_PROTOCOL), _NETWORK_FIXTURE_SHA256)
    elif fixture_path == _DNS_QDISC_FIXTURE:
        _check_fixture_source(Path(_DNS_GUEST_WORKLOAD), _MEASUREMENT_FIXTURE_SHA256)
    info = SCRATCH.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o1777:
        raise SupervisionError("Guest scratch directory is outside the reviewed layout")


def _apply_guest_limits() -> None:
    # This is a dedicated guest process. Apply inherited bounds before spawning
    # any child. PID 1 independently sets the tmpfs-wide quota and powers off.
    import ctypes
    import resource

    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    libc.prctl.restype = ctypes.c_int
    pr_set_no_new_privs = 38
    if libc.prctl(pr_set_no_new_privs, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "Cannot enable no_new_privs")
    for limit, value in (
        (resource.RLIMIT_CORE, 0),
        (resource.RLIMIT_FSIZE, 16384),
        (resource.RLIMIT_NOFILE, 64),
        (resource.RLIMIT_NPROC, 16),
        (resource.RLIMIT_CPU, 8),
    ):
        soft, hard = resource.getrlimit(limit)
        cap = min(bound for bound in (value, soft, hard) if bound != resource.RLIM_INFINITY)
        resource.setrlimit(limit, (cap, cap))


def _trace_command(trace_path: Path, fixture_path: str) -> list[str]:
    syscalls = _FIXTURE_SYSCALLS.get(fixture_path)
    if syscalls is None:
        raise SupervisionError("Fixture path is outside the reviewed launch roster")
    return [
        STRACE, "-f", "-ttt", "-y", "-s", "128", "-q", "--kill-on-exit",
        "-e", f"trace={syscalls}", "-o", str(trace_path), "--",
        PYTHON, "-I", "-S", "-B", fixture_path,
    ]


def _launch(trace_path: Path, fixture_path: str = FIXTURE) -> subprocess.Popen:
    return subprocess.Popen(
        _trace_command(trace_path, fixture_path),
        cwd="/",
        env={"LC_ALL": "C"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        close_fds=True,
        user=GUEST_UID,
        group=GUEST_GID,
        extra_groups=(),
        umask=0o077,
        start_new_session=True,
    )


def _open_trace_pipe(directory: Path, stack: ExitStack) -> tuple[Path, BinaryIO, BinaryIO]:
    # Root owns the directory and FIFO inode. The tracer can open the FIFO for
    # writing. The fixed unprivileged credentials cannot change the pathname.
    os.chown(directory, 0, GUEST_GID)
    directory.chmod(0o710)
    path = directory / "trace"
    os.mkfifo(path, 0o600)
    os.chown(path, 0, GUEST_GID)
    path.chmod(0o620)
    flags = os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    reader = stack.enter_context(os.fdopen(os.open(path, os.O_RDONLY | flags), "rb", buffering=0))
    # Keep the pipe readable across the interval before strace opens its end.
    hold = stack.enter_context(os.fdopen(os.open(path, os.O_WRONLY | flags), "wb", buffering=0))
    return path, reader, hold


def _wrapper_exited(process: subprocess.Popen) -> bool:
    # Observe without reaping. The PID remains reserved if cleanup still needs
    # to signal the process group led by this child.
    return os.waitid(os.P_PID, process.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None


def _stop_wrapper(process: subprocess.Popen) -> int | None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    try:
        return process.wait(timeout=STOP_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return None


def _drain(
    process: subprocess.Popen, trace: BinaryIO, hold: BinaryIO, deadline: float,
) -> _Capture:
    capture = _Capture()
    try:
        _collect_streams(process, trace, hold, deadline, capture)
    except (OSError, subprocess.SubprocessError) as error:
        capture = _Capture.unavailable(_Failure.from_error("trace-read", error), retained=capture)
    finally:
        if process.returncode is None:
            try:
                status = _stop_wrapper(process)
            except (OSError, subprocess.SubprocessError) as error:
                capture = _Capture.unavailable(_Failure.from_error("trace-read", error), retained=capture)
            else:
                if capture.failure is None:
                    capture.returncode = status
    return capture


def _collect_streams(
    process: subprocess.Popen, trace: BinaryIO, hold: BinaryIO, deadline: float, capture: _Capture,
) -> None:
    with selectors.DefaultSelector() as selected:
        selected.register(process.stdout, selectors.EVENT_READ, capture.stdout)
        selected.register(process.stderr, selectors.EVENT_READ, capture.stderr)
        selected.register(trace, selectors.EVENT_READ, capture.trace)
        while (remaining := deadline - monotonic()) > 0:
            if _wrapper_exited(process):
                hold.close()
                if not selected.get_map():
                    capture.returncode = process.wait(timeout=0)
                    capture.outcome = "exited" if capture.returncode >= 0 else "signaled"
                    return
            for key, _ in selected.select(min(remaining, 0.05)):
                stream = key.data
                data = os.read(key.fd, min(8192, stream.limit - len(stream.buffer) + 1))
                if not data:
                    selected.unregister(key.fileobj)
                    continue
                stream.append(data)
                if stream is capture.trace and not hold.closed:
                    # Preserve the existing writer and prevent subsequent opens.
                    os.fchmod(key.fd, 0o600)
                    hold.close()
                if stream.omission:
                    capture.outcome = "capture-limit"
                    return
    capture.outcome = "timed-out"


def _capture(fixture_path: str = FIXTURE, digest: str = FIXTURE_SHA256) -> _Capture:
    stage = "invocation"
    capture = None
    try:
        if (
            sys.platform != "linux"
            or os.geteuid() != 0
            or len(sys.argv) != 1
            or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode)
        ):
            raise SupervisionError("Supervisor requires its fixed guest init invocation")
        stage = "guest-layout"
        _check_guest_layout(fixture_path, digest)
        stage = "guest-limits"
        _apply_guest_limits()
        # Retain the direct child's wait status until the capture or cleanup reaps it.
        signal.signal(signal.SIGCHLD, signal.SIG_DFL)
        deadline = monotonic() + TIMEOUT_SECONDS
        stage = "trace-pipe"
        with TemporaryDirectory(dir=SCRATCH, prefix=".chameleon-smoke-") as scratch, ExitStack() as stack:
            path, trace, hold = _open_trace_pipe(Path(scratch), stack)
            stage = "launch"
            process = _launch(path, fixture_path)
            stack.enter_context(process.stdout)
            stack.enter_context(process.stderr)
            stage = "trace-read"
            capture = _drain(process, trace, hold, deadline)
        return capture
    except (SupervisionError, ImportError, OSError, subprocess.SubprocessError) as error:
        return _Capture.unavailable(_Failure.from_error(stage, error), retained=capture)


def _frame(console: BinaryIO, tag: bytes, data: bytes, omission: str | None = None, *, prefix: bytes = _PREFIX) -> None:
    if omission:
        body = b"OMITTED " + omission.encode("ascii")
    else:
        body = sha256(data).hexdigest().encode("ascii") + b" " + b64encode(data)
    console.write(prefix + tag + b" " + body + b"\n")


def _emit(console: BinaryIO, capture: _Capture, *, prefix: bytes = _PREFIX) -> None:
    # The trace itself and the captured stderr keep their original byte values.
    # A nonempty or omitted stderr can qualify how the trace may be interpreted.
    wait = {
        "schema_version": 1,
        "wrapper": "strace",
        "outcome": capture.outcome,
        "returncode": capture.returncode,
        "stderr_base64": b64encode(capture.stderr.buffer).decode("ascii") if not capture.stderr.omission else None,
        "stderr_omission": capture.stderr.omission,
    }
    if capture.failure is not None:
        wait["failure"] = asdict(capture.failure)
    response = json.dumps(wait, separators=(",", ":"), sort_keys=True).encode("ascii")
    console.write(prefix + b"BEGIN\n")
    _frame(console, b"STDOUT", bytes(capture.stdout.buffer), capture.stdout.omission, prefix=prefix)
    _frame(console, b"TRACE", bytes(capture.trace.buffer), capture.trace.omission, prefix=prefix)
    _frame(console, b"WAIT", response, "limit" if len(response) > WAIT_LIMIT else None, prefix=prefix)
    console.write(prefix + b"END\n")
    console.flush()


def _blackout_fixture() -> tuple[str, str]:
    installed = []
    for path, digest in ((FIXTURE, FIXTURE_SHA256), (_QUIET_FIXTURE, _QUIET_FIXTURE_SHA256)):
        try:
            os.lstat(path)
        except FileNotFoundError:
            continue
        installed.append((path, digest))
    if len(installed) != 1:
        raise SupervisionError("The guest requires exactly one reviewed Blackout fixture path")
    return installed[0]


def main() -> int:
    try:
        fixture, digest = _blackout_fixture()
    except (SupervisionError, OSError) as error:
        capture = _Capture.unavailable(_Failure.from_error("guest-layout", error))
    else:
        capture = _capture(fixture, digest)
    _emit(sys.stdout.buffer, capture)
    return 0


def _network_fixture() -> tuple[str, str]:
    installed = []
    for path, digest in (
        (_NETWORK_FIXTURE, _NETWORK_FIXTURE_SHA256), (_NETWORK_FILES_FIXTURE, _NETWORK_FILES_FIXTURE_SHA256),
        (_MEASUREMENT_FIXTURE, _MEASUREMENT_FIXTURE_SHA256), (_DNS_QDISC_FIXTURE, _DNS_QDISC_FIXTURE_SHA256),
    ):
        try:
            os.lstat(path)
        except FileNotFoundError:
            continue
        installed.append((path, digest))
    if not installed:
        return _NETWORK_FIXTURE, _NETWORK_FIXTURE_SHA256
    if len(installed) != 1:
        raise SupervisionError("The guest contains multiple reviewed network fixture paths")
    return installed[0]


def _require_paired_measurement_boot() -> None:
    # Blackout images share this supervisor and do not install the analysis init module.
    try:
        from chameleon.network_smoke_init import _PAIRED, _boot_profile, _reviewed_invocation

        if not _reviewed_invocation():
            raise ValueError("Unexpected guest supervisor invocation")
        _boot_profile(allowed=frozenset({_PAIRED}))
    except (ImportError, OSError, ValueError, RuntimeError) as exc:
        raise SupervisionError("The DNS measurement fixture requires the reviewed paired boot") from exc


def run_network_smoke() -> int:
    """Emit independent trace, wait and fixture streams for the installed network fixture."""
    try:
        fixture, digest = _network_fixture()
        if fixture in (_MEASUREMENT_FIXTURE, _DNS_QDISC_FIXTURE):
            _require_paired_measurement_boot()
    except (SupervisionError, OSError) as error:
        capture = _Capture.unavailable(_Failure.from_error("guest-layout", error))
    else:
        capture = _capture(fixture, digest)
    _emit(sys.stdout.buffer, capture, prefix=_NETWORK_PREFIX)
    return 0


if __name__ == "__main__":
    sys.exit(main())
