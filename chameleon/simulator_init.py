# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the reviewed simulator worker from a probe or paired guest init."""

from __future__ import annotations

import ctypes
import os
import signal
import stat
import subprocess
import sys
from base64 import b64encode
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from threading import Event
from time import monotonic
from typing import NoReturn

from .controller import Budget
from .evidence_manifest import canonical_json
from .host_link_identity import _open_directory, _read_entry, _require_procfs
from .netem_module import MAX_NETEM_MODULE_BYTES, validate_netem_module
from .simulation import ANALYSIS_ADDRESS, compile_simulation
from .simulator_boot import (
    ANALYSIS_NEIGHBOR_FILE, DNS_QDISC_ANALYSIS_PEER_FILE, DNS_QDISC_PERMANENT_NEIGHBORS_FILE, DNS_QDISC_PERMANENT_NEIGHBORS_MARKER,
    SimulatorBootEnrollment, decode_simulator_boot,
)
from .simulator_entry import _read_boot_record, _read_enrollment, _valid_handoff_fds
from .simulator_guest import (
    SIMULATOR_GID, SIMULATOR_UID, _console_writer, _STARTUP_ALLOWANCE_SECONDS, _write_console_frame,
)
from .simulator_netem import SimulatorNetemObservation, configure_simulator_netem
from .simulator_peer import SimulatorPeerNeighborObservation, configure_simulator_peer
from .simulator_peer_enrollment import (
    MAX_SIMULATOR_LINK_RECORD_BYTES, MAX_SIMULATOR_PEER_BYTES, SIMULATOR_LINK_RECORD_PREFIX, SimulatorPeerEnrollment,
    decode_simulator_peer,
)
from .worlds import MAX_TIMEOUT_SECONDS


_PYTHON = "/usr/bin/python3.14"
_TTY = "/dev/ttyS0"
_BOOT_MARKER = b"chameleon.simulator=probe-v1"
_PAIRED_BOOT_MARKER = b"chameleon.simulator=paired-v1"
_PEER_ENROLLMENT = "simulator-peer.v1.json"
_NETEM_MODULE = "sch_netem.ko"
_PAIRED_SETUP_SECONDS = 20.0
_WORKER_SECONDS = MAX_TIMEOUT_SECONDS + _STARTUP_ALLOWANCE_SECONDS + 5
_STOP_SECONDS = 3.0
_PR_SET_NO_NEW_PRIVS = 38
_QUEUE_MODULES = frozenset({
    "simulator_qdisc_window", "simulator_qdisc_sample", "simulator_dns_terminal", "simulator_listeners",
    "simulator_peer", "simulator_netem", "simulator_guest", "paired_qdisc_console", "qdisc_statistics",
})


class SimulatorInitError(RuntimeError):
    """The guest init could not establish the reviewed worker handoff."""


@dataclass(frozen=True, slots=True)
class _PairedBoot:
    boot: SimulatorBootEnrollment
    peer: SimulatorPeerEnrollment
    netem: SimulatorNetemObservation
    link_frame: bytes
    analysis_enrollment: bytes | None
    neighbors: SimulatorPeerNeighborObservation | None


def _boot_profile() -> bytes:
    with ExitStack() as anchors:
        proc = _open_directory(anchors, "/proc")
        _require_procfs(proc)
        cmdline = _read_entry(proc, "cmdline", 4096)
    if any(delimiter in cmdline for delimiter in (b'"', b"'", b"\\")):
        raise SimulatorInitError("Simulator kernel command line requires the reviewed unquoted profile")
    parameters = cmdline.split()
    if b"--" in parameters:
        parameters = parameters[:parameters.index(b"--")]
    markers = [value for value in parameters if value.split(b"=", 1)[0] == b"chameleon.simulator"]
    if markers == [_BOOT_MARKER] and sorted(os.listdir("/sys/class/net")) == ["lo"]:
        return _BOOT_MARKER
    if markers == [_PAIRED_BOOT_MARKER] and sorted(os.listdir("/sys/class/net")) == ["eth0", "lo"]:
        return _PAIRED_BOOT_MARKER
    raise SimulatorInitError("Simulator init requires the reviewed boot marker and interface inventory")


def _has_permanent_neighbors_marker() -> bool:
    try:
        raw = _read_boot_record(DNS_QDISC_PERMANENT_NEIGHBORS_FILE, len(DNS_QDISC_PERMANENT_NEIGHBORS_MARKER))
    except FileNotFoundError:
        return False
    if raw != DNS_QDISC_PERMANENT_NEIGHBORS_MARKER:
        raise SimulatorInitError("The simulator permanent-neighbor marker is invalid")
    return True


def _optional_analysis_record(name: str) -> bytes | None:
    try:
        return _read_boot_record(name, MAX_SIMULATOR_PEER_BYTES)
    except FileNotFoundError:
        return None


def _configure_paired_boot(deadline: float) -> _PairedBoot:
    boot = decode_simulator_boot(_read_enrollment())
    peer = decode_simulator_peer(_read_boot_record(_PEER_ENROLLMENT, MAX_SIMULATOR_PEER_BYTES))
    if peer.boot_enrollment_sha256 != boot.sha256:
        raise SimulatorInitError("Simulator peer enrollment differs from the main boot record")
    permanent = _has_permanent_neighbors_marker()
    analysis_enrollment = _optional_analysis_record(DNS_QDISC_ANALYSIS_PEER_FILE)
    neighbor = _optional_analysis_record(ANALYSIS_NEIGHBOR_FILE)
    if neighbor is not None and (permanent or analysis_enrollment is not None):
        raise SimulatorInitError("The analysis neighbor and DNS queue profiles cannot be combined")
    if permanent and analysis_enrollment is None:
        raise SimulatorInitError("Simulator permanent neighbors require the immutable DNS qdisc analysis peer")

    peer_mac = None
    if analysis_enrollment is not None:
        from .simulator_qdisc_window import decode_qdisc_analysis_peer

        analysis = decode_qdisc_analysis_peer(analysis_enrollment, boot=boot, peer=peer)
        if permanent:
            peer_mac = analysis.analysis_mac
    elif neighbor is not None:
        from .network_smoke_enrollment import decode_analysis_peer

        try:
            analysis = decode_analysis_peer(neighbor)
        except ValueError as exc:
            raise SimulatorInitError("The permanent analysis neighbor enrollment is invalid") from exc
        if analysis.link_policy_sha256 != peer.link_policy_sha256 or analysis.analysis_mac == peer.simulator_mac:
            raise SimulatorInitError("The permanent analysis neighbor differs from the enrolled link")
        peer_mac = analysis.analysis_mac

    if peer_mac is None:
        configure_simulator_peer(peer.simulator_mac, deadline=deadline)
        neighbors = None
    else:
        neighbors = configure_simulator_peer(peer.simulator_mac, peer_mac=peer_mac, deadline=deadline)
        if (
            type(neighbors) is not SimulatorPeerNeighborObservation or neighbors.peer_address != ANALYSIS_ADDRESS
            or neighbors.local_mac != peer.simulator_mac or neighbors.peer_mac != peer_mac
        ):
            raise SimulatorInitError("Simulator permanent neighbors lack their exact setup readback")
    plan = compile_simulation(boot.world).netem
    if plan is not None:
        _load_netem_module(deadline)
    netem = configure_simulator_netem(plan, deadline=deadline)
    if neighbors is not None and neighbors.ifindex != netem.ifindex:
        raise SimulatorInitError("Simulator neighbor and queue observations refer to different interfaces")
    raw = netem.raw_qdisc
    record = {
        "version": 1,
        "world_sha256": boot.world.sha256,
        "peer_enrollment_sha256": peer.sha256,
        "link_policy_sha256": peer.link_policy_sha256,
        "ifindex": netem.ifindex,
        "kernel_release": netem.kernel_release,
        "tc_version": netem.tc_version,
        "qdisc_sha256": sha256(raw).hexdigest(),
        "qdisc_base64": b64encode(raw).decode("ascii"),
    }
    frame = SIMULATOR_LINK_RECORD_PREFIX + canonical_json(record) + b"\n"
    if len(frame) > MAX_SIMULATOR_LINK_RECORD_BYTES:
        raise SimulatorInitError("The paired simulator link record exceeds its byte limit")
    return _PairedBoot(boot, peer, netem, frame, analysis_enrollment, neighbors)


def _load_netem_module(deadline: float) -> None:
    import fcntl

    try:
        raw = _read_boot_record(_NETEM_MODULE, MAX_NETEM_MODULE_BYTES)
    except FileNotFoundError:
        # A reviewed guest kernel can supply netem directly.
        return
    if validate_netem_module(raw) != os.uname().release:
        raise SimulatorInitError("The netem module targets a different guest kernel release")
    with ExitStack() as owners:
        fd = os.memfd_create("sch_netem", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        owners.callback(os.close, fd)
        with os.fdopen(fd, "wb", closefd=False) as staged:
            if staged.write(raw) != len(raw):
                raise SimulatorInitError("Could not stage the complete netem module")
        os.lseek(fd, 0, os.SEEK_SET)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SEAL)
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("The paired simulator exhausted its module setup deadline")
        subprocess.run(
            ("/bin/busybox", "insmod", f"/proc/self/fd/{fd}"), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, close_fds=True, pass_fds=(fd,), env={}, check=True, timeout=min(3.0, remaining),
        )
    if not os.path.isdir("/sys/module/sch_netem"):
        raise SimulatorInitError("The enrolled netem module is unavailable following insertion")


def _open_console(owners: ExitStack) -> int:
    import termios

    fd = os.open(_TTY, os.O_WRONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOCTTY | os.O_NOFOLLOW)
    owners.callback(os.close, fd)
    info = os.fstat(fd)
    path_info = os.stat(_TTY, follow_symlinks=False)
    if (
        not stat.S_ISCHR(info.st_mode) or info.st_uid != 0 or info.st_mode & stat.S_IRWXO
        or (info.st_gid == SIMULATOR_GID and info.st_mode & stat.S_IRWXG)
        or (os.major(info.st_rdev), os.minor(info.st_rdev)) != (4, 64)
        or not os.path.samestat(info, path_info)
    ):
        raise SimulatorInitError("The guest console is outside the reviewed UART profile")
    attrs = termios.tcgetattr(fd)
    attrs[0] &= ~(termios.IXON | termios.IXOFF | termios.IXANY)
    attrs[1] &= ~termios.OPOST
    attrs[2] = (attrs[2] & ~(termios.CRTSCTS | termios.CSIZE | termios.PARENB | termios.CSTOPB)) | (
        termios.CLOCAL | termios.CS8
    )
    attrs[4] = attrs[5] = termios.B115200
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    return fd


def _require_no_new_privileges() -> None:
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int, *([ctypes.c_ulong] * 4))
    prctl.restype = ctypes.c_int
    if prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise SimulatorInitError("Could not establish no new privileges for the simulator worker")


def _start_worker(namespace: int, console: int) -> subprocess.Popen:
    if not _valid_handoff_fds(namespace, console):
        raise SimulatorInitError("The simulator init descriptors differ from the reviewed handoff")
    _require_no_new_privileges()
    return subprocess.Popen(
        (_PYTHON, "-I", "-S", "-B", "-m", "chameleon.simulator_entry", str(namespace), str(console)),
        cwd="/", env={}, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        close_fds=True, pass_fds=(namespace, console), user=SIMULATOR_UID, group=SIMULATOR_GID,
        extra_groups=(), umask=0o077, start_new_session=True,
    )


def _wait_for_worker(worker: subprocess.Popen, stop_requested: Callable[[], bool]) -> int:
    deadline = monotonic() + _WORKER_SECONDS
    while not stop_requested() and (remaining := deadline - monotonic()) > 0:
        try:
            return worker.wait(timeout=min(0.25, remaining))
        except subprocess.TimeoutExpired:
            continue
    worker.terminate()
    try:
        return worker.wait(timeout=_STOP_SECONDS)
    except subprocess.TimeoutExpired:
        worker.kill()
        return worker.wait(timeout=_STOP_SECONDS)


def _park() -> NoReturn:
    # Exiting PID 1 would panic the guest. The controller can stop a parked VM.
    while True:
        signal.pause()


def _report_queue_failure(console: int, error: Exception) -> None:
    """Emit only reviewed source locations before PID 1 powers off."""
    locations = []
    cause: BaseException | None = error
    for _ in range(3):
        if cause is None:
            break
        trace = cause.__traceback__
        location = "unknown"
        for _ in range(32):
            if trace is None:
                break
            module = trace.tb_frame.f_globals.get("__name__")
            if type(module) is str and module.startswith("chameleon."):
                name = module.removeprefix("chameleon.")
                if name in _QUEUE_MODULES and 0 < trace.tb_lineno <= 999999:
                    location = f"{name}:{trace.tb_lineno}"
            trace = trace.tb_next
        locations.append(location)
        cause = cause.__cause__
    # The UART is nonblocking. A missing or truncated diagnostic cannot certify a sample.
    try:
        os.write(console, f"\nCHAMELEON_SIMULATOR_INIT_V1 QDISC_FAILURE {' '.join(locations)}\n".encode("ascii"))
    except OSError:
        pass


def _poweroff() -> NoReturn:
    try:
        subprocess.run(
            ("/bin/busybox", "poweroff", "-f"), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=False, timeout=2.0, close_fds=True, env={},
        )
    finally:
        _park()


def main() -> int:
    """Enter the qualification path only through the reviewed Linux PID 1."""
    if (
        sys.platform != "linux" or len(sys.argv) != 1 or os.getpid() != 1 or os.geteuid() != 0
        or os.uname().machine != "x86_64" or sys.executable != _PYTHON
    ):
        return 2
    try:
        profile = _boot_profile()
    except (OSError, ValueError, RuntimeError):
        _park()

    cancellation = Event()
    stopped = False

    def request_stop(*_: object) -> None:
        nonlocal stopped
        if not stopped:
            stopped = True
            cancellation.set()

    try:
        if profile == _BOOT_MARKER and (
            _has_permanent_neighbors_marker() or _optional_analysis_record(ANALYSIS_NEIGHBOR_FILE) is not None
            or _optional_analysis_record(DNS_QDISC_ANALYSIS_PEER_FILE) is not None
        ):
            raise SimulatorInitError("Simulator analysis peer records require paired boot")
        for signum in (signal.SIGINT, signal.SIGTERM):
            signal.signal(signum, request_stop)
        with ExitStack() as owners:
            namespace = os.open("/proc/self/ns/net", os.O_RDONLY | os.O_CLOEXEC)
            owners.callback(os.close, namespace)
            console = _open_console(owners)
            if profile == _PAIRED_BOOT_MARKER:
                deadline = monotonic() + _PAIRED_SETUP_SECONDS
                paired = _configure_paired_boot(deadline)
                if cancellation.is_set():
                    return 1
                if paired.analysis_enrollment is not None:
                    from .simulator_qdisc_window import run_simulator_qdisc_window

                    def emit(raw: bytes, budget: Budget) -> None:
                        _write_console_frame(console, _console_writer(console), raw, budget)

                    try:
                        run_simulator_qdisc_window(
                            boot=paired.boot, peer=paired.peer, analysis_enrollment=paired.analysis_enrollment,
                            netem=paired.netem, link_frame=paired.link_frame, setup_deadline=deadline,
                            cancellation=cancellation, start_worker=lambda: _start_worker(namespace, console), emit=emit,
                            neighbors=paired.neighbors,
                        )
                    except Exception as exc:
                        _report_queue_failure(console, exc)
                        raise
                    return 0
                frame = paired.link_frame
                _write_console_frame(
                    console, _console_writer(console), frame, Budget(sha256(frame).hexdigest()[:32], deadline),
                )
            worker = _start_worker(namespace, console)
            try:
                _wait_for_worker(worker, cancellation.is_set)
            finally:
                status = worker.poll()
                if status is not None:
                    try:
                        os.write(console, f"\nCHAMELEON_SIMULATOR_INIT_V1 WORKER_EXIT {status}\n".encode("ascii"))
                    except OSError:
                        pass
    finally:
        _poweroff()


if __name__ == "__main__":
    raise SystemExit(main())
