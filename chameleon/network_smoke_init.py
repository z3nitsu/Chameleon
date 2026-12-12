# SPDX-License-Identifier: GPL-3.0-or-later
"""Select the enrolled analysis boot profile before running the fixed fixture."""

from __future__ import annotations

import os
import signal
import stat
import subprocess
import sys
from contextlib import ExitStack
from itertools import islice
from time import monotonic
from typing import NoReturn

from .boot_artifacts import _check_chain, _directory_chain, _entry_stat, _linux_flags, _state
from .host_link_identity import _descend, _open_directory, _read_entry, _require_procfs
from .link_upper_state import _require_sysfs
from .network_smoke_enrollment import (
    DNS_QDISC_SIMULATOR_NEIGHBOR_FILE, MAX_ANALYSIS_PEER_BYTES, MAX_SIMULATOR_NEIGHBOR_BYTES,
    NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, NETWORK_SMOKE_FILES_FIXTURE_SHA256,
    NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE, AnalysisPeerEnrollment, SimulatorNeighborEnrollment,
    decode_analysis_peer, decode_simulator_neighbor,
)
from .simulator_peer import configure_analysis_peer


_PYTHON = "/usr/bin/python3.14"
_PROFILE_KEY = b"chameleon.analysis"
_SIMULATOR_KEY = b"chameleon.simulator"
_ZERO_NIC = b"chameleon.analysis=zero-nic-v1"
_PAIRED = b"chameleon.analysis=paired-v1"
_PEER_DIRECTORY = "/etc/chameleon"
_PEER_FILE = "analysis-peer.v1.json"
_NEIGHBOR_FIXTURES = {
    DNS_QDISC_SIMULATOR_NEIGHBOR_FILE: NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256,
    NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE: NETWORK_SMOKE_FILES_FIXTURE_SHA256,
}


def _boot_profile(*, allowed: frozenset[bytes] = frozenset({_ZERO_NIC, _PAIRED})) -> bytes:
    with ExitStack() as stack:
        proc = _open_directory(stack, "/proc")
        _require_procfs(proc)
        if not os.fstatvfs(proc).f_flag & os.ST_RDONLY:
            raise ValueError("The analysis guest requires read-only procfs")
        cmdline = _read_entry(proc, "cmdline", 4096)
    if not cmdline.endswith(b"\n") or any(delimiter in cmdline for delimiter in (b"'", b'"', b"\\")):
        raise ValueError("The analysis boot requires an unquoted kernel command line")
    tokens = cmdline.split()
    markers = [token for token in tokens if token.split(b"=", 1)[0] in {_PROFILE_KEY, _SIMULATOR_KEY}]
    if len(markers) != 1 or markers[0] not in allowed:
        raise ValueError("The analysis boot requires exactly one reviewed profile")
    if b"--" in tokens and tokens.index(markers[0]) > tokens.index(b"--"):
        raise ValueError("The analysis boot profile must precede init arguments")
    return markers[0]


def _read_peer() -> AnalysisPeerEnrollment:
    return decode_analysis_peer(_read_sidecar(_PEER_FILE, MAX_ANALYSIS_PEER_BYTES, "The analysis peer record"))


def _read_simulator_neighbor() -> SimulatorNeighborEnrollment | None:
    with ExitStack() as stack:
        flags, _ = _linux_flags()
        chain = _directory_chain(_PEER_DIRECTORY, 0, flags, stack)
        selected = None
        for name in _NEIGHBOR_FIXTURES:
            try:
                _entry_stat(name, chain[-1].fd)
            except FileNotFoundError:
                continue
            if selected is not None:
                raise ValueError("The analysis image contains conflicting simulator neighbor records")
            selected = name
        neighbor = None
        if selected is not None:
            from .network_smoke_supervisor import _network_fixture

            if _network_fixture()[1] != _NEIGHBOR_FIXTURES[selected]:
                raise ValueError("The simulator neighbor record differs from the installed network fixture")
            raw = _read_sidecar(selected, MAX_SIMULATOR_NEIGHBOR_BYTES, "The enrolled simulator neighbor")
            neighbor = decode_simulator_neighbor(raw)
        _check_chain(chain)
        return neighbor


def _read_sidecar(name: str, maximum: int, label: str) -> bytes:
    with ExitStack() as stack:
        directory_flags, file_flags = _linux_flags()
        chain = _directory_chain(_PEER_DIRECTORY, 0, directory_flags, stack)
        if any(ancestor.initial.st_mode & 0o022 for ancestor in chain):
            raise ValueError(f"{label} has a writable ancestor")
        directory = chain[-1]
        initial = _entry_stat(name, directory.fd)
        if (
            not stat.S_ISREG(initial.st_mode) or stat.S_IMODE(initial.st_mode) != 0o444 or initial.st_uid != 0
            or initial.st_nlink != 1 or initial.st_dev != directory.initial.st_dev
            or not 0 < initial.st_size <= maximum
        ):
            raise ValueError(f"{label} is outside the immutable file profile")
        expected = _state(initial, exact=True)
        fd = os.open(name, file_flags, dir_fd=directory.fd)
        stack.callback(os.close, fd)
        source = stack.enter_context(os.fdopen(fd, "rb", closefd=False))
        if _state(os.fstat(fd), exact=True) != expected:
            raise ValueError(f"{label} changed while opening")
        raw = source.read(maximum + 1)
        if (
            len(raw) != initial.st_size or _state(os.fstat(fd), exact=True) != expected
            or _state(_entry_stat(name, directory.fd), exact=True) != expected
        ):
            raise ValueError(f"{label} changed during inspection")
        _check_chain(chain)
    return raw


def _verify_console() -> None:
    import fcntl

    info = os.fstat(1)
    if (
        not stat.S_ISCHR(info.st_mode) or info.st_uid != 0 or info.st_mode & stat.S_IRWXO
        or (os.major(info.st_rdev), os.minor(info.st_rdev)) != (4, 64)
        or fcntl.fcntl(1, fcntl.F_GETFL) & os.O_ACCMODE != os.O_WRONLY
    ):
        raise ValueError("The fixture requires the enrolled output-only UART")


def _prepare_network(profile: bytes) -> None:
    with ExitStack() as stack:
        sysfs = _open_directory(stack, "/sys")
        _require_sysfs(sysfs)
        net = _descend(stack, sysfs, "class", "net")
        with os.scandir(net) as entries:
            names = sorted(item.name for item in islice(entries, 3))
    expected = ["lo"] if profile == _ZERO_NIC else ["eth0", "lo"]
    if names != expected:
        raise ValueError("The analysis guest interface inventory differs from its boot profile")
    if profile == _ZERO_NIC:
        if any(os.path.lexists(f"{_PEER_DIRECTORY}/{name}") for name in (_PEER_FILE, *_NEIGHBOR_FIXTURES)):
            raise ValueError("The zero-NIC image cannot contain a paired peer record")
        return
    analysis = _read_peer()
    neighbor = _read_simulator_neighbor()
    if neighbor is None:
        configure_analysis_peer(analysis.analysis_mac, deadline=monotonic() + 10)
    else:
        if neighbor.link_policy_sha256 != analysis.link_policy_sha256 or neighbor.simulator_mac == analysis.analysis_mac:
            raise ValueError("The permanent simulator neighbor differs from the enrolled analysis link")
        configure_analysis_peer(analysis.analysis_mac, peer_mac=neighbor.simulator_mac, deadline=monotonic() + 10)


def _run_fixture() -> int:
    # The offline builder installs the reviewed shared supervisor at this path.
    from .network_smoke_supervisor import run_network_smoke

    return run_network_smoke()


def _park() -> NoReturn:
    while True:
        signal.pause()


def _poweroff() -> NoReturn:
    try:
        subprocess.run(
            ("/bin/busybox", "poweroff", "-f"), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=False, timeout=2.0, env={}, close_fds=True,
        )
    finally:
        _park()


def _reviewed_invocation() -> bool:
    return (
        sys.platform == "linux" and len(sys.argv) == 1 and os.getpid() == 1 and os.geteuid() == 0
        and os.uname().machine == "x86_64" and sys.executable == _PYTHON
        and bool(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode)
    )


def main() -> int:
    """Launch only from the reviewed root PID 1 entry point."""
    if not _reviewed_invocation():
        return 2
    try:
        profile = _boot_profile()
    except (OSError, ValueError, RuntimeError):
        _park()
    try:
        _verify_console()
        _prepare_network(profile)
        return _run_fixture()
    finally:
        _poweroff()


if __name__ == "__main__":
    raise SystemExit(main())
