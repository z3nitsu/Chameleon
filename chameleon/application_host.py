# SPDX-License-Identifier: GPL-3.0-or-later
"""Diagnose local application prerequisites without provisioning a guest."""

from collections.abc import Callable
from contextlib import ExitStack
import os
import re
import socket
import subprocess
from time import monotonic
from uuid import uuid4

from .application_capacity import MAX_GUESTS
from .application_group import capacity_report
from .application_guest import SERIAL_LIMIT
from .application_vm import _sealed
from .config import ConfigurationError
from .controller import Budget
from .host_link_identity import _open_directory, _read_entry, _require_procfs, pin_network_namespace
from .qemu_exec_guard import _ISOLATED_PYTHON, require_qemu_guard_preflight
from .qemu_executable import _native_abi, open_qemu_launch_executable
from .qemu_executable_version import _controller_gid, require_qemu_executable_profile
from .qemu_guard_identity import _require_no_launch_capabilities, require_current_qemu_guard_identity
from .qemu_kvm import require_kvm_api
from .qemu_runtime import _MAX_STATUS
from .qemu_stream_launch import _NATIVE_QEMU_MACHINES


# Match the exec shim's clean loader environment. Only the actual launcher
# installs a filter and checks its effect on socket operations.
_SECCOMP_PROBE = """\
import ctypes

lib = ctypes.CDLL("libseccomp.so.2")
for symbol in ("seccomp_init", "seccomp_rule_add", "seccomp_load", "seccomp_release"):
    getattr(lib, symbol)
resolve = lib.seccomp_syscall_resolve_name
resolve.argtypes = [ctypes.c_char_p]
resolve.restype = ctypes.c_int
for syscall in (b"socket", b"bind", b"connect", b"listen", b"accept", b"accept4", b"io_uring_setup"):
    if resolve(syscall) < 0:
        raise SystemExit(1)
"""


def _budget() -> Budget:
    return Budget(uuid4().hex, monotonic() + 10)


def _operator() -> None:
    _controller_gid(os.geteuid())
    with ExitStack() as stack:
        proc = _open_directory(stack, "/proc")
        _require_procfs(proc)
        caller = _open_directory(stack, str(os.getpid()), parent=proc)
        _require_no_launch_capabilities(_read_entry(caller, "status", _MAX_STATUS))


def _guard() -> None:
    import resource

    require_qemu_guard_preflight(source_uid=os.geteuid(), serial_limit_bytes=SERIAL_LIMIT)
    _, hard_cpu = resource.getrlimit(resource.RLIMIT_CPU)
    if hard_cpu != resource.RLIM_INFINITY and hard_cpu < 30:
        raise ConfigurationError("Insufficient hard CPU limit for guarded QEMU")
    with pin_network_namespace() as namespace:
        require_current_qemu_guard_identity(namespace, _budget())
    try:
        subprocess.run(
            (*_ISOLATED_PYTHON, _SECCOMP_PROBE),
            executable="/proc/self/exe", cwd="/", env={}, close_fds=True,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=5, check=True,
        )
    except subprocess.SubprocessError as exc:
        raise ConfigurationError("Could not verify the required libseccomp API") from exc


def _kvm() -> None:
    with pin_network_namespace() as namespace:
        require_kvm_api(namespace, uid=os.geteuid(), budget=_budget())


def _memory() -> None:
    with ExitStack() as stack:
        _sealed(stack, "probe", b"chameleon")


def _loopback() -> None:
    for family, address in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        with socket.socket(family, socket.SOCK_DGRAM) as stream:
            stream.bind((address, 0))


def _provider(version: tuple[int, int, int], pin: str) -> None:
    budget = _budget()
    with open_qemu_launch_executable(pin, budget) as executable:
        require_qemu_executable_profile(executable, expected_version=version, source_uid=os.geteuid(), budget=budget)
        executable.recheck()


def check_host(*, guests: int = 1, qemu_version: str | None = None, qemu_sha256: str | None = None) -> dict:
    """Return advisory, redacted observations. The launcher always repeats admission."""
    if type(guests) is not int or not 1 <= guests <= MAX_GUESTS:
        raise ConfigurationError(f"Supply a guest count from 1 to {MAX_GUESTS}")
    versions = {".".join(map(str, version)): version for version in _NATIVE_QEMU_MACHINES}
    if qemu_version is not None or qemu_sha256 is not None:
        if (type(qemu_version) is not str or qemu_version not in versions
                or type(qemu_sha256) is not str or not re.fullmatch("[a-f0-9]{64}", qemu_sha256)):
            raise ConfigurationError("Supply a supported QEMU version and its lowercase SHA-256 together")

    checks = {key: {"status": "blocked"} for key in
              ("native_abi", "operator", "guard", "kvm", "memory", "loopback", "capacity", "qemu")}
    report = {"ok": False, "execution_allowed": False, "guest_started": False,
              "requested_guests": guests, "checks": checks}
    if qemu_version is None:
        checks["qemu"] = {"status": "not-exercised"}

    def probe(key: str, operation: Callable[[], None], hint: str) -> bool:
        try:
            operation()
        except (OSError, ValueError, RuntimeError, AttributeError, ImportError):
            checks[key] = {"status": "fail", "hint": hint}
            return False
        checks[key] = {"status": "pass"}
        return True

    def capacity() -> None:
        available = capacity_report()["estimated_max_guests"]
        report["estimated_max_guests"] = available
        if available < guests:
            raise ConfigurationError("Insufficient capacity")

    if not _native_abi():
        checks["native_abi"] = {"status": "fail", "hint": "Use native 64-bit Linux on x86-64."}
        return report
    checks["native_abi"] = {"status": "pass"}
    if not probe("operator", _operator, "Use unprivileged CPython with pidfds, waitable children and no capabilities."):
        return report
    probe("guard", _guard, "Check procfs, namespace identity, libseccomp.so.2 and hard limits "
          f"of at least 30 CPU seconds and {SERIAL_LIMIT} bytes per file.")
    probe("kvm", _kvm, "Check virtualization support and operator access to /dev/kvm.")
    probe("memory", _memory, "Check kernel support for sealed memory files.")
    probe("loopback", _loopback, "Check local IPv4 and IPv6 loopback bindings.")
    probe("capacity", capacity, "Check available CPUs, memory, task limits and concurrent reservations.")
    if any(item["status"] == "fail" for item in checks.values()):
        return report
    if qemu_version is not None and qemu_sha256 is not None:
        if not probe("qemu", lambda: _provider(versions[qemu_version], qemu_sha256),
                     "Verify the trusted executable digest, version, KVM accelerator and q35 machine."):
            return report
    report["ok"] = True
    return report
