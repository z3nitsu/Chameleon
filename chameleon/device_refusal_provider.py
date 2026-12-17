# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind powered-off observations to the dedicated read-only libvirtd listener."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass

from .console_capture import LogIdentity
from .controller import Budget
from .device_refusal import DEVICE_SOCKET
from .device_refusal_evidence import DeviceProviderIdentity, validate_reviewed_provider
from .direct_log_provider import DirectLogProviderPolicy, _LIBVIRTD, _check_peer, _pin_daemon_endpoint
from .host_link_identity import _calling_proc_thread, _open_directory, _open_proc_namespace, _require_procfs
from .qemu_executable import _native_abi
from .virtualization import PreflightError


@dataclass(frozen=True, slots=True, kw_only=True)
class _ReadOnlyPolicy(DirectLogProviderPolicy):
    @property
    def executable_path(self) -> str:
        return _LIBVIRTD

    @property
    def uri(self) -> str:
        return f"qemu+unix:///system?mode=legacy&socket={self.socket_path}"

    def _allows_socket(self) -> bool:
        return self.socket_path == DEVICE_SOCKET.as_posix()


def pin_device_provider(
    stack: ExitStack, reviewed: tuple[int, int, str, str], *, boot_id: str, socket_id: str,
    mount_namespace: tuple[int, int], budget: Budget,
) -> tuple[DeviceProviderIdentity, Callable[[], None]]:
    """Keep the observed process, root, executable and namespaces pinned through publication."""
    if not _native_abi():
        raise PreflightError("Device provider verification requires native x86-64 Linux")
    pid, ticks, executable, argv = validate_reviewed_provider(reviewed)
    policy = _ReadOnlyPolicy(
        pid=pid, start_ticks=ticks, executable_sha256=executable, argv_sha256=argv,
        socket_path=DEVICE_SOCKET.as_posix(), socket_identity=LogIdentity(*map(int, socket_id.split(":"))),
    )
    budget.check()
    proc = _open_directory(stack, "/proc")
    _require_procfs(proc)
    thread = _calling_proc_thread(proc, stack)
    pid_namespace = _open_proc_namespace(proc, thread, "pid", stack)[1]
    endpoint = _pin_daemon_endpoint(
        stack, policy, host_boot_id=boot_id, namespace=LogIdentity(*mount_namespace), budget=budget,
    )

    def listener() -> int:
        inode, companions, access = endpoint.require_listener()
        if access != (0, 0o600) or companions:
            raise PreflightError("Expected only the private read-only provider socket")
        return inode

    inode = listener()
    _check_peer(policy, budget)

    def recheck() -> None:
        if listener() != inode:
            raise PreflightError("The read-only provider listener changed during the observation")
        with ExitStack() as sample:
            if _open_proc_namespace(proc, thread, "pid", sample)[1] != pid_namespace:
                raise PreflightError("The device observer PID namespace changed")
        endpoint.recheck()

    recheck()
    return DeviceProviderIdentity(
        pid, ticks, executable, argv, inode, endpoint.root.device, endpoint.root.inode,
        endpoint.root_mount, *pid_namespace,
    ), recheck
