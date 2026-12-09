# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only Linux socket diagnostic availability before any diagnostic request."""

from __future__ import annotations

import os
import stat
import sys
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from threading import get_native_id
from typing import Literal

from .host_link_identity import PinnedNetworkNamespace, _descend, _identity, _open_directory
from .link_topology import LinkTopologyError
from .link_upper_state import _mount_id, _require_sysfs
from .unix_diag_proc import (
    BuiltinSnapshot, TransportSnapshot, UnixDiagProcError, observe_builtin_unix_diag, observe_sock_diag_transport,
)

_LIVE = b"live\n"


class UnixDiagCapabilityError(LinkTopologyError):
    """The diagnostic transport or permissible handler could not be established."""


class _NoLoadedModule(UnixDiagCapabilityError):
    """The module directory is absent from the verified sysfs mount."""


@dataclass(frozen=True, slots=True)
class _ModuleSnapshot:
    mount_id: int
    root: tuple[int, int]
    modules: tuple[int, int]
    module: tuple[int, int]
    initstate: tuple[int, int]


def _sysfs_entry_identity(fdinfo: int, fd: int, mount: tuple[int, int]) -> tuple[int, int]:
    device, inode = _identity(os.fstat(fd))
    if (device, _mount_id(fdinfo, fd, inode)) != mount:
        raise UnixDiagCapabilityError("UNIX_DIAG sysfs path crossed its pinned mount")
    return device, inode


def _snapshot(stack: ExitStack, namespace: PinnedNetworkNamespace) -> _ModuleSnapshot:
    try:
        namespace.recheck()
        fdinfo = _descend(stack, namespace._proc_fd, str(os.getpid()), "task", str(get_native_id()), "fdinfo")
        root = _open_directory(stack, "/sys")
        _require_sysfs(root)
        root_identity = _identity(os.fstat(root))
        mount_id = _mount_id(fdinfo, root, root_identity[1])
        mount = root_identity[0], mount_id

        try:
            os.stat("module", dir_fd=root, follow_symlinks=False)
        except FileNotFoundError as exc:
            raise _NoLoadedModule("Could not verify the already loaded unix_diag module in sysfs") from exc
        modules = _open_directory(stack, "module", parent=root)
        modules_identity = _sysfs_entry_identity(fdinfo, modules, mount)
        try:
            os.stat("unix_diag", dir_fd=modules, follow_symlinks=False)
        except FileNotFoundError as exc:
            raise _NoLoadedModule("Could not verify the already loaded unix_diag module in sysfs") from exc
        module = _open_directory(stack, "unix_diag", parent=modules)
        module_identity = _sysfs_entry_identity(fdinfo, module, mount)
        state_info = os.stat("initstate", dir_fd=module, follow_symlinks=False)
        if not stat.S_ISREG(state_info.st_mode) or state_info.st_dev != mount[0]:
            raise UnixDiagCapabilityError("UNIX_DIAG initstate must be a regular sysfs attribute")
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        state = os.open("initstate", flags, dir_fd=module)
        stack.callback(os.close, state)
        state_identity = _sysfs_entry_identity(fdinfo, state, mount)
        if state_identity != _identity(state_info):
            raise UnixDiagCapabilityError("UNIX_DIAG initstate changed while opening")
        if os.read(state, len(_LIVE) + 1) != _LIVE or os.read(state, 1):
            raise UnixDiagCapabilityError("The unix_diag module is not in the exact live state")

        for parent, name, expected in (
            (None, "/sys", root_identity), (root, "module", modules_identity),
            (modules, "unix_diag", module_identity), (module, "initstate", state_identity),
        ):
            if _identity(os.stat(name, dir_fd=parent, follow_symlinks=False)) != expected:
                raise UnixDiagCapabilityError("UNIX_DIAG sysfs path changed during observation")
        namespace.recheck()
        return _ModuleSnapshot(mount_id, root_identity, modules_identity, module_identity, state_identity)
    except UnixDiagCapabilityError:
        raise
    except (AttributeError, OSError, LinkTopologyError) as exc:
        raise UnixDiagCapabilityError("Could not verify the already loaded unix_diag module in sysfs") from exc


class UnixDiagCapability:
    """An active bracket retaining the original transport and handler evidence."""

    def __init__(
        self, namespace: PinnedNetworkNamespace, expected: _ModuleSnapshot | BuiltinSnapshot, transport: TransportSnapshot,
    ) -> None:
        self._namespace = namespace
        self._expected = expected
        self._transport = transport
        self._closed = False

    @property
    def source(self) -> Literal["live-module", "built-in"]:
        return "live-module" if isinstance(self._expected, _ModuleSnapshot) else "built-in"

    def recheck(self) -> None:
        """Repeat the same evidence checks without changing availability mode."""
        if self._closed:
            raise UnixDiagCapabilityError("The UNIX_DIAG availability bracket is closed")
        try:
            if isinstance(self._expected, _ModuleSnapshot):
                with ExitStack() as stack:
                    if _snapshot(stack, self._namespace) != self._expected:
                        raise UnixDiagCapabilityError("The UNIX_DIAG module or its sysfs mount changed")
            elif observe_builtin_unix_diag(self._namespace) != self._expected:
                raise UnixDiagCapabilityError("The built-in UNIX_DIAG or autoload evidence changed")
            if observe_sock_diag_transport(self._namespace) != self._transport:
                raise UnixDiagCapabilityError("The pinned SOCK_DIAG transport changed")
        except UnixDiagProcError as exc:
            raise UnixDiagCapabilityError(str(exc)) from exc


@contextmanager
def hold_unix_diag_capability(namespace: PinnedNetworkNamespace) -> Iterator[UnixDiagCapability]:
    """Check existing socket diagnostics under the caller's out-of-band lease.

    The trusted operator excludes competing module, mount and kernel helper
    changes throughout the bracket. Holding sysfs entries does not acquire a
    module reference. This bracket opens no diagnostic sockets.
    """
    if sys.platform != "linux" or type(namespace) is not PinnedNetworkNamespace:
        raise UnixDiagCapabilityError("UNIX_DIAG availability requires a pinned Linux network namespace")
    with ExitStack() as stack:
        expected: _ModuleSnapshot | BuiltinSnapshot
        try:
            expected = _snapshot(stack, namespace)
        except _NoLoadedModule:
            try:
                expected = observe_builtin_unix_diag(namespace)
            except UnixDiagProcError as exc:
                raise UnixDiagCapabilityError(f"No already loaded unix_diag module. {exc}") from exc
        try:
            transport = observe_sock_diag_transport(namespace)
        except UnixDiagProcError as exc:
            raise UnixDiagCapabilityError(str(exc)) from exc
        capability = UnixDiagCapability(namespace, expected, transport)
        try:
            yield capability
            capability.recheck()
        finally:
            capability._closed = True
