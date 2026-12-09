# SPDX-License-Identifier: GPL-3.0-or-later
"""Pinned Linux procfs evidence for socket diagnostics."""

import os
import re
import stat
import zlib
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from threading import get_native_id

from .host_link_identity import PinnedNetworkNamespace, _descend, _identity, _require_procfs
from .link_topology import LinkTopologyError
from .link_upper_state import _mount_id


_MAX_CONFIG_GZIP_BYTES = 256 * 1024
_MAX_CONFIG_BYTES = 2 * 1024 * 1024
_MAX_CMDLINE_BYTES = 16 * 1024
_MAX_NETLINK_BYTES = 256 * 1024
_BUILTIN_OPTIONS = frozenset((b"CONFIG_IKCONFIG", b"CONFIG_IKCONFIG_PROC", b"CONFIG_UNIX", b"CONFIG_UNIX_DIAG"))
_CONFIG_MODULES = b"CONFIG_MODULES"
_NETLINK_HEADER = (b"sk", b"Eth", b"Pid", b"Groups", b"Rmem", b"Wmem", b"Dump", b"Locks", b"Drops", b"Inode")
_DECIMAL = re.compile(rb"(?:0|[1-9][0-9]{0,19})")
_NETLINK_CONTENT = re.compile(rb"[\x20-\x7e\t\n]+")


class UnixDiagProcError(LinkTopologyError):
    """Genuine, sufficient procfs evidence for UNIX_DIAG was unavailable."""


def _require_builtin_config(raw: bytes) -> bool:
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_CONFIG_GZIP_BYTES:
        raise UnixDiagProcError("Embedded kernel configuration exceeds its compressed byte limit")
    decoder = zlib.decompressobj(zlib.MAX_WBITS + 16)
    try:
        config = decoder.decompress(raw, _MAX_CONFIG_BYTES + 1)
    except zlib.error as exc:
        raise UnixDiagProcError("Embedded kernel configuration is not valid gzip") from exc
    if (
        len(config) > _MAX_CONFIG_BYTES or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail
        or not config.isascii() or b"\x00" in config or b"\r" in config or not config.endswith(b"\n")
    ):
        raise UnixDiagProcError("Embedded kernel configuration requires one bounded gzip member with ASCII configuration")
    options: dict[bytes, bytes] = {}
    tracked = _BUILTIN_OPTIONS | {_CONFIG_MODULES}
    for line in config.split(b"\n"):
        key, _, value = line.partition(b"=")
        unset = line.startswith(b"# ") and line.endswith(b" is not set")
        if unset:
            key, value = line[2:-len(b" is not set")], b"n"
        if key in tracked:
            if key in options or (not unset and value != b"y"):
                raise UnixDiagProcError("Embedded kernel configuration has an ambiguous UNIX_DIAG option")
            options[key] = value
    if any(options.get(key) != b"y" for key in _BUILTIN_OPTIONS):
        raise UnixDiagProcError("Embedded kernel configuration must prove built-in UNIX_DIAG and IKCONFIG")
    return options.get(_CONFIG_MODULES) == b"n"


def _require_initcalls(raw: bytes) -> None:
    if (
        type(raw) is not bytes or not 0 < len(raw) <= _MAX_CMDLINE_BYTES or not raw.endswith(b"\n")
        or any(value != 9 and not 32 <= value < 127 for value in raw[:-1])
    ):
        raise UnixDiagProcError("The running kernel command line requires bounded printable ASCII")
    # Linux accepts hyphens as underscores in parameter names. Refuse even
    # ambiguous quote spellings instead of claiming initcalls were enabled.
    if b"initcall_blacklist" in raw.replace(b"-", b"_").replace(b'"', b""):
        raise UnixDiagProcError("The running kernel command line contains initcall blacklisting")


def _sock_diag_inode(raw: bytes) -> int:
    if (
        type(raw) is not bytes or not 0 < len(raw) <= _MAX_NETLINK_BYTES or not raw.endswith(b"\n")
        or _NETLINK_CONTENT.fullmatch(raw) is None
    ):
        raise UnixDiagProcError("The proc netlink table requires a bounded complete ASCII listing")
    header, *rows = raw[:-1].split(b"\n")
    if tuple(header.split()) != _NETLINK_HEADER:
        raise UnixDiagProcError("The proc netlink table has an unexpected header")
    inode = None
    for row in rows:
        fields = row.split()
        if len(fields) != len(_NETLINK_HEADER) or any(_DECIMAL.fullmatch(fields[index]) is None for index in (1, 2, 9)):
            raise UnixDiagProcError("The proc netlink table contains a malformed row")
        protocol, port, row_inode = (int(fields[index]) for index in (1, 2, 9))
        if protocol >= 32 or port >= 2**32 or row_inode >= 2**64:
            raise UnixDiagProcError("The proc netlink table contains an invalid socket number")
        if (protocol, port) == (4, 0):
            if inode is not None:
                raise UnixDiagProcError("The proc netlink table contains ambiguous SOCK_DIAG kernel sockets")
            inode = row_inode
    if inode is None:
        raise UnixDiagProcError("The pinned namespace has no observed SOCK_DIAG kernel socket")
    return inode


@dataclass(frozen=True, slots=True)
class TransportSnapshot:
    mount_id: int
    table_identity: tuple[int, int]
    kernel_inode: int


@dataclass(frozen=True, slots=True)
class _FileSnapshot:
    identity: tuple[int, int]
    digest: bytes


@dataclass(frozen=True, slots=True)
class BuiltinSnapshot:
    mount_id: int
    config: _FileSnapshot
    command_line: _FileSnapshot
    module_helper: _FileSnapshot | None


def _proc_entry(fdinfo: int, descriptor: int, mount: tuple[int, int]) -> os.stat_result:
    entry = os.fstat(descriptor)
    if (entry.st_dev, _mount_id(fdinfo, descriptor, entry.st_ino)) != mount:
        raise UnixDiagProcError("A socket diagnostic proc path crossed the pinned mount")
    return entry


def _proc_view(
    stack: ExitStack, namespace: PinnedNetworkNamespace,
) -> tuple[int, tuple[str, ...], tuple[int, int]]:
    namespace.recheck()
    proc = namespace._proc_fd
    _require_procfs(proc)
    thread = (str(os.getpid()), "task", str(get_native_id()))
    fdinfo = _descend(stack, proc, *thread, "fdinfo")
    root = os.fstat(proc)
    mount = root.st_dev, _mount_id(fdinfo, proc, root.st_ino)
    _proc_entry(fdinfo, fdinfo, mount)
    return fdinfo, thread, mount


def _read_proc(
    stack: ExitStack, parent: int, name: str, fdinfo: int, mount: tuple[int, int], limit: int,
) -> tuple[tuple[int, int], bytes]:
    declared = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISREG(declared.st_mode) or declared.st_dev != mount[0]:
        raise UnixDiagProcError("Socket diagnostic evidence must be a regular procfs entry")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    descriptor = os.open(name, flags, dir_fd=parent)
    stack.callback(os.close, descriptor)
    expected = _identity(declared), declared.st_mode
    opened = _proc_entry(fdinfo, descriptor, mount)
    if (_identity(opened), opened.st_mode) != expected:
        raise UnixDiagProcError("Socket diagnostic evidence changed while opening")
    data = bytearray()
    while len(data) <= limit:
        chunk = os.read(descriptor, min(65536, limit + 1 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
    after = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if len(data) > limit or (_identity(after), after.st_mode) != expected:
        raise UnixDiagProcError("Socket diagnostic evidence changed or exceeded its byte limit")
    return _identity(opened), bytes(data)


def observe_sock_diag_transport(namespace: PinnedNetworkNamespace) -> TransportSnapshot:
    """Find the existing kernel NETLINK_SOCK_DIAG endpoint without opening a socket."""
    try:
        with ExitStack() as stack:
            fdinfo, thread, mount = _proc_view(stack, namespace)
            net = _descend(stack, namespace._proc_fd, *thread, "net")
            _proc_entry(fdinfo, net, mount)
            table, raw = _read_proc(stack, net, "netlink", fdinfo, mount, _MAX_NETLINK_BYTES)
            inode = _sock_diag_inode(raw)
            namespace.recheck()
            return TransportSnapshot(mount[1], table, inode)
    except UnixDiagProcError:
        raise
    except (AttributeError, OSError, LinkTopologyError) as exc:
        raise UnixDiagProcError("Could not verify the existing SOCK_DIAG transport in pinned procfs") from exc


def observe_builtin_unix_diag(namespace: PinnedNetworkNamespace) -> BuiltinSnapshot:
    """Prove built-in configuration and exclude module-helper execution."""
    try:
        with ExitStack() as stack:
            fdinfo, _, mount = _proc_view(stack, namespace)
            proc = namespace._proc_fd
            config, raw_config = _read_proc(stack, proc, "config.gz", fdinfo, mount, _MAX_CONFIG_GZIP_BYTES)
            modules_unavailable = _require_builtin_config(raw_config)
            cmdline, raw_cmdline = _read_proc(stack, proc, "cmdline", fdinfo, mount, _MAX_CMDLINE_BYTES)
            _require_initcalls(raw_cmdline)
            module_helper = None
            if not modules_unavailable:
                kernel = _descend(stack, proc, "sys", "kernel")
                _proc_entry(fdinfo, kernel, mount)
                helper, raw_helper = _read_proc(stack, kernel, "modprobe", fdinfo, mount, 4096)
                if raw_helper != b"\n":
                    raise UnixDiagProcError("Built-in UNIX_DIAG requires an already disabled kernel module helper")
                module_helper = _FileSnapshot(helper, sha256(raw_helper).digest())
            namespace.recheck()
            return BuiltinSnapshot(
                mount[1], _FileSnapshot(config, sha256(raw_config).digest()),
                _FileSnapshot(cmdline, sha256(raw_cmdline).digest()), module_helper,
            )
    except UnixDiagProcError:
        raise
    except (AttributeError, OSError, LinkTopologyError) as exc:
        raise UnixDiagProcError("Could not verify built-in UNIX_DIAG and the autoload guard in pinned procfs") from exc
