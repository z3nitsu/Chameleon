# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only process observations for the reviewed zero-NIC probes."""

from __future__ import annotations

import os
import re
import stat
import sys
from contextlib import ExitStack
from dataclasses import asdict, dataclass, field
from hashlib import sha256
from typing import TYPE_CHECKING

from .config import ConfigurationError, decode_json_object
from .probe_profile import (
    NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE, PROBE_KERNEL_COMMAND_LINE, SIMULATOR_PROBE_KERNEL_COMMAND_LINE, _LOCAL_PATH,
)
from .virtualization import LabBinding, PreflightError, _IDENTIFIER, _QEMU_EMULATOR, _is_canonical_executable_path

if TYPE_CHECKING:
    from .qemu_stream_launch import NativeQemuBinding


_MAX_ARGV = 64 * 1024
_MAX_STATUS = 16 * 1024
_MAX_STAT = 4096
_MAX_LABEL = 256
_MAX_PID_FILE = 32
_MAX_NUMBER = 2**31 - 1
_FLAGS = {"-S", "-nodefaults", "-no-user-config", "-no-shutdown", "-no-hpet"}
_VALUE_OPTIONS = {
    "-name", "-machine", "-accel", "-cpu", "-m", "-overcommit", "-smp", "-uuid", "-display",
    "-pidfile", "-chardev", "-mon", "-rtc", "-boot", "-kernel", "-initrd", "-append", "-add-fd",
    "-device", "-object", "-blockdev", "-global", "-audiodev", "-sandbox", "-msg", "-nic",
    "-action", "-watchdog-action",
}
_REPEATABLE = {"-chardev", "-device", "-object", "-blockdev", "-global"}
_GLOBALS = {
    "ICH9-LPC.disable_s3=1", "ICH9-LPC.disable_s4=1", "ICH9-LPC.noreboot=off",
    "kvm-pit.lost_tick_policy=delay",
}
_DEVICE_KEYS = {
    "pcie-root-port": {"id", "bus", "addr", "port", "chassis", "multifunction", "slot", "hotplug"},
    "virtio-blk-pci": {"id", "bus", "addr", "drive", "bootindex", "write-cache"},
    "virtio-balloon-pci": {"id", "bus", "addr", "multifunction"},
    "isa-serial": {"id", "chardev", "index"},
}


class QemuRuntimeError(PreflightError):
    """Required facts about the bound QEMU process could not be established."""


@dataclass(frozen=True, slots=True)
class QemuProcessPolicy:
    """The operator-enrolled, non-root Unix UID for the dedicated QEMU process."""

    uid: int

    def __post_init__(self) -> None:
        if type(self.uid) is not int or not 0 < self.uid < 2**32 - 1:
            raise QemuRuntimeError("QEMU policy requires an explicitly approved non-root UID.")


@dataclass(frozen=True, slots=True)
class QemuRuntimeFacts:
    """Process observations under the lab lease, with serial numbers from argv."""

    domain_uuid: str
    domain_name: str
    active_id: int
    pid: int
    start_ticks: int
    uid: int
    apparmor_label: str
    argv0: str
    argv_sha256: str
    serial_fdset: int
    serial_fd: int
    effective_capabilities: int = field(default=0, init=False)
    no_new_privs: bool = field(default=True, init=False)
    seccomp_mode: int = field(default=2, init=False)
    executable_identity_verified: bool = field(default=False, init=False)
    live_containment_verified: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _bound_bytes(data: bytes, limit: int) -> None:
    if not isinstance(data, bytes) or not 0 < len(data) <= limit:
        raise QemuRuntimeError("QEMU process observation is empty or exceeds its byte limit.")


def _integer(value: str, *, minimum: int = 0) -> int:
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,9})", value) or not minimum <= int(value) <= _MAX_NUMBER:
        raise QemuRuntimeError("QEMU argument contains an unsupported descriptor identifier.")
    return int(value)


def _properties(parts: list[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for part in parts:
        name, delimiter, value = part.partition("=")
        if not delimiter or not name or not value or name in result:
            raise QemuRuntimeError("QEMU argument has ambiguous properties.")
        result[name] = value
    return result


def _argv_options(raw: bytes, *, expected_argv0: str) -> tuple[set[str], dict[str, list[str]]]:
    _bound_bytes(raw, _MAX_ARGV)
    if not raw.endswith(b"\0"):
        raise QemuRuntimeError("QEMU argument vector is missing its terminal delimiter.")
    try:
        argv = raw[:-1].decode("ascii").split("\0")
    except UnicodeDecodeError:
        raise QemuRuntimeError("QEMU argument vector contains unsupported bytes.") from None
    if argv[0] != expected_argv0 or any(not item or not item.isprintable() for item in argv):
        raise QemuRuntimeError("QEMU argument vector has an unapproved argv0 or malformed argument.")
    flags: set[str] = set()
    options: dict[str, list[str]] = {}
    remaining = iter(argv[1:])
    for option in remaining:
        if option in _FLAGS and option not in flags:
            flags.add(option)
            continue
        if option not in _VALUE_OPTIONS or (option in options and option not in _REPEATABLE):
            raise QemuRuntimeError("QEMU argument vector contains an unsupported or duplicate option.")
        value = next(remaining, "")
        if not value or value.startswith("-"):
            raise QemuRuntimeError("QEMU option is missing an unambiguous value.")
        options.setdefault(option, []).append(value)
    return flags, options


def _json_option(value: str) -> dict[str, object]:
    try:
        document = decode_json_object(value.encode("ascii"))
    except ConfigurationError:
        raise QemuRuntimeError("QEMU argument contains an unsupported structured value.") from None
    return document


def _check_serial(options: dict[str, list[str]], *, connected_monitor_fd: int | None = None) -> tuple[int, int]:
    sources = options.get("-add-fd", [])
    if len(sources) != 1:
        raise QemuRuntimeError("QEMU requires a single labelled serial descriptor set.")
    source = _properties(sources[0].split(","))
    if source.keys() != {"set", "fd", "opaque"} or source["opaque"] != "serial0-source":
        raise QemuRuntimeError("QEMU descriptor is outside the reviewed serial profile.")
    fdset = _integer(source["set"])
    fd = _integer(source["fd"], minimum=3)
    serial_seen = False
    monitor_seen = False
    for value in options.get("-chardev", []):
        backend, *parts = value.split(",")
        props = _properties(parts)
        if backend == "file" and not serial_seen and props == {
            "id": "charserial0", "path": f"/dev/fdset/{fdset}", "append": "on",
        }:
            serial_seen = True
        elif backend == "socket" and not monitor_seen:
            monitor_fd = _integer(props.pop("fd", ""), minimum=3)
            if connected_monitor_fd is None:
                expected = {"id": "charmonitor", "server": "on", "wait": "off"}
            else:
                expected = {"id": "charmonitor", "server": "off"}
                if monitor_fd != connected_monitor_fd:
                    raise QemuRuntimeError("QEMU monitor differs from the enrolled connected descriptor.")
            if monitor_fd == fd or props != expected:
                raise QemuRuntimeError("QEMU has an unsupported monitor descriptor.")
            monitor_seen = True
        else:
            raise QemuRuntimeError("QEMU has a duplicate or unsupported character backend.")
    if not serial_seen:
        raise QemuRuntimeError("QEMU is missing the bound output-only serial backend.")
    if connected_monitor_fd is not None and not monitor_seen:
        raise QemuRuntimeError("QEMU is missing the enrolled connected monitor descriptor.")
    monitor = options.get("-mon", [])
    monitor_props = _properties(monitor[0].split(",")) if monitor else {}
    if monitor_props != ({"chardev": "charmonitor", "id": "monitor", "mode": "control"} if monitor_seen else {}):
        raise QemuRuntimeError("QEMU monitor does not match the approved character backend.")
    return fdset, fd


def _check_devices(
    options: dict[str, list[str]], binding: LabBinding | NativeQemuBinding, domain_name: str, active_id: int | None,
) -> None:
    serial_seen = False
    for value in options.get("-device", []):
        attrs = _json_option(value)
        driver = attrs.pop("driver", None)
        if not isinstance(driver, str) or driver not in _DEVICE_KEYS or attrs.keys() - _DEVICE_KEYS[driver]:
            raise QemuRuntimeError("QEMU has an unsupported guest device or device property.")
        if active_id is None and driver != "isa-serial":
            raise QemuRuntimeError("The diskless direct QEMU profile allows only the enrolled serial device.")
        if driver == "pcie-root-port" and attrs.get("hotplug", False) is not False:
            raise QemuRuntimeError("QEMU PCIe root-port hotplug must be disabled when explicitly supplied.")
        if driver == "isa-serial":
            if serial_seen or attrs.get("id") != "serial0" or attrs.get("chardev") != "charserial0" or (
                "index" in attrs and (type(attrs["index"]) is not int or attrs["index"] != 0)
            ):
                raise QemuRuntimeError("QEMU ISA serial device does not match the reviewed serial backend.")
            serial_seen = True
    if not serial_seen:
        raise QemuRuntimeError("QEMU is missing the reviewed ISA serial device.")
    for value in options.get("-object", []):
        attrs = _json_option(value)
        qom_type = attrs.pop("qom-type", None)
        if qom_type == "memory-backend-ram" and attrs.keys() <= {"id", "size", "x-use-canonical-path-for-ramblock-id"}:
            if attrs.get("id") == "pc.ram" and type(attrs.get("size")) is int and 0 < attrs["size"] <= 3 * 1024**3:
                continue
        if active_id is not None and qom_type == "secret" and attrs.keys() == {"id", "format", "file"}:
            path = attrs.get("file")
            # Libvirt derives its runtime directory from the first 20 ASCII name characters.
            private_path = f"/var/lib/libvirt/qemu/domain-{active_id}-{domain_name[:20]}/master-key.aes"
            if attrs["id"] == "masterKey0" and attrs["format"] == "raw" and path == private_path:
                continue
        raise QemuRuntimeError("QEMU has an unsupported object backend.")
    for value in options.get("-blockdev", []):
        attrs = _json_option(value)
        node = attrs.get("node-name")
        if isinstance(node, str) and re.fullmatch(r"libvirt-[1-9][0-9]{0,9}-(?:storage|format)", node):
            if (
                isinstance(binding, LabBinding) and attrs.get("driver") == "file" and attrs.get("filename") == binding.disk_path
                and not (attrs.keys() - {"driver", "filename", "node-name", "auto-read-only", "discard", "cache", "aio"})
            ):
                continue
            if attrs.get("driver") == "qcow2" and "backing" in attrs and attrs["backing"] is None and not (
                attrs.keys() - {"driver", "file", "node-name", "backing", "read-only", "discard", "cache"}
            ):
                backing = attrs.get("file")
                if isinstance(backing, str) and re.fullmatch(r"libvirt-[1-9][0-9]{0,9}-storage", backing):
                    continue
        raise QemuRuntimeError("QEMU has an unsupported block backend.")
    for value in options.get("-audiodev", []):
        if _json_option(value) != {"id": "audio1", "driver": "none"}:
            raise QemuRuntimeError("QEMU has an unsupported audio backend.")


def _check_launch_options(options: dict[str, list[str]], domain_name: str) -> None:
    exact = {
        "-accel": {"kvm"},
        "-name": {f"guest={domain_name}", f"guest={domain_name},debug-threads=on"},
        "-display": {"none"},
        "-pidfile": {f"/run/libvirt/qemu/{domain_name}.pid"},
        "-overcommit": {"mem-lock=off"},
        "-rtc": {"base=utc", "base=utc,driftfix=slew"},
        "-boot": {"strict=on", "menu=off,strict=on"},
        "-msg": {"timestamp=on"},
        "-action": {"watchdog=poweroff"},
        "-watchdog-action": {"poweroff"},
        "-sandbox": {"on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"},
    }
    if any(set(options.get(option, [])) - supported for option, supported in exact.items()):
        raise QemuRuntimeError("QEMU argument is outside the reviewed native launch profile.")
    if "-action" in options and "-watchdog-action" in options:
        raise QemuRuntimeError("QEMU has conflicting watchdog action options.")
    globals_seen = options.get("-global", [])
    if set(globals_seen) - _GLOBALS or len(set(globals_seen)) != len(globals_seen):
        raise QemuRuntimeError("QEMU has an unsupported or duplicate global property.")
    for option in ("-cpu", "-m", "-smp"):
        if option in options and not re.fullmatch(r"[A-Za-z0-9_.=,+-]+", options[option][0]):
            raise QemuRuntimeError("QEMU CPU or memory metadata has an unsupported form.")
    if "-machine" in options:
        model, *parts = options["-machine"][0].split(",")
        if not re.fullmatch(r"(?:type=)?pc-q35-[0-9]+\.[0-9]+(?:\.[0-9]+)?", model):
            raise QemuRuntimeError("QEMU machine differs from the approved Q35 profile.")
        supported = {
            "usb": {"off"}, "vmport": {"off"}, "dump-guest-core": {"off"}, "memory-backend": {"pc.ram"},
            "acpi": {"on", "off"}, "hpet": {"on", "off"}, "smm": {"on", "off"}, "accel": {"kvm"},
        }
        if any(value not in supported.get(key, set()) for key, value in _properties(parts).items()):
            raise QemuRuntimeError("QEMU has an unsupported machine property.")


def _check_argv(
    raw: bytes, binding: LabBinding | NativeQemuBinding, domain_name: str, active_id: int | None,
    kernel_path: str, initrd_path: str, kernel_cmdline: str, *, connected_monitor_fd: int | None = None,
    native_executable_path: str | None = None,
) -> tuple[int, int]:
    if active_id is not None and not isinstance(binding, LabBinding):
        raise QemuRuntimeError("An active libvirt QEMU process requires its enrolled lab binding.")
    expected_argv0 = _QEMU_EMULATOR
    if native_executable_path is not None:
        if active_id is not None or not _is_canonical_executable_path(native_executable_path):
            raise QemuRuntimeError("A native QEMU executable path requires a canonical absolute path and a diskless launch.")
        expected_argv0 = native_executable_path
    flags, options = _argv_options(raw, expected_argv0=expected_argv0)
    if (
        {"-nodefaults", "-no-user-config"} - flags
        or options.get("-display") != ["none"]
        or options.get("-nic", ["none"]) != ["none"]
    ):
        raise QemuRuntimeError("QEMU defaults or networking options are outside the Blackout profile.")
    expected = {"-uuid": binding.domain_uuid, "-kernel": kernel_path, "-initrd": initrd_path, "-append": kernel_cmdline}
    if any(options.get(option) != [value] for option, value in expected.items()):
        raise QemuRuntimeError("QEMU arguments do not match the bound UUID and direct boot artifacts.")
    if active_id is None and (
        {"-pidfile", "-blockdev", "-object"} & options.keys() or options.get("-accel") != ["kvm"]
    ):
        raise QemuRuntimeError("The diskless direct QEMU profile requires explicit KVM and private boot inputs.")
    serial = _check_serial(options, connected_monitor_fd=connected_monitor_fd)
    _check_devices(options, binding, domain_name, active_id)
    _check_launch_options(options, domain_name)
    return serial


def _check_status(
    raw: bytes, pid: int, policy: QemuProcessPolicy, *, tgid: int | None = None, thread_count: int | None = None,
    require_no_permitted_caps: bool = False,
) -> None:
    _bound_bytes(raw, _MAX_STATUS)
    pid_bytes = str(pid).encode("ascii")
    tgid_bytes = str(pid if tgid is None else tgid).encode("ascii")
    uid_bytes = str(policy.uid).encode("ascii")
    zero_caps = b"0000000000000000"
    expected = {
        b"Pid": [pid_bytes], b"Tgid": [tgid_bytes], b"Uid": [uid_bytes] * 4,
        b"CapEff": [zero_caps], b"NoNewPrivs": [b"1"], b"Seccomp": [b"2"],
    }
    if require_no_permitted_caps:
        expected[b"CapPrm"] = [zero_caps]
    if thread_count is not None:
        expected[b"Threads"] = [str(thread_count).encode("ascii")]
    fields: dict[bytes, list[bytes]] = {}
    for line in raw.split(b"\n"):
        name, delimiter, value = line.partition(b":")
        if name in expected:
            if not delimiter or name in fields:
                raise QemuRuntimeError("QEMU status has ambiguous confinement fields.")
            fields[name] = value.split()
    if fields != expected:
        raise QemuRuntimeError("QEMU status does not match the approved identity and confinement policy.")


def _check_apparmor(raw: bytes, binding: LabBinding) -> str:
    _bound_bytes(raw, _MAX_LABEL)
    label = f"libvirt-{binding.domain_uuid} (enforce)"
    if raw.removesuffix(b"\n") != label.encode("ascii"):
        raise QemuRuntimeError("QEMU does not have the expected enforcing AppArmor label.")
    return label


def _start_ticks(raw: bytes, pid: int) -> int:
    _bound_bytes(raw, _MAX_STAT)
    # comm is parenthesized and may itself contain spaces or parentheses.
    header, delimiter, rest = raw.rpartition(b") ")
    fields = rest.split()
    if (
        not delimiter or not header.startswith(f"{pid} (".encode("ascii")) or len(fields) < 20
        or fields[0] not in {b"R", b"S", b"D", b"T", b"t"}
        or not re.fullmatch(rb"[1-9][0-9]{0,19}", fields[19]) or int(fields[19]) > 2**64 - 1
    ):
        raise QemuRuntimeError("QEMU process stat has no stable live process identity.")
    return int(fields[19])


def _metadata(info: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_size, info.st_ctime_ns, info.st_mtime_ns


def _directory(
    stack: ExitStack, name: str, parent: int | None = None, *, trusted_owners: tuple[int, ...] | None = None,
) -> int:
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or (
        trusted_owners is not None and (info.st_uid not in trusted_owners or info.st_mode & 0o022)
    ):
        raise QemuRuntimeError("QEMU inspection directory has unsafe metadata.")
    return fd


def _read_entry(parent: int, name: str, limit: int, *, pid_file: bool = False) -> tuple[bytes, os.stat_result]:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or (
            pid_file and (info.st_uid != 0 or info.st_mode & 0o022 or info.st_nlink != 1)
        ):
            raise QemuRuntimeError("QEMU inspection file has unsafe metadata.")
        raw = stream.read(limit + 1)
        if pid_file and _metadata(info) != _metadata(os.fstat(stream.fileno())):
            raise QemuRuntimeError("The bound QEMU PID file changed during reading.")
    _bound_bytes(raw, limit)
    return raw, info


def _read_pid(parent: int, name: str) -> tuple[int, tuple[int, ...]]:
    raw, info = _read_entry(parent, name + ".pid", _MAX_PID_FILE, pid_file=True)
    value = raw.removesuffix(b"\n")
    if not re.fullmatch(rb"[1-9][0-9]{0,9}", value) or not 1 < int(value) <= _MAX_NUMBER:
        raise QemuRuntimeError("The bound QEMU PID file does not identify a valid dedicated process.")
    return int(value), _metadata(info)


def inspect_qemu_runtime(
    binding: LabBinding, *, domain_name: str, active_id: int,
    kernel_path: str, initrd_path: str, policy: QemuProcessPolicy,
    kernel_cmdline: str = PROBE_KERNEL_COMMAND_LINE,
) -> QemuRuntimeFacts:
    """Read observations from the exact domain's local libvirt PID file and procfs.

    Call while holding the exclusive lab lease, between independent checks of
    the same paused domain. The caller verifies the boot bytes and the actual
    console FD identity and access separately. The inherited monitor socket is
    identified by its argv role, without resolving its actual endpoint or
    observing host sockets. Process argv is launch metadata, and this snapshot
    cannot authorize execution.
    """
    return _inspect_qemu_runtime(
        binding, domain_name=domain_name, active_id=active_id, kernel_path=kernel_path, initrd_path=initrd_path,
        policy=policy, kernel_cmdline=kernel_cmdline, expected_cmdline=PROBE_KERNEL_COMMAND_LINE,
    )


def inspect_simulator_probe_runtime(
    binding: LabBinding, *, domain_name: str, active_id: int,
    kernel_path: str, initrd_path: str, policy: QemuProcessPolicy,
) -> QemuRuntimeFacts:
    """Observe the paused zero-NIC simulator probe with its fixed command line.

    The caller holds the exclusive lab lease and independently checks the
    paused domain, boot bytes, and actual console descriptor identity and access.
    """
    return _inspect_qemu_runtime(
        binding, domain_name=domain_name, active_id=active_id, kernel_path=kernel_path, initrd_path=initrd_path,
        policy=policy, kernel_cmdline=SIMULATOR_PROBE_KERNEL_COMMAND_LINE, expected_cmdline=SIMULATOR_PROBE_KERNEL_COMMAND_LINE,
    )


def inspect_network_smoke_zero_nic_runtime(
    binding: LabBinding, *, domain_name: str, active_id: int,
    kernel_path: str, initrd_path: str, policy: QemuProcessPolicy,
) -> QemuRuntimeFacts:
    """Observe the analysis fixture's fixed zero-NIC invocation under its lab lease."""
    return _inspect_qemu_runtime(
        binding, domain_name=domain_name, active_id=active_id, kernel_path=kernel_path, initrd_path=initrd_path,
        policy=policy, kernel_cmdline=NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE,
        expected_cmdline=NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE,
    )


def _inspect_qemu_runtime(
    binding: LabBinding, *, domain_name: str, active_id: int, kernel_path: str, initrd_path: str,
    policy: QemuProcessPolicy, kernel_cmdline: str, expected_cmdline: str,
) -> QemuRuntimeFacts:
    if sys.platform != "linux":
        raise QemuRuntimeError("QEMU runtime inspection requires the supported Linux host.")
    if not isinstance(binding, LabBinding) or not isinstance(policy, QemuProcessPolicy):
        raise QemuRuntimeError("QEMU runtime inspection requires an enrolled lab binding and UID policy.")
    if (not isinstance(domain_name, str) or not _IDENTIFIER.fullmatch(domain_name)
            or type(active_id) is not int or not 0 < active_id <= _MAX_NUMBER):
        raise QemuRuntimeError("QEMU runtime inspection requires the exact domain name and active ID.")
    if any(
        not isinstance(path, str) or len(path) > 4096 or not _LOCAL_PATH.fullmatch(path)
        or any(part in {".", ".."} for part in path.split("/"))
        for path in (kernel_path, initrd_path)
    ) or len({kernel_path, initrd_path, binding.disk_path}) != 3 or kernel_cmdline != expected_cmdline:
        raise QemuRuntimeError("QEMU runtime inspection requires the reviewed direct boot paths and command line.")
    try:
        with ExitStack() as stack:
            root = _directory(stack, "/", trusted_owners=(0,))
            run = _directory(stack, "run", root, trusted_owners=(0,))
            libvirt = _directory(stack, "libvirt", run, trusted_owners=(0,))
            # Ubuntu owns this directory as the enrolled QEMU user. The PID
            # record itself must still be root-owned and stable across checks.
            qemu = _directory(stack, "qemu", libvirt, trusted_owners=(0, policy.uid))
            proc = _directory(stack, "proc", root, trusted_owners=(0,))
            pid, pid_file = _read_pid(qemu, domain_name)
            # An open procfs PID directory remains tied to the original task,
            # even if the task exits and its numeric PID is assigned again.
            process = _directory(stack, str(pid), proc)
            attributes = _directory(stack, "attr", process)
            start = _start_ticks(_read_entry(process, "stat", _MAX_STAT)[0], pid)
            argv = _read_entry(process, "cmdline", _MAX_ARGV)[0]
            fdset, fd = _check_argv(argv, binding, domain_name, active_id, kernel_path, initrd_path, expected_cmdline)
            _check_status(_read_entry(process, "status", _MAX_STATUS)[0], pid, policy)
            label = _check_apparmor(_read_entry(attributes, "current", _MAX_LABEL)[0], binding)
            end_pid, end_file = _read_pid(qemu, domain_name)
            if (pid, pid_file) != (end_pid, end_file) or _start_ticks(_read_entry(process, "stat", _MAX_STAT)[0], pid) != start:
                raise QemuRuntimeError("The bound QEMU PID file or process changed during inspection.")
    except OSError:
        raise QemuRuntimeError("The bound QEMU runtime files could not be read safely.") from None
    return QemuRuntimeFacts(
        binding.domain_uuid, domain_name, active_id, pid, start, policy.uid, label, _QEMU_EMULATOR,
        sha256(argv).hexdigest(), fdset, fd,
    )
