# SPDX-License-Identifier: GPL-3.0-or-later
"""Closed diskless Blackout boot format and bounded guest result protocol."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re
import stat
import sys

from .applications import _HEADER, _PROGRAM, _identify, _read_application
from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .operator_files import private_path, read_operator_file
from .qemu_native_firmware import NativeQemuFirmware, parse_native_qemu_firmware
from .qemu_stream_launch import _native_qemu_machine
from .virtualization import PreflightError

SERIAL_LIMIT = 16384
MEMORY_MIB = 256
BOOT_ARGS = "console=ttyS0 quiet loglevel=0 rdinit=/init panic=-1"
_PIN = re.compile("[0-9a-f]{64}")
_FIELDS = {"schema_version", "application_sha256", "kernel", "kernel_sha256", "init", "init_sha256",
           "qemu_sha256", "qemu_version", "firmware", "runs"}
_LIMITS = {"exit": (0, 255), "signal": (1, 64), "timeout": (0, 0), "error": (1, 4095)}


def _static_executable(data: bytes) -> None:
    info = _identify(data)
    header = _HEADER.unpack_from(data)
    if info["elf_type"] != "ET_EXEC" or info["has_interpreter"] or any(
        _PROGRAM.unpack_from(data, header[5] + i * _PROGRAM.size)[0] == 2 for i in range(header[10])
    ):
        raise ConfigurationError("Guest execution requires a static x86-64 ET_EXEC without a dynamic segment")


def build_initramfs(init: bytes, application: bytes) -> bytes:
    """Create a deterministic newc image. No archive names come from input files."""
    _static_executable(init)
    _static_executable(application)
    image = bytearray()
    entries = (
        *((name, stat.S_IFDIR | 0o755, b"", 0, 0) for name in ("dev", "proc", "sys", "tmp")),
        ("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
        ("dev/null", stat.S_IFCHR | 0o666, b"", 1, 3),
        ("init", stat.S_IFREG | 0o700, init, 0, 0),
        ("application", stat.S_IFREG | 0o555, application, 0, 0),
        ("TRAILER!!!", 0, b"", 0, 0),
    )
    for inode, (name, mode, data, major, minor) in enumerate(entries, 1):
        fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name) + 1, 0)
        image.extend(b"070701" + "".join(f"{field:08x}" for field in fields).encode("ascii"))
        image.extend(name.encode("ascii") + b"\0")
        image.extend(b"\0" * (-len(image) % 4))
        image.extend(data)
        image.extend(b"\0" * (-len(image) % 4))
    return bytes(image)


def parse_console(raw: bytes) -> dict[str, object]:
    """Treat guest output as data. Missing, duplicated or trailing records invalidate the result."""
    if type(raw) is not bytes or not 0 < len(raw) < SERIAL_LIMIT:
        raise ConfigurationError("Invalid application console extent")
    match = re.fullmatch(
        rb"CHAMELEON READY 1(\r?\n)CHAMELEON RESULT (exit|signal|timeout|error) "
        rb"(0|[1-9][0-9]{0,3}) (-|(?:[0-9a-f]{2}){1,4096})\1CHAMELEON END 1\1", raw,
    )
    if not match:
        raise ConfigurationError("Incomplete or ambiguous application console")
    kind, code, output = match[2].decode(), int(match[3]), match[4].decode()
    low, high = _LIMITS[kind]
    if not low <= code <= high:
        raise ConfigurationError("Invalid application status")
    return {"kind": kind, "code": code, "output_hex": "" if output == "-" else output}


@dataclass(frozen=True, slots=True)
class GuestImage:
    kernel: bytes
    initramfs: bytes
    firmware: NativeQemuFirmware
    version: tuple[int, int, int]
    qemu_sha256: str
    manifest: bytes
    runs: Path

    @property
    def digest(self) -> str:
        return sha256(self.manifest).hexdigest()


def prepare_guest(profile: Path, store: Path, pin: str) -> GuestImage:
    """Snapshot verified file contents once for a deterministic, reviewable boot plan."""
    if sys.platform != "linux":
        raise ConfigurationError("Guest provisioning requires Linux")
    raw = read_operator_file(profile, limit=MAX_CONFIG_BYTES, label="guest profile", private=True)
    try:
        cfg = decode_json_object(raw)
        if (
            cfg.keys() != _FIELDS or type(cfg["schema_version"]) is not int or cfg["schema_version"] != 1
            or any(type(cfg[k]) is not str or not _PIN.fullmatch(cfg[k]) for k in _FIELDS if k.endswith("_sha256"))
            or cfg["application_sha256"] != pin or type(cfg["qemu_version"]) is not list
            or cfg["application_sha256"] == cfg["init_sha256"]
            or any(type(cfg[k]) is not str or not cfg[k].startswith("/") for k in ("kernel", "init", "runs"))
        ):
            raise ValueError
        firmware = parse_native_qemu_firmware(cfg["firmware"])
        runs = private_path(Path(cfg["runs"]), "application runs")
        version = tuple(cfg["qemu_version"])
        machine = _native_qemu_machine(version)
    except (PreflightError, TypeError, ValueError) as exc:
        raise ConfigurationError("Guest profile or authorized application identity is invalid") from exc
    application, _ = _read_application(store, pin)
    init = read_operator_file(Path(cfg["init"]), limit=4 * 1024 * 1024, label="guest supervisor")
    kernel = read_operator_file(Path(cfg["kernel"]), limit=64 * 1024 * 1024, label="guest kernel")
    if sha256(init).hexdigest() != cfg["init_sha256"] or sha256(kernel).hexdigest() != cfg["kernel_sha256"]:
        raise ConfigurationError("Guest boot input digest mismatch")
    image = build_initramfs(init, application)
    manifest = canonical_json({
        "schema_version": 1, "profile_sha256": sha256(raw).hexdigest(), "world": "blackout",
        "application_sha256": pin, "init_sha256": cfg["init_sha256"], "kernel_sha256": cfg["kernel_sha256"],
        "initramfs_sha256": sha256(image).hexdigest(), "qemu_sha256": cfg["qemu_sha256"],
        "machine": machine, "qemu_version": list(version), "firmware_sha256": dict(firmware.files),
        "vcpus": 1, "memory_mib": MEMORY_MIB, "nics": 0, "disks": 0, "kernel_arguments": BOOT_ARGS,
        "serial_limit_bytes": SERIAL_LIMIT, "collector": "application-console-v1",
    })
    return GuestImage(kernel, image, firmware, version, cfg["qemu_sha256"], manifest, runs)
