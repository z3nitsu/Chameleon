# SPDX-License-Identifier: GPL-3.0-or-later
"""Pin the fixed firmware inputs for the native Q35 Linux boot profile."""

import os
import stat
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from math import inf

from .boot_artifacts import (
    BootArtifactError, _SHA256, _canonical_path, _check_chain, _directory_chain, _entry_stat, _hash_file, _linux_flags,
    _state, _valid_uid,
)
from .controller import Budget
from .qemu_stream_launch import NATIVE_QEMU_BIOS
from .virtualization import PreflightError


NATIVE_QEMU_FIRMWARE_FILES = (NATIVE_QEMU_BIOS, "kvmvapic.bin", "linuxboot_dma.bin")
_FIRMWARE_NAMES = frozenset(NATIVE_QEMU_FIRMWARE_FILES)
_BIOS_BYTES = 256 * 1024
_MAX_OPTION_ROM_BYTES = 64 * 1024
_BOOT_HEADER_BYTES = 0x238


class QemuNativeFirmwareError(PreflightError):
    """The native firmware enrollment or its protected inputs could not be verified."""


@dataclass(frozen=True, slots=True)
class NativeQemuFirmware:
    """The exact ROM basenames and digests staged in one protected directory."""

    directory: str
    owner_uid: int
    files: tuple[tuple[str, str], ...]

    def __post_init__(self) -> None:
        if type(self.directory) is not str or not _canonical_path(self.directory) or not _valid_uid(self.owner_uid):
            raise QemuNativeFirmwareError("Native QEMU firmware requires a canonical directory and enrolled Linux owner")
        if (
            type(self.files) is not tuple or len(self.files) != len(NATIVE_QEMU_FIRMWARE_FILES)
            or any(
                type(entry) is not tuple or len(entry) != 2 or type(entry[0]) is not str or entry[0] != name
                or type(entry[1]) is not str or _SHA256.fullmatch(entry[1]) is None
                for entry, name in zip(self.files, NATIVE_QEMU_FIRMWARE_FILES, strict=True)
            )
        ):
            raise QemuNativeFirmwareError("Native QEMU firmware requires the exact enrolled ROM names and lowercase SHA-256 digests")

    def to_dict(self) -> dict[str, object]:
        """Serialize this enrollment for the protected native configuration."""
        return {"directory": self.directory, "owner_uid": self.owner_uid, "files": dict(self.files)}


def parse_native_qemu_firmware(value: object) -> NativeQemuFirmware:
    """Decode the closed firmware object used in a native QEMU policy."""
    if type(value) is not dict or value.keys() != {"directory", "owner_uid", "files"}:
        raise QemuNativeFirmwareError("Invalid native QEMU firmware enrollment fields")
    files = value["files"]
    if type(files) is not dict or files.keys() != _FIRMWARE_NAMES:
        raise QemuNativeFirmwareError("Native QEMU firmware requires the exact reviewed ROM inventory")
    return NativeQemuFirmware(value["directory"], value["owner_uid"], tuple(
        (name, files[name]) for name in NATIVE_QEMU_FIRMWARE_FILES
    ))


@dataclass(frozen=True, slots=True)
class PinnedNativeQemuFirmware:
    directory_fd: int
    directory: str
    recheck: Callable[[], None]


def _require_budget(budget: Budget) -> None:
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf:
        raise QemuNativeFirmwareError("Native QEMU boot input verification requires a finite deadline")
    budget.check()


def _require_inventory(directory_fd: int, flags: int) -> None:
    # A fresh directory description keeps enumeration independent of earlier scans.
    scan_fd = os.open(".", flags, dir_fd=directory_fd)
    try:
        names = set()
        with os.scandir(scan_fd) as entries:
            for entry in entries:
                if entry.name not in _FIRMWARE_NAMES or entry.name in names:
                    raise QemuNativeFirmwareError("The native QEMU firmware directory contains an unexpected entry")
                names.add(entry.name)
        if names != _FIRMWARE_NAMES:
            raise QemuNativeFirmwareError("The native QEMU firmware directory is missing an enrolled ROM")
    finally:
        os.close(scan_fd)


def _check_rom(name: str, info: os.stat_result, *, owner_uid: int, device: int) -> None:
    valid_extent = info.st_size == _BIOS_BYTES if name == NATIVE_QEMU_BIOS else 0 < info.st_size <= _MAX_OPTION_ROM_BYTES
    if (
        not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_dev != device or info.st_uid != owner_uid
        or stat.S_IMODE(info.st_mode) != 0o444 or not valid_extent
    ):
        raise QemuNativeFirmwareError(f"The enrolled native QEMU ROM {name} has an unsafe type, owner, mode, or extent")


@contextmanager
def open_native_qemu_firmware(policy: NativeQemuFirmware, budget: Budget) -> Iterator[PinnedNativeQemuFirmware]:
    """Verify the exact inventory and retain the directory and sampled ROM descriptors.

    The guard uses the held directory as its working directory. QEMU opens ROM
    basenames itself, so the operator excludes privileged or same-owner writes
    throughout launch and restricts firmware lookup with the enrolled profile.
    """
    if type(policy) is not NativeQemuFirmware:
        raise QemuNativeFirmwareError("Native QEMU launch requires a typed firmware enrollment")
    _require_budget(budget)
    with ExitStack() as handles:
        try:
            directory_flags, file_flags = _linux_flags()
            ancestry = _directory_chain(policy.directory, policy.owner_uid, directory_flags, handles)
            directory = ancestry[-1]
            _require_inventory(directory.fd, directory_flags)
            originals = []
            for name, digest in policy.files:
                budget.check()
                info = _entry_stat(name, directory.fd)
                _check_rom(name, info, owner_uid=policy.owner_uid, device=directory.initial.st_dev)
                expected = _state(info, exact=True)
                file_fd = os.open(name, file_flags, dir_fd=directory.fd)
                handles.callback(os.close, file_fd)
                if os.get_inheritable(file_fd) or _state(os.fstat(file_fd), exact=True) != expected:
                    raise QemuNativeFirmwareError(f"The enrolled native QEMU ROM {name} changed while opening")
                if _hash_file(file_fd, info.st_size, check_budget=budget.check) != digest:
                    raise QemuNativeFirmwareError(f"The enrolled native QEMU ROM {name} has a different SHA-256 digest")
                originals.append((name, file_fd, expected))

            def recheck() -> None:
                budget.check()
                try:
                    _check_chain(ancestry)
                    if os.get_inheritable(directory.fd):
                        raise QemuNativeFirmwareError("The held native QEMU firmware directory is inheritable")
                    _require_inventory(directory.fd, directory_flags)
                    for name, file_fd, expected in originals:
                        if (
                            _state(os.fstat(file_fd), exact=True) != expected
                            or _state(_entry_stat(name, directory.fd), exact=True) != expected
                        ):
                            raise QemuNativeFirmwareError(f"The enrolled native QEMU ROM {name} changed during inspection")
                    _check_chain(ancestry)
                except (BootArtifactError, OSError) as exc:
                    raise QemuNativeFirmwareError("Could not recheck the protected native QEMU firmware") from exc
                budget.check()

            recheck()
        except TimeoutError:
            raise
        except (BootArtifactError, OSError) as exc:
            raise QemuNativeFirmwareError("Could not safely open the protected native QEMU firmware") from exc
        yield PinnedNativeQemuFirmware(directory.fd, policy.directory, recheck)


def require_native_linux_boot_image(kernel_fd: int, budget: Budget) -> None:
    """Require the modern x86-64 bzImage branch of QEMU's direct boot loader."""
    if type(kernel_fd) is not int or not 3 <= kernel_fd < 2**31 or not hasattr(os, "pread"):
        raise QemuNativeFirmwareError("Native QEMU boot verification requires the held Linux kernel descriptor")
    _require_budget(budget)
    try:
        before = os.fstat(kernel_fd)
        if not stat.S_ISREG(before.st_mode):
            raise QemuNativeFirmwareError("Native QEMU requires a regular pinned Linux kernel file")
        header = os.pread(kernel_fd, _BOOT_HEADER_BYTES, 0)
        after = os.fstat(kernel_fd)
    except OSError as exc:
        raise QemuNativeFirmwareError("Could not read the held native Linux boot header") from exc
    budget.check()
    if _state(before, exact=True) != _state(after, exact=True) or len(header) != _BOOT_HEADER_BYTES:
        raise QemuNativeFirmwareError("The held native Linux boot header is incomplete or changed during inspection")
    setup_sectors = header[0x1f1] or 4
    protocol = int.from_bytes(header[0x206:0x208], "little")
    if (
        header[0x1fe:0x201] != b"\x55\xaa\xeb" or header[0x202:0x206] != b"HdrS"
        or protocol < 0x020C or not header[0x211] & 0x01 or not header[0x236] & 0x01
        or before.st_size <= (setup_sectors + 1) * 512
    ):
        raise QemuNativeFirmwareError("Native QEMU requires a modern x86-64 Linux bzImage boot header")
