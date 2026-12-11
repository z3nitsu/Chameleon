# SPDX-License-Identifier: GPL-3.0-or-later

import os
import sys
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path
from time import monotonic
from unittest.mock import patch

from chameleon.controller import Budget
from chameleon.qemu_native_firmware import (
    NATIVE_QEMU_FIRMWARE_FILES, QemuNativeFirmwareError, open_native_qemu_firmware, parse_native_qemu_firmware,
    require_native_linux_boot_image,
)


def _budget() -> Budget:
    return Budget("a" * 32, monotonic() + 10)


class NativeFirmwarePolicyTests(unittest.TestCase):
    def test_policy_has_exact_fixed_inventory(self) -> None:
        pins = {name: str(index) * 64 for index, name in enumerate(reversed(NATIVE_QEMU_FIRMWARE_FILES), 1)}
        config = {"directory": "/srv/qemu/firmware", "owner_uid": 1000, "files": pins}
        enrolled = parse_native_qemu_firmware(config)
        self.assertEqual(enrolled.to_dict(), config)
        self.assertEqual(tuple(dict(enrolled.files)), NATIVE_QEMU_FIRMWARE_FILES)
        for change in (
            {"directory": "/srv/qemu/../firmware"}, {"owner_uid": True},
            {"files": {**pins, "pvh.bin": "e" * 64}},
            {"files": {**pins, "kvmvapic.bin": "F" * 64}},
            {"files": {name: digest for name, digest in pins.items() if name != "linuxboot_dma.bin"}},
        ):
            with self.subTest(change=change), self.assertRaises(QemuNativeFirmwareError):
                parse_native_qemu_firmware({**config, **change})

    def test_boot_check_requires_the_modern_bzimage_loading_branch(self) -> None:
        kernel = bytearray(4096)
        kernel[0x1f1] = 4
        kernel[0x1fe:0x208] = b"\x55\xaa\xeb\x66HdrS\x0f\x02"
        kernel[0x211] = 1
        kernel[0x236] = 1
        with tempfile.TemporaryFile() as file:
            file.write(kernel)
            file.flush()
            with patch.object(os, "pread", create=True, return_value=bytes(kernel[:0x238])) as read:
                require_native_linux_boot_image(file.fileno(), _budget())
                read.assert_called_once_with(file.fileno(), 0x238, 0)
                for offset in (0x1fe, 0x200, 0x202, 0x206, 0x211, 0x236):
                    with self.subTest(offset=offset):
                        changed = bytearray(kernel[:0x238])
                        changed[offset] = 0
                        read.return_value = bytes(changed)
                        with self.assertRaisesRegex(QemuNativeFirmwareError, "bzImage"):
                            require_native_linux_boot_image(file.fileno(), _budget())
                changed = bytearray(kernel[:0x238])
                changed[0x1f1] = 9
                read.return_value = bytes(changed)
                with self.assertRaisesRegex(QemuNativeFirmwareError, "bzImage"):
                    require_native_linux_boot_image(file.fileno(), _budget())


@unittest.skipUnless(sys.platform == "linux", "anchored firmware checks require Linux")
class NativeFirmwareDirectoryTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.directory = Path(temporary).resolve() / "firmware"
        self.directory.mkdir(mode=0o700)
        pins = {}
        for name in NATIVE_QEMU_FIRMWARE_FILES:
            body = b"B" * (256 * 1024) if name == "bios-256k.bin" else name.encode("ascii")
            file = self.directory / name
            file.write_bytes(body)
            file.chmod(0o444)
            pins[name] = sha256(body).hexdigest()
        self.policy = parse_native_qemu_firmware({
            "directory": self.directory.as_posix(), "owner_uid": os.geteuid(), "files": pins,
        })

    def test_exact_directory_and_recheck_reject_an_extra_rom(self) -> None:
        with open_native_qemu_firmware(self.policy, _budget()) as pinned:
            self.assertEqual(pinned.directory, self.directory.as_posix())
            self.assertTrue(os.path.samestat(os.fstat(pinned.directory_fd), self.directory.stat()))
            self.assertFalse(os.get_inheritable(pinned.directory_fd))
            pinned.recheck()
            (self.directory / "pvh.bin").write_bytes(b"unused")
            with self.assertRaises(QemuNativeFirmwareError):
                pinned.recheck()
        with self.assertRaises(OSError):
            os.fstat(pinned.directory_fd)

    def test_rejects_changed_bytes_missing_file_and_symbolic_link(self) -> None:
        original = self.directory / "kvmvapic.bin"
        original.chmod(0o644)
        original.write_bytes(b"x" * original.stat().st_size)
        original.chmod(0o444)
        with self.assertRaisesRegex(QemuNativeFirmwareError, "different SHA-256"):
            with open_native_qemu_firmware(self.policy, _budget()):
                self.fail("changed ROM accepted")
        original.unlink()
        with self.assertRaisesRegex(QemuNativeFirmwareError, "missing"):
            with open_native_qemu_firmware(self.policy, _budget()):
                self.fail("missing ROM accepted")
        original.symlink_to(self.directory / "linuxboot_dma.bin")
        with self.assertRaisesRegex(QemuNativeFirmwareError, "unsafe type"):
            with open_native_qemu_firmware(self.policy, _budget()):
                self.fail("symbolic ROM accepted")
