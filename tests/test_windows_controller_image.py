# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise controller interpreter pinning without executing an image."""

from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest

from chameleon import boot_artifacts as boot, qemu_executable as executable
from chameleon.controller import Budget
from test_boot_artifacts import state
import test_qemu_launch_inputs as launch


_PATH = "/usr/controller/python3.14"


def filesystem(raw=None):
    fs = launch._LaunchFilesystem(raw)
    fs.O_PATH, fs.O_DIRECTORY, fs.O_NOFOLLOW, fs.O_CLOEXEC = 16, 32, 64, 128
    fs.paths[30, "controller"] = fs.paths.pop((30, "bin"))
    fs.paths[launch._PARENT, "python3.14"] = fs.paths.pop((launch._PARENT, launch._EXE_NAME))
    parent, image = fs.states[launch._PARENT], fs.states[launch._EXE]
    parent.st_mode, image.st_mode = stat.S_IFDIR | 0o710, stat.S_IFREG | 0o550
    parent.st_gid = image.st_gid = 1001
    return fs


class WindowsControllerImageTests(unittest.TestCase):
    files = launch.LaunchInputsTests._files

    def pin(self, fs, digest=None, path=_PATH):
        return executable.open_inspection_interpreter(
            digest or sha256(fs.original[launch._EXE]).hexdigest(), Budget("image-test", monotonic() + 5),
            executable_path=path,
        )

    def test_only_ancestors_use_search_only_handles(self):
        fs = filesystem()
        flags = fs.O_PATH | fs.O_DIRECTORY | fs.O_NOFOLLOW | fs.O_CLOEXEC
        with self.files(fs), self.pin(fs) as held:
            self.assertIsInstance(held, executable.PinnedQemuExecutable)
            self.assertEqual(fs.opens, [(None, "/", flags), (10, "usr", flags), (30, "controller", flags),
                                        (launch._PARENT, "python3.14", 2)])
            self.assertEqual((held.fd, held.facts.path, held.facts.mode), (launch._EXE, _PATH, 0o550))
            self.assertEqual(held.facts.sha256, sha256(fs.original[held.fd]).hexdigest())
            self.assertEqual(fs.rewinds, [held.fd])
            held.recheck()
            self.assertEqual(fs.capability_reads, [(held.fd, "security.capability")] * 3)
        self.assertEqual(fs.closed, [launch._EXE, launch._PARENT, 30, 10])

    def test_untrusted_parents_aliases_and_symlinks_never_expose_the_file(self):
        for fd, field, value in (
            (launch._PARENT, "st_uid", 1001), (launch._PARENT, "st_mode", stat.S_IFDIR | 0o730),
            (30, "st_mode", stat.S_IFDIR | 0o1777), (launch._PARENT, "st_mode", stat.S_IFLNK | 0o777),
            (launch._EXE, "st_mode", stat.S_IFLNK | 0o777), (launch._EXE, "st_nlink", 2),
            (launch._EXE, "st_uid", 1001), (launch._EXE, "st_mode", stat.S_IFREG | 0o570),
        ):
            fs = filesystem()
            setattr(fs.states[fd], field, value)
            with self.subTest(fd=fd, field=field, value=value), self.files(fs):
                with self.assertRaises(executable.QemuExecutableError), self.pin(fs):
                    self.fail("Unsafe controller image accepted")
                self.assertEqual(fs.reads, [])

    def test_held_parent_and_file_entries_must_still_match(self):
        for key in ((30, "controller"), (launch._PARENT, "python3.14")):
            fs = filesystem()
            with self.subTest(key=key), self.files(fs), self.pin(fs) as held:
                original = fs.states[fs.paths[key]]
                fs.states[33] = state(33, uid=0, mode=original.st_mode, size=original.st_size)
                fs.states[33].st_gid = original.st_gid
                fs.paths[key] = 33
                with self.assertRaises(executable.QemuExecutableError):
                    held.recheck()

    def test_digest_elf_file_capabilities_and_canonical_path_are_required(self):
        capabilities = filesystem()
        capabilities.capability_states.append(b"unexpected")
        for fs, options in (
            (filesystem(), {"digest": "0" * 64}), (filesystem(launch._elf(machine=183)), {}),
            (capabilities, {}), (filesystem(), {"path": "/usr/./controller/python3.14"}),
        ):
            with self.subTest(options=options), self.files(fs):
                with self.assertRaises(executable.QemuExecutableError), self.pin(fs, **options):
                    self.fail("Unverified controller image accepted")
                self.assertEqual(len(fs.closed), len(fs.opens))

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
    def test_real_search_only_directory_retains_the_owner_check(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        directory = root / "restricted"
        directory.mkdir()
        image = directory / "image"
        image.write_bytes(b"fixture")
        directory.chmod(0o100)
        self.addCleanup(directory.chmod, 0o700)
        flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        with ExitStack() as stack:
            with self.assertRaises(PermissionError):
                boot._directory_chain(str(directory), os.geteuid(), boot._linux_flags()[0], stack)
            with self.assertRaises(boot.BootArtifactError):
                boot._directory_chain(str(directory), 0, flags, stack)
            chain = boot._directory_chain(str(directory), os.geteuid(), flags, stack)
            self.assertTrue(os.path.samestat(boot._entry_stat("image", chain[-1].fd), image.stat()))
            boot._check_chain(chain)
