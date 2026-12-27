# SPDX-License-Identifier: GPL-3.0-or-later
"""Pin inert Windows Setup inputs using caller-owned Linux files and Unix socket pairs."""

from dataclasses import FrozenInstanceError, replace
from hashlib import sha256
import os
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest

from chameleon.config import ConfigurationError
from chameleon.controller import Budget
from chameleon.evidence_manifest import canonical_json
from chameleon.windows_installer import InstallerProfile, SetupDisc
from test_windows_deployment import MACHINE, VM_UUID, invoke


MEDIA = b"m" * 2048
ANSWER = b"a" * 2048
CODE = b"c" * 512
# Identical bytes and lengths make the disk and writable variable copy distinguishable only by identity.
VARS = bytes(4096)
DISK = bytes(4096)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsInstallerFileTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-installer-"))).resolve()
        args = ["plan-deployment", "--vm-uuid", VM_UUID, "--machine", MACHINE, "--vcpus", "2",
                "--memory-mib", "4096", "--disk-bytes", str(len(DISK))]
        for role, data in (("media", MEDIA), ("uefi-code", CODE), ("uefi-vars", VARS)):
            path = self.write(self.root / role, data, 0o400)
            args.extend(("--" + role, path, sha256(data).hexdigest()))
        receipt = invoke(*args)
        self.plan = self.write(self.root / "private-plan.json", canonical_json(receipt), 0o600)
        self.digest = receipt["deployment_sha256"]
        state = self.root / "state"
        state.mkdir(mode=0o700)
        self.paths = {
            "code_fd": self.root / "uefi-code",
            "media_fd": self.root / "media",
            "disk_fd": self.write(state / "disk.raw", DISK, 0o600),
            "vars_fd": self.write(state / "uefi-vars.fd", VARS, 0o600),
        }
        self.fds = {role: self.open_fd(path, os.O_RDONLY if role in ("code_fd", "media_fd") else os.O_RDWR)
                    for role, path in self.paths.items()}
        self.fds.update(monitor_fd=self.socket_fd(), tpm_fd=self.socket_fd())
        self.budget = Budget("installer-test", monotonic() + 30)

    @staticmethod
    def write(path, data, mode):
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def open_fd(self, path, flags):
        fd = os.open(path, flags)
        self.addCleanup(os.close, fd)
        return fd

    def socket_fd(self, kind=socket.SOCK_STREAM):
        endpoint, peer = socket.socketpair(socket.AF_UNIX, kind)
        self.enterContext(endpoint)
        self.enterContext(peer)
        return endpoint.fileno()

    def pin(self, **overrides):
        from chameleon.windows_installer_files import pin_installer_files

        options = dict(self.fds, budget=self.budget, deployment_sha256=self.digest)
        return pin_installer_files(self.plan, **(options | overrides))

    def test_profile_and_nonzero_offsets_survive_repeated_checks(self):
        original = {role: os.fstat(fd) for role, fd in self.fds.items()}
        for role in self.paths:
            os.lseek(self.fds[role], 17, os.SEEK_SET)
        pinned = self.pin()
        self.assertEqual(pinned.profile, InstallerProfile(
            VM_UUID, MACHINE, 2, 4096, len(DISK), len(CODE), len(VARS), len(MEDIA), **self.fds,
        ))
        with self.assertRaises(FrozenInstanceError):
            pinned.profile.disk_fd = self.fds["vars_fd"]
        for _ in range(2):
            self.assertIsNone(pinned.recheck())
            for role, fd in self.fds.items():
                self.assertTrue(os.path.samestat(original[role], os.fstat(fd)))
                self.assertFalse(os.get_inheritable(fd))
                if role in self.paths:
                    self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 17)

    def test_rejects_unbounded_deadlines_without_converting_large_integers(self):
        for value in (float("inf"), float("nan"), 10**400, monotonic() + 8000):
            with self.subTest(deadline=value), self.assertRaises(ConfigurationError):
                self.pin(budget=Budget("installer", value))

    def test_wrong_deployment_pin_and_expired_budget(self):
        with self.assertRaises(ConfigurationError):
            self.pin(deployment_sha256="0" * 64)
        with self.assertRaises(TimeoutError):
            self.pin(budget=Budget("expired", monotonic() - 1))
        self.assertIsNone(self.pin().recheck())

    def test_answer_disc_is_pinned_without_consuming_it_and_rechecked_after_handoff(self):
        path = self.write(self.root / "answer.iso", ANSWER, 0o400)
        disc = SetupDisc(self.open_fd(path, os.O_RDONLY), len(ANSWER), sha256(ANSWER).hexdigest())
        os.lseek(disc.fd, 17, os.SEEK_SET)
        pinned = self.pin(answer=disc)
        self.assertEqual(pinned.profile.answer, disc)
        self.assertIsNone(pinned.recheck())
        self.assertIsNone(pinned.recheck_files())
        self.assertEqual(os.lseek(disc.fd, 0, os.SEEK_CUR), 17)
        info = path.stat()
        path.chmod(0o600)
        self.write(path, ANSWER[:-1] + b"x", 0o400)
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns - 10_000_000_000))
        with self.assertRaises(ConfigurationError):
            pinned.recheck()
        with self.assertRaises(ConfigurationError):
            pinned.recheck_files()
        with self.assertRaises(ConfigurationError):
            self.pin(answer=disc)
        self.assertIsNone(self.pin().profile.answer)

    def test_answer_disc_requires_matching_bytes_size_and_read_only_access(self):
        path = self.write(self.root / "answer.iso", ANSWER, 0o600)
        writable = self.open_fd(path, os.O_RDWR)
        disc = SetupDisc(self.open_fd(path, os.O_RDONLY), len(ANSWER), sha256(ANSWER).hexdigest())
        with self.assertRaises(ConfigurationError):
            self.pin(answer=disc)
        path.chmod(0o400)
        self.assertIsNone(self.pin(answer=disc).recheck())
        for invalid in (replace(disc, fd=writable), replace(disc, size=4096), replace(disc, sha256="0" * 64)):
            with self.subTest(invalid=invalid), self.assertRaises(ConfigurationError):
                self.pin(answer=invalid)
        os.set_inheritable(disc.fd, True)
        try:
            with self.assertRaises(ConfigurationError):
                self.pin(answer=disc)
        finally:
            os.set_inheritable(disc.fd, False)

    def test_answer_disc_cannot_reuse_or_replace_the_installer_media(self):
        media = self.paths["media_fd"]
        copy = self.write(self.root / "copy.iso", MEDIA, 0o400)
        for fd in (self.fds["media_fd"], self.open_fd(media, os.O_RDONLY), self.open_fd(copy, os.O_RDONLY)):
            disc = SetupDisc(fd, len(MEDIA), sha256(MEDIA).hexdigest())
            with self.subTest(fd=fd), self.assertRaises(ConfigurationError):
                self.pin(answer=disc)
        answer = self.write(self.root / "answer.iso", ANSWER, 0o400)
        answer_fd = self.open_fd(answer, os.O_RDONLY)
        swapped = SetupDisc(self.fds["media_fd"], len(ANSWER), sha256(ANSWER).hexdigest())
        with self.assertRaises(ConfigurationError):
            self.pin(media_fd=answer_fd, answer=swapped)

    def test_same_size_corruption_refused_at_pin_and_recheck(self):
        for role, path in self.paths.items():
            with self.subTest(role=role):
                pinned = self.pin()
                original = path.read_bytes()
                info = path.stat()
                mode = info.st_mode & 0o777
                path.chmod(0o600)
                self.write(path, original[:-1] + b"x", mode)
                os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns - 10_000_000_000))
                with self.assertRaises(ConfigurationError):
                    pinned.recheck()
                with self.assertRaises(ConfigurationError):
                    self.pin()
                path.chmod(0o600)
                self.write(path, original, mode)

    def test_permissions_access_and_inheritance(self):
        for role, path in self.paths.items():
            readonly = role in ("media_fd", "code_fd")
            mode = 0o400 if readonly else 0o600
            with self.subTest(role=role):
                pinned = self.pin()
                path.chmod(0o600 if readonly else 0o644)
                with self.assertRaises(ConfigurationError):
                    pinned.recheck()
                with self.assertRaises(ConfigurationError):
                    self.pin()
                wrong = self.open_fd(path, os.O_RDWR if readonly else os.O_RDONLY)
                path.chmod(mode)
                with self.assertRaises(ConfigurationError):
                    self.pin(**{role: wrong})
        for role, fd in self.fds.items():
            with self.subTest(inheritable=role):
                os.set_inheritable(fd, True)
                try:
                    with self.assertRaises(ConfigurationError):
                        self.pin()
                finally:
                    os.set_inheritable(fd, False)

    def test_aliases_and_extra_links_are_refused(self):
        for role, original in (("vars_fd", "disk_fd"), ("tpm_fd", "monitor_fd")):
            with self.subTest(role=role):
                fd = self.fds[original]
                duplicate = os.dup(fd)
                self.addCleanup(os.close, duplicate)
                for alias in (fd, duplicate):
                    with self.assertRaises(ConfigurationError):
                        self.pin(**{role: alias})
        pinned = self.pin()
        os.link(self.paths["disk_fd"], self.root / "alias")
        with self.assertRaises(ConfigurationError):
            pinned.recheck()
        with self.assertRaises(ConfigurationError):
            self.pin()

    def test_dup2_replacement_with_identical_bytes_is_detected(self):
        for role, raw, mode, flags in (("disk_fd", DISK, 0o600, os.O_RDWR), ("code_fd", CODE, 0o400, os.O_RDONLY)):
            with self.subTest(role=role):
                other = self.write(self.root / role, raw, mode)
                replacement = self.open_fd(other, flags)
                pinned = self.pin()
                os.dup2(replacement, self.fds[role], inheritable=False)
                with self.assertRaises(ConfigurationError):
                    pinned.recheck()
                self.assertTrue(os.path.samestat(os.fstat(replacement), os.fstat(self.fds[role])))

    def test_closed_file_after_pin_is_detected(self):
        with self.paths["code_fd"].open("rb") as other:
            pinned = self.pin(code_fd=other.fileno())
        with self.assertRaises(ConfigurationError):
            pinned.recheck()
        with self.assertRaises(ConfigurationError):
            pinned.recheck_files()

    def test_only_files_are_rechecked_after_channel_handoff(self):
        endpoint, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with endpoint, peer:
            pinned = self.pin(tpm_fd=endpoint.fileno())
            self.assertIsNone(pinned.recheck())
        with self.assertRaises(ConfigurationError):
            pinned.recheck()
        self.assertIsNone(pinned.recheck_files())

    def test_queued_channel_data_is_rejected_without_consuming_it(self):
        endpoint, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with endpoint, peer:
            pinned = self.pin(monitor_fd=endpoint.fileno())
            peer.sendall(b"pending")
            with self.assertRaises(ConfigurationError):
                self.pin(monitor_fd=endpoint.fileno())
            with self.assertRaises(ConfigurationError):
                pinned.recheck()
            endpoint.setblocking(False)
            self.assertEqual(endpoint.recv(7), b"pending")
            peer.close()
            with self.assertRaises(ConfigurationError):
                pinned.recheck()
            with self.assertRaises(ConfigurationError):
                self.pin(monitor_fd=endpoint.fileno())

    def test_closed_and_invalid_descriptors_and_wrong_socket_types(self):
        closed = os.dup(self.fds["code_fd"])
        os.close(closed)
        for role in ("code_fd", "monitor_fd"):
            for fd in (closed, -1, True, None):
                with self.subTest(role=role, fd=fd), self.assertRaises(ConfigurationError):
                    self.pin(**{role: fd})
        datagram = self.socket_fd(socket.SOCK_DGRAM)
        disconnected = self.enterContext(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        regular = self.open_fd(self.plan, os.O_RDONLY)
        for role in ("monitor_fd", "tpm_fd"):
            for fd in (datagram, disconnected.fileno(), regular):
                with self.subTest(role=role, fd=fd), self.assertRaises(ConfigurationError):
                    self.pin(**{role: fd})
