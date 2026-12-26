# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise private receipt publication against Linux directories and real collisions."""

import errno
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import linux_file_publication as publication
from chameleon.evidence_manifest import EvidenceError


_RAW = b'{"scope":"private-test","value":42}\n'
_REFUSED = (EvidenceError, OSError)


@unittest.skipUnless(sys.platform == "linux", "requires Linux no-follow opens and atomic no-replace rename")
class PrivateReceiptOutputTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.private = self.root / "receipts"
        self.private.mkdir(mode=0o700)
        self.target = self.private / "observation.json"

    def test_refuses_directory_substitution_before_publication(self):
        leased = self.private.stat()
        self.private.rename(self.root / "original")
        self.private.mkdir(mode=0o700)
        with self.assertRaises(EvidenceError):
            with publication.private_receipt_output(self.target, expected_parent=leased) as publish:
                publish(_RAW)
        self.assertEqual(list(self.private.iterdir()), [])

    def test_publishes_original_bytes_once_with_private_permissions(self):
        with publication.private_receipt_output(self.target) as publish:
            self.assertFalse(self.target.exists())
            publish(_RAW)
            with self.assertRaises(_REFUSED):
                publish(b"another receipt")
        self.assertEqual(list(self.private.iterdir()), [self.target])
        info = self.target.lstat()
        self.assertTrue(stat.S_ISREG(info.st_mode))
        self.assertEqual((stat.S_IMODE(info.st_mode), info.st_uid, info.st_nlink), (0o600, os.geteuid(), 1))
        self.assertEqual(self.target.read_bytes(), _RAW)

    def test_failed_observation_leaves_no_receipt(self):
        with self.assertRaisesRegex(RuntimeError, "capture aborted"):
            with publication.private_receipt_output(self.target) as publish:
                raise RuntimeError("capture aborted")
        with self.assertRaises(_REFUSED):
            publish(_RAW)
        self.assertEqual(list(self.private.iterdir()), [])

    def test_invalid_destination_fails_before_observation(self):
        for path in (
            Path("relative.json"), self.private / ".." / "other.json",
            self.private / "missing" / "out.json", self.private,
        ):
            with self.subTest(path=path), self.assertRaises(_REFUSED), publication.private_receipt_output(path):
                self.fail("Invalid output reached the observation")
        self.assertEqual(list(self.root.iterdir()), [self.private])
        self.assertEqual(list(self.private.iterdir()), [])

    def test_requires_exact_private_directory_mode(self):
        for mode in (0o750, 0o500, 0o1700):
            self.private.chmod(mode)
            with self.subTest(mode=oct(mode)), self.assertRaises(_REFUSED), publication.private_receipt_output(self.target):
                self.fail("Unprotected output reached the observation")
        self.private.chmod(0o700)
        self.assertFalse(self.target.exists())

    def test_output_cannot_populate_the_share_or_a_descendant(self):
        nested = self.private / "nested"
        nested.mkdir(mode=0o700)
        for path in (self.target, nested / "out.json"):
            with self.subTest(path=path), self.assertRaises(_REFUSED), publication.private_receipt_output(
                path, excluded_directory=str(self.private),
            ):
                self.fail("Receipt output inside the excluded directory was accepted")
            self.assertFalse(path.exists())
        sibling = self.root / "receipts-other"
        sibling.mkdir(mode=0o700)
        target = sibling / self.target.name
        with publication.private_receipt_output(target, excluded_directory=str(self.private)) as publish:
            publish(_RAW)
        self.assertEqual(target.read_bytes(), _RAW)

    def test_existing_file_and_symlinks_are_refused_before_observation(self):
        alias = self.root / "alias"
        alias.symlink_to(self.private, target_is_directory=True)
        link = self.private / "link"
        link.symlink_to(self.target)
        with self.assertRaises(_REFUSED), publication.private_receipt_output(link):
            self.fail("A dangling symlink was accepted")
        self.target.write_bytes(b"earlier")
        for path in (self.target, link, alias / "new.json"):
            with self.subTest(path=path), self.assertRaises(_REFUSED), publication.private_receipt_output(path):
                self.fail("Existing or symlinked output reached the observation")
        self.assertEqual(self.target.read_bytes(), b"earlier")
        self.assertTrue(link.is_symlink())
        self.assertFalse((self.private / "new.json").exists())

    def test_directory_replacement_blocks_writes_to_both_directories(self):
        original = self.root / "original"
        with self.assertRaises(_REFUSED), publication.private_receipt_output(self.target) as publish:
            self.private.rename(original)
            self.private.mkdir(mode=0o700)
            publish(_RAW)
        self.assertFalse((original / self.target.name).exists())
        self.assertFalse(self.target.exists())

    def test_late_collision_preserves_the_existing_receipt(self):
        with self.assertRaises(_REFUSED), publication.private_receipt_output(self.target) as publish:
            self.target.write_bytes(b"earlier")
            publish(_RAW)
        self.assertEqual(self.target.read_bytes(), b"earlier")

    def test_collision_at_atomic_rename_preserves_the_other_writer(self):
        install = publication.rename_noreplace

        def collide(directory_fd, source, destination):
            self.assertEqual(destination, self.target.name)
            self.assertEqual((self.private / source).read_bytes(), _RAW)
            with self.target.open("xb") as earlier:
                earlier.write(b"earlier")
            install(directory_fd, source, destination)

        with patch.object(publication, "rename_noreplace", side_effect=collide) as rename:
            with self.assertRaises(_REFUSED), publication.private_receipt_output(self.target) as publish:
                publish(_RAW)
        rename.assert_called_once()
        self.assertEqual(self.target.read_bytes(), b"earlier")

    def test_failed_file_sync_cannot_install_a_partial_receipt(self):
        with publication.private_receipt_output(self.target) as publish:
            with patch("os.fsync", side_effect=OSError(errno.ENOSPC, "full volume")) as sync:
                with self.assertRaises(_REFUSED):
                    publish(_RAW)
            sync.assert_called()
            with self.assertRaises(_REFUSED):
                publish(_RAW)
        self.assertFalse(self.target.exists())

    def test_parent_guard_stops_before_first_write_and_short_write_retry(self):
        write = os.write

        def short_write(fd, raw):
            return write(fd, raw[:3])

        for limit in (0, 3):
            with self.subTest(limit=limit):
                directory = self.private / str(limit)
                directory.mkdir(mode=0o700)

                def check_parent(fd):
                    self.assertTrue(os.path.samestat(os.fstat(fd), directory.stat()))
                    if any(p.stat().st_size >= limit for p in directory.iterdir()):
                        raise OSError(errno.ENODEV, "lost volume")

                with publication.private_receipt_output(directory / "out", check_parent=check_parent) as publish:
                    with patch("os.write", short_write), self.assertRaisesRegex(OSError, "lost volume"):
                        publish(_RAW)
                    with self.assertRaises(EvidenceError):
                        publish(_RAW)
                staged, = directory.iterdir()
                self.assertTrue(staged.name.endswith(".pending"))
                self.assertEqual(staged.read_bytes(), _RAW[:limit])

    def test_identical_bytes_on_a_different_inode_cannot_confirm_publication(self):
        install = publication.rename_noreplace
        original = self.private / "moved"

        def replace_after_rename(directory_fd, source, destination):
            install(directory_fd, source, destination)
            self.target.rename(original)
            self.target.write_bytes(_RAW)
            self.target.chmod(0o600)

        with patch.object(publication, "rename_noreplace", side_effect=replace_after_rename):
            with self.assertRaises(_REFUSED), publication.private_receipt_output(self.target) as publish:
                publish(_RAW)
        self.assertFalse(original.samefile(self.target))
        self.assertEqual(original.read_bytes(), self.target.read_bytes())
