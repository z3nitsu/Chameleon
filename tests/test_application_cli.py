# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise offline intake with inert ELF bytes and a private local store."""

import hashlib
import json
import stat
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory

from chameleon.__main__ import main
from test_blackout_probe_build import synthetic_elf


class _ApplicationCommand(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = self.root / "private-application"
        self.data = synthetic_elf()
        self.source.write_bytes(self.data)
        self.pin = hashlib.sha256(self.data).hexdigest()
        self.store = self.root / "private-store"
        self.store.mkdir(mode=0o700)
        self.entry = self.store / f"{self.pin}.cham"
        self.options = ("--store", self.store, "--sha256", self.pin)

    def invoke(self, *args):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(["application", *map(str, args)])
            except SystemExit as exc:
                code = exc.code
        for private in (self.root.name, "private-", "synthetic ELF test bytes", "Traceback"):
            self.assertNotIn(private, out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def assertAccepted(self, *args):
        code, out, err = self.invoke(*args)
        self.assertEqual(code, 0, out + err)
        result = json.loads(out)
        self.assertIs(result["ok"], True)
        self.assertIs(result["execution_allowed"], False)
        self.assertEqual(result["application_sha256"], self.pin)
        self.assertEqual(result["size_bytes"], len(self.data))

    def assertRefused(self, *args):
        code, out, err = self.invoke(*args)
        self.assertNotIn(self.pin, out + err)
        self.assertIsInstance(code, int)
        self.assertNotEqual(code, 0, out + err)
        self.assertTrue((out + err).strip())


class ApplicationCliTests(_ApplicationCommand):
    def test_inspect_identifies_input_without_importing(self):
        self.assertAccepted("inspect", self.source)
        self.assertEqual(self.source.read_bytes(), self.data)
        self.assertEqual(list(self.store.iterdir()), [])

    def test_inspect_refuses_absent_invalid_or_oversized_input(self):
        self.assertRefused("inspect", self.root / "private-missing")
        self.source.write_bytes(b"private-invalid")
        self.assertRefused("inspect", self.source)
        self.source.write_bytes(self.data)
        with self.source.open("r+b") as stream:
            stream.truncate(16 * 1024 * 1024 + 1)
        self.assertRefused("inspect", self.source)

    def test_required_arguments(self):
        for args in (
            ("inspect",), ("import", *self.options), ("import", self.source, "--store", self.store),
            ("import", self.source, "--sha256", self.pin), ("verify", "--store", self.store),
            ("verify", "--sha256", self.pin),
            ("import", self.source, *self.options, "--sha256", self.pin),
            ("import", self.source, *self.options, "--store", self.store),
            ("inspect", self.source, "private-extra"),
        ):
            with self.subTest(args=args):
                self.assertRefused(*args)
        self.assertEqual(list(self.store.iterdir()), [])

    @unittest.skipIf(sys.platform == "linux", "Store operations are supported on Linux")
    def test_unsupported_platform_refuses_storage(self):
        self.assertRefused("import", self.source, *self.options)
        self.assertRefused("verify", *self.options)
        self.assertEqual(list(self.store.iterdir()), [])


@unittest.skipUnless(sys.platform == "linux", "Linux file permissions and store")
class ApplicationStoreCliTests(_ApplicationCommand):
    def test_unsafe_sources_leave_no_entry(self):
        link = self.root / "private-source-link"
        link.symlink_to(self.source)
        self.assertRefused("import", link, *self.options)
        self.source.chmod(0o666)
        self.assertRefused("import", self.source, *self.options)
        self.source.chmod(0o600)
        (self.root / "private-hardlink").hardlink_to(self.source)
        self.assertRefused("import", self.source, *self.options)
        self.assertEqual(list(self.store.iterdir()), [])

    def test_verify_rechecks_store_mode(self):
        self.assertAccepted("import", self.source, *self.options)
        self.store.chmod(0o750)
        self.assertRefused("verify", *self.options)

    def test_round_trip_without_original_file(self):
        self.assertAccepted("import", self.source, *self.options)
        self.assertEqual(list(self.store.iterdir()), [self.entry])
        self.assertEqual(stat.S_IMODE(self.entry.stat().st_mode), 0o600)
        self.assertGreater(self.entry.stat().st_size, len(self.data))
        self.source.unlink()
        self.assertAccepted("verify", *self.options)

    def test_wrong_or_malformed_pin_leaves_no_entry(self):
        for pin in ("0" * 64, "../private-escape", self.pin[:-1]):
            with self.subTest(pin=pin):
                self.assertRefused("import", self.source, "--store", self.store, "--sha256", pin)
                self.assertEqual(list(self.store.iterdir()), [])

    def test_verify_refuses_modified_frame_or_payload_and_import_preserves_it(self):
        self.assertAccepted("import", self.source, *self.options)
        frame = self.entry.read_bytes()
        for offset in (0, -1):
            with self.subTest(offset=offset):
                changed = bytearray(frame)
                changed[offset] ^= 1
                self.entry.write_bytes(changed)
                self.assertRefused("verify", *self.options)
                self.assertRefused("import", self.source, *self.options)
                self.assertEqual(self.entry.read_bytes(), changed)
                self.assertEqual(list(self.store.iterdir()), [self.entry])

    def test_missing_or_unprotected_store_is_not_repaired(self):
        self.store.rmdir()
        self.assertRefused("import", self.source, *self.options)
        self.assertFalse(self.store.exists())
        self.store.mkdir()
        self.store.chmod(0o750)
        self.assertRefused("import", self.source, *self.options)
        self.assertEqual(stat.S_IMODE(self.store.stat().st_mode), 0o750)
        self.store.chmod(0o700)
        self.root.chmod(0o770)
        self.assertRefused("import", self.source, *self.options)
        self.assertEqual(list(self.store.iterdir()), [])

    def test_verification_rechecks_permissions_and_links(self):
        self.assertAccepted("import", self.source, *self.options)
        for mode in (0o640, 0o700):
            with self.subTest(mode=mode):
                self.entry.chmod(mode)
                self.assertRefused("verify", *self.options)
        self.entry.chmod(0o600)
        other = self.root / "private-other"
        other.hardlink_to(self.entry)
        self.assertRefused("verify", *self.options)
        self.entry.unlink()
        self.entry.symlink_to(other)
        self.assertRefused("verify", *self.options)
        self.assertRefused("import", self.source, *self.options)
        self.assertTrue(self.entry.is_symlink())

    def test_store_symlink_cannot_redirect_import_or_verification(self):
        alias = self.root / "private-alias"
        alias.symlink_to(self.store, target_is_directory=True)
        options = ("--store", alias, "--sha256", self.pin)
        self.assertRefused("import", self.source, *options)
        self.assertEqual(list(self.store.iterdir()), [])
        self.assertAccepted("import", self.source, *self.options)
        self.assertRefused("verify", *options)
