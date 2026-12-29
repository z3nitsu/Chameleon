# SPDX-License-Identifier: GPL-3.0-or-later
"""Local input and failure boundaries for release checks, independent of OpenSSH."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools import verify_release as release


class ReleaseInputTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="private-input-"))).resolve()
        self.directory = root / "download"
        self.directory.mkdir(mode=0o700)
        self.tool = root / ("ssh-keygen.exe" if os.name == "nt" else "ssh-keygen")
        self.tool.touch()
        self.key = root / "key.pub"
        self.key.write_bytes(b"ssh-ed25519 " + b"A" * 68 + b" test comment\r\n")
        self.assets = [
            self.directory / "chameleon-1.0.0-core.zip", self.directory / "chameleon-1.0.0.tar.gz",
            self.directory / "chameleon_research-1.0.0-py3-none-any.whl",
        ]
        rows = []
        for path in self.assets:
            raw = path.name.encode("ascii")
            path.write_bytes(raw)
            rows.append(sha256(raw).hexdigest().encode("ascii") + b"  " + raw + b"\n")
        self.rows = rows
        self.checksums = self.directory / "SHA256SUMS"
        self.checksums.write_bytes(b"".join(rows))
        self.signature = self.directory / "SHA256SUMS.sig"
        self.signature.write_bytes(b"-----BEGIN SSH SIGNATURE-----\nAA==\n-----END SSH SIGNATURE-----\n")
        for path in (self.key, self.signature, self.checksums, *self.assets):
            path.chmod(0o600)
        self.run = self.enterContext(patch.object(release.subprocess, "run"))
        self.run.return_value = subprocess.CompletedProcess([], 0)

    def verify(self, **changes):
        arguments = dict(
            version="1.0.0", signer_key=self.key, signer_key_sha256=sha256(self.key.read_bytes()).hexdigest(),
            ssh_keygen=self.tool,
        )
        return release.verify_release(self.directory, **(arguments | changes))

    def test_exact_snapshot_supplied_with_one_namespace_and_no_key_comment(self):
        def check(command, **options):
            self.assertEqual(command[:7], [str(self.tool), "-Y", "verify", "-I", "chameleon-release",
                                          "-n", "chameleon-release-v1"])
            policy = Path(command[command.index("-f") + 1])
            detached = Path(command[command.index("-s") + 1])
            self.assertEqual(policy.read_bytes(), b'chameleon-release namespaces="chameleon-release-v1" ssh-ed25519 '
                             + b"A" * 68 + b"\n")
            self.assertEqual(detached.read_bytes(), self.signature.read_bytes())
            self.assertEqual(detached.parent, policy.parent)
            self.assertNotEqual(detached.parent, self.directory)
            self.assertEqual(options["input"], self.checksums.read_bytes())
            self.assertGreater(options["timeout"], 0)
            self.assertFalse(options.get("shell"))
            return subprocess.CompletedProcess(command, 0)

        self.run.side_effect = check
        self.assertEqual(self.verify()["checksums_sha256"], sha256(self.checksums.read_bytes()).hexdigest())
        self.assertFalse(Path(self.run.call_args.kwargs["cwd"]).exists())

    def test_signed_inventory_still_requires_exact_version_order_and_names(self):
        first, second, third = self.rows
        for raw in (
            first + third, first * 2 + third, second + first + third, first + second + third + first,
            first + second + third.rstrip(), first + second + third.replace(b"\n", b"\r\n"),
            first + second.replace(b"  ", b"  ../") + third, first.upper() + second + third,
            first + second + third.replace(b"1.0.0", b"1.0.1"),
        ):
            with self.subTest(raw=raw), self.assertRaises(release.ReleaseVerificationError):
                self.checksums.write_bytes(raw)
                self.verify()

    def test_missing_additional_or_miscased_names_are_never_accepted(self):
        with self.assertRaises(release.ReleaseVerificationError):
            self.verify(version="1.0.1")
        extra = self.directory / "unexpected"
        extra.write_bytes(b"unexpected")
        with self.assertRaises(release.ReleaseVerificationError):
            self.verify()
        extra.unlink()
        self.signature.rename(self.directory / "temporary")
        (self.directory / "temporary").rename(self.directory / "sha256sums.sig")
        with self.assertRaises(release.ReleaseVerificationError):
            self.verify()
        (self.directory / "sha256sums.sig").unlink()
        with self.assertRaises(release.ReleaseVerificationError):
            self.verify()
        self.run.assert_not_called()

    def test_untrusted_or_ambiguous_verification_arguments_fail_before_dispatch(self):
        for version in ("v1.0.0", "1.0.0/../other", "01.0.0", "1.0.0\n"):
            with self.subTest(version=version), self.assertRaises(release.ReleaseVerificationError):
                self.verify(version=version)
        for tool in (Path(self.tool.name), self.tool.with_name("other"), self.tool.parent / "missing" / self.tool.name):
            with self.assertRaises(release.ReleaseVerificationError):
                self.verify(ssh_keygen=tool)
        for pin in ("0" * 64, "bad", "A" * 64):
            with self.assertRaises(release.ReleaseVerificationError):
                self.verify(signer_key_sha256=pin)
        for key in (self.key.read_bytes() * 2, b"ssh-ed25519 bad\n", b"*" * 4097):
            self.key.write_bytes(key)
            with self.assertRaises(release.ReleaseVerificationError):
                self.verify()
        self.run.assert_not_called()

    def test_duplicate_cli_options_never_select_a_different_trust_input(self):
        options = [["--version", "1.0.0"], ["--signer-key", str(self.key), sha256(self.key.read_bytes()).hexdigest()],
                   ["--ssh-keygen", str(self.tool)]]
        for repeated in options:
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                self.assertEqual(release.main([str(self.directory), *sum(options, []), *repeated]), 1)
                self.assertFalse(out.getvalue())
                self.assertNotIn("private-input-", err.getvalue())
        self.run.assert_not_called()

    def test_timeout_missing_tool_or_nonzero_status_never_produces_a_receipt(self):
        for error in (OSError("private-input"), subprocess.TimeoutExpired(["private-input"], 15), None):
            self.run.side_effect = error
            self.run.return_value = subprocess.CompletedProcess([], 1)
            with self.assertRaises(release.ReleaseVerificationError) as exc:
                self.verify()
            self.assertNotIn("private-input", str(exc.exception))

    def test_replacement_after_read_is_refused_even_with_identical_contents(self):
        def replace(*args, **kwargs):
            other = self.directory.parent / "replacement"
            other.write_bytes(self.checksums.read_bytes())
            other.replace(self.checksums)
            return subprocess.CompletedProcess([], 0)

        self.run.side_effect = replace
        with self.assertRaisesRegex(release.ReleaseVerificationError, "changed"):
            self.verify()

    def test_linked_inputs_are_refused(self):
        for path in [self.key, self.checksums, self.signature, *self.assets]:
            alias = self.directory.parent / "alias"
            alias.hardlink_to(path)
            with self.assertRaises(release.ReleaseVerificationError):
                self.verify()
            alias.unlink()

    def test_new_external_link_to_checksums_invalidates_the_snapshot(self):
        def link(*args, **kwargs):
            (self.directory.parent / "alias").hardlink_to(self.checksums)
            return subprocess.CompletedProcess([], 0)

        self.run.side_effect = link
        with self.assertRaisesRegex(release.ReleaseVerificationError, "changed"):
            self.verify()

    def test_oversized_metadata_and_assets_are_refused(self):
        for path, size in ((self.signature, 4097), (self.checksums, 1025), (self.assets[0], release._MAX_ASSET + 1)):
            original = path.read_bytes()
            with path.open("wb") as stream:
                stream.truncate(size)
            with self.assertRaises(release.ReleaseVerificationError):
                self.verify()
            path.write_bytes(original)
