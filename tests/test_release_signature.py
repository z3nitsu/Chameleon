# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise offline verification with disposable OpenSSH keys and inert assets."""

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


ROOT = Path(__file__).resolve().parents[1]
KEYGEN = (
    Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh-keygen.exe"
    if os.name == "nt" else Path("/usr/bin/ssh-keygen")
)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@unittest.skipUnless(KEYGEN.is_file() or os.environ.get("CHAMELEON_REQUIRE_OPENSSH") == "1",
                     "system ssh-keygen unavailable")
class ReleaseSignatureTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.env = dict(os.environ, SSH_AUTH_SOCK="none", SSH_ASKPASS_REQUIRE="never")
        self.directory = self.root / "private-release"
        self.directory.mkdir(mode=0o700)
        self.assets = [
            self.directory / "chameleon-0.8.0rc1-core.zip",
            self.directory / "chameleon-0.8.0rc1.tar.gz",
            self.directory / "chameleon_research-0.8.0rc1-py3-none-any.whl",
        ]
        for asset in self.assets:
            asset.write_bytes(b"fixture " + asset.name.encode("ascii"))
            asset.chmod(0o600)
        self.checksums = self.directory / "SHA256SUMS"
        self.signature = self.directory / "SHA256SUMS.sig"
        self.write_checksums()
        self.key = self.generate_key("private-signer")

    def write_checksums(self):
        lines = (f"{digest(asset)}  {asset.name}\n" for asset in self.assets)
        self.checksums.write_bytes("".join(lines).encode("ascii"))
        self.checksums.chmod(0o600)

    def keygen(self, *args):
        subprocess.run(
            [KEYGEN, "-q", *args], cwd=self.root, env=self.env, check=True,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
        )

    def generate_key(self, name):
        self.keygen("-t", "ed25519", "-N", "", "-C", "test", "-f", name)
        public = self.root / (name + ".pub")
        public.chmod(0o600)
        return public

    def sign(self, namespace="chameleon-release-v1"):
        self.keygen(
            "-Y", "sign", "-n", namespace, "-f", self.key.with_suffix(""), self.checksums,
        )
        self.signature.chmod(0o600)

    def verify(self):
        return subprocess.run(
            [sys.executable, "-B", "-m", "tools.verify_release", self.directory,
             "--version", "0.8.0rc1", "--signer-key", self.key, digest(self.key),
             "--ssh-keygen", KEYGEN],
            cwd=ROOT, env=self.env, stdin=subprocess.DEVNULL, capture_output=True,
            timeout=30,
        )

    def assert_rejected(self):
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, b"")
        self.assertTrue(result.stderr.strip())
        for private in (
            self.root.name, "private-", str(KEYGEN.parent), str(ROOT),
            sys.executable, "Traceback", "No module named",
        ):
            self.assertNotIn(os.fsencode(private), result.stderr)

    def test_signed_release_receipt(self):
        self.sign()
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads(result.stdout)
        self.assertIs(receipt["ok"], True)
        self.assertEqual(receipt["scope"], "signed-release-assets")
        self.assertEqual(receipt["version"], "0.8.0rc1")
        self.assertEqual(receipt["checksums_sha256"], digest(self.checksums))
        self.assertEqual(receipt["signature_sha256"], digest(self.signature))
        self.assertEqual(receipt["signer_key_sha256"], digest(self.key))
        self.assertEqual(receipt["assets"], {p.name: digest(p) for p in self.assets})

    def test_replaced_asset_and_matching_checksums(self):
        self.sign()
        self.assets[0].write_bytes(b"replacement")
        self.write_checksums()
        self.assert_rejected()

    def test_different_independently_pinned_signer(self):
        self.sign()
        self.key = self.generate_key("private-other")
        self.assert_rejected()

    def test_wrong_namespace(self):
        self.sign("other-test-namespace")
        self.assert_rejected()

    def test_changed_asset_with_original_signed_checksums(self):
        self.sign()
        self.assets[1].write_bytes(b"replacement")
        self.assert_rejected()

    def test_corrupted_signature(self):
        self.sign()
        data = bytearray(self.signature.read_bytes())
        index = data.index(b"-----END") - 10
        data[index] = ord("A") if data[index] != ord("A") else ord("B")
        self.signature.write_bytes(data)
        self.assert_rejected()
