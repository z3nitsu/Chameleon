# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise signed inventories and opt-in offline installation with disposable OpenSSH keys."""

import hashlib
import json
import os
import subprocess
import sys
import tomllib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
KEYGEN = (
    Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh-keygen.exe"
    if os.name == "nt" else Path("/usr/bin/ssh-keygen")
)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class _TemporaryRelease(unittest.TestCase):
    def prepare(self, version):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.env = dict(os.environ, SSH_AUTH_SOCK="none", SSH_ASKPASS_REQUIRE="never")
        self.directory = self.root / "private-release"
        self.directory.mkdir(mode=0o700)
        self.assets = [
            self.directory / f"chameleon-{version}-core.zip",
            self.directory / f"chameleon-{version}.tar.gz",
            self.directory / f"chameleon_research-{version}-py3-none-any.whl",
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


@unittest.skipUnless(KEYGEN.is_file() or os.environ.get("CHAMELEON_REQUIRE_OPENSSH") == "1",
                     "system ssh-keygen unavailable")
class ReleaseSignatureTests(_TemporaryRelease):
    def setUp(self):
        self.prepare("0.8.0rc1")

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


@unittest.skipUnless(os.environ.get("CHAMELEON_SIGNED_INSTALL"), "Requires an explicit offline installation trial")
class SignedReleaseInstallTests(_TemporaryRelease):
    def test_signed_asset_installs_the_exact_selected_wheel_and_checks_its_launcher(self):
        from tools.build_package import build_package

        variant = os.environ["CHAMELEON_SIGNED_INSTALL"]
        self.assertIn(variant, ("core", "workspace"))
        version = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
        self.prepare(version)
        self.assertFalse(self.root.is_relative_to(ROOT))
        self.env["PIP_NO_INDEX"] = "1"
        wheel = build_package(self.root, workspace=variant == "workspace")
        # The unselected wheel variant stays inert.
        if variant == "core":
            asset = self.assets[0]
            with ZipFile(asset, "w") as archive:
                archive.write(wheel, wheel.name)
        else:
            asset = self.assets[2]
            asset.write_bytes(wheel.read_bytes())
        commit = os.environ.get("CHAMELEON_SIGNED_SOURCE_COMMIT")
        if commit is not None:
            self.assertRegex(commit, r"\A[0-9a-f]{40}\Z")
            subprocess.run(
                ["git", "--no-replace-objects", "-c", "tar.umask=0002", "archive", "--format=tar.gz",
                 f"--prefix=chameleon-{version}/", f"--output={self.assets[1]}", commit],
                cwd=ROOT, env=self.env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60, check=True,
            )
            self.assets[1].chmod(0o600)
        self.write_checksums()
        self.sign()
        before = {p.name: digest(p) for p in self.directory.iterdir()}
        venv = self.root / "private-venv"
        args = [sys.executable, "-B", "-m", "tools.install_release", self.directory,
                "--version", version, "--signer-key", self.key, digest(self.key), "--ssh-keygen", KEYGEN,
                "--variant", variant, "--install-venv", venv]
        if commit is not None:
            args.extend(["--source-commit", commit])
        completed = subprocess.run(args, cwd=ROOT, env=self.env, stdin=subprocess.DEVNULL,
                                   capture_output=True, timeout=240)
        self.assertEqual(completed.returncode, 0, completed.stderr[-512:])
        self.assertNotIn(b"private-", completed.stdout)
        result = json.loads(completed.stdout)
        self.assertEqual(result["scope"], "signed-release-install")
        self.assertEqual(result["asset"], asset.name)
        self.assertEqual(result["release"]["signer_key_sha256"], digest(self.key))
        self.assertEqual(result["release"]["checksums_sha256"], digest(self.checksums))
        self.assertEqual(result["release"]["assets"][asset.name], digest(asset))
        installed = result["installation"]
        self.assertIs(installed["runtime_verified"], True)
        self.assertIs(installed["venv_retained"], True)
        self.assertEqual(installed["variant"], variant)
        self.assertEqual(installed["wheel_sha256"], digest(wheel))
        if commit is not None:
            self.assertEqual(installed["source"]["scope"], "verified-release-source")
            self.assertEqual(installed["source"]["commit"], commit)
            self.assertEqual(installed["source"]["source_sha256"], result["release"]["assets"][self.assets[1].name])
        else:
            self.assertNotIn("source", installed)
        if variant == "core":
            self.assertEqual(installed["core_zip_sha256"], digest(asset))
        self.assertEqual(before, {p.name: digest(p) for p in self.directory.iterdir()})
        launcher = venv / ("Scripts/chameleon.exe" if os.name == "nt" else "bin/chameleon")
        checked = subprocess.run([launcher, "check-install", "--venv", venv, "--wheel-sha256", digest(wheel)],
                                 cwd=self.root, env=self.env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        self.assertEqual(checked.returncode, 0, checked.stderr[-512:])
        self.assertEqual(json.loads(checked.stdout)["wheel_sha256"], digest(wheel))
