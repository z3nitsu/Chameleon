# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind the signed release inventory to the bytes selected for installation."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZIP_DEFLATED

from tools import install_release, verify_package_install, verify_release
from test_verify_package_install import _CORE_ZIP, _VERSION, _WHEEL, _core_zip, _members, _wheel


class InstallReleaseTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory(prefix="private-install-"))).resolve()
        self.directory = root / "private-download"
        self.directory.mkdir(mode=0o700)
        self.venv = root / "private-venv"
        self.inner = _wheel(_members())
        assets = {
            _CORE_ZIP: _core_zip(self.inner), f"chameleon-{_VERSION}.tar.gz": b"source",
            _WHEEL: _wheel(_members(workspace=True)),
        }
        sums = "".join(f"{sha256(data).hexdigest()}  {name}\n" for name, data in assets.items())
        for name, data in (assets | {"SHA256SUMS": sums.encode(), "SHA256SUMS.sig": b"signature"}).items():
            path = self.directory / name
            path.write_bytes(data)
            path.chmod(0o600)
        key = root / "private-signer.pub"
        key.write_bytes(b"test key")
        key.chmod(0o600)
        self.trust = dict(version=_VERSION, signer_key=key, signer_key_sha256=sha256(key.read_bytes()).hexdigest(),
                          ssh_keygen=root / "private-tool")
        self.signature = self.enterContext(patch.object(verify_release, "_verify_signature"))

    def invoke(self, variant="core", *, destination=None, repeat=None, success=False, commit=None):
        options = [
            ["--version", _VERSION], ["--signer-key", str(self.trust["signer_key"]), self.trust["signer_key_sha256"]],
            ["--ssh-keygen", str(self.trust["ssh_keygen"])], ["--variant", variant],
            ["--install-venv", str(destination or self.venv)],
        ]
        if commit is not None:
            options.append(["--source-commit", commit])
        if repeat is not None:
            options.append(options[repeat])
        if destination is False:
            options.pop()
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            try:
                code = install_release.main([str(self.directory), *sum(options, [])])
            except SystemExit as exc:
                code = exc.code
        self.assertNotIn("private-", out.getvalue() + err.getvalue())
        if success:
            self.assertEqual(code, 0, err.getvalue())
            self.assertEqual(err.getvalue(), "")
            return json.loads(out.getvalue())
        self.assertNotEqual(code, 0)
        self.assertEqual(out.getvalue(), "")
        self.assertTrue(err.getvalue())
        self.assertFalse(self.venv.exists())

    def test_each_variant_uses_only_its_signed_asset_digest(self):
        signed = verify_release.verify_release(self.directory, **self.trust)
        for variant, name in (("core", _CORE_ZIP), ("workspace", _WHEEL)):
            pin = signed["assets"][name]
            workspace = variant == "workspace"
            installed = dict(ok=True, scope="verified-local-wheel-install", variant=variant, version=_VERSION,
                             wheel_sha256=pin if workspace else sha256(self.inner).hexdigest(),
                             wheel_sha256_pinned=workspace, venv_retained=True, runtime_verified=True)
            if not workspace:
                installed["core_zip_sha256"] = pin
            with self.subTest(variant=variant), patch.object(install_release, "verify_package_install",
                                                           return_value=installed) as install:
                receipt = self.invoke(variant, success=True)
                self.assertEqual(receipt, dict(ok=True, scope="signed-release-install", release=signed,
                                               asset=name, installation=installed))
                install.assert_called_once()
                self.assertEqual(install.call_args.args, (self.directory / name,))
                options = install.call_args.kwargs
                self.assertEqual(options["install_venv"], self.venv)
                self.assertIs(options.get("workspace", False), workspace)
                self.assertEqual(options.get("wheel_sha256"), pin if workspace else None)
                self.assertEqual(options.get("core_zip_sha256"), None if workspace else pin)
                self.assertIsNone(options.get("source_archive"))

    def test_source_pin_always_comes_from_the_authenticated_inventory(self):
        source = self.directory / f"chameleon-{_VERSION}.tar.gz"
        commit = "ab" * 20
        with patch.object(install_release, "verify_package_install", return_value={}) as install:
            self.invoke(commit=commit, repeat=5)
            install.assert_not_called()
            for variant in ("core", "workspace"):
                with self.subTest(variant=variant):
                    result = self.invoke(variant, commit=commit, success=True)
                    pin = result["release"]["assets"][source.name]
                    self.assertEqual(install.call_args.kwargs["source_archive"], (source, commit, pin))
                    self.assertEqual(pin, sha256(source.read_bytes()).hexdigest())

    def test_replaced_source_after_signature_check_stops_before_installation(self):
        source = self.directory / f"chameleon-{_VERSION}.tar.gz"

        def replace_after_verification(*args, **kwargs):
            signed = verify_release.verify_release(*args, **kwargs)
            source.write_bytes(b"replacement")
            return signed

        with (patch.object(install_release, "verify_release", side_effect=replace_after_verification),
              patch.object(verify_package_install, "_reserve_venv") as reserve,
              patch.object(verify_package_install, "_checkout_modules") as checkout):
            self.invoke(commit="ab" * 20)
            reserve.assert_not_called()
            checkout.assert_not_called()

    def test_duplicate_options_missing_destination_and_nested_destination_refused(self):
        with patch.object(install_release, "verify_package_install") as install:
            for index in range(5):
                with self.subTest(index=index):
                    self.invoke(repeat=index)
            self.invoke(destination=False)
            self.invoke(destination=self.directory / "private-child")
            install.assert_not_called()

    def test_bad_signature_or_missing_unselected_asset_stops_installation(self):
        with patch.object(install_release, "verify_package_install") as install:
            self.signature.side_effect = verify_release.ReleaseVerificationError("Unverified release")
            self.invoke()
            self.signature.assert_called_once()
            self.signature.side_effect = None
            (self.directory / _WHEEL).unlink()
            self.invoke()
            install.assert_not_called()

    def test_repacked_asset_after_signature_check_fails_before_checkout_or_installation(self):
        for variant, name, replacement in (
            ("core", _CORE_ZIP, _core_zip(self.inner, compression=ZIP_DEFLATED)),
            ("workspace", _WHEEL, _wheel(dict(reversed(_members(workspace=True).items())))),
        ):
            path = self.directory / name
            original = path.read_bytes()

            def replace_after_verification(*args, **kwargs):
                signed = verify_release.verify_release(*args, **kwargs)
                path.write_bytes(replacement)
                return signed

            with (self.subTest(variant=variant),
                  patch.object(install_release, "verify_release", side_effect=replace_after_verification),
                  patch.object(verify_package_install, "_checkout_modules") as checkout):
                self.invoke(variant)
                self.assertEqual(path.read_bytes(), replacement)
                checkout.assert_not_called()
            path.write_bytes(original)
