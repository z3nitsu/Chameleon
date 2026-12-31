# SPDX-License-Identifier: GPL-3.0-or-later

from base64 import urlsafe_b64encode
from contextlib import redirect_stderr, redirect_stdout
import csv
from hashlib import sha256
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory
import tomllib
import unittest
from unittest.mock import patch
from zipfile import ZIP_BZIP2, ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo

from chameleon.__main__ import main as cli_main
from chameleon.worlds import load_world
from tools import verify_package_install as verify


_VERSION = tomllib.loads((verify._ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
_DIST = f"chameleon_research-{_VERSION}.dist-info"
_WHEEL = f"chameleon_research-{_VERSION}-py3-none-any.whl"
_CORE_ZIP = f"chameleon-{_VERSION}-core.zip"
_RECORD = f"{_DIST}/RECORD"
_LICENSE = (verify._ROOT / "LICENSE").read_bytes()
_NOTICE = (verify._ROOT / "web/licenses/react-MIT.txt").read_bytes()


def _members(*, workspace=False):
    result = {
        "chameleon/__init__.py": b"",
        "chameleon/__main__.py": b"# synthetic fixture\n",
        f"{_DIST}/METADATA": (
            f"Metadata-Version: 2.4\nName: chameleon-research\nVersion: {_VERSION}\nRequires-Python: >=3.12\n"
            "License-Expression: GPL-3.0-or-later\nLicense-File: LICENSE\n\n"
        ).encode("ascii"),
        f"{_DIST}/WHEEL": b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n\n",
        f"{_DIST}/entry_points.txt": b"[console_scripts]\nchameleon = chameleon.__main__:main\n",
        f"{_DIST}/licenses/LICENSE": _LICENSE,
    }
    if workspace:
        result.update({
            "chameleon/_workspace/workspace.html": b"<!doctype html>",
            "chameleon/_workspace/workspace.css": b"body {}",
            "chameleon/_workspace/workspace.js": b"void 0;\n/*\n" + _NOTICE + b"*/\n",
        })
    return result


def _record(members):
    rows = StringIO(newline="")
    writer = csv.writer(rows)
    for name, raw in members.items():
        digest = urlsafe_b64encode(sha256(raw).digest()).rstrip(b"=").decode("ascii")
        writer.writerow((name, f"sha256={digest}", len(raw)))
    writer.writerow((_RECORD, "", ""))
    return rows.getvalue().encode("utf-8")


_MODULES = {name: sha256(content).digest() for name, content in _members().items() if name.startswith("chameleon/")}


def _payload_sha256(*, workspace=False):
    members = _members(workspace=workspace)
    names = [*_MODULES, f"{_DIST}/entry_points.txt", f"{_DIST}/licenses/LICENSE"]
    if workspace:
        names.extend("chameleon/_workspace/" + file for file in ("workspace.css", "workspace.html", "workspace.js"))
    files = {name: sha256(members[name]).hexdigest() for name in names}
    manifest = {"schema_version": 1, "kind": "chameleon-wheel-payload", "files": files}
    return sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _wheel(members, *, record=None, linked=None):
    raw = BytesIO()
    with ZipFile(raw, "w") as archive:
        for name, data in members.items():
            if name == linked:
                info = ZipInfo(name)
                info.create_system = 3
                info.external_attr = (stat.S_IFLNK | 0o777) << 16
                archive.writestr(info, data)
            else:
                archive.writestr(name, data)
        archive.writestr(_RECORD, _record(members) if record is None else record)
    return raw.getvalue()


def _core_zip(wheel, *, names=(_WHEEL,), compression=ZIP_STORED):
    raw = BytesIO()
    with ZipFile(raw, "w", compression=compression) as archive:
        for name in names:
            archive.writestr(name, wheel)
    return raw.getvalue()


class VerifyPackageInstallTests(unittest.TestCase):
    def installed_package(self, root, *, workspace=False):
        package = verify._package_root(root)
        assets = {} if workspace else None
        for name, data in _members(workspace=workspace).items():
            if not name.startswith("chameleon/"):
                continue
            path = package.parent / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(data)
            if name.startswith("chameleon/_workspace/"):
                assets[name] = sha256(data).digest()
        return package, assets

    def test_installed_files_detect_changes_missing_files_and_unreviewed_imports(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        package, assets = self.installed_package(root, workspace=True)
        self.assertTrue(package.is_relative_to(root))
        verify._check_installed_files(package, _MODULES, assets)
        for name in (*_MODULES, *assets):
            with self.subTest(name=name):
                path = package.parent / name
                data = path.read_bytes()
                path.write_bytes(data + b"changed")
                with self.assertRaisesRegex(verify.PackageVerificationError, "installed package bytes"):
                    verify._check_installed_files(package, _MODULES, assets)
                path.unlink()
                with self.assertRaisesRegex(verify.PackageVerificationError, "inventory"):
                    verify._check_installed_files(package, _MODULES, assets)
                path.write_bytes(data)
        for name in ("extra.py", "__main__.pyc", "_workspace/extra.html"):
            with self.subTest(name=name):
                path = package / name
                path.touch()
                with self.assertRaisesRegex(verify.PackageVerificationError, "inventory"):
                    verify._check_installed_files(package, _MODULES, assets)
                path.unlink()
        with self.assertRaisesRegex(verify.PackageVerificationError, "inventory"):
            verify._check_installed_files(package, _MODULES, None)
        with patch.object(verify.sysconfig, "get_path", return_value=str(root.parent)):
            with self.assertRaisesRegex(verify.PackageVerificationError, "outside"):
                verify._package_root(root)

    def test_installed_readback_refuses_hard_linked_module(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        package, _ = self.installed_package(root)
        verify._check_installed_files(package, _MODULES, None)
        (root / "other.py").hardlink_to(package / "__main__.py")
        with self.assertRaisesRegex(verify.PackageVerificationError, "original paths"):
            verify._check_installed_files(package, _MODULES, None)

    def check_archive(self, raw, *, workspace=False, built_assets=None):
        assets = None
        if workspace:
            members = _members(workspace=True) if built_assets is None else built_assets
            assets = {name: sha256(value).digest() for name, value in members.items() if name.startswith("chameleon/_workspace/")}
        verify._verify_archive(raw, distribution="chameleon-research", version=_VERSION,
                               workspace_assets=assets, license_bytes=_LICENSE, modules=_MODULES)

    def test_accepts_exact_core_or_workspace_asset_shape(self):
        self.check_archive(_wheel(_members()))
        assets = _members(workspace=True)
        self.check_archive(_wheel(assets), workspace=True)
        with self.assertRaisesRegex(verify.PackageVerificationError, "unexpected"):
            self.check_archive(_wheel(assets))
        with self.assertRaisesRegex(verify.PackageVerificationError, "missing"):
            self.check_archive(_wheel(_members()), workspace=True)
        assets["chameleon/_workspace/workspace.js"] = b"console.log(1)"
        with self.assertRaisesRegex(verify.PackageVerificationError, "MIT license"):
            self.check_archive(_wheel(assets), workspace=True, built_assets=assets)

    def test_notice_must_be_complete_even_when_the_wheel_matches_the_built_files(self):
        members = _members(workspace=True)
        path = "chameleon/_workspace/workspace.js"
        original = members[path]
        for script in (
            original.replace(b"Copyright (c) Meta Platforms, Inc. and affiliates.", b""),
            original.replace(b"OTHER DEALINGS", b"DEALINGS"),
            original.replace(b"/*", b"//"),
            original + b"void 0;\n",
            b"/*\n" + _NOTICE + b"*/\n",
        ):
            self.assertNotEqual(script, original)
            changed = members | {path: script}
            with self.subTest(length=len(script)), self.assertRaisesRegex(verify.PackageVerificationError, "MIT license"):
                self.check_archive(_wheel(changed), workspace=True, built_assets=changed)

    def test_rejects_resealed_workspace_assets_before_install(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        checkout = root / "checkout"
        assets = checkout / "web" / "dist"
        assets.mkdir(parents=True)
        (checkout / "pyproject.toml").write_bytes((verify._ROOT / "pyproject.toml").read_bytes())
        (checkout / "LICENSE").write_bytes(_LICENSE)
        world = checkout / verify._WORLD_PATH
        world.parent.mkdir()
        world.write_bytes((verify._ROOT / verify._WORLD_PATH).read_bytes())
        members = _members(workspace=True)
        originals = {name: value for name, value in members.items() if name.startswith("chameleon/_workspace/")}
        for name, value in originals.items():
            (assets / Path(name).name).write_bytes(value)
        wheel = root / _WHEEL
        with (
            patch.object(verify, "_ROOT", checkout), patch.object(verify, "_checkout_modules", return_value=(_MODULES, {})),
            patch.object(verify, "_run_step", side_effect=AssertionError("Mismatched assets reached installation")) as run,
        ):
            for name, value in originals.items():
                with self.subTest(asset=name):
                    wheel.write_bytes(_wheel(members | {name: value + b"\n"}))
                    with self.assertRaisesRegex(verify.PackageVerificationError, "differ from the built checkout"):
                        verify.verify_package_install(wheel, workspace=True)
            self.assertEqual(run.call_count, 0)

    def test_rejects_unsafe_members_even_with_matching_record(self):
        for name in ("../__init__.py", "chameleon/aux.py", "CHAMELEON/__main__.py",
                     "chameleon/__MAIN__.py", "chameleon/nested/module.py", "setup.py"):
            with self.subTest(name=name), self.assertRaisesRegex(verify.PackageVerificationError, "unsafe"):
                self.check_archive(_wheel(_members() | {name: b"unexpected"}))
        with self.assertRaisesRegex(verify.PackageVerificationError, "unsafe"):
            self.check_archive(_wheel(_members(), linked="chameleon/__main__.py"))
        # ZipFile normalizes slashes on Windows when writing member names.
        record = _record(_members() | {"chameleon\\file.py": b"unexpected"})
        backslash = _wheel(_members() | {"chameleon/file.py": b"unexpected"}, record=record)
        with self.assertRaisesRegex(verify.PackageVerificationError, "unsafe"):
            self.check_archive(backslash.replace(b"chameleon/file.py", b"chameleon\\file.py"))

    def test_rejects_stale_sizes_digests_and_repeated_record_names(self):
        members = _members()
        original = _record(members)
        changed = members | {"chameleon/__main__.py": b"# altered\n"}
        with self.assertRaisesRegex(verify.PackageVerificationError, "RECORD"):
            self.check_archive(_wheel(changed, record=original))
        with self.assertRaisesRegex(verify.PackageVerificationError, "differ from the tracked checkout"):
            self.check_archive(_wheel(changed))
        for record in (original.replace(b",0\r\n", b",1\r\n"), original + original.splitlines(keepends=True)[0]):
            with self.subTest(record=record), self.assertRaisesRegex(verify.PackageVerificationError, "RECORD"):
                self.check_archive(_wheel(members, record=record))

    def test_rejects_wrong_wheel_metadata_entry_point_and_gpl_bytes(self):
        members = _members()
        self.check_archive(_wheel(members | {f"{_DIST}/top_level.txt": b"chameleon\n"}))
        for name, value in (
            ("top_level.txt", b"chameleon\nother\n"),
            ("METADATA", members[f"{_DIST}/METADATA"].replace(b"\n\n", b"\nRequires-Dist: unexpected\n\n")),
            ("WHEEL", members[f"{_DIST}/WHEEL"].replace(b"py3-none-any", b"py3-none-linux_x86_64")),
            ("entry_points.txt", b"[console_scripts]\nchameleon = chameleon.other:main\n"),
            ("licenses/LICENSE", b"different license\n"),
        ):
            with self.subTest(name=name), self.assertRaises(verify.PackageVerificationError):
                self.check_archive(_wheel(members | {f"{_DIST}/{name}": value}))

    def test_core_metadata_requires_one_supported_version_and_no_conflicting_declarations(self):
        members = _members()
        path = f"{_DIST}/METADATA"
        version, body = members[path].split(b"\n", 1)
        for supported in (b"2.4", b"2.5", b"2.6"):
            with self.subTest(supported=supported):
                self.check_archive(_wheel(members | {path: b"Metadata-Version: " + supported + b"\n" + body}))
        for header in (
            b"", b"Metadata-Version: 2.3\n", b"Metadata-Version: 3.0\n",
            version + b"\nmetadata-version: 2.4\n",
            version + b"\nLicense: proprietary\n",
            version + b"\nRequires: unexpected\n",
        ):
            with self.subTest(header=header), self.assertRaisesRegex(verify.PackageVerificationError, "metadata"):
                self.check_archive(_wheel(members | {path: header + body}))

    def test_rejects_previous_version_in_resealed_wheel_metadata(self):
        members = _members()
        metadata = f"{_DIST}/METADATA"
        members[metadata] = members[metadata].replace(f"Version: {_VERSION}".encode("ascii"), b"Version: 0.0.1")
        with self.assertRaisesRegex(verify.PackageVerificationError, "metadata"):
            self.check_archive(_wheel(members))

    def test_wheel_pin_refuses_a_repacked_archive_before_install(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        path = root / _WHEEL
        members = _members()
        pin = sha256(_wheel(members)).hexdigest()
        metadata = f"{_DIST}/METADATA"
        replacement = _wheel(members | {metadata: members[metadata] + b"Changed description\n"})
        self.check_archive(replacement)
        path.write_bytes(replacement)
        with patch.object(verify, "_run_step") as run, patch.object(verify, "_checkout_modules") as checkout:
            for value in ("", pin.upper(), pin + "\n", pin[:-1], 0, b"0" * 64):
                with self.subTest(value=value), self.assertRaisesRegex(verify.PackageVerificationError, "lowercase"):
                    verify.verify_package_install(path, wheel_sha256=value)
            with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
                self.assertEqual(verify.main([str(path), "--wheel-sha256", pin]), 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("does not match the recorded SHA-256", stderr.getvalue())
            self.assertNotIn(str(root), stderr.getvalue())
            checkout.assert_not_called()
            run.assert_not_called()

    def archive_fixture(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        assets = {
            name: sha256(raw).digest() for name, raw in _members(workspace=True).items()
            if name.startswith("chameleon/_workspace/")
        }
        self.enterContext(patch.object(verify, "_checkout_modules", return_value=(_MODULES, {})))
        self.enterContext(patch.object(verify, "_checkout_workspace_assets", return_value=assets))
        for name in ("load_world", "gettempdir", "TemporaryDirectory", "_reserve_venv", "_run_step", "_run_installed_cli"):
            self.enterContext(patch.object(verify, name, side_effect=AssertionError(f"Archive verification called {name}")))
        self.enterContext(patch.object(verify.subprocess, "run", side_effect=AssertionError("Unexpected subprocess")))
        return root / _WHEEL, assets

    def source_fixture(self):
        wheel, _ = self.archive_fixture()
        source = (wheel.with_name("private-source.zip"), "ab" * 20, "cd" * 32)
        receipt = {"commit": source[1], "source_sha256": source[2]}
        files = {"LICENSE": _LICENSE + b"\n", "chameleon/__init__.py": b"", "chameleon/__main__.py": b"# source\n"}
        members = _members() | {name: files[name] for name in _MODULES}
        members[f"{_DIST}/licenses/LICENSE"] = files["LICENSE"]
        reader = self.enterContext(patch.object(verify, "read_verified_source", return_value=(receipt, files)))
        verify._checkout_modules.side_effect = AssertionError("Read checkout modules")
        return wheel, source, members, reader

    def test_source_archive_pins_core_zip_and_preserves_local_workspace_checks(self):
        wheel, source, members, reader = self.source_fixture()
        bundle = wheel.with_name(_CORE_ZIP)
        raw = _core_zip(_wheel(members))
        bundle.write_bytes(raw)
        report = verify.verify_package_install(
            bundle, archive_only=True, core_zip_sha256=sha256(raw).hexdigest(), source_archive=source,
        )
        reader.assert_called_once_with(source[0], version=_VERSION, commit=source[1], source_sha256=source[2])
        self.assertEqual(report["source"], reader.return_value[0])
        self.assertEqual(report["module_count"], len(_MODULES))
        self.assertIs(report["runtime_verified"], False)

        reader.reset_mock()
        workspace = _members(workspace=True) | members
        raw = _wheel(workspace)
        wheel.write_bytes(raw)
        args = [str(wheel), "--workspace", "--archive-only", "--wheel-sha256", sha256(raw).hexdigest(),
                "--source-archive", *map(str, source)]
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            self.assertEqual(verify.main(args), 0, err.getvalue())
        reader.assert_called_once_with(source[0], version=_VERSION, commit=source[1], source_sha256=source[2])
        self.assertEqual(json.loads(out.getvalue())["source"], report["source"])
        raw = _wheel(workspace | {"chameleon/_workspace/workspace.css": b"changed"})
        wheel.write_bytes(raw)
        with self.assertRaisesRegex(verify.PackageVerificationError, "built checkout"):
            verify.verify_package_install(
                wheel, workspace=True, wheel_sha256=sha256(raw).hexdigest(), source_archive=source,
            )

    def test_source_archive_requires_a_package_pin_and_cannot_be_repeated(self):
        wheel, source, members, reader = self.source_fixture()
        raw = _wheel(members)
        wheel.write_bytes(raw)
        with self.assertRaises(verify.PackageVerificationError):
            verify.verify_package_install(wheel, archive_only=True, source_archive=source)
        option = ["--source-archive", *map(str, source)]
        for extra in ([], ["--wheel-sha256", sha256(raw).hexdigest(), *option]):
            with self.subTest(extra=extra), redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                self.assertEqual(verify.main([str(wheel), "--archive-only", *option, *extra]), 1)
                self.assertEqual(out.getvalue(), "")
                self.assertNotIn(str(source[0]), err.getvalue())
        reader.assert_not_called()

    def test_source_archive_refuses_resealed_mismatches_before_installation(self):
        wheel, source, members, reader = self.source_fixture()

        def reject(contents):
            raw = _wheel(contents)
            wheel.write_bytes(raw)
            with self.assertRaises(verify.PackageVerificationError):
                verify.verify_package_install(wheel, wheel_sha256=sha256(raw).hexdigest(), source_archive=source)

        reject(members | {"chameleon/__main__.py": b"# source\r\n"})
        reject(members | {f"{_DIST}/licenses/LICENSE": _LICENSE})
        reject({name: data for name, data in members.items() if name != f"{_DIST}/entry_points.txt"})
        del reader.return_value[1]["chameleon/__main__.py"]
        reject({name: data for name, data in members.items() if name != "chameleon/__main__.py"})
        reader.side_effect = verify.ReleaseVerificationError("Invalid source pin")
        reject(members)

    def test_archive_only_reports_verified_bytes_without_installing(self):
        wheel, assets = self.archive_fixture()
        for workspace in (False, True):
            with self.subTest(workspace=workspace):
                raw = _wheel(_members(workspace=workspace))
                wheel.write_bytes(raw)
                digest = sha256(raw).hexdigest()
                expected = {
                    "ok": True, "scope": "verified-local-wheel-archive", "variant": "workspace" if workspace else "core",
                    "distribution": "chameleon-research", "version": _VERSION, "wheel_sha256": digest,
                    "payload_sha256": _payload_sha256(workspace=workspace),
                    "wheel_sha256_pinned": False, "runtime_verified": False, "module_count": len(_MODULES),
                }
                options = [str(wheel), "--archive-only", "--wheel-sha256", digest]
                if workspace:
                    expected["workspace_assets_sha256"] = {name: value.hex() for name, value in assets.items()}
                    options.append("--workspace")
                report = verify.verify_package_install(wheel, archive_only=True, workspace=workspace)
                self.assertEqual(report, expected)
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    self.assertEqual(verify.main(options), 0)
                self.assertEqual(err.getvalue(), "")
                self.assertEqual(json.loads(out.getvalue()), expected | {"wheel_sha256_pinned": True})
                self.assertEqual(list(wheel.parent.iterdir()), [wheel])

    def test_payload_matches_across_backend_metadata_without_relaxing_the_wheel_pin(self):
        wheel, _ = self.archive_fixture()
        members = _members()
        wheel.write_bytes(_wheel(members))
        first = verify.verify_package_install(wheel, archive_only=True)
        metadata, header = f"{_DIST}/METADATA", f"{_DIST}/WHEEL"
        members[metadata] = members[metadata].replace(b"Version: 2.4", b"Version: 2.5")
        members[header] = b"Generator: example\n" + members[header]
        members[f"{_DIST}/top_level.txt"] = b"chameleon\n"
        wheel.write_bytes(_wheel(dict(reversed(members.items()))))
        second = verify.verify_package_install(wheel, archive_only=True)
        self.assertNotEqual(first["wheel_sha256"], second["wheel_sha256"])
        self.assertEqual(first["payload_sha256"], second["payload_sha256"])
        for wrong_pin in (first["wheel_sha256"], second["payload_sha256"]):
            with self.assertRaisesRegex(verify.PackageVerificationError, "recorded SHA-256"):
                verify.verify_package_install(wheel, archive_only=True, wheel_sha256=wrong_pin)

    def test_payload_binds_the_exact_verified_module_and_entry_point_bytes(self):
        wheel, _ = self.archive_fixture()
        for name in ("chameleon/__main__.py", f"{_DIST}/entry_points.txt"):
            with self.subTest(name=name):
                members = _members()
                members[name] += b"\n"
                wheel.write_bytes(_wheel(members))
                modules = {key: sha256(members[key]).digest() for key in _MODULES}
                with patch.object(verify, "_checkout_modules", return_value=(modules, {})):
                    receipt = verify.verify_package_install(wheel, archive_only=True)
                self.assertEqual(receipt["module_count"], len(_MODULES))
                self.assertNotEqual(receipt["payload_sha256"], _payload_sha256())

    def test_archive_only_diagnoses_line_endings_without_accepting_different_bytes(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        checkout = root / "checkout"
        (checkout / "chameleon").mkdir(parents=True)
        (checkout / "pyproject.toml").write_bytes((verify._ROOT / "pyproject.toml").read_bytes())
        (checkout / "LICENSE").write_bytes(_LICENSE)
        self.enterContext(patch.object(verify, "_ROOT", checkout))
        self.enterContext(patch.object(verify, "_tracked_files", return_value=tuple(_MODULES)))
        wheel = root / _WHEEL
        lf = b"# private_marker\npass\n"
        variants = {"lf": lf, "crlf": lf.replace(b"\n", b"\r\n"), "mixed": lf.replace(b"\n", b"\r\n", 1)}
        for packaged, data in variants.items():
            raw = _wheel(_members() | {"chameleon/__main__.py": data})
            wheel.write_bytes(raw)
            pin = sha256(raw).hexdigest()
            cases = variants | {
                "edited": b"# private_edit\r\npass\n",
                "second_module": lf if packaged != "lf" else variants["crlf"],
            }
            for working, source in cases.items():
                with self.subTest(packaged=packaged, working=working):
                    (checkout / "chameleon/__main__.py").write_bytes(source)
                    init = b"# private_edit\n" if working == "second_module" else b""
                    (checkout / "chameleon/__init__.py").write_bytes(init)
                    if packaged == working:
                        result = verify.verify_package_install(wheel, archive_only=True, wheel_sha256=pin)
                        self.assertEqual(result["wheel_sha256"], pin)
                        continue
                    with self.assertRaises(verify.PackageVerificationError) as refused:
                        verify.verify_package_install(wheel, archive_only=True, wheel_sha256=pin)
                    message = str(refused.exception)
                    self.assertEqual("line endings" in message, working in variants, message)
                    self.assertNotIn(root.name, message)
                    self.assertNotIn("private_", message)

    def test_archive_only_checks_record_checkout_and_variant_even_with_matching_pin(self):
        wheel, _ = self.archive_fixture()
        core = _members()
        workspace = _members(workspace=True)
        for raw, selected, error in (
            (_wheel(core, record=b""), False, "RECORD"),
            (_wheel(core | {"chameleon/__main__.py": b"# changed"}), False, "tracked checkout"),
            (_wheel(workspace | {"chameleon/_workspace/workspace.css": b"changed"}), True, "built checkout"),
            (_wheel(core), True, "missing"),
            (_wheel(workspace), False, "unexpected"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(verify.PackageVerificationError, error):
                wheel.write_bytes(raw)
                verify.verify_package_install(
                    wheel, archive_only=True, workspace=selected, wheel_sha256=sha256(raw).hexdigest(),
                )

    def test_archive_only_refuses_invalid_pins_repetition_and_retained_install(self):
        wheel, _ = self.archive_fixture()
        raw = _wheel(_members())
        wheel.write_bytes(raw)
        pin = sha256(raw).hexdigest()
        target = wheel.parent / "private-marker"
        for value in (0, 1, None, "false"):
            with self.subTest(value=value), self.assertRaises(verify.PackageVerificationError):
                verify.verify_package_install(wheel, archive_only=value)
        with self.assertRaises(verify.PackageVerificationError):
            verify.verify_package_install(wheel, archive_only=True, wheel_sha256=pin, install_venv=target)
        for options in (
            ["--wheel-sha256", "invalid"],
            ["--wheel-sha256", "0" * 64],
            ["--archive-only"],
            ["--wheel-sha256", pin, "--install-venv", str(target)],
        ):
            with self.subTest(options=options), redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                self.assertEqual(verify.main([str(wheel), "--archive-only", *options]), 1)
                self.assertEqual(out.getvalue(), "")
                self.assertTrue(err.getvalue().strip())
                self.assertNotIn(str(wheel.parent), err.getvalue())
                self.assertFalse(target.exists())

    def test_core_zip_reports_outer_and_inner_digests_without_extraction(self):
        wheel, _ = self.archive_fixture()
        path = wheel.with_name(_CORE_ZIP)
        raw = _wheel(_members())
        digest = sha256(raw).hexdigest()
        for compression in (ZIP_STORED, ZIP_DEFLATED):
            with self.subTest(compression=compression), patch.object(ZipFile, "_extract_member", side_effect=AssertionError):
                bundle = _core_zip(raw, compression=compression)
                path.write_bytes(bundle)
                pin = sha256(bundle).hexdigest()
                expected = {
                    "ok": True, "scope": "verified-local-wheel-archive", "variant": "core",
                    "distribution": "chameleon-research", "version": _VERSION, "core_zip_sha256": pin,
                    "wheel_sha256": digest, "wheel_sha256_pinned": False, "runtime_verified": False,
                    "payload_sha256": _payload_sha256(),
                    "module_count": len(_MODULES),
                }
                report = verify.verify_package_install(path, archive_only=True, core_zip_sha256=pin)
                self.assertEqual(report, expected)
                args = [str(path), "--archive-only", "--core-zip-sha256", pin, "--wheel-sha256", digest]
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    self.assertEqual(verify.main(args), 0)
                self.assertEqual(err.getvalue(), "")
                self.assertEqual(json.loads(out.getvalue()), expected | {"wheel_sha256_pinned": True})
                self.assertEqual(list(path.parent.iterdir()), [path])

    def test_core_zip_requires_matching_outer_pin_before_parsing(self):
        wheel, _ = self.archive_fixture()
        path = wheel.with_name(_CORE_ZIP)
        raw = _wheel(_members())
        bundle = _core_zip(raw)
        path.write_bytes(bundle)
        stale = sha256(_core_zip(raw, compression=ZIP_DEFLATED)).hexdigest()
        with patch.object(verify, "ZipFile", side_effect=AssertionError("Unverified ZIP opened")):
            for pin in (None, "", "A" * 64, "0" * 63, 0, b"0" * 64, stale, sha256(raw).hexdigest()):
                with self.subTest(pin=pin), self.assertRaises(verify.PackageVerificationError):
                    verify.verify_package_install(
                        path, archive_only=True, core_zip_sha256=pin, wheel_sha256=sha256(raw).hexdigest(),
                    )

    def test_core_zip_refuses_wrong_names_duplicates_links_and_unsupported_compression(self):
        wheel, _ = self.archive_fixture()
        path = wheel.with_name(_CORE_ZIP)
        raw = _wheel(_members())
        linked = ZipInfo(_WHEEL)
        linked.create_system = 3
        linked.external_attr = (stat.S_IFLNK | 0o777) << 16
        with self.assertWarns(UserWarning):
            duplicate = _core_zip(raw, names=(_WHEEL, _WHEEL))
        for label, selected, bundle in (
            ("outer name", path.with_name("other.zip"), _core_zip(raw)),
            ("empty", path, _core_zip(raw, names=())),
            ("inner name", path, _core_zip(raw, names=("other.whl",))),
            ("nested", path, _core_zip(raw, names=("dist/" + _WHEEL,))),
            ("extra", path, _core_zip(raw, names=(_WHEEL, "extra"))),
            ("duplicate", path, duplicate),
            ("symlink", path, _core_zip(raw, names=(linked,))),
            ("compression", path, _core_zip(raw, compression=ZIP_BZIP2)),
        ):
            with self.subTest(case=label), self.assertRaises(verify.PackageVerificationError):
                selected.write_bytes(bundle)
                verify.verify_package_install(selected, archive_only=True, core_zip_sha256=sha256(bundle).hexdigest())

    def test_core_zip_rejects_oversized_declared_wheel_before_reading_member(self):
        wheel, _ = self.archive_fixture()
        path = wheel.with_name(_CORE_ZIP)
        bundle = bytearray(_core_zip(_wheel(_members()), compression=ZIP_DEFLATED))
        # Set the uncompressed size in both the local header and the central directory.
        size = (verify._MAX_WHEEL_BYTES + 1).to_bytes(4, "little")
        central = bundle.rindex(b"PK\x01\x02")
        bundle[22:26] = bundle[central + 24:central + 28] = size
        path.write_bytes(bundle)
        with patch.object(ZipFile, "read", side_effect=AssertionError("Oversized member read")):
            with self.assertRaises(verify.PackageVerificationError):
                verify.verify_package_install(path, archive_only=True, core_zip_sha256=sha256(bundle).hexdigest())

    def test_core_zip_enforces_inner_pin_variant_and_checkout(self):
        wheel, _ = self.archive_fixture()
        path = wheel.with_name(_CORE_ZIP)
        raw = _wheel(_members())
        bundle = _core_zip(raw)
        path.write_bytes(bundle)
        pin = sha256(bundle).hexdigest()
        options = ["--core-zip-sha256", pin]
        for extra in (options, ["--workspace"], ["--wheel-sha256", pin], ["--wheel-sha256", "invalid"]):
            with self.subTest(extra=extra), redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                self.assertEqual(verify.main([str(path), "--archive-only", *options, *extra]), 1)
                self.assertEqual(out.getvalue(), "")
                self.assertTrue(err.getvalue().strip())
                self.assertNotIn(str(path.parent), err.getvalue())
        for members, workspace in (
            (_members(workspace=True), True),
            (_members(workspace=True), False),
            (_members() | {"chameleon/__main__.py": b"# changed"}, False),
        ):
            changed = _wheel(members)
            bundle = _core_zip(changed)
            path.write_bytes(bundle)
            with self.subTest(workspace=workspace, count=len(members)), self.assertRaises(verify.PackageVerificationError):
                verify.verify_package_install(
                    path, archive_only=True, workspace=workspace, core_zip_sha256=sha256(bundle).hexdigest(),
                    wheel_sha256=sha256(changed).hexdigest(),
                )

    def test_application_control_refusal_keeps_launcher_check_mandatory_and_hides_paths(self):
        directory = Path("private-marker#!")
        denied = OSError("private-marker")
        denied.winerror = 4551
        with patch.object(verify.subprocess, "run", side_effect=denied) as launch:
            with self.assertRaisesRegex(verify.PackageVerificationError, "Application Control.*4551") as refusal:
                verify._run_installed_cli(directory / "chameleon.exe", ("world", "validate", "blackout.json"), directory, {})
        launch.assert_called_once()
        self.assertIs(refusal.exception.__cause__, denied)
        self.assertNotIn("private-marker", str(refusal.exception))
        self.assertNotIn("TMPDIR", str(refusal.exception))

    def test_application_check_refuses_wrong_identity_permission_or_error(self):
        good = subprocess.CompletedProcess([], 0, stdout=json.dumps({
            "schema_version": 1, "ok": True, "execution_allowed": False,
            "application_sha256": sha256(verify._STATIC_ELF).hexdigest(), "size_bytes": 120,
            "architecture": "x86_64", "elf_type": "ET_EXEC", "has_interpreter": False,
        }).encode(), stderr=b"")
        for change in ({"application_sha256": "0" * 64}, {"execution_allowed": True},
                       {"execution_allowed": 0}, {"source": "private-marker"}):
            altered = json.dumps(json.loads(good.stdout) | change).encode()
            result = subprocess.CompletedProcess([], 0, stdout=altered, stderr=b"")
            with self.subTest(change=change), TemporaryDirectory() as directory, patch.object(
                verify.subprocess, "run", return_value=result,
            ), self.assertRaises(verify.PackageVerificationError) as error:
                verify._check_application_inspection(Path("chameleon"), Path(directory), {})
            self.assertNotIn("private-marker", str(error.exception))
        for code, stdout in ((0, b""), (1, b""), (1, good.stdout), (2, b"")):
            refused = subprocess.CompletedProcess([], code, stdout=stdout, stderr=b'{"ok":false,"error":"wrong reason"}')
            with self.subTest(code=code, stdout=stdout), TemporaryDirectory() as directory, patch.object(
                verify.subprocess, "run", side_effect=[good, refused],
            ), self.assertRaises(verify.PackageVerificationError):
                verify._check_application_inspection(Path("chameleon"), Path(directory), {})

    def test_retained_install_requires_one_matching_pin_and_one_new_destination(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        path, target = root / _WHEEL, root / "private-marker"
        path.write_bytes(_wheel(_members()))
        pin = sha256(path.read_bytes()).hexdigest()
        option = ["--install-venv", str(target)]
        digest = ["--wheel-sha256", pin]
        with patch.object(verify, "_run_step") as run:
            for options in (option, option + digest + option, option + digest + digest,
                            option + ["--wheel-sha256", "0" * 64]):
                with self.subTest(options=options), redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    self.assertEqual(verify.main([str(path), *options]), 1)
                    self.assertEqual(out.getvalue(), "")
                    self.assertNotIn("private-marker", err.getvalue())
                    self.assertFalse(target.exists())
            target.mkdir()
            marker = target / "keep"
            marker.write_bytes(b"untouched")
            with patch.object(verify, "_checkout_modules", return_value=(_MODULES, {})):
                for selected in (target, root / "missing" / "venv", verify._ROOT / "forbidden-venv"):
                    with self.subTest(selected=selected), self.assertRaises(verify.PackageVerificationError):
                        verify.verify_package_install(path, wheel_sha256=pin, install_venv=selected)
            self.assertEqual(list(target.iterdir()), [marker])
            self.assertEqual(marker.read_bytes(), b"untouched")
            run.assert_not_called()

    def test_retained_install_refuses_directory_substitution_before_pip(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        path, target = root / _WHEEL, root / "environment"
        path.write_bytes(_wheel(_members()))

        def replace(*args, **kwargs):
            target.rename(root / "original")
            target.mkdir()

        with patch.object(verify, "_checkout_modules", return_value=(_MODULES, {})), \
                patch.object(verify, "_run_step", side_effect=replace) as run, \
                self.assertRaisesRegex(verify.PackageVerificationError, "directory changed"):
            verify.verify_package_install(path, wheel_sha256=sha256(path.read_bytes()).hexdigest(), install_venv=target)
        run.assert_called_once()
        self.assertEqual(list(target.iterdir()), [])

    def test_partial_retained_environment_has_no_success_receipt_and_cannot_be_reused(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        path, target = root / _WHEEL, root / "private-marker"
        path.write_bytes(_wheel(_members()))
        args = [str(path), "--install-venv", str(target), "--wheel-sha256", sha256(path.read_bytes()).hexdigest()]

        def fail(*args, **kwargs):
            (target / "unfinished").write_bytes(b"partial")
            raise OSError("private-marker")

        with patch.object(verify, "_checkout_modules", return_value=(_MODULES, {})), \
                patch.object(verify, "_run_step", side_effect=fail) as run:
            for _ in range(2):
                with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                    self.assertEqual(verify.main(args), 1)
                self.assertEqual(out.getvalue(), "")
                self.assertNotIn("private-marker", err.getvalue())
                self.assertEqual((target / "unfinished").read_bytes(), b"partial")
            run.assert_called_once()

    def test_installs_only_verified_bytes_and_checks_the_isolated_installed_cli(self):
        original = _wheel(_members())
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        path = root / _WHEEL
        path.write_bytes(original)
        world = load_world(verify._ROOT / verify._WORLD_PATH)
        calls = []
        retained = None

        def step(argv, directory, environment, *, label):
            calls.append(argv)
            self.assertFalse(directory.is_relative_to(verify._ROOT))
            self.assertEqual((directory / _WHEEL).read_bytes(), original)
            self.assertEqual(environment["PIP_CONFIG_FILE"], os.devnull)
            for name in ("PYTHONPATH", "PYTHONHOME", "PIP_INDEX_URL", "VIRTUAL_ENV"):
                self.assertNotIn(name, environment)
            venv = retained or directory / "venv"
            if "venv" in argv:
                self.assertEqual(Path(argv[-1]), venv)
                if retained is not None:
                    self.assertTrue(venv.is_dir())
                    path.write_bytes(b"replaced original wheel")
            if "install" in argv:
                self.assertIn("--no-index", argv)
                self.assertIn("--no-deps", argv)
                self.assertEqual(Path(argv[-1]), directory / _WHEEL)
                scripts = Path(argv[0]).parent
                scripts.mkdir(parents=True)
                (scripts / ("chameleon.exe" if os.name == "nt" else "chameleon")).write_bytes(b"launcher")
                self.installed_package(venv)
            if "-c" in argv:
                self.assertEqual(argv[1:5], ("-I", "-B", "-c", verify._IMPORT_PROBE))
                self.assertEqual(Path(argv[5]), verify._package_root(venv))
                self.assertIsNone(json.loads(argv[6]))

        def validate(argv, *, cwd, env, stdin, stdout, stderr, timeout, check):
            scripts, name = ("Scripts", "chameleon.exe") if os.name == "nt" else ("bin", "chameleon")
            launcher = (retained or cwd / "venv") / scripts / name
            config = cwd / "blackout.json"
            self.assertTrue(launcher.is_file())
            self.assertEqual(config.read_bytes(), world.canonical_json)
            self.assertEqual((env["PYTHONSAFEPATH"], env["PYTHONNOUSERSITE"]), ("1", "1"))
            self.assertNotIn("PYTHONPATH", env)
            self.assertEqual(argv[0], str(launcher))
            if argv[1] == "check-install":
                digest = sha256(original).hexdigest()
                self.assertEqual(argv[2:], ("--venv", str(launcher.parent.parent), "--wheel-sha256", digest))
                self.assertTrue(check)
                identity = {"ok": True, "scope": "installed-runtime", "version": _VERSION, "wheel_sha256": digest}
                return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(identity).encode(), stderr=b"")
            if argv[1:3] == ("application", "inspect"):
                source = Path(argv[3])
                self.assertEqual(source.parent, cwd)
                self.assertIn(source.name, ("fixture.data", "invalid.data"))
                if os.name != "nt":
                    self.assertEqual(source.stat().st_mode & 0o177, 0)
                self.assertEqual(check, source.name == "fixture.data")
            else:
                self.assertEqual(argv[1:], ("world", "validate", str(config)))
                self.assertTrue(check)
            with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
                code = cli_main(list(argv[1:]))
            if check and code:
                raise subprocess.CalledProcessError(code, argv)
            return subprocess.CompletedProcess(argv, code, stdout=out.getvalue().encode(), stderr=err.getvalue().encode())

        with (
            patch.dict(os.environ, {"PYTHONPATH": "foreign", "PYTHONHOME": "foreign", "PIP_INDEX_URL": "foreign", "VIRTUAL_ENV": "foreign"}),
            patch.object(verify, "_checkout_modules", return_value=(_MODULES, {})),
            patch.object(verify, "_run_step", side_effect=step),
            patch.object(verify.subprocess, "run", side_effect=validate) as launch,
        ):
            report = verify.verify_package_install(path, wheel_sha256=sha256(original).hexdigest())
            self.assertIs(report["wheel_sha256_pinned"], True)
            self.assertEqual(report["payload_sha256"], _payload_sha256())
            self.assertEqual(len(calls), 3)
            self.assertEqual(report["installed_module_count"], len(_MODULES))
            self.assertEqual(launch.call_count, 4)
            self.assertIs(report["runtime_verified"], True)
            self.assertIs(report["invalid_application_rejected"], True)
            self.assertIs(report["application_inspection"]["execution_allowed"], False)
            self.assertEqual(report["application_inspection"]["application_sha256"], sha256(verify._STATIC_ELF).hexdigest())
            self.assertNotIn("chameleon-install-", json.dumps(report))
            self.assertNotIn("venv_retained", report)
            launch.side_effect = None
            launch.return_value = subprocess.CompletedProcess((), 0, stdout=b'{"ok":true}', stderr=b"")
            with self.assertRaisesRegex(verify.PackageVerificationError, "runtime or wheel identity"):
                verify.verify_package_install(path)
            launch.side_effect = OSError("The installed launcher exists but cannot execute")
            with self.assertRaisesRegex(verify.PackageVerificationError, "console launcher failed"):
                verify.verify_package_install(path)
            self.assertEqual(path.read_bytes(), original)
            launch.side_effect = validate
            retained = root / "private-marker"
            with redirect_stdout(StringIO()) as out:
                self.assertEqual(verify.main([str(path), "--wheel-sha256", sha256(original).hexdigest(),
                                              "--install-venv", str(retained)]), 0)
            self.assertNotIn("private-marker", out.getvalue())
            self.assertEqual(json.loads(out.getvalue()), {**report, "venv_retained": True})
            self.assertTrue(verify._package_root(retained).is_dir())
            self.assertEqual(path.read_bytes(), b"replaced original wheel")
        self.assertIn("venv", calls[0])
        self.assertEqual((report["scope"], report["variant"], report["wheel_sha256"], report["world_sha256"]),
                         ("verified-local-wheel-install", "core", sha256(original).hexdigest(), world.sha256))
        path.write_bytes(_wheel(_members() | {"unexpected": b"malformed"}))
        with patch.object(verify, "_run_step") as run, self.assertRaises(verify.PackageVerificationError):
            verify.verify_package_install(path)
        run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
