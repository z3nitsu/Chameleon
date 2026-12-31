# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate and smoke-test an operator-reviewed local Chameleon wheel offline."""

from __future__ import annotations

import argparse
from base64 import urlsafe_b64encode
from configparser import ConfigParser, Error as ConfigParserError
import csv
from email.parser import BytesParser
from hashlib import sha256
from io import BytesIO, StringIO
from itertools import islice
import json
import os
from pathlib import Path
import re
import stat
from struct import pack
import subprocess
import sys
import sysconfig
from tempfile import TemporaryDirectory, gettempdir
import tomllib
from zipfile import BadZipFile, ZIP_DEFLATED, ZIP_STORED, ZipFile, ZipInfo
from zlib import error as ZlibError

from chameleon.worlds import load_world

from .build_package import (
    PackageBuildError, _MODULE, _ROOT, _WORKSPACE, _file_identity, _file_snapshot, _output_identity, _read_input,
    _has_runtime_notice, _tracked_files, _unlinked,
)
from .verify_release import ReleaseVerificationError
from .verify_release_source import read_verified_source


_MAX_WHEEL_BYTES = 16 * 1024 * 1024
_MAX_EXPANDED_BYTES = 32 * 1024 * 1024
_MAX_MEMBER_BYTES = 4 * 1024 * 1024
_MAX_MEMBERS = 512
_MAX_CLI_BYTES = 8192
_WORLD_PATH = "examples/blackout.v1.json"
# Header and one PT_LOAD covering just the headers. No instructions or interpreter.
_STATIC_ELF = (
    pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 2, 62, 1, 0x400000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    + pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0, 120, 120, 4096)
)
_REQUIRED_DIST_FILES = {"METADATA", "WHEEL", "entry_points.txt", "licenses/LICENSE", "RECORD"}
_WINDOWS_DEVICE_NAMES = {"con", "prn", "aux", "nul"} | {f"{prefix}{n}" for prefix in ("com", "lpt") for n in range(10)}


class PackageVerificationError(ValueError):
    """The selected wheel did not pass the offline acceptance check."""


def _read_wheel(path: Path, *, limit: int = _MAX_WHEEL_BYTES) -> bytes:
    before = path.lstat()
    if (
        not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not _unlinked(before)
        or path.resolve(strict=True) != path or not 0 < before.st_size <= limit
    ):
        raise PackageVerificationError("The wheel must be a bounded regular file at its original path")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if _file_identity(opened) != _file_identity(before):
            raise PackageVerificationError("The wheel changed while opening")
        raw = stream.read(limit + 1)
        if (
            len(raw) != opened.st_size or _file_snapshot(os.fstat(stream.fileno())) != _file_snapshot(opened)
            or _file_snapshot(path.lstat()) != _file_snapshot(before)
        ):
            raise PackageVerificationError("The wheel changed while reading")
        return raw


def _regular_member(info: ZipInfo, limit: int) -> bool:
    return (
        info.filename == info.orig_filename and stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG)
        and not info.external_attr & 0x10 and not info.flag_bits & 1
        and info.compress_type in (ZIP_STORED, ZIP_DEFLATED) and info.file_size <= limit
    )


def _core_wheel(path: Path, pin: str, name: str) -> bytes:
    """Read the sole wheel from a verified release ZIP without extracting any paths."""
    raw = _read_wheel(path, limit=32 * 1024 * 1024)
    if sha256(raw).hexdigest() != pin:
        raise PackageVerificationError("The core ZIP does not match the recorded SHA-256")
    with ZipFile(BytesIO(raw)) as archive:
        members = archive.infolist()
        if len(members) != 1 or members[0].filename != name or not _regular_member(members[0], _MAX_WHEEL_BYTES):
            raise PackageVerificationError("The core ZIP must contain only the current Chameleon wheel at its root")
        wheel = archive.read(members[0])
        if not wheel or len(wheel) != members[0].file_size:
            raise PackageVerificationError("The core ZIP contains an empty or incomplete wheel")
        return wheel


def _check_headers(
    data: bytes, expected: dict[str, str | tuple[str, ...]], *, forbidden: tuple[str, ...] = (),
) -> None:
    message = BytesParser().parsebytes(data, headersonly=True)
    if message.defects or any(name in message for name in forbidden):
        raise PackageVerificationError("The wheel metadata differs from the Chameleon distribution contract")
    for name, value in expected.items():
        allowed = (value,) if isinstance(value, str) else value
        fields = message.get_all(name, [])
        if len(fields) != 1 or fields[0] not in allowed:
            raise PackageVerificationError(f"Missing, repeated or unsupported wheel metadata field: {name}")


def _check_record(archive: ZipFile, record: str, actual: dict[str, tuple[str, str]]) -> None:
    entries = {}
    for row in csv.reader(StringIO(archive.read(record).decode("utf-8"), newline=""), strict=True):
        if len(row) != 3 or row[0] in entries:
            raise PackageVerificationError("Wheel RECORD contains a malformed or repeated row")
        entries[row[0]] = row[1], row[2]
    if entries != actual:
        raise PackageVerificationError("Wheel RECORD does not match archive members, SHA-256 digests and sizes")


def _verify_archive(
    raw: bytes, *, distribution: str, version: str, license_bytes: bytes, modules: dict[str, bytes],
    workspace_assets: dict[str, bytes] | None, checkout_lf: dict[str, bytes] | None = None,
    reference: str = "the tracked checkout files",
) -> str:
    """Return the verified payload digest, independent of ZIP layout and build metadata."""
    dist = f"{distribution.replace('-', '_')}-{version}.dist-info"
    required = {*modules, *(f"{dist}/{name}" for name in _REQUIRED_DIST_FILES)}
    if workspace_assets is not None:
        required.update(workspace_assets)
    record = f"{dist}/RECORD"
    payload_names = required - {record, f"{dist}/METADATA", f"{dist}/WHEEL"}
    files: dict[str, str] = {}
    with ZipFile(BytesIO(raw)) as archive:
        members = archive.infolist()
        if len(members) > _MAX_MEMBERS or sum(info.file_size for info in members) > _MAX_EXPANDED_BYTES:
            raise PackageVerificationError("The wheel exceeds the archive member or expanded byte budget")
        known_names: set[str] = set()
        actual = {}
        changed = False
        only_line_endings = True
        for info in members:
            name = info.filename
            if (
                not _regular_member(info, _MAX_MEMBER_BYTES) or name.casefold() in known_names
                or (name not in required and name != f"{dist}/top_level.txt")
                or Path(name).stem.lower() in _WINDOWS_DEVICE_NAMES
            ):
                raise PackageVerificationError("The wheel contains an unsafe, unexpected or oversized archive member")
            known_names.add(name.casefold())
            if name == record:
                actual[name] = "", ""
                continue
            content = archive.read(info)
            digest = sha256(content).digest()
            actual[name] = _record_digest(digest), str(len(content))
            if name in payload_names:
                files[name] = digest.hex()
            if name in modules and digest != modules[name]:
                changed = True
                # LF equivalence can explain a rejection, never authorize installation.
                normalized = sha256(content.replace(b"\r\n", b"\n")).digest()
                if checkout_lf is None or normalized != checkout_lf.get(name, modules[name]):
                    only_line_endings = False
        if not required <= actual.keys():
            raise PackageVerificationError("The wheel is missing required distribution files or workspace assets")
        _check_record(archive, record, actual)
        top_level = f"{dist}/top_level.txt"
        if top_level in actual and archive.read(top_level).splitlines() != [b"chameleon"]:
            raise PackageVerificationError("Wheel top-level module names differ from the Chameleon package")
        if changed:
            message = f"Wheel Python sources differ from {reference}"
            if only_line_endings:
                message += (
                    ". The differing Python files match only after converting CRLF line endings to LF. "
                    "Verify with --source-archive and independently obtained pins"
                )
            raise PackageVerificationError(message)
        _check_headers(archive.read(f"{dist}/METADATA"), {
            "Metadata-Version": ("2.4", "2.5", "2.6"),
            "Name": distribution, "Version": version, "Requires-Python": ">=3.12",
            "License-Expression": "GPL-3.0-or-later", "License-File": "LICENSE",
        }, forbidden=("License", "Requires", "Requires-Dist", "Provides-Extra"))
        _check_headers(archive.read(f"{dist}/WHEEL"), {
            "Wheel-Version": "1.0", "Root-Is-Purelib": "true", "Tag": "py3-none-any",
        })
        entry = ConfigParser(interpolation=None)
        entry.optionxform = str
        entry.read_string(archive.read(f"{dist}/entry_points.txt").decode("utf-8"))
        if entry.defaults() or entry.sections() != ["console_scripts"] or dict(entry["console_scripts"]) != {
            "chameleon": "chameleon.__main__:main",
        }:
            raise PackageVerificationError("The wheel console entry point differs from Chameleon")
        if archive.read(f"{dist}/licenses/LICENSE") != license_bytes:
            raise PackageVerificationError(f"The wheel's GPL license differs from {reference}")
        if workspace_assets is not None:
            if any(actual[name][0] != _record_digest(digest) for name, digest in workspace_assets.items()):
                raise PackageVerificationError("Wheel workspace assets differ from the built checkout files")
            script = archive.read("chameleon/_workspace/workspace.js")
            if not _has_runtime_notice(script):
                raise PackageVerificationError("The workspace JavaScript lacks the complete reviewed runtime MIT license notice")
    manifest = {"schema_version": 1, "kind": "chameleon-wheel-payload", "files": files}
    return sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _subprocess_env(directory: Path) -> dict[str, str]:
    environment = {
        name: value for name, value in os.environ.items()
        if not name.upper().startswith(("PYTHON", "PIP_")) and name.upper() not in ("VIRTUAL_ENV", "__PYVENV_LAUNCHER__")
    }
    scratch = str(directory)
    environment.update(PIP_CONFIG_FILE=os.devnull, TMPDIR=scratch, TEMP=scratch, TMP=scratch, PYTHONNOUSERSITE="1",
                       PYTHONDONTWRITEBYTECODE="1", PYTHONSAFEPATH="1")
    return environment


def _run_step(argv: tuple[str, ...], directory: Path, environment: dict[str, str], *, label: str) -> None:
    try:
        subprocess.run(argv, cwd=directory, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=90, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise PackageVerificationError(f"Could not {label} during offline verification") from exc


def _run_installed_cli(
    launcher: Path, args: tuple[str, ...], directory: Path, environment: dict[str, str], *, refusal: bool = False,
) -> bytes:
    try:
        completed = subprocess.run(
            (str(launcher), *args),
            cwd=directory, env=environment, stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20, check=not refusal,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        message = "The installed Chameleon console launcher failed"
        if isinstance(exc, OSError) and getattr(exc, "winerror", None) == 4551:
            message += ". Windows Application Control blocked the console launcher (WinError 4551)"
        elif isinstance(exc, subprocess.CalledProcessError) and args[0] == "check-install":
            message += ". Check the selected environment and pip's local wheel record"
        elif os.name == "nt" and "#!" in str(launcher):
            message += ". Set TMPDIR to a private Windows temporary directory outside the checkout without '#!' in its path"
        raise PackageVerificationError(message) from exc
    if len(completed.stdout) + len(completed.stderr) > _MAX_CLI_BYTES:
        raise PackageVerificationError("Installed CLI returned an oversized receipt")
    if refusal:
        if completed.returncode != 1 or completed.stdout:
            raise PackageVerificationError("Installed CLI did not refuse the invalid application cleanly")
        return completed.stderr
    if completed.stderr:
        raise PackageVerificationError("Installed CLI returned unexpected diagnostics")
    return completed.stdout


def _check_application_inspection(launcher: Path, directory: Path, environment: dict[str, str]) -> dict[str, object]:
    expected = {
        "ok": True, "schema_version": 1, "execution_allowed": False,
        "application_sha256": sha256(_STATIC_ELF).hexdigest(), "size_bytes": len(_STATIC_ELF),
        "architecture": "x86_64", "elf_type": "ET_EXEC", "has_interpreter": False,
    }
    rejected = {"ok": False, "error": "Expected a supported little-endian x86-64 ELF executable"}
    for name, data, receipt, refusal in (
        ("fixture.data", _STATIC_ELF, expected, False),
        ("invalid.data", b"!" + _STATIC_ELF[1:], rejected, True),
    ):
        source = directory / name
        with os.fdopen(os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600), "wb") as stream:
            stream.write(data)
        args = ("application", "inspect", str(source))
        actual = json.loads(_run_installed_cli(launcher, args, directory, environment, refusal=refusal))
        if json.dumps(actual, sort_keys=True) != json.dumps(receipt, sort_keys=True):
            raise PackageVerificationError("Installed application inspection returned an unexpected receipt")
    return expected


def _record_digest(digest: bytes) -> str:
    return "sha256=" + urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _checkout_modules() -> tuple[dict[str, bytes], dict[str, bytes]]:
    """Hash original bytes and any LF equivalents from the same bounded read."""
    modules, checkout_lf = {}, {}
    for name in _tracked_files(_ROOT):
        if _MODULE.fullmatch(name):
            raw = _read_input(_ROOT / name)
            modules[name] = sha256(raw).digest()
            if b"\r\n" in raw:
                checkout_lf[name] = sha256(raw.replace(b"\r\n", b"\n")).digest()
    return modules, checkout_lf


def _source_inputs(
    source: tuple[Path, str, str], version: str,
) -> tuple[dict[str, object], dict[str, bytes], bytes]:
    if type(source) is not tuple or len(source) != 3 or not isinstance(source[0], Path):
        raise PackageVerificationError("Supply the source archive, full Git commit and source SHA-256")
    archive, commit, pin = source
    try:
        receipt, inputs = read_verified_source(archive, version=version, commit=commit, source_sha256=pin)
    except ReleaseVerificationError as exc:
        raise PackageVerificationError(str(exc)) from None
    modules = {name: sha256(data).digest() for name, data in inputs.items() if _MODULE.fullmatch(name)}
    if (
        not inputs.get("LICENSE") or not {"chameleon/__init__.py", "chameleon/__main__.py"} <= modules.keys()
        or len(modules) + 1 != len(inputs)
    ):
        raise PackageVerificationError("The verified source has missing or unsupported package inputs")
    return receipt, modules, inputs["LICENSE"]


def _checkout_workspace_assets() -> dict[str, bytes]:
    try:
        return {
            f"chameleon/_workspace/{name}": sha256(_read_input(_ROOT / "web" / "dist" / name, nonempty=True)).digest()
            for name in _WORKSPACE
        }
    except PackageBuildError as exc:
        raise PackageVerificationError("Build all three regular workspace assets in web/dist before verifying the wheel") from exc


def _package_root(virtualenv: Path) -> Path:
    variables = {"base": str(virtualenv), "platbase": str(virtualenv)}
    purelib = Path(sysconfig.get_path("purelib", scheme="venv", vars=variables))
    if not purelib.is_relative_to(virtualenv) or ".." in purelib.parts:
        raise PackageVerificationError("The Python package directory lies outside the verification environment")
    return purelib / "chameleon"


def _check_directory(path: Path, names: set[str]) -> None:
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or not _unlinked(info) or path.resolve(strict=True) != path:
        raise PackageVerificationError("An installed package directory is linked or invalid")
    with os.scandir(path) as entries:
        present = {entry.name for entry in islice(entries, len(names) + 1)}
    if present != names:
        raise PackageVerificationError("The installed package inventory differs from the reviewed wheel")


def _check_installed_files(
    package: Path, modules: dict[str, bytes], workspace_assets: dict[str, bytes] | None,
) -> None:
    """Check the fresh --no-compile install before importing any Chameleon modules."""
    names = {Path(name).name for name in modules}
    if workspace_assets is not None:
        names.add("_workspace")
    try:
        _check_directory(package, names)
        if workspace_assets is not None:
            _check_directory(package / "_workspace", set(_WORKSPACE))
        for name, expected in (modules | (workspace_assets or {})).items():
            data = _read_input(package.parent / name)
            if sha256(data).digest() != expected:
                raise PackageVerificationError("The installed package bytes differ from the reviewed wheel")
    except (OSError, RuntimeError, PackageBuildError) as exc:
        raise PackageVerificationError("Could not verify the installed package files at their original paths") from exc


_IMPORT_PROBE = """
import hashlib, json, sys
from pathlib import Path
import chameleon
if Path(chameleon.__file__).resolve(strict=True) != Path(sys.argv[1]) / "__init__.py":
    sys.exit(1)
expected = json.loads(sys.argv[2])
if expected is not None:
    from chameleon.research_http import _workspace_assets
    loaded = {route.decode("ascii"): hashlib.sha256(data).hexdigest()
              for route, (data, _) in _workspace_assets().items()}
    if loaded != expected:
        sys.exit(1)
"""


def _check_installed_import(
    python: Path, package: Path, workspace_assets: dict[str, bytes] | None, directory: Path, environment: dict[str, str],
) -> None:
    routes = None
    if workspace_assets is not None:
        routes = {
            "/workspace": workspace_assets["chameleon/_workspace/workspace.html"].hex(),
            "/workspace/app": workspace_assets["chameleon/_workspace/workspace.js"].hex(),
            "/workspace/style": workspace_assets["chameleon/_workspace/workspace.css"].hex(),
        }
    _run_step((str(python), "-I", "-B", "-c", _IMPORT_PROBE, str(package), json.dumps(routes)),
              directory, environment, label="verify the installed Python import and selected workspace routes")


def _reserve_venv(destination: Path) -> tuple[int, int]:
    """Reserve a new private directory. Virtual environments must be built at their final path."""
    if destination.is_relative_to(_ROOT) or ".." in destination.parts or os.pathsep in str(destination):
        raise PackageVerificationError("Choose a new virtual environment outside the checkout at its original path")
    try:
        parent = _output_identity(destination.parent)
        destination.mkdir(mode=0o700)
        if _output_identity(destination.parent) != parent:
            raise PackageVerificationError("The virtual environment parent changed")
        return _output_identity(destination)
    except (OSError, PackageBuildError) as exc:
        raise PackageVerificationError("Choose an unused virtual environment path under a protected, owned directory") from exc


def verify_package_install(
    wheel: Path, *, workspace: bool = False, wheel_sha256: str | None = None, install_venv: Path | None = None,
    archive_only: bool = False, core_zip_sha256: str | None = None, source_archive: tuple[Path, str, str] | None = None,
) -> dict[str, object]:
    """Verify one wheel snapshot and, by default, test it in a fresh environment."""
    if type(archive_only) is not bool:
        raise PackageVerificationError("Archive-only verification requires an explicit boolean")
    if archive_only and install_venv is not None:
        raise PackageVerificationError("Cannot combine --archive-only with --install-venv")
    if install_venv is not None and wheel_sha256 is None and core_zip_sha256 is None:
        raise PackageVerificationError("A retained installation requires --wheel-sha256 or --core-zip-sha256")
    if source_archive is not None and wheel_sha256 is None and core_zip_sha256 is None:
        raise PackageVerificationError("--source-archive requires --wheel-sha256 or --core-zip-sha256")
    if wheel_sha256 is not None and (type(wheel_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", wheel_sha256)):
        raise PackageVerificationError("Supply the wheel SHA-256 as 64 lowercase hexadecimal characters")
    if core_zip_sha256 is not None:
        if workspace:
            raise PackageVerificationError("Cannot combine --workspace with a core ZIP")
        if type(core_zip_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", core_zip_sha256):
            raise PackageVerificationError("Supply the core ZIP SHA-256 as 64 lowercase hexadecimal characters")
    try:
        project = tomllib.loads((_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        distribution, version = project["name"], project["version"]
        name = f"{distribution.replace('-', '_')}-{version}-py3-none-any.whl"
        if core_zip_sha256 is not None:
            if wheel.name != f"chameleon-{version}-core.zip":
                raise PackageVerificationError("Select the current Chameleon core ZIP")
            raw = _core_wheel(wheel.absolute(), core_zip_sha256, name)
        else:
            if wheel.name != name:
                raise PackageVerificationError("Select the current Chameleon py3-none-any wheel")
            raw = _read_wheel(wheel.absolute())
        digest = sha256(raw).hexdigest()
        if wheel_sha256 is not None and digest != wheel_sha256:
            raise PackageVerificationError("The selected wheel does not match the recorded SHA-256")
        workspace_assets = _checkout_workspace_assets() if workspace else None
        source = None
        if source_archive is None:
            modules, checkout_lf = _checkout_modules()
            license_bytes = _read_input(_ROOT / "LICENSE", nonempty=True)
        else:
            source, modules, license_bytes = _source_inputs(source_archive, version)
            checkout_lf = None
        payload = _verify_archive(
            raw, distribution=distribution, version=version, workspace_assets=workspace_assets,
            license_bytes=license_bytes, modules=modules, checkout_lf=checkout_lf,
            reference="the verified source archive" if source is not None else "the tracked checkout files",
        )
        report: dict[str, object] = {
            "ok": True, "variant": "workspace" if workspace else "core", "distribution": distribution,
            "version": version, "wheel_sha256": digest, "wheel_sha256_pinned": wheel_sha256 is not None,
            "payload_sha256": payload,
        }
        if source is not None:
            report["source"] = source
        if workspace_assets is not None:
            report["workspace_assets_sha256"] = {key: value.hex() for key, value in workspace_assets.items()}
        if core_zip_sha256 is not None:
            report["core_zip_sha256"] = core_zip_sha256
        if archive_only:
            return report | {
                "scope": "verified-local-wheel-archive", "runtime_verified": False, "module_count": len(modules),
            }
        world = load_world(_ROOT / _WORLD_PATH)
        temporary_parent = Path(gettempdir()).resolve(strict=True)
        if temporary_parent.is_relative_to(_ROOT):
            raise PackageVerificationError("The temporary directory for acceptance must be outside the checkout")
        with TemporaryDirectory(prefix="chameleon-install-", dir=temporary_parent) as scratch:
            directory = Path(scratch)
            selected, config = directory / name, directory / "blackout.json"
            selected.write_bytes(raw)
            config.write_bytes(world.canonical_json)
            virtualenv = directory / "venv" if install_venv is None else install_venv.absolute()
            identity = None if install_venv is None else _reserve_venv(virtualenv)

            def check_destination() -> None:
                if identity is not None and _output_identity(virtualenv) != identity:
                    raise PackageVerificationError("The virtual environment directory changed during installation")

            environment = _subprocess_env(directory)
            _run_step((sys.executable, "-I", "-B", "-m", "venv", str(virtualenv)), directory, environment,
                      label="create a fresh Python venv with pip")
            check_destination()
            scripts = virtualenv / ("Scripts" if os.name == "nt" else "bin")
            suffix = ".exe" if os.name == "nt" else ""
            python = scripts / f"python{suffix}"
            _run_step((str(python), "-I", "-B", "-m", "pip", "--isolated", "--disable-pip-version-check", "--no-cache-dir",
                       "install", "--no-index", "--no-deps", "--no-compile", str(selected)), directory, environment,
                      label="install the verified wheel offline")
            check_destination()
            launcher = scripts / f"chameleon{suffix}"
            if not launcher.is_file():
                raise PackageVerificationError("The installed wheel is missing the Chameleon console launcher")
            info = launcher.lstat()
            if not _unlinked(info) or info.st_nlink != 1 or not info.st_size or launcher.resolve(strict=True) != launcher:
                raise PackageVerificationError("The installed Chameleon console launcher is linked or empty")
            package = _package_root(virtualenv)
            _check_installed_files(package, modules, workspace_assets)
            _check_installed_import(python, package, workspace_assets, directory, environment)
            # A copied console script can start another venv with identical CLI behaviour.
            runtime = json.loads(_run_installed_cli(
                launcher, ("check-install", "--venv", str(virtualenv), "--wheel-sha256", digest), directory, environment,
            ))
            expected_runtime = {"ok": True, "scope": "installed-runtime", "version": version, "wheel_sha256": digest}
            if json.dumps(runtime, sort_keys=True) != json.dumps(expected_runtime, sort_keys=True):
                raise PackageVerificationError("Installed console returned a different runtime or wheel identity")
            verified = json.loads(_run_installed_cli(launcher, ("world", "validate", str(config)), directory, environment))
            expected = {"ok": True, "world_sha256": world.sha256, "world": world.settings()}
            if json.dumps(verified, sort_keys=True) != json.dumps(expected, sort_keys=True):
                raise PackageVerificationError("Installed Chameleon returned a different Blackout configuration or digest")
            inspection = _check_application_inspection(launcher, directory, environment)
            check_destination()
        report.update({
            "scope": "verified-local-wheel-install", "runtime_verified": True,
            "installed_module_count": len(modules), "world_sha256": world.sha256,
            "application_inspection": inspection, "invalid_application_rejected": True,
        })
        if install_venv is not None:
            report["venv_retained"] = True
        return report
    except PackageVerificationError:
        raise
    except (BadZipFile, ConfigParserError, EOFError, OSError, RuntimeError, ValueError, ZlibError, csv.Error) as exc:
        raise PackageVerificationError("Could not verify the selected Chameleon wheel or its installed CLI") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("wheel", type=Path, help="Reviewed local wheel or digest-pinned core ZIP")
    parser.add_argument("--archive-only", action="count", default=0,
                        help="Check the archive without installing it or testing its runtime")
    parser.add_argument("--source-archive", action="append", nargs=3, metavar=("PATH", "COMMIT", "SHA256"),
                        help="Match the Python and license bytes in a verified Git archive (requires a wheel or ZIP digest)")
    parser.add_argument("--wheel-sha256", action="append", help="Require the independently recorded SHA-256 of the complete wheel")
    parser.add_argument("--core-zip-sha256", action="append",
                        help="Read one wheel from the current core ZIP after checking the entire ZIP digest")
    parser.add_argument("--install-venv", type=Path, action="append",
                        help="Retain the verified installation outside the checkout (requires a wheel or core ZIP digest)")
    parser.add_argument("--workspace", action="store_true", help="Match the three built workspace assets in web/dist")
    args = parser.parse_args(argv)
    try:
        if args.archive_only > 1:
            raise PackageVerificationError("Supply --archive-only at most once")
        if any(values and len(values) != 1 for values in (args.install_venv, args.wheel_sha256, args.core_zip_sha256)):
            raise PackageVerificationError("Supply each digest and installation destination at most once")
        source = None
        if args.source_archive:
            if len(args.source_archive) != 1:
                raise PackageVerificationError("Supply --source-archive at most once")
            path, commit, pin = args.source_archive[0]
            source = Path(path), commit, pin
        result = verify_package_install(args.wheel, workspace=args.workspace, archive_only=bool(args.archive_only),
                                        source_archive=source,
                                        core_zip_sha256=args.core_zip_sha256[0] if args.core_zip_sha256 else None,
                                        wheel_sha256=args.wheel_sha256[0] if args.wheel_sha256 else None,
                                        install_venv=args.install_venv[0] if args.install_venv else None)
    except PackageVerificationError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
