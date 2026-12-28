# SPDX-License-Identifier: GPL-3.0-or-later
"""Build an offline wheel in an isolated staging directory.

SOURCE_DATE_EPOCH controls wheel timestamps and defaults to 315532800
(1980-01-01 UTC).
"""

from __future__ import annotations

import argparse
from hashlib import sha256
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import is_zipfile


_ROOT = Path(__file__).resolve().parents[1]
_METADATA = ("pyproject.toml", "README.md", "LICENSE")
_WORKSPACE = ("workspace.html", "workspace.css", "workspace.js")
# Exact LF-terminated web/licenses/react-MIT.txt shared by React, React DOM and Scheduler.
_RUNTIME_NOTICE_SHA256 = "da6d3703ed11cbe42bd212c725957c98da23cbff1998c05fa4b3d976d1a58e93"
_MODULE = re.compile(r"chameleon/[a-zA-Z_][a-zA-Z0-9_]*\.py")
_REQUIRED = {*_METADATA, "chameleon/__init__.py", "chameleon/__main__.py"}
_MAX_INDEX_BYTES = 1024 * 1024
_MAX_FILE_BYTES = 4 * 1024 * 1024
_WHEEL_NAME = re.compile(r"chameleon_research-[a-zA-Z0-9_.+]{1,64}-py3-none-any\.whl")
_DEFAULT_WHEEL_EPOCH = "315532800"  # 1980-01-01 00:00:00 UTC
_MAX_WHEEL_EPOCH = 4354819199  # 2107-12-31 23:59:59 UTC, the final ZIP year


class PackageBuildError(ValueError):
    """The input selection, offline build or wheel publication failed."""


def _index(source: Path) -> bytes:
    try:
        # Windows can drop empty values from the native environment on restoration.
        # Git requires a value for every numbered configuration key, even an empty one.
        result = subprocess.run(
            ("git", "ls-files", "--stage", "-z", "--", *_METADATA, "chameleon"), cwd=source,
            env=os.environ.copy(), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=20, check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PackageBuildError("Could not list the tracked package inputs with Git") from exc
    return result.stdout


def _tracked_files(source: Path) -> tuple[str, ...]:
    index = _index(source)
    if len(index) > _MAX_INDEX_BYTES or not index.endswith(b"\0"):
        raise PackageBuildError("The tracked package input list is empty, incomplete or oversized")
    selected: set[str] = set()
    for row in index[:-1].split(b"\0"):
        info, separator, path = row.partition(b"\t")
        if not separator:
            raise PackageBuildError("Git returned a malformed tracked package input")
        name = os.fsdecode(path)
        if name not in _METADATA and not _MODULE.fullmatch(name):
            if name.startswith("chameleon/") and name.endswith(".py"):
                raise PackageBuildError("The wheel expects Python modules directly inside the chameleon package")
            continue
        fields = info.split(b" ")
        if len(fields) != 3 or fields[0] not in (b"100644", b"100755") or fields[2] != b"0" or name in selected:
            raise PackageBuildError("A package input is linked, unmerged or duplicated in Git")
        selected.add(name)
    if not _REQUIRED <= selected:
        raise PackageBuildError("Track pyproject.toml, README.md, LICENSE and the chameleon entry points before building")
    return tuple(sorted(selected))


def _unlinked(info: os.stat_result) -> bool:
    return not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT


def _file_identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size


def _file_snapshot(info: os.stat_result) -> tuple[int, ...]:
    return *_file_identity(info), info.st_mtime_ns, info.st_ctime_ns


def _read_input(source: Path, *, nonempty: bool = False) -> bytes:
    try:
        declared = source.lstat()
        if (
            not stat.S_ISREG(declared.st_mode) or not _unlinked(declared) or declared.st_nlink != 1
            or source.resolve(strict=True) != source or not int(nonempty) <= declared.st_size <= _MAX_FILE_BYTES
        ):
            raise PackageBuildError("Package inputs must be bounded regular files at their original paths")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(source, flags), "rb") as stream:
            opened = os.fstat(stream.fileno())
            if _file_identity(opened) != _file_identity(declared):
                raise PackageBuildError("A package input changed while opening")
            data = stream.read(_MAX_FILE_BYTES + 1)
            if (
                len(data) != opened.st_size or _file_snapshot(os.fstat(stream.fileno())) != _file_snapshot(opened)
                or _file_snapshot(source.lstat()) != _file_snapshot(declared) or source.resolve(strict=True) != source
            ):
                raise PackageBuildError("A package input changed while reading")
        return data
    except (OSError, RuntimeError) as exc:
        raise PackageBuildError(f"Could not read package input {source.name}") from exc


def _has_runtime_notice(script: bytes) -> bool:
    """Check the whole final license comment, independently of the built asset digest."""
    program, marker, footer = script.rpartition(b"\n/*\n")
    if not marker or not program.strip() or not footer.endswith(b"\n*/\n"):
        return False
    return sha256(footer.removesuffix(b"*/\n")).hexdigest() == _RUNTIME_NOTICE_SHA256


def _copy_file(source: Path, destination: Path, *, nonempty: bool = False) -> bytes:
    data = _read_input(source, nonempty=nonempty)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        if os.name == "posix":
            destination.chmod(0o644)
    except (OSError, RuntimeError) as exc:
        raise PackageBuildError(f"Could not stage package input {source.name}") from exc
    return data


def _stage_project(source: Path, project: Path, *, workspace: bool) -> None:
    for path in _tracked_files(source):
        _copy_file(source / path, project / path)
    if workspace:
        for asset in _WORKSPACE:
            original = source / "web" / "dist" / asset
            try:
                data = _copy_file(original, project / "chameleon" / "_workspace" / asset, nonempty=True)
            except PackageBuildError as exc:
                raise PackageBuildError("Build all three regular browser workspace assets before packaging with --workspace") from exc
            if asset == "workspace.js" and not _has_runtime_notice(data):
                raise PackageBuildError("Rebuild the workspace with the complete reviewed runtime MIT license notice")


def _output_identity(output: Path) -> tuple[int, int]:
    try:
        info = output.lstat()
        if (
            not stat.S_ISDIR(info.st_mode) or not _unlinked(info) or output.resolve(strict=True) != output
            or (os.name == "posix" and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o022))
        ):
            raise PackageBuildError("Wheel output must be an unlinked directory owned by the caller and protected from other writers")
        return info.st_dev, info.st_ino
    except (OSError, RuntimeError) as exc:
        raise PackageBuildError("Wheel output must be an existing protected directory") from exc


def _wheel_epoch() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH", _DEFAULT_WHEEL_EPOCH)
    if re.fullmatch(r"[0-9]{1,20}", epoch) is None or int(epoch) > _MAX_WHEEL_EPOCH:
        raise PackageBuildError("SOURCE_DATE_EPOCH must be decimal UTC seconds from 0 through 4354819199")
    return epoch


def _run_pip(project: Path, artifacts: Path) -> None:
    scratch = str(project.parent)
    environment = {
        **os.environ, "PIP_CONFIG_FILE": os.devnull, "TMPDIR": scratch, "TEMP": scratch, "TMP": scratch,
        "SOURCE_DATE_EPOCH": _wheel_epoch(),
    }
    # Setuptools adds its own files and stores their modes in the wheel.
    process_options = {"umask": 0o022} if os.name == "posix" else {}
    # Reserve stdout for the final wheel path printed by main().
    try:
        subprocess.run(
            (
                sys.executable, "-I", "-B", "-m", "pip", "--isolated", "--disable-pip-version-check", "--no-cache-dir",
                "wheel", "--no-index", "--no-deps", "--no-build-isolation", "--wheel-dir", str(artifacts), ".",
            ),
            cwd=project, env=environment, stdin=subprocess.DEVNULL,
            stdout=sys.stderr, stderr=sys.stderr,
            timeout=180, check=True, **process_options,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PackageBuildError("Offline wheel build failed using the installed build tools") from exc


def build_package(wheel_dir: Path, *, workspace: bool = False) -> Path:
    """Build from the tracked working files and publish exactly one new wheel."""
    output = wheel_dir.absolute()
    identity = _output_identity(output)
    try:
        # Setuptools creates nested build and metadata directories below src.
        with TemporaryDirectory(prefix=".w", dir=output) as temporary:
            root = Path(temporary)
            project, artifacts = root / "src", root / "out"
            project.mkdir()
            artifacts.mkdir()
            _stage_project(_ROOT, project, workspace=workspace)
            _run_pip(project, artifacts)
            wheels = tuple(artifacts.iterdir())
            if len(wheels) != 1 or not _WHEEL_NAME.fullmatch(wheels[0].name):
                raise PackageBuildError("Offline build did not produce exactly one Chameleon wheel")
            wheel = wheels[0]
            info = wheel.lstat()
            if not stat.S_ISREG(info.st_mode) or not _unlinked(info) or not is_zipfile(wheel):
                raise PackageBuildError("Offline build produced an invalid wheel file")
            if _output_identity(output) != identity:
                raise PackageBuildError("The wheel output directory changed during the build")
            final = output / wheel.name
            try:
                # Windows rename fails if the destination exists. On POSIX a
                # hard link gives the same no-replacement transition.
                if os.name == "nt":
                    os.rename(wheel, final)
                else:
                    os.link(wheel, final)
            except FileExistsError as exc:
                raise PackageBuildError("The destination wheel already exists") from exc
            return final
    except OSError as exc:
        raise PackageBuildError("Could not publish the complete wheel in the selected directory") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel-dir", required=True, type=Path, help="Existing protected destination directory")
    parser.add_argument("--workspace", action="store_true", help="Include the three prebuilt browser assets from web/dist")
    args = parser.parse_args(argv)
    try:
        wheel = build_package(args.wheel_dir, workspace=args.workspace)
    except PackageBuildError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(wheel)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
