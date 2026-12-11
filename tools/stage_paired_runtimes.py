# SPDX-License-Identifier: GPL-3.0-or-later
"""Stage the reviewed Linux package inputs for both paired images."""

from __future__ import annotations

import argparse
from collections import deque
from contextlib import ExitStack
from itertools import islice
import os
from pathlib import Path
import stat
import sys

from chameleon.boot_artifacts import BootArtifactError, _check_chain, _directory_chain, _entry_stat, _linux_flags, _state
from chameleon.evidence_manifest import canonical_json
from chameleon.simulator_boot import MAX_SIMULATOR_BOOT_BYTES, decode_simulator_boot

from . import build_blackout_smoke as runtime
from . import build_network_smoke as analysis
from . import build_simulator_image as simulator
from .build_blackout_probe import ProbeBuildError, _read_source, _write_new
from .runtime_elf_dependencies import elf_dependencies
from .scoped_image_set_output import create_image_set_output, publish_image_set_marker


_LIBRARY_DIR = "usr/lib/x86_64-linux-gnu"
_STDLIB_DIR = "usr/lib/python3.14"
_IP = "usr/sbin/ip"
_TC = "usr/sbin/tc"
_LOADER_NAME = "ld-linux-x86-64.so.2"
_PROVIDER_PATHS = dict(zip(("coredns", "nginx"), simulator._PROVIDER_FILES, strict=True))
_EXCLUDED_STDLIB = frozenset({"__pycache__", "site-packages", "dist-packages", "chameleon", "sitecustomize.py", "usercustomize.py"})
# Bound ignored directory entries as well as files selected for staging.
_MAX_STDLIB_ENTRIES = 4 * runtime.MAX_RUNTIME_FILES
_MAX_STDLIB_DEPTH = 12


class PairedRuntimeStageError(ProbeBuildError):
    """The package source or a completed runtime stage could not be verified."""


def _checked_source(
    path: Path, *, maximum: int, owner_uid: int, source_root: Path | None = None, alias_roots: tuple[Path, ...] = (),
) -> bytes:
    path = path.absolute()
    if ".." in path.parts:
        raise PairedRuntimeStageError("Runtime sources require canonical paths")
    flags, _ = _linux_flags()
    with ExitStack() as stack:
        parent = _directory_chain(path.parent.as_posix(), owner_uid, flags, stack)
        original = _entry_stat(path.name, parent[-1].fd)
        if original.st_uid != owner_uid:
            raise PairedRuntimeStageError("A runtime source differs from its reviewed owner")
        if stat.S_ISLNK(original.st_mode):
            if not alias_roots or source_root is None:
                raise PairedRuntimeStageError("A runtime source cannot use an alias at this path")
            link = Path(os.readlink(path.name, dir_fd=parent[-1].fd))
            # Parent steps are safe only as a prefix, before any new path component.
            first_child = next((index for index, part in enumerate(link.parts) if part != ".."), len(link.parts))
            if ".." in link.parts[first_child:]:
                raise PairedRuntimeStageError("A runtime source alias has ambiguous parent traversal")
            target = source_root.joinpath(*link.parts[1:]) if link.is_absolute() else path.parent / link
            target = Path(os.path.normpath(target))
            if not any(target.is_relative_to(root) for root in alias_roots):
                raise PairedRuntimeStageError("A runtime source alias leaves the reviewed package paths")
            if target.is_relative_to(source_root / _STDLIB_DIR) and not _reviewed_python_file(target.relative_to(source_root)):
                raise PairedRuntimeStageError("A Python source alias leaves the reviewed standard library files")
            target_parent = _directory_chain(target.parent.as_posix(), owner_uid, flags, stack)
            identity = _entry_stat(target.name, target_parent[-1].fd)
        else:
            target, target_parent, identity = path, parent, original
        if identity.st_uid != owner_uid or identity.st_mode & 0o022:
            raise PairedRuntimeStageError("A runtime source must be protected and owned by the reviewed package owner")
        data = runtime._read_runtime_file(target, target_parent[-1].fd, identity, maximum)
        for file, chain, observed in ((target, target_parent, identity), (path, parent, original)):
            if _state(_entry_stat(file.name, chain[-1].fd), exact=True) != _state(observed, exact=True):
                raise PairedRuntimeStageError("A runtime source changed during inspection")
            _check_chain(chain)
        return data


def _reviewed_python_file(relative: Path) -> bool:
    return (
        not _EXCLUDED_STDLIB.intersection(relative.parts)
        and runtime._is_runtime_path(relative.as_posix())
    )


def _python_sources(source: Path, owner_uid: int) -> tuple[str, ...]:
    flags, _ = _linux_flags()
    found = []
    remaining = _MAX_STDLIB_ENTRIES

    def visit(directory: Path, depth: int) -> None:
        nonlocal remaining
        if depth > _MAX_STDLIB_DEPTH:
            raise PairedRuntimeStageError("The Python source inventory exceeds its directory depth limit")
        with ExitStack() as stack:
            chain = _directory_chain(directory.as_posix(), owner_uid, flags, stack)
            with os.scandir(chain[-1].fd) as entries:
                members = sorted(islice(entries, remaining + 1), key=lambda entry: entry.name)
                remaining -= len(members)
                if remaining < 0:
                    raise PairedRuntimeStageError("The Python source inventory exceeds its entry limit")
                for entry in members:
                    if entry.name in _EXCLUDED_STDLIB:
                        continue
                    candidate = directory / entry.name
                    if entry.is_dir(follow_symlinks=False):
                        visit(candidate, depth + 1)
                    elif _reviewed_python_file(candidate.relative_to(source)):
                        found.append(candidate.relative_to(source).as_posix())
            _check_chain(chain)

    visit(source / _STDLIB_DIR, 0)
    return tuple(found)


def _source_path(source: Path, name: str) -> tuple[Path, tuple[Path, ...]]:
    if name == runtime._LOAD_PATH:
        return source / _LIBRARY_DIR / _LOADER_NAME, (source / _LIBRARY_DIR,)
    if name.startswith(_STDLIB_DIR + "/"):
        return source / name, (source / _STDLIB_DIR,)
    if name == _IP:
        return source / name, (source / "usr/bin", source / "usr/sbin")
    if name.startswith(_LIBRARY_DIR + "/"):
        return source / name, (source / _LIBRARY_DIR,)
    return source / name, ()


def _collect_role(
    common: tuple[str, ...], providers: dict[str, tuple[Path, str]], source: Path, owner_uid: int,
    snapshots: dict[str, tuple[bytes, tuple[str, ...], str]], *, simulator_role: bool,
) -> tuple[dict[str, str], bytes, int]:
    platform_programs = simulator._NETWORK_PROGRAMS if simulator_role else analysis._PAIRED_PROGRAMS
    role_providers = providers if simulator_role else {}
    base_programs = simulator._PROGRAMS if simulator_role else runtime._EXECUTABLES
    executables = base_programs | platform_programs | role_providers.keys()
    dynamic_programs = executables - {runtime._LOAD_PATH, _PROVIDER_PATHS["coredns"]}
    max_file = simulator.MAX_RUNTIME_FILE_BYTES if simulator_role else runtime.MAX_RUNTIME_FILE_BYTES
    max_total = simulator.MAX_RUNTIME_BYTES if simulator_role else runtime.MAX_RUNTIME_BYTES
    pending = deque((*common, *sorted(executables)))
    queued = set(pending)
    manifest: dict[str, str] = {}
    size = 0

    # Visit each dependency once, including mutually dependent system libraries.
    while pending:
        name = pending.popleft()
        if len(manifest) >= runtime.MAX_RUNTIME_FILES or (
            name not in role_providers and not runtime._is_runtime_path(name, extra_programs=platform_programs)
        ):
            raise PairedRuntimeStageError("The runtime closure exceeds its file limit or contains an unsupported path")
        if name not in snapshots:
            try:
                if name in role_providers:
                    path, reviewed_pin = role_providers[name]
                    provider_owner = path.lstat().st_uid
                    if provider_owner not in (0, os.geteuid()):
                        raise PairedRuntimeStageError("A simulator provider must be owned by root or the operator")
                    data = _checked_source(path, maximum=max_file, owner_uid=provider_owner)
                else:
                    path, alias_roots = _source_path(source, name)
                    reviewed_pin = None
                    data = _checked_source(
                        path, maximum=max_file, owner_uid=owner_uid, source_root=source, alias_roots=alias_roots,
                    )
            except (OSError, BootArtifactError, ProbeBuildError) as exc:
                raise PairedRuntimeStageError(f"Could not stage runtime input {name}. {exc}") from exc
            pin = runtime._sha256(data)
            if reviewed_pin is not None and pin != reviewed_pin:
                raise PairedRuntimeStageError(f"The SHA-256 of {name} differs from the simulator boot enrollment")
            dependencies = () if name.endswith(".py") else elf_dependencies(
                name, data, executables=frozenset(executables), dynamic_programs=frozenset(dynamic_programs),
            )
            snapshots[name] = (data, dependencies, pin)
        data, dependencies, manifest[name] = snapshots[name]
        size += len(data)
        if len(data) > max_file or size > max_total:
            raise PairedRuntimeStageError("The runtime closure exceeds its role byte limits")
        for library in dependencies:
            dependency = f"{_LIBRARY_DIR}/{library}"
            if library != _LOADER_NAME and dependency not in queued:
                if len(queued) >= runtime.MAX_RUNTIME_FILES:
                    raise PairedRuntimeStageError("The runtime closure exceeds its file limit")
                queued.add(dependency)
                pending.append(dependency)

    manifest_data = canonical_json({"version" if simulator_role else "schema_version": 1, "files": manifest}) + b"\n"
    if len(manifest_data) > runtime.MAX_MANIFEST_BYTES:
        raise PairedRuntimeStageError("The staged runtime manifest exceeds its byte limit")
    if simulator_role:
        simulator._runtime_files(
            manifest_data, {name: pin for name, (_, pin) in role_providers.items()}, simulator._NETWORK_PROGRAMS,
        )
        if simulator._IPADDRESS not in manifest:
            raise PairedRuntimeStageError("The simulator runtime omits ipaddress.py")
    else:
        required = runtime._REQUIRED | analysis._NETWORK_STDLIB | {simulator._IPADDRESS}
        runtime._manifest(manifest_data, extra_programs=analysis._PAIRED_PROGRAMS, required=required)
        analysis._require_unreserved_paths(manifest)
    return manifest, manifest_data, size


def stage_paired_runtimes(
    *, source_root: Path, boot_enrollment: Path, output: Path, coredns: Path | None = None, nginx: Path | None = None,
) -> dict[str, object]:
    """Stage both roles without executing their binaries or consulting the host loader."""
    if sys.platform != "linux":
        raise PairedRuntimeStageError("Runtime package staging requires Linux with anchored file operations")
    try:
        source = source_root.absolute()
        output = output.absolute()
        if source.resolve(strict=True) != source or ".." in source.parts:
            raise PairedRuntimeStageError("The reviewed package tree requires a canonical source root")
        flags, _ = _linux_flags()
        with ExitStack() as stack:
            owner_uid = source.lstat().st_uid
            if owner_uid not in (0, os.geteuid()):
                raise PairedRuntimeStageError("The source root must be owned by root or the operator")
            _directory_chain(source.as_posix(), owner_uid, flags, stack)
        if any(output.is_relative_to(source / name) for name in ("usr", "lib", "lib64")):
            raise PairedRuntimeStageError("The output must be outside the reviewed package directories")
        if os.path.lexists(output):
            raise PairedRuntimeStageError("The runtime stage output must be a new directory")
        boot = decode_simulator_boot(_read_source(boot_enrollment, MAX_SIMULATOR_BOOT_BYTES, "Simulator boot enrollment"))
        providers = {}
        for role, path, pin in (
            ("coredns", coredns, boot.pins.dns_sha256), ("nginx", nginx, boot.pins.http_sha256),
        ):
            if (path is None) != (pin is None):
                raise PairedRuntimeStageError(f"Supply {role} exactly when the enrolled world enables it")
            if path is not None and pin is not None:
                providers[_PROVIDER_PATHS[role]] = (path, pin)

        python_sources = _python_sources(source, owner_uid)
        snapshots: dict[str, tuple[bytes, tuple[str, ...], str]] = {}
        roles = {
            role: _collect_role(python_sources, providers, source, owner_uid, snapshots, simulator_role=role == "simulator")
            for role in ("analysis", "simulator")
        }
        directory = create_image_set_output(output)
        role_records = {}
        for role, (files, manifest, size) in roles.items():
            root = directory / f"{role}-runtime"
            root.mkdir(mode=0o700)
            for name in sorted(files):
                destination = root / name
                destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                _write_new(destination, snapshots[name][0])
            _write_new(directory / f"{role}-manifest.json", manifest)
            role_records[role] = {"manifest_sha256": runtime._sha256(manifest), "files": len(files), "bytes": size}
        result = {
            "schema_version": 1, "scope": "paired-runtime-stages", "simulator_boot_sha256": boot.sha256, "roles": role_records,
        }
        publish_image_set_marker(directory, canonical_json(result) + b"\n")
        return result
    except PairedRuntimeStageError:
        raise
    except (OSError, ValueError) as exc:
        raise PairedRuntimeStageError(str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", required=True, type=Path, help="Reviewed x86-64 Linux package filesystem")
    parser.add_argument("--boot-enrollment", required=True, type=Path, help="Canonical simulator boot enrollment")
    parser.add_argument("--coredns", type=Path, help="Reviewed CoreDNS binary when enrolled")
    parser.add_argument("--nginx", type=Path, help="Reviewed NGINX binary when enrolled")
    parser.add_argument("--output", required=True, type=Path, help="New directory beneath a protected parent")
    try:
        result = stage_paired_runtimes(**vars(parser.parse_args(argv)))
    except PairedRuntimeStageError as exc:
        parser.exit(1, f"{exc}\n")
    sys.stdout.buffer.write(canonical_json(result) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
