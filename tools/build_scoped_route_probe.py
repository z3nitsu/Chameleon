# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a deterministic route qualification image for one enrolled guest."""

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.config import read_json_object
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.network_environment import NetworkEnvironmentPlan, validate_network_environment
from chameleon.probe_profile import SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE
from chameleon.scoped_route_probe_init import SCOPED_ROUTE_FILE

from . import build_blackout_probe as probe
from . import build_blackout_smoke as runtime
from . import build_network_smoke as network


_ROUTE_PATH = f"etc/chameleon/{SCOPED_ROUTE_FILE}"
_BASE_PROGRAMS = frozenset({"usr/bin/python3.14", "lib64/ld-linux-x86-64.so.2"})
_DYNAMIC_PROGRAMS = frozenset({"usr/bin/python3.14", "usr/sbin/ip"})
_REQUIRED = _BASE_PROGRAMS | {"usr/lib/python3.14/encodings/__init__.py"}
_PROJECT_MODULES = network._PROJECT_MODULES + (
    "guest_route_enrollment.py", "guest_scoped_network.py", "network_ipv4.py", "scoped_route_probe_console.py",
    "scoped_route_probe_init.py",
)


class ScopedRouteProbeBuildError(probe.ProbeBuildError):
    """The scoped route probe inputs could not be assembled."""


@dataclass(frozen=True, slots=True)
class ScopedRouteProbeReceipt:
    """Expected boot inputs and hashes for a new route probe image."""

    kernel_command_line: str
    machine_id: str
    environment_sha256: str
    routes_sha256: str
    busybox_sha256: str
    runtime_manifest_sha256: str
    init_sha256: str
    archive_sha256: str
    archive_bytes: int


def build_scoped_route_probe(
    busybox: Path, busybox_sha256: str, runtime_root: Path, runtime_manifest: Path, runtime_manifest_sha256: str,
    output: Path, *, environment: NetworkEnvironmentPlan, machine_id: str, guest_mac: str,
) -> ScopedRouteProbeReceipt:
    """Compile one machine's route enrollment and write a new initramfs."""
    try:
        routes = compile_scoped_guest_routes(environment, machine_id, guest_mac)
        runtime._check_digest(busybox_sha256, "BusyBox")
        runtime._check_digest(runtime_manifest_sha256, "Scoped route runtime manifest")
        binary = probe._read_source(busybox, probe.MAX_BUSYBOX_BYTES, "BusyBox")
        if runtime._sha256(binary) != busybox_sha256:
            raise ScopedRouteProbeBuildError("BusyBox SHA-256 does not match")
        probe._validate_elf(binary)

        manifest = probe._read_source(runtime_manifest, runtime.MAX_MANIFEST_BYTES, "Scoped route runtime manifest")
        if runtime._sha256(manifest) != runtime_manifest_sha256:
            raise ScopedRouteProbeBuildError("The scoped route runtime manifest SHA-256 does not match")
        expected = runtime._manifest(manifest, extra_programs=network._PAIRED_PROGRAMS, required=_REQUIRED)
        network._require_unreserved_paths(expected)
        if "usr/bin/strace" in expected:
            raise ScopedRouteProbeBuildError("The scoped route runtime contains an unsupported program")
        executables = _BASE_PROGRAMS | network._PAIRED_PROGRAMS
        files, directories, _ = runtime._collect_runtime(
            runtime_root, expected, max_bytes=runtime.MAX_RUNTIME_BYTES, max_file_bytes=runtime.MAX_RUNTIME_FILE_BYTES,
            executables=executables, dynamic_programs=_DYNAMIC_PROGRAMS,
        )
        init = probe._read_source(
            network._ROOT / "fixtures" / "network_smoke_init.sh", probe.MAX_INIT_BYTES, "Scoped route init",
        )
        if not init.startswith(b"#!/bin/busybox sh\n") or not init.endswith(b"\n") or b"\r" in init or b"\0" in init:
            raise ScopedRouteProbeBuildError("The scoped route init requires the reviewed BusyBox shebang and LF line endings")
        files.update({f"{network._PACKAGE}/{module}": probe._read_source(
            network._ROOT / "chameleon" / module, network._MAX_MODULE_BYTES, "Reviewed scoped route source",
        ) for module in _PROJECT_MODULES})
        files.update({"bin/busybox": binary, "init": init, _ROUTE_PATH: routes.canonical_json})
        directories.update({"dev", "proc", "sys", "tmp"})
        directories.update(str(parent) for name in files for parent in PurePosixPath(name).parents if parent.parts)
        archive = runtime._archive(files, directories, runtime_executables=executables, read_only=frozenset({_ROUTE_PATH}))
        if len(archive) >= MAX_BOOT_ARTIFACT_BYTES:
            raise ScopedRouteProbeBuildError("The compressed route probe image exceeds the boot artifact byte limit")
        probe._write_new(output, archive)
        return ScopedRouteProbeReceipt(
            SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE, routes.machine_id, routes.environment_sha256, routes.sha256,
            busybox_sha256, runtime_manifest_sha256, runtime._sha256(init), runtime._sha256(archive), len(archive),
        )
    except ScopedRouteProbeBuildError:
        raise
    except (ValueError, OSError) as exc:
        raise ScopedRouteProbeBuildError(str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--busybox", required=True, type=Path)
    parser.add_argument("--busybox-sha256", required=True)
    parser.add_argument("--runtime-root", required=True, type=Path)
    parser.add_argument("--runtime-manifest", required=True, type=Path)
    parser.add_argument("--runtime-manifest-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--environment", required=True, type=Path)
    parser.add_argument("--machine-id", required=True)
    parser.add_argument("--guest-mac", required=True)
    args = parser.parse_args(argv)
    try:
        inputs = vars(args)
        inputs["environment"] = validate_network_environment(read_json_object(args.environment))
        receipt = build_scoped_route_probe(**inputs)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(asdict(receipt), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
