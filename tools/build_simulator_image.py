# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the simulator's offline zero-NIC qualification initramfs."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.config import decode_json_object
from chameleon.simulator_boot import MAX_SIMULATOR_BOOT_BYTES, decode_simulator_boot

from . import build_blackout_probe as probe
from . import build_blackout_smoke as runtime


MAX_RUNTIME_BYTES = 128 * 1024 * 1024
MAX_RUNTIME_FILE_BYTES = 96 * 1024 * 1024
_MAX_MODULE_BYTES = 128 * 1024
_ROOT = Path(__file__).resolve().parents[1]
_STDLIB = PurePosixPath("usr/lib/python3.14")
_PACKAGE = _STDLIB / "chameleon"
_BOOT_FILE = "etc/chameleon/simulator-boot.v1.json"
_PROGRAMS = frozenset({"usr/bin/python3.14", "lib64/ld-linux-x86-64.so.2"})
_REQUIRED = _PROGRAMS | {"usr/lib/python3.14/encodings/__init__.py"}
_PROVIDER_FILES = ("usr/bin/coredns", "usr/sbin/nginx")
_PROJECT_MODULES = (
    "__init__.py", "boot_artifacts.py", "config.py", "console_capture.py", "controller.py", "events.py",
    "evidence_manifest.py", "host_link_identity.py", "link_topology.py", "link_upper_state.py", "pcap.py",
    "route_netlink.py", "simulation.py", "simulator_boot.py", "simulator_dns.py", "simulator_entry.py",
    "simulator_guest.py", "simulator_http.py", "simulator_init.py", "simulator_link.py", "simulator_listeners.py",
    "simulator_local_probe.py", "simulator_local_route.py", "simulator_provider.py", "simulator_readiness.py",
    "simulator_service_plan.py", "simulator_supervisor.py", "virtlogd.py", "virtualization.py", "worlds.py",
)


class SimulatorImageBuildError(probe.ProbeBuildError):
    """The reviewed simulator files cannot be assembled into an image."""


@dataclass(frozen=True, slots=True)
class SimulatorImageReceipt:
    busybox_sha256: str
    runtime_manifest_sha256: str
    enrollment_sha256: str
    init_sha256: str
    runtime_files: int
    runtime_bytes: int
    archive_sha256: str
    archive_bytes: int


def _runtime_files(data: bytes, provider_pins: dict[str, str]) -> dict[str, str]:
    manifest = decode_json_object(data)
    files = manifest.get("files")
    if (
        manifest.keys() != {"version", "files"} or type(manifest["version"]) is not int or manifest["version"] != 1
        or type(files) is not dict or not 1 <= len(files) <= runtime.MAX_RUNTIME_FILES
    ):
        raise SimulatorImageBuildError("Unsupported simulator runtime manifest")
    required = _REQUIRED | provider_pins.keys()
    for path, digest in files.items():
        if path in provider_pins:
            if digest != provider_pins[path]:
                raise SimulatorImageBuildError("Simulator provider digest differs from the boot enrollment")
        elif (
            path in _PROVIDER_FILES or path == "usr/bin/strace"
            or PurePosixPath(path).is_relative_to(_PACKAGE) or not runtime._is_runtime_path(path)
        ):
            raise SimulatorImageBuildError("A staged path is outside the reviewed simulator runtime layout")
        runtime._check_digest(digest, "Simulator runtime file")
    if not required <= files.keys():
        raise SimulatorImageBuildError("The simulator runtime manifest omits a required program or encoding package")
    if len({path.casefold() for path in files}) != len(files):
        raise SimulatorImageBuildError("The simulator runtime manifest contains a case-folding path collision")
    return files


def build_simulator_image(
    busybox: Path, busybox_sha256: str, runtime_root: Path, runtime_manifest: Path, runtime_manifest_sha256: str,
    boot_enrollment: Path, output: Path,
) -> SimulatorImageReceipt:
    """Write one new deterministic image from reviewed local files and enrolled digests."""
    try:
        runtime._check_digest(busybox_sha256, "BusyBox")
        runtime._check_digest(runtime_manifest_sha256, "Simulator runtime manifest")
        binary = probe._read_source(busybox, probe.MAX_BUSYBOX_BYTES, "BusyBox")
        if runtime._sha256(binary) != busybox_sha256:
            raise SimulatorImageBuildError("BusyBox SHA-256 does not match")
        probe._validate_elf(binary)

        raw = probe._read_source(boot_enrollment, MAX_SIMULATOR_BOOT_BYTES, "Simulator boot enrollment")
        enrollment = decode_simulator_boot(raw)
        provider_pins = {
            path: digest
            for path, digest in zip(_PROVIDER_FILES, (enrollment.pins.dns_sha256, enrollment.pins.http_sha256), strict=True)
            if digest is not None
        }
        manifest = probe._read_source(runtime_manifest, runtime.MAX_MANIFEST_BYTES, "Simulator runtime manifest")
        if runtime._sha256(manifest) != runtime_manifest_sha256:
            raise SimulatorImageBuildError("Simulator runtime manifest SHA-256 does not match")
        expected = _runtime_files(manifest, provider_pins)
        executables = _PROGRAMS | provider_pins.keys()
        dynamic_programs = frozenset({"usr/bin/python3.14", "usr/sbin/nginx"})
        files, directories, total = runtime._collect_runtime(
            runtime_root, expected, max_bytes=MAX_RUNTIME_BYTES, max_file_bytes=MAX_RUNTIME_FILE_BYTES,
            executables=frozenset(executables), dynamic_programs=dynamic_programs,
        )

        init = probe._read_source(_ROOT / "fixtures" / "simulator_guest_init.sh", probe.MAX_INIT_BYTES, "Simulator init")
        if not init.startswith(b"#!/bin/busybox sh\n") or not init.endswith(b"\n") or b"\r" in init or b"\0" in init:
            raise SimulatorImageBuildError("Simulator init requires the reviewed BusyBox shebang and LF line endings")
        files.update({str(_PACKAGE / module): probe._read_source(
            _ROOT / "chameleon" / module, _MAX_MODULE_BYTES, "Reviewed simulator source",
        ) for module in _PROJECT_MODULES})
        files.update({"bin/busybox": binary, "init": init, _BOOT_FILE: raw})
        directories.update({"dev", "proc", "sys", "run", "run/chameleon"})
        directories.update(str(parent) for file in files for parent in PurePosixPath(file).parents if parent.parts)
        image = runtime._archive(
            files, directories, runtime_executables=frozenset(executables), read_only=frozenset({_BOOT_FILE}),
        )
        if len(image) >= MAX_BOOT_ARTIFACT_BYTES:
            raise SimulatorImageBuildError("The compressed simulator image exceeds the boot artifact byte limit")
        probe._write_new(output, image)
        return SimulatorImageReceipt(
            busybox_sha256, runtime_manifest_sha256, enrollment.sha256, runtime._sha256(init),
            len(expected), total, runtime._sha256(image), len(image),
        )
    except SimulatorImageBuildError:
        raise
    except (ValueError, OSError) as exc:
        raise SimulatorImageBuildError(str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--busybox", required=True, type=Path)
    parser.add_argument("--busybox-sha256", required=True)
    parser.add_argument("--runtime-root", required=True, type=Path)
    parser.add_argument("--runtime-manifest", required=True, type=Path)
    parser.add_argument("--runtime-manifest-sha256", required=True)
    parser.add_argument("--boot-enrollment", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        receipt = build_simulator_image(**vars(args))
    except SimulatorImageBuildError as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(asdict(receipt), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
