# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a deterministic offline initramfs for the reviewed network fixture."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.network_smoke_enrollment import MAX_ANALYSIS_PEER_BYTES, decode_analysis_peer
from chameleon.probe_profile import PROBE_KERNEL_COMMAND_LINE

from . import build_blackout_probe as probe
from . import build_blackout_smoke as runtime


FIXTURE_SHA256 = "123c5139036b523dd4801eebf775ccafd42703a6519178bae40b5a9f4283091c"
_ROOT = Path(__file__).resolve().parents[1]
_STDLIB = "usr/lib/python3.14"
_PACKAGE = f"{_STDLIB}/chameleon"
_FIXTURE = "fixture/network_smoke.py"
_SUPERVISOR = f"{_PACKAGE}/network_smoke_supervisor.py"
_PEER_FILE = "etc/chameleon/analysis-peer.v1.json"
_PAIRED_PROGRAMS = frozenset({"usr/sbin/ip"})
_KERNEL_COMMAND_LINES = {
    "zero-nic": PROBE_KERNEL_COMMAND_LINE + " chameleon.analysis=zero-nic-v1",
    "paired": PROBE_KERNEL_COMMAND_LINE + " net.ifnames=0 chameleon.analysis=paired-v1",
}
# Ubuntu Python 3.14 builds _socket in. These modules supply the network
# fixture's additional standard-library imports over the smoke supervisor.
_NETWORK_STDLIB = frozenset(f"{_STDLIB}/{name}" for name in (
    "socket.py", "http/__init__.py", "http/client.py", "urllib/__init__.py", "urllib/parse.py",
    "email/__init__.py", "email/_encoded_words.py", "email/_parseaddr.py", "email/_policybase.py",
    "email/base64mime.py", "email/charset.py", "email/encoders.py", "email/errors.py", "email/feedparser.py",
    "email/header.py", "email/iterators.py", "email/message.py", "email/parser.py", "email/quoprimime.py", "email/utils.py",
))
_MAX_MODULE_BYTES = 128 * 1024
_PROJECT_MODULES = (
    "__init__.py", "boot_artifacts.py", "config.py", "host_link_identity.py",
    "link_topology.py", "link_upper_state.py", "network_smoke_enrollment.py", "network_smoke_init.py",
    "route_netlink.py", "simulation.py", "simulator_link.py", "simulator_peer.py", "virtualization.py", "worlds.py",
)


class NetworkSmokeBuildError(probe.ProbeBuildError):
    """The reviewed network fixture image could not be assembled."""


@dataclass(frozen=True, slots=True)
class NetworkSmokeBuildReceipt:
    mode: Literal["zero-nic", "paired"]
    kernel_command_line: str
    busybox_sha256: str
    fixture_sha256: str
    init_sha256: str
    supervisor_sha256: str
    runtime_manifest_sha256: str
    runtime_files: int
    runtime_bytes: int
    archive_sha256: str
    archive_bytes: int
    peer_enrollment_sha256: str | None


def _require_unreserved_paths(expected: dict[str, str]) -> None:
    for path in expected:
        folded = path.casefold()
        if folded in (_PACKAGE, f"{_PACKAGE}.py") or folded.startswith(f"{_PACKAGE}/"):
            raise NetworkSmokeBuildError("The private runtime stage collides with the reviewed Chameleon package")


def build_network_smoke(
    busybox: Path, busybox_sha256: str, runtime_root: Path, runtime_manifest: Path, runtime_manifest_sha256: str,
    output: Path, *, peer_enrollment: Path | None = None,
) -> NetworkSmokeBuildReceipt:
    """Assemble one new zero-NIC or paired image with identical fixture bytes."""
    try:
        runtime._check_digest(busybox_sha256, "BusyBox")
        runtime._check_digest(runtime_manifest_sha256, "Network smoke runtime manifest")
        binary = probe._read_source(busybox, probe.MAX_BUSYBOX_BYTES, "BusyBox")
        if runtime._sha256(binary) != busybox_sha256:
            raise NetworkSmokeBuildError("BusyBox SHA-256 does not match")
        probe._validate_elf(binary)

        peer_raw = None
        peer_sha256 = None
        mode: Literal["zero-nic", "paired"] = "zero-nic"
        extra_programs = frozenset()
        if peer_enrollment is not None:
            peer_raw = probe._read_source(peer_enrollment, MAX_ANALYSIS_PEER_BYTES, "Analysis peer enrollment")
            peer_sha256 = decode_analysis_peer(peer_raw).sha256
            mode = "paired"
            extra_programs = _PAIRED_PROGRAMS

        manifest = probe._read_source(runtime_manifest, runtime.MAX_MANIFEST_BYTES, "Network smoke runtime manifest")
        if runtime._sha256(manifest) != runtime_manifest_sha256:
            raise NetworkSmokeBuildError("Network smoke runtime manifest SHA-256 does not match")
        expected = runtime._manifest(manifest, extra_programs=extra_programs)
        _require_unreserved_paths(expected)
        if not _NETWORK_STDLIB <= expected.keys():
            raise NetworkSmokeBuildError("The network smoke runtime omits required socket or HTTP standard-library files")
        executables = runtime._EXECUTABLES | extra_programs
        files, directories, runtime_bytes = runtime._collect_runtime(
            runtime_root, expected, max_bytes=runtime.MAX_RUNTIME_BYTES, max_file_bytes=runtime.MAX_RUNTIME_FILE_BYTES,
            executables=executables, dynamic_programs=runtime._DYNAMIC_PROGRAMS | extra_programs,
        )

        fixture = probe._read_source(_ROOT / "fixtures" / "network_smoke.py", probe.MAX_INIT_BYTES, "Network fixture")
        if runtime._sha256(fixture) != FIXTURE_SHA256:
            raise NetworkSmokeBuildError("Network fixture SHA-256 differs from the reviewed baseline")
        init = probe._read_source(_ROOT / "fixtures" / "network_smoke_init.sh", probe.MAX_INIT_BYTES, "Network smoke init")
        if not init.startswith(b"#!/bin/busybox sh\n") or not init.endswith(b"\n") or b"\r" in init or b"\0" in init:
            raise NetworkSmokeBuildError("Network smoke init requires the reviewed BusyBox shebang and LF line endings")
        supervisor = probe._read_source(
            _ROOT / "fixtures" / "blackout_smoke_supervisor.py", runtime.MAX_SUPERVISOR_BYTES, "Network smoke supervisor",
        )
        files.update({f"{_PACKAGE}/{module}": probe._read_source(
            _ROOT / "chameleon" / module, _MAX_MODULE_BYTES, "Reviewed network smoke source",
        ) for module in _PROJECT_MODULES})
        files.update({"bin/busybox": binary, "init": init, _FIXTURE: fixture, _SUPERVISOR: supervisor})
        if peer_raw is not None:
            files[_PEER_FILE] = peer_raw
        directories.update({"dev", "proc", "sys", "tmp"})
        directories.update(parent.as_posix() for name in files for parent in PurePosixPath(name).parents if parent.parts)
        archive = runtime._archive(files, directories, runtime_executables=executables, read_only=frozenset({_PEER_FILE}))
        if len(archive) >= MAX_BOOT_ARTIFACT_BYTES:
            raise NetworkSmokeBuildError("The compressed network smoke image exceeds the boot artifact byte limit")
        probe._write_new(output, archive)
        return NetworkSmokeBuildReceipt(
            mode, _KERNEL_COMMAND_LINES[mode], busybox_sha256, FIXTURE_SHA256,
            runtime._sha256(init), runtime._sha256(supervisor),
            runtime_manifest_sha256, len(expected), runtime_bytes, runtime._sha256(archive), len(archive), peer_sha256,
        )
    except NetworkSmokeBuildError:
        raise
    except (ValueError, OSError) as exc:
        raise NetworkSmokeBuildError(str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--busybox", required=True, type=Path)
    parser.add_argument("--busybox-sha256", required=True)
    parser.add_argument("--runtime-root", required=True, type=Path)
    parser.add_argument("--runtime-manifest", required=True, type=Path)
    parser.add_argument("--runtime-manifest-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--peer-enrollment", type=Path)
    args = parser.parse_args(argv)
    try:
        receipt = build_network_smoke(**vars(args))
    except NetworkSmokeBuildError as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(asdict(receipt), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
