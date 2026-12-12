# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a deterministic offline initramfs for the reviewed network fixture."""

from __future__ import annotations

import argparse
import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Literal

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.network_smoke_enrollment import (
    DNS_QDISC_SIMULATOR_NEIGHBOR_FILE, MAX_ANALYSIS_PEER_BYTES, NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256, NETWORK_SMOKE_FILES_FIXTURE_SHA256,
    NETWORK_SMOKE_FIXTURE_SHA256 as FIXTURE_SHA256, NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256, NetworkSmokeBuildReceipt,
    NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE, SimulatorNeighborEnrollment, decode_analysis_peer,
)
from chameleon.probe_profile import NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE, NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE
from chameleon.simulator_peer_enrollment import MAX_SIMULATOR_PEER_BYTES, decode_simulator_peer

from . import build_blackout_probe as probe
from . import build_blackout_smoke as runtime


_ROOT = Path(__file__).resolve().parents[1]
_STDLIB = "usr/lib/python3.14"
_PACKAGE = f"{_STDLIB}/chameleon"
_FIXTURE = "fixture/network_smoke.py"
_FILES_FIXTURE = "fixture/network_smoke_files.py"
_MEASUREMENT_FIXTURE = "fixture/paired_dns_measurement.py"
_DNS_QDISC_FIXTURE = "fixture/paired_dns_qdisc_measurement.py"
_DNS_GUEST_WORKLOAD = f"{_PACKAGE}/paired_dns_guest_workload.py"
_FIXTURE_SOURCES = {
    "v1": (_FIXTURE, FIXTURE_SHA256),
    "v2": (_FIXTURE, FIXTURE_SHA256),
    "dns-measurement": (_MEASUREMENT_FIXTURE, NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256),
    "dns-qdisc": (_DNS_QDISC_FIXTURE, NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256),
}
_FIXTURE_VERSIONS = tuple(_FIXTURE_SOURCES)
_NETWORK_PROTOCOL = f"{_PACKAGE}/network_smoke_protocol.py"
_SUPERVISOR = f"{_PACKAGE}/network_smoke_supervisor.py"
_PEER_FILE = "etc/chameleon/analysis-peer.v1.json"
_DNS_NEIGHBOR_FILE = f"etc/chameleon/{DNS_QDISC_SIMULATOR_NEIGHBOR_FILE}"
_SMOKE_NEIGHBOR_FILE = f"etc/chameleon/{NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE}"
_PAIRED_PROGRAMS = frozenset({"usr/sbin/ip"})
_KERNEL_COMMAND_LINES = {
    "zero-nic": NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE,
    "paired": NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE,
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
_MEASUREMENT_MODULES = ("network_service_wire.py", "paired_dns_measurement_protocol.py")


class NetworkSmokeBuildError(probe.ProbeBuildError):
    """The reviewed network fixture image could not be assembled."""


@dataclass(frozen=True, slots=True)
class _ProjectInput:
    member: str
    source: Path
    maximum: int
    label: str


def _analysis_project_inputs(fixture_version: str) -> tuple[_ProjectInput, ...]:
    fixture_path, _ = _FIXTURE_SOURCES[fixture_version]
    members = [_ProjectInput(
        _NETWORK_PROTOCOL if fixture_version == "v2" else fixture_path,
        _ROOT / "fixtures" / PurePosixPath(fixture_path).name, probe.MAX_INIT_BYTES, "Network fixture",
    )]
    if fixture_version == "v2":
        members.append(_ProjectInput(
            _FILES_FIXTURE, _ROOT / "fixtures" / "network_smoke_files.py", probe.MAX_INIT_BYTES, "Network filesystem fixture",
        ))
    if fixture_version == "dns-qdisc":
        members.append(_ProjectInput(
            _DNS_GUEST_WORKLOAD, _ROOT / "fixtures" / PurePosixPath(_MEASUREMENT_FIXTURE).name,
            probe.MAX_INIT_BYTES, "Paired DNS guest workload",
        ))
    members.extend((
        _ProjectInput("init", _ROOT / "fixtures" / "network_smoke_init.sh", probe.MAX_INIT_BYTES, "Network smoke init"),
        _ProjectInput(_SUPERVISOR, _ROOT / "fixtures" / "blackout_smoke_supervisor.py",
                      runtime.MAX_SUPERVISOR_BYTES, "Network smoke supervisor"),
    ))
    modules = _PROJECT_MODULES
    if fixture_version in ("dns-measurement", "dns-qdisc"):
        modules += _MEASUREMENT_MODULES
    members.extend(_ProjectInput(
        f"{_PACKAGE}/{module}", _ROOT / "chameleon" / module, _MAX_MODULE_BYTES, "Reviewed network smoke source",
    ) for module in modules)
    return tuple(members)


def _read_project_members(
    entries: tuple[_ProjectInput, ...], snapshot: Mapping[Path, bytes] | None,
) -> dict[str, bytes]:
    files = {}
    for entry in entries:
        if snapshot is None:
            raw = probe._read_source(entry.source, entry.maximum, entry.label)
        else:
            raw = snapshot.get(entry.source)
            if type(raw) is not bytes or not 0 < len(raw) <= entry.maximum:
                raise probe.ProbeBuildError(f"{entry.label} is missing or outside its byte bounds in the project snapshot")
        files[entry.member] = raw
    return files


def _require_unreserved_paths(expected: dict[str, str]) -> None:
    for path in expected:
        folded = path.casefold()
        if folded in (_PACKAGE, f"{_PACKAGE}.py") or folded.startswith(f"{_PACKAGE}/"):
            raise NetworkSmokeBuildError("The private runtime stage collides with the reviewed Chameleon package")


def build_network_smoke(
    busybox: Path, busybox_sha256: str, runtime_root: Path, runtime_manifest: Path, runtime_manifest_sha256: str,
    output: Path, *, peer_enrollment: Path | None = None,
    fixture_version: Literal["v1", "v2", "dns-measurement", "dns-qdisc"] = "v1",
    dns_qdisc_simulator_peer: Path | None = None,
    simulator_neighbor: Path | None = None,
    _project_snapshot: Mapping[Path, bytes] | None = None,
) -> NetworkSmokeBuildReceipt:
    """Assemble one reviewed fixture version in a new zero-NIC or paired image."""
    try:
        if type(fixture_version) is not str or fixture_version not in _FIXTURE_VERSIONS:
            raise NetworkSmokeBuildError("Select one reviewed network fixture version, v1, v2, dns-measurement, or dns-qdisc")
        measurement = fixture_version in ("dns-measurement", "dns-qdisc")
        if measurement and peer_enrollment is None:
            raise NetworkSmokeBuildError("The DNS measurement image requires a paired analysis peer enrollment")
        if (fixture_version == "dns-qdisc") != (dns_qdisc_simulator_peer is not None):
            raise NetworkSmokeBuildError("The dns-qdisc fixture requires --dns-qdisc-simulator-peer and other fixtures forbid it")
        if simulator_neighbor is not None and (fixture_version != "v2" or peer_enrollment is None):
            raise NetworkSmokeBuildError("--simulator-neighbor requires a paired network smoke v2 image")
        runtime._check_digest(busybox_sha256, "BusyBox")
        runtime._check_digest(runtime_manifest_sha256, "Network smoke runtime manifest")
        binary = probe._read_source(busybox, probe.MAX_BUSYBOX_BYTES, "BusyBox")
        if runtime._sha256(binary) != busybox_sha256:
            raise NetworkSmokeBuildError("BusyBox SHA-256 does not match")
        probe._validate_elf(binary)

        peer_raw = None
        peer_sha256 = None
        neighbor = None
        mode: Literal["zero-nic", "paired"] = "zero-nic"
        extra_programs = frozenset()
        if peer_enrollment is not None:
            peer_raw = probe._read_source(peer_enrollment, MAX_ANALYSIS_PEER_BYTES, "Analysis peer enrollment")
            analysis = decode_analysis_peer(peer_raw)
            peer_sha256 = analysis.sha256
            mode = "paired"
            extra_programs = _PAIRED_PROGRAMS
            simulator_peer = simulator_neighbor if simulator_neighbor is not None else dns_qdisc_simulator_peer
            if simulator_peer is not None:
                simulator = decode_simulator_peer(probe._read_source(
                    simulator_peer, MAX_SIMULATOR_PEER_BYTES, "Simulator peer enrollment",
                ))
                if simulator.link_policy_sha256 != analysis.link_policy_sha256 or simulator.simulator_mac == analysis.analysis_mac:
                    raise NetworkSmokeBuildError("The peers require the same reviewed link and distinct guest MAC addresses")
                neighbor = SimulatorNeighborEnrollment(simulator.simulator_mac, simulator.link_policy_sha256)

        manifest = probe._read_source(runtime_manifest, runtime.MAX_MANIFEST_BYTES, "Network smoke runtime manifest")
        if runtime._sha256(manifest) != runtime_manifest_sha256:
            raise NetworkSmokeBuildError("Network smoke runtime manifest SHA-256 does not match")
        expected = runtime._manifest(manifest, extra_programs=extra_programs)
        _require_unreserved_paths(expected)
        if not _NETWORK_STDLIB <= expected.keys():
            raise NetworkSmokeBuildError("The network smoke runtime omits required socket or HTTP standard-library files")
        if measurement and f"{_STDLIB}/ipaddress.py" not in expected:
            raise NetworkSmokeBuildError("The DNS measurement runtime omits the required ipaddress standard-library file")
        executables = runtime._EXECUTABLES | extra_programs
        files, directories, runtime_bytes = runtime._collect_runtime(
            runtime_root, expected, max_bytes=runtime.MAX_RUNTIME_BYTES, max_file_bytes=runtime.MAX_RUNTIME_FILE_BYTES,
            executables=executables, dynamic_programs=runtime._DYNAMIC_PROGRAMS | extra_programs,
        )

        project = _read_project_members(_analysis_project_inputs(fixture_version), _project_snapshot)
        fixture_path, fixture_sha256 = _FIXTURE_SOURCES[fixture_version]
        fixture = project[_NETWORK_PROTOCOL if fixture_version == "v2" else fixture_path]
        if runtime._sha256(fixture) != fixture_sha256:
            raise NetworkSmokeBuildError("Network fixture SHA-256 differs from the reviewed baseline")
        read_only = frozenset({_PEER_FILE})
        if fixture_version == "v2":
            if runtime._sha256(project[_FILES_FIXTURE]) != NETWORK_SMOKE_FILES_FIXTURE_SHA256:
                raise NetworkSmokeBuildError("Network filesystem fixture SHA-256 differs from the reviewed baseline")
            read_only |= {_FILES_FIXTURE, _NETWORK_PROTOCOL}
            fixture_sha256 = NETWORK_SMOKE_FILES_FIXTURE_SHA256
        if measurement:
            read_only |= {fixture_path} | {f"{_PACKAGE}/{module}" for module in _MEASUREMENT_MODULES}
        if fixture_version == "dns-qdisc":
            if runtime._sha256(project[_DNS_GUEST_WORKLOAD]) != NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256:
                raise NetworkSmokeBuildError("Paired DNS guest workload SHA-256 differs from the reviewed baseline")
            read_only |= {_DNS_GUEST_WORKLOAD}
        init = project["init"]
        if not init.startswith(b"#!/bin/busybox sh\n") or not init.endswith(b"\n") or b"\r" in init or b"\0" in init:
            raise NetworkSmokeBuildError("Network smoke init requires the reviewed BusyBox shebang and LF line endings")
        files.update(project)
        files["bin/busybox"] = binary
        if peer_raw is not None:
            files[_PEER_FILE] = peer_raw
        neighbor_sha256 = None
        if neighbor is not None:
            neighbor_file = _SMOKE_NEIGHBOR_FILE if simulator_neighbor is not None else _DNS_NEIGHBOR_FILE
            files[neighbor_file] = neighbor.canonical_json
            read_only |= {neighbor_file}
            neighbor_sha256 = neighbor.sha256
        directories.update({"dev", "proc", "sys", "tmp"})
        directories.update(parent.as_posix() for name in files for parent in PurePosixPath(name).parents if parent.parts)
        archive = runtime._archive(files, directories, runtime_executables=executables, read_only=read_only)
        if len(archive) >= MAX_BOOT_ARTIFACT_BYTES:
            raise NetworkSmokeBuildError("The compressed network smoke image exceeds the boot artifact byte limit")
        probe._write_new(output, archive)
        return NetworkSmokeBuildReceipt(
            mode, _KERNEL_COMMAND_LINES[mode], busybox_sha256, fixture_sha256,
            runtime._sha256(init), runtime._sha256(project[_SUPERVISOR]),
            runtime_manifest_sha256, len(expected), runtime_bytes, runtime._sha256(archive), len(archive), peer_sha256,
            dns_qdisc_simulator_neighbor_sha256=neighbor_sha256 if fixture_version == "dns-qdisc" else None,
            simulator_neighbor_sha256=neighbor_sha256 if fixture_version == "v2" else None,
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
    parser.add_argument("--dns-qdisc-simulator-peer", type=Path)
    parser.add_argument("--simulator-neighbor", type=Path, help="Simulator peer enrollment for a permanent neighbor in paired v2")
    parser.add_argument("--fixture-version", choices=_FIXTURE_VERSIONS, default="v1")
    args = parser.parse_args(argv)
    try:
        receipt = build_network_smoke(**vars(args))
    except NetworkSmokeBuildError as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(receipt.to_dict(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
