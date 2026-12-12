# SPDX-License-Identifier: GPL-3.0-or-later
"""Build an offline qualification or paired simulator initramfs."""

from __future__ import annotations

import argparse
import json
import stat
from collections.abc import Mapping
from pathlib import Path, PurePosixPath

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.config import decode_json_object
from chameleon.evidence_manifest import canonical_json
from chameleon.netem_module import MAX_NETEM_MODULE_BYTES, validate_netem_module
from chameleon.network_smoke_enrollment import MAX_ANALYSIS_PEER_BYTES, decode_analysis_peer
from chameleon.simulation import compile_simulation
from chameleon.simulator_boot import (
    ANALYSIS_NEIGHBOR_FILE, DNS_QDISC_ANALYSIS_PEER_FILE, DNS_QDISC_PERMANENT_NEIGHBORS_FILE, DNS_QDISC_PERMANENT_NEIGHBORS_MARKER,
    MAX_SIMULATOR_BOOT_BYTES, SimulatorImageReceipt, decode_simulator_boot,
)
from chameleon.simulator_peer_enrollment import MAX_SIMULATOR_PEER_BYTES, decode_simulator_peer

from . import build_blackout_probe as probe
from . import build_blackout_smoke as runtime
from .build_network_smoke import _ProjectInput, _read_project_members


MAX_RUNTIME_BYTES = 128 * 1024 * 1024
MAX_RUNTIME_FILE_BYTES = 96 * 1024 * 1024
_MAX_MODULE_BYTES = 128 * 1024
_ROOT = Path(__file__).resolve().parents[1]
_STDLIB = PurePosixPath("usr/lib/python3.14")
_PACKAGE = _STDLIB / "chameleon"
_BOOT_FILE = "etc/chameleon/simulator-boot.v1.json"
_PEER_FILE = "etc/chameleon/simulator-peer.v1.json"
_NETEM_FILE = "etc/chameleon/sch_netem.ko"
_ANALYSIS_NEIGHBOR = f"etc/chameleon/{ANALYSIS_NEIGHBOR_FILE}"
_DNS_QDISC_ANALYSIS_PEER = f"etc/chameleon/{DNS_QDISC_ANALYSIS_PEER_FILE}"
_DNS_QDISC_PERMANENT_NEIGHBORS = f"etc/chameleon/{DNS_QDISC_PERMANENT_NEIGHBORS_FILE}"
_IPADDRESS = str(_STDLIB / "ipaddress.py")
_WORLD_MEMBERS = frozenset({_BOOT_FILE, _PEER_FILE, _NETEM_FILE})
_PROGRAMS = frozenset({"usr/bin/python3.14", "lib64/ld-linux-x86-64.so.2"})
_NETWORK_PROGRAMS = frozenset({"usr/sbin/ip", "usr/sbin/tc"})
_REQUIRED = _PROGRAMS | {"usr/lib/python3.14/encodings/__init__.py"}
_PROVIDER_FILES = ("usr/bin/coredns", "usr/sbin/nginx")
_PROJECT_MODULES = (
    "__init__.py", "boot_artifacts.py", "config.py", "console_capture.py", "controller.py", "events.py",
    "evidence_manifest.py", "host_link_identity.py", "link_topology.py", "link_upper_state.py", "netem_module.py",
    "paired_http_console.py", "paused_report.py", "pcap.py",
    "route_netlink.py", "simulation.py", "simulator_boot.py", "simulator_dns.py", "simulator_entry.py",
    "simulator_guest.py", "simulator_http.py", "simulator_init.py", "simulator_link.py", "simulator_listeners.py",
    "simulator_local_probe.py", "simulator_local_route.py", "simulator_netem.py", "simulator_peer.py",
    "simulator_peer_enrollment.py", "simulator_provider.py", "simulator_readiness.py",
    "simulator_service_plan.py", "simulator_supervisor.py", "storage_capacity.py", "virtlogd.py", "virtualization.py", "worlds.py",
)
_DNS_QDISC_PROJECT_MODULES = (
    "network_frames.py", "network_service_wire.py", "network_smoke_enrollment.py", "paired_dns_measurement_protocol.py",
    "paired_qdisc_console.py", "qdisc_statistics.py", "simulator_console.py", "simulator_dns_terminal.py",
    "simulator_paired_console.py", "simulator_qdisc_sample.py", "simulator_qdisc_window.py",
)


class SimulatorImageBuildError(probe.ProbeBuildError):
    """The reviewed simulator files cannot be assembled into an image."""


def _simulator_project_inputs(*, qdisc: bool, permanent_neighbors: bool = False) -> tuple[_ProjectInput, ...]:
    modules = _PROJECT_MODULES + _DNS_QDISC_PROJECT_MODULES if qdisc else _PROJECT_MODULES
    if permanent_neighbors and not qdisc:
        modules += ("network_smoke_enrollment.py",)
    return (
        _ProjectInput("init", _ROOT / "fixtures" / "simulator_guest_init.sh", probe.MAX_INIT_BYTES, "Simulator init"),
        *(_ProjectInput(str(_PACKAGE / name), _ROOT / "chameleon" / name, _MAX_MODULE_BYTES, "Reviewed simulator source")
          for name in modules),
    )


def _runtime_files(data: bytes, provider_pins: dict[str, str], network_programs: frozenset[str]) -> dict[str, str]:
    manifest = decode_json_object(data)
    files = manifest.get("files")
    if (
        manifest.keys() != {"version", "files"} or type(manifest["version"]) is not int or manifest["version"] != 1
        or type(files) is not dict or not 1 <= len(files) <= runtime.MAX_RUNTIME_FILES
    ):
        raise SimulatorImageBuildError("Unsupported simulator runtime manifest")
    required = _REQUIRED | provider_pins.keys() | network_programs
    for path, digest in files.items():
        if path in provider_pins:
            if digest != provider_pins[path]:
                raise SimulatorImageBuildError("Simulator provider digest differs from the boot enrollment")
        elif path not in network_programs and (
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


def _common_archive_members_digest(entries: tuple[runtime._ArchiveEntry, ...]) -> str:
    """Commit to the emitted archive members outside the three world-specific file slots."""
    members = [
        {"name": name, "mode": mode, "size_bytes": len(data), "sha256": runtime._sha256(data)}
        for name, mode, data in entries
        if name != "TRAILER!!!" and not (stat.S_ISREG(mode) and name in _WORLD_MEMBERS)
    ]
    return runtime._sha256(canonical_json({"version": 1, "members": members}))


def build_simulator_image(
    busybox: Path, busybox_sha256: str, runtime_root: Path, runtime_manifest: Path, runtime_manifest_sha256: str,
    boot_enrollment: Path, output: Path, *, peer_enrollment: Path | None = None,
    netem_module: Path | None = None, netem_module_sha256: str | None = None,
    dns_qdisc_analysis_peer: Path | None = None, analysis_neighbor: Path | None = None,
    _project_snapshot: Mapping[Path, bytes] | None = None,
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
        peer_raw = None
        peer_sha256 = None
        peer = None
        if peer_enrollment is not None:
            peer_raw = probe._read_source(peer_enrollment, MAX_SIMULATOR_PEER_BYTES, "Simulator peer enrollment")
            peer = decode_simulator_peer(peer_raw)
            if peer.boot_enrollment_sha256 != enrollment.sha256:
                raise SimulatorImageBuildError("Simulator peer enrollment differs from the main boot record")
            peer_sha256 = peer.sha256
        qdisc = dns_qdisc_analysis_peer is not None
        if qdisc and analysis_neighbor is not None:
            raise SimulatorImageBuildError("The analysis neighbor and DNS queue profiles cannot be combined")
        if qdisc and (peer is None or enrollment.pins.dns_sha256 is None):
            raise SimulatorImageBuildError("A DNS qdisc analysis peer requires a paired world with simulated DNS")
        analysis_path = dns_qdisc_analysis_peer if qdisc else analysis_neighbor
        analysis = None
        if analysis_path is not None:
            if peer is None:
                raise SimulatorImageBuildError("An analysis neighbor requires a paired simulator enrollment")
            analysis = decode_analysis_peer(probe._read_source(analysis_path, MAX_ANALYSIS_PEER_BYTES, "Analysis peer"))
            if analysis.link_policy_sha256 != peer.link_policy_sha256 or analysis.analysis_mac == peer.simulator_mac:
                raise SimulatorImageBuildError("The analysis peer must share the simulator link and have a distinct MAC")
        module_raw = None
        if (netem_module is None) != (netem_module_sha256 is None):
            raise SimulatorImageBuildError("The staged netem module requires its exact SHA-256 pin")
        if netem_module is not None:
            if peer_raw is None or compile_simulation(enrollment.world).netem is None:
                raise SimulatorImageBuildError("A staged netem module requires a shaped paired simulator world")
            runtime._check_digest(netem_module_sha256, "Netem module")
            module_raw = probe._read_source(netem_module, MAX_NETEM_MODULE_BYTES, "Netem module")
            if runtime._sha256(module_raw) != netem_module_sha256:
                raise SimulatorImageBuildError("Netem module SHA-256 does not match")
            validate_netem_module(module_raw)
        network_programs = _NETWORK_PROGRAMS if peer_raw is not None else frozenset()
        provider_pins = {
            path: digest
            for path, digest in zip(_PROVIDER_FILES, (enrollment.pins.dns_sha256, enrollment.pins.http_sha256), strict=True)
            if digest is not None
        }
        manifest = probe._read_source(runtime_manifest, runtime.MAX_MANIFEST_BYTES, "Simulator runtime manifest")
        if runtime._sha256(manifest) != runtime_manifest_sha256:
            raise SimulatorImageBuildError("Simulator runtime manifest SHA-256 does not match")
        expected = _runtime_files(manifest, provider_pins, network_programs)
        if qdisc and _IPADDRESS not in expected:
            raise SimulatorImageBuildError("The DNS qdisc simulator runtime manifest omits ipaddress.py")
        executables = _PROGRAMS | provider_pins.keys() | network_programs
        dynamic_programs = frozenset({"usr/bin/python3.14", "usr/sbin/nginx"}) | network_programs
        files, directories, total = runtime._collect_runtime(
            runtime_root, expected, max_bytes=MAX_RUNTIME_BYTES, max_file_bytes=MAX_RUNTIME_FILE_BYTES,
            executables=frozenset(executables), dynamic_programs=dynamic_programs,
        )

        inputs = _simulator_project_inputs(qdisc=qdisc, permanent_neighbors=analysis_neighbor is not None)
        project = _read_project_members(inputs, _project_snapshot)
        init = project["init"]
        if not init.startswith(b"#!/bin/busybox sh\n") or not init.endswith(b"\n") or b"\r" in init or b"\0" in init:
            raise SimulatorImageBuildError("Simulator init requires the reviewed BusyBox shebang and LF line endings")
        if analysis is not None:
            files[_DNS_QDISC_ANALYSIS_PEER if qdisc else _ANALYSIS_NEIGHBOR] = analysis.canonical_json
        if qdisc:
            files[_DNS_QDISC_PERMANENT_NEIGHBORS] = DNS_QDISC_PERMANENT_NEIGHBORS_MARKER
        files.update(project)
        files.update({"bin/busybox": binary, _BOOT_FILE: raw})
        if peer_raw is not None:
            files[_PEER_FILE] = peer_raw
        if module_raw is not None:
            files[_NETEM_FILE] = module_raw
        directories.update({"dev", "proc", "sys", "run", "run/chameleon"})
        directories.update(str(parent) for file in files for parent in PurePosixPath(file).parents if parent.parts)
        entries = tuple(runtime._archive_entries(
            files, directories, runtime_executables=frozenset(executables),
            read_only=_WORLD_MEMBERS | {_ANALYSIS_NEIGHBOR, _DNS_QDISC_ANALYSIS_PEER, _DNS_QDISC_PERMANENT_NEIGHBORS},
        ))
        image = runtime._encode_archive(entries)
        if len(image) >= MAX_BOOT_ARTIFACT_BYTES:
            raise SimulatorImageBuildError("The compressed simulator image exceeds the boot artifact byte limit")
        receipt = SimulatorImageReceipt(
            busybox_sha256, runtime_manifest_sha256, enrollment.sha256, runtime._sha256(init),
            len(expected), total, runtime._sha256(image), len(image), peer_sha256, netem_module_sha256,
            common_archive_members_v1_sha256=_common_archive_members_digest(entries),
            dns_qdisc_analysis_peer_sha256=analysis.sha256 if qdisc and analysis is not None else None,
            dns_qdisc_permanent_neighbors=True if qdisc else None,
            analysis_neighbor_sha256=analysis.sha256 if not qdisc and analysis is not None else None,
        )
        probe._write_new(output, image)
        return receipt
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
    parser.add_argument("--peer-enrollment", type=Path)
    parser.add_argument("--netem-module", type=Path)
    parser.add_argument("--netem-module-sha256")
    neighbors = parser.add_mutually_exclusive_group()
    neighbors.add_argument("--dns-qdisc-analysis-peer", type=Path)
    neighbors.add_argument("--analysis-neighbor", type=Path, help="Permanent analysis peer for the paired v2 fixture")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        receipt = build_simulator_image(**vars(args))
    except SimulatorImageBuildError as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps({key: value for key, value in receipt.to_dict().items() if value is not None}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
