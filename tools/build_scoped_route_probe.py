# SPDX-License-Identifier: GPL-3.0-or-later
"""Build a deterministic route qualification image for one enrolled guest."""

import argparse
import json
from dataclasses import asdict
from pathlib import Path, PurePosixPath

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.config import read_json_object
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.network_environment import NetworkEnvironmentPlan, validate_network_environment
from chameleon.probe_profile import SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE, UDP_PEER_PROBE_KERNEL_COMMAND_LINE
from chameleon.scoped_route_probe_init import SCOPED_ROUTE_FILE, UDP_PEER_PROBE_FILE
from chameleon.scoped_route_probe_receipt import ScopedRouteProbeReceipt
from chameleon.udp_peer_probe_enrollment import UdpPeerProbeEnrollment, compile_udp_peer_probe, require_probe_routes

from . import build_blackout_probe as probe
from . import build_blackout_smoke as runtime
from . import build_network_smoke as network


_ROUTE_PATH = f"etc/chameleon/{SCOPED_ROUTE_FILE}"
_UDP_PROBE_PATH = f"etc/chameleon/{UDP_PEER_PROBE_FILE}"
_BASE_PROGRAMS = frozenset({"usr/bin/python3.14", "lib64/ld-linux-x86-64.so.2"})
_DYNAMIC_PROGRAMS = frozenset({"usr/bin/python3.14", "usr/sbin/ip"})
_REQUIRED = _BASE_PROGRAMS | {"usr/lib/python3.14/encodings/__init__.py"}
_PROJECT_MODULES = network._PROJECT_MODULES + (
    "guest_route_enrollment.py", "guest_scoped_network.py", "network_ipv4.py", "scoped_route_probe_console.py",
    "scoped_route_probe_init.py", "udp_peer_probe_enrollment.py",
)


class ScopedRouteProbeBuildError(probe.ProbeBuildError):
    """The scoped route probe inputs could not be assembled."""


def _udp_enrollment(
    environment: NetworkEnvironmentPlan, machine_id: str, guest_mac: str,
    udp_role: str | None, peer_machine_id: str | None, peer_mac: str | None, udp_instance_id: str | None,
) -> UdpPeerProbeEnrollment | None:
    if udp_instance_id is not None and udp_role is None:
        raise ScopedRouteProbeBuildError("--udp-instance-id requires --udp-role")
    if udp_role is None and peer_machine_id is None and peer_mac is None:
        return None
    if udp_role not in ("sender", "receiver") or peer_machine_id is None or peer_mac is None:
        raise ScopedRouteProbeBuildError("A UDP probe requires a sender or receiver role and its enrolled peer")
    if udp_role == "sender":
        sender, _ = compile_udp_peer_probe(
            environment, sender=machine_id, receiver=peer_machine_id, sender_mac=guest_mac, receiver_mac=peer_mac,
            instance_id=udp_instance_id,
        )
        return sender
    _, receiver = compile_udp_peer_probe(
        environment, sender=peer_machine_id, receiver=machine_id, sender_mac=peer_mac, receiver_mac=guest_mac,
        instance_id=udp_instance_id,
    )
    return receiver


def build_scoped_route_probe(
    busybox: Path, busybox_sha256: str, runtime_root: Path, runtime_manifest: Path, runtime_manifest_sha256: str,
    output: Path, *, environment: NetworkEnvironmentPlan, machine_id: str, guest_mac: str,
    udp_role: str | None = None, peer_machine_id: str | None = None, peer_mac: str | None = None,
    tcp_peer_returns: bool = False, udp_instance_id: str | None = None,
) -> ScopedRouteProbeReceipt:
    """Compile one machine's route enrollment and write a new initramfs."""
    try:
        routes = compile_scoped_guest_routes(environment, machine_id, guest_mac, tcp_peer_returns=tcp_peer_returns)
        udp_probe = _udp_enrollment(environment, machine_id, guest_mac, udp_role, peer_machine_id, peer_mac, udp_instance_id)
        if udp_probe is not None:
            if tcp_peer_returns:
                raise ScopedRouteProbeBuildError("The UDP peer probe requires its original route scope")
            require_probe_routes(udp_probe, routes)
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
        modules = _PROJECT_MODULES if udp_probe is None else (*_PROJECT_MODULES, "udp_peer_probe.py")
        files.update({f"{network._PACKAGE}/{module}": probe._read_source(
            network._ROOT / "chameleon" / module, network._MAX_MODULE_BYTES, "Reviewed scoped route source",
        ) for module in modules})
        files.update({"bin/busybox": binary, "init": init, _ROUTE_PATH: routes.canonical_json})
        if udp_probe is not None:
            files[_UDP_PROBE_PATH] = udp_probe.canonical_json
        directories.update({"dev", "proc", "sys", "tmp"})
        directories.update(str(parent) for name in files for parent in PurePosixPath(name).parents if parent.parts)
        archive = runtime._archive(
            files, directories, runtime_executables=executables, read_only=frozenset({_ROUTE_PATH, _UDP_PROBE_PATH}),
        )
        if len(archive) >= MAX_BOOT_ARTIFACT_BYTES:
            raise ScopedRouteProbeBuildError("The compressed route probe image exceeds the boot artifact byte limit")
        probe._write_new(output, archive)
        cmdline = SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE if udp_probe is None else UDP_PEER_PROBE_KERNEL_COMMAND_LINE
        return ScopedRouteProbeReceipt(
            cmdline, routes.machine_id, routes.environment_sha256, routes.sha256,
            busybox_sha256, runtime_manifest_sha256, runtime._sha256(init), runtime._sha256(archive), len(archive),
            udp_probe.sha256 if udp_probe is not None else None,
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
    parser.add_argument("--tcp-peer-returns", action="store_true", help="Include host routes to authorized TCP initiators")
    parser.add_argument("--udp-role", choices=("sender", "receiver"))
    parser.add_argument("--udp-instance-id", help="Bind the fixed UDP payloads to one enrolled environment instance")
    parser.add_argument("--peer-machine-id")
    parser.add_argument("--peer-mac")
    args = parser.parse_args(argv)
    try:
        inputs = vars(args)
        inputs["environment"] = validate_network_environment(read_json_object(args.environment))
        receipt = build_scoped_route_probe(**inputs)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    data = asdict(receipt)
    if receipt.udp_probe_sha256 is None:
        del data["udp_probe_sha256"]
    print(json.dumps(data, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
