# SPDX-License-Identifier: GPL-3.0-or-later
"""Build tagged UDP qualification images for independent environment instances."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
import stat
import sys

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.config import read_json_object
from chameleon.evidence_manifest import canonical_json
from chameleon.network_attribution import _LOGICAL_ID, _MAX_ENVIRONMENTS
from chameleon.network_environment import NetworkEnvironmentPlan, validate_network_environment
from chameleon.scoped_route_probe_receipt import ScopedRouteProbeReceipt
from chameleon.udp_peer_probe_enrollment import compile_udp_peer_probe

from .build_blackout_probe import ProbeBuildError, _read_source, _write_new
from .build_scoped_route_probe import build_scoped_route_probe


class UdpProbeBatchBuildError(ProbeBuildError):
    """The batch inputs or completed image set could not be verified."""


def _create_output(path: Path) -> Path:
    output = path.absolute()
    parent = output.parent
    info = parent.lstat()
    if (
        not stat.S_ISDIR(info.st_mode) or parent.resolve(strict=True) != parent
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or (os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o022))
    ):
        raise UdpProbeBatchBuildError("The batch output requires an existing protected parent directory")
    try:
        output.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise UdpProbeBatchBuildError("The batch output must be a new directory") from exc
    return output


def _publish_marker(output: Path, manifest: bytes) -> None:
    pending = output / ".complete.tmp"
    marker = output / "complete.json"
    _write_new(pending, manifest)
    if os.name == "nt":
        pending.rename(marker)
    else:
        os.link(pending, marker, follow_symlinks=False)
        pending.unlink()


def build_udp_probe_batch(
    busybox: Path, busybox_sha256: str, runtime_root: Path, runtime_manifest: Path,
    runtime_manifest_sha256: str, output: Path, *, environment: NetworkEnvironmentPlan,
    instances: tuple[str, ...], sender: str, receiver: str, sender_mac: str, receiver_mac: str,
) -> dict[str, object]:
    """Build one portable image set without observing any host enrollment."""
    if (
        type(instances) is not tuple or not 2 <= len(instances) <= _MAX_ENVIRONMENTS
        or any(type(instance) is not str or _LOGICAL_ID.fullmatch(instance) is None for instance in instances)
        or len(set(instances)) != len(instances)
    ):
        raise UdpProbeBatchBuildError(f"A UDP batch requires 2 to {_MAX_ENVIRONMENTS} distinct canonical instance IDs")
    try:
        if type(environment) is not NetworkEnvironmentPlan:
            raise UdpProbeBatchBuildError("A UDP batch requires a canonical topology")
        settings = environment.settings()
        if validate_network_environment(settings) != environment:
            raise UdpProbeBatchBuildError("A UDP batch requires a canonical topology")
        if len(settings["machines"]) != 2:
            raise UdpProbeBatchBuildError("A UDP batch requires an exact two-machine topology")
        enrollments = {
            instance: compile_udp_peer_probe(
                environment, sender=sender, receiver=receiver,
                sender_mac=sender_mac, receiver_mac=receiver_mac, instance_id=instance,
            ) for instance in sorted(instances)
        }
        if output.resolve().is_relative_to(runtime_root.resolve(strict=True)):
            raise UdpProbeBatchBuildError("The batch output must be outside the reviewed runtime directory")
        directory = _create_output(output)
        _write_new(directory / "topology.json", environment.canonical_json)
        archive_digests: set[str] = set()
        pairs = []
        for instance, probes in enrollments.items():
            pair: dict[str, object] = {"instance_id": instance, "traffic_tag_sha256": probes[0].traffic_tag_sha256}
            for probe, machine, mac, peer, peer_mac in (
                (probes[0], sender, sender_mac, receiver, receiver_mac),
                (probes[1], receiver, receiver_mac, sender, sender_mac),
            ):
                path = directory / f"udp-{instance}-{probe.role}.cpio.gz"
                image = build_scoped_route_probe(
                    busybox, busybox_sha256, runtime_root, runtime_manifest, runtime_manifest_sha256, path,
                    environment=environment, machine_id=machine, guest_mac=mac, udp_role=probe.role,
                    peer_machine_id=peer, peer_mac=peer_mac, udp_instance_id=instance,
                )
                archive = _read_source(path, MAX_BOOT_ARTIFACT_BYTES - 1, "UDP batch image")
                digest = sha256(archive).hexdigest()
                if (
                    type(image) is not ScopedRouteProbeReceipt or image.machine_id != machine
                    or image.environment_sha256 != environment.sha256 or image.routes_sha256 != probe.routes_sha256
                    or image.udp_probe_sha256 != probe.sha256 or image.busybox_sha256 != busybox_sha256
                    or image.runtime_manifest_sha256 != runtime_manifest_sha256
                    or (image.archive_sha256, image.archive_bytes) != (digest, len(archive)) or digest in archive_digests
                ):
                    raise UdpProbeBatchBuildError("The UDP batch image differs from its exact role, reviewed inputs or receipt")
                archive_digests.add(digest)
                if os.name == "posix":
                    path.chmod(0o444)
                pair[probe.role] = {"initrd": path.name, "guest_mac": mac.replace(":", ""), "image": image.to_dict()}
            pairs.append(pair)
        manifest = {"version": 1, "scope": "udp-peer-batch-images", "topology": "topology.json",
                    "topology_sha256": environment.sha256, "pairs": pairs}
        _publish_marker(directory, canonical_json(manifest) + b"\n")
        return manifest
    except UdpProbeBatchBuildError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise UdpProbeBatchBuildError(str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--busybox", required=True, type=Path)
    parser.add_argument("--busybox-sha256", required=True)
    parser.add_argument("--runtime-root", required=True, type=Path)
    parser.add_argument("--runtime-manifest", required=True, type=Path)
    parser.add_argument("--runtime-manifest-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path, help="New image set directory")
    parser.add_argument("--environment", required=True, type=Path)
    parser.add_argument("--instance", action="append", required=True, help="Repeat for each independent environment")
    parser.add_argument("--sender", required=True, help="Topology machine ID for the sender")
    parser.add_argument("--receiver", required=True, help="Topology machine ID for the receiver")
    parser.add_argument("--sender-mac", required=True)
    parser.add_argument("--receiver-mac", required=True)
    args = parser.parse_args(argv)
    try:
        inputs = vars(args)
        inputs["environment"] = validate_network_environment(read_json_object(args.environment))
        inputs["instances"] = tuple(inputs.pop("instance"))
        manifest = build_udp_probe_batch(**inputs)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    sys.stdout.buffer.write(canonical_json(manifest) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
