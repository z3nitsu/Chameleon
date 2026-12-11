# SPDX-License-Identifier: GPL-3.0-or-later
"""Build deterministic shared DNS probe images for independent environment instances."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
import sys
from typing import cast

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.config import MAX_CONFIG_BYTES, decode_json_object, read_json_object
from chameleon.dns_frontend_probe_enrollment import compile_dns_frontend_probe, require_shared_dns_study_service
from chameleon.dns_frontend_study_images import MAX_DNS_STUDY_IMAGES_BYTES, decode_dns_frontend_study_images
from chameleon.evidence_manifest import canonical_json
from chameleon.network_attribution import _LOGICAL_ID, _MAX_ENVIRONMENTS
from chameleon.network_environment import MAX_MACHINES, NetworkEnvironmentPlan, validate_network_environment
from chameleon.probe_profile import SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE
from chameleon.scoped_route_probe_receipt import ScopedDnsFrontendProbeReceipt

from .build_blackout_probe import ProbeBuildError, _read_source, _write_new
from .build_scoped_route_probe import _DNS_PROJECT_MODULES, _read_project_sources, build_scoped_route_probe
from .scoped_image_set_output import create_image_set_output, publish_image_set_marker


class DnsFrontendStudyBuildError(ProbeBuildError):
    """The inputs or completed DNS image set could not be verified."""


def build_dns_frontend_study(
    busybox: Path, busybox_sha256: str, runtime_root: Path, runtime_manifest: Path,
    runtime_manifest_sha256: str, output: Path, *, environment: NetworkEnvironmentPlan,
    instances: tuple[str, ...], clients: tuple[tuple[str, str], ...],
) -> dict[str, object]:
    """Build an offline image set for the exact shared DNS roster."""
    if (
        type(instances) is not tuple or not 1 <= len(instances) <= _MAX_ENVIRONMENTS
        or any(type(instance) is not str or _LOGICAL_ID.fullmatch(instance) is None for instance in instances)
        or len(set(instances)) != len(instances)
    ):
        raise DnsFrontendStudyBuildError(f"A DNS study requires 1 to {_MAX_ENVIRONMENTS} distinct canonical instance IDs")
    if (
        type(clients) is not tuple or not 2 <= len(clients) <= MAX_MACHINES // len(instances)
        or any(type(client) is not tuple or len(client) != 2 or any(type(value) is not str for value in client)
               for client in clients)
    ):
        raise DnsFrontendStudyBuildError("A DNS study requires at least two typed clients within the total machine limit")
    try:
        if (
            type(environment) is not NetworkEnvironmentPlan or type(environment.canonical_json) is not bytes
            or not 0 < len(environment.canonical_json) <= MAX_CONFIG_BYTES
        ):
            raise DnsFrontendStudyBuildError("A DNS study requires a bounded canonical topology")
        settings = decode_json_object(environment.canonical_json)
        if validate_network_environment(settings) != environment:
            raise DnsFrontendStudyBuildError("A DNS study requires a bounded canonical topology")
        machine_ids = {machine["id"] for machine in cast(list[dict[str, object]], settings["machines"])}
        if len(clients) != len(machine_ids) or {machine for machine, _ in clients} != machine_ids:
            raise DnsFrontendStudyBuildError("A DNS study requires each topology client exactly once")

        ordered_clients = tuple(sorted(clients))
        enrollments = {}
        wire_slots = set()
        for instance in sorted(instances):
            probes = tuple(compile_dns_frontend_probe(environment, machine, mac, instance_id=instance)
                           for machine, mac in ordered_clients)
            require_shared_dns_study_service(environment, probes)
            for probe in probes:
                slot = (probe.local_address, probe.frontend_address, probe.source_port, probe.transaction_id)
                if slot in wire_slots:
                    raise DnsFrontendStudyBuildError("A DNS study requires distinct client wire tuples across all instances")
                wire_slots.add(slot)
            enrollments[instance] = probes

        if output.resolve().is_relative_to(runtime_root.resolve(strict=True)):
            raise DnsFrontendStudyBuildError("The DNS image set output must be outside the reviewed runtime directory")
        project_sources = _read_project_sources(_DNS_PROJECT_MODULES)
        init_digest = sha256(project_sources.init).hexdigest()
        directory = create_image_set_output(output)
        _write_new(directory / "topology.json", environment.canonical_json)
        archive_digests: set[str] = set()
        environments = []
        for instance, probes in enrollments.items():
            images = []
            for probe, (machine, mac) in zip(probes, ordered_clients, strict=True):
                path = directory / f"dns-{instance}.{machine}.cpio.gz"
                image = build_scoped_route_probe(
                    busybox, busybox_sha256, runtime_root, runtime_manifest, runtime_manifest_sha256, path,
                    environment=environment, machine_id=machine, guest_mac=mac, dns_instance_id=instance,
                    _project_sources=project_sources,
                )
                archive = _read_source(path, MAX_BOOT_ARTIFACT_BYTES - 1, "DNS study image")
                digest = sha256(archive).hexdigest()
                expected = ScopedDnsFrontendProbeReceipt(
                    SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE, machine, environment.sha256, probe.routes_sha256,
                    busybox_sha256, runtime_manifest_sha256, init_digest, digest, len(archive), probe.sha256,
                )
                if type(image) is not ScopedDnsFrontendProbeReceipt or image != expected or digest in archive_digests:
                    raise DnsFrontendStudyBuildError("A DNS study image differs from its exact client, reviewed inputs or receipt")
                archive_digests.add(digest)
                if os.name == "posix":
                    path.chmod(0o444)
                images.append({"initrd": path.name, "guest_mac": mac.replace(":", ""), "image": image.to_dict()})
            environments.append({"instance_id": instance, "clients": images})

        manifest = {"version": 1, "scope": "dns-frontend-study-images", "topology": "topology.json",
                    "topology_sha256": environment.sha256, "environments": environments}
        raw = canonical_json(manifest) + b"\n"
        if len(raw) > MAX_DNS_STUDY_IMAGES_BYTES:
            raise DnsFrontendStudyBuildError("The DNS image set manifest exceeds its byte limit")
        decode_dns_frontend_study_images(raw, expected_sha256=sha256(raw).hexdigest())
        publish_image_set_marker(directory, raw)
        return manifest
    except DnsFrontendStudyBuildError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise DnsFrontendStudyBuildError(str(exc)) from exc


def _client_argument(value: str) -> tuple[str, str]:
    machine, separator, mac = value.partition("=")
    if not separator or not machine or not mac:
        raise argparse.ArgumentTypeError("Expected a client as MACHINE=MAC")
    return machine, mac


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--busybox", required=True, type=Path)
    parser.add_argument("--busybox-sha256", required=True)
    parser.add_argument("--runtime-root", required=True, type=Path)
    parser.add_argument("--runtime-manifest", required=True, type=Path)
    parser.add_argument("--runtime-manifest-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path, help="New image set directory")
    parser.add_argument("--environment", required=True, type=Path, help="Common network topology for all instances")
    parser.add_argument("--instance", action="append", required=True, help="Repeat for each independent environment")
    parser.add_argument("--client", action="append", required=True, type=_client_argument, metavar="MACHINE=MAC",
                        help="Repeat for each topology client with its colon-separated MAC address")
    args = parser.parse_args(argv)
    try:
        environment = validate_network_environment(read_json_object(args.environment))
        manifest = build_dns_frontend_study(
            args.busybox, args.busybox_sha256, args.runtime_root, args.runtime_manifest, args.runtime_manifest_sha256,
            args.output, environment=environment, instances=tuple(args.instance), clients=tuple(args.client),
        )
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    sys.stdout.buffer.write(canonical_json(manifest) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
