# SPDX-License-Identifier: GPL-3.0-or-later
"""Build an offline pair of reviewed analysis and simulator boot images."""

import argparse
import os
import sys
from dataclasses import asdict
from hashlib import sha256
from itertools import islice
from pathlib import Path
from types import MappingProxyType
from typing import Literal

from chameleon.evidence_manifest import canonical_json
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256, enroll_analysis_peer
from chameleon.paired_image_set import MAX_PAIRED_IMAGE_LINK_BYTES, PairedImageSet, decode_paired_image_link
from chameleon.simulator_boot import MAX_SIMULATOR_BOOT_BYTES, decode_simulator_boot
from chameleon.simulator_link import SimulatorLinkPolicy
from chameleon.simulator_peer_enrollment import enroll_simulator_peer

from .build_blackout_probe import ProbeBuildError, _read_source, _write_new
from .build_blackout_smoke import _check_digest
from .build_network_smoke import _FIXTURE_SOURCES, _FIXTURE_VERSIONS, _analysis_project_inputs, build_network_smoke
from .build_simulator_image import _simulator_project_inputs, build_simulator_image
from .scoped_image_set_output import create_image_set_output, publish_image_set_marker


class PairedImagesBuildError(ProbeBuildError):
    """The inputs or the two generated images could not be verified."""


def _verify_archive(path: Path, digest: str, size: int) -> None:
    raw = _read_source(path, size, "Paired initramfs")
    if (sha256(raw).hexdigest(), len(raw)) != (digest, size):
        raise PairedImagesBuildError("A built initramfs differs from its recorded SHA-256 or size")


def build_paired_images(
    *, link: SimulatorLinkPolicy, boot_enrollment: Path, busybox: Path, busybox_sha256: str,
    analysis_runtime_root: Path, analysis_runtime_manifest: Path, analysis_runtime_manifest_sha256: str,
    simulator_runtime_root: Path, simulator_runtime_manifest: Path, simulator_runtime_manifest_sha256: str,
    output: Path, fixture_version: Literal["v1", "v2", "dns-measurement", "dns-qdisc"] = "v2",
    netem_module: Path | None = None, netem_module_sha256: str | None = None,
    permanent_neighbors: bool = False,
) -> PairedImageSet:
    """Build and publish one fixed image set in a new protected directory."""
    try:
        if type(link) is not SimulatorLinkPolicy:
            raise PairedImagesBuildError("A paired image set requires a typed simulator link policy")
        link = decode_paired_image_link(canonical_json(asdict(link)))
        if type(fixture_version) is not str or fixture_version not in _FIXTURE_VERSIONS:
            raise PairedImagesBuildError("Select a reviewed paired fixture version")
        if type(permanent_neighbors) is not bool or (permanent_neighbors and fixture_version != "v2"):
            raise PairedImagesBuildError("Explicit permanent neighbors require the paired v2 fixture")
        for digest, label in (
            (busybox_sha256, "BusyBox"), (analysis_runtime_manifest_sha256, "Analysis runtime manifest"),
            (simulator_runtime_manifest_sha256, "Simulator runtime manifest"),
        ):
            _check_digest(digest, label)
        if (netem_module is None) != (netem_module_sha256 is None):
            raise PairedImagesBuildError("A staged netem module requires its exact SHA-256 pin")
        if netem_module_sha256 is not None:
            _check_digest(netem_module_sha256, "Netem module")

        destination = output.resolve()
        runtime_roots = (analysis_runtime_root, simulator_runtime_root)
        if any(destination.is_relative_to(root.resolve(strict=True)) for root in runtime_roots):
            raise PairedImagesBuildError("The paired image set output must be outside both reviewed runtime directories")
        boot = decode_simulator_boot(_read_source(boot_enrollment, MAX_SIMULATOR_BOOT_BYTES, "Simulator boot enrollment"))
        analysis_peer = enroll_analysis_peer(link)
        simulator_peer = enroll_simulator_peer(boot, link)
        qdisc = fixture_version == "dns-qdisc"
        if fixture_version in ("dns-measurement", "dns-qdisc") and boot.pins.dns_sha256 is None:
            raise PairedImagesBuildError("The paired DNS image set requires an enabled simulated DNS provider")

        sources: dict[Path, bytes] = {}
        simulator_inputs = _simulator_project_inputs(qdisc=qdisc, permanent_neighbors=permanent_neighbors)
        for member in (*_analysis_project_inputs(fixture_version), *simulator_inputs):
            if member.source not in sources:
                sources[member.source] = _read_source(member.source, member.maximum, member.label)
        project_snapshot = MappingProxyType(sources)

        directory = create_image_set_output(output)
        analysis_archive = directory / "analysis.cpio.gz"
        simulator_archive = directory / "simulator.cpio.gz"
        analysis_sidecar = directory / "analysis-peer.v1.json"
        simulator_sidecar = directory / "simulator-peer.v1.json"
        boot_sidecar = directory / "simulator-boot.v1.json"
        records = {
            analysis_sidecar: analysis_peer.canonical_json,
            simulator_sidecar: simulator_peer.canonical_json,
            boot_sidecar: boot.canonical_json,
        }
        for path, raw in records.items():
            _write_new(path, raw)

        analysis_image = build_network_smoke(
            busybox, busybox_sha256, analysis_runtime_root, analysis_runtime_manifest, analysis_runtime_manifest_sha256,
            analysis_archive, peer_enrollment=analysis_sidecar, fixture_version=fixture_version,
            dns_qdisc_simulator_peer=simulator_sidecar if qdisc else None,
            simulator_neighbor=simulator_sidecar if permanent_neighbors else None, _project_snapshot=project_snapshot,
        )
        simulator_image = build_simulator_image(
            busybox, busybox_sha256, simulator_runtime_root, simulator_runtime_manifest, simulator_runtime_manifest_sha256,
            boot_sidecar, simulator_archive, peer_enrollment=simulator_sidecar,
            netem_module=netem_module, netem_module_sha256=netem_module_sha256,
            dns_qdisc_analysis_peer=analysis_sidecar if qdisc else None,
            analysis_neighbor=analysis_sidecar if permanent_neighbors else None, _project_snapshot=project_snapshot,
        )
        image_set = PairedImageSet(link, boot, analysis_image, simulator_image)
        fixture_sha256 = NETWORK_SMOKE_FILES_FIXTURE_SHA256 if fixture_version == "v2" else _FIXTURE_SOURCES[fixture_version][1]
        if (
            analysis_image.fixture_sha256 != fixture_sha256 or analysis_image.busybox_sha256 != busybox_sha256
            or analysis_image.runtime_manifest_sha256 != analysis_runtime_manifest_sha256
            or simulator_image.busybox_sha256 != busybox_sha256
            or simulator_image.runtime_manifest_sha256 != simulator_runtime_manifest_sha256
            or simulator_image.netem_module_sha256 != netem_module_sha256
            or (qdisc and simulator_image.dns_qdisc_permanent_neighbors is not True)
            or (analysis_image.simulator_neighbor_sha256 is not None) != permanent_neighbors
        ):
            raise PairedImagesBuildError("The paired image receipts differ from the requested inputs")

        receipts = {
            directory / "analysis-image.json": canonical_json(analysis_image.to_dict()) + b"\n",
            directory / "simulator-image.json": canonical_json(simulator_image.to_dict()) + b"\n",
        }
        for path, raw in receipts.items():
            _write_new(path, raw)
        for path, raw in (records | receipts).items():
            if _read_source(path, len(raw), "Paired image record") != raw:
                raise PairedImagesBuildError("A paired image record changed before publication")
        _verify_archive(analysis_archive, analysis_image.archive_sha256, analysis_image.archive_bytes)
        _verify_archive(simulator_archive, simulator_image.archive_sha256, simulator_image.archive_bytes)

        members = (*records, *receipts, analysis_archive, simulator_archive)
        with os.scandir(directory) as entries:
            names = {entry.name for entry in islice(entries, len(members) + 1)}
        if names != {path.name for path in members}:
            raise PairedImagesBuildError("The generated paired image set differs from its fixed inventory")
        if os.name == "posix":
            for path in members:
                path.chmod(0o444)
        publish_image_set_marker(directory, image_set.encoded())
        return image_set
    except PairedImagesBuildError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise PairedImagesBuildError(str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--link", type=Path, required=True, help="JSON link policy for the enrolled pair")
    parser.add_argument("--boot-enrollment", type=Path, required=True, help="Canonical simulator boot enrollment")
    parser.add_argument("--busybox", type=Path, required=True)
    parser.add_argument("--busybox-sha256", required=True)
    for role in ("analysis", "simulator"):
        parser.add_argument(f"--{role}-runtime-root", type=Path, required=True)
        parser.add_argument(f"--{role}-runtime-manifest", type=Path, required=True)
        parser.add_argument(f"--{role}-runtime-manifest-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True, help="New directory beneath a protected parent")
    parser.add_argument("--fixture-version", choices=_FIXTURE_VERSIONS, default="v2")
    parser.add_argument(
        "--permanent-neighbors", action="store_true",
        help="Pin reciprocal IPv4 neighbors for v2 instead of resolving the peer using ARP",
    )
    parser.add_argument("--netem-module", type=Path)
    parser.add_argument("--netem-module-sha256")
    inputs = vars(parser.parse_args(argv))
    try:
        link_bytes = _read_source(inputs["link"], MAX_PAIRED_IMAGE_LINK_BYTES, "Paired link policy")
        inputs["link"] = decode_paired_image_link(link_bytes)
        image_set = build_paired_images(**inputs)
    except (OSError, ValueError, RuntimeError) as exc:
        parser.exit(1, f"{exc}\n")
    sys.stdout.buffer.write(image_set.encoded())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
