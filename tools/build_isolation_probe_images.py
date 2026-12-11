# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the six reviewed guest images for the fixed UDP isolation fixture."""

import argparse
from hashlib import sha256
import os
from pathlib import Path
import sys

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.broker_isolation_fixture import isolation_fixture
from chameleon.evidence_manifest import canonical_json
from chameleon.isolation_probe_images import decode_isolation_probe_images
from chameleon.scoped_route_probe_receipt import ScopedIsolationProbeReceipt

from .build_blackout_probe import ProbeBuildError, _read_source, _write_new
from .build_scoped_route_probe import _ISOLATION_PROJECT_MODULES, _read_project_sources, build_scoped_route_probe
from .scoped_image_set_output import create_image_set_output, publish_image_set_marker


class IsolationProbeImagesBuildError(ProbeBuildError):
    """The reviewed inputs or completed isolation image set could not be verified."""


def build_isolation_probe_images(
    busybox: Path, busybox_sha256: str, runtime_root: Path, runtime_manifest: Path,
    runtime_manifest_sha256: str, output: Path,
) -> dict[str, object]:
    """Build offline from the fixed alpha and beta plans and reviewed runtime files."""
    try:
        if output.resolve().is_relative_to(runtime_root.resolve(strict=True)):
            raise IsolationProbeImagesBuildError("The isolation image set output must be outside the reviewed runtime directory")
        project_sources = _read_project_sources(_ISOLATION_PROJECT_MODULES)
        init_sha256 = sha256(project_sources.init).hexdigest()
        directory = create_image_set_output(output)
        environments = []
        for fixture in isolation_fixture():
            instance = fixture.binding.instance_id
            plan = fixture.binding.plan
            topology = f"topology-{instance}.json"
            _write_new(directory / topology, plan.canonical_json)
            images = []
            for port in fixture.ports:
                role = port.attachment.machine_id
                path = directory / f"isolation-{instance}.{role}.cpio.gz"
                image = build_scoped_route_probe(
                    busybox, busybox_sha256, runtime_root, runtime_manifest, runtime_manifest_sha256, path,
                    environment=plan, machine_id=role, guest_mac=port.guest_mac.hex(":"), isolation_instance_id=instance,
                    _project_sources=project_sources,
                )
                archive = _read_source(path, MAX_BOOT_ARTIFACT_BYTES - 1, "Isolation probe image")
                if type(image) is not ScopedIsolationProbeReceipt or (
                    image.busybox_sha256, image.runtime_manifest_sha256, image.init_sha256, image.archive_sha256, image.archive_bytes,
                ) != (busybox_sha256, runtime_manifest_sha256, init_sha256, sha256(archive).hexdigest(), len(archive)):
                    raise IsolationProbeImagesBuildError("An isolation image differs from its reviewed inputs or archive receipt")
                if os.name == "posix":
                    path.chmod(0o444)
                images.append({"role": role, "initrd": path.name, "guest_mac": port.guest_mac.hex(),
                               "frontend_mac": port.frontend_mac.hex(), "image": image.to_dict()})
            environments.append({"instance_id": instance, "topology": topology, "topology_sha256": plan.sha256, "images": images})
        manifest = {"version": 1, "scope": "isolation-probe-images", "environments": environments}
        raw = canonical_json(manifest) + b"\n"
        decode_isolation_probe_images(raw, expected_sha256=sha256(raw).hexdigest())
        publish_image_set_marker(directory, raw)
        return manifest
    except IsolationProbeImagesBuildError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise IsolationProbeImagesBuildError(str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--busybox", required=True, type=Path)
    parser.add_argument("--busybox-sha256", required=True)
    parser.add_argument("--runtime-root", required=True, type=Path)
    parser.add_argument("--runtime-manifest", required=True, type=Path)
    parser.add_argument("--runtime-manifest-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path, help="New isolation image set directory")
    args = parser.parse_args(argv)
    try:
        manifest = build_isolation_probe_images(**vars(args))
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{exc}\n")
    sys.stdout.buffer.write(canonical_json(manifest) + b"\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
