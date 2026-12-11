# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode an independently pinned manifest for the fixed isolation image set."""

from dataclasses import dataclass, fields
from hashlib import sha256

from .broker_isolation_fixture import isolation_fixture
from .config import ConfigurationError, decode_json_object
from .evidence_manifest import _SHA256, _fields, canonical_json
from .isolation_probe_enrollment import compile_isolation_probe
from .scoped_route_probe_receipt import ScopedIsolationProbeReceipt


MAX_ISOLATION_PROBE_IMAGES_BYTES = 16 * 1024
_MANIFEST_FIELDS = {"version", "scope", "environments"}
_ENVIRONMENT_FIELDS = {"instance_id", "topology", "topology_sha256", "images"}
_IMAGE_ROW_FIELDS = {"role", "initrd", "guest_mac", "frontend_mac", "image"}
_RECEIPT_FIELDS = {field.name for field in fields(ScopedIsolationProbeReceipt)}


@dataclass(frozen=True, slots=True)
class IsolationProbeImage:
    initrd: str
    guest_mac: bytes
    frontend_mac: bytes
    image: ScopedIsolationProbeReceipt


@dataclass(frozen=True, slots=True)
class IsolationProbeImageSet:
    _rows: tuple[tuple[str, str, tuple[tuple[str, IsolationProbeImage], ...]], ...]

    @property
    def topology_sha256(self) -> dict[str, str]:
        return {instance: digest for instance, digest, _ in self._rows}

    @property
    def environments(self) -> dict[str, dict[str, IsolationProbeImage]]:
        return {instance: dict(images) for instance, _, images in self._rows}


def decode_isolation_probe_images(raw: bytes, *, expected_sha256: str) -> IsolationProbeImageSet:
    """Check exact manifest bytes and rederive each role's fixed topology and probe pins."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_ISOLATION_PROBE_IMAGES_BYTES:
        raise ConfigurationError("The isolation image manifest is empty or exceeds its byte limit")
    if type(expected_sha256) is not str or _SHA256.fullmatch(expected_sha256) is None:
        raise ConfigurationError("The isolation image manifest requires a lowercase SHA-256 pin")
    if sha256(raw).hexdigest() != expected_sha256:
        raise ConfigurationError("The isolation image manifest differs from its recorded SHA-256")

    try:
        document = _fields(decode_json_object(raw), "isolation image manifest", _MANIFEST_FIELDS)
        if type(document["version"]) is not int or document["version"] != 1 or document["scope"] != "isolation-probe-images":
            raise ConfigurationError("The isolation image manifest requires the exact version and scope")
        fixtures = isolation_fixture()
        rows = document["environments"]
        if type(rows) is not list or len(rows) != len(fixtures):
            raise ConfigurationError("The isolation image manifest requires both fixed environments")
        build_inputs = set()
        archive_digests = set()
        environments = []
        for value, fixture in zip(rows, fixtures, strict=True):
            row = _fields(value, "isolation image environment", _ENVIRONMENT_FIELDS)
            instance = fixture.binding.instance_id
            topology_sha256 = fixture.binding.plan.sha256
            if (row["instance_id"], row["topology"], row["topology_sha256"]) != (
                instance, f"topology-{instance}.json", topology_sha256,
            ):
                raise ConfigurationError("The isolation image environment differs from its exact fixed topology")
            images = row["images"]
            if type(images) is not list or len(images) != len(fixture.ports):
                raise ConfigurationError("The isolation image manifest requires all three fixed roles in each environment")

            decoded = []
            for value_image, port in zip(images, fixture.ports, strict=True):
                entry = _fields(value_image, "isolation image", _IMAGE_ROW_FIELDS)
                role = port.attachment.machine_id
                initrd = f"isolation-{instance}.{role}.cpio.gz"
                if (entry["role"], entry["initrd"], entry["guest_mac"], entry["frontend_mac"]) != (
                    role, initrd, port.guest_mac.hex(), port.frontend_mac.hex(),
                ):
                    raise ConfigurationError("The isolation image role, filename or MACs differ from the fixed fixture")
                image = ScopedIsolationProbeReceipt(**_fields(entry["image"], "isolation image receipt", _RECEIPT_FIELDS))
                routes, probe = compile_isolation_probe(
                    instance, role, environment_sha256=topology_sha256,
                    guest_mac=port.guest_mac.hex(":"), frontend_mac=port.frontend_mac.hex(":"),
                )
                if (image.machine_id, image.environment_sha256, image.routes_sha256, image.isolation_probe_sha256) != (
                    role, topology_sha256, routes.sha256, probe.sha256,
                ):
                    raise ConfigurationError("The isolation image receipt differs from its fixed route and probe enrollment")
                archive_digests.add(image.archive_sha256)
                build_inputs.add((image.busybox_sha256, image.runtime_manifest_sha256, image.init_sha256))
                decoded.append((role, IsolationProbeImage(initrd, port.guest_mac, port.frontend_mac, image)))
            environments.append((instance, topology_sha256, tuple(decoded)))

        if len(archive_digests) != 6 or len(build_inputs) != 1:
            raise ConfigurationError("The isolation images require distinct archives from common build inputs")
        if canonical_json(document) + b"\n" != raw:
            raise ConfigurationError("The isolation image manifest must be canonical JSON followed by LF")
        return IsolationProbeImageSet(tuple(environments))
    except ConfigurationError:
        raise
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
