# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode an independently pinned manifest for offline UDP guest images."""

from dataclasses import dataclass, fields
from hashlib import sha256
import re

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import EvidenceError, _SHA256, _fields, _matching, canonical_json
from .network_attribution import _LOGICAL_ID, _MAX_ENVIRONMENTS
from .scoped_route_probe_receipt import ScopedRouteProbeReceipt


MAX_UDP_BATCH_IMAGES_BYTES = 128 * 1024
_MANIFEST_FIELDS = {"version", "scope", "topology", "topology_sha256", "pairs"}
_PAIR_FIELDS = {"instance_id", "traffic_tag_sha256", "sender", "receiver"}
_ROLE_FIELDS = {"initrd", "guest_mac", "image"}
_IMAGE_FIELDS = {field.name for field in fields(ScopedRouteProbeReceipt)}
_MAC = re.compile(r"[0-9a-f]{12}")


@dataclass(frozen=True, slots=True)
class UdpProbeBatchImage:
    guest_mac: bytes
    image: ScopedRouteProbeReceipt


@dataclass(frozen=True, slots=True)
class UdpProbeBatchImagesPair:
    traffic_tag_sha256: str
    sender: UdpProbeBatchImage
    receiver: UdpProbeBatchImage


@dataclass(frozen=True, slots=True)
class UdpProbeBatchImages:
    topology_sha256: str
    _pairs: tuple[tuple[str, UdpProbeBatchImagesPair], ...]

    @property
    def pairs(self) -> dict[str, UdpProbeBatchImagesPair]:
        return dict(self._pairs)


def _decode_role(value: object, instance: str, role: str, topology_sha256: str) -> UdpProbeBatchImage:
    row = _fields(value, "UDP batch image role", _ROLE_FIELDS)
    if row["initrd"] != f"udp-{instance}-{role}.cpio.gz":
        raise ConfigurationError("The UDP batch archive name differs from its instance and role")
    mac = bytes.fromhex(_matching(row["guest_mac"], "UDP batch image guest MAC", _MAC))
    if mac[0] & 3 != 2:
        raise ConfigurationError("The UDP batch image requires a locally administered unicast guest MAC")
    receipt = _fields(row["image"], "UDP batch image receipt", _IMAGE_FIELDS)
    try:
        image = ScopedRouteProbeReceipt(**receipt)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    if image.udp_probe_sha256 is None or image.environment_sha256 != topology_sha256:
        raise ConfigurationError("The UDP batch image receipt differs from the declared topology or UDP profile")
    return UdpProbeBatchImage(mac, image)


def decode_udp_probe_batch_images(raw: bytes, *, expected_sha256: str) -> UdpProbeBatchImages:
    """Verify the manifest's exact bytes and decode its bounded image roster."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_UDP_BATCH_IMAGES_BYTES:
        raise ConfigurationError("The UDP batch image manifest is empty or exceeds its byte limit")
    if type(expected_sha256) is not str or _SHA256.fullmatch(expected_sha256) is None:
        raise ConfigurationError("The UDP batch image manifest requires a lowercase SHA-256 pin")
    if sha256(raw).hexdigest() != expected_sha256:
        raise ConfigurationError("The UDP batch image manifest differs from its recorded SHA-256")

    try:
        document = _fields(decode_json_object(raw), "UDP batch image manifest", _MANIFEST_FIELDS)
        if (
            type(document["version"]) is not int or document["version"] != 1
            or document["scope"] != "udp-peer-batch-images" or document["topology"] != "topology.json"
        ):
            raise ConfigurationError("The UDP batch image manifest requires the exact version, scope and topology name")
        topology_sha256 = _matching(document["topology_sha256"], "UDP batch image topology SHA-256", _SHA256)
        rows = document["pairs"]
        if type(rows) is not list or not 2 <= len(rows) <= _MAX_ENVIRONMENTS:
            raise ConfigurationError("The UDP batch image manifest requires a bounded pair roster")

        pairs = []
        seen_tags: set[str] = set()
        seen_archives: set[str] = set()
        previous = ""
        for value in rows:
            row = _fields(value, "UDP batch image pair", _PAIR_FIELDS)
            instance = _matching(row["instance_id"], "UDP batch image instance ID", _LOGICAL_ID)
            if instance <= previous:
                raise ConfigurationError("The UDP batch image manifest requires sorted, distinct instance IDs")
            tag = _matching(row["traffic_tag_sha256"], "UDP batch image traffic tag", _SHA256)
            sender = _decode_role(row["sender"], instance, "sender", topology_sha256)
            receiver = _decode_role(row["receiver"], instance, "receiver", topology_sha256)
            archives = {sender.image.archive_sha256, receiver.image.archive_sha256}
            if tag in seen_tags or len(archives) != 2 or seen_archives & archives:
                raise ConfigurationError("The UDP batch image manifest requires distinct traffic tags and archive digests")
            if sender.image.machine_id == receiver.image.machine_id:
                raise ConfigurationError("The UDP batch image manifest requires distinct sender and receiver machines")

            seen_tags.add(tag)
            seen_archives.update(archives)
            pairs.append((instance, UdpProbeBatchImagesPair(tag, sender, receiver)))
            previous = instance
        if canonical_json(document) + b"\n" != raw:
            raise ConfigurationError("The UDP batch image manifest must be canonical JSON followed by LF")
        return UdpProbeBatchImages(topology_sha256, tuple(pairs))
    except EvidenceError as exc:
        raise ConfigurationError(str(exc)) from exc
