# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode an independently pinned manifest for offline DNS study images."""

from dataclasses import dataclass, fields
from hashlib import sha256
import re

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import EvidenceError, _SHA256, _fields, _matching, canonical_json
from .network_attribution import _LOGICAL_ID, _MAX_ENVIRONMENTS
from .network_environment import MAX_MACHINES
from .scoped_route_probe_receipt import ScopedDnsFrontendProbeReceipt


# 128 maximal receipts across 32 environments occupy 134,547 canonical bytes.
MAX_DNS_STUDY_IMAGES_BYTES = 132 * 1024
_MANIFEST_FIELDS = {"version", "scope", "topology", "topology_sha256", "environments"}
_ENVIRONMENT_FIELDS = {"instance_id", "clients"}
_CLIENT_FIELDS = {"initrd", "guest_mac", "image"}
_IMAGE_FIELDS = {field.name for field in fields(ScopedDnsFrontendProbeReceipt)}
_MAC = re.compile(r"[0-9a-f]{12}")


@dataclass(frozen=True, slots=True)
class DnsFrontendStudyImage:
    guest_mac: bytes
    image: ScopedDnsFrontendProbeReceipt


@dataclass(frozen=True, slots=True)
class DnsFrontendStudyImages:
    topology_sha256: str
    _environments: tuple[tuple[str, tuple[tuple[str, DnsFrontendStudyImage], ...]], ...]

    @property
    def environments(self) -> dict[str, dict[str, DnsFrontendStudyImage]]:
        return {instance: dict(clients) for instance, clients in self._environments}


def _decode_client(value: object, instance: str, topology_sha256: str) -> DnsFrontendStudyImage:
    row = _fields(value, "DNS study image client", _CLIENT_FIELDS)
    mac = bytes.fromhex(_matching(row["guest_mac"], "DNS study image guest MAC", _MAC))
    if mac[0] & 3 != 2:
        raise ConfigurationError("The DNS study image requires a locally administered unicast guest MAC")
    receipt = _fields(row["image"], "DNS study image receipt", _IMAGE_FIELDS)
    try:
        image = ScopedDnsFrontendProbeReceipt(**receipt)
    except ValueError as exc:
        raise ConfigurationError(str(exc)) from exc
    if image.environment_sha256 != topology_sha256:
        raise ConfigurationError("The DNS study image receipt differs from the declared topology")
    if row["initrd"] != f"dns-{instance}.{image.machine_id}.cpio.gz":
        raise ConfigurationError("The DNS study archive name differs from its instance and client")
    return DnsFrontendStudyImage(mac, image)


def decode_dns_frontend_study_images(raw: bytes, *, expected_sha256: str) -> DnsFrontendStudyImages:
    """Check exact manifest bytes and decode the common topology's image roster."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_DNS_STUDY_IMAGES_BYTES:
        raise ConfigurationError("The DNS study image manifest is empty or exceeds its byte limit")
    if type(expected_sha256) is not str or _SHA256.fullmatch(expected_sha256) is None:
        raise ConfigurationError("The DNS study image manifest requires a lowercase SHA-256 pin")
    if sha256(raw).hexdigest() != expected_sha256:
        raise ConfigurationError("The DNS study image manifest differs from its recorded SHA-256")

    try:
        document = _fields(decode_json_object(raw), "DNS study image manifest", _MANIFEST_FIELDS)
        if (
            type(document["version"]) is not int or document["version"] != 1
            or document["scope"] != "dns-frontend-study-images" or document["topology"] != "topology.json"
        ):
            raise ConfigurationError("The DNS study image manifest requires the exact version, scope and topology name")
        topology_sha256 = _matching(document["topology_sha256"], "DNS study image topology SHA-256", _SHA256)
        rows = document["environments"]
        if type(rows) is not list or not 1 <= len(rows) <= _MAX_ENVIRONMENTS:
            raise ConfigurationError("The DNS study image manifest requires a bounded environment roster")

        environments: list[tuple[str, tuple[tuple[str, DnsFrontendStudyImage], ...]]] = []
        seen_archives: set[str] = set()
        seen_probes: set[str] = set()
        build_inputs: set[tuple[str, str, str]] = set()
        common_roster: tuple[tuple[str, bytes], ...] | None = None
        previous_instance = ""
        for value in rows:
            row = _fields(value, "DNS study image environment", _ENVIRONMENT_FIELDS)
            instance = _matching(row["instance_id"], "DNS study image instance ID", _LOGICAL_ID)
            if instance <= previous_instance:
                raise ConfigurationError("The DNS study image manifest requires sorted, distinct instance IDs")
            clients = row["clients"]
            if type(clients) is not list or not 2 <= len(clients) <= MAX_MACHINES - len(seen_archives):
                raise ConfigurationError("The DNS study image manifest requires a bounded client roster")

            decoded = []
            previous_machine = ""
            for client in clients:
                entry = _decode_client(client, instance, topology_sha256)
                image = entry.image
                machine = image.machine_id
                if machine <= previous_machine:
                    raise ConfigurationError("The DNS study image manifest requires sorted, distinct client IDs")
                if image.archive_sha256 in seen_archives or image.dns_probe_sha256 in seen_probes:
                    raise ConfigurationError("The DNS study image manifest requires distinct archive and probe SHA-256 digests")
                seen_archives.add(image.archive_sha256)
                seen_probes.add(image.dns_probe_sha256)
                build_inputs.add((image.busybox_sha256, image.runtime_manifest_sha256, image.init_sha256))
                decoded.append((machine, entry))
                previous_machine = machine

            roster = tuple((machine, entry.guest_mac) for machine, entry in decoded)
            if common_roster is None:
                common_roster = roster
            elif roster != common_roster:
                raise ConfigurationError("The DNS study image environments require the same client IDs and guest MACs")
            environments.append((instance, tuple(decoded)))
            previous_instance = instance

        if len(build_inputs) != 1:
            raise ConfigurationError("The DNS study images require common BusyBox, runtime manifest and init digests")
        if canonical_json(document) + b"\n" != raw:
            raise ConfigurationError("The DNS study image manifest must be canonical JSON followed by LF")
        return DnsFrontendStudyImages(topology_sha256, tuple(environments))
    except EvidenceError as exc:
        raise ConfigurationError(str(exc)) from exc
