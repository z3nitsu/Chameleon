# SPDX-License-Identifier: GPL-3.0-or-later
"""Canonical enrollment sidecar for a paired simulator image."""

from dataclasses import dataclass, field
from hashlib import sha256

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .simulator_boot import SimulatorBootEnrollment, _valid_digest
from .simulator_link import SimulatorLinkPolicy, _MAC_ADDRESS


MAX_SIMULATOR_PEER_BYTES = 2048
SIMULATOR_LINK_RECORD_PREFIX = b"CHAMELEON_SIMULATOR_LINK_V1 "
MAX_SIMULATOR_LINK_RECORD_BYTES = 16 * 1024
_VERSION = 1
_FIELDS = {"version", "simulator_mac", "link_policy_sha256", "boot_enrollment_sha256"}


class SimulatorPeerEnrollmentError(ValueError):
    """The sidecar does not match the immutable simulator peer profile."""


@dataclass(frozen=True, slots=True)
class SimulatorPeerEnrollment:
    """The enrolled guest MAC and identities of its reviewed link and boot records."""

    simulator_mac: str
    link_policy_sha256: str
    boot_enrollment_sha256: str
    canonical_json: bytes = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if (
            type(self.simulator_mac) is not str or not _MAC_ADDRESS.fullmatch(self.simulator_mac)
            or int(self.simulator_mac[:2], 16) & 3 != 2
        ):
            raise SimulatorPeerEnrollmentError("The simulator MAC must be a canonical locally administered unicast address")
        if not (_valid_digest(self.link_policy_sha256) and _valid_digest(self.boot_enrollment_sha256)):
            raise SimulatorPeerEnrollmentError("Simulator peer enrollment requires canonical lowercase SHA-256 digests")
        object.__setattr__(self, "canonical_json", canonical_json({
            "version": _VERSION,
            "simulator_mac": self.simulator_mac,
            "link_policy_sha256": self.link_policy_sha256,
            "boot_enrollment_sha256": self.boot_enrollment_sha256,
        }))

    @property
    def sha256(self) -> str:
        return sha256(self.canonical_json).hexdigest()


def enroll_simulator_peer(boot: SimulatorBootEnrollment, policy: SimulatorLinkPolicy) -> SimulatorPeerEnrollment:
    """Bind the simulator role of the reviewed link policy to its exact boot record."""
    if type(boot) is not SimulatorBootEnrollment or type(policy) is not SimulatorLinkPolicy:
        raise SimulatorPeerEnrollmentError("Simulator peer enrollment requires a typed boot record and simulator link policy")
    return SimulatorPeerEnrollment(policy.simulator.mac_address, policy.sha256, boot.sha256)


def decode_simulator_peer(raw: bytes) -> SimulatorPeerEnrollment:
    """Check the closed schema and exact canonical bytes of an enrolled peer sidecar."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_SIMULATOR_PEER_BYTES:
        raise SimulatorPeerEnrollmentError("Simulator peer enrollment requires bounded nonempty bytes")
    try:
        data = decode_json_object(raw)
    except ConfigurationError as exc:
        raise SimulatorPeerEnrollmentError("Simulator peer enrollment must be strict JSON") from exc
    if data.keys() != _FIELDS or type(data["version"]) is not int or data["version"] != _VERSION:
        raise SimulatorPeerEnrollmentError("Unknown simulator peer enrollment version or fields")
    enrollment = SimulatorPeerEnrollment(data["simulator_mac"], data["link_policy_sha256"], data["boot_enrollment_sha256"])
    if enrollment.canonical_json != raw:
        raise SimulatorPeerEnrollmentError("Simulator peer enrollment must match the exact canonical bytes")
    return enrollment
