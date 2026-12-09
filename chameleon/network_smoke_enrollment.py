# SPDX-License-Identifier: GPL-3.0-or-later
"""Immutable analysis-side enrollment for the paired network fixture."""

import json
import re
from dataclasses import dataclass, field
from hashlib import sha256

from .config import ConfigurationError, decode_json_object
from .simulator_link import SimulatorLinkPolicy, _MAC_ADDRESS


MAX_ANALYSIS_PEER_BYTES = 2048
_SHA256 = re.compile(r"[0-9a-f]{64}")
_FIELDS = {"version", "analysis_mac", "link_policy_sha256"}


@dataclass(frozen=True, slots=True)
class AnalysisPeerEnrollment:
    """Bind the reviewed analysis MAC to the exact paired link assignment."""

    analysis_mac: str
    link_policy_sha256: str
    canonical_json: bytes = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if (
            type(self.analysis_mac) is not str or not _MAC_ADDRESS.fullmatch(self.analysis_mac)
            or int(self.analysis_mac[:2], 16) & 3 != 2
            or type(self.link_policy_sha256) is not str or not _SHA256.fullmatch(self.link_policy_sha256)
        ):
            raise ValueError("Analysis peer enrollment requires a locally administered unicast MAC and link digest")
        record = {
            "version": 1, "analysis_mac": self.analysis_mac, "link_policy_sha256": self.link_policy_sha256,
        }
        object.__setattr__(self, "canonical_json", json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii"))

    @property
    def sha256(self) -> str:
        return sha256(self.canonical_json).hexdigest()


def enroll_analysis_peer(policy: SimulatorLinkPolicy) -> AnalysisPeerEnrollment:
    """Enroll the analysis endpoint from an operator-reviewed pair."""
    if type(policy) is not SimulatorLinkPolicy:
        raise ValueError("Analysis peer enrollment requires a typed simulator link policy")
    return AnalysisPeerEnrollment(policy.analysis.mac_address, policy.sha256)


def decode_analysis_peer(raw: bytes) -> AnalysisPeerEnrollment:
    """Validate the closed schema and canonical bytes of the paired sidecar."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_ANALYSIS_PEER_BYTES:
        raise ValueError("Analysis peer enrollment requires bounded bytes")
    try:
        data = decode_json_object(raw)
    except ConfigurationError as exc:
        raise ValueError("Analysis peer enrollment must be strict JSON") from exc
    if data.keys() != _FIELDS or type(data["version"]) is not int or data["version"] != 1:
        raise ValueError("Unknown analysis peer enrollment version or fields")
    peer = AnalysisPeerEnrollment(data["analysis_mac"], data["link_policy_sha256"])
    if peer.canonical_json != raw:
        raise ValueError("Analysis peer enrollment requires the exact canonical bytes")
    return peer
