# SPDX-License-Identifier: GPL-3.0-or-later
"""Decode paired simulator startup observations from a bounded console prefix."""

from dataclasses import dataclass, field
from hashlib import sha256
import re

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .route_netlink import _MAX_IFINDEX
from .simulation import compile_simulation
from .simulator_boot import SimulatorBootEnrollment
from .simulator_console import (
    MAX_SIMULATOR_STARTUP_BYTES,
    SimulatorConsoleError,
    SimulatorConsoleReadiness,
    find_simulator_readiness,
)
from .simulator_netem import SimulatorNetemError, _MAX_OUTPUT_BYTES, _require_baseline, _verify_netem
from .simulator_peer_enrollment import (
    MAX_SIMULATOR_LINK_RECORD_BYTES,
    SIMULATOR_LINK_RECORD_PREFIX,
    SimulatorPeerEnrollment,
)
from .simulator_readiness import SIMULATOR_READINESS_PREFIX, SimulatorReadinessError, _wire_bytes


_LINK_MARKER = SIMULATOR_LINK_RECORD_PREFIX[:-1]
_SERVICE_MARKER = SIMULATOR_READINESS_PREFIX[:-1]
_LINK_FIELDS = frozenset({
    "version", "world_sha256", "peer_enrollment_sha256", "link_policy_sha256", "ifindex", "kernel_release",
    "tc_version", "qdisc_sha256", "qdisc_base64",
})
_KERNEL_RELEASE = re.compile(r"[0-9][A-Za-z0-9._+-]{0,127}")
_TC_VERSION = re.compile(r"[0-9][A-Za-z0-9.+-]{0,47}")


class SimulatorPairedConsoleError(SimulatorConsoleError):
    """The retained prefix cannot establish the paired startup observations."""


@dataclass(frozen=True, slots=True)
class SimulatorLinkReadback:
    """Guest-declared link identity and the independently checked qdisc bytes."""

    world_sha256: str
    peer_enrollment_sha256: str
    link_policy_sha256: str
    ifindex: int
    kernel_release: str
    tc_version: str
    qdisc_sha256: str
    raw_qdisc: bytes = field(repr=False)
    observed_seed: int | None
    offset: int
    length: int


@dataclass(frozen=True, slots=True)
class PairedSimulatorConsoleReadiness:
    """Two verified records and their locations in the original console prefix."""

    link: SimulatorLinkReadback
    service: SimulatorConsoleReadiness

    @property
    def prefix_sha256(self) -> str:
        return self.service.prefix_sha256


def _decode_link(
    payload: bytes, *, boot: SimulatorBootEnrollment, peer: SimulatorPeerEnrollment, offset: int, length: int,
) -> SimulatorLinkReadback:
    try:
        data = decode_json_object(payload)
    except ConfigurationError as exc:
        raise SimulatorPairedConsoleError("The simulator link record has invalid JSON framing") from exc
    if data.keys() != _LINK_FIELDS or type(data["version"]) is not int or data["version"] != 1:
        raise SimulatorPairedConsoleError("The simulator link record has unknown fields or version")
    identities = boot.world.sha256, peer.sha256, peer.link_policy_sha256
    if (data["world_sha256"], data["peer_enrollment_sha256"], data["link_policy_sha256"]) != identities:
        raise SimulatorPairedConsoleError("The simulator link record differs from the reviewed world or peer enrollment")
    ifindex, kernel, tc = data["ifindex"], data["kernel_release"], data["tc_version"]
    if (
        type(ifindex) is not int or not 0 < ifindex <= _MAX_IFINDEX
        or type(kernel) is not str or not _KERNEL_RELEASE.fullmatch(kernel)
        or type(tc) is not str or not _TC_VERSION.fullmatch(tc)
    ):
        raise SimulatorPairedConsoleError("The simulator link record has invalid interface or version metadata")
    try:
        raw = _wire_bytes(data["qdisc_base64"], _MAX_OUTPUT_BYTES)
    except SimulatorReadinessError as exc:
        raise SimulatorPairedConsoleError("The simulator qdisc bytes use an invalid or overlong encoding") from exc
    qdisc_sha256 = sha256(raw).hexdigest()
    if data["qdisc_sha256"] != qdisc_sha256:
        raise SimulatorPairedConsoleError("The simulator qdisc digest differs from the retained bytes")
    if canonical_json(data) != payload:
        raise SimulatorPairedConsoleError("The simulator link record must use canonical JSON")

    plan = compile_simulation(boot.world).netem
    observed_seed = None
    try:
        if plan is None:
            _require_baseline(raw)
        else:
            observed_seed = _verify_netem(raw, plan)
    except SimulatorNetemError as exc:
        raise SimulatorPairedConsoleError("The simulator qdisc readback differs from the compiled world") from exc
    return SimulatorLinkReadback(*identities, ifindex, kernel, tc, qdisc_sha256, raw, observed_seed, offset, length)


def find_paired_simulator_readiness(
    prefix: bytes, *, boot: SimulatorBootEnrollment, peer: SimulatorPeerEnrollment,
) -> PairedSimulatorConsoleReadiness | None:
    """Check the link frame before the service frame and retain both raw locators.

    The caller establishes the console and VM generation. The decoded qdisc
    describes one guest scheduler listing. Peer delivery and host containment
    require independent observations.
    """
    if type(prefix) is not bytes or len(prefix) > MAX_SIMULATOR_STARTUP_BYTES:
        raise SimulatorPairedConsoleError("A bounded paired simulator console prefix is required")
    if type(boot) is not SimulatorBootEnrollment or type(peer) is not SimulatorPeerEnrollment or (
        peer.boot_enrollment_sha256 != boot.sha256
    ):
        raise SimulatorPairedConsoleError("The simulator peer enrollment differs from the main boot record")

    link = None
    service_started = False
    offset = 0
    while offset < len(prefix):
        newline = prefix.find(b"\n", offset)
        end = len(prefix) if newline == -1 else newline
        if prefix.startswith(_LINK_MARKER, offset):
            if link is not None:
                raise SimulatorPairedConsoleError("The paired simulator prefix contains multiple link records")
            if not prefix.startswith(SIMULATOR_LINK_RECORD_PREFIX, offset):
                if newline == -1 and end - offset == len(_LINK_MARKER):
                    break
                raise SimulatorPairedConsoleError("The paired simulator prefix contains a malformed link marker")
            body_end = end - 1 if prefix.endswith(b"\r", offset, end) else end
            if body_end - offset + 1 > MAX_SIMULATOR_LINK_RECORD_BYTES:
                raise SimulatorPairedConsoleError("The simulator link record exceeds its byte limit")
            if newline != -1:
                link = _decode_link(
                    prefix[offset + len(SIMULATOR_LINK_RECORD_PREFIX):body_end],
                    boot=boot, peer=peer, offset=offset, length=newline + 1 - offset,
                )
        elif prefix.startswith(_SERVICE_MARKER, offset):
            if link is None:
                raise SimulatorPairedConsoleError("The simulator service readiness marker precedes its link record")
            if service_started:
                raise SimulatorPairedConsoleError("The paired simulator prefix contains multiple service readiness markers")
            if not prefix.startswith(SIMULATOR_READINESS_PREFIX, offset):
                if newline == -1 and end - offset == len(_SERVICE_MARKER):
                    break
                raise SimulatorPairedConsoleError("The paired simulator prefix contains a malformed service readiness marker")
            service_started = True
        if newline == -1:
            break
        offset = newline + 1

    if link is not None and service_started:
        try:
            service = find_simulator_readiness(prefix, world=boot.world)
        except SimulatorConsoleError as exc:
            raise SimulatorPairedConsoleError("The paired simulator service readiness frame is invalid") from exc
        if service is not None:
            return PairedSimulatorConsoleReadiness(link, service)
    if len(prefix) == MAX_SIMULATOR_STARTUP_BYTES:
        raise SimulatorPairedConsoleError("The paired simulator prefix reached its limit before readiness")
    return None
