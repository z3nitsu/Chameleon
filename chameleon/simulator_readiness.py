# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate the simulator's bounded startup record against one compiled world."""

from __future__ import annotations

from base64 import b64decode, b64encode
from binascii import Error as Base64Error
from dataclasses import dataclass, field
from hashlib import sha256

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .simulation import SimulationExport, compile_simulation
from .simulator_dns import DNS_REPLY_LIMIT, SimulatorDnsError, verify_dns_readiness_reply
from .simulator_http import HTTP_REPLY_LIMIT, SimulatorHttpError, verify_http_readiness_reply
from .worlds import WorldPlan


SIMULATOR_READINESS_PREFIX = b"CHAMELEON_SIMULATOR_READY_V1 "
MAX_SIMULATOR_READINESS_BYTES = 8192
_FIELDS = frozenset({"world_sha256", "configuration_sha256", "dns_udp", "dns_tcp", "http"})


class SimulatorReadinessError(ValueError):
    """Local service observations do not establish the requested startup facts."""


@dataclass(frozen=True, slots=True)
class DnsReadinessReply:
    transaction: int
    raw: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class SimulatorReadiness:
    """Decoded local replies with the declared world and configuration identities."""

    world_sha256: str
    configuration_sha256: str
    dns_udp: DnsReadinessReply | None
    dns_tcp: DnsReadinessReply | None
    http: bytes | None = field(repr=False)


def _readiness_profile(world: WorldPlan) -> tuple[SimulationExport, str]:
    export = compile_simulation(world)
    if export.dns_response is None and export.http_status_code is None:
        raise SimulatorReadinessError("Simulator readiness requires a connected world with an enabled service")
    return export, sha256(canonical_json(export.to_dict()["files"])).hexdigest()


def _wire_bytes(value: object, maximum: int) -> bytes:
    if type(value) is not str or not 0 < len(value) <= 4 * ((maximum + 2) // 3) or not value.isascii():
        raise SimulatorReadinessError("The simulator reply encoding is outside its bounds")
    try:
        reply = b64decode(value, validate=True)
    except Base64Error:
        raise SimulatorReadinessError("The simulator reply is malformed base64") from None
    if len(reply) > maximum or b64encode(reply).decode("ascii") != value:
        raise SimulatorReadinessError("The simulator reply encoding is overlong or noncanonical")
    return reply


def _dns_record(value: object, export: SimulationExport) -> DnsReadinessReply | None:
    if export.dns_response is None and value is None:
        return None
    if export.dns_response is None or type(value) is not dict or value.keys() != {"transaction", "wire"}:
        raise SimulatorReadinessError("DNS observations differ from the enabled simulator profile")
    transaction = value["transaction"]
    if type(transaction) is not int or not 0 <= transaction <= 65535:
        raise SimulatorReadinessError("A bounded DNS transaction identity is required")
    raw = _wire_bytes(value["wire"], DNS_REPLY_LIMIT)
    verify_dns_readiness_reply(raw, transaction=transaction, expected=export.dns_response)
    return DnsReadinessReply(transaction, raw)


def _check(data: dict[str, object], export: SimulationExport, configs: str) -> SimulatorReadiness:
    if data.keys() != _FIELDS or (data["world_sha256"], data["configuration_sha256"]) != (export.world_sha256, configs):
        raise SimulatorReadinessError("The simulator startup record belongs to a different world or configuration")
    try:
        udp = _dns_record(data["dns_udp"], export)
        tcp = _dns_record(data["dns_tcp"], export)
        if udp is not None and tcp is not None and udp.transaction == tcp.transaction:
            raise SimulatorReadinessError("UDP and TCP readiness queries require distinct DNS transaction IDs")
        http = None
        if export.http_status_code is not None:
            http = _wire_bytes(data["http"], HTTP_REPLY_LIMIT)
            verify_http_readiness_reply(http, expected_status=export.http_status_code)
        elif data["http"] is not None:
            raise SimulatorReadinessError("HTTP observations differ from the enabled simulator profile")
    except (SimulatorDnsError, SimulatorHttpError) as exc:
        raise SimulatorReadinessError("A simulator reply failed its compiled service check") from exc
    return SimulatorReadiness(export.world_sha256, configs, udp, tcp, http)


def decode_simulator_readiness(frame: bytes, *, world: WorldPlan) -> SimulatorReadiness:
    """Decode one record extracted from the enrolled simulator's startup stream.

    The caller establishes the fresh console, boot image, and process identity.
    The record characterizes only the supplied local probes. Network containment,
    partner delivery, disabled listeners, and shaping need independent checks.
    """
    export, configs = _readiness_profile(world)
    if (
        type(frame) is not bytes or not len(SIMULATOR_READINESS_PREFIX) < len(frame) <= MAX_SIMULATOR_READINESS_BYTES
        or not frame.startswith(SIMULATOR_READINESS_PREFIX) or not frame.endswith(b"\n")
    ):
        raise SimulatorReadinessError("A single bounded simulator startup record is required")
    payload = frame[len(SIMULATOR_READINESS_PREFIX):-1]
    try:
        data = decode_json_object(payload)
        if canonical_json(data) != payload:
            raise SimulatorReadinessError("The simulator startup record must use canonical JSON")
    except (ConfigurationError, RecursionError):
        raise SimulatorReadinessError("The simulator startup record has invalid JSON framing") from None
    return _check(data, export, configs)


def encode_simulator_readiness(
    world: WorldPlan, *, dns_udp: DnsReadinessReply | None, dns_tcp: DnsReadinessReply | None, http: bytes | None,
) -> bytes:
    """Encode checked fixed replies for the private startup stream."""
    export, configs = _readiness_profile(world)

    def wire(raw: bytes, maximum: int) -> str:
        if type(raw) is not bytes or not 0 < len(raw) <= maximum:
            raise SimulatorReadinessError("The simulator reply is outside its bounds")
        return b64encode(raw).decode("ascii")

    def dns(reply: DnsReadinessReply | None) -> dict[str, object] | None:
        if reply is None:
            return None
        if type(reply) is not DnsReadinessReply:
            raise SimulatorReadinessError("A typed simulator DNS reply is required")
        return {"transaction": reply.transaction, "wire": wire(reply.raw, DNS_REPLY_LIMIT)}

    data = {
        "world_sha256": export.world_sha256,
        "configuration_sha256": configs,
        "dns_udp": dns(dns_udp),
        "dns_tcp": dns(dns_tcp),
        "http": None if http is None else wire(http, HTTP_REPLY_LIMIT),
    }
    _check(data, export, configs)
    frame = SIMULATOR_READINESS_PREFIX + canonical_json(data) + b"\n"
    if len(frame) > MAX_SIMULATOR_READINESS_BYTES:
        raise SimulatorReadinessError("The simulator startup record exceeds its byte limit")
    return frame
