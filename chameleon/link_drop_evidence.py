# SPDX-License-Identifier: GPL-3.0-or-later
"""Lossless, bounded counter observations for the disposable bridge guest."""

from dataclasses import asdict
import re

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .link_control_evidence import MAX_LISTING_BYTES, LinkControl, link_controls
from .link_drop_counters import CountedFirewallFacts, inspect_counted_firewall
from .link_firewall import LinkFirewallError
from .simulator_link import SimulatorLinkPolicy


MAX_FRAME_INTERVAL_NS = 60_000_000_000
_MAX_SAMPLE_BYTES = 1024
_ETHERNET_HEADER_BYTES = 14
_ROLES = ("analysis", "simulator")
# Only the four decimal literals in a fully inspected native listing may change.
# Keep their original order, including when nft prints bytes before packets.
_COUNTER = re.compile(rb'("(?:packets|bytes)"\s*:\s*)(0|[1-9][0-9]{0,19})(?=\s*[,}])')


def _inspect(policy: SimulatorLinkPolicy, listing: bytes) -> CountedFirewallFacts:
    if type(listing) is not bytes or not 0 < len(listing) <= MAX_LISTING_BYTES:
        raise ConfigurationError("The counted bridge listing exceeds its evidence budget")
    try:
        return inspect_counted_firewall(policy, ruleset_json=listing)
    except LinkFirewallError as exc:
        raise ConfigurationError(f"Invalid counted bridge listing: {exc}") from None


def _numbers(listing: bytes) -> list[int]:
    values = [int(match[2]) for match in _COUNTER.finditer(listing)]
    if len(values) != 4:
        raise ConfigurationError("Expected four native bridge counter values")
    return values


def _reconstruct(previous: bytes, values: object) -> bytes:
    if (
        type(values) is not list or len(values) != 4
        or any(type(value) is not int or not 0 <= value < 2**64 for value in values)
    ):
        raise ConfigurationError("Invalid bridge counter values")
    _numbers(previous)
    literals = iter(str(value).encode("ascii") for value in values)
    return _COUNTER.sub(lambda match: match[1] + next(literals), previous)


def require_initial_listing(policy: SimulatorLinkPolicy, listing: bytes) -> CountedFirewallFacts:
    """Require two unused ingress drop rules before sending the first control."""
    facts = _inspect(policy, listing)
    if any(_numbers(listing)):
        raise ConfigurationError("Bridge drop counters must start at zero")
    return facts


def record_drop_sample(
    policy: SimulatorLinkPolicy, previous: bytes, current: bytes, generation: int,
    direction: str, control: LinkControl,
) -> bytes:
    """Check a single transfer and encode its exact subsequent native listing."""
    if type(generation) is not int or not 0 < generation < 2**32:
        raise ConfigurationError("Invalid bridge ruleset generation")
    if direction not in _ROLES or control not in link_controls(direction):
        raise ConfigurationError("Unknown bridge transfer")
    before, after = _inspect(policy, previous), _inspect(policy, current)
    values = _numbers(current)
    if before.stable_sha256 != after.stable_sha256 or _reconstruct(previous, values) != current:
        raise ConfigurationError("The bridge listing changed outside the counter values")
    for role in _ROLES:
        first, last = getattr(before, role), getattr(after, role)
        denied = int(role == direction and not control.allowed)
        # For these fixed untagged TAP frames the netdev hook sees the skb
        # after Ethernet header removal. TAP RX still counts the entire frame.
        if (
            last.packets - first.packets != denied
            or last.bytes - first.bytes != denied * (len(control.frame) - _ETHERNET_HEADER_BYTES)
        ):
            raise ConfigurationError("The ingress drop counters differ from the expected bridge transfer")
    return canonical_json({
        "direction": direction, "control": control.name, "generation": generation,
        "ruleset_sha256": after.ruleset_sha256, "counter_values": values,
        "analysis": asdict(after.analysis), "simulator": asdict(after.simulator),
    })


def verify_drop_sample(
    policy: SimulatorLinkPolicy, previous: bytes, payload: bytes, generation: int,
    direction: str, control: LinkControl,
) -> tuple[bytes, dict[str, object]]:
    """Rebuild the native bytes and recheck the complete policy and both roles."""
    if type(payload) is not bytes or not 0 < len(payload) <= _MAX_SAMPLE_BYTES:
        raise ConfigurationError("Invalid bridge drop observation size")
    if type(previous) is not bytes or not 0 < len(previous) <= MAX_LISTING_BYTES:
        raise ConfigurationError("Invalid previous bridge listing size")
    row = decode_json_object(payload)
    current = _reconstruct(previous, row.get("counter_values"))
    if record_drop_sample(policy, previous, current, generation, direction, control) != payload:
        raise ConfigurationError("The bridge drop observation differs from the reconstructed ruleset")
    return current, row
