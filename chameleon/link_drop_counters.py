# SPDX-License-Identifier: GPL-3.0-or-later
"""Count explicit ingress drops in the disposable bridge qualification guest.

The deployed link uses a separate profile. These counters identify the rule
and direction in one saved fixture listing. Attribution to a specific frame
also requires exclusive operation and matching observations on both TAPs.
"""

from dataclasses import dataclass, field
from hashlib import sha256

from .config import decode_json_object
from .link_firewall import (
    LinkFirewallError, _group_objects, _json, _policy_objects, _read_entries, _rule, _scope_entries,
)
from .simulator_link import SimulatorLinkPolicy


_INGRESS = ("analysis_ingress", "simulator_ingress")


@dataclass(frozen=True, slots=True)
class DropCounter:
    """Native rule handle and unsigned counter readings from one ingress chain."""

    handle: int
    packets: int
    bytes: int

    def __post_init__(self) -> None:
        if type(self.handle) is not int or not 0 < self.handle < 2**63:
            raise LinkFirewallError("The ingress drop requires a native rule handle")
        if any(type(value) is not int or not 0 <= value < 2**64 for value in (self.packets, self.bytes)):
            raise LinkFirewallError("The ingress drop requires unsigned packet and byte counts")


@dataclass(frozen=True, slots=True)
class CountedFirewallFacts:
    """Verified fixture listing, including a digest with only counter readings zeroed."""

    rendered_policy_sha256: str
    ruleset_sha256: str
    nftables_version: str
    stable_sha256: str
    analysis: DropCounter
    simulator: DropCounter
    live_containment_verified: bool = field(default=False, init=False)


def _counted_objects(policy: SimulatorLinkPolicy) -> list[dict[str, object]]:
    objects = _policy_objects(policy)
    for chain in _INGRESS:
        objects.append(_rule("netdev", chain, [{"counter": {"packets": 0, "bytes": 0}}], "drop"))
    return objects


def render_counted_firewall(policy: SimulatorLinkPolicy) -> bytes:
    """Append a counted drop after the permitted frames on each default-drop TAP."""
    commands = [
        {"add" if "rule" in entry else "create": entry}
        for entry in _counted_objects(policy)
    ]
    return _json({"nftables": commands}) + b"\n"


def _take_counter(entries: list[object], chain: str) -> DropCounter:
    # Only the final rule on each TAP can carry a variable counter. The full
    # policy comparison below checks the verdict and every other expression.
    for entry in reversed(entries):
        rule = entry.get("rule") if isinstance(entry, dict) else None
        if not isinstance(rule, dict) or rule.get("family") != "netdev" or rule.get("chain") != chain:
            continue
        expressions = rule.get("expr")
        if not isinstance(expressions, list) or len(expressions) != 2 or not isinstance(expressions[0], dict):
            break
        counter = expressions[0].get("counter")
        if not isinstance(counter, dict) or counter.keys() != {"packets", "bytes"}:
            break
        observation = DropCounter(rule.get("handle"), counter["packets"], counter["bytes"])
        counter.update(packets=0, bytes=0)
        return observation
    raise LinkFirewallError("Missing or malformed final ingress drop counter")


def inspect_counted_firewall(policy: SimulatorLinkPolicy, *, ruleset_json: bytes) -> CountedFirewallFacts:
    """Verify the exclusive fixture policy and extract both observed ingress counters."""
    version, entries = _read_entries(ruleset_json)
    analysis, simulator = (_take_counter(entries, chain) for chain in _INGRESS)
    actual = _scope_entries(entries)
    if len(actual) != len(entries):
        raise LinkFirewallError("The dedicated fixture contains unrelated nftables objects")
    expected = [next(iter(entry.items())) for entry in _counted_objects(policy)]
    if _group_objects(actual) != _group_objects(expected):
        raise LinkFirewallError("The counted bridge rules differ from the fixture policy")

    # The shared listing reader separates metadata from objects. Include the
    # entire original metadata envelope in the digest along with all handles.
    metadata = decode_json_object(ruleset_json)["nftables"][0]
    stable = _json({"nftables": [metadata, *entries]})
    return CountedFirewallFacts(
        sha256(render_counted_firewall(policy)).hexdigest(), sha256(ruleset_json).hexdigest(),
        version, sha256(stable).hexdigest(), analysis, simulator,
    )
