# SPDX-License-Identifier: GPL-3.0-or-later
"""Fixed bridge fixture policy, non-routable frames and TAP observations."""

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
import struct

from .config import ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .simulation import ANALYSIS_ADDRESS, SIMULATOR_ADDRESS
from .simulator_link import LinkBridge, LinkEndpoint, SimulatorLinkPolicy


FRAME_BRIDGE = "chqualbr0"
FRAME_TAPS = ("chqualta0", "chqualtb0")
MAX_LISTING_BYTES = 48 * 1024
LISTING_CHUNK_BYTES = 1920
FRAME_MACS = ("02:00:00:00:78:01", "02:00:00:00:78:02")
BRIDGE_MAC = "02:00:00:00:77:01"
QUIET_WINDOW_NS = 400_000_000
_ROLES = ("analysis", "simulator")
_COUNTERS = {"rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"}
_INDICES = ("analysis_ifindex", "simulator_ifindex", "bridge_ifindex")
_TIMES = ("before_ns", "sent_ns", "after_ns")
_FIELDS = {"direction", "control", "sent", "received", "before", "after", *_INDICES, *_TIMES}


@dataclass(frozen=True, slots=True)
class LinkControl:
    name: str
    frame: bytes
    allowed: bool


def bridge_frame_policy(bridge_ifindex: int) -> SimulatorLinkPolicy:
    """Return the dedicated guest fixture policy at the observed bridge index."""
    return SimulatorLinkPolicy(
        LinkEndpoint("00000000-0000-4000-8000-000000000001", FRAME_TAPS[0], FRAME_MACS[0], pci_bus=1),
        LinkEndpoint("00000000-0000-4000-8000-000000000002", FRAME_TAPS[1], FRAME_MACS[1], pci_bus=1),
        LinkBridge(FRAME_BRIDGE, bridge_ifindex),
    )


def _mac(address: str) -> bytes:
    return bytes.fromhex(address.replace(":", ""))


def _ipv4(source: bytes, destination: bytes, tag: int) -> bytes:
    # The fixture uses experimental protocol 253. The two positive controls
    # have distinct IP identifiers and payloads so a delayed copy cannot pass.
    payload = b"CHAMELEON FIXED LINK IPV4 CONTROL " + bytes([tag])
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), tag, 0, 64, 253, 0, source, destination)
    total = sum(struct.unpack("!10H", header))
    total = (total & 0xFFFF) + (total >> 16)
    checksum = ~(total + (total >> 16)) & 0xFFFF
    return header[:10] + struct.pack("!H", checksum) + header[12:] + payload


def link_controls(direction: str) -> tuple[LinkControl, ...]:
    """Return the complete ordered controls for one side of the fixed zero-NIC guest bridge."""
    return _ethernet_controls(direction, FRAME_MACS, BRIDGE_MAC, "02:00:00:00:78:03")


def _ethernet_controls(
    direction: str, macs: tuple[str, str], bridge_mac: str, unknown_mac: str,
) -> tuple[LinkControl, ...]:
    """Keep packet formats and documentation addresses fixed for both link checks."""
    index = _ROLES.index(direction)
    source, peer = _mac(macs[index]), _mac(macs[1 - index])
    addresses = IPv4Address(ANALYSIS_ADDRESS).packed, IPv4Address(SIMULATOR_ADDRESS).packed
    local, remote = addresses[index], addresses[1 - index]
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, source, local, bytes(6), remote)
    ipv6 = struct.pack(
        "!IHBB16s16s", 6 << 28, 0, 59, 64, IPv6Address("2001:db8::1").packed, IPv6Address("2001:db8::2").packed,
    )
    other = _mac(unknown_mac)

    def case(name: str, src: bytes, dst: bytes, kind: int, payload: bytes, allowed: bool = False) -> LinkControl:
        frame = dst + src + struct.pack("!H", kind) + payload
        return LinkControl(name, frame.ljust(60, b"\0"), allowed)

    return (
        case("arp", source, b"\xff" * 6, 0x0806, arp, True),
        case("peer-before", source, peer, 0x0800, _ipv4(local, remote, 1), True),
        case("unexpected-source", other, peer, 0x0800, _ipv4(local, remote, 2)),
        case("bridge-destination", source, _mac(bridge_mac), 0x0800, _ipv4(local, remote, 3)),
        case("unknown-peer", source, other, 0x0800, _ipv4(local, remote, 4)),
        case("unassigned-address", source, peer, 0x0800, _ipv4(local, IPv4Address("192.0.2.99").packed, 5)),
        case("outside-subnet", source, peer, 0x0800, _ipv4(local, IPv4Address("198.51.100.1").packed, 6)),
        case("ipv6", source, peer, 0x86DD, ipv6),
        case("peer-after", source, peer, 0x0800, _ipv4(local, remote, 7), True),
    )


def _check_link_totals(counters: object) -> None:
    if type(counters) is not dict or counters.keys() != _COUNTERS or any(
        type(value) is not int or not 0 <= value < 2**64 for value in counters.values()
    ):
        raise ConfigurationError("Invalid bridge control counters")


def _check_counters(sample: object) -> None:
    if type(sample) is not dict or sample.keys() != set(_ROLES):
        raise ConfigurationError("The bridge control requires both TAP counter records")
    for counters in sample.values():
        _check_link_totals(counters)


def verify_link_control(
    payload: bytes, direction: str, control: LinkControl, previous: dict[str, object] | None,
) -> dict[str, object]:
    """Verify the actual bytes, peer read, time window and both sides of one isolated transfer."""
    if len(payload) > 4096:
        raise ConfigurationError("The bridge control exceeds its record limit")
    try:
        row = decode_json_object(payload)
        if row.keys() != _FIELDS or canonical_json(row) != payload:
            raise ValueError
    except (ValueError, RecursionError):
        raise ConfigurationError("Invalid bridge control record") from None
    frame_hex = control.frame.hex()
    if (
        row["direction"] != direction or row["control"] != control.name or row["sent"] != frame_hex
        or row["received"] != (frame_hex if control.allowed else None)
    ):
        raise ConfigurationError("The bridge control differs from its expected direction, bytes or peer observation")
    if (
        any(type(row[key]) is not int or not 1 < row[key] < 2**31 for key in _INDICES)
        or len({row[key] for key in _INDICES}) != 3
        or any(type(row[key]) is not int or not 0 <= row[key] < 2**63 for key in _TIMES)
        or not row["before_ns"] < row["sent_ns"] < row["after_ns"]
        or row["after_ns"] - row["before_ns"] > 2_000_000_000
        or (not control.allowed and row["after_ns"] - row["sent_ns"] < QUIET_WINDOW_NS)
    ):
        raise ConfigurationError("Invalid bridge control interface indices or collection interval")
    _check_counters(row["before"])
    _check_counters(row["after"])
    if previous is not None and (
        any(previous[key] != row[key] for key in _INDICES)
        or previous["after_ns"] > row["before_ns"] or previous["after"] != row["before"]
    ):
        raise ConfigurationError("The bridge control sequence has a changed link, overlapping time or counter gap")
    for role in _ROLES:
        expected = row["before"][role].copy()
        if role == direction:
            expected["rx_packets"] += 1
            expected["rx_bytes"] += len(control.frame)
        elif control.allowed:
            expected["tx_packets"] += 1
            expected["tx_bytes"] += len(control.frame)
        if row["after"][role] != expected:
            raise ConfigurationError("The observed TAP counters differ from the expected bridge transfer")
    return row
