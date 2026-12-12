# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the number of queues currently attached to a paired Linux TAP."""

from dataclasses import dataclass, field
import platform
import socket
from struct import Struct
import sys
from time import monotonic_ns

from .link_topology import LinkTopologyError, LinkTopologyPolicy, _ifindex
from .route_netlink import LinkIdentity
from .simulator_link import _TAP_RESERVED_PREFIXES, _link_name
from .tap_ethtool import _IFREQ, _query


_GCHANNELS = 0x3C
_CHANNELS = Struct("<9I")  # Linux ethtool_channels, cmd and two sets of RX, TX, other, combined.
_REQUEST = _CHANNELS.pack(_GCHANNELS, 0, 0, 0, 0, 0, 0, 0, 0)


@dataclass(frozen=True, slots=True)
class TapChannelReading:
    """One x86-64 ETHTOOL_GCHANNELS response with the host read completion time."""

    ifindex: int
    observed_at_ns: int
    max_combined: int
    combined_count: int
    reply_hex: str


@dataclass(frozen=True, slots=True)
class TapChannelPair:
    analysis: TapChannelReading
    simulator: TapChannelReading


@dataclass(frozen=True, slots=True)
class TapChannelBracket:
    """Two pairs of reads, each followed by its topology snapshot timestamp."""

    before_ns: int
    after_ns: int
    before: TapChannelPair
    after: TapChannelPair
    schema_version: int = field(default=1, init=False)


def _expected_reply(attached: bool) -> bytes:
    # tun_get_channels reports the queue limit and the current attachment
    # count separately, even when multiqueue is disabled.
    return _CHANNELS.pack(_GCHANNELS, 0, 0, 0, 1, 0, 0, 0, int(attached))


def require_tap_channels(link: LinkIdentity, *, attached: bool) -> TapChannelReading:
    """Match the single-queue TUN driver's live combined count to the expected phase.

    The caller pins the namespace and brackets the ioctl with enrolled link
    observations. A queue count cannot identify a process or descriptor owner.
    """
    if sys.platform != "linux" or platform.machine() != "x86_64" or _IFREQ.size != 40:
        raise LinkTopologyError("TAP channel inspection requires native x86-64 Linux")
    if (
        type(attached) is not bool or type(link) is not LinkIdentity
        or type(link.name) is not str or not _link_name(link.name) or link.name.startswith(_TAP_RESERVED_PREFIXES)
        or not _ifindex(link.ifindex) or not _ifindex(link.master_ifindex) or link.master_ifindex == link.ifindex
        or link.admin_up is not True or link.kind != "tun" or link.tun_mode != "tap" or link.persistent is not True
        or link.xdp_attached is not False or link.tun_packet_info is not False
        or type(link.num_tx_queues) is not int or link.num_tx_queues != 1
    ):
        raise LinkTopologyError("Channel inspection requires an enrolled single-queue TAP and an attachment expectation")
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC) as channel:
            reply = _query(channel, link.name.encode("ascii"), _REQUEST)
            observed = monotonic_ns()
    except OSError as exc:
        raise LinkTopologyError("Could not read the enrolled TAP channel counts") from exc

    if type(reply) is not bytes or reply != _expected_reply(attached):
        raise LinkTopologyError("The TAP channel counts differ from the expected attachment state")
    values = _CHANNELS.unpack(reply)
    return TapChannelReading(link.ifindex, observed, values[4], values[8], reply.hex())


def _time(value: object) -> int:
    if type(value) is not int or not 0 <= value < 1 << 64:
        raise LinkTopologyError("Expected a host monotonic TAP observation time")
    return value


def _reading(value: object, index: int, attached: bool) -> TapChannelReading:
    if (
        type(value) is not dict
        or value.keys() != {"ifindex", "observed_at_ns", "max_combined", "combined_count", "reply_hex"}
        or type(value["ifindex"]) is not int or value["ifindex"] != index
        or type(value["max_combined"]) is not int or value["max_combined"] != 1
        or type(value["combined_count"]) is not int or value["combined_count"] != int(attached)
        or type(value["reply_hex"]) is not str or value["reply_hex"] != _expected_reply(attached).hex()
    ):
        raise LinkTopologyError("The TAP channel record differs from the enrolled port or its expected queue state")
    _time(value["observed_at_ns"])
    return TapChannelReading(**value)


def validate_channel_report(value: object, policy: LinkTopologyPolicy, *, attached: bool) -> TapChannelBracket:
    """Require both original driver replies per role in host collection order."""
    if (
        type(attached) is not bool or type(policy) is not LinkTopologyPolicy
        or type(value) is not dict or value.keys() != {"schema_version", "before_ns", "after_ns", "before", "after"}
        or type(value["schema_version"]) is not int or value["schema_version"] != 1
    ):
        raise LinkTopologyError("Invalid TAP channel observation format")
    pairs = []
    previous = -1
    for stage in ("before", "after"):
        pair = value[stage]
        if type(pair) is not dict or pair.keys() != {"analysis", "simulator"}:
            raise LinkTopologyError("Expected both TAP channel observations")
        analysis = _reading(pair["analysis"], policy.analysis_ifindex, attached)
        simulator = _reading(pair["simulator"], policy.simulator_ifindex, attached)
        completed = _time(value[stage + "_ns"])
        if not previous < analysis.observed_at_ns < simulator.observed_at_ns <= completed:
            raise LinkTopologyError("The TAP channel readings are outside their ordered topology observations")
        pairs.append(TapChannelPair(analysis, simulator))
        previous = completed
    return TapChannelBracket(value["before_ns"], value["after_ns"], pairs[0], pairs[1])
