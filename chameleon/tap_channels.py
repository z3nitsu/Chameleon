# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the number of queues currently attached to a paired Linux TAP."""

import platform
import socket
from struct import Struct
import sys

from .link_topology import LinkTopologyError, _ifindex
from .route_netlink import LinkIdentity
from .simulator_link import _TAP_RESERVED_PREFIXES, _link_name
from .tap_ethtool import _IFREQ, _query


_GCHANNELS = 0x3C
_CHANNELS = Struct("=9I")  # Linux ethtool_channels, cmd and two sets of RX, TX, other, combined.
_REQUEST = _CHANNELS.pack(_GCHANNELS, 0, 0, 0, 0, 0, 0, 0, 0)


def require_tap_channels(link: LinkIdentity, *, attached: bool) -> None:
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
    except OSError as exc:
        raise LinkTopologyError("Could not read the enrolled TAP channel counts") from exc

    # tun_get_channels reports the queue limit and the current attachment
    # count separately, even when multiqueue is disabled.
    expected = _CHANNELS.pack(_GCHANNELS, 0, 0, 0, 1, 0, 0, 0, int(attached))
    if type(reply) is not bytes or reply != expected:
        raise LinkTopologyError("The TAP channel counts differ from the expected attachment state")
