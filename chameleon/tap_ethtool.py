# SPDX-License-Identifier: GPL-3.0-or-later
"""Native ioctl transport for fixed, read-only Linux ethtool requests."""

import ctypes
import socket
import struct

from .link_topology import LinkTopologyError


_SIOCETHTOOL = 0x8946
_IFREQ = struct.Struct("@16sP16x")


def _query(channel: socket.socket, name: bytes, request: bytes) -> bytes:
    import fcntl

    # ifr_data points at a separate, writable, fixed-size allocation. Keep
    # that allocation live until the synchronous device query has returned.
    data = ctypes.create_string_buffer(request, len(request))
    interface = bytearray(_IFREQ.pack(name, ctypes.addressof(data)))
    if fcntl.ioctl(channel, _SIOCETHTOOL, interface, True) != 0:
        raise LinkTopologyError("Linux did not complete the ethtool query")
    return data.raw
