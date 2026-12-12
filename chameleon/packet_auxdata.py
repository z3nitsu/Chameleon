# SPDX-License-Identifier: GPL-3.0-or-later
"""Portable readback of Linux x86-64 PACKET_AUXDATA from the paired TAP."""

from struct import Struct
from typing import Literal


_AUXDATA = Struct("<III4H")
PACKET_AUXDATA_BYTES = _AUXDATA.size
_USER = 1 << 0
_CSUM_NOT_READY = 1 << 3
_VLAN_STATUS = (1 << 4) | (1 << 6)
_CSUM_VALID = 1 << 7


def validate_packet_auxdata(raw: bytes, frame: bytes) -> int:
    """Check the original tpacket_auxdata against one untagged Ethernet frame."""
    if type(raw) is not bytes or len(raw) != PACKET_AUXDATA_BYTES or type(frame) is not bytes:
        raise ValueError("Invalid packet auxiliary record")
    status, original, captured, mac, network, vlan, tpid = _AUXDATA.unpack(raw)
    if status & _VLAN_STATUS or mac or vlan or tpid or not original == captured == len(frame) or network >= captured:
        raise ValueError("Packet auxiliary framing differs from the untagged frame")
    if not status & _USER or (status & _CSUM_NOT_READY and status & _CSUM_VALID):
        raise ValueError("Packet auxiliary status is inconsistent")
    return status


def packet_checksum_status(status: int) -> Literal["not-ready", "valid", "unreported"]:
    """Interpret checksum flags from a validated status word independently of the frame bytes."""
    if status & _CSUM_NOT_READY:
        return "not-ready"
    if status & _CSUM_VALID:
        return "valid"
    return "unreported"
