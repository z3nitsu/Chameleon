# SPDX-License-Identifier: GPL-3.0-or-later
"""QEMU provider names for the shared private Ethernet framing."""

from .ethernet_stream import EthernetFrameStream as QemuFrameStream
from .ethernet_stream import EthernetFrameStreamError as QemuFrameStreamError

__all__ = ("QemuFrameStream", "QemuFrameStreamError")
