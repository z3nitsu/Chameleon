# SPDX-License-Identifier: GPL-3.0-or-later
"""Identifiers and framing shared by the Ethernet evidence writer and reader."""

from struct import Struct

from .events import Collector


ETHERNET_BROKER_COLLECTOR = Collector("ethernet-broker", "1.0.0")
CLOCK_DOMAIN = ETHERNET_BROKER_COLLECTOR.id
INVENTORY_ID = "ethernet-inventory"
MAX_INVENTORY_BYTES = 4 * 1024 * 1024
FRAMES_PREFIX = "ethernet-frames-"
EXCHANGE_ID_PREFIX = "ethernet-exchange-"
ROW_MAGIC = b"CHE1"
ROW_HEADER = Struct("!4sHHH")
