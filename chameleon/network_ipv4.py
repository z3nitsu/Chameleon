# SPDX-License-Identifier: GPL-3.0-or-later
"""IPv4 scopes available to enrolled, isolated environments."""

from ipaddress import IPv4Network

APPROVED_IPV4_SUBNETS = tuple(IPv4Network(subnet) for subnet in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",
))
