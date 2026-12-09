# SPDX-License-Identifier: GPL-3.0-or-later
"""The enrolled Ethernet addresses and policy identity of one machine port."""

from dataclasses import dataclass

from .network_attribution import NetworkAttachment, _LOGICAL_ID, _identifier
from .network_frames import ArpRequest, _BROADCAST_MAC, _ZERO_MAC, valid_unicast_mac
from .network_policy import NetworkIngress


MAX_FRAMES_PER_PORT = 256


@dataclass(frozen=True, slots=True)
class EthernetPort:
    """The adapter's trusted Ethernet enrollment for a private machine link."""

    instance_id: str
    attachment: NetworkAttachment
    guest_mac: bytes
    frontend_mac: bytes

    def __post_init__(self) -> None:
        _identifier(self.instance_id, "environment instance ID", _LOGICAL_ID)
        if type(self.attachment) is not NetworkAttachment:
            raise ValueError("An Ethernet port requires an enrolled attachment")
        if (
            not valid_unicast_mac(self.guest_mac) or not valid_unicast_mac(self.frontend_mac)
            or self.guest_mac == self.frontend_mac
        ):
            raise ValueError("An Ethernet port requires distinct guest and frontend unicast MAC addresses")

    def accepts_arp_target(self, request: ArpRequest) -> bool:
        """Check whether an ARP request addresses the frontend on this port."""
        return (
            request.destination_mac in (_BROADCAST_MAC, self.frontend_mac)
            and request.target_mac in (_ZERO_MAC, self.frontend_mac)
        )

    def ingress(
        self, source_address: str, destination_address: str, *, protocol: str, destination_port: int,
    ) -> NetworkIngress:
        """Bind parsed fields to the enrolled port identity for a policy decision."""
        attachment = self.attachment
        return NetworkIngress(
            self.instance_id, attachment.adapter_id, attachment.segment_id, attachment.port_id, attachment.generation,
            source_address, destination_address, protocol, destination_port,
        )
