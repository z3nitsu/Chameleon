# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify complete broker observations for the fixed UDP isolation controls."""

from .broker_isolation_fixture import IsolationCase, bind_isolation_fixture
from .ethernet_broker_evidence import _collect_rows
from .evidence_manifest import EvidenceError
from .network_attribution import NetworkEnvironmentBindings
from .network_ethernet import EthernetPort
from .network_frames import ETHERNET_HEADER_BYTES, UdpFrame, decode_network_frame
from .network_peer_port import EthernetPeerRouter
from .qemu_ethernet_environment import EthernetDelivery, EthernetExchange
from .qemu_ethernet_service import EthernetPortCapture, EthernetServiceResult


_IPV4_TTL_OFFSET = ETHERNET_HEADER_BYTES + 8


def _verify_exchange(router: EthernetPeerRouter, case: IsolationCase, exchange: EthernetExchange) -> None:
    original = exchange.ingress_frame
    datagram = decode_network_frame(original)
    if (
        exchange.ingress != case.ingress or exchange.impairment is not None or not isinstance(datagram, UdpFrame)
        or datagram != decode_network_frame(case.frame) or original[_IPV4_TTL_OFFSET] <= 1
    ):
        raise EvidenceError(f"Broker isolation control {case.name} differs from its enrolled ingress datagram")

    replayed = router.route(case.ingress, original)
    if case.egress is None:
        if replayed is not None or exchange.delivery is not None:
            raise EvidenceError(f"Denied broker isolation control {case.name} selected a delivery")
        return
    if replayed is None or replayed.egress != case.egress or replayed.kind != "udp":
        raise EvidenceError(f"Allowed broker isolation control {case.name} disagrees with the enrolled policy")
    expected = EthernetDelivery(case.ingress, case.egress, replayed.decision, "udp", replayed.frame)
    if exchange.delivery != expected:
        raise EvidenceError(f"Allowed broker isolation control {case.name} lacks its exact completed write")


def verify_isolation_broker_capture(
    groups: tuple[tuple[NetworkEnvironmentBindings, tuple[EthernetPort, ...]], ...],
    results: tuple[EthernetServiceResult, ...],
) -> tuple[int, int]:
    """Check the broker's original control frames and return its shared observation window.

    The caller independently verifies the capture origin and any receiving peer
    or stopped guest observations.
    """
    fixtures = bind_isolation_fixture(groups)
    per_port = {
        port: tuple(case for case in fixture.cases if case.ingress == port)
        for fixture in fixtures for port in fixture.ports
    }
    if (
        type(results) is not tuple or len(results) != len(fixtures)
        or any(
            type(result) is not EthernetServiceResult or type(result.captures) is not tuple
            or len(result.captures) != len(fixtures[0].ports)
            or any(
                type(capture) is not EthernetPortCapture or type(capture.port) is not EthernetPort
                or capture.port not in per_port or type(capture.exchanges) is not tuple
                or len(capture.exchanges) != len(per_port[capture.port])
                for capture in result.captures
            )
            for result in results
        )
    ):
        raise EvidenceError("Broker isolation requires the exact per-port control sequence")
    window, _, _ = _collect_rows(tuple(fixture.binding for fixture in fixtures), results)
    by_instance = {result.instance_id: result for result in results}

    for fixture in fixtures:
        result = by_instance[fixture.binding.instance_id]
        captures = {capture.port: capture for capture in result.captures}
        if (
            type(result.reason) is not str or result.reason != "ports-closed"
            or result.cleanup_failed is not False or captures.keys() != set(fixture.ports)
        ):
            raise EvidenceError("Broker isolation requires a complete capture from the exact enrolled ports")
        router = EthernetPeerRouter(fixture.binding, fixture.ports)
        for port in fixture.ports:
            for case, exchange in zip(per_port[port], captures[port].exchanges, strict=True):
                _verify_exchange(router, case, exchange)

    return window
