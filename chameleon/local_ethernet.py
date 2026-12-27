# SPDX-License-Identifier: GPL-3.0-or-later
"""Own private anonymous Ethernet frame channels for the Linux demonstration."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
import socket
import sys

from .controller import Budget
from .ethernet_broker_runtime import _EthernetEnvironment
from .ethernet_broker_service import EthernetServiceResult, _serve_ethernet_batch
from .ethernet_stream import EthernetFrameStream, EthernetFrameStreamError
from .network_attribution import NetworkAttributor, NetworkEnvironmentBindings, _MAX_ENVIRONMENTS
from .network_dns_port import DnsEthernetSession
from .network_environment import MAX_MACHINES
from .network_ethernet import EthernetPort
from .network_policy import NetworkPolicy


class _LocalEthernetEnvironment(_EthernetEnvironment):
    """Broker runtime admitted exclusively through owned anonymous sockets."""


type _LocalPeers = dict[EthernetPort, tuple[EthernetFrameStream, socket.socket]]
type _LocalGroups = tuple[tuple[NetworkEnvironmentBindings, tuple[EthernetPort, ...]], ...]


@contextmanager
def open_local_ethernet_environments(
    groups: _LocalGroups, *, complete: bool = False,
) -> Iterator[tuple[tuple[_LocalEthernetEnvironment, ...], _LocalPeers]]:
    """Give the broker and fixture separate ends of the full admitted port set."""
    if sys.platform != "linux":
        raise EthernetFrameStreamError("Local Ethernet demonstration streams require Linux")
    if type(groups) is not tuple or not 1 <= len(groups) <= _MAX_ENVIRONMENTS or type(complete) is not bool:
        raise EthernetFrameStreamError("The local Ethernet adapter requires a bounded environment batch")
    for group in groups:
        if type(group) is not tuple or len(group) != 2:
            raise EthernetFrameStreamError("The local Ethernet adapter requires a plan and port inventory per environment")
        environment, ports = group
        if (
            type(environment) is not NetworkEnvironmentBindings or type(ports) is not tuple
            or not 1 <= len(ports) <= MAX_MACHINES or any(type(port) is not EthernetPort for port in ports)
            or len(ports) != len(environment.attachments) or any(port.instance_id != environment.instance_id for port in ports)
            or {port.attachment for port in ports} != set(environment.attachments)
        ):
            raise EthernetFrameStreamError("The local Ethernet adapter requires each environment's complete port inventory")
    if sum(len(ports) for _, ports in groups) > MAX_MACHINES:
        raise EthernetFrameStreamError("The local Ethernet adapter exceeds its batch port limit")
    # Validate disjoint instance, segment, and port identities before socket allocation.
    NetworkAttributor(tuple(environment for environment, _ in groups))
    if not complete and any(environment.plan.settings()["version"] != 1 for environment, _ in groups):
        raise EthernetFrameStreamError("Rate limits and HTTP options require complete Ethernet service")
    with ExitStack() as owned:
        peers: _LocalPeers = {}
        runtimes = []
        admission = object()
        for environment, ports in groups:
            policy = NetworkPolicy((environment,))
            sessions = []
            for port in ports:
                broker, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                owned.enter_context(broker)
                owned.enter_context(peer)
                stream = owned.enter_context(EthernetFrameStream(broker, duplex=True, keep_write_on_eof=True))
                fixture = owned.enter_context(EthernetFrameStream(peer, duplex=True))
                sessions.append(DnsEthernetSession(policy, port, stream))
                peers[port] = fixture, peer
            runtime = _LocalEthernetEnvironment(
                environment, tuple(sessions), service_batch=admission, service_batch_size=len(groups),
                tcp_peers=complete, tcp_services=complete, shaping=complete,
            )
            owned.callback(runtime._revoke)
            runtimes.append(runtime)
        yield tuple(runtimes), peers


def serve_local_ethernet_environments(
    runtimes: tuple[_LocalEthernetEnvironment, ...], *, budget: Budget, max_ports: int, max_frames_per_port: int,
) -> tuple[EthernetServiceResult, ...]:
    """Run a complete demonstration batch with the broker's bounded workers."""
    return _serve_ethernet_batch(
        runtimes, runtime_type=_LocalEthernetEnvironment, budget=budget, max_ports=max_ports,
        max_frames_per_port=max_frames_per_port, require_complete=True,
    )
