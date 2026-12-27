# SPDX-License-Identifier: GPL-3.0-or-later
"""Apply an enrolled ingress machine's impairment to authorized Ethernet outputs."""

from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from math import inf
from threading import Event, Lock
from time import monotonic, monotonic_ns
from typing import Literal

from .network_attribution import _LOGICAL_ID, _identifier
from .network_environment import MAX_RATE_BPS, MIN_RATE_BPS
from .network_ethernet import EthernetPort
from .network_frames import ETHERNET_HEADER_BYTES, MAX_ETHERNET_FRAME_BYTES
from .network_policy import NetworkImpairment
from .worlds import MAX_LATENCY_MS, MAX_LOSS_PERCENT, MAX_LOSS_SEED, MAX_TIMEOUT_SECONDS


_LOSS_DOMAIN = b"chameleon/ethernet-egress-loss/v1\0"
_SAMPLE_SPACE = 2**64


def _seeded_ethernet_drop(machine_id: str, profile: NetworkImpairment, attempt: int) -> bool:
    """Return the loss draw for a validated machine, profile and attempt."""
    seed = profile.loss_seed
    if seed is None:
        return False
    key = _LOSS_DOMAIN + seed.to_bytes(4, "big") + machine_id.encode("ascii") + b"\0"
    ticket = key + attempt.to_bytes(8, "big")
    sample = int.from_bytes(sha256(ticket).digest()[:8], "big")
    return sample * 100 < profile.packet_loss_percent * _SAMPLE_SPACE


@dataclass(frozen=True, slots=True)
class ImpairmentObservation:
    """The outcome of one already authorized egress attempt."""

    profile: NetworkImpairment
    attempt: int
    egress: EthernetPort
    frame: bytes
    outcome: Literal["loss", "written"]
    wait_ns: int


class SimulatedPacketLoss(Exception):
    """An authorized frame intentionally discarded before any writer call."""

    def __init__(self, observation: ImpairmentObservation) -> None:
        super().__init__("Enrolled Ethernet impairment dropped the frame")
        self.observation = observation


class EthernetShapingTimeout(TimeoutError):
    """The shaping deadline elapsed before the transport writer was called."""


def _remaining(deadline: float, revoked: Event) -> float:
    if revoked.is_set():
        raise InterruptedError("Ethernet egress was revoked")
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise EthernetShapingTimeout("Ethernet egress deadline elapsed")
    return remaining


class EthernetEgressShaper:
    """One independent sequence for a logical ingress machine's admitted outputs.

    The caller selects egress and authorizes each frame before admission. The
    same sequence may affect several egress ports. A valid admitted attempt
    consumes its index even if later interrupted or the writer fails.
    The broker holds a per-ingress lease for the full exchange, including the write.
    """

    def __init__(self, machine_id: str, profile: NetworkImpairment) -> None:
        _identifier(machine_id, "shaped machine ID", _LOGICAL_ID)
        if (
            type(profile) is not NetworkImpairment
            or type(profile.delay_ms) is not int or not 0 <= profile.delay_ms <= MAX_LATENCY_MS
            or type(profile.packet_loss_percent) is not int or not 0 <= profile.packet_loss_percent <= MAX_LOSS_PERCENT
            or (profile.rate_bps is not None and (
                type(profile.rate_bps) is not int or not MIN_RATE_BPS <= profile.rate_bps <= MAX_RATE_BPS
            ))
            or not profile.active
        ):
            raise ValueError("Ethernet egress requires a canonical nonzero impairment")
        seed = profile.loss_seed
        if profile.packet_loss_percent:
            if type(seed) is not int or not 1 <= seed <= MAX_LOSS_SEED:
                raise ValueError("Ethernet packet loss requires a canonical seed")
        elif seed is not None:
            raise ValueError("Ethernet delay alone cannot specify a loss seed")

        self._profile = profile
        self._machine_id = machine_id
        self._attempt = 0
        self._counter_lock = Lock()

    def transmit(
        self, egress: EthernetPort, frame: bytes, *, deadline: float, revoked: Event,
        write: Callable[[EthernetPort, bytes, float], None],
    ) -> ImpairmentObservation:
        """Drop before delivery or delay and write within the original deadline."""
        if (
            type(egress) is not EthernetPort or type(frame) is not bytes
            or not ETHERNET_HEADER_BYTES <= len(frame) <= MAX_ETHERNET_FRAME_BYTES
            or type(revoked) is not Event or not callable(write)
        ):
            raise ValueError("Ethernet impairment requires an enrolled port, bounded frame and writer")
        if type(deadline) not in (int, float) or not -inf < deadline <= monotonic() + MAX_TIMEOUT_SECONDS:
            raise ValueError("Ethernet impairment requires a bounded monotonic deadline")

        with self._counter_lock:
            _remaining(deadline, revoked)
            if self._attempt == _SAMPLE_SPACE - 1:
                raise OverflowError("Ethernet impairment attempt counter exhausted")
            self._attempt += 1
            attempt = self._attempt
            admitted_at = monotonic_ns()
        if _seeded_ethernet_drop(self._machine_id, self._profile, attempt):
            _remaining(deadline, revoked)
            raise SimulatedPacketLoss(ImpairmentObservation(self._profile, attempt, egress, frame, "loss", 0))

        ready_at = admitted_at + self._profile.minimum_wait_ns(len(frame))
        now = monotonic_ns()
        while now < ready_at:
            delay = (ready_at - now) / 1_000_000_000
            if revoked.wait(min(delay, _remaining(deadline, revoked))):
                raise InterruptedError("Ethernet egress was revoked")
            now = monotonic_ns()
        _remaining(deadline, revoked)
        write(egress, frame, deadline)
        return ImpairmentObservation(self._profile, attempt, egress, frame, "written", now - admitted_at)
