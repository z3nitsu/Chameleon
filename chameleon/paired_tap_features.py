# SPDX-License-Identifier: GPL-3.0-or-later
"""Read selected Linux ethtool features on the two enrolled host TAPs."""

import ctypes
from dataclasses import dataclass
from math import isfinite
import platform
import socket
import struct
import sys
from time import monotonic_ns

from .connected_qemu_runtime import inspect_network_smoke_paired_qemu_runtime, inspect_paired_simulator_qemu_runtime
from .controller import Budget, ContainmentRejected
from .host_link_identity import pin_network_namespace
from .link_topology import LinkTopologyError, LinkTopologyPolicy, NetworkNamespaceIdentity
from .packet_capture_pcap import MAX_MANAGED_PCAP_RECORDS
from .paired_admission import PairedPausedObservation
from .simulator_link import _LINUX_LINK_NAME


_SIOCETHTOOL = 0x8946
_GSTRINGS, _GSSET_INFO, _GFEATURES = 0x1B, 0x37, 0x3A
_FEATURES = 4  # ETH_SS_FEATURES
_STRING_BYTES = 32
_MAX_FEATURES = 256
_IFREQ = struct.Struct("@16sP16x")
_INFO = struct.Struct("=IIQI")
_STRINGS = struct.Struct("=III")
_HEADER = struct.Struct("=II")
_BLOCK = struct.Struct("=IIII")
TAP_FEATURE_NAMES = (
    "rx-checksum", "rx-gro", "tx-checksum-ip-generic", "tx-checksum-ipv4", "tx-checksum-ipv6",
    "tx-generic-segmentation", "tx-tcp-segmentation", "tx-udp-segmentation",
)


@dataclass(frozen=True, slots=True)
class TapFeatures:
    """Selected GFEATURES bits. Fixed denotes the kernel's never_changed mask."""

    ifindex: int
    active: tuple[str, ...]
    available: tuple[str, ...]
    requested: tuple[str, ...]
    fixed: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PairedTapFeatures:
    """Matching host device observations, independent of guest negotiation or delivery."""

    namespace: NetworkNamespaceIdentity
    analysis: TapFeatures
    simulator: TapFeatures


@dataclass(frozen=True, slots=True)
class LiveTapSample:
    """Host feature window relative to the collector's last completed drain."""

    run_id: str
    before_ns: int
    after_ns: int
    drained_records: int
    features: PairedTapFeatures


def _query(channel: socket.socket, name: bytes, request: bytes) -> bytes:
    import fcntl

    # ifr_data points at a separate, writable, fixed-size allocation. Keep
    # that allocation live until the synchronous device query has returned.
    data = ctypes.create_string_buffer(request, len(request))
    interface = bytearray(_IFREQ.pack(name, ctypes.addressof(data)))
    if fcntl.ioctl(channel, _SIOCETHTOOL, interface, True) != 0:
        raise LinkTopologyError("Linux did not complete the ethtool query")
    return data.raw


def _read_features(name: str, ifindex: int) -> TapFeatures:
    if sys.platform != "linux" or platform.machine() != "x86_64" or _IFREQ.size != 40:
        raise LinkTopologyError("TAP feature observations require x86-64 Linux")
    if type(name) is not str or not _LINUX_LINK_NAME.fullmatch(name):
        raise LinkTopologyError("TAP observations require an exact Linux device name")
    device = name.encode("ascii")
    # No protocol endpoint, bind, transmit or device configuration operations.
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM | socket.SOCK_CLOEXEC) as channel:
        info = _query(channel, device, _INFO.pack(_GSSET_INFO, 0, 1 << _FEATURES, 0))
        command, reserved, mask, count = _INFO.unpack(info)
        if (command, reserved, mask) != (_GSSET_INFO, 0, 1 << _FEATURES) or not 1 <= count <= _MAX_FEATURES:
            raise LinkTopologyError("Linux did not report a bounded ethtool feature set")

        header = _STRINGS.pack(_GSTRINGS, _FEATURES, count)
        strings = _query(channel, device, header + bytes(_STRING_BYTES * count))
        if strings[:len(header)] != header:
            raise LinkTopologyError("The ethtool feature name count changed")
        positions: dict[str, int] = {}
        for index, (entry,) in enumerate(struct.iter_unpack("=32s", strings[len(header):])):
            value = entry.rstrip(b"\0")
            if not value:
                continue  # Linux reserves unnamed bit positions.
            if b"\0" in value or not value.isascii():
                raise LinkTopologyError("Ambiguous ethtool feature name")
            key = value.decode("ascii")
            if key in positions:
                raise LinkTopologyError("Duplicate ethtool feature name")
            positions[key] = index
        if not positions.keys() >= set(TAP_FEATURE_NAMES):
            raise LinkTopologyError("Linux did not identify every selected ethtool feature")

        blocks = (count + 31) // 32
        header = _HEADER.pack(_GFEATURES, blocks)
        reply = _query(channel, device, header + bytes(_BLOCK.size * blocks))
        if reply[:len(header)] != header:
            raise LinkTopologyError("The ethtool feature block count changed")
        values = tuple(_BLOCK.iter_unpack(reply[len(header):]))

    def selected(column: int) -> tuple[str, ...]:
        enabled = []
        for key in TAP_FEATURE_NAMES:
            block, bit = divmod(positions[key], 32)
            if values[block][column] & (1 << bit):
                enabled.append(key)
        return tuple(enabled)

    return TapFeatures(ifindex, active=selected(2), available=selected(0), requested=selected(1), fixed=selected(3))


def _check_budget(budget: Budget) -> None:
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not isfinite(budget.deadline):
        raise LinkTopologyError("TAP feature inspection requires a finite budget")
    budget.check()


def inspect_paired_tap_features(policy: LinkTopologyPolicy, budget: Budget) -> PairedTapFeatures:
    """Observe the enrolled names and indices twice under the calling thread's namespace pin."""
    _check_budget(budget)
    if type(policy) is not LinkTopologyPolicy:
        raise LinkTopologyError("TAP feature inspection requires the enrolled topology")
    with pin_network_namespace(expected=policy.namespace) as pin:
        def read(name: str, index: int) -> TapFeatures:
            budget.check()
            pin.recheck()
            try:
                if socket.if_nametoindex(name) != index:
                    raise LinkTopologyError("The TAP no longer has its enrolled index")
                result = _read_features(name, index)
                if result.ifindex != index or socket.if_nametoindex(name) != index:
                    raise LinkTopologyError("The TAP changed during feature observation")
            except OSError as exc:
                raise LinkTopologyError("Could not read the enrolled TAP features") from exc
            pin.recheck()
            budget.check()
            return result

        def observe() -> PairedTapFeatures:
            return PairedTapFeatures(
                pin.identity, read(policy.link.analysis.tap_name, policy.analysis_ifindex),
                read(policy.link.simulator.tap_name, policy.simulator_ifindex),
            )

        first = observe()
        if observe() != first or first.namespace != policy.namespace:
            raise LinkTopologyError("The paired TAP feature observations disagree")
    budget.check()
    return first


def observe_live_tap_features(paused: PairedPausedObservation, budget: Budget, *, drained_records: int) -> LiveTapSample:
    """Bracket the device reads with both original QEMU generations and their TAP invocation identities."""
    _check_budget(budget)
    if (
        type(paused) is not PairedPausedObservation or paused.run_id != budget.run_id
        or paused.analysis.enrollment.topology != paused.simulator.enrollment.topology
        or type(drained_records) is not int or not 0 <= drained_records <= MAX_MANAGED_PCAP_RECORDS
    ):
        raise ContainmentRejected("The live TAP observation requires the admitted run and both enrolled devices")

    def require_generations() -> None:
        for role, inspect in (
            (paused.analysis, inspect_network_smoke_paired_qemu_runtime),
            (paused.simulator, inspect_paired_simulator_qemu_runtime),
        ):
            budget.check()
            original, enrolled = role.qemu, role.enrollment
            if enrolled.run_id != budget.run_id:
                raise ContainmentRejected("The TAP enrollment belongs to a different experiment")
            current = inspect(
                role.active, enrolled.binding, domain_name=original.domain_name, kernel_path=enrolled.boot_policy.kernel.path,
                initrd_path=enrolled.boot_policy.initrd.path, policy=enrolled.qemu_policy, after_resume=True,
            )
            if (
                (current.pid, current.start_ticks, current.domain_name) != (original.pid, original.start_ticks, original.domain_name)
                or current.link.identity != original.link.identity
            ):
                raise ContainmentRejected("The admitted QEMU generation or TAP identity changed during feature observation")

    require_generations()
    before = monotonic_ns()
    features = inspect_paired_tap_features(paused.analysis.enrollment.topology, budget)
    after = monotonic_ns()
    require_generations()
    budget.check()
    return LiveTapSample(budget.run_id, before, after, drained_records, features)
