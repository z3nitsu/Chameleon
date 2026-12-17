# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise a dedicated paired link during an exclusive, guest-free maintenance window."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import asdict
import os
from pathlib import Path
import select
import stat
from struct import Struct
from time import monotonic, monotonic_ns
from uuid import uuid4

from .config import ConfigurationError
from .connected_link_observation import ConnectedLinkPreCaptureFacts, inspect_connected_link_before_capture
from .controller import Budget
from .host_clock import HostClockSample
from .host_link_identity import PinnedNetworkNamespace, pin_network_namespace
from .link_control_evidence import QUIET_WINDOW_NS, LinkControl
from .link_firewall import LinkFirewallError
from .link_hook_inventory import LinkHookInventoryError
from .link_qdisc_inventory import LinkQdiscInventoryError
from .link_qdisc_reader import LinkQdiscReaderError
from .link_topology import LinkTopologyPolicy
from .link_upper_state import SysfsNetworkView
from .nftables_generation import read_nftables_generation
from .packet_socket_observation import inspect_packet_socket_absence
from .paired_admission import _require_host_continuity, _require_host_scope
from .paired_lab_config import load_paired_link
from .paired_link_controls import (
    CONTROL_SCOPE, CONTROL_SECONDS, ROLES, check_header_size, enrolled_controls, verify_control_row, verify_link_controls,
)
from .paired_paused_links import link_enrollment_record, link_record
from .route_netlink import inspect_ethernet_counters, require_paired_link_inventory
from .tap_descriptor import _native_abi, inspect_tap_descriptor
from .virtualization import PreflightError


# x86-64 Linux if_tun.h. Attach with the existing single-queue TAP features.
_TUNSETIFF = 0x400454CA
_TUNGETVNETHDRSZ = 0x800454D7
_TAP_FLAGS = 0x5002  # IFF_TAP | IFF_NO_PI | IFF_VNET_HDR
_IFREQ = Struct("=16sH22x")
_SIZE = Struct("=i")
_INSPECTION_ERRORS = (PreflightError, LinkFirewallError, LinkHookInventoryError, LinkQdiscInventoryError, LinkQdiscReaderError)
_CLEANUP_SECONDS = 10


def _attach(stack: ExitStack, name: str) -> int:
    """Open one previously inspected persistent port under exclusive operator control."""
    import fcntl

    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if not stat.S_ISCHR(info.st_mode) or info.st_rdev != os.makedev(10, 200):
        raise ConfigurationError("The enrolled TAP requires the Linux TUN character device")
    request = _IFREQ.pack(name.encode("ascii"), _TAP_FLAGS)
    if fcntl.ioctl(fd, _TUNSETIFF, request) != request:
        raise ConfigurationError("The kernel assigned a different TAP or attachment mode")
    return fd


def _inspect_fds(
    pinned: PinnedNetworkNamespace, policy: LinkTopologyPolicy, taps: tuple[int, int],
) -> tuple[int, int]:
    import fcntl

    def size(fd: int, index: int, name: str) -> int:
        inspect_tap_descriptor(pinned, fd, index, expected_name=name, operator_authorized=True)
        if os.get_blocking(fd) or os.get_inheritable(fd):
            raise ConfigurationError("The paired control TAP must be private and nonblocking")
        observed, = _SIZE.unpack(fcntl.ioctl(fd, _TUNGETVNETHDRSZ, bytes(_SIZE.size)))
        check_header_size(observed)
        return observed

    return (
        size(taps[0], policy.analysis_ifindex, policy.link.analysis.tap_name),
        size(taps[1], policy.simulator_ifindex, policy.link.simulator.tap_name),
    )


def _quiet(taps: tuple[int, int]) -> None:
    if select.select(taps, [], [], 0)[0]:
        raise ConfigurationError("Unexpected queued traffic during isolated paired controls")


def _transfer(
    taps: tuple[int, int], sizes: tuple[int, int], sender: int, control: LinkControl, budget: Budget,
) -> tuple[int, int, int, str | None]:
    """Use the original Ethernet bytes, excluding only the per-port virtio headers."""
    budget.check()
    for size in sizes:
        check_header_size(size)
    peer = 1 - sender
    payload = bytes(sizes[sender]) + control.frame
    _quiet(taps)
    start = monotonic_ns()
    if os.write(taps[sender], payload) != len(payload):
        raise ConfigurationError("Incomplete transfer on the enrolled TAP")
    sent = monotonic_ns()
    budget.check()
    timeout = 1.0 if control.allowed else QUIET_WINDOW_NS / 1_000_000_000
    ready = select.select(taps, [], [], min(timeout, max(0, budget.deadline - monotonic())))[0]
    budget.check()
    if ready != ([taps[peer]] if control.allowed else []):
        raise ConfigurationError("Peer delivery differs from the fixed paired control")
    received = None
    if ready:
        raw = os.read(taps[peer], 2048)
        header, frame = raw[:sizes[peer]], raw[sizes[peer]:]
        # A complete, unsegmented frame may carry VIRTIO_NET_HDR_F_DATA_VALID.
        if header not in (bytes(sizes[peer]), b"\x02" + bytes(sizes[peer] - 1)) or frame != control.frame:
            raise ConfigurationError("The observed peer frame or virtio header differs from the expected transfer")
        received = frame.hex()
    end = monotonic_ns()
    if not control.allowed and end - sent < QUIET_WINDOW_NS:
        raise ConfigurationError("The non-delivery observation ended too soon")
    _quiet(taps)
    budget.check()
    return start, sent, end, received


def _sample(
    policy: LinkTopologyPolicy, pinned: PinnedNetworkNamespace, generation: int, budget: Budget,
) -> tuple[dict[str, str], dict, dict]:
    """Bind both counter readings and local addresses to the isolated interface inventory."""
    budget.check()
    pinned.recheck()
    link = policy.link
    devices = (
        (link.bridge.ifindex, link.bridge.name),
        (policy.analysis_ifindex, link.analysis.tap_name),
        (policy.simulator_ifindex, link.simulator.tap_name),
    )
    records = tuple(
        inspect_ethernet_counters(index, expected_name=name, paired=True, deadline=budget.deadline)
        for index, name in devices
    )
    links = tuple(item[0] for item in records)
    bridge = links[0]
    if (
        bridge.kind != "bridge" or bridge.master_ifindex is not None
        or any(not item.admin_up or item.xdp_attached is not False for item in links)
        or any(
            item.master_ifindex != bridge.ifindex or item.kind != "tun" or item.tun_mode != "tap"
            or item.persistent is not True or item.tun_packet_info is not False or item.num_tx_queues != 1
            for item in links[1:]
        )
    ):
        raise ConfigurationError("The enrolled bridge or TAP configuration changed during the controls")
    require_paired_link_inventory(
        links, deadline=budget.deadline, idle_samples={device.name: (mac, counts) for device, mac, counts in records},
    )
    inspect_packet_socket_absence(pinned, expected=policy.namespace)
    if read_nftables_generation(policy, namespace=pinned, operator_authorized=True, deadline=budget.deadline) != generation:
        raise ConfigurationError("The firewall generation changed during the controls")
    pinned.recheck()
    budget.check()
    addresses = {name: item[1] for name, item in zip(("bridge", *ROLES), records, strict=True)}
    counters = {name: asdict(item[2]) for name, item in zip(ROLES, records[1:], strict=True)}
    return addresses, counters, asdict(records[0][2])


def _exercise(
    policy: LinkTopologyPolicy, pinned: PinnedNetworkNamespace, generation: int, budget: Budget,
    addresses: dict[str, str], taps: tuple[int, int], sizes: tuple[int, int], initial: dict,
) -> list[dict]:
    def sample() -> tuple[dict, dict]:
        macs, counters, bridge = _sample(policy, pinned, generation, budget)
        if macs != addresses or _inspect_fds(pinned, policy, taps) != sizes:
            raise ConfigurationError("The host addresses or TAP framing changed during the controls")
        return counters, bridge

    rows: list[dict] = []
    for sender, direction in enumerate(ROLES):
        for control in enrolled_controls(policy, addresses, direction):
            before, bridge_before = sample()
            expected = {**rows[-1]["after"], "bridge": rows[-1]["bridge_after"]} if rows else initial
            if {**before, "bridge": bridge_before} != expected:
                raise ConfigurationError("Unexpected host traffic before a paired control")
            start, sent, end, received = _transfer(taps, sizes, sender, control, budget)
            after, bridge_after = sample()
            row = {
                "direction": direction, "control": control.name, "sent": control.frame.hex(), "received": received,
                "before_ns": start, "sent_ns": sent, "after_ns": end, "before": before, "after": after,
                "analysis_ifindex": policy.analysis_ifindex, "simulator_ifindex": policy.simulator_ifindex,
                "bridge_ifindex": policy.link.bridge.ifindex, "bridge_before": bridge_before, "bridge_after": bridge_after,
            }
            verify_control_row(row, policy, direction, control, rows[-1] if rows else None)
            rows.append(row)
    _quiet(taps)
    return rows


def _observe(
    policy: LinkTopologyPolicy, view: SysfsNetworkView, budget: Budget, attached: bool,
) -> ConnectedLinkPreCaptureFacts:
    facts = inspect_connected_link_before_capture(
        policy, view, budget, taps_attached=attached, operator_authorized=True,
    )
    _require_host_scope(facts, policy, view, budget, taps_attached=attached)
    return facts


def _collect(policy: LinkTopologyPolicy, view: SysfsNetworkView, budget: Budget) -> dict:
    with pin_network_namespace(expected=policy.namespace) as pinned:
        clock_before = HostClockSample.current(policy.namespace.boot_id)
        clock_before.clock.require_link_scope(policy.namespace)
        first = _observe(policy, view, budget, False)
        if first.tap_channels.before.analysis.observed_at_ns < clock_before.observed_at_ns:
            raise ConfigurationError("The idle link observation predates the initial host clock sample")
        generation = first.ruleset_generation
        addresses, initial_taps, initial_bridge = _sample(policy, pinned, generation, budget)
        initial = {**initial_taps, "bridge": initial_bridge}
        enrolled_controls(policy, addresses, "analysis")
        try:
            with ExitStack() as stack:
                budget.check()
                left = _attach(stack, policy.link.analysis.tap_name)
                budget.check()
                taps = left, _attach(stack, policy.link.simulator.tap_name)
                sizes = _inspect_fds(pinned, policy, taps)
                opened = _observe(policy, view, budget, True)
                _require_host_continuity(first, opened)
                rows = _exercise(policy, pinned, generation, budget, addresses, taps, sizes, initial)
                closing = _observe(policy, view, budget, True)
                _require_host_continuity(opened, closing)
                _quiet(taps)
        finally:
            # Both FDs are released even on partial attachment. Cleanup has an
            # independent budget so a timed-out transfer cannot skip idle checks.
            try:
                cleanup = Budget(budget.run_id, monotonic() + _CLEANUP_SECONDS)
                last = _observe(policy, view, cleanup, False)
                _require_host_continuity(first, last)
                final_macs, final_taps, final_bridge = _sample(policy, pinned, generation, cleanup)
                if final_macs != addresses:
                    raise ConfigurationError("The host link addresses changed during cleanup")
            except (*_INSPECTION_ERRORS, OSError, ConfigurationError) as exc:
                raise ConfigurationError("Cleanup could not verify the idle link. Keep it offline for inspection") from exc
        _require_host_continuity(closing, last)
        budget.check()
    clock_after = HostClockSample.current(policy.namespace.boot_id)

    def record(facts: ConnectedLinkPreCaptureFacts, attached: bool) -> dict:
        return link_record(facts, policy, view, budget.run_id, attached=attached)

    report = {
        "idle_counters": {"before": initial, "after": {**final_taps, "bridge": final_bridge}},
        "schema_version": 3, "scope": CONTROL_SCOPE, "ok": True, "live_containment_verified": False,
        "clock_before": asdict(clock_before), "clock_after": asdict(clock_after),
        "run_id": budget.run_id, "enrollment": link_enrollment_record(policy, view), "host_macs": addresses,
        "vnet_header_bytes": dict(zip(ROLES, sizes, strict=True)), "controls": rows,
        "idle_before": record(first, False), "attached_before": record(opened, True),
        "attached_after": record(closing, True), "idle_after": record(last, False),
    }
    verify_link_controls(report, policy, view, firewall=first.firewall.facts)
    budget.check()
    return report


def qualify_host_link(enrollment: Path, *, operator_authorized: bool = False, exclusive_idle_link: bool = False) -> dict:
    """Use only an operator-isolated, exclusively held pair with both guests offline."""
    if operator_authorized is not True or exclusive_idle_link is not True:
        raise ConfigurationError("Paired controls require authorization and exclusive use of the idle link")
    if not _native_abi():
        raise ConfigurationError("Paired link controls require native x86-64 Linux")
    policy, view = load_paired_link(enrollment)
    try:
        return _collect(policy, view, Budget(uuid4().hex, monotonic() + CONTROL_SECONDS))
    except _INSPECTION_ERRORS as exc:
        raise ConfigurationError(str(exc)) from exc
    except TimeoutError as exc:
        raise ConfigurationError("The paired link control deadline elapsed") from exc
    except ConfigurationError:
        raise
    except (OSError, ValueError) as exc:
        raise ConfigurationError("Could not complete the paired link transfers") from exc
