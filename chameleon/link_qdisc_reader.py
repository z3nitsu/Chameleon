# SPDX-License-Identifier: GPL-3.0-or-later
"""Read classic qdisc facts in the operator's pinned Linux namespace."""

from __future__ import annotations

from math import inf
from time import monotonic

from .host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from .link_qdisc_inventory import (
    LinkQdiscInventoryError, LinkQdiscInventoryFacts, QdiscInventoryObservation,
    QdiscRegistration, inspect_link_qdisc_inventory,
)
from .link_topology import LinkTopologyPolicy
from .route_netlink import (
    LinkIdentity, RouteNetlinkError, _KIND, _NLA_F_NESTED, _QDISC_DUMP_REQUEST, _RTM_GETQDISC, _RTM_NEWQDISC, _TCMSG,
    _ascii_attribute, _attribute_entries, _dump, _remaining, _require_ifindex, inspect_link,
)


# Linux v7 rtnetlink.h. The dump passes no extack to tc_fill_qdisc.
_TCA_KIND = 1
_TCA_STATS = 3
_TCA_STATS2 = 7
_TCA_PAD = 9
_TCA_HW_OFFLOAD = 12
_BLOCK_ATTRIBUTES = {13, 14}
_OPAQUE_ATTRIBUTES = {2, 4, 8}  # Options, scheduler-specific stats, size table.
_NESTED_ATTRIBUTES = {2, 7, 8}
_QDISC_ATTRIBUTES = {
    _TCA_KIND, _TCA_STATS, _TCA_STATS2, _TCA_PAD, _TCA_HW_OFFLOAD,
    *_BLOCK_ATTRIBUTES, *_OPAQUE_ATTRIBUTES,
}
_STATS_WIDTHS = {1: (12, 16), 2: (8,), 3: (20,), 5: (16,), 6: (0,), 7: (12, 16), 8: (8,)}
_TCA_STATS_APP = 4
_TCA_STATS_PAD = 6
_BRACKET_SECONDS = 5.0


class LinkQdiscReaderError(ValueError):
    """A bounded classic qdisc observation could not be attributed."""


def _validate_stats(legacy: memoryview | None, nested: memoryview | None) -> None:
    # TC stats values are irrelevant to the profile. Validate their container
    # framing and retain only the top-level presence of the kernel attributes.
    if legacy is None or len(legacy) not in (36, 40) or not nested:
        raise LinkQdiscReaderError("Linux qdisc statistics have an unsupported shape")
    kinds = set()
    for kind, flags, value in _attribute_entries(nested):
        if flags or (kind != _TCA_STATS_APP and len(value) not in _STATS_WIDTHS.get(kind, ())):
            raise LinkQdiscReaderError("Linux qdisc statistics contain an unsupported attribute")
        if kind != _TCA_STATS_PAD and kind in kinds:
            raise LinkQdiscReaderError("Linux qdisc statistics repeat an attribute")
        kinds.add(kind)
    if not {1, 3} <= kinds:  # TCA_STATS_BASIC and TCA_STATS_QUEUE.
        raise LinkQdiscReaderError("Linux qdisc statistics are incomplete")


def _qdisc_row(payload: bytes) -> QdiscRegistration:
    if len(payload) < _TCMSG.size:
        raise LinkQdiscReaderError("Linux returned a truncated qdisc header")
    family, pad_byte, pad_short, ifindex, handle, parent, references = _TCMSG.unpack_from(payload)
    if family != 0 or pad_byte or pad_short or references == 0:
        raise LinkQdiscReaderError("Linux returned an invalid qdisc header")
    _require_ifindex(ifindex)
    attrs: dict[int, memoryview] = {}
    observed_types: list[int] = []
    for kind, flags, value in _attribute_entries(memoryview(payload)[_TCMSG.size:]):
        if kind not in _QDISC_ATTRIBUTES or (flags and (kind not in _NESTED_ATTRIBUTES or flags != _NLA_F_NESTED)):
            raise LinkQdiscReaderError("Linux returned an unsupported qdisc attribute or flag")
        if kind == _TCA_PAD:
            if value or observed_types.count(_TCA_PAD) == 2:
                raise LinkQdiscReaderError("Linux returned invalid qdisc padding")
        elif kind in attrs:
            raise LinkQdiscReaderError("Linux returned a duplicate qdisc attribute")
        if kind in _BLOCK_ATTRIBUTES and (len(value) != 4 or not any(value)):
            raise LinkQdiscReaderError("Linux returned an invalid qdisc shared block index")
        observed_types.append(kind)
        attrs[kind] = value

    kind_name = _ascii_attribute(attrs.get(_TCA_KIND), _KIND, 32)
    offloaded = attrs.get(_TCA_HW_OFFLOAD)
    if offloaded is None or len(offloaded) != 1 or offloaded[0] not in (0, 1):
        raise LinkQdiscReaderError("Linux did not explicitly report qdisc hardware offload state")
    _validate_stats(attrs.get(_TCA_STATS), attrs.get(_TCA_STATS2))
    return QdiscRegistration(
        ifindex=ifindex, kind=kind_name, parent=parent, handle=handle,
        hardware_offloaded=bool(offloaded[0]), attribute_types=tuple(observed_types),
    )


def _sample_interfaces(devices: tuple[tuple[int, str], ...], deadline: float) -> tuple[LinkIdentity, ...]:
    sampled = []
    for ifindex, name in devices:
        _remaining(deadline)
        link = inspect_link(ifindex, expected_name=name, paired=True, deadline=deadline)
        if link.num_tx_queues != 1:
            raise LinkQdiscReaderError("Each enrolled interface requires one explicitly observed TX queue")
        sampled.append(link)
    return tuple(sampled)


def inspect_link_qdiscs(
    policy: LinkTopologyPolicy, *, namespace: PinnedNetworkNamespace, operator_authorized: bool, deadline: float | None = None,
) -> LinkQdiscInventoryFacts:
    """Collect a completed whole-namespace dump under the operator's lab lease.

    The caller supplies authorization for the namespace-wide query and
    prevents concurrent link and traffic-control changes. An enrolled link's
    index alone does not establish its identity. Bulk qdisc rows carry only
    indices, so collect link identities and TX queue counts on both sides of
    the dump. The returned facts cover classic qdiscs. Check TCX separately.
    """
    if type(policy) is not LinkTopologyPolicy or type(namespace) is not PinnedNetworkNamespace:
        raise LinkQdiscReaderError("Qdisc inspection requires an enrolled topology and pinned namespace")
    if operator_authorized is not True:
        raise LinkQdiscReaderError("Explicit operator authorization is required for the namespace-wide qdisc dump")
    if namespace.identity != policy.namespace:
        raise LinkQdiscReaderError("The pinned namespace differs from the enrolled qdisc namespace")
    devices = (
        (policy.link.bridge.ifindex, policy.link.bridge.name),
        (policy.analysis_ifindex, policy.link.analysis.tap_name),
        (policy.simulator_ifindex, policy.link.simulator.tap_name),
    )
    enrolled_indices = {index for index, _ in devices}
    if deadline is not None and (type(deadline) not in (int, float) or not -inf < deadline < inf):
        raise LinkQdiscReaderError("The qdisc observation requires a finite monotonic deadline")
    limit = monotonic() + _BRACKET_SECONDS
    deadline = limit if deadline is None else min(deadline, limit)
    try:
        namespace.recheck()
        before = _sample_interfaces(devices, deadline)
        namespace.recheck()
        _remaining(deadline)
        payloads = _dump(_RTM_GETQDISC, _QDISC_DUMP_REQUEST, _RTM_NEWQDISC, deadline=deadline)
        namespace.recheck()
        after = _sample_interfaces(devices, deadline)
        namespace.recheck()
        if before != after:
            raise LinkQdiscReaderError("An enrolled interface changed across the qdisc dump")
        rows = tuple(row for payload in payloads if (row := _qdisc_row(payload)).ifindex in enrolled_indices)
        _remaining(deadline)
        return inspect_link_qdisc_inventory(policy, observation=QdiscInventoryObservation(
            namespace=namespace.identity, complete=True, included_invisible=True, interfaces=before, registrations=rows,
        ))
    except (HostLinkIdentityError, LinkQdiscInventoryError, RouteNetlinkError) as exc:
        raise LinkQdiscReaderError(str(exc)) from exc
    except TimeoutError:
        raise LinkQdiscReaderError("The qdisc observation exceeded its bracket deadline") from None
