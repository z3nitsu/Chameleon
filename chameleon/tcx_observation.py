# SPDX-License-Identifier: GPL-3.0-or-later
"""Read count and revision for the enrolled Linux TCX attachment points."""

from __future__ import annotations

import ctypes
import platform
import sys
from dataclasses import dataclass
from errno import EACCES, EOPNOTSUPP, EPERM, errorcode
from typing import Literal

from .host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from .link_topology import LinkTopologyError, LinkTopologyPolicy, NetworkNamespaceIdentity
from .route_netlink import LinkIdentity, RouteNetlinkError, inspect_link

# Linux v7.0 arch/x86/entry/syscalls/syscall_64.tbl and include/uapi/linux/bpf.h.
_SYS_BPF = 321
_BPF_PROG_QUERY = 16
_QUERY_SIZE = 64
_MAX_PROGRAMS = 63  # One slot in BPF_MPROG_MAX is reserved for the terminator.
_DIRECTIONS: tuple[tuple[Literal["ingress", "egress"], int], ...] = (("ingress", 46), ("egress", 47))


class TCXObservationError(LinkTopologyError):
    """The scoped TCX observation was unavailable or its scope changed."""


@dataclass(frozen=True, slots=True)
class TCXSlotObservation:
    """Count and revision returned by one exact interface and direction query."""

    ifindex: int
    interface_name: str
    direction: Literal["ingress", "egress"]
    program_count: int
    revision: int


@dataclass(frozen=True, slots=True)
class TCXObservation:
    """One six-slot read of the enrolled interfaces in the pinned namespace."""

    namespace: NetworkNamespaceIdentity
    link_policy_sha256: str
    slots: tuple[TCXSlotObservation, ...]


class _BpfQuery(ctypes.Structure):
    # Only the query member of union bpf_attr is passed. Allocate through
    # revision, which Linux writes even for a count-only query with no arrays.
    _fields_ = (
        ("target_ifindex", ctypes.c_uint32),
        ("attach_type", ctypes.c_uint32),
        ("query_flags", ctypes.c_uint32),
        ("attach_flags", ctypes.c_uint32),
        ("prog_ids", ctypes.c_uint64),
        ("count", ctypes.c_uint32),
        ("padding", ctypes.c_uint32),
        ("prog_attach_flags", ctypes.c_uint64),
        ("link_ids", ctypes.c_uint64),
        ("link_attach_flags", ctypes.c_uint64),
        ("revision", ctypes.c_uint64),
    )


def _require_query_abi() -> None:
    if (
        sys.platform != "linux" or platform.machine() != "x86_64" or sys.byteorder != "little"
        or ctypes.sizeof(ctypes.c_void_p) != 8 or ctypes.sizeof(ctypes.c_long) != 8
        or ctypes.sizeof(_BpfQuery) != _QUERY_SIZE or ctypes.alignment(_BpfQuery) != 8
    ):
        raise TCXObservationError("TCX inspection requires the native Linux x86-64 BPF query ABI")


def _load_syscall():
    try:
        syscall = ctypes.CDLL(None, use_errno=True).syscall
        syscall.argtypes = (ctypes.c_long,)
        syscall.restype = ctypes.c_long
    except (AttributeError, OSError):
        raise TCXObservationError("The Linux BPF syscall interface is unavailable") from None
    return syscall


def _query_slot(syscall, ifindex: int, attach_type: int) -> tuple[int, int]:
    query = _BpfQuery(target_ifindex=ifindex, attach_type=attach_type)
    ctypes.set_errno(0)
    result = syscall(_SYS_BPF, ctypes.c_uint(_BPF_PROG_QUERY), ctypes.byref(query), ctypes.c_uint(_QUERY_SIZE))
    if result == -1:
        code = ctypes.get_errno()
        if code in (EPERM, EACCES):
            raise TCXObservationError(
                "TCX query denied. Linux requires CAP_NET_ADMIN or CAP_SYS_ADMIN in the initial user namespace"
            )
        # ENOTSUP can share this value on Linux. Use the BPF API's name.
        name = "EOPNOTSUPP" if code == EOPNOTSUPP else errorcode.get(code, code)
        raise TCXObservationError(f"TCX query unavailable ({name})")
    if result != 0:
        raise TCXObservationError("TCX query returned an unexpected status")

    expected = _BpfQuery(target_ifindex=ifindex, attach_type=attach_type, count=query.count, revision=query.revision)
    if bytes(query) != bytes(expected) or query.revision == 0 or query.count > _MAX_PROGRAMS:
        raise TCXObservationError("TCX query returned inconsistent count or revision data")
    return query.count, query.revision


def _inspect_enrolled_links(policy: LinkTopologyPolicy) -> tuple[LinkIdentity, LinkIdentity, LinkIdentity]:
    bridge = inspect_link(policy.link.bridge.ifindex, expected_name=policy.link.bridge.name, paired=True)
    analysis = inspect_link(policy.analysis_ifindex, expected_name=policy.link.analysis.tap_name, paired=True)
    simulator = inspect_link(policy.simulator_ifindex, expected_name=policy.link.simulator.tap_name, paired=True)
    if bridge.kind != "bridge" or any(link.kind != "tun" or link.tun_mode != "tap" for link in (analysis, simulator)):
        raise TCXObservationError("The enrolled Linux bridge and TAP identities could not be established")
    return bridge, analysis, simulator


def read_tcx_observation(
    policy: LinkTopologyPolicy, *, namespace: PinnedNetworkNamespace, operator_authorized: bool,
) -> TCXObservation:
    """Read the six TCX slots using the operator's existing Linux capabilities.

    Linux v7.0 gates BPF_PROG_QUERY on CAP_NET_ADMIN or CAP_SYS_ADMIN in the
    initial user namespace. Kernel configuration, seccomp and LSM policy can
    deny the query. The caller supplies the operator acknowledgement and
    excludes concurrent link replacement and attachment changes independently.

    Each slot is sampled individually under the kernel RTNL lock and can block
    while acquiring it. An empty slot can reset to revision 1 after detach.
    The bracket checks the identity fields available from the link reader.
    Classic traffic-control filters and other packet paths require their own
    observations.
    """
    if operator_authorized is not True:
        raise TCXObservationError("Explicit operator authorization is required for TCX inspection")
    if type(policy) is not LinkTopologyPolicy or type(namespace) is not PinnedNetworkNamespace:
        raise TCXObservationError("A topology policy and pinned calling network namespace are required")
    if namespace.identity != policy.namespace:
        raise TCXObservationError("The pinned network namespace differs from TCX enrollment")
    _require_query_abi()

    slots: list[TCXSlotObservation] = []
    try:
        namespace.recheck()
        before = _inspect_enrolled_links(policy)
        bridge, analysis, simulator = before
        if (
            any(link.admin_up is not True for link in before)
            or bridge.master_ifindex is not None
            or any(port.master_ifindex != policy.link.bridge.ifindex for port in (analysis, simulator))
        ):
            raise TCXObservationError("TCX inspection requires both active TAPs on the dedicated bridge")
        syscall = _load_syscall()
        for link in before:
            for direction, attach_type in _DIRECTIONS:
                namespace.recheck()
                count, revision = _query_slot(syscall, link.ifindex, attach_type)
                slots.append(TCXSlotObservation(link.ifindex, link.name, direction, count, revision))
        namespace.recheck()
        after = _inspect_enrolled_links(policy)
        namespace.recheck()
    except (HostLinkIdentityError, RouteNetlinkError) as exc:
        raise TCXObservationError(str(exc)) from None
    except OSError:
        raise TCXObservationError("The scoped TCX or link read is unavailable") from None
    if before != after:
        raise TCXObservationError("Linux interface identity changed during TCX inspection")
    return TCXObservation(namespace.identity, policy.link.sha256, tuple(slots))
