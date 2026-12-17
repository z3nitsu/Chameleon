# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the nftables base generation in the enrolled Linux network namespace."""

from __future__ import annotations

import socket
import sys
from errno import EACCES, EPERM, errorcode
from struct import Struct

from .host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace, link_query_deadline
from .link_topology import LinkTopologyError, LinkTopologyPolicy
from .route_netlink import (
    _I32,
    _MAX_PORT_ID,
    _NLM_F_REQUEST,
    _NLMSG_ERROR,
    _NLMSG_HEADER,
    _SEQUENCE,
    RouteNetlinkError,
    _attributes,
    _message_header,
    _receive,
    _remaining,
)

# Linux v7.0 UAPI in netlink.h, nfnetlink.h and nf_tables.h.
_NETLINK_NETFILTER = 12
_NFT_NEWGEN = (10 << 8) | 15
_NFT_GETGEN = (10 << 8) | 16
_GEN_ID = 1
_GEN_PROC_PID = 2
_GEN_PROC_NAME = 3
_GEN_ATTRIBUTES = (_GEN_ID, _GEN_PROC_PID, _GEN_PROC_NAME)
_NFGEN = Struct("!BBH")
_BE_U32 = Struct("!I")
_TASK_COMM_LEN = 16
_MAX_GENERATION_REPLY_BYTES = 56  # Headers, two u32 attributes, and the task name.
_QUERY_SECONDS = 1.0
_CAPABILITY_ERROR = "The nftables generation query requires operator CAP_NET_ADMIN in the enrolled namespace"


class NftablesGenerationError(LinkTopologyError):
    """The scoped kernel ruleset generation could not be established."""


def _parse_reply(reply: bytes, port_id: int, request: bytes) -> int:
    length, message_type, flags = _message_header(reply, 0, port_id)
    if flags or length != len(reply) or length > _MAX_GENERATION_REPLY_BYTES:
        raise NftablesGenerationError("Linux did not return one bounded direct nftables generation reply")
    payload = memoryview(reply)[_NLMSG_HEADER.size:]
    if message_type == _NLMSG_ERROR:
        # The socket does not enable CAP_ACK or request a success ACK.
        if len(payload) != _I32.size + len(request) or payload[_I32.size:] != request:
            raise NftablesGenerationError("Linux returned a malformed nftables generation error")
        code = -_I32.unpack_from(payload)[0]
        if code in (EPERM, EACCES):
            raise NftablesGenerationError(_CAPABILITY_ERROR)
        if not 0 < code <= 4095:
            raise NftablesGenerationError("Linux returned an invalid nftables generation error")
        raise NftablesGenerationError(f"Linux rejected the nftables generation query ({errorcode.get(code, code)})")
    if message_type != _NFT_NEWGEN or len(payload) < _NFGEN.size:
        raise NftablesGenerationError("Linux did not return an nftables NEWGEN reply")
    family, version, resource = _NFGEN.unpack_from(payload)
    if family != 0 or version != 0:
        raise NftablesGenerationError("Linux returned an unexpected nftables generation family or version")
    attrs = _attributes(payload[_NFGEN.size:], scalars=_GEN_ATTRIBUTES, reject_unknown=True)
    generation = attrs.get(_GEN_ID)
    pid = attrs.get(_GEN_PROC_PID)
    name = attrs.get(_GEN_PROC_NAME)
    if (
        generation is None or len(generation) != _BE_U32.size
        or pid is None or len(pid) != _BE_U32.size or not 0 < _BE_U32.unpack(pid)[0] <= 2**31 - 1
        or name is None or not 1 <= len(name) <= _TASK_COMM_LEN or name[-1] != 0 or 0 in name[:-1]
    ):
        raise NftablesGenerationError("The nftables generation attributes are missing or malformed")
    # Owner fields are a transport envelope. The direct reply describes the
    # querying task, and neither field is part of the resulting observation.
    value = _BE_U32.unpack(generation)[0]
    if value == 0 or resource != (value & 0xFFFF):
        raise NftablesGenerationError("Linux returned an inconsistent nftables base generation")
    return value


def _read_generation(deadline: float) -> int:
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_NETFILTER) as client:
        client.bind((0, 0))
        port_id, groups = client.getsockname()
        if not 0 < port_id <= _MAX_PORT_ID or groups != 0:
            raise NftablesGenerationError("Linux did not assign a private unicast Netfilter port")
        request = _NLMSG_HEADER.pack(
            _NLMSG_HEADER.size + _NFGEN.size, _NFT_GETGEN, _NLM_F_REQUEST, _SEQUENCE, port_id,
        ) + _NFGEN.pack(0, 0, 0)
        client.settimeout(_remaining(deadline))
        if client.sendto(request, (0, 0)) != len(request):
            raise NftablesGenerationError("The complete nftables generation request could not be sent")
        return _parse_reply(_receive(client, deadline), port_id, request)


def read_nftables_generation(
    policy: LinkTopologyPolicy, *, namespace: PinnedNetworkNamespace, operator_authorized: bool,
    deadline: float | None = None,
) -> int:
    """Read the nonzero 32-bit base generation using one fixed nftables GETGEN.

    Operator authorization covers possible module activation on Netfilter
    socket creation and the request. Linux requires CAP_NET_ADMIN in the
    network namespace's owning user namespace. A counter wrap or module
    reload can reuse a number, and owner-socket teardown can alter tables
    independently of a generation increment. Writer exclusion, stable module
    lifetime, and unrelated hook and link state require independent checks.
    """
    if operator_authorized is not True:
        raise NftablesGenerationError("Explicit operator authorization is required for the nftables generation query")
    if type(policy) is not LinkTopologyPolicy or type(namespace) is not PinnedNetworkNamespace:
        raise NftablesGenerationError("A topology policy and pinned calling network namespace are required")
    if namespace.identity != policy.namespace:
        raise NftablesGenerationError("The pinned network namespace differs from nftables generation enrollment")
    if sys.platform != "linux" or not hasattr(socket, "AF_NETLINK"):
        raise NftablesGenerationError("The nftables generation query requires Linux NETLINK_NETFILTER")
    try:
        namespace.recheck()
        generation = _read_generation(link_query_deadline(deadline, _QUERY_SECONDS))
        namespace.recheck()
    except TimeoutError:
        raise NftablesGenerationError("The nftables generation query timed out") from None
    except PermissionError:
        raise NftablesGenerationError(_CAPABILITY_ERROR) from None
    except OSError:
        raise NftablesGenerationError("The nftables generation transport is unavailable") from None
    except HostLinkIdentityError as exc:
        raise NftablesGenerationError(str(exc)) from None
    except RouteNetlinkError:
        raise NftablesGenerationError("The nftables generation reply has invalid Netlink framing") from None
    return generation
