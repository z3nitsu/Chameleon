# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the enrolled Linux v7 Netfilter hook lists in a pinned namespace."""

from __future__ import annotations

import socket
import sys
from errno import EACCES, EPERM, errorcode
from struct import Struct
from time import monotonic

from .host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace, link_query_deadline
from .link_hook_inventory import (
    NFNL_HOOK_TYPE_NFTABLES,
    HookDump,
    HookInventoryObservation,
    HookQuery,
    HookRegistration,
    LinkHookInventoryError,
    required_hook_queries,
)
from .link_topology import LinkTopologyPolicy
from .route_netlink import (
    _ATTRIBUTE,
    _I32,
    _MAX_PORT_ID,
    _NLA_F_NESTED,
    _NLA_TYPE_MASK,
    _NLM_F_DUMP,
    _NLM_F_DUMP_INTR,
    _NLM_F_MULTI,
    _NLM_F_REQUEST,
    _NLMSG_DONE,
    _NLMSG_ERROR,
    _NLMSG_HEADER,
    _SEQUENCE,
    RouteNetlinkError,
    _message_header,
    _receive,
    _remaining,
)


# Linux v7 UAPI in netlink.h, nfnetlink.h and nfnetlink_hook.h.
_NETLINK_NETFILTER = 12
_HOOK_GET = 12 << 8
_NFGEN = Struct("!BBH")
_BE_U32 = Struct("!I")
_BE_I32 = Struct("!i")
_HOOK_NUMBER = 1
_HOOK_PRIORITY = 2
_HOOK_DEV = 3
_HOOK_FUNCTION_NAME = 4
_HOOK_MODULE_NAME = 5
_HOOK_CHAIN_INFO = 6
_INFO_DESCRIPTION = 1
_INFO_TYPE = 2
_CHAIN_TABLE = 1
_CHAIN_FAMILY = 2
_CHAIN_NAME = 3
_TYPE_BPF = 2
_TYPE_FLOWTABLE = 3
_BPF_ID = 1

_MAX_DUMP_BYTES = 128 * 1024
_MAX_DUMP_DATAGRAMS = 32
_MAX_REGISTRATIONS = 128
_DUMP_SECONDS = 0.5
_BATCH_SECONDS = 4.0
_CAPABILITY_ERROR = "Netfilter hook inspection requires operator CAP_NET_ADMIN in this namespace"


class NetfilterHookReaderError(LinkHookInventoryError):
    """A scoped live hook inventory could not be read or validated."""


def _encode_attribute(kind: int, value: bytes) -> bytes:
    length = _ATTRIBUTE.size + len(value)
    return _ATTRIBUTE.pack(length, kind) + value + b"\x00" * (-length % 4)


def _hook_request(query: HookQuery, port_id: int) -> bytes:
    payload = _NFGEN.pack(query.family, 0, 0) + _encode_attribute(_HOOK_NUMBER, _BE_U32.pack(query.hook))
    if query.device is not None:
        payload += _encode_attribute(_HOOK_DEV, query.device.encode("ascii") + b"\x00")
    return _NLMSG_HEADER.pack(
        _NLMSG_HEADER.size + len(payload), _HOOK_GET, _NLM_F_REQUEST | _NLM_F_DUMP, _SEQUENCE, port_id,
    ) + payload


def _attributes(
    payload: memoryview, *, scalars: tuple[int, ...], nests: tuple[int, ...] = (),
) -> dict[int, memoryview]:
    attrs: dict[int, memoryview] = {}
    offset = 0
    while offset < len(payload):
        if len(payload) - offset < _ATTRIBUTE.size:
            raise NetfilterHookReaderError("Truncated Netfilter hook attribute header")
        length, encoded = _ATTRIBUTE.unpack_from(payload, offset)
        end = offset + length
        padded_end = offset + ((length + 3) & ~3)
        if length < _ATTRIBUTE.size or padded_end > len(payload):
            raise NetfilterHookReaderError("Malformed Netfilter hook attribute length")
        kind = encoded & _NLA_TYPE_MASK
        flags = encoded & ~_NLA_TYPE_MASK
        if kind in attrs or not ((kind in scalars and flags == 0) or (kind in nests and flags == _NLA_F_NESTED)):
            raise NetfilterHookReaderError("Unexpected, duplicate or incorrectly flagged Netfilter hook attribute")
        attrs[kind] = payload[offset + _ATTRIBUTE.size:end]
        offset = padded_end
    return attrs


def _number(attrs: dict[int, memoryview], kind: int, encoding: Struct) -> int:
    value = attrs.get(kind)
    if value is None or len(value) != encoding.size:
        raise NetfilterHookReaderError("Missing or malformed Netfilter hook numeric attribute")
    return encoding.unpack(value)[0]


def _text(attrs: dict[int, memoryview], kind: int, limit: int) -> str:
    value = attrs.get(kind)
    if value is None or not 2 <= len(value) <= limit + 1 or value[-1] != 0:
        raise NetfilterHookReaderError("Missing or malformed Netfilter hook name")
    try:
        name = bytes(value[:-1]).decode("utf-8")
    except UnicodeDecodeError:
        raise NetfilterHookReaderError("Netfilter hook name is not valid UTF-8") from None
    if not name.isprintable():
        raise NetfilterHookReaderError("Netfilter hook name contains invalid text")
    return name


def _registration(query: HookQuery, payload: memoryview) -> HookRegistration:
    if len(payload) < _NFGEN.size or _NFGEN.unpack_from(payload) != (query.family, 0, 0):
        raise NetfilterHookReaderError("Netfilter hook record has the wrong family, resource or ABI version")
    attrs = _attributes(
        payload[_NFGEN.size:],
        scalars=(_HOOK_NUMBER, _HOOK_PRIORITY, _HOOK_FUNCTION_NAME, _HOOK_MODULE_NAME),
        nests=(_HOOK_CHAIN_INFO,),
    )
    hook = _number(attrs, _HOOK_NUMBER, _BE_U32)
    if hook != query.hook:
        raise NetfilterHookReaderError("Netfilter returned a record for a different hook slot")
    priority = _number(attrs, _HOOK_PRIORITY, _BE_I32)
    if _HOOK_FUNCTION_NAME in attrs:
        _text(attrs, _HOOK_FUNCTION_NAME, 512)
    if _HOOK_MODULE_NAME in attrs:
        _text(attrs, _HOOK_MODULE_NAME, 64)

    kind = None
    family = None
    table = None
    name = None
    info = attrs.get(_HOOK_CHAIN_INFO)
    if info is not None:
        nested = _attributes(info, scalars=(_INFO_TYPE,), nests=(_INFO_DESCRIPTION,))
        kind = _number(nested, _INFO_TYPE, _BE_U32)
        if _INFO_DESCRIPTION not in nested:
            raise NetfilterHookReaderError("Netfilter omitted the hook description")
        description = nested[_INFO_DESCRIPTION]
        if kind in (NFNL_HOOK_TYPE_NFTABLES, _TYPE_FLOWTABLE):
            fields = _attributes(description, scalars=(_CHAIN_TABLE, _CHAIN_FAMILY, _CHAIN_NAME))
            raw_family = fields.get(_CHAIN_FAMILY)
            if raw_family is None or len(raw_family) != 1 or not raw_family[0]:
                raise NetfilterHookReaderError("Netfilter omitted the hook owner's protocol family")
            family = raw_family[0]
            table = _text(fields, _CHAIN_TABLE, 255)
            name = _text(fields, _CHAIN_NAME, 255)
        elif kind == _TYPE_BPF:
            fields = _attributes(description, scalars=(_BPF_ID,))
            if not _number(fields, _BPF_ID, _BE_U32):
                raise NetfilterHookReaderError("Netfilter supplied an invalid BPF hook identity")
        else:
            raise NetfilterHookReaderError("Netfilter supplied an unknown hook registration kind")

    return HookRegistration(
        reply_family=query.family, hook=hook, priority=priority, kind=kind,
        chain_family=family, table=table, chain=name,
    )


def _reply_header(datagram: bytes, offset: int, port_id: int) -> tuple[int, int, int]:
    if len(datagram) - offset < _NLMSG_HEADER.size:
        raise NetfilterHookReaderError("Truncated Netfilter netlink message header")
    message_type = _NLMSG_HEADER.unpack_from(datagram, offset)[1]
    # Linux v7 places the fresh output skb's zero port in data rows. The
    # common completion and error helpers use the requesting socket's port.
    expected_port = 0 if message_type == _HOOK_GET else port_id
    return _message_header(datagram, offset, expected_port)


def _kernel_error(payload: memoryview, query: HookQuery) -> NetfilterHookReaderError:
    if len(payload) < _I32.size + _NLMSG_HEADER.size:
        return NetfilterHookReaderError("The kernel returned a truncated Netfilter hook error")
    code = -_I32.unpack_from(payload)[0]
    if code in (EPERM, EACCES):
        return NetfilterHookReaderError(_CAPABILITY_ERROR)
    if not 0 < code <= 4095:
        return NetfilterHookReaderError("The kernel returned an invalid Netfilter hook error")
    return NetfilterHookReaderError(
        f"Netfilter rejected family {query.family} hook {query.hook} ({errorcode.get(code, code)})"
    )


def _receive_dump(client: socket.socket, query: HookQuery, port_id: int, deadline: float) -> HookDump:
    records: list[HookRegistration] = []
    wire_bytes = 0
    for _ in range(_MAX_DUMP_DATAGRAMS):
        datagram = _receive(client, deadline)
        wire_bytes += len(datagram)
        if wire_bytes > _MAX_DUMP_BYTES:
            raise NetfilterHookReaderError("Netfilter hook dump exceeds its byte limit")
        offset = 0
        while offset < len(datagram):
            length, message_type, flags = _reply_header(datagram, offset, port_id)
            payload = memoryview(datagram)[offset + _NLMSG_HEADER.size:offset + length]
            offset += (length + 3) & ~3
            if offset > len(datagram) or flags & _NLM_F_DUMP_INTR:
                raise NetfilterHookReaderError("Netfilter hook dump was interrupted or truncated")
            if message_type == _NLMSG_ERROR:
                raise _kernel_error(payload, query)
            if flags != _NLM_F_MULTI:
                raise NetfilterHookReaderError("Netfilter hook dump has unexpected message flags")
            if message_type == _NLMSG_DONE:
                if offset != len(datagram) or len(payload) != _I32.size or _I32.unpack(payload)[0] != 0:
                    raise NetfilterHookReaderError("Netfilter hook dump did not complete successfully")
                _remaining(deadline)
                return HookDump(query=query, registrations=tuple(records), complete=True)
            if message_type != _HOOK_GET:
                raise NetfilterHookReaderError("Netfilter hook dump returned an unexpected message")
            if len(records) >= _MAX_REGISTRATIONS:
                raise NetfilterHookReaderError("Netfilter hook dump exceeds its registration limit")
            records.append(_registration(query, payload))
    raise NetfilterHookReaderError("Netfilter hook dump exceeded its datagram limit before completion")


def _read_dump(query: HookQuery, batch_deadline: float) -> HookDump:
    deadline = min(batch_deadline, monotonic() + _DUMP_SECONDS)
    _remaining(deadline)
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, _NETLINK_NETFILTER) as client:
        client.bind((0, 0))
        port_id, groups = client.getsockname()
        if not 0 < port_id <= _MAX_PORT_ID or groups != 0:
            raise NetfilterHookReaderError("Linux did not assign a private unicast Netfilter port")
        request = _hook_request(query, port_id)
        client.settimeout(_remaining(deadline))
        if client.sendto(request, (0, 0)) != len(request):
            raise NetfilterHookReaderError("The complete Netfilter hook request could not be sent")
        return _receive_dump(client, query, port_id, deadline)


def read_link_hook_inventory(
    policy: LinkTopologyPolicy, *, namespace: PinnedNetworkNamespace, operator_authorized: bool,
    deadline: float | None = None,
) -> HookInventoryObservation:
    """Read the fixed hook lists under the operator's existing CAP_NET_ADMIN.

    The caller authorizes this operator-only observation after qualifying built-in
    or already loaded stable Netfilter modules, or separately authorizing kernel
    module activation. Linux can request modules on socket creation or a hook GET.
    Authorization is a call boundary and does not supply any observed fact.

    The caller brackets device identities and ruleset generation and excludes
    concurrent registration changes independently. Device-scoped hook rows lack
    an interface identity. Kernel completion marks the end of one reply stream
    and does not establish that its registrations stayed stable. This function
    never elevates privileges, changes namespace, or issues a Netfilter write.
    """
    if operator_authorized is not True:
        raise NetfilterHookReaderError("Explicit operator authorization is required for Netfilter hook inspection")
    if type(policy) is not LinkTopologyPolicy or type(namespace) is not PinnedNetworkNamespace:
        raise NetfilterHookReaderError("A topology policy and pinned calling network namespace are required")
    if namespace.identity != policy.namespace:
        raise NetfilterHookReaderError("The pinned network namespace differs from hook enrollment")
    if sys.platform != "linux" or not hasattr(socket, "AF_NETLINK"):
        raise NetfilterHookReaderError("Linux NETLINK_NETFILTER is required to read hook registrations")

    dumps: list[HookDump] = []
    try:
        deadline = link_query_deadline(deadline, _BATCH_SECONDS)
        for query in required_hook_queries(policy.link):
            namespace.recheck()
            dumps.append(_read_dump(query, deadline))
        namespace.recheck()
        _remaining(deadline)
    except TimeoutError:
        raise NetfilterHookReaderError("The Netfilter hook observation timed out") from None
    except PermissionError:
        raise NetfilterHookReaderError(_CAPABILITY_ERROR) from None
    except OSError:
        raise NetfilterHookReaderError("The Netfilter hook transport is unavailable") from None
    except (HostLinkIdentityError, RouteNetlinkError) as exc:
        raise NetfilterHookReaderError(str(exc)) from None
    return HookInventoryObservation(namespace=namespace.identity, dumps=tuple(dumps))
