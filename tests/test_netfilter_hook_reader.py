# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace
from errno import EINVAL, ENOBUFS, EPERM
from struct import Struct, pack
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from chameleon.link_hook_inventory import LinkHookInventoryError, inspect_link_hook_inventory
from chameleon.netfilter_hook_reader import NetfilterHookReaderError, read_link_hook_inventory
from test_link_hook_inventory import NAMESPACE, POLICY, _listing


# Synthetic message layouts mirror Linux v7 independently of the reader.
HEADER = Struct("=IHHII")
HOOK_GET = 3072
MULTI = 2
NESTED = 0x8000
PORT = 2**31 + 7
KERNEL = (0, 0)


def nla(kind: int, data: bytes) -> bytes:
    length = 4 + len(data)
    return pack("=HH", length, kind) + data + b"\x00" * (-length % 4)


def frame(kind: int, body: bytes, *, peer: int = 0, flags: int = MULTI, sequence: int = 1) -> bytes:
    length = HEADER.size + len(body)
    return HEADER.pack(length, kind, flags, sequence, peer) + body + b"\x00" * (-length % 4)


def row(family: int = 7, hook: int = 0, priority: int = -200, *, metadata: bytes = b"", **kwargs) -> bytes:
    payload = pack("!BBH", family, 0, 0)
    payload += nla(1, pack("!I", hook)) + nla(2, pack("!i", priority)) + metadata
    return frame(HOOK_GET, payload, **kwargs)


def chain(kind: int, family: int, table: str, name: str) -> bytes:
    description = nla(1, table.encode("ascii") + b"\x00") + nla(3, name.encode("ascii") + b"\x00")
    description += nla(2, bytes([family]))
    return nla(6 | NESTED, nla(2, pack("!I", kind)) + nla(1 | NESTED, description))


def done(peer: int = PORT, *, flags: int = MULTI, status: int = 0, sequence: int = 1) -> bytes:
    return frame(3, pack("=i", status), peer=peer, flags=flags, sequence=sequence)


def expected_request(query, peer: int) -> bytes:
    payload = pack("!BBH", query.family, 0, 0) + nla(1, pack("!I", query.hook))
    if query.device is not None:
        payload += nla(3, query.device.encode("ascii") + b"\x00")
    return frame(HOOK_GET, payload, peer=peer, flags=0x301)


class NetfilterHookReaderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.namespace = PinnedNetworkNamespace(-1, -1, NAMESPACE)
        self.socket = Mock()
        self.recheck = Mock()
        for patcher in (
            patch("chameleon.netfilter_hook_reader.sys", SimpleNamespace(platform="linux")),
            patch("chameleon.netfilter_hook_reader.socket",
                  SimpleNamespace(AF_NETLINK=16, SOCK_RAW=3, socket=self.socket)),
            patch("chameleon.route_netlink.socket", SimpleNamespace(MSG_TRUNC=32, MSG_CTRUNC=8)),
            patch.object(PinnedNetworkNamespace, "recheck", self.recheck),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def client(self, *replies, peer: int = PORT):
        client = MagicMock()
        client.__enter__.return_value = client
        client.getsockname.return_value = (peer, 0)
        client.sendto.side_effect = lambda packet, address: len(packet)
        client.recvmsg.side_effect = [
            (reply, (), 0, KERNEL) if isinstance(reply, bytes) else reply for reply in replies
        ]
        return client

    def synthetic_batch(self):
        clients = []
        for offset, (query, dump) in enumerate(_listing().items()):
            peer = PORT + offset
            rows = tuple(row(
                query.family, query.hook, record.priority,
                metadata=chain(1, record.chain_family, record.table, record.chain),
            ) for record in dump.registrations)
            clients.append(self.client(*rows, done(peer), peer=peer))
        return clients

    def read(self, *, policy=POLICY, namespace=None, authorized=True, deadline=None):
        return read_link_hook_inventory(
            policy, namespace=namespace or self.namespace, operator_authorized=authorized, deadline=deadline,
        )

    def test_expired_stage_prevents_socket_creation(self):
        with patch("chameleon.host_link_identity.monotonic", return_value=15.0):
            with self.assertRaisesRegex(NetfilterHookReaderError, "timed out"):
                self.read(deadline=15.0)
        self.socket.assert_not_called()

    def test_hook_batch_cannot_refresh_the_stage_budget_between_queries(self):
        clients = self.synthetic_batch()
        self.socket.side_effect = clients
        with (
            patch("chameleon.host_link_identity.monotonic", return_value=15.0),
            patch("chameleon.netfilter_hook_reader.monotonic", return_value=15.0),
            patch("chameleon.route_netlink.monotonic", return_value=15.125),
        ):
            self.read(deadline=15.25)
        for client in clients:
            self.assertGreaterEqual(client.settimeout.call_count, 2)
            self.assertTrue(all(c.args == (0.125,) for c in client.settimeout.call_args_list))

    def test_independent_v7_batch_matches_the_enrolled_hook_inventory(self) -> None:
        clients = self.synthetic_batch()
        self.socket.side_effect = clients
        observation = self.read()
        self.assertEqual(observation.dumps, tuple(_listing().values()))
        self.assertEqual(observation.namespace, NAMESPACE)
        facts = inspect_link_hook_inventory(POLICY, observation=observation)
        self.assertEqual((facts.query_count, facts.matched_registrations), (11, 5))
        self.assertFalse(facts.live_containment_verified)
        self.assertEqual(self.socket.call_count, 11)
        self.assertEqual(self.recheck.call_count, 12)
        for offset, (client, query) in enumerate(zip(clients, _listing(), strict=True)):
            client.bind.assert_called_once_with((0, 0))
            client.sendto.assert_called_once_with(expected_request(query, PORT + offset), KERNEL)
            client.setsockopt.assert_not_called()
            client.__exit__.assert_called_once()
        self.assertTrue(all(call.args == (16, 3, 12) for call in self.socket.call_args_list))

    def test_preserves_extra_legacy_bpf_flowtable_and_inet_rows_for_rejection(self) -> None:
        nft_inet = chain(1, 1, "another_table", "ingress")
        flowtable = chain(3, 5, "another_table", "flowtable")
        bpf = nla(6 | NESTED, nla(2, pack("!I", 2)) + nla(1 | NESTED, nla(1, pack("!I", 99))))
        clients = self.synthetic_batch()
        # Bridge prerouting and first enrolled device ingress are alternate slots.
        clients[0] = self.client(row(metadata=nla(4, b"legacy_hook\x00") + nla(5, b"legacy_mod\x00")), done())
        clients[5] = self.client(row(5, 0, -12, metadata=nft_inet) + row(5, 0, 50, metadata=flowtable),
                                 row(5, 0, 70, metadata=bpf) + done(PORT + 5), peer=PORT + 5)
        self.socket.side_effect = clients
        observation = self.read()
        self.assertEqual([record.kind for record in observation.dumps[0].registrations], [None])
        self.assertEqual([record.kind for record in observation.dumps[5].registrations], [1, 3, 2])
        self.assertEqual(observation.dumps[5].registrations[0].chain_family, 1)
        with self.assertRaises(LinkHookInventoryError):
            inspect_link_hook_inventory(POLICY, observation=observation)

    def test_priority_is_observed_and_never_rewritten_or_used_to_filter(self) -> None:
        clients = self.synthetic_batch()
        clients[1] = self.client(row(7, 1, -201, metadata=chain(1, 7, "chameleon_link", "input")),
                                 done(PORT + 1), peer=PORT + 1)
        self.socket.side_effect = clients
        observation = self.read()
        self.assertEqual(observation.dumps[1].registrations[0].priority, -201)
        with self.assertRaises(LinkHookInventoryError):
            inspect_link_hook_inventory(POLICY, observation=observation)

    def test_operator_and_matching_pin_required_before_any_socket(self) -> None:
        for value in (False, None, 1, "yes"):
            with self.subTest(authorized=value), self.assertRaisesRegex(NetfilterHookReaderError, "authorization"):
                self.read(authorized=value)
        other = replace(POLICY, namespace=replace(NAMESPACE, inode=NAMESPACE.inode + 1))
        with self.assertRaisesRegex(NetfilterHookReaderError, "differs"):
            self.read(policy=other)
        self.recheck.side_effect = HostLinkIdentityError("The network namespace pin is closed")
        with self.assertRaisesRegex(NetfilterHookReaderError, "closed"):
            self.read()
        self.socket.assert_not_called()

    def test_namespace_drift_discards_an_otherwise_complete_batch(self) -> None:
        self.socket.side_effect = self.synthetic_batch()
        self.recheck.side_effect = [None] * 11 + [HostLinkIdentityError("Network namespace changed")]
        with self.assertRaisesRegex(NetfilterHookReaderError, "changed"):
            self.read()
        self.assertEqual(self.socket.call_count, 11)

    def test_capability_denial_fails_closed_and_does_not_retry(self) -> None:
        requested = expected_request(next(iter(_listing())), PORT)
        error = frame(2, pack("=i", -EPERM) + requested, peer=PORT, flags=0)
        self.socket.return_value = self.client(error)
        with self.assertRaisesRegex(NetfilterHookReaderError, "CAP_NET_ADMIN"):
            self.read()
        self.socket.assert_called_once()

    def test_kernel_rejection_names_the_slot_without_inventing_an_empty_dump(self) -> None:
        requested = expected_request(next(iter(_listing())), PORT)
        error = frame(2, pack("=i", -EINVAL) + requested, peer=PORT, flags=0)
        self.socket.return_value = self.client(error)
        with self.assertRaisesRegex(NetfilterHookReaderError, r"family 7 hook 0 \(EINVAL\)"):
            self.read()
        self.socket.assert_called_once()

    def test_rejects_incomplete_or_unauthenticated_datagrams(self) -> None:
        cases = {
            "user sender": (done(), (), 0, (PORT, 0)),
            "multicast sender": (done(), (), 0, (0, 1)),
            "ancillary": (done(), ((1, 1, b"extra"),), 0, KERNEL),
            "truncated datagram": (done(), (), 32, KERNEL),
            "truncated ancillary": (done(), (), 8, KERNEL),
            "missing status": frame(3, b"", peer=PORT),
            "missing multi": done(flags=0),
            "unexpected filtered flag": done(flags=MULTI | 0x20),
            "interrupt row": row(flags=MULTI | 0x10),
            "interrupt completion": done(flags=MULTI | 0x10),
            "failure completion": done(status=-ENOBUFS),
            "bad completion port": done(0),
            "bad row port": row(peer=PORT),
            "bad sequence": done(sequence=2),
            "trailing rows": done() + row(),
            "trailing bytes": row() + b"\x00\x00",
            "overrun": frame(4, b"", peer=PORT),
        }
        for label, reply in cases.items():
            with self.subTest(label=label), self.assertRaises(NetfilterHookReaderError):
                self.socket.return_value = self.client(reply, done())
                self.read()

    def test_does_not_return_partial_rows_on_timeout_or_receive_overrun(self) -> None:
        for error in (TimeoutError(), OSError(ENOBUFS, "overflow")):
            self.socket.return_value = self.client(row(), error)
            with self.subTest(error=type(error)), self.assertRaises(NetfilterHookReaderError):
                self.read()

    def test_rejects_missing_duplicate_or_unsupported_row_attributes(self) -> None:
        cases = {
            "wrong family": row(family=5),
            "wrong hook": row(hook=1),
            "wrong abi version": frame(HOOK_GET, pack("!BBH", 7, 1, 0)),
            "nonzero resource": frame(HOOK_GET, pack("!BBH", 7, 0, 1)),
            "reply device": row(metadata=nla(3, b"fixture_tap0\x00")),
            "duplicate hook": row(metadata=nla(1, pack("!I", 0))),
            "duplicate priority": row(metadata=nla(2, pack("!i", -200))),
            "short priority": frame(HOOK_GET, pack("!BBH", 7, 0, 0) + nla(1, bytes(4)) + nla(2, b"\x00")),
            "unknown attribute": row(metadata=nla(20, bytes(4))),
            "unflagged nest": row(metadata=nla(6, nla(2, pack("!I", 1)))),
            "missing description": row(metadata=nla(6 | NESTED, nla(2, pack("!I", 1)))),
            "unknown kind": row(metadata=chain(99, 7, "table", "name")),
            "bad symbol text": row(metadata=nla(4, b"symbol\x00hidden\x00")),
        }
        for label, malformed in cases.items():
            with self.subTest(label=label), self.assertRaises(NetfilterHookReaderError):
                self.socket.return_value = self.client(malformed, done())
                self.read()

    def test_dump_limits_stop_without_returning_partial_data(self) -> None:
        for limit, reply in (("_MAX_DUMP_DATAGRAMS", row()), ("_MAX_DUMP_BYTES", row() + done()),
                             ("_MAX_REGISTRATIONS", row() + row() + done())):
            with self.subTest(limit=limit), patch(f"chameleon.netfilter_hook_reader.{limit}", 1):
                self.socket.return_value = self.client(reply, done())
                with self.assertRaisesRegex(NetfilterHookReaderError, "limit"):
                    self.read()
