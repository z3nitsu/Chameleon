# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace
from errno import EACCES, EINVAL, ENOBUFS, EPERM
from struct import pack
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, patch

from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from chameleon.nftables_generation import NftablesGenerationError, read_nftables_generation
from test_link_hook_inventory import NAMESPACE, POLICY


PORT = 2**31 + 17
REQUEST = pack("=IHHII", 20, 2576, 1, 1, PORT) + bytes(4)
NFTA_GENERATION = 1
NFTA_QUERY_PID = 2
NFTA_QUERY_NAME = 3


def attribute(kind: int, data: bytes) -> bytes:
    length = len(data) + 4
    return pack("=HH", length, kind) + data + bytes(-length % 4)


def frame(body: bytes, *, kind: int = 2575, flags: int = 0, peer: int = PORT, sequence: int = 1) -> bytes:
    return pack("=IHHII", len(body) + 16, kind, flags, sequence, peer) + body


def generation_reply(value: int = 0xABCD1234, *, resource: int | None = None, family: int = 0,
                     version: int = 0, attributes: bytes | None = None, **kwargs) -> bytes:
    if attributes is None:
        attributes = (attribute(NFTA_GENERATION, pack("!I", value))
                      + attribute(NFTA_QUERY_PID, pack("!I", 750))
                      + attribute(NFTA_QUERY_NAME, b"fixture-query\x00"))
    context = pack("!BBH", family, version, value & 0xFFFF if resource is None else resource)
    return frame(context + attributes, **kwargs)


class NftablesGenerationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.namespace = PinnedNetworkNamespace(-1, -1, NAMESPACE)
        self.recheck = Mock()
        self.socket = Mock()
        self.client = MagicMock()
        self.client.__enter__.return_value = self.client
        self.client.getsockname.return_value = (PORT, 0)
        self.client.sendto.side_effect = lambda data, target: len(data)
        self.socket.return_value = self.client
        for patcher in (
            patch("chameleon.nftables_generation.sys", SimpleNamespace(platform="linux")),
            patch("chameleon.nftables_generation.socket",
                  SimpleNamespace(AF_NETLINK=16, SOCK_RAW=3, socket=self.socket)),
            patch("chameleon.route_netlink.socket", SimpleNamespace(MSG_TRUNC=32, MSG_CTRUNC=8)),
            patch.object(PinnedNetworkNamespace, "recheck", self.recheck),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _reply(self, reply: bytes, *, ancillary=(), flags=0, sender=(0, 0)) -> None:
        self.client.recvmsg.return_value = (reply, ancillary, flags, sender)

    def _read(self, *, policy=POLICY, namespace=None, authorized=True, deadline=None):
        return read_nftables_generation(
            policy, namespace=self.namespace if namespace is None else namespace, operator_authorized=authorized,
            deadline=deadline,
        )

    def test_one_exact_unicast_query_keeps_only_the_full_native_generation(self) -> None:
        self._reply(generation_reply())
        ordering = Mock()
        ordering.attach_mock(self.recheck, "recheck")
        ordering.attach_mock(self.socket, "socket")
        self.assertEqual(self._read(), 0xABCD1234)
        self.assertEqual(ordering.mock_calls[:2], [call.recheck(), call.socket(16, 3, 12)])
        self.assertEqual(ordering.mock_calls[-2:], [call.socket().__exit__(None, None, None), call.recheck()])
        self.recheck.assert_has_calls([call(), call()])
        self.client.bind.assert_called_once_with((0, 0))
        self.client.sendto.assert_called_once_with(REQUEST, (0, 0))
        self.client.recvmsg.assert_called_once()
        self.assertTrue(all(0 < timeout.args[0] <= 1 for timeout in self.client.settimeout.call_args_list))
        self.client.setsockopt.assert_not_called()
        self.client.__exit__.assert_called_once()

    def test_expired_stage_prevents_query_and_remaining_time_limits_transport(self) -> None:
        self._reply(generation_reply())
        with (
            patch("chameleon.host_link_identity.monotonic", return_value=20.0),
            patch("chameleon.route_netlink.monotonic", return_value=20.125),
        ):
            with self.assertRaisesRegex(NftablesGenerationError, "timed out"):
                self._read(deadline=20.0)
            self.socket.assert_not_called()
            self.assertEqual(self._read(deadline=20.5), 0xABCD1234)
        self.assertEqual(self.client.settimeout.call_args_list, [call(0.375), call(0.375)])

    def test_generation_bounds_and_opaque_task_name_handling(self) -> None:
        for number, name in ((1, b"\0"), (0x12340000, b"\xfe\n\x00"), (0xFFFFFFFF, b"x" * 15 + b"\0")):
            fields = (attribute(NFTA_QUERY_NAME, name)
                      + attribute(NFTA_GENERATION, pack("!I", number))
                      + attribute(NFTA_QUERY_PID, pack("!I", 750)))
            self._reply(generation_reply(number, attributes=fields))
            with self.subTest(number=number):
                self.assertEqual(self._read(), number)

    def test_requires_explicit_operator_acknowledgement_and_correct_namespace(self) -> None:
        for value in (False, None, 1, "allowed"):
            with self.subTest(value=value), self.assertRaisesRegex(NftablesGenerationError, "authorization"):
                self._read(authorized=value)
        with self.assertRaisesRegex(NftablesGenerationError, "pinned"):
            self._read(namespace=object())
        with self.assertRaisesRegex(NftablesGenerationError, "differs"):
            self._read(policy=replace(POLICY, namespace=replace(NAMESPACE, inode=NAMESPACE.inode + 1)))
        with patch("chameleon.nftables_generation.sys", SimpleNamespace(platform="win32")):
            with self.assertRaisesRegex(NftablesGenerationError, "requires Linux"):
                self._read()
        self.socket.assert_not_called()
        self.recheck.assert_not_called()

    def test_namespace_drift_fails_before_or_after_the_query(self) -> None:
        self.recheck.side_effect = HostLinkIdentityError("The network namespace pin is closed")
        with self.assertRaisesRegex(NftablesGenerationError, "closed"):
            self._read()
        self.socket.assert_not_called()
        self.recheck.side_effect = [None, HostLinkIdentityError("The network namespace changed")]
        self._reply(generation_reply())
        with self.assertRaisesRegex(NftablesGenerationError, "changed"):
            self._read()
        self.client.__exit__.assert_called_once()

    def test_reply_source_or_framing_mismatch_fails_closed(self) -> None:
        cases = (
            (generation_reply(), {"sender": (PORT, 0)}),
            (generation_reply(), {"sender": (0, 1)}),
            (generation_reply(), {"ancillary": ((1, 2, b"x"),)}),
            (generation_reply(), {"flags": 32}), (generation_reply(), {"flags": 8}),
            (generation_reply(peer=0), {}), (generation_reply(peer=PORT + 1), {}),
            (generation_reply(sequence=2), {}), (generation_reply(kind=2576), {}),
            (generation_reply(flags=2), {}), (generation_reply(flags=16), {}),
            (generation_reply()[:-1], {}), (generation_reply() + bytes(4), {}),
            (frame(bytes(64)), {}), (frame(b"", kind=3), {}),
        )
        for index, (reply, params) in enumerate(cases):
            with self.subTest(index=index), self.assertRaises(NftablesGenerationError):
                self._reply(reply, **params)
                self._read()

    def test_generation_resource_family_and_attributes_are_validated(self) -> None:
        value = 0xABCD1234
        gen = attribute(NFTA_GENERATION, pack("!I", value))
        pid = attribute(NFTA_QUERY_PID, pack("!I", 2))
        name = attribute(NFTA_QUERY_NAME, b"private\x00")
        for attrs in (
            gen + pid, pid + name, gen + name, gen + gen + pid + name,
            gen + pid + name + attribute(4, b""), attribute(0x4001, pack("!I", value)) + pid + name,
            gen + pid + attribute(NFTA_QUERY_NAME, b"private"), gen + pid + attribute(NFTA_QUERY_NAME, b"x\x00y\x00"),
            gen + pid + attribute(NFTA_QUERY_NAME, b"x" * 16 + b"\x00"),
            gen + attribute(NFTA_QUERY_PID, bytes(4)) + name, gen + attribute(NFTA_QUERY_PID, b"\0\0") + name,
            gen + pid + name[:-1], attribute(NFTA_GENERATION, b"\0\0") + pid + name,
        ):
            with self.subTest(attrs=attrs), self.assertRaises(NftablesGenerationError) as error:
                self._reply(generation_reply(value, attributes=attrs))
                self._read()
            self.assertNotIn("private", str(error.exception))
        for reply in (generation_reply(value, resource=0x1235), generation_reply(0),
                      generation_reply(family=7), generation_reply(version=1)):
            with self.assertRaises(NftablesGenerationError):
                self._reply(reply)
                self._read()

    def test_only_exact_opaque_kernel_errors_are_classified_and_no_retry(self) -> None:
        for status, echo, reason in (
            (-EPERM, REQUEST, "CAP_NET_ADMIN"), (-EACCES, REQUEST, "CAP_NET_ADMIN"),
            (-EINVAL, REQUEST, "EINVAL"), (0, REQUEST, "invalid"),
            (-EPERM, REQUEST[:-1], "malformed"), (-EPERM, REQUEST[:-1] + b"\1", "malformed"),
        ):
            self.socket.reset_mock()
            self._reply(frame(pack("=i", status) + echo, kind=2))
            with self.subTest(status=status), self.assertRaisesRegex(NftablesGenerationError, reason):
                self._read()
            self.socket.assert_called_once()

    def test_transport_errors_and_short_send_fail_closed(self) -> None:
        for error, reason in ((TimeoutError(), "timed out"), (OSError(ENOBUFS, "lost"), "unavailable"),
                              (PermissionError(), "CAP_NET_ADMIN")):
            self.client.recvmsg.side_effect = error
            with self.subTest(error=type(error)), self.assertRaisesRegex(NftablesGenerationError, reason):
                self._read()
        self.client.recvmsg.reset_mock(side_effect=True)
        self.client.sendto.side_effect = None
        self.client.sendto.return_value = len(REQUEST) - 1
        with self.assertRaisesRegex(NftablesGenerationError, "could not be sent"):
            self._read()
        self.client.recvmsg.assert_not_called()

    def test_sockets_with_missing_port_or_subscription_are_refused_before_send(self) -> None:
        for address in ((0, 0), (PORT, 1), (2**32, 0)):
            self.client.getsockname.return_value = address
            with self.subTest(address=address), self.assertRaisesRegex(NftablesGenerationError, "private unicast"):
                self._read()
        self.client.sendto.assert_not_called()
