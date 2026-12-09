# SPDX-License-Identifier: GPL-3.0-or-later
"""Scripted held endpoints, capability bracket, and reciprocal kernel replies."""

import errno
import os
import platform
import socket
import stat
import sys
import unittest
from contextlib import ExitStack, nullcontext
from dataclasses import replace
from struct import pack
from threading import Event
from time import monotonic
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, patch, sentinel

from chameleon import unix_stream_peer as peer_observer
from chameleon.controller import Budget, RunCancelled
from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace, pin_network_namespace
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.unix_diag_capability import UnixDiagCapabilityError
from chameleon.unix_stream_diag import UnixSocketIdentity
from chameleon.unix_stream_peer import UnixStreamPeerError, inspect_unix_stream_pair
from test_unix_stream_diag import IDENTITY, PEER_INODE, PORT, peer_attribute, reply, shutdown_attribute


NAMESPACE = NetworkNamespaceIdentity(boot_id="e0b2da12-e8b0-49fb-82d9-cc1d0f431371", device=19, inode=0xF0000000)
NAMESPACE_COOKIE = 0x8AD87FB08EE31D29
BROKER = peer_observer._ObservedUnixStream(IDENTITY, 33, NAMESPACE_COOKIE)
PEER = peer_observer._ObservedUnixStream(UnixSocketIdentity(PEER_INODE, 0xFB12F3AC101F892), 33, NAMESPACE_COOKIE)


def diagnostic_reply(source, destination, sequence, *, shutdown=0):
    return reply(inode=source.identity.inode, cookie=source.identity.cookie, sequence=sequence,
                 attrs=peer_attribute(destination.identity.inode) + shutdown_attribute(shutdown))


class UnixStreamPeerTests(unittest.TestCase):
    def setUp(self):
        self.pinned = PinnedNetworkNamespace(-1, -1, NAMESPACE)
        self.cancel = Event()
        self.budget = Budget("fixture-run", monotonic() + 30, self.cancel)
        self.capability = Mock()
        self.diag = Mock(family=16, type=3, proto=4)
        self.diag.getsockname.return_value = (PORT, 0)
        self.diag.gettimeout.return_value = None
        self.diag.getsockopt.return_value = pack("=Q", NAMESPACE_COOKIE)
        self.diag.sendto.side_effect = lambda request, *args: len(request)
        self.diag_context = MagicMock()
        self.diag_context.__enter__.return_value = self.diag

        self.open_diag = self.enterContext(patch.object(peer_observer, "_open_query_socket", return_value=self.diag_context))
        self.hold = self.enterContext(patch.object(peer_observer, "hold_unix_diag_capability", return_value=nullcontext(self.capability)))
        self.observe = self.enterContext(patch.object(peer_observer, "_observe_stream", side_effect={
            sentinel.broker: BROKER, sentinel.peer: PEER,
        }.__getitem__))
        self.recheck = self.enterContext(patch.object(PinnedNetworkNamespace, "recheck"))
        self.on_linux = self.enterContext(patch.object(peer_observer, "_native_abi", return_value=True))
        self.ready = self.enterContext(patch("chameleon.unix_stream_diag.select.select", return_value=([self.diag], [], [])))
        self.script_pair()

    def script_pair(self, *, forward=None, reverse=None):
        self.diag.recvmsg.side_effect = [
            (diagnostic_reply(BROKER, PEER, 1) if forward is None else forward, [], 0, (0, 0)),
            (diagnostic_reply(PEER, BROKER, 2) if reverse is None else reverse, [], 0, (0, 0)),
        ]

    def inspect(self, *, authorized=True, budget=None, namespace=None):
        return inspect_unix_stream_pair(
            sentinel.broker, sentinel.peer, namespace=self.pinned if namespace is None else namespace,
            budget=self.budget if budget is None else budget, operator_authorized=authorized,
        )

    def test_confirms_both_directions_with_only_metadata_queries(self):
        facts = self.inspect()
        self.assertEqual((facts.namespace, facts.namespace_cookie, facts.broker, facts.peer),
                         (NAMESPACE, NAMESPACE_COOKIE, BROKER.identity, PEER.identity))
        self.observe.assert_has_calls([call(sentinel.broker), call(sentinel.peer)] * 2)
        self.assertEqual(self.observe.call_count, 4)
        self.hold.assert_called_once_with(self.pinned)
        self.open_diag.assert_called_once_with()
        self.diag.getsockopt.assert_called_once_with(socket.SOL_SOCKET, 71, 8)
        expected_requests = [
            pack("=IHHII", 40, 20, 1, sequence, PORT) + pack(
                "=BBHIIIII", 1, 0, 0, 2, key.inode, 4, key.cookie & 0xFFFFFFFF, key.cookie >> 32,
            )
            for sequence, key in ((1, BROKER.identity), (2, PEER.identity))
        ]
        self.assertEqual(self.diag.sendto.call_args_list, [call(request, 0x40, (0, 0)) for request in expected_requests])
        self.assertEqual(self.diag.recvmsg.call_args_list, [call(48, 0, 0x40)] * 2)
        self.assertGreaterEqual(self.recheck.call_count, 4)
        self.assertGreaterEqual(self.capability.recheck.call_count, 3)
        self.assertTrue(all(0 < check.args[3] <= 1 for check in self.ready.call_args_list))
        self.diag_context.__exit__.assert_called_once()

    def test_requires_exact_authorization_platform_and_typed_budget(self):
        for authorized in (False, 1, "yes"):
            with self.subTest(authorized=authorized), self.assertRaises(UnixStreamPeerError):
                self.inspect(authorized=authorized)
        for kw in ({"budget": object()}, {"namespace": object()}, {"budget": replace(self.budget, deadline=float("nan"))}):
            with self.subTest(kw=kw), self.assertRaises(UnixStreamPeerError):
                self.inspect(**kw)
        self.on_linux.return_value = False
        with self.assertRaises(UnixStreamPeerError):
            self.inspect()
        self.recheck.assert_not_called()
        self.observe.assert_not_called()
        self.open_diag.assert_not_called()

    def test_unrelated_or_crossed_inodes_do_not_prove_reciprocity(self):
        unrelated = replace(PEER, identity=UnixSocketIdentity(PEER.identity.inode + 1, PEER.identity.cookie + 1))
        for direction in ("forward", "reverse"):
            with self.subTest(direction=direction), self.assertRaisesRegex(UnixStreamPeerError, "reciprocal"):
                self.script_pair(**{direction: diagnostic_reply(
                    BROKER if direction == "forward" else PEER, unrelated, 1 if direction == "forward" else 2,
                )})
                self.inspect()

    def test_duplicate_handles_and_namespace_mismatch_stop_before_first_query(self):
        for second in (
            BROKER, replace(PEER, identity=replace(PEER.identity, inode=BROKER.identity.inode)),
            replace(PEER, identity=replace(PEER.identity, cookie=BROKER.identity.cookie)),
            replace(PEER, namespace_cookie=NAMESPACE_COOKIE + 1),
        ):
            self.observe.side_effect = [BROKER, second]
            with self.subTest(second=second), self.assertRaises(UnixStreamPeerError):
                self.inspect()
        self.hold.assert_not_called()
        self.open_diag.assert_not_called()
        self.observe.side_effect = [BROKER, PEER]
        self.diag.getsockopt.return_value = pack("=Q", NAMESPACE_COOKIE + 1)
        with self.assertRaisesRegex(UnixStreamPeerError, "diagnostic namespace"):
            self.inspect()
        self.diag.sendto.assert_not_called()
        self.diag_context.__exit__.assert_called_once()

    def test_refuses_unavailable_or_changed_already_loaded_capability(self):
        self.hold.side_effect = UnixDiagCapabilityError("unix_diag does not already exist")
        with self.assertRaises(UnixStreamPeerError):
            self.inspect()
        self.open_diag.assert_not_called()
        self.hold.side_effect = None
        self.capability.recheck.side_effect = [None, UnixDiagCapabilityError("unix_diag changed")]
        with self.assertRaises(UnixStreamPeerError):
            self.inspect()
        self.diag.sendto.assert_called_once()
        self.diag_context.__exit__.assert_called_once()

    def test_post_query_descriptor_and_thread_namespace_drift_refuse_verified_result(self):
        for moved in (
            replace(PEER, identity=replace(PEER.identity, cookie=PEER.identity.cookie + 1)),
            replace(PEER, device=PEER.device + 1), replace(PEER, namespace_cookie=NAMESPACE_COOKIE + 1),
        ):
            with self.subTest(moved=moved):
                self.observe.side_effect = [BROKER, PEER, BROKER, moved]
                self.script_pair()
                with self.assertRaisesRegex(UnixStreamPeerError, "endpoint changed"):
                    self.inspect()
        self.observe.side_effect = [BROKER, PEER, BROKER, PEER]
        self.script_pair()
        self.recheck.side_effect = [None, None, None, HostLinkIdentityError("namespace changed")]
        with self.assertRaises(UnixStreamPeerError):
            self.inspect()

    def test_truncation_refusal_and_shutdown_abort_without_second_exchange(self):
        for datagram in (
            (diagnostic_reply(BROKER, PEER, 1), [], 32, (0, 0)),
            (diagnostic_reply(BROKER, PEER, 1, shutdown=2), [], 0, (0, 0)),
            OSError(errno.ENOENT, "unavailable"),
        ):
            with self.subTest(datagram=datagram):
                self.diag.sendto.reset_mock()
                self.diag.recvmsg.side_effect = [datagram]
                with self.assertRaises(UnixStreamPeerError):
                    self.inspect()
                self.diag.sendto.assert_called_once()

    def test_cancellation_after_first_response_prevents_second_query(self):
        def receive_and_cancel(*_args):
            self.cancel.set()
            return diagnostic_reply(BROKER, PEER, 1), [], 0, (0, 0)

        self.diag.recvmsg.side_effect = receive_and_cancel
        with self.assertRaises(RunCancelled):
            self.inspect()
        self.diag.sendto.assert_called_once()
        self.diag.recvmsg.assert_called_once()
        self.diag_context.__exit__.assert_called_once()


class HeldUnixEndpointTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(socket, "AF_UNIX", 1, create=True))
        self.endpoint = Mock(spec=socket.socket, family=1)
        self.endpoint.fileno.return_value = 14
        self.endpoint.getpeername.return_value = ""
        self.fstat = self.enterContext(patch.object(peer_observer.os, "fstat", return_value=SimpleNamespace(
            st_dev=BROKER.device, st_ino=IDENTITY.inode, st_mode=stat.S_IFSOCK | 0o600,
        )))
        self.options = {
            39: socket.AF_UNIX, socket.SO_TYPE: socket.SOCK_STREAM, socket.SO_ACCEPTCONN: 0,
            57: pack("=Q", IDENTITY.cookie), 71: pack("=Q", NAMESPACE_COOKIE),
        }
        self.endpoint.getsockopt.side_effect = lambda _level, option, *_size: self.options[option]

    def test_held_endpoint_uses_fstat_and_socket_identity_without_payload_io(self):
        self.assertEqual(peer_observer._observe_stream(self.endpoint), BROKER)
        self.fstat.assert_called_once_with(14)
        for option in (57, 71):
            self.endpoint.getsockopt.assert_any_call(socket.SOL_SOCKET, option, 8)
        self.endpoint.recv.assert_not_called()
        self.endpoint.send.assert_not_called()
        self.endpoint.close.assert_not_called()

    def test_refuses_listener_inconsistent_kernel_domain_and_invalid_cookie(self):
        for option, bad_value in ((socket.SO_ACCEPTCONN, 1), (39, socket.AF_INET), (socket.SO_TYPE, socket.SOCK_DGRAM),
                                  (57, b"short"), (71, bytes(8))):
            original = self.options[option]
            self.options[option] = bad_value
            with self.subTest(option=option, bad_value=bad_value), self.assertRaises(UnixStreamPeerError):
                peer_observer._observe_stream(self.endpoint)
            self.options[option] = original
        self.fstat.return_value.st_mode = stat.S_IFREG
        with self.assertRaises(UnixStreamPeerError):
            peer_observer._observe_stream(self.endpoint)


@unittest.skipUnless(
    os.environ.get("CHAMELEON_NATIVE_UNIX_DIAG") == "1" and sys.platform == "linux"
    and platform.machine() == "x86_64",
    "Native Linux x86-64 UNIX_DIAG qualification requires explicit opt-in",
)
class NativeUnixStreamPeerTests(unittest.TestCase):
    def test_owned_pairs_confirm_reciprocal_and_refuse_unrelated_or_shutdown(self):
        with ExitStack() as stack:
            broker, peer = (stack.enter_context(endpoint) for endpoint in socket.socketpair(socket.AF_UNIX))
            _, unrelated = (stack.enter_context(endpoint) for endpoint in socket.socketpair(socket.AF_UNIX))
            namespace = stack.enter_context(pin_network_namespace())

            def inspect(candidate):
                return inspect_unix_stream_pair(broker, candidate, namespace=namespace,
                                                budget=Budget("native-fixture", monotonic() + 2), operator_authorized=True)

            facts = inspect(peer)
            self.assertEqual((facts.broker.inode, facts.peer.inode),
                             (os.fstat(broker.fileno()).st_ino, os.fstat(peer.fileno()).st_ino))
            self.assertEqual(facts.namespace, namespace.identity)
            self.assertNotEqual(facts.broker.cookie, facts.peer.cookie)

            with self.assertRaises(UnixStreamPeerError):
                inspect(unrelated)
            broker.shutdown(socket.SHUT_WR)
            with self.assertRaises(UnixStreamPeerError):
                inspect(peer)


if __name__ == "__main__":
    unittest.main()
