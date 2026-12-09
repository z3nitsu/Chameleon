# SPDX-License-Identifier: GPL-3.0-or-later
"""Exact AF_UNIX SOCK_DIAG fixtures using the Linux v7.0 UAPI."""

import errno
import unittest
from struct import pack
from time import monotonic
from unittest.mock import Mock, patch

from chameleon.unix_stream_diag import (
    UnixSocketIdentity, UnixStreamDiagError, build_unix_stream_peer_request, parse_unix_stream_peer_reply,
    query_unix_stream_peer,
)


INODE = 0xEA375810
PEER_INODE = 0xC6704B11
COOKIE = 0x153C84823558DAA6
SEQUENCE = 0xF0603A32
PORT = 0x81301236
IDENTITY = UnixSocketIdentity(INODE, COOKIE)


def netlink_message(body, *, kind=20, flags=0, sequence=SEQUENCE, port=PORT):
    return pack("=IHHII", len(body) + 16, kind, flags, sequence, port) + body


def peer_attribute(inode):
    return pack("=HHI", 8, 2, inode)


def shutdown_attribute(shutdown=0, padding=b"\x00\x00\x00"):
    return pack("=HHB", 5, 6, shutdown) + padding


def reply(*, inode=INODE, cookie=COOKIE, family=1, socket_type=1, state=1, pad=0, attrs=None, **header):
    body = pack("=BBBBIII", family, socket_type, state, pad, inode, cookie & 0xFFFFFFFF, cookie >> 32)
    if attrs is None:
        attrs = peer_attribute(PEER_INODE) + shutdown_attribute()
    return netlink_message(body + attrs, **header)


REQUEST = netlink_message(pack("=BBHIIIII", 1, 0, 0, 2, INODE, 4, 0x3558DAA6, 0x153C8482), flags=1)


class UnixStreamDiagCodecTests(unittest.TestCase):
    def test_request_is_one_exact_unicast_non_dump_query(self):
        self.assertEqual(len(REQUEST), 40)
        self.assertEqual(build_unix_stream_peer_request(IDENTITY, sequence=SEQUENCE, port_id=PORT), REQUEST)

    def test_codec_rejects_wildcard_identity_or_request_numbers(self):
        for inode, cookie in ((0, COOKIE), (True, COOKIE), (2**32, COOKIE), (INODE, 0),
                              (INODE, (1 << 64) - 1), (INODE, 1 << 64)):
            with self.subTest(inode=inode, cookie=cookie), self.assertRaises(UnixStreamDiagError):
                invalid = UnixSocketIdentity(inode, cookie)
                build_unix_stream_peer_request(invalid, sequence=SEQUENCE, port_id=PORT)
        for sequence, port in ((0, PORT), (True, PORT), (2**32, PORT), (SEQUENCE, 0), (SEQUENCE, 2**32)):
            with self.subTest(sequence=sequence, port=port), self.assertRaises(UnixStreamDiagError):
                build_unix_stream_peer_request(IDENTITY, sequence=sequence, port_id=port)

    def test_accepts_one_established_peer_independent_of_attribute_order(self):
        for packet in (reply(), reply(attrs=shutdown_attribute() + peer_attribute(PEER_INODE))):
            with self.subTest(packet=packet):
                self.assertEqual(len(packet), 48)
                self.assertEqual(parse_unix_stream_peer_reply(packet, IDENTITY, sequence=SEQUENCE, port_id=PORT), PEER_INODE)

    def test_rejects_foreign_stale_or_malformed_reply_headers(self):
        packet = reply()
        wrong_length = pack("=I", 47) + packet[4:]
        refused = netlink_message(pack("=i", -errno.ENOENT) + REQUEST[:16], kind=2, flags=0x100)
        for case, bad in (
            ("wrong netlink extent", wrong_length), ("trailing frame", packet * 2), ("truncated", packet[:-1]),
            ("wrong message type", reply(kind=3)), ("multipart", reply(flags=2)), ("interrupted", reply(flags=0x10)),
            ("wrong sequence", reply(sequence=SEQUENCE + 1)), ("wrong reply port", reply(port=0)),
            ("wrong family", reply(family=2)), ("not a stream", reply(socket_type=2)), ("not connected", reply(state=10)),
            ("nonzero header padding", reply(pad=1)), ("wrong inode", reply(inode=INODE + 1)),
            ("wrong socket cookie", reply(cookie=COOKIE ^ (1 << 32))), ("kernel refused", refused),
        ):
            with self.subTest(case=case), self.assertRaises(UnixStreamDiagError):
                parse_unix_stream_peer_reply(bad, IDENTITY, sequence=SEQUENCE, port_id=PORT)

    def test_rejects_missing_duplicate_unknown_and_unusable_attributes(self):
        peer, shutdown = peer_attribute(PEER_INODE), shutdown_attribute()
        for case, attrs in (
            ("missing shutdown", peer), ("missing peer", shutdown), ("duplicate peer", peer + peer),
            ("duplicate shutdown", shutdown + shutdown), ("unknown attribute", peer + pack("=HHI", 8, 9, 0)),
            ("flagged attribute", pack("=HHI", 8, 0x8002, PEER_INODE) + shutdown),
            ("bad peer extent", pack("=HHI", 7, 2, PEER_INODE) + shutdown),
            ("bad shutdown extent", peer + pack("=HHI", 8, 6, 0)),
            ("half closed", peer + shutdown_attribute(1)), ("closed", peer + shutdown_attribute(3)),
            ("nonzero attribute padding", peer + shutdown_attribute(padding=b"\x00\x00\x01")),
            ("no peer inode", peer_attribute(0) + shutdown), ("self peer", peer_attribute(INODE) + shutdown),
        ):
            with self.subTest(case=case), self.assertRaises(UnixStreamDiagError):
                parse_unix_stream_peer_reply(reply(attrs=attrs), IDENTITY, sequence=SEQUENCE, port_id=PORT)


class UnixStreamDiagTransportTests(unittest.TestCase):
    def setUp(self):
        self.channel = Mock(family=16, type=3, proto=4)
        self.channel.getsockname.return_value = (PORT, 0)
        self.channel.gettimeout.return_value = None
        self.channel.sendto.return_value = len(REQUEST)
        self.channel.recvmsg.return_value = (reply(), [], 0, (0, 0))
        self.select = self.enterContext(patch("chameleon.unix_stream_diag.select.select"))
        self.select.return_value = ([self.channel], [], [])

    def query(self, *, deadline=None):
        return query_unix_stream_peer(self.channel, IDENTITY, sequence=SEQUENCE,
                                      deadline=monotonic() + 2 if deadline is None else deadline)

    def test_channel_uses_one_bounded_kernel_exchange_and_does_not_change_timeout(self):
        self.assertEqual(self.query(), PEER_INODE)
        self.channel.sendto.assert_called_once_with(REQUEST, 0x40, (0, 0))
        self.select.assert_called_once()
        readers, _, _, remaining = self.select.call_args.args
        self.assertEqual(list(readers), [self.channel])
        self.assertGreater(remaining, 0)
        self.assertLessEqual(remaining, 2)
        self.channel.recvmsg.assert_called_once_with(48, 0, 0x40)
        self.channel.settimeout.assert_not_called()

    def test_rejects_transport_configuration_before_sending(self):
        for field, value in (("family", 1), ("type", 1), ("proto", 0)):
            previous = getattr(self.channel, field)
            setattr(self.channel, field, value)
            with self.subTest(field=field), self.assertRaises(UnixStreamDiagError):
                self.query()
            setattr(self.channel, field, previous)
        self.channel.getsockname.return_value = (PORT, 1)
        with self.assertRaises(UnixStreamDiagError):
            self.query()
        self.channel.getsockname.return_value = (PORT, 0)
        self.channel.gettimeout.return_value = 0.25
        with self.assertRaises(UnixStreamDiagError):
            self.query()
        self.channel.sendto.assert_not_called()

    def test_rejects_untrusted_or_truncated_datagram_without_trying_another(self):
        for ancillary, flags, sender in (([], 32, (0, 0)), ([], 8, (0, 0)), ([], 0, (PORT, 0)),
                                         ([], 0, (0, 1)), ([(1, 2, b"ignored")], 0, (0, 0))):
            with self.subTest(ancillary=ancillary, flags=flags, sender=sender):
                self.channel.recvmsg.reset_mock()
                self.channel.recvmsg.return_value = (reply(), ancillary, flags, sender)
                with self.assertRaises(UnixStreamDiagError):
                    self.query()
                self.channel.recvmsg.assert_called_once()

    def test_expiration_short_send_and_missing_kernel_reply_fail_closed(self):
        with self.assertRaises(UnixStreamDiagError):
            self.query(deadline=monotonic() - 1)
        self.channel.sendto.assert_not_called()
        self.channel.sendto.return_value = len(REQUEST) - 1
        with self.assertRaises(UnixStreamDiagError):
            self.query()
        self.select.assert_not_called()
        self.channel.sendto.return_value = len(REQUEST)
        self.select.return_value = ([], [], [])
        with self.assertRaises(UnixStreamDiagError):
            self.query()
        self.channel.recvmsg.assert_not_called()

    def test_a_valid_reply_after_the_bounded_deadline_has_no_authority(self):
        with patch("chameleon.unix_stream_diag.monotonic", return_value=1.0) as clock:
            def receive_after_deadline(*_args):
                clock.return_value = 2.1
                return reply(), [], 0, (0, 0)

            self.channel.recvmsg.side_effect = receive_after_deadline
            with self.assertRaisesRegex(UnixStreamDiagError, "timed out"):
                self.query(deadline=30.0)
        self.channel.recvmsg.assert_called_once()


if __name__ == "__main__":
    unittest.main()
