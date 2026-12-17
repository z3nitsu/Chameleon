# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace
from struct import Struct, pack
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, patch

from chameleon import link_qdisc_reader as reader
from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from test_link_bridge_state import TAP_FIELDS, XDP_ATTACHED, XDP_DETACHED
from test_link_hook_inventory import LINK, NAMESPACE, POLICY
from test_route_netlink import HEADER, IFINFO, MSG_CTRUNC, MSG_TRUNC, MULTI, PORT, attribute, done, message, packet


TCMSG = Struct("=BBHiIII")
STATS = attribute(7, attribute(1, bytes(16)) + attribute(6, b"") + attribute(3, bytes(20)))
LEGACY_STATS = attribute(3, bytes(40))


def link_packet(
    index: int, *, count: int | None = 1, link_flags: int = 1, fields: bytes = TAP_FIELDS, xdp: bytes = XDP_DETACHED,
) -> bytes:
    if index == 20:
        name = "fixture_br"
        attributes = attribute(18, attribute(1, b"bridge\0"))
    else:
        name = "fixture_tap0" if index == 21 else "fixture_tap1"
        tun = attribute(1, b"tun\0") + attribute(2, fields)
        attributes = attribute(18, tun) + attribute(10, pack("=I", 20))
    if count is not None:
        attributes += attribute(31, pack("=I", count))
    return packet(attribute(3, name.encode("ascii") + b"\0") + attributes + xdp, index=index, link_flags=link_flags)


def qdisc_packet(
    index: int, *, name: bytes = b"noqueue\0", parent: int = 0xFFFFFFFF, handle: int = 0, family: int = 0,
    pad: int = 0, flags: int = MULTI, offload: bytes | None = b"\0", extra: bytes = b"", stats: bytes = STATS,
) -> bytes:
    attrs = attribute(1, name)
    if offload is not None:
        attrs += attribute(12, offload)
    attrs += stats + attribute(9, b"") + LEGACY_STATS + extra
    return message(TCMSG.pack(family, pad, 0, index, handle, parent, 2) + attrs, message_type=36, flags=flags)


def kernel(datagram: bytes) -> tuple[bytes, tuple, int, tuple[int, int]]:
    return datagram, (), 0, (0, 0)


class LinkQdiscReaderTests(unittest.TestCase):
    def setUp(self):
        self.client = MagicMock()
        self.client.__enter__.return_value = self.client
        self.client.getsockname.return_value = (PORT, 0)
        self.client.sendto.side_effect = lambda request, destination: len(request)
        self.socket_factory = Mock(return_value=self.client)
        fake_socket = SimpleNamespace(
            AF_NETLINK=16, SOCK_RAW=3, NETLINK_ROUTE=0, MSG_TRUNC=MSG_TRUNC,
            MSG_CTRUNC=MSG_CTRUNC, socket=self.socket_factory,
        )
        self.namespace = PinnedNetworkNamespace(-1, -1, NAMESPACE)
        self.recheck = Mock()
        for patcher in (
            patch("chameleon.route_netlink.sys", SimpleNamespace(platform="linux")),
            patch("chameleon.route_netlink.socket", fake_socket),
            patch.object(PinnedNetworkNamespace, "recheck", self.recheck),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.links = tuple(kernel(link_packet(index)) for index in (20, 21, 22))
        self.roots = (qdisc_packet(20), qdisc_packet(21, handle=0x10000), qdisc_packet(22, handle=0x20000))

    def inspect(self, **kwargs):
        return reader.inspect_link_qdiscs(
            POLICY, **({"namespace": self.namespace, "operator_authorized": True} | kwargs),
        )

    def replies(self, dump, *, before=None, after=None):
        self.client.recvmsg.side_effect = [
            *(self.links if before is None else before), *dump, *(self.links if after is None else after),
        ]

    def test_reads_complete_qdisc_dump_between_exact_enrolled_link_queries(self):
        foreign = qdisc_packet(1, name=b"fq_codel\0", extra=attribute(2 | 0x8000, attribute(1, bytes(4))))
        self.replies((kernel(foreign + self.roots[1]), kernel(self.roots[0] + self.roots[2] + done())))
        facts = self.inspect()
        self.assertEqual(
            facts.enrolled_devices, ((LINK.bridge.name, 20), (LINK.analysis.tap_name, 21), (LINK.simulator.tap_name, 22)),
        )
        self.assertEqual(facts.root_handles, (0, 0x10000, 0x20000))
        self.assertFalse(facts.live_containment_verified)
        self.assertEqual(self.recheck.call_count, 4)
        requests = self.client.sendto.call_args_list
        self.assertEqual(self.socket_factory.call_count, 7)
        qdisc_request = HEADER.pack(40, 38, 0x301, 1, PORT) + bytes(20) + attribute(10, b"")
        self.assertEqual(requests[3], call(qdisc_request, (0, 0)))
        self.assertEqual(requests[:3], requests[4:])
        self.assertEqual(
            [IFINFO.unpack(request.args[0][HEADER.size:])[3] for request in requests[:3]], [20, 21, 22],
        )
        self.client.setsockopt.assert_called_once_with(270, 12, 1)

    def test_stage_deadline_caps_all_seven_queries(self):
        self.replies((kernel(b"".join(self.roots) + done()),))
        with (
            patch("chameleon.host_link_identity.monotonic", return_value=11.5),
            patch("chameleon.route_netlink.monotonic", return_value=11.5),
        ):
            self.inspect(deadline=11.75)
        self.assertEqual(self.client.settimeout.call_args_list, [call(0.25)] * 14)

    def test_unusable_stage_deadline_prevents_socket_creation(self):
        with patch("chameleon.host_link_identity.monotonic", return_value=11.5):
            for value in (11.5, 11, True, float("nan"), float("inf")):
                with self.subTest(deadline=value), self.assertRaises(reader.LinkQdiscReaderError):
                    self.inspect(deadline=value)
        self.socket_factory.assert_not_called()

    def test_requires_explicit_authorization_and_the_exact_pinned_namespace_before_io(self):
        for value in (False, 1, None):
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(reader.LinkQdiscReaderError, "operator authorization"),
            ):
                self.inspect(operator_authorized=value)
        foreign = PinnedNetworkNamespace(-1, -1, replace(NAMESPACE, inode=NAMESPACE.inode + 1))
        with self.assertRaisesRegex(reader.LinkQdiscReaderError, "differs"):
            self.inspect(namespace=foreign)
        self.socket_factory.assert_not_called()
        self.recheck.assert_not_called()

    def test_refuses_missing_queue_facts_before_the_namespace_dump(self):
        for count in (None, 2):
            with self.subTest(count=count), self.assertRaisesRegex(reader.LinkQdiscReaderError, "TX queue"):
                self.client.sendto.reset_mock()
                self.replies((), before=(kernel(link_packet(20, count=count)),))
                self.inspect()
            self.assertEqual(self.client.sendto.call_count, 1)

    def test_conflicting_direct_link_reads_reject_the_whole_qdisc_observation(self):
        complete_dump = (kernel(b"".join(self.roots) + done()),)
        for side in ("before", "after"):
            for index in (21, 22):
                for change in (
                    {"fields": TAP_FIELDS.replace(attribute(1, bytes(4)), attribute(1, pack("=I", 1000)))},
                    {"fields": TAP_FIELDS.replace(attribute(5, b"\1"), attribute(5, b"\0"))},
                    {"fields": TAP_FIELDS + attribute(2, bytes(4))},
                    {"xdp": b""}, {"xdp": XDP_ATTACHED},
                ):
                    links = list(self.links)
                    links[index - 20] = kernel(link_packet(index, **change))
                    self.replies(complete_dump, **{side: links})
                    with self.subTest(index=index, side=side, change=change), self.assertRaises(reader.LinkQdiscReaderError):
                        self.inspect()

    def test_refuses_link_or_namespace_drift(self):
        after = (*self.links[:2], kernel(link_packet(22, link_flags=0)))
        complete_dump = (kernel(b"".join(self.roots) + done()),)
        self.replies(complete_dump, after=after)
        with self.assertRaisesRegex(reader.LinkQdiscReaderError, "changed"):
            self.inspect()
        self.replies(complete_dump)
        self.recheck.side_effect = [None, None, HostLinkIdentityError("The network namespace changed")]
        with self.assertRaisesRegex(reader.LinkQdiscReaderError, "namespace changed"):
            self.inspect()

    def test_refuses_spoofed_truncated_interrupted_or_filtered_qdisc_responses(self):
        controls = b"".join(self.roots)
        for last in (
            (done(), (), 0, (42, 0)), (done(), (), MSG_TRUNC, (0, 0)), (done(), (), MSG_CTRUNC, (0, 0)),
            kernel(done(flags=MULTI | 0x10)), kernel(done(flags=MULTI | 0x20)),
            kernel(done(status=-1)), kernel(done(port=PORT + 1)), kernel(done() + self.roots[0]),
            kernel(qdisc_packet(1, flags=MULTI | 0x20) + done()), TimeoutError(),
        ):
            with self.subTest(last=last), self.assertRaises(reader.LinkQdiscReaderError):
                self.replies((kernel(controls), last))
                self.inspect()

    def test_refuses_missing_roots_extra_ingress_and_offload(self):
        for rows in (
            self.roots[:2], (*self.roots, qdisc_packet(21, name=b"clsact\0", parent=0xFFFFFFF1, handle=0xFFFF0000)),
            (*self.roots[:2], qdisc_packet(22, offload=b"\x01")),
            (*self.roots[:2], qdisc_packet(22, extra=attribute(13, pack("=I", 9)))),
        ):
            with self.subTest(rows=rows), self.assertRaises(reader.LinkQdiscReaderError):
                self.replies((kernel(b"".join(rows) + done()),))
                self.inspect()

    def test_refuses_malformed_rows_even_when_their_index_is_outside_the_enrolled_scope(self):
        for bad in (
            qdisc_packet(1, pad=1), qdisc_packet(1, family=7), qdisc_packet(-1), qdisc_packet(1, offload=None),
            qdisc_packet(1, offload=b"\x02"), qdisc_packet(1, extra=attribute(12, b"\0")),
            qdisc_packet(1, extra=attribute(9, b"nonempty")), qdisc_packet(1, extra=attribute(27, b"")),
            qdisc_packet(1, stats=attribute(7, b"\x02")), qdisc_packet(1, stats=attribute(7, attribute(17, bytes(16)))),
            qdisc_packet(1, stats=attribute(7, attribute(1, b"") + attribute(3, bytes(20)))),
            qdisc_packet(1, name=b"noqueue"), qdisc_packet(1, extra=attribute(13, b"\0")),
        ):
            with self.subTest(bad=bad), self.assertRaises(reader.LinkQdiscReaderError):
                self.replies((kernel(b"".join(self.roots) + bad + done()),))
                self.inspect()


if __name__ == "__main__":
    unittest.main()
