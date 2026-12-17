# SPDX-License-Identifier: GPL-3.0-or-later

import ctypes
import unittest
from dataclasses import replace
from errno import EACCES, EINVAL, ENODEV, ENOSYS, EOPNOTSUPP, EPERM
from struct import pack, unpack_from
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from chameleon.link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from chameleon.route_netlink import LinkIdentity, RouteNetlinkError
from chameleon.simulator_link import LinkBridge, LinkEndpoint, SimulatorLinkPolicy
from chameleon.tcx_observation import TCXObservationError, read_tcx_observation


NAMESPACE = NetworkNamespaceIdentity(boot_id="33333333-3333-4333-8333-333333333333", device=4, inode=208)
POLICY = LinkTopologyPolicy(
    link=SimulatorLinkPolicy(
        LinkEndpoint("11111111-1111-4111-8111-111111111111", "fixture_tap0", "02:00:00:00:00:01", 2),
        LinkEndpoint("22222222-2222-4222-8222-222222222222", "fixture_tap1", "02:00:00:00:00:02", 2),
        LinkBridge("fixture_br", 20),
    ),
    namespace=NAMESPACE, analysis_ifindex=21, simulator_ifindex=22,
)
LINKS = (
    LinkIdentity(20, "fixture_br", True, None, "bridge", None, None, False),
    LinkIdentity(21, "fixture_tap0", True, 20, "tun", "tap", True, False),
    LinkIdentity(22, "fixture_tap1", True, 20, "tun", "tap", True, False),
)
LINK_CALLS = [call(link.ifindex, expected_name=link.name, paired=True) for link in LINKS]


class TCXObservationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.namespace = PinnedNetworkNamespace(-1, -1, NAMESPACE)
        self.syscall = Mock(side_effect=self._empty_slot)
        self.libc = Mock(return_value=SimpleNamespace(syscall=self.syscall))
        self.identity = Mock(side_effect=[*LINKS, *LINKS])
        self.recheck = Mock()
        self.requests: list[tuple[int, int]] = []
        for patcher in (
            patch("chameleon.tcx_observation._require_query_abi"),
            patch("chameleon.tcx_observation.ctypes.CDLL", self.libc),
            patch("chameleon.tcx_observation.inspect_link", self.identity),
            patch.object(PinnedNetworkNamespace, "recheck", self.recheck),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def _check_query(self, number, command, query, size) -> tuple[int, int]:
        # Define the expected wire layout independently of the production ctypes structure.
        self.assertEqual((number, command.value, size.value), (321, 16, 64))
        self.assertEqual(ctypes.cast(query, ctypes.c_void_p).value % 8, 0)
        data = ctypes.string_at(query, 64)
        target, attach_type = unpack_from("<II", data)
        self.assertEqual(data, pack("<II56x", target, attach_type))
        self.requests.append((target, attach_type))
        return target, attach_type

    @staticmethod
    def _reply_slot(query, *, count: int, revision: int) -> None:
        address = ctypes.cast(query, ctypes.c_void_p).value
        ctypes.memmove(address + 24, pack("<I", count), 4)
        ctypes.memmove(address + 56, pack("<Q", revision), 8)

    def _empty_slot(self, number, command, query, size) -> int:
        self._check_query(number, command, query, size)
        self._reply_slot(query, count=0, revision=1)
        return 0

    def _read(self, *, policy=POLICY, namespace=None, authorized=True):
        return read_tcx_observation(
            policy, namespace=self.namespace if namespace is None else namespace, operator_authorized=authorized,
        )

    def test_six_fixed_count_only_queries_and_exact_link_bracket(self) -> None:
        observation = self._read()
        self.assertEqual(self.requests, [(20, 46), (20, 47), (21, 46), (21, 47), (22, 46), (22, 47)])
        self.assertEqual(self.identity.call_args_list, LINK_CALLS * 2)
        self.assertEqual(self.recheck.call_count, 9)
        self.libc.assert_called_once_with(None, use_errno=True)
        self.assertEqual(self.syscall.argtypes, (ctypes.c_long,))
        self.assertEqual(self.syscall.restype, ctypes.c_long)
        self.assertEqual(observation.namespace, NAMESPACE)
        self.assertEqual(observation.link_policy_sha256, POLICY.link.sha256)
        self.assertEqual(
            [(slot.ifindex, slot.interface_name, slot.direction, slot.program_count, slot.revision)
             for slot in observation.slots],
            [(index, name, direction, 0, 1)
             for index, name in ((20, "fixture_br"), (21, "fixture_tap0"), (22, "fixture_tap1"))
             for direction in ("ingress", "egress")],
        )

    def test_nonzero_count_is_preserved_with_its_observed_revision(self) -> None:
        def attached(number, command, query, size):
            target, direction = self._check_query(number, command, query, size)
            programs = 63 if (target, direction) == (21, 47) else 0
            self._reply_slot(query, count=programs, revision=(2**64 - 1 if programs else 1))
            return 0

        self.syscall.side_effect = attached
        slots = self._read().slots
        self.assertEqual([slot.program_count for slot in slots], [0, 0, 0, 63, 0, 0])
        self.assertEqual(slots[3].revision, 2**64 - 1)

    def test_operator_acknowledgement_and_matching_pin_precede_native_reads(self) -> None:
        for value in (False, None, "yes", 1):
            with self.subTest(value=value), self.assertRaisesRegex(TCXObservationError, "authorization"):
                self._read(authorized=value)
        with self.assertRaisesRegex(TCXObservationError, "topology policy"):
            self._read(policy=object())
        with self.assertRaisesRegex(TCXObservationError, "pinned"):
            self._read(namespace=object())
        with self.assertRaisesRegex(TCXObservationError, "differs"):
            self._read(policy=replace(POLICY, namespace=replace(NAMESPACE, inode=900)))
        self.recheck.assert_not_called()
        self.identity.assert_not_called()
        self.libc.assert_not_called()

    def test_initial_namespace_and_link_failures_precede_syscalls(self) -> None:
        self.recheck.side_effect = HostLinkIdentityError("Namespace pin is closed")
        with self.assertRaisesRegex(TCXObservationError, "closed"):
            self._read()
        self.identity.assert_not_called()
        self.recheck.side_effect = None
        self.identity.side_effect = RouteNetlinkError("Kernel did not recognize enrolled link")
        with self.assertRaisesRegex(TCXObservationError, "enrolled link"):
            self._read()
        self.identity.side_effect = [LINKS[0], replace(LINKS[1], tun_mode="tun"), LINKS[2]]
        with self.assertRaisesRegex(TCXObservationError, "bridge and TAP"):
            self._read()
        self.libc.assert_not_called()

    def test_consistently_miswired_links_cannot_authorize_tcx_queries(self) -> None:
        for position, changes in (
            (0, {"master_ifindex": 23}), (1, {"master_ifindex": None}), (2, {"master_ifindex": 23}),
            (0, {"admin_up": False}), (1, {"admin_up": False}), (2, {"admin_up": False}),
        ):
            links = list(LINKS)
            links[position] = replace(links[position], **changes)
            self.identity.side_effect = [*links, *links]
            with self.subTest(position=position, changes=changes), self.assertRaises(TCXObservationError):
                self._read()
        self.syscall.assert_not_called()

    def test_each_system_denial_fails_closed_without_retry(self) -> None:
        for code, explanation in (
            (EPERM, "initial user namespace"), (EACCES, "CAP_NET_ADMIN"), (ENODEV, "ENODEV"),
            (EINVAL, "EINVAL"), (ENOSYS, "ENOSYS"), (EOPNOTSUPP, "EOPNOTSUPP"),
        ):
            def deny(number, command, query, size):
                self._check_query(number, command, query, size)
                ctypes.set_errno(code)
                return -1

            self.identity.reset_mock()
            self.identity.side_effect = LINKS
            self.syscall.reset_mock(side_effect=True)
            self.syscall.side_effect = deny
            with self.subTest(errno=code), self.assertRaisesRegex(TCXObservationError, explanation):
                self._read()
            self.syscall.assert_called_once()
            self.assertEqual(self.identity.call_args_list, LINK_CALLS)

    def test_missing_writeback_and_malformed_outputs_do_not_mean_empty(self) -> None:
        for label, offset, payload in (
            ("revision omitted", 56, pack("<Q", 0)),
            ("excess count", 24, pack("<I", 64)),
            ("target changed", 0, pack("<I", 19)),
            ("direction changed", 4, pack("<I", 47)),
            ("output flags", 12, pack("<I", 1)),
            ("array pointer changed", 16, pack("<Q", 1)),
            ("reserved field changed", 28, pack("<I", 1)),
        ):
            def damaged(number, command, query, size):
                self._empty_slot(number, command, query, size)
                address = ctypes.cast(query, ctypes.c_void_p).value
                ctypes.memmove(address + offset, payload, len(payload))
                return 0

            self.identity.side_effect = LINKS
            self.syscall.side_effect = damaged
            with self.subTest(label=label), self.assertRaisesRegex(TCXObservationError, "inconsistent"):
                self._read()

    def test_link_and_namespace_drift_each_discard_the_full_batch(self) -> None:
        self.identity.side_effect = [*LINKS, LINKS[0], LINKS[1], replace(LINKS[2], master_ifindex=None)]
        with self.assertRaisesRegex(TCXObservationError, "identity changed"):
            self._read()
        self.assertEqual(self.syscall.call_count, 6)
        self.identity.side_effect = [*LINKS, *LINKS]
        self.recheck.side_effect = [None] * 8 + [HostLinkIdentityError("Namespace changed")]
        with self.assertRaisesRegex(TCXObservationError, "Namespace changed"):
            self._read()
        self.assertEqual(self.syscall.call_count, 12)

    def test_unexpected_success_status_is_unavailable(self) -> None:
        self.syscall.side_effect = None
        self.syscall.return_value = 1
        with self.assertRaisesRegex(TCXObservationError, "unexpected status"):
            self._read()
        self.syscall.assert_called_once()

    def test_absent_libc_syscall_symbol_is_unavailable(self) -> None:
        self.libc.return_value = object()
        with self.assertRaisesRegex(TCXObservationError, "interface is unavailable"):
            self._read()
        self.syscall.assert_not_called()


class TCXPlatformTests(unittest.TestCase):
    def test_unsupported_native_abi_stops_before_namespace_or_libc(self) -> None:
        namespace = PinnedNetworkNamespace(-1, -1, NAMESPACE)
        for os_name, arch, endian in (("win32", "x86_64", "little"), ("linux", "aarch64", "little"),
                                       ("linux", "x86_64", "big")):
            with (
                self.subTest(os_name=os_name, arch=arch, endian=endian),
                patch("chameleon.tcx_observation.sys", SimpleNamespace(platform=os_name, byteorder=endian)),
                patch("chameleon.tcx_observation.platform.machine", return_value=arch),
                patch("chameleon.tcx_observation.ctypes.CDLL") as libc,
                patch.object(PinnedNetworkNamespace, "recheck") as recheck,
            ):
                with self.assertRaisesRegex(TCXObservationError, "Linux x86-64"):
                    read_tcx_observation(POLICY, namespace=namespace, operator_authorized=True)
                recheck.assert_not_called()
                libc.assert_not_called()
