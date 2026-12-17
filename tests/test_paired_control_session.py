# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the paired host control lifecycle with scripted kernel observations."""

from contextlib import ExitStack, nullcontext, redirect_stderr, redirect_stdout
from copy import deepcopy
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
import stat
from struct import pack
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from chameleon import host_clock, paired_control_session as session, route_netlink
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.paired_paused_links import _read_link
from chameleon.route_netlink import LinkCounters, LinkIdentity, RouteNetlinkError
from test_link_bridge_state import ONE_TX_QUEUE, TAP_FIELDS, XDP_DETACHED, info_link
from test_route_netlink import HEADER, attribute, loopback
from test_paired_link_controls import control_report


class PairedControlSessionTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.report, self.policy, self.view, _ = control_report(version=3)
        self.rows = self.report["controls"]
        self.usages = []
        self.closed = []
        self.attached = []
        self.phases = {
            name: _read_link(self.report[name], self.policy, self.view, self.report["run_id"], attached=name.startswith("attached"))
            for name in ("idle_before", "attached_before", "attached_after", "idle_after")
        }
        self.pin = Mock()
        self.mock("uuid4", return_value=UUID(hex=self.report["run_id"]))
        self.mock("_native_abi", return_value=True)
        self.load = self.mock("load_paired_link", return_value=(self.policy, self.view))
        self.mock("pin_network_namespace", return_value=nullcontext(self.pin))
        self.observe = self.mock("inspect_connected_link_before_capture", side_effect=self.observation)
        self.attach = self.mock("_attach", side_effect=self.open_fd)
        self.inspect = self.mock("_inspect_fds", return_value=(10, 12))
        self.quiet = self.mock("_quiet")
        self.samples = []
        for row in self.rows:
            self.samples.extend((self.report["host_macs"], row[key], row["bridge_" + key]) for key in ("before", "after"))
        self.samples.insert(0, deepcopy(self.samples[0]))
        self.samples.append(deepcopy(self.samples[-1]))
        self.sample = self.mock("_sample", side_effect=self.samples)
        self.transfer = self.mock("_transfer", side_effect=self.exchange)
        self.clock = host_clock.HostClock.decode(self.report["clock_before"]["clock"])
        self.identify = self.stack.enter_context(patch.object(host_clock.HostClock, "current", return_value=self.clock))
        self.ticks = self.stack.enter_context(patch.object(host_clock, "monotonic_ns", side_effect=[
            self.report[key]["observed_at_ns"] for key in ("clock_before", "clock_after")
        ]))

    def mock(self, name, **kwargs):
        return self.stack.enter_context(patch.object(session, name, **kwargs))

    def observation(self, policy, view, budget, *, taps_attached, operator_authorized):
        self.assertEqual((policy, view), (self.policy, self.view))
        self.assertTrue(operator_authorized)
        self.assertEqual(len(self.attached) - len(self.closed), 2 if taps_attached else 0)
        if taps_attached:
            key = "attached_after" if self.transfer.called else "attached_before"
        else:
            key = "idle_after" if self.attached else "idle_before"
        self.usages.append(key)
        return self.phases[key]

    def open_fd(self, stack, name):
        self.attached.append(name)
        fd = 29 + len(self.attached)
        stack.callback(self.closed.append, fd)
        return fd

    def exchange(self, taps, sizes, sender, control, budget):
        row = self.rows[self.transfer.call_count - 1]
        self.assertEqual(taps, (30, 31))
        self.assertEqual(sizes, (10, 12))
        self.assertEqual(session.ROLES[sender], row["direction"])
        self.assertEqual(control.frame.hex(), row["sent"])
        self.assertEqual(budget.run_id, self.report["run_id"])
        return row["before_ns"], row["sent_ns"], row["after_ns"], row["received"]

    def invoke(self, *, flags=("--operator-authorized", "--exclusive-idle-link"), success=False):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["paired", "qualify-link-controls", "--enrollment", "private.json", *flags])
        self.assertEqual(code, 0 if success else 1, stderr.getvalue())
        if success:
            self.assertEqual(stderr.getvalue(), "")
            return json.loads(stdout.getvalue())
        self.assertEqual(stdout.getvalue(), "")
        error = json.loads(stderr.getvalue())
        self.assertIs(error["ok"], False)
        return error["error"]

    def test_authorization_and_exclusive_idle_attestation_precede_file_access(self):
        for flags in ((), ("--operator-authorized",), ("--exclusive-idle-link",)):
            with self.subTest(flags=flags):
                self.invoke(flags=flags)
        for args in ((True, 1), (1, True)):
            with self.assertRaises(ConfigurationError):
                session.qualify_host_link(Path("private.json"), operator_authorized=args[0], exclusive_idle_link=args[1])
        self.load.assert_not_called()
        self.identify.assert_not_called()
        self.attach.assert_not_called()

    def test_full_series_rechecked_and_released_before_publication(self):
        observations = []

        def identify():
            observations.append((self.usages.copy(), self.sample.call_count, self.closed.copy()))
            return self.clock

        self.identify.side_effect = identify
        self.assertEqual(self.invoke(success=True), self.report)
        self.assertEqual(self.usages, list(self.phases))
        self.assertEqual(self.attached, [self.policy.link.analysis.tap_name, self.policy.link.simulator.tap_name])
        self.assertEqual(self.closed, [31, 30])
        self.assertEqual(self.transfer.call_count, 16)
        self.assertEqual(observations, [([], 0, []), (list(self.phases), len(self.samples), [31, 30])])

    def test_first_clock_requires_enrolled_boot_before_observation_or_attachment(self):
        self.identify.return_value = replace(self.clock, boot_id="bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee")
        self.assertIn("enrolled boot", self.invoke())
        self.observe.assert_not_called()
        self.attach.assert_not_called()
        self.transfer.assert_not_called()

    def test_reversed_initial_clock_blocks_before_attachment(self):
        self.ticks.side_effect = [self.report["clock_before"]["observed_at_ns"] + 2]
        self.assertIn("predates", self.invoke())
        self.assertEqual(self.usages, ["idle_before"])
        self.attach.assert_not_called()

    def test_final_clock_read_error_does_not_skip_idle_cleanup(self):
        self.identify.side_effect = [self.clock, OSError()]
        self.assertIn("host clock", self.invoke())
        self.assertEqual(self.closed, [31, 30])
        self.assertEqual(self.usages, list(self.phases))
        self.assertEqual(self.sample.call_count, len(self.samples))

    def test_different_time_namespace_after_cleanup_refuses_publication(self):
        self.identify.side_effect = [self.clock, replace(self.clock, time_namespace_inode=52)]
        self.assertIn("different host clocks", self.invoke())
        self.assertEqual(self.closed, [31, 30])
        self.assertEqual(self.usages[-1], "idle_after")
        self.assertEqual(self.transfer.call_count, 16)

    def test_time_namespace_collision_stops_before_any_attachment(self):
        net = self.policy.namespace
        self.identify.return_value = replace(self.clock, time_namespace_device=net.device, time_namespace_inode=net.inode)
        self.assertIn("distinct time and network", self.invoke())
        self.observe.assert_not_called()
        self.attach.assert_not_called()
        self.transfer.assert_not_called()

    def test_idle_inspection_failure_prevents_all_attachments(self):
        self.observe.side_effect = OSError()
        self.invoke()
        self.attach.assert_not_called()
        self.transfer.assert_not_called()

    def test_host_address_collision_blocks_before_attachment(self):
        self.samples[0][0]["bridge"] = self.policy.link.analysis.mac_address
        self.invoke()
        self.attach.assert_not_called()

    def test_second_attach_failure_releases_first_and_rechecks_idle(self):
        def attach(stack, name):
            if self.attached:
                raise OSError()
            return self.open_fd(stack, name)
        self.attach.side_effect = attach
        self.invoke()
        self.assertEqual(self.usages, ["idle_before", "idle_after"])
        self.assertEqual(self.closed, [30])
        self.transfer.assert_not_called()

    def test_changed_policy_after_attachment_blocks_first_frame_and_closes_both_ports(self):
        self.phases["attached_before"] = replace(self.phases["attached_before"], ruleset_generation=22)
        self.invoke()
        self.assertEqual(self.closed, [31, 30])
        self.assertEqual(self.usages[-1], "idle_after")
        self.transfer.assert_not_called()

    def test_changed_mac_between_transfers_blocks_further_writes(self):
        self.samples[3] = (dict(self.report["host_macs"], analysis="02:00:00:00:91:77"), *self.samples[3][1:])
        self.invoke()
        self.assertEqual(self.transfer.call_count, 1)
        self.assertEqual(self.closed, [31, 30])

    def test_changed_tap_framing_refuses_transfer(self):
        self.inspect.side_effect = [(10, 12), (10, 10)]
        self.invoke()
        self.transfer.assert_not_called()
        self.assertEqual(self.closed, [31, 30])

    def test_traffic_during_attachment_stops_before_first_write(self):
        self.samples[0][2]["rx_packets"] += 1
        self.invoke()
        self.transfer.assert_not_called()
        self.assertEqual(self.closed, [31, 30])

    def test_traffic_during_cleanup_invalidates_the_series(self):
        self.samples[-1][1]["simulator"]["tx_packets"] += 1
        self.assertIn("idle counters", self.invoke())
        self.assertEqual(self.transfer.call_count, 16)
        self.assertEqual(self.closed, [31, 30])

    def test_unexpected_traffic_in_a_gap_stops_before_next_write(self):
        self.samples[3][1]["analysis"]["rx_bytes"] += 1
        self.invoke()
        self.assertEqual(self.transfer.call_count, 1)
        self.assertEqual(self.closed, [31, 30])

    def test_wrong_delivery_stops_immediately(self):
        self.rows[1]["received"] = self.rows[1]["sent"]
        self.invoke()
        self.assertEqual(self.transfer.call_count, 2)
        self.assertEqual(self.closed, [31, 30])

    def test_timeout_preserves_an_independent_cleanup_deadline(self):
        self.transfer.side_effect = TimeoutError()
        self.assertIn("deadline", self.invoke())
        self.assertEqual(self.closed, [31, 30])
        self.assertEqual(self.usages[-1], "idle_after")
        self.assertIsNot(self.observe.call_args.args[2], self.observe.call_args_list[0].args[2])

    def test_failed_cleanup_refuses_publication(self):
        self.phases["idle_after"] = replace(self.phases["idle_after"], ruleset_generation=22)
        self.assertIn("offline", self.invoke())
        self.assertEqual(self.closed, [31, 30])
        self.identify.assert_called_once_with()


class CounterSampleTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        document, self.policy, _, _ = control_report()
        self.hosts = document["host_macs"]
        self.pinned = Mock()
        self.budget = Mock(deadline=100.0)
        self.records = [
            (LinkIdentity(10, "chpaired0", True, None, "bridge", None, None, False, 1), self.hosts["bridge"], LinkCounters(*range(8))),
            (LinkIdentity(11, "chana0", True, 10, "tun", "tap", True, False, 1, False), self.hosts["analysis"], LinkCounters(*range(1, 9))),
            (LinkIdentity(12, "chsim0", True, 10, "tun", "tap", True, False, 1, False), self.hosts["simulator"], LinkCounters(*range(2, 10))),
        ]
        self.read = self.stack.enter_context(patch.object(session, "inspect_ethernet_counters", side_effect=self.records))
        self.inventory = self.stack.enter_context(patch.object(session, "require_paired_link_inventory"))
        self.sockets = self.stack.enter_context(patch.object(session, "inspect_packet_socket_absence"))
        self.gen = self.stack.enter_context(patch.object(session, "read_nftables_generation", return_value=21))

    def sample(self):
        return session._sample(self.policy, self.pinned, 21, self.budget)

    def test_sample_binds_addresses_to_both_taps_and_bridge(self):
        macs, taps, bridge = self.sample()
        self.assertEqual(macs, self.hosts)
        self.assertTrue(all(item.kwargs.get("paired") is True for item in self.read.call_args_list))
        self.assertEqual([item.kwargs["deadline"] for item in self.read.call_args_list], [self.budget.deadline] * 3)
        self.assertEqual((bridge["rx_packets"], taps["analysis"]["rx_packets"], taps["simulator"]["rx_packets"]), (0, 1, 2))
        self.inventory.assert_called_once_with(
            tuple(record[0] for record in self.records), deadline=100.0,
            idle_samples={link.name: (mac, counts) for link, mac, counts in self.records},
        )
        self.sockets.assert_called_once_with(self.pinned, expected=self.policy.namespace)
        self.gen.assert_called_once_with(self.policy, namespace=self.pinned, operator_authorized=True, deadline=100.0)
        self.assertEqual(self.pinned.recheck.call_count, 2)

    def test_unchanged_names_with_wrong_link_settings_fail(self):
        for index, changes in (
            (0, {"master_ifindex": 99}), (0, {"kind": "tun"}), (0, {"xdp_attached": None}),
            (1, {"persistent": False}), (2, {"tun_packet_info": True}), (2, {"admin_up": False}),
            (2, {"num_tx_queues": 2}), (1, {"master_ifindex": 12}),
        ):
            with self.subTest(index=index, changes=changes):
                updated = self.records.copy()
                link, mac, counts = updated[index]
                updated[index] = (replace(link, **changes), mac, counts)
                self.read.side_effect = updated
                with self.assertRaises(ConfigurationError):
                    self.sample()

    def test_unexpected_firewall_generation_stops_sampling(self):
        self.gen.return_value = 22
        with self.assertRaises(ConfigurationError):
            self.sample()


class PairedCounterInventoryTests(unittest.TestCase):
    """Compare direct replies with an independently ordered namespace dump."""

    def setUp(self):
        report, self.policy, _, _ = control_report()
        self.macs = report["host_macs"]
        self.loop = loopback(XDP_DETACHED)[HEADER.size:]
        master = attribute(10, pack("=I", 10))
        tun = attribute(1, b"tun\0") + attribute(2, TAP_FIELDS)
        self.links = (
            info_link(10, "chpaired0", attribute(1, b"bridge\0")) + ONE_TX_QUEUE,
            info_link(11, "chana0", tun, master=master) + ONE_TX_QUEUE,
            info_link(12, "chsim0", tun, master=master) + ONE_TX_QUEUE,
        )
        self.rows = [
            link + attribute(1, bytes.fromhex(self.macs[role].replace(":", ""))) + attribute(23, pack("=25Q", *range(i, i + 25)))
            for i, (link, role) in enumerate(zip(self.links, ("bridge", "analysis", "simulator"), strict=True))
        ]
        self.enterContext(patch.object(route_netlink, "_read_link", side_effect=lambda index, *, deadline: self.rows[index - 10]))
        self.dump = self.enterContext(patch.object(route_netlink, "_dump"))
        self.sockets = self.enterContext(patch.object(session, "inspect_packet_socket_absence"))
        self.enterContext(patch.object(session, "read_nftables_generation", return_value=21))

    def sample(self, rows):
        self.dump.return_value = (rows[2], self.loop, rows[0], rows[1])
        return session._sample(self.policy, Mock(), 21, Mock(deadline=100.0))

    def test_unordered_matching_observations_pass(self):
        macs, taps, bridge = self.sample(self.rows)
        self.assertEqual(macs, self.macs)
        self.assertEqual((bridge["rx_packets"], taps["analysis"]["rx_packets"], taps["simulator"]["rx_packets"]), (0, 1, 2))

    def test_changed_or_incomplete_inventory_disqualifies_the_sample(self):
        for position, link in enumerate(self.links):
            mac = attribute(1, bytes.fromhex(self.macs[("bridge", "analysis", "simulator")[position]].replace(":", "")))
            stats = attribute(23, pack("=25Q", *range(position, position + 25)))
            for name, attrs in (
                ("MAC", attribute(1, bytes.fromhex("02000000abcd")) + stats),
                ("missing MAC", stats), ("missing stats", mac), ("duplicate stats", mac + stats + stats),
                ("traffic", mac + attribute(23, pack("=25Q", *range(position, position + 7), 42, *range(8, 25)))),
            ):
                changed = self.rows.copy()
                changed[position] = link + attrs
                with self.subTest(position=position, field=name), self.assertRaises(RouteNetlinkError):
                    self.sample(changed)
        self.sockets.assert_not_called()


class NativeAdapterTests(unittest.TestCase):
    def test_attach_requires_the_expected_device_and_exact_reply_and_always_closes(self):
        for device, wrong_name in ((False, False), (True, True), (True, False)):
            with self.subTest(device=device, wrong_name=wrong_name), ExitStack() as stack:
                ioctl = Mock(side_effect=lambda fd, op, request: bytes(40) if wrong_name else request)
                stack.enter_context(patch.dict("sys.modules", {"fcntl": SimpleNamespace(ioctl=ioctl)}))
                io = stack.enter_context(patch.object(session, "os"))
                io.open.return_value = 44
                io.fstat.return_value = SimpleNamespace(st_mode=stat.S_IFCHR if device else stat.S_IFREG, st_rdev=1)
                io.makedev.return_value = 1
                with ExitStack() as fds:
                    if device and not wrong_name:
                        self.assertEqual(session._attach(fds, "chana0"), 44)
                    else:
                        with self.assertRaises(ConfigurationError):
                            session._attach(fds, "chana0")
                if device:
                    ioctl.assert_called_once_with(44, 0x400454CA, pack("=16sH22x", b"chana0", 0x5002))
                else:
                    ioctl.assert_not_called()
                io.close.assert_called_once_with(44)

    def test_header_query_follows_descriptor_inspection(self):
        _, policy, _, _ = control_report()
        ioctl = Mock(side_effect=[pack("=i", 10), pack("=i", 12), pack("=i", 65536)])
        with (
            patch.dict("sys.modules", {"fcntl": SimpleNamespace(ioctl=ioctl)}),
            patch.object(session, "inspect_tap_descriptor") as verify,
            patch.object(session, "os") as io,
        ):
            io.get_inheritable.return_value = io.get_blocking.return_value = False
            pin = Mock()
            self.assertEqual(session._inspect_fds(pin, policy, (44, 45)), (10, 12))
            verify.assert_any_call(pin, 44, 11, expected_name="chana0", operator_authorized=True)
            verify.assert_any_call(pin, 45, 12, expected_name="chsim0", operator_authorized=True)
            with self.assertRaises(ConfigurationError):
                session._inspect_fds(pin, policy, (44, 45))
            io.get_blocking.return_value = True
            with self.assertRaises(ConfigurationError):
                session._inspect_fds(pin, policy, (44, 45))
            self.assertEqual(ioctl.call_count, 3)
