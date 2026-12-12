# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the bridge fixture's bounded writes and peer polls on private datagrams."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import os
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import call, patch

from chameleon import host_link_identity, netfilter_hook_reader, nftables_generation, route_netlink
from chameleon.link_control_evidence import (
    FRAME_BRIDGE, FRAME_TAPS, MAX_LISTING_BYTES, QUIET_WINDOW_NS, bridge_frame_policy, link_controls,
)
from chameleon.link_drop_counters import render_counted_firewall
from chameleon.link_drop_evidence import MAX_FRAME_INTERVAL_NS
from chameleon.link_hook_inventory import LinkHookInventoryFacts
from chameleon.link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from chameleon.link_qualification_console import verify_link_qualification_console
from chameleon.route_netlink import LinkCounters, LinkIdentity
from tools import qualify_link_guest as guest
from test_link_control_evidence import _observations
from test_link_drop_counters import counted_listing
from test_link_hook_inventory import _batch, _listing


_BRIDGE = 2
_COUNTERS = LinkCounters(0, 0, 0, 0, 0, 0, 0, 0)


_POLICY = bridge_frame_policy(_BRIDGE)
_HOOKS = LinkHookInventoryFacts(
    namespace=NetworkNamespaceIdentity(boot_id="12345678-1234-1234-1234-123456789abc", device=5, inode=40),
    link_policy_sha256=_POLICY.sha256, enrolled_devices=((FRAME_BRIDGE, _BRIDGE), (FRAME_TAPS[0], 3), (FRAME_TAPS[1], 4)),
    query_count=11, matched_registrations=5,
)
_TOPOLOGY = LinkTopologyPolicy(link=_POLICY, namespace=_HOOKS.namespace, analysis_ifindex=3, simulator_ifindex=4)
_GENERATION = 79


def _identity(index, name):
    return LinkIdentity(index, name, True, _BRIDGE, "tun", "tap", False, False, 1, False)


@contextmanager
def _guest_environment(taps, listings):
    namespace = SimpleNamespace(identity=_HOOKS.namespace)
    names = {"lo": 1, **dict(_HOOKS.enrolled_devices)}
    devices = {None: None, "fixture_br": FRAME_BRIDGE, "fixture_tap0": FRAME_TAPS[0], "fixture_tap1": FRAME_TAPS[1]}
    hooks = _batch((
        replace(row, query=replace(query, device=devices[query.device])) for query, row in _listing().items()
    ), namespace=_HOOKS.namespace)
    with (
        patch.object(guest, "_open_tap", side_effect=taps),
        patch.object(guest, "_run"),
        patch.object(guest, "_load_ruleset") as load,
        patch.object(guest.os, "listdir", return_value=FRAME_TAPS),
        patch.object(guest.socket, "if_nametoindex", side_effect=names.__getitem__),
        patch.object(guest.socket, "if_nameindex", return_value=[(index, name) for name, index in names.items()]),
        patch.object(host_link_identity, "pin_network_namespace", return_value=nullcontext(namespace)),
        patch.object(nftables_generation, "read_nftables_generation", return_value=_GENERATION) as generation,
        patch.object(netfilter_hook_reader, "read_link_hook_inventory", return_value=hooks) as inventory,
        patch.object(guest, "_list_ruleset", side_effect=listings) as rules,
        redirect_stdout(StringIO()) as output,
    ):
        yield output, generation, inventory, rules
        load.assert_called_once_with(render_counted_firewall(_POLICY))
        expected = call(_TOPOLOGY, namespace=namespace, operator_authorized=True)
        for query in (generation, inventory):
            query.assert_has_calls([expected] * query.call_count)


class GuestBridgeControlTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "linux", "Requires Linux terminal attributes")
    def test_serial_output_requires_a_write_only_uart_and_drains_the_last_line(self):
        import select
        import termios

        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)

        def expect(*statuses):
            expected = b"".join(b"CHAMELEON_LINK_QUALIFICATION_V4 " + status + b"\n" for status in statuses)
            observed = bytearray()
            while len(observed) < len(expected):
                self.assertTrue(select.select([master], [], [], 1)[0])
                part = os.read(master, 256)
                self.assertTrue(part)
                observed.extend(part)
            self.assertEqual(observed, expected)

        with open(os.ttyname(slave), "w", encoding="ascii", buffering=1) as output:
            with self.assertRaises(guest.QualificationError):
                guest._configure_frame_console(output.fileno())
            uart = SimpleNamespace(st_mode=os.fstat(slave).st_mode, st_rdev=os.makedev(4, 64))
            with patch.object(guest.os, "fstat", return_value=uart):
                with self.assertRaises(guest.QualificationError):
                    guest._configure_frame_console(slave)
                guest._configure_frame_console(output.fileno())
            self.assertEqual(termios.tcgetattr(slave)[5], termios.B115200)
            with redirect_stdout(output), patch.object(termios, "tcdrain", wraps=termios.tcdrain) as drain:
                guest._report_shutdown("POWEROFF")
                drain.assert_called_once_with(output.fileno())
            expect(b"POWEROFF")
            with redirect_stdout(output), patch.object(termios, "tcdrain", side_effect=termios.error("unavailable")):
                guest._report_shutdown("POWEROFF")
            expect(b"POWEROFF", b"FAIL CONSOLE_DRAIN")

    def test_out_of_bounds_listing_emits_no_partial_records(self):
        for data in (b"", bytes(MAX_LISTING_BYTES + 1)):
            with redirect_stdout(StringIO()) as output, self.assertRaises(guest.QualificationError):
                guest._report_listing(data)
            self.assertEqual(output.getvalue(), "")

    def test_refuses_unexpected_tap_configuration_before_the_first_write(self):
        tap = _identity(3, FRAME_TAPS[0])
        for changes in (
            {"admin_up": False}, {"master_ifindex": 5}, {"kind": "bridge"}, {"tun_mode": "tun"},
            {"persistent": True}, {"tun_packet_info": None}, {"xdp_attached": True},
        ):
            with self.subTest(changes=changes), patch.object(
                route_netlink, "inspect_link_counters", return_value=(replace(tap, **changes), _COUNTERS),
            ), self.assertRaises(guest.QualificationError):
                guest._tap_counts((3, 4), _BRIDGE)

    def test_controls_require_the_same_kernel_observations_on_both_sides(self):
        other = replace(_HOOKS, namespace=replace(_HOOKS.namespace, inode=41))
        reader = guest._FirewallReader(_TOPOLOGY, SimpleNamespace(identity=_HOOKS.namespace), _GENERATION)
        for checks in ([guest.QualificationError("unavailable")], [_HOOKS, other]):
            with patch.object(guest, "_inspect_hooks", side_effect=checks), patch.object(
                guest, "_exercise_controls",
            ) as transfer, redirect_stdout(StringIO()) as output:
                with self.assertRaises(guest.QualificationError):
                    guest._checked_transfers((5, 6), reader, counted_listing(_POLICY))
                self.assertEqual(transfer.call_count, len(checks) - 1)
                self.assertNotIn("HOOKS_MATCHED", output.getvalue())

    def test_changed_generation_refuses_a_listing_or_hook_query_on_either_side(self):
        listing = counted_listing(_POLICY)
        # Initial generation, initial listing bracket, hook bracket and repeated listing.
        for changed in range(1, 6):
            with (
                self.subTest(changed=changed),
                _guest_environment((5, 6), [listing, listing]) as (output, generation, _, _),
                patch.object(guest, "_exercise_controls") as controls,
            ):
                generation.side_effect = [_GENERATION] * changed + [_GENERATION + 1]
                guest._qualify()
                self.assertIn("generation changed", output.getvalue())
                self.assertNotIn("HOOKS_READY", output.getvalue())
                controls.assert_not_called()

    def test_initial_counters_and_both_hook_brackets_require_exact_ruleset_bytes(self):
        zero = counted_listing(_POLICY)
        other = counted_listing(_POLICY, analysis=(1, 55))
        for listings, transfers in (([other], 0), ([zero, other], 0), ([zero, zero, zero], 1)):
            with (
                self.subTest(listings=len(listings)),
                _guest_environment((5, 6), listings) as (output, _, _, _),
                patch.object(guest, "_exercise_controls", return_value=other) as controls,
            ):
                guest._qualify()
                self.assertIn(" FAIL ", output.getvalue())
                self.assertNotIn("HOOKS_MATCHED", output.getvalue())
                self.assertEqual(controls.call_count, transfers)

    def test_first_permitted_frame_requires_timely_unchanged_drop_evidence(self):
        zero = counted_listing(_POLICY)
        other = counted_listing(_POLICY, simulator=(1, 46))
        first = _observations()[0]
        arp = bytes.fromhex(first["sent"])
        for listing, elapsed, changed, failure in (
            (other, 4, None, "drop counters differ"),
            (zero, MAX_FRAME_INTERVAL_NS + 1, None, "exceeded their deadline"),
            (zero, 4, 6, "generation changed"),
            (zero, 4, 8, "generation changed"),
        ):
            with (
                self.subTest(failure=failure),
                _guest_environment((5, 6), [zero, zero, listing]) as (output, generation, _, _),
                patch.object(guest, "_tap_counts", side_effect=[first["before"], first["after"]]),
                patch.object(guest.select, "select", side_effect=[([],), ([6],), ([],)]),
                patch.object(guest.os, "write", return_value=len(arp)) as write,
                patch.object(guest.os, "read", return_value=arp),
                patch.object(guest.time, "monotonic_ns", side_effect=[0, 1, 2, 3, elapsed]),
            ):
                if changed:
                    generation.side_effect = [_GENERATION] * changed + [_GENERATION + 1]
                guest._qualify()
                if changed == 6:
                    write.assert_not_called()
                else:
                    write.assert_called_once_with(5, arp)
                self.assertIn("FAIL FRAME_CONTROLS", output.getvalue())
                self.assertIn(failure, output.getvalue())
                self.assertNotIn(" DROPS ", output.getvalue())
                self.assertNotIn("PASS", output.getvalue())

    def test_complete_controls_fit_the_console_with_a_maximum_size_final_listing(self):
        observations = _observations()
        counts = [(0, 0), (0, 0)]
        listings = [counted_listing(_POLICY)] * 2
        readings, polls, times, writes, received = [], [], [0], [], []
        for row in observations:
            sender = 0 if row["direction"] == "analysis" else 1
            frame = bytes.fromhex(row["sent"])
            writes.append(call(5 + sender, frame))
            readings.extend([row["before"], row["after"]])
            times.extend([row["before_ns"], row["sent_ns"], row["after_ns"], row["after_ns"] + 1])
            delivered = row["received"] is not None
            polls.extend([([],), ([6 - sender] if delivered else [],), ([],)])
            if delivered:
                received.append(frame)
            else:
                packets, size = counts[sender]
                counts[sender] = (packets + 1, size + len(frame) - 14)
            listings.append(counted_listing(_POLICY, *counts))
        listings.append(listings[-1])
        padding = b" " * (MAX_LISTING_BYTES - len(listings[-1]))
        listings = [entry + padding for entry in listings]
        self.assertEqual(len(listings[-1]), MAX_LISTING_BYTES)
        with (
            _guest_environment((5, 6), listings) as (output, _, _, _),
            patch.object(guest, "_tap_counts", side_effect=readings),
            patch.object(guest.select, "select", side_effect=polls),
            patch.object(guest.os, "write", side_effect=lambda fd, data: len(data)) as write,
            patch.object(guest.os, "read", side_effect=received),
            patch.object(guest.time, "monotonic_ns", side_effect=times),
        ):
            guest._report("LOOPBACK_ONLY")
            guest._qualify()
            guest._report("POWEROFF")
            self.assertEqual(write.call_args_list, writes)
        raw = output.getvalue().encode("ascii")
        self.assertLessEqual(len(raw), 128 * 1024)
        path = Path(self.enterContext(TemporaryDirectory())) / "console"
        path.write_bytes(raw)
        report = verify_link_qualification_console(
            path, sha256=sha256(raw).hexdigest(), rendered_sha256=sha256(render_counted_firewall(_POLICY)).hexdigest(),
        )
        self.assertEqual(len(report["frames"]), 18)
        self.assertEqual(report["final_ruleset_sha256"], sha256(listings[-1]).hexdigest())

    @unittest.skipUnless(sys.platform == "linux", "Linux file descriptors and private datagrams")
    def test_real_polls_and_scripted_tap_counters_round_trip_through_the_console(self):
        devices, relays = [], []
        for _ in range(2):
            device, relay = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            self.addCleanup(device.close)
            self.addCleanup(relay.close)
            device.setblocking(False)
            relay.settimeout(3)
            devices.append(device.fileno())
            relays.append(relay)
        indices = dict(zip(FRAME_TAPS, (3, 4), strict=True))
        totals = {3: _COUNTERS, 4: _COUNTERS}
        drops = [(0, 0), (0, 0)]

        def read(index, *, expected_name):
            self.assertEqual(indices[expected_name], index)
            return _identity(index, expected_name), totals[index]

        def relay_controls():
            for sender, role in enumerate(("analysis", "simulator")):
                for control in link_controls(role):
                    frame = relays[sender].recv(2048)
                    self.assertEqual(frame, control.frame)
                    src, dst = 3 + sender, 4 - sender
                    source = totals[src]
                    totals[src] = replace(source, rx_packets=source.rx_packets + 1, rx_bytes=source.rx_bytes + len(frame))
                    if control.allowed:
                        peer = totals[dst]
                        totals[dst] = replace(peer, tx_packets=peer.tx_packets + 1, tx_bytes=peer.tx_bytes + len(frame))
                        self.assertEqual(relays[1 - sender].send(frame), len(frame))
                    else:
                        packets, size = drops[sender]
                        drops[sender] = (packets + 1, size + len(frame) - 14)

        def listing(limit):
            self.assertEqual(limit, MAX_LISTING_BYTES)
            return counted_listing(_POLICY, *drops)

        digest = sha256(counted_listing(_POLICY)).hexdigest()
        with (
            ThreadPoolExecutor(max_workers=1) as worker,
            patch.object(route_netlink, "inspect_link_counters", side_effect=read),
            _guest_environment(devices, listing) as (output, generation, hooks, rules),
        ):
            result = worker.submit(relay_controls)
            guest._report("LOOPBACK_ONLY")
            guest._qualify()
            result.result(timeout=4)
            self.assertEqual(hooks.call_count, 2)
            self.assertEqual(rules.call_count, 21)
            self.assertEqual(generation.call_count, 1 + hooks.call_count + 2 * rules.call_count + 18)
            guest._report("POWEROFF")

        path = Path(self.enterContext(TemporaryDirectory())) / "console"
        raw = output.getvalue().encode("ascii")
        self.assertLessEqual(len(raw), 128 * 1024)
        path.write_bytes(raw)
        report = verify_link_qualification_console(
            path, sha256=sha256(raw).hexdigest(), rendered_sha256=sha256(render_counted_firewall(_POLICY)).hexdigest(),
        )
        self.assertEqual(report["schema_version"], 4)
        self.assertEqual(report["ruleset_sha256"], digest)
        self.assertEqual(report["ruleset_generation"], _GENERATION)
        self.assertEqual(report["final_ruleset_sha256"], sha256(counted_listing(_POLICY, *drops)).hexdigest())
        final = report["frames"][-1]["drop_observation"]
        self.assertEqual([(final[role]["packets"], final[role]["bytes"]) for role in ("analysis", "simulator")], drops)
        self.assertEqual(drops, [(6, 321), (6, 321)])
        quiet = [row for row in report["frames"] if row["received"] is None]
        self.assertEqual((len(report["frames"]), len(quiet)), (18, 12))
        self.assertTrue(all(row["after_ns"] - row["sent_ns"] >= QUIET_WINDOW_NS for row in quiet))
        self.assertEqual([(row.rx_packets, row.tx_packets) for row in totals.values()], [(9, 3), (9, 3)])
