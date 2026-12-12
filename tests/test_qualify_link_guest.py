# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the bridge fixture's bounded writes and peer polls on private datagrams."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
from pathlib import Path
import socket
import sys
from types import SimpleNamespace
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import route_netlink
from chameleon.link_control_evidence import QUIET_WINDOW_NS, link_controls
from chameleon.link_hook_inventory import LinkHookInventoryFacts
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.link_qualification_console import verify_link_qualification_console
from chameleon.route_netlink import LinkCounters, LinkIdentity
from tools import qualify_link_guest as guest


_BRIDGE = 2
_COUNTERS = LinkCounters(0, 0, 0, 0, 0, 0, 0, 0)


_POLICY = SimpleNamespace(bridge=SimpleNamespace(ifindex=_BRIDGE))
_HOOKS = LinkHookInventoryFacts(
    namespace=NetworkNamespaceIdentity(boot_id="12345678-1234-1234-1234-123456789abc", device=5, inode=40),
    link_policy_sha256="a" * 64, enrolled_devices=((guest._BRIDGE, _BRIDGE), (guest._TAPS[0], 3), (guest._TAPS[1], 4)),
    query_count=11, matched_registrations=5,
)


def _identity(index, name):
    return LinkIdentity(index, name, True, _BRIDGE, "tun", "tap", False, False, 1, False)


class GuestBridgeControlTests(unittest.TestCase):
    def test_refuses_unexpected_tap_configuration_before_the_first_write(self):
        tap = _identity(3, guest._TAPS[0])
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
        for checks in ([guest.QualificationError("unavailable")], [_HOOKS, other]):
            with patch.object(guest, "_inspect_hooks", side_effect=checks), patch.object(
                guest, "_exercise_controls",
            ) as transfer, redirect_stdout(StringIO()) as output:
                with self.assertRaises(guest.QualificationError):
                    guest._checked_transfers((5, 6), _POLICY, "b" * 64)
                self.assertEqual(transfer.call_count, len(checks) - 1)
                self.assertNotIn("HOOKS_MATCHED", output.getvalue())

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
        indices = dict(zip(guest._TAPS, (3, 4), strict=True))
        totals = {3: _COUNTERS, 4: _COUNTERS}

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

        output = StringIO()
        digest = "b" * 64
        with (
            ThreadPoolExecutor(max_workers=1) as worker,
            patch.object(route_netlink, "inspect_link_counters", side_effect=read),
            patch.object(guest, "_inspect_hooks", return_value=_HOOKS) as hooks,
            redirect_stdout(output),
        ):
            result = worker.submit(relay_controls)
            guest._report("LOOPBACK_ONLY")
            guest._report("RULESET_MATCHED " + digest)
            guest._checked_transfers(tuple(devices), _POLICY, digest)
            result.result(timeout=4)
            self.assertEqual(hooks.call_count, 2)
            guest._report("PASS")
            guest._report("POWEROFF")

        path = Path(self.enterContext(TemporaryDirectory())) / "console"
        raw = output.getvalue().encode("ascii")
        path.write_bytes(raw)
        report = verify_link_qualification_console(path, sha256=sha256(raw).hexdigest(), ruleset_sha256=digest)
        self.assertEqual(report["schema_version"], 2)
        quiet = [row for row in report["frames"] if row["received"] is None]
        self.assertEqual((len(report["frames"]), len(quiet)), (18, 12))
        self.assertTrue(all(row["after_ns"] - row["sent_ns"] >= QUIET_WINDOW_NS for row in quiet))
        self.assertEqual([(row.rx_packets, row.tx_packets) for row in totals.values()], [(9, 3), (9, 3)])
