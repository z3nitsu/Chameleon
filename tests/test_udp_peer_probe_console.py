# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind the UDP probe's console evidence to the enrolled routes and role."""

import unittest
from dataclasses import replace
from hashlib import sha256

from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.network_environment import validate_network_environment
from chameleon.scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES, expected_scoped_route_readiness
from chameleon.udp_peer_probe import UDP_PEER_PROBE_PREFIX, encode_udp_peer_probe_record
from chameleon.udp_peer_probe_console import UdpPeerProbeConsoleError, find_udp_peer_receiver_started, verify_udp_peer_probe_console
from test_network_policy import FINANCE, GHOST
from test_udp_peer_probe import FORWARD, RECEIVER_MAC, REVERSE_CONTROL, SENDER_MAC, compile_probes, document


class UdpPeerProbeConsoleTests(unittest.TestCase):
    def setUp(self):
        plan = validate_network_environment(document(FORWARD, REVERSE_CONTROL))
        self.sender, self.receiver = compile_probes(plan)
        self.sender_routes = compile_scoped_guest_routes(plan, GHOST, SENDER_MAC)
        self.receiver_routes = compile_scoped_guest_routes(plan, FINANCE, RECEIVER_MAC)
        self.route, self.started, self.success = self.frames(self.sender_routes, self.sender)

    def frames(self, routes, probe):
        return (expected_scoped_route_readiness(routes), encode_udp_peer_probe_record(probe, phase="started"),
                encode_udp_peer_probe_record(probe, phase="success"))

    def verify(self, raw, *, routes=None, probe=None):
        return verify_udp_peer_probe_console(raw, routes=self.sender_routes if routes is None else routes,
                                             probe=self.sender if probe is None else probe)

    def test_exact_raw_locators_in_mixed_line_endings_for_both_roles(self):
        for routes, probe in ((self.sender_routes, self.sender), (self.receiver_routes, self.receiver)):
            with self.subTest(role=probe.role):
                route, started, success = self.frames(routes, probe)
                records = (route[:-1] + b"\r\n", started, success[:-1] + b"\r\n")
                opening = b"\xfffirmware\r\nboot complete\n"
                between = b"local log follows\r\n"
                closing = b"powering down\n"
                raw = opening + between.join(records) + closing
                evidence = self.verify(raw, routes=routes, probe=probe)
                self.assertEqual((evidence.role, evidence.probe_sha256), (probe.role, probe.sha256))
                self.assertEqual(evidence.route.routes_sha256, routes.sha256)
                self.assertEqual(evidence.route.console_sha256, sha256(raw).hexdigest())
                offset = len(opening)
                for locator, record in zip((evidence.route, evidence.started, evidence.success), records, strict=True):
                    self.assertEqual((locator.offset, locator.length), (offset, len(record)))
                    self.assertEqual(raw[locator.offset:locator.offset + locator.length], record)
                    offset += len(record) + len(between)

    def test_refuses_missing_reordered_or_duplicated_phases_and_readiness(self):
        route, started, success = self.route, self.started, self.success
        for label, raw in (
            ("no readiness", started + success), ("no started", route + success), ("no success", route + started),
            ("started before readiness", started + route + success), ("success before started", route + success + started),
            ("duplicate route", route + started + route + success), ("duplicate started", route + started + started + success),
            ("duplicate success", route + started + success + success), ("pasted started", route + b"log: " + started + success),
        ):
            with self.subTest(label=label), self.assertRaises(UdpPeerProbeConsoleError):
                self.verify(raw)

    def test_refuses_truncated_foreign_or_noncanonical_probe_records(self):
        route, started, success = self.route, self.started, self.success
        receiver_success = encode_udp_peer_probe_record(self.receiver, phase="success")
        for record in (success[:-1], success[:-1] + b"\r", success[:-1] + b"\r\r\n", receiver_success,
                       UDP_PEER_PROBE_PREFIX + b"{}\n", success.replace(b'"version":1', b'"version":true'),
                       success.replace(b'"version":1', b'"version":1,"version":1'),
                       success.replace(b'"phase":"success"', b'"phase": "success"')):
            with self.subTest(record=record), self.assertRaises(UdpPeerProbeConsoleError):
                self.verify(route + started + record)
        for partial in (UDP_PEER_PROBE_PREFIX, UDP_PEER_PROBE_PREFIX[:14]):
            with self.subTest(partial=partial), self.assertRaises(UdpPeerProbeConsoleError):
                self.verify(route + started + success + partial)

    def test_matching_markers_do_not_authorize_a_probe_bound_to_different_routes(self):
        changed_routes = replace(self.sender_routes, guest_mac="02:00:00:00:00:50")
        for routes, probe in ((changed_routes, self.sender), (self.receiver_routes, self.sender),
                              (self.sender_routes, replace(self.sender, local_address="10.60.1.18"))):
            with self.subTest(routes=routes, probe=probe), self.assertRaises(UdpPeerProbeConsoleError):
                self.verify(b"".join(self.frames(routes, probe)), routes=routes, probe=probe)

    def test_scoped_failures_and_overbound_or_nonbytes_console_invalidate_apparent_success(self):
        valid = self.route + self.started + self.success
        failures = (b'CHAMELEON_SCOPED_PROBE FAILURE {"stage":"probe"}\n',
                    b"CHAMELEON_SCOPED_PROBE BOOT_FAILURE setup\r\n")
        for failure in failures:
            for raw in (failure + valid, valid + failure):
                with self.subTest(failure=failure, before=raw.startswith(failure)), self.assertRaises(UdpPeerProbeConsoleError):
                    self.verify(raw)
        overbound = valid.ljust(MAX_ROUTE_PROBE_CONSOLE_BYTES + 1, b"k")
        for raw in (overbound, bytearray(valid), memoryview(valid)):
            with self.subTest(kind=type(raw).__name__, size=len(raw)), self.assertRaises(UdpPeerProbeConsoleError):
                self.verify(raw)

    def find_receiver(self, raw, *, routes=None, probe=None):
        return find_udp_peer_receiver_started(raw, routes=self.receiver_routes if routes is None else routes,
                                              probe=self.receiver if probe is None else probe)

    def test_live_receiver_prefix_waits_for_complete_records_and_preserves_original_locators(self):
        route, started, _ = self.frames(self.receiver_routes, self.receiver)
        opening = b"\xfffirmware\nquoted readiness: " + route
        route = route[:-1] + b"\r\n"
        between = b"kernel notice\n"
        complete = opening + route + between + started
        for size in range(len(complete)):
            self.assertIsNone(self.find_receiver(complete[:size]), size)

        for raw in (complete, complete + b"kernel message still being written"):
            with self.subTest(raw=raw):
                observed = self.find_receiver(raw)
                self.assertIsNotNone(observed)
                self.assertEqual(observed.route.routes_sha256, self.receiver_routes.sha256)
                self.assertEqual(observed.route.console_sha256, sha256(raw).hexdigest())
                self.assertEqual(observed.probe_sha256, self.receiver.sha256)
                self.assertEqual((observed.route.offset, observed.route.length), (len(opening), len(route)))
                self.assertEqual((observed.started.offset, observed.started.length), (len(opening + route + between), len(started)))
        self.assertIsNone(self.find_receiver(complete[:-1] + b"\r"))
        self.assertEqual(self.find_receiver(complete[:-1] + b"\r\n").started.length, len(started) + 1)

    def test_live_receiver_prefix_refuses_success_duplicates_and_out_of_order_statements(self):
        route, started, success = self.frames(self.receiver_routes, self.receiver)
        for raw in (started, started + route, success, route + success, route + started + success,
                    route + route + started, route + started + route, route + started + started,
                    route.replace(b'"version":1', b'"version": 1') + started,
                    route + started.replace(self.receiver.sha256.encode(), b"0" * 64)):
            with self.subTest(raw=raw), self.assertRaises(UdpPeerProbeConsoleError):
                self.find_receiver(raw)
        self.assertIsNone(self.find_receiver(route + b"quoted started: " + started))

    def test_live_receiver_prefix_never_authorizes_over_a_partial_later_marker_or_failure(self):
        route, started, success = self.frames(self.receiver_routes, self.receiver)
        ready = route + started
        for tail in (b"C", route[:-1], started[:-1], success[:-1], b"CHAMELEON_SCOPED_PR"):
            with self.subTest(tail=tail):
                self.assertIsNone(self.find_receiver(ready + tail))
        for failure in (b"CHAMELEON_SCOPED_PROBE FAILURE", b"CHAMELEON_SCOPED_PROBE BOOT_FAILURE\r\n"):
            for raw in (failure, ready + failure):
                with self.subTest(raw=raw), self.assertRaises(UdpPeerProbeConsoleError):
                    self.find_receiver(raw)

    def test_live_receiver_prefix_checks_enrollment_role_and_exact_extent(self):
        route, started, _ = self.frames(self.receiver_routes, self.receiver)
        with self.assertRaises(UdpPeerProbeConsoleError):
            self.find_receiver(self.route + self.started, routes=self.sender_routes, probe=self.sender)
        with self.assertRaises(UdpPeerProbeConsoleError):
            self.find_receiver(route + self.started)
        with self.assertRaises(UdpPeerProbeConsoleError):
            self.find_receiver(route + started, routes=self.sender_routes)
        exact = (route + started).ljust(MAX_ROUTE_PROBE_CONSOLE_BYTES, b"k")
        self.assertIsNotNone(self.find_receiver(exact))
        for raw in (exact + b"x", bytearray(route + started), memoryview(route + started)):
            with self.subTest(kind=type(raw).__name__, size=len(raw)), self.assertRaises(UdpPeerProbeConsoleError):
                self.find_receiver(raw)


if __name__ == "__main__":
    unittest.main()
