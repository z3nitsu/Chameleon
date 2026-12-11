# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the isolation worker's ordered claims and raw serial locators."""

from dataclasses import replace
from hashlib import sha256
import unittest

from chameleon.broker_isolation_fixture import isolation_fixture
from chameleon.isolation_probe import ISOLATION_PROBE_PREFIX, encode_isolation_probe_record
from chameleon.isolation_probe_console import (
    IsolationProbeConsoleError, find_isolation_probe_started, verify_isolation_probe_console,
)
from chameleon.isolation_probe_enrollment import compile_isolation_probe
from chameleon.scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES, expected_scoped_route_readiness


def _enrollment(fixture, port):
    return compile_isolation_probe(
        fixture.binding.instance_id, port.attachment.machine_id, environment_sha256=fixture.binding.plan.sha256,
        guest_mac=port.guest_mac.hex(":"), frontend_mac=port.frontend_mac.hex(":"),
    )


def _records(enrollment):
    routes, probe = enrollment
    return (
        expected_scoped_route_readiness(routes),
        encode_isolation_probe_record(probe, phase="started"),
        encode_isolation_probe_record(probe, phase="success"),
    )


class IsolationProbeConsoleTests(unittest.TestCase):
    def setUp(self):
        self.fixtures = isolation_fixture()
        alpha, beta = self.fixtures
        self.enrollment = _enrollment(alpha, alpha.ports[2])
        self.foreign = _enrollment(beta, beta.ports[2])
        self.route, self.started, self.success = _records(self.enrollment)
        self.ready = self.route + self.started
        self.complete = self.ready + self.success

    def find(self, raw, *, enrollment=None):
        routes, probe = self.enrollment if enrollment is None else enrollment
        return find_isolation_probe_started(raw, routes=routes, probe=probe)

    def verify(self, raw, *, enrollment=None):
        routes, probe = self.enrollment if enrollment is None else enrollment
        return verify_isolation_probe_console(raw, routes=routes, probe=probe)

    def test_locators_hash_the_original_mixed_line_endings_for_all_six_roles(self):
        for fixture in self.fixtures:
            for port in fixture.ports:
                enrollment = _enrollment(fixture, port)
                routes, probe = enrollment
                with self.subTest(instance=probe.instance_id, role=probe.role):
                    route, started, success = _records(enrollment)
                    first = b"\xffkernel boot\r\nlogged: " + started
                    gap = b"other console output\n"
                    route = route[:-1] + b"\r\n"
                    success = success[:-1] + b"\r\n"
                    ready = first + route + gap + started
                    raw = ready + gap + success + b"halt follows"
                    live = self.find(ready, enrollment=enrollment)
                    stopped = self.verify(raw, enrollment=enrollment)
                    for prefix, report in ((ready, live), (raw, stopped)):
                        self.assertEqual((report.instance_id, report.role, report.probe_sha256),
                                         (probe.instance_id, probe.role, probe.sha256))
                        self.assertEqual((report.route.routes_sha256, report.route.console_sha256),
                                         (routes.sha256, sha256(prefix).hexdigest()))
                        self.assertEqual((report.route.offset, report.route.length), (len(first), len(route)))
                        self.assertEqual((report.started.offset, report.started.length), (len(first + route + gap), len(started)))
                    self.assertEqual((stopped.success.offset, stopped.success.length), (len(ready + gap), len(success)))
                    for span, record in ((stopped.route, route), (stopped.started, started), (stopped.success, success)):
                        self.assertEqual(raw[span.offset:span.offset + span.length], record)

    def test_live_parser_waits_only_for_prospective_records_and_a_split_marker(self):
        route = self.route[:-1] + b"\r\n"
        started = self.started[:-1] + b"\r\n"
        ready = b"booting\n" + route + b"booted\r\n" + started
        for extent in range(len(ready)):
            self.assertIsNone(self.find(ready[:extent]), extent)
        self.assertIsNone(self.find(ready + b"CHAMELEON_SCO"))
        self.assertIsNotNone(self.find(ready + b"kernel message still writing"))
        for raw in (
            self.route + self.started[:-1] + b"\r\r", self.started[:-1], ready + self.route[:-1],
            ready + self.started[:-1], ready + self.success[:-1], ready + self.success,
            self.route + self.started.replace(b'"version":1', b'"version":false')[:-1],
        ):
            with self.subTest(raw=raw), self.assertRaises(IsolationProbeConsoleError):
                self.find(raw)

    def test_stopped_parser_refuses_missing_reordered_duplicate_or_unterminated_records(self):
        for raw in (
            b"", self.ready, self.started + self.success, self.route + self.success,
            self.started + self.route + self.success, self.route + self.success + self.started,
            self.route + self.complete, self.ready + self.started + self.success,
            self.complete + self.success, self.complete + ISOLATION_PROBE_PREFIX[:16],
            self.complete[:-1], self.complete[:-1] + b"\r", self.complete[:-1] + b"\r\r\n",
            self.route + b"log entry " + self.started + self.success,
        ):
            with self.subTest(raw=raw), self.assertRaises(IsolationProbeConsoleError):
                self.verify(raw)

    def test_both_parsers_refuse_failure_foreign_profiles_and_noncanonical_records(self):
        for entry in (
            b'CHAMELEON_SCOPED_PROBE FAILURE {"stage":"isolation-worker"}\n',
            b"CHAMELEON_SCOPED_PROBE BOOT_FAILURE setup\r\n", b"CHAMELEON_SCOPED_PROBE FAILURE",
            b"CHAMELEON_UDP_PEER_PROBE_V1 {}\n", b"CHAMELEON_DNS_FRONTEND_PROBE_V1 {}\n",
            b"CHAMELEON_ISOLATION_PROBE_V2 {}\n", self.started.replace(b'"phase":"started"', b'"phase": "started"'),
            self.started.replace(b'"version":1', b'"version":1,"version":1'), _records(self.foreign)[1],
        ):
            with self.subTest(entry=entry):
                with self.assertRaises(IsolationProbeConsoleError):
                    self.find(self.ready + entry)
                with self.assertRaises(IsolationProbeConsoleError):
                    self.verify(self.complete + entry)

    def test_both_parsers_require_the_original_route_probe_pair_and_bounded_bytes(self):
        routes, probe = self.enrollment
        changed_routes = replace(routes, guest_mac="02:aa:ec:00:00:09")
        for getter, original in ((self.find, self.ready), (self.verify, self.complete)):
            exact = original.ljust(MAX_ROUTE_PROBE_CONSOLE_BYTES, b"x")
            self.assertIsNotNone(getter(exact))
            for other in ((changed_routes, probe), (routes, self.foreign[1])):
                with self.subTest(getter=getter, enrollment=other), self.assertRaises(IsolationProbeConsoleError):
                    getter(original, enrollment=other)
            for invalid in (exact + b"x", bytearray(original), memoryview(original)):
                with self.subTest(getter=getter, sent=type(invalid)), self.assertRaises(IsolationProbeConsoleError):
                    getter(invalid)


if __name__ == "__main__":
    unittest.main()
