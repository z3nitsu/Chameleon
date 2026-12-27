# SPDX-License-Identifier: GPL-3.0-or-later
"""Machine-local HTTP outage schedules and verification of retained attempts."""

from dataclasses import replace
from hashlib import sha256
import ssl
import unittest
from unittest.mock import patch

from chameleon.application_services import ServicePolicy, ServicePort, SharedInternet, validate_attempts
from chameleon.config import ConfigurationError
from chameleon.network_service_wire import http_reply
from test_application_services import BASE, DNS, HEALTH, HTTP


def _policy(first=2, count=1):
    return replace(BASE, http_outage={"first": first, "count": count})


def _reply(code):
    return http_reply(HTTP, status_code=code, frontend_address="127.0.0.1")


def _written(item):
    return dict(item, finished_ns=item["ready_ns"], outcome="written")


class OutagePolicyTests(unittest.TestCase):
    def test_only_explicit_outages_change_the_policy_and_world_identity(self):
        self.assertNotIn("http_outage", BASE.settings())
        self.assertEqual(replace(BASE, http_outage=None).settings(), BASE.settings())
        world = BASE.world().settings()
        self.assertEqual(world["version"], 1)
        self.assertNotIn("outage", world["network"]["http"])
        schedule = {"first": 2, "count": 1}
        policy = _policy()
        self.assertEqual(policy.settings(), {**BASE.settings(), "http_outage": schedule})
        self.assertEqual(ServicePolicy(**policy.settings()).settings(), policy.settings())
        world.update(version=2, name="custom")
        world["network"]["http"] = {"enabled": True, "status_code": 200, "outage": schedule}
        self.assertEqual(policy.world().settings(), world)
        self.assertNotEqual(policy.world().sha256, _policy(first=3).world().sha256)
        self.assertNotEqual(policy.world().sha256, _policy(count=2).world().sha256)

    def test_closed_schedule_reserves_a_recovery_request_and_excludes_shaping(self):
        for schedule in (False, [], {}, {"first": 1}, {"count": 1}, {"first": 1, "count": 1, "delay": 1}):
            with self.subTest(schedule=schedule), self.assertRaises(ConfigurationError):
                replace(BASE, http_outage=schedule)
        for value in (True, False, 0, -1, 1.0, "1", None, 8):
            for field in ("first", "count"):
                with self.subTest(field=field, value=value), self.assertRaises(ConfigurationError):
                    _policy(**{field: value})
        with self.assertRaises(ConfigurationError):
            _policy(4, 5)
        for changes in ({"broken": True}, {"loss_percent": 1}, {"delay_ms": 1}):
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                replace(_policy(), **changes)


class OutageResponseTests(unittest.TestCase):
    def setUp(self):
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.policy = _policy()

    def assert_http(self, port, code):
        reply = _reply(code)
        self.assertEqual(port.exchange(b"H", HTTP), (b"H", reply))
        item = port.attempts[-1]
        self.assertEqual((item["protocol"], item["code"]), ("http", code))
        self.assertEqual(item["response_sha256"], sha256(reply).hexdigest())

    def test_each_machine_and_each_new_shared_session_starts_its_own_schedule(self):
        policies = self.policy, replace(self.policy, machine="beta")
        with patch("chameleon.application_services.server_context", return_value=self.context):
            ports = SharedInternet(policies, b"", b"").ports
            self.assert_http(ports["alpha"], 200)
            self.assert_http(ports["beta"], 200)
            self.assert_http(ports["beta"], 503)
            self.assert_http(ports["alpha"], 503)
            fresh = SharedInternet(policies, b"", b"").ports
            self.assert_http(fresh["alpha"], 200)
            self.assert_http(ports["alpha"], 200)
            self.assert_http(ports["beta"], 200)
            self.assert_http(fresh["alpha"], 503)

    def test_inclusive_first_request_and_multiple_unavailable_replies(self):
        for first, count in ((1, 7), (7, 1), (3, 2)):
            with self.subTest(first=first, count=count):
                port = ServicePort(_policy(first, count), self.context)
                for index in range(1, 9):
                    self.assert_http(port, 503 if first <= index < first + count else 200)
                validate_attempts(port.policy, {"complete": True, "attempts": list(map(_written, port.attempts))})

    def test_only_valid_plain_http_requests_advance_the_schedule(self):
        port = ServicePort(self.policy, self.context)
        self.assert_http(port, 200)
        for invalid in (HTTP + HTTP, HEALTH, HTTP.replace(b"fixture.test", b"other.test")):
            with self.assertRaises(ValueError):
                port.exchange(b"H", invalid)
        self.assertEqual(port.exchange(b"R", b""), (b"R", b""))
        self.assertEqual(port.exchange(b"D", DNS)[1][-4:], b"\x7f\0\0\1")
        # Keep TLS framing separate from the HTTP status and journal checks.
        with patch("chameleon.application_services._TLS") as tls:
            session = tls.return_value
            session.accept.return_value = HTTP
            session.peer.sni = "fixture.test"
            session.finish.return_value = b"encrypted response"
            self.assertEqual(port.exchange(b"T", b"frame"), (b"F", b"encrypted response"))
            session.finish.assert_called_once_with(_reply(200))
        self.assert_http(port, 503)
        self.assert_http(port, 200)
        self.assertEqual([(item["protocol"], item["code"]) for item in port.attempts],
                         [("http", 200), ("dns", 0), ("https", 200), ("http", 503), ("http", 200)])
        validate_attempts(self.policy, {"complete": True, "attempts": list(map(_written, port.attempts))})

    def test_completed_and_prepared_http_attempts_bind_status_and_exact_response_bytes(self):
        port = ServicePort(self.policy, self.context)
        self.assert_http(port, 200)
        port.exchange(b"D", DNS)
        self.assert_http(port, 503)
        self.assert_http(port, 200)
        written = list(map(_written, port.attempts))
        validate_attempts(self.policy, {"complete": True, "attempts": written})
        for index in (0, 2, 3):
            prepared = [*written[:index], port.attempts[index]]
            validate_attempts(self.policy, {"complete": False, "attempts": prepared})
            with self.assertRaises(ValueError):
                validate_attempts(self.policy, {"complete": True, "attempts": prepared})
            other = 200 if written[index]["code"] == 503 else 503
            swapped = sha256(_reply(other)).hexdigest()
            for complete, attempts in ((True, written), (False, prepared)):
                for changes in ({"code": other}, {"response_sha256": swapped},
                                {"code": other, "response_sha256": swapped}):
                    changed = attempts.copy()
                    changed[index] = dict(changed[index], **changes)
                    with self.subTest(index=index, complete=complete, changed=changes), self.assertRaises(ValueError):
                        validate_attempts(self.policy, {"complete": complete, "attempts": changed})
