# SPDX-License-Identifier: GPL-3.0-or-later
"""Readiness records are bound to exact enrolled routes and original console bytes."""

import unittest
from dataclasses import replace
from hashlib import sha256

from chameleon.guest_route_enrollment import ScopedGuestRoutes
from chameleon.scoped_route_probe_console import (
    MAX_ROUTE_PROBE_CONSOLE_BYTES, ScopedRouteProbeConsoleError, expected_scoped_route_readiness,
    verify_scoped_route_probe_console,
)


ROUTES = ScopedGuestRoutes("b" * 64, "analysis-1", "02:00:00:00:00:48", "10.72.8.12", ("198.51.100.9",))
PREFIX = b"CHAMELEON_SCOPED_ROUTES READY "


class ScopedRouteProbeConsoleTests(unittest.TestCase):
    def setUp(self):
        self.frame = expected_scoped_route_readiness(ROUTES)

    def verify(self, raw, *, routes=ROUTES):
        return verify_scoped_route_probe_console(raw, routes=routes)

    def test_single_canonical_record_preserves_original_locator_and_hash(self):
        routes_digest = sha256(ROUTES.canonical_json).hexdigest()
        expected = (
            f'{{"destination_count":1,"environment_sha256":"{ROUTES.environment_sha256}","machine_id":"analysis-1",'
            f'"routes_sha256":"{routes_digest}","version":1}}\n'
        ).encode("ascii")
        self.assertEqual(self.frame, PREFIX + expected)
        before = b"\xfffirmware\r\n[    0.1] kernel\nquoted marker: " + self.frame
        after = b"[    0.3] poweroff\nlast bounded partial log"
        for frame in (self.frame, self.frame[:-1] + b"\r\n"):
            with self.subTest(ending=frame[-2:]):
                raw = before + frame + after
                observed = self.verify(raw)
                self.assertEqual((observed.offset, observed.length), (len(before), len(frame)))
                self.assertEqual(raw[observed.offset:observed.offset + observed.length], frame)
                self.assertEqual(observed.console_sha256, sha256(raw).hexdigest())
                self.assertEqual(observed.routes_sha256, routes_digest)

    def test_rejects_missing_markers_midline_markers_and_unfinished_frames(self):
        for raw in (b"", b"kernel\n", b"copied message: " + self.frame, b"kernel\r" + self.frame,
                    b" " + self.frame, b"kernel\n" + PREFIX, self.frame[:-1], self.frame[:-1] + b"\r"):
            with self.subTest(raw=raw), self.assertRaises(ScopedRouteProbeConsoleError):
                self.verify(raw)

    def test_rejects_duplicate_or_malformed_marker_even_after_a_valid_record(self):
        for other in (self.frame, self.frame[:-1] + b"\r\n", self.frame[:-1],
                      PREFIX + b"{}\n", PREFIX, PREFIX[:14], PREFIX.replace(b"READY", b"WAIT") + b"\n",
                      self.frame[:-1] + b"\r\r\n"):
            with self.subTest(frame=other), self.assertRaises(ScopedRouteProbeConsoleError):
                self.verify(self.frame + b"kernel line\n" + other)
        with self.assertRaises(ScopedRouteProbeConsoleError):
            self.verify(PREFIX + b"{}\n" + self.frame)

    def test_rejects_foreign_enrollment_and_changed_or_noncanonical_marker_fields(self):
        for changed in (
            replace(ROUTES, destinations=("198.51.100.10",)), replace(ROUTES, environment_sha256="c" * 64),
            replace(ROUTES, machine_id="analysis-2"),
        ):
            with self.subTest(changed=changed), self.assertRaises(ScopedRouteProbeConsoleError):
                self.verify(self.frame, routes=changed)
        for changed in (
            self.frame.replace(b'"destination_count":1', b'"destination_count":true'),
            self.frame.replace(b'"version":1', b'"version":1,"version":1'),
            self.frame.replace(b'"version":1', b'"version":1,"unknown":0'),
            self.frame.replace(b'"version":1', b'"version": 1'), self.frame[:-1] + b" \n",
        ):
            with self.subTest(changed=changed), self.assertRaises(ScopedRouteProbeConsoleError):
                self.verify(changed)

    def test_accepts_the_exact_console_limit_and_refuses_overflow_or_nonbytes(self):
        self.assertEqual(MAX_ROUTE_PROBE_CONSOLE_BYTES, 131072)
        lines, remainder = divmod(MAX_ROUTE_PROBE_CONSOLE_BYTES - len(self.frame), 2)
        padding = b"k\n" * lines + b"\n" * remainder
        exact = padding + self.frame
        self.assertEqual(self.verify(exact).offset, len(padding))
        for raw in (exact + b"x", bytearray(self.frame), memoryview(self.frame), self.frame.decode("ascii")):
            with self.subTest(kind=type(raw).__name__, size=len(raw)), self.assertRaises(ScopedRouteProbeConsoleError):
                self.verify(raw)


if __name__ == "__main__":
    unittest.main()
