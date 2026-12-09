# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from hashlib import sha256
from pathlib import Path
from time import monotonic
from unittest.mock import patch

from chameleon.console_capture import ActiveConsolePrefix, LogIdentity
from chameleon.controller import Budget
from chameleon.simulation import HTTP_BODY
from chameleon.simulator_console import (
    MAX_SIMULATOR_STARTUP_BYTES,
    SimulatorConsoleError,
    find_simulator_readiness,
    poll_simulator_readiness,
)
from chameleon.simulator_readiness import (
    MAX_SIMULATOR_READINESS_BYTES,
    SIMULATOR_READINESS_PREFIX,
    decode_simulator_readiness,
    encode_simulator_readiness,
)
from chameleon.worlds import load_world


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class SimulatorConsoleTests(unittest.TestCase):
    def setUp(self):
        self.world = load_world(EXAMPLES / "custom.v1.json")
        body = HTTP_BODY.encode("ascii")
        http = f"HTTP/1.1 503 Service Unavailable\r\nContent-Length: {len(body)}\r\n\r\n".encode("ascii") + body
        self.frame = encode_simulator_readiness(self.world, dns_udp=None, dns_tcp=None, http=http)

    def test_returns_original_byte_locator_and_hash_of_full_prefix(self):
        before = b"\xffserial start\r\nkernel message\n"
        after = b"service log\nlast partial line"
        for frame in (self.frame, self.frame[:-1] + b"\r\n"):
            with self.subTest(frame_ending=frame[-2:]):
                prefix = before + frame + after
                result = find_simulator_readiness(prefix, world=self.world)
                self.assertIsNotNone(result)
                self.assertEqual(result.offset, len(before))
                self.assertEqual(result.length, len(frame))
                self.assertEqual(prefix[result.offset:result.offset + result.length], frame)
                self.assertEqual(result.prefix_sha256, sha256(prefix).hexdigest())
                self.assertEqual(result.readiness, decode_simulator_readiness(self.frame, world=self.world))

    def test_polls_one_run_until_the_frame_is_complete_and_carries_the_anchored_prefix(self):
        run_id = "a" * 32
        identity = LogIdentity(7, 19)
        pending = ActiveConsolePrefix(identity, len(self.frame) - 1, self.frame[:-1])
        final = ActiveConsolePrefix(identity, len(self.frame), self.frame)
        arguments = {
            "run_id": run_id, "world": self.world, "expected_identity": identity,
            "directory_identity": LogIdentity(7, 2), "owner_uid": 1500,
            "budget": Budget(run_id, monotonic() + 5),
        }
        with patch("chameleon.simulator_console.read_active_console_prefix", side_effect=(pending, final)) as read:
            first = poll_simulator_readiness(Path("/lab/startup.log"), **arguments)
            second = poll_simulator_readiness(Path("/lab/startup.log"), **arguments, previous=first)
        self.assertIsNone(first.ready)
        self.assertIsNone(read.call_args_list[0].kwargs["previous"])
        self.assertEqual(read.call_args_list[1].kwargs["previous"], pending)
        self.assertEqual(second.ready.prefix_sha256, sha256(self.frame).hexdigest())

    def test_poll_rejects_wrong_run_or_expired_budget_before_opening_the_console(self):
        identity = LogIdentity(7, 19)
        arguments = {
            "run_id": "a" * 32, "world": self.world, "expected_identity": identity,
            "directory_identity": LogIdentity(7, 2), "owner_uid": 1500,
        }
        with patch("chameleon.simulator_console.read_active_console_prefix") as read:
            with self.assertRaisesRegex(SimulatorConsoleError, "enrolled run"):
                poll_simulator_readiness(Path("/lab/startup.log"), **arguments, budget=Budget("b" * 32, monotonic() + 5))
            with self.assertRaises(TimeoutError):
                poll_simulator_readiness(Path("/lab/startup.log"), **arguments, budget=Budget("a" * 32, monotonic() - 1))
        read.assert_not_called()

    def test_only_lf_boundaries_and_start_of_prefix_are_markers(self):
        for leading in (b"diagnostic ", b" ", b"\r", b"\v", b"\x00"):
            with self.subTest(leading=leading):
                self.assertIsNone(find_simulator_readiness(leading + self.frame, world=self.world))
        self.assertEqual(find_simulator_readiness(self.frame, world=self.world).offset, 0)
        self.assertEqual(find_simulator_readiness(self.frame + b"embedded " + self.frame, world=self.world).offset, 0)

    def test_incomplete_first_frame_leaves_readiness_pending(self):
        for value in (b"", SIMULATOR_READINESS_PREFIX[:-1], SIMULATOR_READINESS_PREFIX, self.frame[:-1],
                      self.frame[:-1] + b"\r"):
            with self.subTest(value=value):
                self.assertIsNone(find_simulator_readiness(b"startup\n" + value, world=self.world))

    def test_rejects_invalid_framed_candidates_and_mismatched_world(self):
        for value in (SIMULATOR_READINESS_PREFIX + b"\n", SIMULATOR_READINESS_PREFIX + b"{}\n",
                      self.frame[:-1] + b"\r\r\n"):
            with self.subTest(value=value), self.assertRaisesRegex(SimulatorConsoleError, "invalid"):
                find_simulator_readiness(value + self.frame, world=self.world)
        other = load_world(EXAMPLES / "ghost-internet.v1.json")
        with self.assertRaisesRegex(SimulatorConsoleError, "invalid"):
            find_simulator_readiness(self.frame, world=other)

    def test_rejects_second_complete_invalid_or_unfinished_marker(self):
        for second in (self.frame, SIMULATOR_READINESS_PREFIX + b"{}\n", self.frame[:-1], SIMULATOR_READINESS_PREFIX):
            with self.subTest(second=second), self.assertRaisesRegex(SimulatorConsoleError, "multiple"):
                find_simulator_readiness(self.frame + b"service log\n" + second, world=self.world)

    def test_enforces_frame_bound_before_completing_an_unfinished_line(self):
        within = SIMULATOR_READINESS_PREFIX.ljust(MAX_SIMULATOR_READINESS_BYTES - 1, b"x")
        for pending in (within, within + b"\r"):
            with self.subTest(size=len(pending)):
                self.assertIsNone(find_simulator_readiness(pending, world=self.world))
        for oversized in (within + b"x", within + b"x\r", within + b"x\r\n"):
            with self.subTest(size=len(oversized)), self.assertRaisesRegex(SimulatorConsoleError, "frame exceeds"):
                find_simulator_readiness(oversized, world=self.world)

    def test_enforces_true_prefix_bound_without_truncation_or_coercion(self):
        exact = self.frame.ljust(MAX_SIMULATOR_STARTUP_BYTES, b"a")
        self.assertEqual(find_simulator_readiness(exact, world=self.world).prefix_sha256, sha256(exact).hexdigest())
        for invalid in (exact + b"\n", bytearray(self.frame), self.frame.decode("ascii")):
            with self.subTest(value_type=type(invalid)), self.assertRaisesRegex(SimulatorConsoleError, "bounded"):
                find_simulator_readiness(invalid, world=self.world)
