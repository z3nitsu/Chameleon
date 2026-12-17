# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the recorded Linux monotonic clock across independent commands."""

from dataclasses import asdict
import json
from pathlib import Path
import subprocess
import sys
from time import monotonic_ns
import unittest
from unittest.mock import patch
from uuid import UUID

from chameleon.config import ConfigurationError
from chameleon.host_clock import HostClock, HostClockSample
from chameleon.link_topology import NetworkNamespaceIdentity


_BOOT = "67fd485e-e51e-498d-babe-67303dc02d58"


class HostClockTests(unittest.TestCase):
    def test_an_unreadable_clock_cannot_fall_back_to_a_timestamp(self):
        with patch.object(HostClock, "current", side_effect=PermissionError), patch("chameleon.host_clock.monotonic_ns") as tick:
            with self.assertRaises(ConfigurationError):
                HostClockSample.current(_BOOT)
            tick.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux", "requires Linux procfs and time namespace")
    def test_host_clock_matches_an_independent_process_in_the_same_namespace(self):
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text("ascii").strip()
        namespace = Path("/proc/thread-self/ns/time").stat()
        network = Path("/proc/thread-self/ns/net").stat()
        first = HostClockSample.current(boot_id)
        first.clock.require_link_scope(NetworkNamespaceIdentity(boot_id=boot_id, device=network.st_dev, inode=network.st_ino))
        with self.assertRaises(ConfigurationError):
            first.clock.require_link_scope(NetworkNamespaceIdentity(
                boot_id=boot_id, device=namespace.st_dev, inode=namespace.st_ino,
            ))
        code = """
import json, sys
from dataclasses import asdict
sys.path.insert(0, sys.argv[1])
from chameleon.host_clock import HostClockSample
print(json.dumps(asdict(HostClockSample.current(sys.argv[2]))))
"""
        before = monotonic_ns()
        child = subprocess.run(
            [sys.executable, "-IB", "-c", code, str(Path(__file__).resolve().parents[1]), boot_id],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=True,
        )
        after = monotonic_ns()
        last = HostClockSample.current(boot_id)
        observed = HostClockSample.decode(json.loads(child.stdout), boot_id)
        self.assertEqual(first.clock, HostClock(boot_id, namespace.st_dev, namespace.st_ino))
        self.assertEqual(observed.clock, first.clock)
        self.assertEqual(last.clock, first.clock)
        self.assertTrue(first.observed_at_ns <= before <= observed.observed_at_ns <= after <= last.observed_at_ns)
        other_boot = str(UUID(int=UUID(boot_id).int ^ 1))
        with self.assertRaises(ConfigurationError):
            HostClockSample.current(other_boot)
        with self.assertRaises(ConfigurationError):
            HostClockSample.decode(asdict(observed), other_boot)
