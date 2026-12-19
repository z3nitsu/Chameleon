# SPDX-License-Identifier: GPL-3.0-or-later
"""Independent controllers share a kernel-backed admission budget."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
from selectors import DefaultSelector, EVENT_READ
from subprocess import PIPE, Popen
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import patch

from chameleon import application_leases as leases
from chameleon.application_group import capacity_report
from chameleon.application_recovery import lock_root
from chameleon.application_storage import journal_capacity
from chameleon.config import ConfigurationError


@unittest.skipUnless(sys.platform == "linux" and os.geteuid(), "unprivileged Linux operator required")
class GuestReservationTests(unittest.TestCase):
    def setUp(self):
        self.pool = Path(self.enterContext(TemporaryDirectory(dir="/tmp")))
        self.enterContext(patch.object(leases, "pool_path", return_value=self.pool))
        self.enterContext(patch("chameleon.application_capacity.shared_capacity",
                                return_value={"estimated_max_guests": 3}))

    def test_concurrent_claims_are_all_or_nothing(self):
        barrier = Barrier(2)
        owners = [self.enterContext(ExitStack()) for _ in range(2)]

        def acquire(owner):
            barrier.wait(timeout=3)
            try:
                leases.GuestReservations().claim(owner, 2)
            except ConfigurationError:
                return False
            return True

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(acquire, owners))
        self.assertCountEqual(results, [True, False])
        self.assertEqual(leases.GuestReservations().other_guests(), 2)
        leases.GuestReservations().claim(owners[results.index(False)], 1)
        self.assertEqual(leases.GuestReservations().other_guests(), 3)
        for owner in owners:
            owner.close()
        self.assertEqual(leases.GuestReservations().other_guests(), 0)

    def test_journal_operations_cannot_use_reservation_directories(self):
        slot = self.pool / "0"
        slot.mkdir(mode=0o700)
        with patch("chameleon.application_storage.pool_path", return_value=self.pool), \
                patch("chameleon.application_recovery.pool_path", return_value=self.pool):
            for root in (self.pool, slot):
                with self.assertRaises(ConfigurationError):
                    journal_capacity([root])
                with self.assertRaises(ConfigurationError), ExitStack() as owner:
                    lock_root(owner, root)

    def test_unknown_slot_identity_and_unsafe_permissions_fail_closed(self):
        original = self.pool / "0"
        original.symlink_to(self.pool)
        with self.assertRaises(ConfigurationError):
            leases.GuestReservations().other_guests()
        original.unlink()
        original.mkdir(mode=0o700)
        original.chmod(0o755)
        with self.assertRaises(ConfigurationError), ExitStack() as owner:
            leases.GuestReservations().claim(owner, 1)
        original.chmod(0o700)
        with ExitStack() as owner:
            group = leases.GuestReservations()
            group.claim(owner, 1)
            original.rename(self.pool / "previous")
            original.mkdir(mode=0o700)
            with self.assertRaises(ConfigurationError):
                group.other_guests()

    def test_controller_death_releases_only_its_group(self):
        script = """
from contextlib import ExitStack
from pathlib import Path
import sys
from chameleon import application_leases as leases
leases.pool_path = lambda uid: Path('/tmp') / sys.argv[1]
leases.check_capacity = lambda count: None
with ExitStack() as owner:
    leases.GuestReservations().claim(owner, 2)
    print('ready', flush=True)
    sys.stdin.read()
"""
        with ExitStack() as owner:
            here = leases.GuestReservations()
            here.claim(owner, 1)
            with Popen([sys.executable, "-B", "-c", script, self.pool.name],
                       stdin=PIPE, stdout=PIPE, cwd=Path(__file__).resolve().parents[1]) as peer:
                try:
                    with DefaultSelector() as ready:
                        ready.register(peer.stdout, EVENT_READ)
                        self.assertTrue(ready.select(timeout=10))
                    self.assertEqual(peer.stdout.readline(), b"ready\n")
                    self.assertEqual(here.other_guests(), 2)
                    self.assertEqual(leases.GuestReservations().other_guests(), 3)
                finally:
                    peer.kill()
                    peer.wait(timeout=5)
            self.assertEqual(here.other_guests(), 0)
            self.assertEqual(leases.GuestReservations().other_guests(), 1)
        self.assertEqual(leases.GuestReservations().other_guests(), 0)

    def test_capacity_observation_creates_no_slots_and_accounts_for_peers(self):
        self.assertEqual(leases.GuestReservations().other_guests(), 0)
        self.assertFalse(list(self.pool.iterdir()))
        with ExitStack() as owner, patch("chameleon.application_group.shared_capacity",
                                         return_value={"estimated_max_guests": 3}):
            leases.GuestReservations().claim(owner, 2)
            with TemporaryDirectory() as runs:
                report = capacity_report(Path(runs))
            self.assertEqual(report["reserved_guests"], 2)
            self.assertEqual(report["estimated_max_guests"], 1)
            self.assertEqual(report["journal"]["filesystems"][0]["reserved_guests"], 2)
