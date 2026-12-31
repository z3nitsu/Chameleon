# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe private trial reservations held by the test process without starting a provider."""

from contextlib import ExitStack, contextmanager
from dataclasses import replace
import os
from pathlib import PurePosixPath
import sys
import unittest

from chameleon.controller import ContainmentRejected
from chameleon.host_link_identity import _boot_id, _open_directory
from chameleon.windows_machine import _retired_name
from chameleon.windows_supervision import SupervisorEnrollment, _Process
from chameleon.windows_trial_leases import TrialReservation
from chameleon.windows_trial_reservation import claim_trial_files
from test_windows_deployment import VM_UUID
from test_windows_restored_files import MARKER, write
from test_windows_trial_reservation import prepared


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0 and os.uname().machine == "x86_64"
                     and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private lease observation opt-in")
class TrialLeaseTests(unittest.TestCase):
    @contextmanager
    def held(self):
        suite, options = prepared(self)
        budget = options["budget"]
        with claim_trial_files(**options) as restored, ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            controller = _Process.hold(stack, proc, os.getpid())
            enrollment = SupervisorEnrollment(
                budget.run_id, restored.claim_sha256, "a" * 64, "b" * 64,
                controller.pid, controller.ticks, _boot_id(proc),
            )
            args = dict(
                controller=controller, trials=options["trials"], registry=options["registry"],
                state_fd=restored.state_fd, reservation_fd=restored.reservation_fd, enrollment=enrollment,
                plan=options["binding"].expected()[1], budget=budget,
            )
            yield stack, args, suite.fixture.state, suite.fixture.registry / VM_UUID

    def test_witness_tracks_the_claimed_copy_without_consuming_controller_leases(self):
        with self.held() as (stack, args, state, slot):
            active = slot / "active.json"
            original = active.read_bytes()
            before = state.stat()
            with ExitStack() as observation:
                witness = TrialReservation(observation, **args)
                self.assertEqual(witness.state, PurePosixPath(state))
                self.assertEqual(witness.state_identity, (before.st_dev, before.st_ino))
                witness.check(args["budget"])
            TrialReservation(stack, **args).check(args["budget"])
            self.assertEqual(active.read_bytes(), original)

    def test_rejects_unrelated_descriptors_and_wrong_enrollment(self):
        with self.held() as (holding, args, state, slot):
            pin = args["enrollment"]
            for change in (
                {"state_fd": False}, {"reservation_fd": False},
                {"state_fd": _open_directory(holding, str(state))},
                {"reservation_fd": _open_directory(holding, str(slot))},
                {"state_fd": args["reservation_fd"], "reservation_fd": args["state_fd"]},
                {"enrollment": replace(pin, claim_sha256="0" * 64)},
                {"enrollment": replace(pin, controller_start_ticks=pin.controller_start_ticks + 1)},
            ):
                with self.subTest(change=change), ExitStack() as stack, self.assertRaises(ContainmentRejected):
                    TrialReservation(stack, **(args | change)).check(args["budget"])

    def test_dropped_directory_lock_is_not_reacquired_by_the_observer(self):
        import fcntl

        for key in ("state_fd", "reservation_fd"):
            with self.subTest(key=key), self.held() as (stack, args, state, slot):
                witness = TrialReservation(stack, **args)
                fcntl.flock(args[key], fcntl.LOCK_SH | fcntl.LOCK_NB)
                with self.assertRaises(ContainmentRejected):
                    witness.check(args["budget"])
                fcntl.flock(args[key], fcntl.LOCK_UN)
                with self.assertRaises(ContainmentRejected):
                    witness.check(args["budget"])
                directory = _open_directory(stack, str(state if key == "state_fd" else slot))
                fcntl.flock(directory, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(ContainmentRejected):
                    witness.check(args["budget"])

    def test_reopening_and_relocking_the_same_directory_in_the_same_slot_fails(self):
        import fcntl

        for key in ("state_fd", "reservation_fd"):
            with self.subTest(key=key), self.held() as (stack, args, state, slot):
                witness = TrialReservation(stack, **args)
                original = args[key]
                with ExitStack() as scratch:
                    replacement = _open_directory(scratch, str(state if key == "state_fd" else slot))
                    fcntl.flock(original, fcntl.LOCK_UN)
                    fcntl.flock(replacement, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    os.dup2(replacement, original, inheritable=False)
                with self.assertRaises(ContainmentRejected):
                    witness.check(args["budget"])

    def test_rejects_replaced_directories_identical_marker_or_retirement(self):
        for fault in ("state", "slot", "marker", "active", "retired", "conflict"):
            with self.subTest(fault=fault), self.held() as (stack, args, state, slot):
                witness = TrialReservation(stack, **args)
                active = slot / "active.json"
                record = active.read_bytes()
                retired = slot / _retired_name(args["budget"].run_id)
                if fault == "retired":
                    active.rename(retired)
                elif fault == "conflict":
                    write(retired, record)
                elif fault in ("marker", "active"):
                    target = state / MARKER if fault == "marker" else active
                    mode = 0o400 if fault == "marker" else 0o600
                    write(target.with_name("replacement"), target.read_bytes(), mode).replace(target)
                else:
                    directory = state if fault == "state" else slot
                    directory.rename(directory.with_name("preserved"))
                    directory.mkdir(mode=0o700)
                    if fault == "slot":
                        write(active, record)
                with self.assertRaises(ContainmentRejected):
                    witness.check(args["budget"])
