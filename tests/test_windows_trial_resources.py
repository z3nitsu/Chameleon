# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe synthetic trial storage and socket slots in two idle Linux children."""

from contextlib import ExitStack
from dataclasses import replace
import errno
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import windows_trial_resources as resources
from chameleon.controller import ContainmentRejected, RunCancelled
from chameleon.host_link_identity import _boot_id, _open_directory, _read_entry, pin_network_namespace
from chameleon.windows_export_writer import recheck_export_writer
from chameleon.windows_inspection_channels import OriginalChannels, inspect_windows_channels
from chameleon.windows_inspection_storage import InspectionStorage
from chameleon.windows_supervision import SupervisorEnrollment, _Process
from chameleon.windows_supervisor_arguments import TrialProviderLayout
from chameleon.windows_supervisor_sockets import preflight_sockets
from chameleon.windows_trial_hardware import TrialProfile
from chameleon.windows_trial_leases import TrialReservation
from chameleon.windows_trial_reservation import claim_trial_files
from chameleon.windows_trial_resources import TrialResources
from chameleon.windows_trial_transport import open_trial_transport
from test_windows_deployment import VM_UUID
from test_windows_inspection_channels import held_channels
import test_windows_restored_files as files
from test_windows_trial_reservation import prepared


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0 and os.uname().machine == "x86_64"
                     and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private trial resources opt-in")
class _TrialFixture(unittest.TestCase):
    def setUp(self):
        if any(entry.is_socket() for entry in Path("/proc/self/fd").iterdir()):
            self.skipTest("Controller test requires an otherwise socket-free process")

    def prepare(self, local, monitor, link, control, *, assigned=False):
        with patch.object(files.WindowsRestoredFileTests, "channel", side_effect=[monitor.fileno(), link.fileno()]):
            suite, options = prepared(self)
        self.binding = options["binding"]
        self.active = suite.fixture.registry / VM_UUID / "active.json"
        self.budget = budget = options["budget"]
        stack = self.enterContext(ExitStack())
        if assigned:
            self.transport = stack.enter_context(open_trial_transport(control_fd=control.fileno(), **options))
            restored = self.transport.restored
        else:
            restored = stack.enter_context(claim_trial_files(**options))
        proc = _open_directory(stack, "/proc")
        controller = _Process.hold(stack, proc, os.getpid())
        enrollment = SupervisorEnrollment(
            budget.run_id, restored.claim_sha256, "a" * 64, "b" * 64,
            controller.pid, controller.ticks, _boot_id(proc),
        )
        self.reservation_fd = restored.reservation_fd
        reservation = TrialReservation(
            stack, controller=controller, trials=options["trials"], registry=options["registry"],
            state_fd=restored.state_fd, reservation_fd=restored.reservation_fd, enrollment=enrollment,
            plan=options["binding"].expected()[1], budget=budget,
        )
        profile = restored.profile
        expected = tuple(os.fstat(s.fileno()).st_ino for s in (local, monitor, link, control))
        if assigned:
            self.layout = self.transport.layout
        else:
            # Unassigned cases reserve a distinct launch number without an export.
            writer = stack.enter_context(open(os.devnull, "wb")).fileno()
            self.layout = TrialProviderLayout(TrialProfile(profile, writer), restored.state_fd, control.fileno())
        self.resources = TrialResources(
            reservation, preflight_sockets(controller.directory, budget), expected, self.layout.profile.assignment,
        )
        return stack, proc

    def observe(self):
        return self.resources.observe(self.qemu, self.swtpm, self.layout, self.budget)

    def child(self, stack, proc, *slots, remap=None):
        script = "import os, signal; signal.alarm(12); "
        if remap is not None:
            source, target = remap
            slots = (*slots, source)
            script += f"os.dup2({source}, {target}); os.close({source}); "
        script += "os.write(1, b'R'); os.dup2(0, 1); signal.pause()"
        child = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", "-c", script], pass_fds=slots,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        stack.callback(child.stdout.close)
        stack.callback(child.wait, timeout=3)
        stack.callback(child.kill)
        self.assertTrue(select.select([child.stdout], [], [], 4)[0])
        self.assertEqual(child.stdout.read(1), b"R")
        self.assertTrue(select.select([child.stdout], [], [], 4)[0])
        self.assertEqual(child.stdout.read(1), b"")
        return _Process.hold(stack, proc, child.pid)


class TrialResourceTests(_TrialFixture):
    def setUp(self):
        super().setUp()
        local, monitor = (self.enterContext(s) for s in socket.socketpair(socket.AF_UNIX))
        link, control = (self.enterContext(s) for s in socket.socketpair(socket.AF_UNIX))
        stack, proc = self.prepare(local, monitor, link, control)
        profile = self.layout.profile.restored
        with ExitStack() as handoff:
            data, remote = (handoff.enter_context(s) for s in socket.socketpair(socket.AF_UNIX))
            self.swtpm = self.child(stack, proc, control.fileno(), remote.fileno(), self.layout.state_fd)
            self.qemu = self.child(stack, proc, monitor.fileno(), link.fileno(), data.fileno(),
                                    profile.code_fd, profile.vars_fd, profile.disk_fd)
        for endpoint in (monitor, link, control):
            endpoint.close()

    def test_stable_sample_and_replaced_active_marker(self):
        digest = self.observe()
        self.assertRegex(digest, r"^[0-9a-f]{64}\Z")
        self.assertEqual(self.observe(), digest)
        files.write(self.active.with_name("replacement"), self.active.read_bytes()).replace(self.active)
        with self.assertRaises(ContainmentRejected):
            self.observe()

    def test_swapped_monitor_and_tpm_slots_fail_on_first_sample(self):
        trial = self.layout.profile
        base = trial.restored
        swapped = replace(base, monitor_fd=base.tpm_fd, tpm_fd=base.monitor_fd)
        self.layout = replace(self.layout, profile=replace(trial, restored=swapped))
        with self.assertRaises(ContainmentRejected):
            self.observe()

    def test_preflight_requires_four_known_distinct_inode_numbers(self):
        local, monitor, link, control = self.resources.expected_inodes
        for pins in ((local, monitor, link), (local, monitor, link, link),
                     (local, monitor, link, True), (local, monitor, link, 2**32), (local, monitor, 1, control)):
            with self.subTest(pins=pins), self.assertRaises(ContainmentRejected):
                replace(self.resources, expected_inodes=pins)

    def test_lost_reservation_lock_invalidates_the_sample(self):
        import fcntl

        self.observe()
        fcntl.flock(self.reservation_fd, fcntl.LOCK_UN)
        with self.assertRaises(ContainmentRejected):
            self.observe()

    def test_writer_cannot_reuse_either_directory_lease_duplicate(self):
        for _, duplicate in self.resources.reservation.leases:
            with self.subTest(duplicate=duplicate):
                self.layout = replace(self.layout, profile=replace(self.layout.profile, writer_fd=duplicate))
                with self.assertRaises(ContainmentRejected):
                    self.observe()


@unittest.skipUnless(sys.platform == "linux" and tuple(map(int, os.uname().release.split(".")[:2])) >= (6, 10),
                     "Requires Linux 6.10+ for the sealed assignment")
class TrialBeforeQemuTests(_TrialFixture):
    def setUp(self):
        super().setUp()
        local, monitor = (self.enterContext(s) for s in socket.socketpair(socket.AF_UNIX))
        self.link, self.control = (self.enterContext(s) for s in socket.socketpair(socket.AF_UNIX))
        self.stack, self.proc = self.prepare(local, monitor, self.link, self.control, assigned=True)
        self.transport.recheck()

    def transfer(self, *extra, keep=False, missing=False, remap=None):
        slots = () if missing else (self.layout.control_fd,)
        # Retire the child before the transport, including when it holds a leaked writer.
        process = self.child(self.stack, self.proc, *slots, self.layout.state_fd, *extra, remap=remap)
        if not keep:
            self.control.close()
        return process

    def reject(self, process, error_type=ContainmentRejected):
        with self.assertRaises(error_type):
            self.transport.recheck_before_qemu(resources=self.resources, swtpm=process)
        with self.assertRaises(OSError) as error:
            os.fstat(self.layout.profile.writer_fd)
        self.assertEqual(error.exception.errno, errno.EBADF)

    def idle_samples(self, process, *states):
        # Change only the requested fields in stat. The process anchor and all
        # inherited descriptors are still checked against the live child.
        header, sep, tail = _read_entry(process.directory, "stat", 4096).rpartition(b") ")
        pending = iter(states)

        def read(parent, name, limit):
            if name != "stat":
                return _read_entry(parent, name, limit)
            self.assertEqual(parent, process.directory)
            state = next(pending)
            fields = tail.split()
            if state == b"changed":
                fields[0], fields[19] = b"S", str(process.ticks + 1).encode()
            else:
                fields[0] = state
            return header + sep + b" ".join(fields) + b"\n"

        self.enterContext(patch.object(resources, "_read_entry", side_effect=read))
        pause = self.enterContext(patch.object(resources, "sleep"))
        scan = self.enterContext(patch.object(TrialResources, "check_tpm_handoff",
                                             wraps=self.resources.check_tpm_handoff))
        return pause, scan

    def test_runnable_sample_resets_consecutive_idle_requirement(self):
        process = self.transfer()
        pause, scan = self.idle_samples(process, b"S", b"R", b"S", b"S")
        self.transport.recheck_before_qemu(resources=self.resources, swtpm=process)
        self.assertEqual(pause.call_count, 3)
        self.assertEqual([call.args[0] for call in pause.call_args_list], [0.025] * 3)
        self.assertEqual(scan.call_count, 2)

    def test_deadline_expires_during_idle_wait(self):
        process = self.transfer()
        pause, scan = self.idle_samples(process, b"S")
        with patch("chameleon.controller.monotonic", wraps=monotonic) as clock:
            # Expire the idle subdeadline while the enclosing trial still has time.
            pause.side_effect = lambda _: setattr(clock, "return_value", monotonic() + 5)
            self.reject(process, TimeoutError)
        pause.assert_called_once()
        scan.assert_not_called()

    def test_cancelled_during_idle_wait(self):
        process = self.transfer()
        cancel = Event()
        self.transport = replace(self.transport, _budget=replace(self.budget, cancellation=cancel))
        pause, scan = self.idle_samples(process, b"S")
        pause.side_effect = lambda _: cancel.set()
        self.reject(process, RunCancelled)
        pause.assert_called_once()
        scan.assert_not_called()

    def reject_second_sample(self, state):
        process = self.transfer()
        pause, scan = self.idle_samples(process, b"S", state)
        self.reject(process)
        pause.assert_called_once()
        scan.assert_not_called()

    def test_stopped_child_aborts_idle_wait(self):
        self.reject_second_sample(b"T")

    def test_malformed_stat_aborts_idle_wait(self):
        self.reject_second_sample(b"SS")

    def test_changed_start_ticks_abort_idle_wait(self):
        self.reject_second_sample(b"changed")

    def test_failed_descriptor_scan_never_restarts_idle_wait(self):
        process = self.transfer(self.layout.profile.restored.disk_fd)
        pause, scan = self.idle_samples(process, b"S", b"S")
        self.reject(process)
        pause.assert_called_once()
        scan.assert_called_once()

    def test_disappearing_descriptor_aborts_without_rescanning(self):
        process = self.transfer()
        pause, scan = self.idle_samples(process, b"S", b"S")
        with patch.object(resources, "_inventory", side_effect=FileNotFoundError) as inventory:
            self.reject(process)
        pause.assert_called_once()
        scan.assert_called_once()
        inventory.assert_called_once()

    def test_control_transferred_and_state_borrowed_without_qemu(self):
        process = self.transfer()
        for _ in range(2):
            self.assertIsNone(self.transport.recheck_before_qemu(resources=self.resources, swtpm=process))
        with self.assertRaises(BlockingIOError):
            os.read(self.transport.reader, 1)

    def test_controller_cannot_keep_control(self):
        self.reject(self.transfer(keep=True))

    def test_missing_control(self):
        self.reject(self.transfer(missing=True))

    def test_wrong_socket_in_control_slot(self):
        self.reject(self.transfer(remap=(self.link.fileno(), self.layout.control_fd)))

    def test_changed_generation(self):
        process = self.transfer()
        self.reject(replace(process, ticks=process.ticks + 1))

    def test_swapped_monitor_and_link_enrollment(self):
        local, monitor, link, control = self.resources.expected_inodes
        self.resources = replace(self.resources, expected_inodes=(local, link, monitor, control))
        self.reject(self.transfer())

    def test_disk_leaked_to_tpm(self):
        self.reject(self.transfer(self.layout.profile.restored.disk_fd))

    def test_reservation_leaked_to_tpm(self):
        self.reject(self.transfer(self.reservation_fd))

    def test_duplicate_state_leaked_to_tpm(self):
        duplicate = os.dup(self.layout.state_fd)
        self.addCleanup(os.close, duplicate)
        self.reject(self.transfer(duplicate))

    def test_assignment_leaked_to_tpm(self):
        self.reject(self.transfer(self.layout.profile.assignment.fd))

    def test_writer_leaked_to_tpm(self):
        self.reject(self.transfer(self.layout.profile.writer_fd))
        with self.assertRaises(BlockingIOError):
            os.read(self.transport.reader, 1)

    def reject_state(self, path, same_inode):
        state = self.layout.state_fd
        with ExitStack() as handoff:
            other = _open_directory(handoff, path, parent=state)
            self.assertIs(os.path.samestat(os.fstat(state), os.fstat(other)), same_inode)
            process = self.transfer(remap=(other, state))
        self.reject(process)

    def test_reopened_state_in_same_slot(self):
        self.reject_state(".", True)

    def test_other_directory_in_state_slot(self):
        self.reject_state("..", False)


class TrialPeerTests(_TrialFixture):
    @unittest.skipUnless(os.environ.get("CHAMELEON_TEST_WINDOWS_PEERS") == "1", "Requires private UNIX_DIAG opt-in")
    def test_reciprocal_pairs_match_the_independent_resource_sample(self):
        self.verify_pairs(assigned=False)

    @unittest.skipUnless(sys.platform == "linux" and os.environ.get("CHAMELEON_TEST_WINDOWS_PEERS") == "1"
                         and tuple(map(int, os.uname().release.split(".")[:2])) >= (6, 10),
                         "Requires private UNIX_DIAG and sealed assignments")
    def test_enrolled_assignment_survives_peer_and_outside_observations(self):
        self.verify_pairs(assigned=True)

    def verify_pairs(self, *, assigned):
        namespace = self.enterContext(pin_network_namespace())
        slots = SimpleNamespace()

        def enroll(local, monitor, link, control):
            self.prepare(local, monitor, link, control, assigned=assigned)
            base = self.layout.profile.restored
            slots.code_fd, slots.vars_fd, slots.disk_fd = base.code_fd, base.vars_fd, base.disk_fd
            slots.state_fd = self.layout.state_fd
            if assigned:
                self.transport.recheck()
                slots.assignment = self.layout.profile.assignment
                slots.writer_fd = self.layout.profile.writer_fd
            self.original = OriginalChannels.observe(
                namespace, local, monitor, link, control, self.budget, operator_authorized=True,
            )

        with held_channels(self, "storage", before_handoff=enroll, storage=slots) as held, ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            self.qemu = _Process.hold(stack, proc, held["qemu_pid"])
            self.swtpm = _Process.hold(stack, proc, held["tpm_pid"])
            if assigned:
                handoff = self.transport.handoff(provider_pid=self.qemu.pid, provider_start_ticks=self.qemu.ticks)
                self.assertEqual(handoff.reader, self.transport.reader)
                del slots.writer_fd
            digest = self.observe()
            proof = inspect_windows_channels(
                **held, namespace=namespace, budget=self.budget, operator_authorized=True, verify_threads=True,
                profiles=None, storage=InspectionStorage(**vars(slots)),
            )
            local = held["controller"]

            def confirm(current, pin=digest):
                return self.resources.confirm_channels(
                    self.qemu, self.swtpm, self.layout, self.budget, controller=local, original=self.original,
                    current=current, previous=None, observed_sha256=pin,
                )

            self.assertIsNone(confirm(proof))
            if assigned:
                recheck_export_writer(handoff, observed_sha256=handoff.handoff_sha256,
                                      budget=self.budget, operator_authorized=True)
                rows = tuple(row for row in proof.storage[0] if row[0] != slots.assignment.fd)
                self.assertEqual(len(rows), len(proof.storage[0]) - 1)
                with self.assertRaises(ContainmentRejected):
                    confirm(replace(proof, storage=(rows, proof.storage[1])))
                with self.assertRaises(ContainmentRejected):
                    replace(self.resources, assignment=None).observe(
                        self.qemu, self.swtpm, self.layout, self.budget,
                    )
            with self.assertRaises(ContainmentRejected):
                confirm(proof, "0" * 64)
            for field, changed in (
                ("generations", proof.generations[::-1]), ("storage", proof.storage[::-1]),
                ("threads", proof.threads[:1]), ("threads", proof.threads[::-1]),
                ("storage", proof.storage[:1]), ("data_slots", proof.data_slots[:1]),
                ("data_slots", (held["monitor_fd"], proof.data_slots[1])),
                ("data", replace(proof.data, namespace_cookie=proof.data.namespace_cookie + 1)),
                ("data", replace(proof.data, peer=replace(proof.data.peer, cookie=proof.monitor.peer.cookie))),
            ):
                with self.subTest(field=field), self.assertRaises(ContainmentRejected):
                    confirm(replace(proof, **{field: changed}))
            self.assertEqual(self.observe(), digest)
