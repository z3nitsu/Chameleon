# SPDX-License-Identifier: GPL-3.0-or-later
"""Scripted QMP admission for a restored Windows disk with no installation media."""

from dataclasses import asdict, FrozenInstanceError, replace
from pathlib import Path
from threading import Event
import unittest
from unittest.mock import patch

from chameleon.qemu_monitor import QmpMonitorError, open_installer_monitor, open_restored_monitor
from chameleon.windows_installer import RestoredProfile

import test_qemu_monitor as qmp
from test_windows_installer import inventory, profile


def restored():
    values = asdict(profile())
    for key in ("media_bytes", "media_fd", "answer"):
        del values[key]
    return RestoredProfile(**values)


def inspect(peer, *, fault=None, ready=None):
    peer.status("prelaunch")
    replies = inventory()
    if fault != "optical":
        # The installer fixture ends in the DVD and its raw/file node pair.
        replies["query-block"].pop()
        del replies["query-named-block-nodes"][-2:]
    if fault == "nic":
        replies["query-rx-filter"].append({"name": "net0"})
    for command, result in replies.items():
        peer.reply(peer.command(command), result)
    if fault is None:
        request = peer.command("query-status")
        if ready is not None:
            ready.set()
        peer.reply(request, {"running": False, "status": "prelaunch"})


class RestoredMonitorTests(unittest.TestCase):
    budget = qmp.QmpMonitorTests.budget
    script = qmp.QmpMonitorTests.script

    def open(self, channel, *, opener=open_restored_monitor, machine=None, authorized=True):
        return opener(channel, profile=restored() if machine is None else machine, expected_version=qmp.VERSION,
                      budget=self.budget(), operator_authorized=authorized)

    def test_frozen_deployment_binding_and_disk_only_boot(self):
        p = restored()
        self.assertTrue({"media_fd", "media_bytes", "answer"}.isdisjoint(asdict(p)))
        with self.assertRaises(FrozenInstanceError):
            p.disk_fd = 11
        with self.assertRaises(ValueError):
            replace(p, disk_fd=p.code_fd)
        plan = {
            "vm_uuid": p.vm_uuid, "machine": p.machine, "memory_mib": p.memory_mib,
            "vcpus": p.vcpus, "disk_bytes": p.disk_bytes,
            "inputs": {"media": {"bytes": profile().media_bytes}, "uefi_code": {"bytes": p.code_bytes},
                       "uefi_vars": {"bytes": p.vars_bytes}},
        }
        path, pin = Path("deployment.json"), "1" * 64
        with patch("chameleon.windows_installer.read_deployment", return_value={"deployment": plan}) as read:
            self.assertEqual(RestoredProfile.from_deployment(
                path, pin, code_fd=7, vars_fd=8, disk_fd=9, monitor_fd=4, tpm_fd=6,
            ), p)
            read.assert_called_once_with(path, pin)
        args = p.qemu_arguments()
        self.assertEqual(args[:3], ("-S", "-nodefaults", "-no-user-config"))
        self.assertEqual([args[i + 1] for i, arg in enumerate(args) if arg == "-drive"], [
            "if=pflash,unit=0,format=raw,readonly=on,file=/proc/self/fd/7",
            "if=pflash,unit=1,format=raw,file=/proc/self/fd/8",
            "if=none,id=osdisk,format=raw,file=/proc/self/fd/9",
        ])
        self.assertCountEqual([args[i + 1] for i, arg in enumerate(args) if arg == "-device"], [
            "VGA,id=video,addr=02.0", "tpm-crb,tpmdev=soft",
            "ide-hd,id=system,bus=ide.0,drive=osdisk,bootindex=1",
        ])
        self.assertEqual([args[i + 1] for i, arg in enumerate(args) if arg == "-nic"], ["none"])
        self.assertTrue(set(args).isdisjoint({"-net", "-netdev", "-cdrom", "-virtfs", "-fsdev"}))
        self.assertFalse(any("ide-cd" in arg or "cdrom" in arg for arg in args))

    def test_authorized_resume_rechecks_every_device_then_host_before_one_continue(self):
        checked, approved = Event(), Event()

        def scenario(peer):
            peer.negotiate()
            inspect(peer)
            inspect(peer, ready=checked)
            request = peer.command("cont")
            self.assertTrue(approved.is_set())
            peer.reply(request)
            peer.status("running", True)
            peer.expect_closed()

        def approve():
            self.assertTrue(checked.is_set())
            self.assertFalse(approved.is_set())
            approved.set()
            return True

        with self.script(scenario, fragment_reads=True) as channel, self.open(channel) as monitor:
            monitor.resume_paused(self.budget(), before_continue=approve)
            self.assertTrue(monitor.query_status(self.budget()).running)
            with self.assertRaises(QmpMonitorError):
                monitor.resume_paused(self.budget(), before_continue=approve)

    def test_paused_quit_rejects_conflicting_events_even_after_a_host_shutdown(self):
        def event(name, **data):
            return qmp.wire({"event": name, "timestamp": {"seconds": 2, "microseconds": 3}, "data": data})

        shutdown = event("SHUTDOWN", guest=False, reason="host-qmp-quit")
        for events in (
            event("RESUME"), event("STOP"), event("RESET"), event("DEVICE_DELETED"),
            event("SHUTDOWN", guest=True, reason="guest-shutdown"),
            event("SHUTDOWN", guest=False, reason="host-signal"),
            event("SHUTDOWN", guest=0, reason="host-qmp-quit"), event("SHUTDOWN"),
            shutdown + event("RESUME"), shutdown + shutdown,
        ):
            def scenario(peer):
                peer.negotiate()
                inspect(peer)
                identifier = peer.command("quit")
                peer.send(events + qmp.wire({"return": {}, "id": identifier}))
                peer.expect_closed()

            with self.subTest(events=events), self.script(scenario, fragment_reads=True) as channel:
                with self.open(channel) as monitor:
                    with self.assertRaises(QmpMonitorError):
                        monitor.request_quit(self.budget())
                    with self.assertRaises(QmpMonitorError):
                        monitor.query_status(self.budget())

    def test_quiet_paused_quit_accepts_ack_and_rejects_pending_partial_event(self):
        for pending in (False, True):
            sent = Event()

            def scenario(peer):
                peer.negotiate()
                inspect(peer)
                request = peer.command("query-status")
                peer.send(qmp.wire({"return": {"running": False, "status": "prelaunch"}, "id": request})
                          + (b'{"event":"RES' if pending else b""))
                sent.set()
                if not pending:
                    peer.reply(peer.command("quit"))
                peer.expect_closed()

            with self.subTest(pending=pending), self.script(scenario) as channel, self.open(channel) as monitor:
                self.assertEqual(monitor.query_status(self.budget()).status, "prelaunch")
                self.assertTrue(sent.wait(1))
                if pending:
                    with self.assertRaises(QmpMonitorError):
                        monitor.request_quit(self.budget())
                else:
                    monitor.request_quit(self.budget())

    def test_authorized_continue_accepts_resume_event_and_running_status(self):
        def scenario(peer):
            peer.negotiate()
            inspect(peer)
            inspect(peer)
            identifier = peer.command("cont")
            peer.send(qmp.wire({"event": "RESUME", "timestamp": {"seconds": 2, "microseconds": 3}}))
            peer.reply(identifier)
            peer.status("running", True)
            peer.reply(peer.command("quit"))
            peer.expect_closed()

        with self.script(scenario) as channel, self.open(channel) as monitor:
            monitor.resume_paused(self.budget(), before_continue=lambda: True)
            self.assertTrue(monitor.query_status(self.budget()).running)
            monitor.request_quit(self.budget())

    def test_prelaunch_status_cannot_silently_transition_before_retirement(self):
        for state in ("running", "paused", "shutdown"):
            def scenario(peer):
                peer.negotiate()
                inspect(peer)
                peer.status(state, state == "running")
                peer.expect_closed()

            with self.subTest(state=state), self.script(scenario) as channel, self.open(channel) as monitor:
                with self.assertRaises(QmpMonitorError):
                    monitor.query_status(self.budget())

    def test_changed_optical_or_network_inventory_prevents_host_gate_and_resume(self):
        for fault in ("optical", "nic"):
            called = Event()

            def scenario(peer):
                peer.negotiate()
                inspect(peer)
                inspect(peer, fault=fault)
                peer.expect_closed()

            with self.subTest(fault=fault), self.script(scenario) as channel, self.open(channel) as monitor:
                with self.assertRaises(QmpMonitorError):
                    monitor.resume_paused(self.budget(), before_continue=called.set)
                self.assertFalse(called.is_set())

    def test_operator_authorization_and_explicit_positive_host_result_are_required(self):
        with self.script(lambda peer: peer.expect_closed()) as channel, self.assertRaises(QmpMonitorError):
            with self.open(channel, authorized=False):
                self.fail("unauthorized monitor")

        for callback in (None, lambda: False, lambda: 1):
            def scenario(peer):
                peer.negotiate()
                inspect(peer)
                if callback is not None:
                    inspect(peer)
                peer.expect_closed()

            with self.subTest(callback=callback), self.script(scenario) as channel, self.open(channel) as monitor:
                with self.assertRaises(QmpMonitorError):
                    monitor.resume_paused(self.budget(), before_continue=callback)

    def test_device_event_during_capabilities_prevents_either_profile(self):
        def scenario(peer):
            peer.greeting()
            identifier = peer.command("qmp_capabilities")
            peer.send(qmp.wire({"event": "DEVICE_DELETED", "timestamp": {"seconds": 1, "microseconds": 0}})
                      + qmp.wire({"return": {}, "id": identifier}))
            peer.expect_closed()

        for opener, machine in ((open_restored_monitor, restored()), (open_installer_monitor, profile())):
            with self.subTest(opener=opener), self.script(scenario) as channel:
                with self.assertRaises(QmpMonitorError), self.open(channel, opener=opener, machine=machine):
                    self.fail("event during negotiation was ignored")

    def test_profile_types_cannot_be_interchanged_or_subclassed(self):
        class Derived(RestoredProfile):
            pass

        def scenario(peer):
            peer.negotiate()
            peer.expect_closed()

        for opener, machine in ((open_installer_monitor, restored()), (open_restored_monitor, profile()),
                                (open_restored_monitor, Derived(**asdict(restored())))):
            with self.subTest(opener=opener, profile=type(machine)), self.script(scenario) as channel:
                with self.assertRaises(QmpMonitorError), self.open(channel, opener=opener, machine=machine):
                    self.fail("wrong profile admitted")
