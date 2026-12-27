# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise two-phase installer inspection using a private scripted QMP stream."""

from dataclasses import replace
from pathlib import Path
from threading import Event
import unittest
from unittest.mock import patch

from chameleon.controller import RunCancelled
from chameleon.qemu_monitor import QmpMonitorError, open_installer_monitor
from chameleon.windows_installer import InstallerProfile

import test_qemu_monitor as qmp
from test_windows_installer import inventory, profile


def inspect(peer, *, change=None, final_status="prelaunch", event=False):
    peer.status("prelaunch")
    replies = inventory()
    if change:
        change(replies)
    for key, result in replies.items():
        peer.reply(peer.command(key), result)
    if not change:
        if event:
            identifier = peer.command("query-status")
            peer.send(qmp.wire({"event": event, "timestamp": {"seconds": 1, "microseconds": 1}})
                      + qmp.wire({"return": {"running": False, "status": final_status}, "id": identifier}))
        else:
            peer.status(final_status)


class InstallerMonitorTests(unittest.TestCase):
    budget = qmp.QmpMonitorTests.budget
    monitor = qmp.QmpMonitorTests.monitor
    script = qmp.QmpMonitorTests.script

    def test_only_bound_descriptors_and_paused_disconnected_hardware(self):
        p = profile()
        plan = {
            "vm_uuid": p.vm_uuid, "machine": p.machine, "memory_mib": p.memory_mib, "vcpus": p.vcpus,
            "disk_bytes": p.disk_bytes, "inputs": {"media": {"bytes": p.media_bytes},
                                                 "uefi_code": {"bytes": p.code_bytes},
                                                 "uefi_vars": {"bytes": p.vars_bytes}},
        }
        path, pin = Path("deployment.json"), "1" * 64
        with patch("chameleon.windows_installer.read_deployment", return_value={"deployment": plan}) as read:
            self.assertEqual(InstallerProfile.from_deployment(
                path, pin, code_fd=7, vars_fd=8, disk_fd=9, media_fd=10, monitor_fd=4, tpm_fd=6,
            ), p)
            read.assert_called_once_with(path, pin)
        args = p.qemu_arguments()
        self.assertEqual(args[:3], ("-S", "-nodefaults", "-no-user-config"))
        self.assertEqual(args[-2:], ("-nic", "none"))
        self.assertEqual(args.count("-nic"), 1)
        self.assertTrue(set(args).isdisjoint({"-net", "-netdev", "-usb", "-fsdev", "-virtfs", "-vnc", "-spice"}))
        for name in ("-display", "-serial", "-parallel", "-monitor"):
            self.assertEqual(args[args.index(name) + 1], "none")
        self.assertEqual([args[i + 1] for i, name in enumerate(args) if name == "-chardev"], [
            "socket,id=control,fd=4,server=off", "socket,id=vtpm,fd=6,server=off",
        ])
        self.assertEqual([args[i + 1] for i, name in enumerate(args) if name == "-drive"], [
            "if=pflash,unit=0,format=raw,readonly=on,file=/proc/self/fd/7",
            "if=pflash,unit=1,format=raw,file=/proc/self/fd/8",
            "if=none,id=osdisk,format=raw,file=/proc/self/fd/9",
            "if=none,id=install,media=cdrom,format=raw,readonly=on,file=/proc/self/fd/10",
        ])
        self.assertIn("socket,id=vtpm,fd=21,server=off", replace(p, tpm_fd=21).qemu_arguments())

    def test_rechecks_before_host_callback_and_continues_only_once(self):
        called = Event()

        def scenario(peer):
            peer.negotiate()
            inspect(peer)
            inspect(peer)
            request = peer.command("cont")
            self.assertTrue(called.is_set())
            peer.reply(request)
            peer.status("running", True)
            peer.expect_closed()

        def approve():
            called.set()
            return True

        with self.script(scenario, fragment_reads=True) as channel, open_installer_monitor(
            channel, profile=profile(), expected_version=qmp.VERSION, budget=self.budget(), operator_authorized=True,
        ) as monitor:
            monitor.resume_paused(self.budget(), before_continue=approve)
            self.assertTrue(monitor.query_status(self.budget()).running)
            with self.assertRaises(QmpMonitorError):
                monitor.resume_paused(self.budget(), before_continue=called.set)

    def test_paused_retirement_allows_shutdown_event_without_resume(self):
        def scenario(peer):
            peer.negotiate()
            inspect(peer)
            identifier = peer.command("quit")
            peer.send(qmp.wire({
                "event": "SHUTDOWN", "timestamp": {"seconds": 0, "microseconds": 1},
                "data": {"guest": False, "reason": "host-qmp-quit"},
            }))
            peer.reply(identifier)
            peer.expect_closed()

        with self.script(scenario) as channel, self.monitor(channel) as monitor:
            monitor.require_windows_installer(profile(), self.budget())
            monitor.request_quit(self.budget())

    def test_missing_callback_and_profile_switches_close_the_stream(self):
        def scenario(peer):
            peer.negotiate()
            inspect(peer)
            peer.expect_closed()

        for mode in ("callback", "installer", "diskless"):
            with self.subTest(mode=mode), self.script(scenario) as channel, self.monitor(channel) as monitor:
                monitor.require_windows_installer(profile(), self.budget())
                with self.assertRaises(QmpMonitorError):
                    if mode == "callback":
                        monitor.resume_paused(self.budget())
                    elif mode == "installer":
                        monitor.require_windows_installer(profile(), self.budget())
                    else:
                        monitor.require_diskless_q35(self.budget())

    def test_changed_hardware_state_or_events_block_dispatch(self):
        for mode in ("disk", "network", "transition", "RESET", "DEVICE_DELETED"):
            def scenario(peer):
                peer.negotiate()
                inspect(peer)
                if mode == "disk":
                    inspect(peer, change=lambda data: data["query-block"][3]["inserted"].update(ro=False))
                elif mode == "network":
                    inspect(peer, change=lambda data: data["query-rx-filter"].append({"name": "net0"}))
                else:
                    inspect(peer, final_status="paused" if mode == "transition" else "prelaunch",
                            event=mode if mode != "transition" else None)
                peer.expect_closed()

            with self.subTest(mode=mode), self.script(scenario) as channel, self.monitor(channel) as monitor:
                monitor.require_windows_installer(profile(), self.budget())
                with self.assertRaises(QmpMonitorError):
                    monitor.resume_paused(self.budget(), before_continue=lambda: self.fail("unsafe dispatch"))

    def test_ambiguous_host_result_and_async_callbacks_never_send_cont(self):
        async def deferred():
            return True

        def scenario(peer):
            peer.negotiate()
            inspect(peer)
            inspect(peer)
            peer.expect_closed()

        for callback in (lambda: False, lambda: None, lambda: 1, deferred):
            with self.subTest(callback=callback), self.script(scenario) as channel, open_installer_monitor(
                channel, profile=profile(), expected_version=qmp.VERSION, budget=self.budget(), operator_authorized=True,
            ) as monitor:
                with self.assertRaisesRegex(QmpMonitorError, "explicitly approve"):
                    monitor.resume_paused(self.budget(), before_continue=callback)

    def test_before_adoption_invalid_inventory_never_exposes_the_monitor(self):
        def scenario(peer):
            peer.negotiate()
            inspect(peer, change=lambda data: data["query-chardev"].clear())
            peer.expect_closed()

        with self.script(scenario) as channel, self.assertRaises(QmpMonitorError), open_installer_monitor(
            channel, profile=profile(), expected_version=qmp.VERSION, budget=self.budget(), operator_authorized=True,
        ):
            self.fail("Unexpected monitor adoption")

    def test_host_refusal_or_cancellation_after_inventory_never_sends_cont(self):
        def scenario(peer):
            peer.negotiate()
            inspect(peer)
            inspect(peer)
            peer.expect_closed()

        def refuse():
            raise OSError("local preflight failed")

        def interrupt():
            cancel.set()
            return True

        for error in (QmpMonitorError, RunCancelled):
            cancel = Event()
            with self.subTest(error=error), self.script(scenario) as channel, self.monitor(channel) as monitor:
                monitor.require_windows_installer(profile(), self.budget())
                with self.assertRaises(error):
                    monitor.resume_paused(
                        self.budget(cancellation=cancel), before_continue=refuse if error == QmpMonitorError else interrupt,
                    )
