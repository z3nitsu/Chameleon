# SPDX-License-Identifier: GPL-3.0-or-later
"""Scripted admission of the paused Windows trial UART without guest execution."""

import json
import os
import sys
import unittest
from unittest.mock import call, patch

from chameleon.controller import ContainmentRejected
from chameleon.qemu_monitor import QmpMonitorError, open_installer_monitor, open_restored_monitor, open_trial_monitor
from chameleon.windows_export_writer import ExportWriter, handoff_export_writer
from chameleon.windows_installer import INSTALLER_QUERIES
from chameleon.windows_trial_hardware import TrialProfile

import test_qemu_monitor as qmp
import test_windows_export_writer as writers
from test_windows_installer import inventory
from test_windows_restored_monitor import restored


def inspect(peer, fault=None, *, slot=21, during_query=None, vcpu_tids=(100, 101)):
    peer.negotiate()
    peer.status("prelaunch")
    replies = inventory()
    for cpu, tid in zip(replies["query-cpus-fast"], vcpu_tids, strict=True):
        cpu["thread-id"] = tid
    replies["query-block"].pop()
    del replies["query-named-block-nodes"][-2:]
    replies["query-chardev"].append({
        "label": "charserial0", "filename": "unix:" if fault == "backend" else "file", "frontend-open": True,
    })
    for name in INSTALLER_QUERIES:
        peer.reply(peer.command(name), replies[name])
    source = {"fd": 23 if fault == "slot" else slot, "opaque": "serial0-source"}
    request = peer.command("query-fdsets")
    if during_query is not None:
        during_query()
    peer.reply(request, [{"fdset-id": 0, "fds": [source]}])
    properties = {"type": "isa-serial", "index": 0, "iobase": 1016, "irq": 4, "chardev": "charserial0"}
    for name, value in properties.items():
        raw = peer.reader.readline(qmp.RECORD_LIMIT + 1)
        peer.test.assertTrue(raw.endswith(b"\r\n"))
        request = json.loads(raw.decode("ascii"))
        peer.test.assertEqual(request, {
            "execute": "qom-get", "id": peer.next_id,
            "arguments": {"path": "/machine/peripheral/serial0", "property": name},
        })
        peer.test.assertIs(type(request["id"]), int)
        peer.next_id += 1
        if name == "irq" and fault == "event":
            peer.send(qmp.wire({"event": "RESUME", "timestamp": {"seconds": 1, "microseconds": 0}}))
            return
        peer.reply(request["id"], False if fault == "index" and name == "index" else value)
    if fault == "running":
        peer.status("running", True)
    elif fault is None:
        peer.status("prelaunch")


class TrialMonitorTests(unittest.TestCase):
    script = qmp.QmpMonitorTests.script
    budget = qmp.QmpMonitorTests.budget

    def setUp(self):
        self.scope = self.budget()
        self.profile = TrialProfile(restored(), 15)
        self.writer = ExportWriter(
            self.scope.run_id, 12, (15, 41), 19, 310, (21, 22), 17, "12345678-1234-4234-8234-123456789abc", 27, 300,
        )
        self.recheck = self.enterContext(patch("chameleon.windows_export_writer.recheck_export_writer"))
        self.options = dict(expected_version=qmp.VERSION, budget=self.scope, operator_authorized=True)

    def open(self, channel):
        return open_trial_monitor(
            channel, profile=self.profile, handoff=self.writer, observed_sha256=self.writer.handoff_sha256,
            qemu_task_ids=frozenset((100, 101)), **self.options,
        )

    def test_inspection_brackets_uart_queries_with_writer_checks_and_permits_paused_quit(self):
        def scenario(peer):
            inspect(peer)
            peer.status("prelaunch")
            peer.reply(peer.command("quit"))
            peer.expect_closed()

        with self.script(scenario, fragment_reads=True) as channel, self.open(channel) as monitor:
            check = call(self.writer, observed_sha256=self.writer.handoff_sha256,
                         budget=self.scope, operator_authorized=True)
            self.assertEqual(self.recheck.call_args_list, [check, check])
            self.assertEqual(monitor.query_status(self.scope).status, "prelaunch")
            monitor.request_quit(self.scope)

    def test_trial_cannot_resume_even_with_positive_host_callback(self):
        approved = False

        def scenario(peer):
            inspect(peer)
            peer.expect_closed()

        def approve():
            nonlocal approved
            approved = True
            return True

        with self.script(scenario) as channel, self.open(channel) as monitor, self.assertRaises(QmpMonitorError):
            monitor.resume_paused(self.scope, before_continue=approve)
        self.assertFalse(approved)

    def test_disagreed_uart_or_unexpected_transition_prevents_adoption(self):
        for fault in ("backend", "slot", "index", "event", "running"):
            def scenario(peer):
                inspect(peer, fault)
                peer.expect_closed()

            with self.subTest(fault=fault), self.script(scenario) as channel, self.assertRaises(QmpMonitorError):
                with self.open(channel):
                    self.fail("invalid paused trial admitted")

    def test_unenrolled_vcpu_thread_blocks_admission_before_final_status_or_quit(self):
        def scenario(peer):
            inspect(peer, fault="vcpu", vcpu_tids=(100, 102))
            peer.expect_closed()

        with self.script(scenario) as channel, self.assertRaises(QmpMonitorError):
            with self.open(channel):
                self.fail("unenrolled vCPU thread admitted")

    def test_final_writer_mismatch_rejects_an_otherwise_valid_inventory(self):
        def scenario(peer):
            inspect(peer)
            peer.expect_closed()

        self.recheck.side_effect = [None, ContainmentRejected("changed writer")]
        with self.script(scenario) as channel, self.assertRaises(ContainmentRejected):
            with self.open(channel):
                self.fail("writer change ignored")
        self.assertEqual(self.recheck.call_count, 2)

    def test_trial_profile_cannot_enter_either_existing_first_start_gate(self):
        def scenario(peer):
            peer.negotiate()
            peer.expect_closed()

        for opener in (open_installer_monitor, open_restored_monitor):
            with self.subTest(opener=opener), self.script(scenario) as channel, self.assertRaises(QmpMonitorError):
                with opener(channel, profile=self.profile, **self.options):
                    self.fail("trial profile entered an existing first-start gate")


@unittest.skipUnless(
    sys.platform == "linux" and os.geteuid() != 0 and os.uname().machine == "x86_64"
    and os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1",
    "Requires opted-in unprivileged x86-64 Linux with pidfds and KCMP_FILE",
)
class TrialWriterMonitorTests(unittest.TestCase):
    script = qmp.QmpMonitorTests.script
    provider = writers.WindowsExportWriterTests.provider
    stop = writers.WindowsExportWriterTests.stop
    send = writers.WindowsExportWriterTests.send

    def test_real_writer_must_remain_quiet_across_the_inventory(self):
        # Reserve the synthetic restore's descriptor range before creating the pipe.
        for _ in range(10):
            self.enterContext(open(os.devnull, "rb"))
        for early in (False, True):
            with self.subTest(early=early), self.provider("transfer") as (options, child, slots):
                original = options["writer"].fileno()
                profile = TrialProfile(restored(), original)
                handoff = handoff_export_writer(**options)
                self.assertEqual(handoff.writer_slots, slots)
                alias = next(slot for slot in slots if slot != original)
                vcpu_tids = child.pid + 1, child.pid + 2

                def scenario(peer):
                    # The child acknowledges its write before QMP receives the fdset reply.
                    inject = (lambda: self.send(child, b"X")) if early else None
                    inspect(peer, slot=alias, during_query=inject, vcpu_tids=vcpu_tids)
                    if not early:
                        peer.reply(peer.command("quit"))
                    peer.expect_closed()

                with self.script(scenario) as channel:
                    monitor = open_trial_monitor(
                        channel, profile=profile, handoff=handoff, observed_sha256=handoff.handoff_sha256,
                        qemu_task_ids=frozenset(vcpu_tids),
                        expected_version=qmp.VERSION, budget=options["budget"], operator_authorized=True,
                    )
                    if early:
                        with self.assertRaises(ContainmentRejected), monitor:
                            self.fail("unexpected provider output was accepted")
                        self.assertEqual(os.read(handoff.reader, 1), b"X")
                    else:
                        with monitor as paused:
                            paused.request_quit(options["budget"])
                self.stop(child)
                self.assertEqual(os.read(handoff.reader, 1), b"")
