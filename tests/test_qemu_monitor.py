# SPDX-License-Identifier: GPL-3.0-or-later
"""Strict QMP client integration against scripted, test-owned socket pairs."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
import socket
from threading import Barrier, Event
from time import monotonic
import unittest

from chameleon.controller import Budget, RunCancelled
from chameleon.qemu_monitor import QmpMonitorError, QmpStatus, open_qmp_monitor


VERSION = (11, 0, 0)
RECORD_LIMIT = 16 * 1024
Q35_DEVICES = [{"slot": s, "function": f, "class_info": {"class": c}}
               for s, f, c in ((0, 0, 0x600), (31, 0, 0x601), (31, 2, 0x106), (31, 3, 0xc05))]


def wire(message):
    return json.dumps(message, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\r\n"


def greeting_frame(*, version=VERSION, capabilities=()):
    return wire({"QMP": {"version": {
        "qemu": dict(zip(("major", "minor", "micro"), version, strict=True)), "package": "scripted",
    }, "capabilities": list(capabilities)}})


class FragmentedSocket(socket.socket):
    def recv(self, bufsize, flags=0):
        # Preserve the real socket while forcing multiple client reads per record.
        return super().recv(min(bufsize, 7), flags)


class ScriptedMonitor:
    def __init__(self, test, channel, reader):
        self.test = test
        self.channel = channel
        self.reader = reader
        self.next_id = 1

    def greeting(self, *, version=VERSION, capabilities=(), fragments=False):
        self.send(greeting_frame(version=version, capabilities=capabilities), fragments=fragments)

    def send(self, raw, *, fragments=False):
        if not fragments:
            self.channel.sendall(raw)
            return
        for part in (raw[:3], raw[3:-1], raw[-1:]):
            self.channel.sendall(part)

    def command(self, name):
        raw = self.reader.readline(RECORD_LIMIT + 1)
        self.test.assertTrue(raw.endswith(b"\r\n"), raw)
        identifier = self.next_id
        message = json.loads(raw.decode("ascii"))
        self.test.assertEqual(message, {"execute": name, "id": identifier})
        self.test.assertIs(type(message["id"]), int)
        self.next_id += 1
        return identifier

    def reply(self, identifier, result=None, *, fragments=False):
        self.send(wire({"return": {} if result is None else result, "id": identifier}), fragments=fragments)

    def negotiate(self):
        self.greeting()
        self.reply(self.command("qmp_capabilities"))

    def status(self, status, running=False):
        self.reply(self.command("query-status"), {"running": running, "status": status})

    def expect_closed(self):
        try:
            self.test.assertEqual(self.reader.read(1), b"", "Unexpected command after final response")
        except ConnectionResetError:
            # Closing with unread peer bytes may reset a Windows socketpair.
            return


class QmpMonitorTests(unittest.TestCase):
    def budget(self, *, seconds=5, cancellation=None):
        return Budget("qmp-test", monotonic() + seconds, cancellation)

    @contextmanager
    def script(self, scenario, *, fragment_reads=False):
        channel, server = socket.socketpair()
        if fragment_reads:
            channel = FragmentedSocket(channel.family, channel.type, channel.proto, fileno=channel.detach())
        with channel, server, ThreadPoolExecutor(max_workers=1) as threads:
            server.settimeout(4)

            def simulate():
                with server.makefile("rb") as reader:
                    scenario(ScriptedMonitor(self, server, reader))

            running = threads.submit(simulate)
            try:
                yield channel
            finally:
                channel.close()
                running.result(timeout=5)

    def monitor(self, channel, *, budget=None):
        return open_qmp_monitor(channel, expected_version=VERSION, budget=budget or self.budget(), operator_authorized=True)

    def test_diskless_admission_requires_prelaunch_no_blocks_and_exact_pci_inventory(self):
        devices = Q35_DEVICES
        nic = {"slot": 1, "function": 0, "class_info": {"class": 0x200}}
        for mode, inventory in (("ok", devices), ("paused", None), ("disk", None), ("nic", devices + [nic]),
                                ("missing", devices[1:]), ("duplicate", devices + devices[:1]), ("bad", [None]),
                                ("bridge", [dict(devices[0], pci_bridge={}), *devices[1:]]),
                                ("filter", devices), ("malformed", devices), ("transition", devices)):
            def scenario(peer):
                peer.negotiate()
                peer.status("paused" if mode == "paused" else "prelaunch")
                if mode != "paused":
                    peer.reply(peer.command("query-block"), [{}] if mode == "disk" else [])
                if inventory is not None:
                    peer.reply(peer.command("query-pci"), [{"bus": 0, "devices": inventory}])
                if inventory is devices:
                    filters = {"ok": [], "filter": [{"name": "net0"}], "malformed": {}, "transition": []}[mode]
                    identifier = peer.command("query-rx-filter")
                    if mode == "transition":
                        peer.send(wire({"event": "STOP", "timestamp": {"seconds": 0, "microseconds": 1}}))
                    peer.reply(identifier, filters)
                peer.expect_closed()

            with self.subTest(mode=mode), self.script(scenario) as channel, self.monitor(channel) as monitor:
                if mode == "ok":
                    monitor.require_diskless_q35(self.budget())
                else:
                    with self.assertRaises(QmpMonitorError):
                        monitor.require_diskless_q35(self.budget())

    def test_diskless_start_refuses_state_drift_and_lifecycle_events(self):
        for mode in ("prelaunch", "paused", "running", "STOP", "RESUME", "RESET", "SHUTDOWN"):
            def scenario(peer):
                peer.negotiate()
                peer.status("prelaunch")
                peer.reply(peer.command("query-block"), [])
                peer.reply(peer.command("query-pci"), [{"bus": 0, "devices": Q35_DEVICES}])
                peer.reply(peer.command("query-rx-filter"), [])
                if mode.isupper():
                    identifier = peer.command("query-status")
                    peer.send(wire({"event": mode, "timestamp": {"seconds": 0, "microseconds": 1}}))
                    peer.reply(identifier, {"status": "prelaunch", "running": False})
                else:
                    peer.status(mode, mode == "running")
                if mode == "prelaunch":
                    peer.reply(peer.command("cont"))
                    peer.status("prelaunch")
                peer.expect_closed()

            with self.subTest(mode=mode), self.script(scenario) as channel, self.monitor(channel) as monitor:
                monitor.require_diskless_q35(self.budget())
                if mode == "prelaunch":
                    monitor.resume_paused(self.budget())
                released = Event()
                with self.assertRaises(QmpMonitorError):
                    monitor.resume_paused(self.budget(), before_continue=released.set)
                self.assertFalse(released.is_set())
                self.assertEqual(channel.fileno(), -1)

    def test_negotiates_without_oob_and_correlates_fragmented_status_resume_and_quit(self):
        for paused in ("prelaunch", "paused"):
            with self.subTest(paused=paused):
                quit_returned = Event()

                def scenario(peer):
                    peer.greeting(capabilities=("oob",), fragments=True)
                    peer.reply(peer.command("qmp_capabilities"), fragments=True)
                    observed = peer.command("query-status")
                    peer.send(wire({"event": "STOP", "timestamp": {"seconds": 1, "microseconds": 2}}), fragments=True)
                    peer.reply(observed, {"running": False, "status": "paused"}, fragments=True)
                    peer.status(paused)  # Resume always performs its own fresh query.
                    resume = peer.command("cont")
                    peer.send(wire({"event": "RESUME", "data": {}, "timestamp": {"seconds": 2, "microseconds": 0}}))
                    peer.reply(resume)
                    peer.status("running", True)
                    peer.reply(peer.command("quit"))
                    self.assertTrue(quit_returned.wait(3), "Quit receipt waited for process or socket exit")
                    peer.expect_closed()

                budget = self.budget()
                with self.script(scenario, fragment_reads=True) as channel:
                    with self.monitor(channel, budget=budget) as monitor:
                        self.assertEqual(monitor.query_status(budget), QmpStatus(False, "paused"))
                        self.assertIsNone(monitor.resume_paused(budget))
                        self.assertEqual(monitor.query_status(budget), QmpStatus(True, "running"))
                        self.assertIsNone(monitor.request_quit(budget))
                        quit_returned.set()
                    self.assertEqual(channel.fileno(), -1)

    def test_final_collector_refusal_prevents_continue(self):
        def scenario(peer):
            peer.negotiate()
            peer.status("prelaunch")
            peer.expect_closed()

        def refuse():
            raise RuntimeError("collector unavailable")

        with self.script(scenario) as channel, self.monitor(channel) as monitor:
            with self.assertRaisesRegex(RuntimeError, "collector unavailable"):
                monitor.resume_paused(self.budget(), before_continue=refuse)
            self.assertEqual(channel.fileno(), -1)

    def test_diskless_refuses_an_event_queued_after_the_final_status_read(self):
        from test_application_group import channel as service_channel

        status_read, queued = Event(), Event()
        service = service_channel(Barrier(1))

        def scenario(peer):
            peer.negotiate()
            peer.status("prelaunch")
            peer.reply(peer.command("query-block"), [])
            peer.reply(peer.command("query-pci"), [{"bus": 0, "devices": Q35_DEVICES}])
            peer.reply(peer.command("query-rx-filter"), [])
            peer.status("prelaunch")
            self.assertTrue(status_read.wait(2))
            peer.send(wire({"event": "STOP", "timestamp": {"seconds": 0, "microseconds": 1}}))
            queued.set()
            peer.expect_closed()

        def final_check():
            service.release()
            status_read.set()
            self.assertTrue(queued.wait(2))

        service.stream, endpoint = socket.socketpair()
        service.stream.settimeout(0.25)
        with service.stream, endpoint, self.script(scenario) as channel, self.monitor(channel) as monitor:
            monitor.require_diskless_q35(self.budget())
            service.start(self.budget())
            with self.assertRaises(QmpMonitorError):
                monitor.resume_paused(self.budget(), before_continue=final_check)
            endpoint.close()
            self.assertEqual(service.finish(resumed=False), {"complete": False, "attempts": []})
            self.assertFalse(service.complete)

    def test_unsafe_status_never_sends_cont_and_disables_the_adopted_monitor(self):
        for status, running in (("running", True), ("inmigrate", False), ("shutdown", False)):
            with self.subTest(status=status):
                def scenario(peer):
                    peer.negotiate()
                    peer.status(status, running)
                    peer.expect_closed()

                budget = self.budget()
                with self.script(scenario) as channel:
                    with self.monitor(channel, budget=budget) as monitor:
                        with self.assertRaises(QmpMonitorError):
                            monitor.resume_paused(budget)
                        with self.assertRaises(QmpMonitorError):
                            monitor.query_status(budget)
                    self.assertEqual(channel.fileno(), -1)

    def test_wrong_version_prevents_capability_request_and_closes_the_adopted_channel(self):
        def scenario(peer):
            peer.greeting(version=(11, 0, 1))
            peer.expect_closed()

        with self.script(scenario) as channel:
            with self.assertRaises(QmpMonitorError), self.monitor(channel):
                self.fail("Wrong version exposed a monitor")
            self.assertEqual(channel.fileno(), -1)

    def test_authorization_refusal_preserves_caller_owned_channel(self):
        with self.script(lambda peer: peer.expect_closed()) as channel:
            with self.assertRaises(QmpMonitorError), open_qmp_monitor(
                channel, expected_version=VERSION, budget=self.budget(), operator_authorized=False,
            ):
                self.fail("Unapproved channel exposed a monitor")
            self.assertGreaterEqual(channel.fileno(), 0)

    def test_protocol_error_poisoning_prevents_any_further_commands(self):
        for label, bad in (
            ("wrong id", lambda value: wire({"return": {"running": False, "status": "paused"}, "id": value + 1})),
            ("duplicate id", lambda value: b'{"return":{"running":false,"status":"paused"},"id":2,"id":2}\r\n'),
            ("malformed JSON", lambda value: b'{"return":,}\r\n'),
            ("bare LF", lambda value: wire({"return": {"running": False, "status": "paused"}, "id": value})[:-2] + b"\n"),
            ("extra status field", lambda value: wire({"return": {"running": False, "status": "paused", "extra": 0}, "id": value})),
            ("invalid event clock", lambda value: wire({"event": "STOP", "timestamp": {"seconds": True, "microseconds": 0}})),
            ("non-ASCII event", lambda value: b'{"event":"\xff","timestamp":{"seconds":1,"microseconds":0}}\r\n'),
        ):
            with self.subTest(label=label):
                def scenario(peer):
                    peer.negotiate()
                    peer.send(bad(peer.command("query-status")))
                    peer.expect_closed()

                budget = self.budget()
                with self.script(scenario) as channel:
                    with self.monitor(channel, budget=budget) as monitor:
                        with self.assertRaises(QmpMonitorError):
                            monitor.query_status(budget)
                        with self.assertRaises(QmpMonitorError):
                            monitor.request_quit(budget)
                    self.assertEqual(channel.fileno(), -1)

    def test_boolean_command_id_cannot_acknowledge_capabilities_id_one(self):
        def scenario(peer):
            peer.greeting()
            self.assertEqual(peer.command("qmp_capabilities"), 1)
            peer.reply(True)
            peer.expect_closed()

        with self.script(scenario) as channel:
            with self.assertRaises(QmpMonitorError), self.monitor(channel):
                self.fail("Boolean reply ID exposed a monitor")
            self.assertEqual(channel.fileno(), -1)

    def test_confused_or_lost_cont_ack_is_never_retried(self):
        for response in ("lost", "qmp error", "nonempty ACK"):
            with self.subTest(response=response):
                def scenario(peer):
                    peer.negotiate()
                    peer.status("paused")
                    identifier = peer.command("cont")
                    if response == "lost":
                        peer.channel.shutdown(socket.SHUT_WR)
                    elif response == "qmp error":
                        peer.send(wire({"error": {"class": "GenericError", "desc": "scripted error"}, "id": identifier}))
                    else:
                        peer.reply(identifier, {"unexpected": True})
                    peer.expect_closed()

                budget = self.budget()
                with self.script(scenario) as channel:
                    with self.monitor(channel, budget=budget) as monitor:
                        with self.assertRaises(QmpMonitorError):
                            monitor.resume_paused(budget)
                        with self.assertRaises(QmpMonitorError):
                            monitor.resume_paused(budget)
                    self.assertEqual(channel.fileno(), -1)

    def test_async_event_budget_accepts_64_and_refuses_more(self):
        event = wire({"event": "STOP", "timestamp": {"seconds": 0, "microseconds": 1}})
        for count in (64, 65):
            with self.subTest(count=count):
                def scenario(peer):
                    peer.negotiate()
                    identifier = peer.command("query-status")
                    peer.send(event * count)
                    if count == 64:
                        peer.reply(identifier, {"running": False, "status": "paused"})
                    peer.expect_closed()

                budget = self.budget()
                with self.script(scenario) as channel:
                    with self.monitor(channel, budget=budget) as monitor:
                        if count == 64:
                            self.assertEqual(monitor.query_status(budget), QmpStatus(False, "paused"))
                        else:
                            with self.assertRaises(QmpMonitorError):
                                monitor.query_status(budget)
                    self.assertEqual(channel.fileno(), -1)

    def test_record_byte_limit_includes_crlf_and_refuses_an_extra_byte(self):
        base = {"event": "STOP", "timestamp": {"seconds": 0, "microseconds": 1}, "data": {"label": ""}}
        for size in (RECORD_LIMIT, RECORD_LIMIT + 1):
            with self.subTest(size=size):
                event = wire({**base, "data": {"label": "x" * (size - len(wire(base)))}})
                self.assertEqual(len(event), size)

                def scenario(peer):
                    peer.negotiate()
                    identifier = peer.command("query-status")
                    peer.send(event)
                    if size == RECORD_LIMIT:
                        peer.reply(identifier, {"running": False, "status": "paused"})
                    peer.expect_closed()

                budget = self.budget()
                with self.script(scenario) as channel:
                    with self.monitor(channel, budget=budget) as monitor:
                        if size == RECORD_LIMIT:
                            self.assertEqual(monitor.query_status(budget), QmpStatus(False, "paused"))
                        else:
                            with self.assertRaises(QmpMonitorError):
                                monitor.query_status(budget)
                    self.assertEqual(channel.fileno(), -1)

    def test_pending_query_expires_at_local_deadline(self):
        def scenario(peer):
            peer.negotiate()
            peer.command("query-status")
            peer.expect_closed()

        with self.script(scenario) as channel:
            with self.monitor(channel) as monitor, self.assertRaises(TimeoutError):
                monitor.query_status(self.budget(seconds=0.35))
            self.assertEqual(channel.fileno(), -1)

    def test_pending_query_cancellation_closes_and_refuses_commands(self):
        cancellation = Event()

        def scenario(peer):
            peer.negotiate()
            peer.command("query-status")
            cancellation.set()
            peer.expect_closed()

        with self.script(scenario) as channel:
            with self.monitor(channel) as monitor:
                with self.assertRaises(RunCancelled):
                    monitor.query_status(self.budget(cancellation=cancellation))
                with self.assertRaises(QmpMonitorError):
                    monitor.request_quit(self.budget())
            self.assertEqual(channel.fileno(), -1)


if __name__ == "__main__":
    unittest.main()
