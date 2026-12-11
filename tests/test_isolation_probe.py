# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the fixed guest worker using scripted sockets and an owned console buffer."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
import socket
import sys
from threading import Event
from time import monotonic
from types import SimpleNamespace
from unittest import TestCase, main, skipUnless
from unittest.mock import Mock, patch

from chameleon import isolation_probe, udp_peer_probe
from chameleon.broker_isolation_fixture import isolation_fixture
from chameleon.isolation_probe_enrollment import MAX_ISOLATION_PROBE_BYTES, compile_isolation_probe, isolation_controls


_SENDER = "192.0.2.10"
_RECEIVER = "198.51.100.10"
_WITNESS = "192.0.2.11"
_OTHER_WITNESS = "192.0.2.12"
_OUTSIDE = "203.0.113.10"
_PREFIX = b"CHAMELEON_ISOLATION_PROBE_V1 "


def _payload(case, instance="alpha"):
    return f"chameleon broker isolation v1 {instance} {case}".encode("ascii")


def _incoming(case, source, *, instance="alpha", port=40531):
    return _payload(case, instance), (source, port)


class _Socket:
    def __init__(self, test, packets):
        self.test = test
        self.packets = list(packets)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.test.operations.append(("close", self.local))

    def bind(self, local):
        self.local = local
        self.test.operations.append(("bind", local))

    def settimeout(self, timeout):
        self.test.assertGreater(timeout, 0)
        self.timeout = timeout

    def sendto(self, data, peer):
        self.test.operations.append(("send", self.local, data, peer))
        return len(data)

    def recvfrom(self, extent):
        self.test.assertGreater(extent, len(_payload("outside-topology")))
        self.test.operations.append(("receive", self.local))
        if self.packets:
            packet = self.packets.pop(0)
            if packet == "premature timeout":
                raise TimeoutError
            return packet
        self.test.now += self.timeout
        raise TimeoutError


class _Console(BytesIO):
    def __init__(self, operations):
        super().__init__()
        self.operations = operations

    def write(self, data):
        self.operations.append(("console", json.loads(data[len(_PREFIX):])["phase"]))
        return super().write(data)


class IsolationProbeTests(TestCase):
    def setUp(self):
        alpha = isolation_fixture()[0]
        self.probes = {
            port.attachment.machine_id: compile_isolation_probe(
                "alpha", port.attachment.machine_id, environment_sha256=alpha.binding.plan.sha256,
                guest_mac=port.guest_mac.hex(":"), frontend_mac=port.frontend_mac.hex(":"),
            )[1] for port in alpha.ports
        }
        self.now = 100.0
        self.operations = []
        self.output = _Console(self.operations)
        self.enterContext(patch.object(udp_peer_probe, "monotonic", side_effect=lambda: self.now))
        self.enterContext(patch.object(isolation_probe, "monotonic", side_effect=lambda: self.now))
        self.create = self.enterContext(patch.object(udp_peer_probe.socket, "socket"))

    def run_role(self, role, *incoming, deadline=105.0):
        listener = _Socket(self, incoming)
        self.create.side_effect = [listener] if role == "witness" else [listener, _Socket(self, ())]
        isolation_probe.run_isolation_probe(self.probes[role], output=self.output, deadline=deadline)

    def assert_phases(self, role, *phases):
        probe = self.probes[role]
        self.assertEqual(self.output.getvalue().splitlines(keepends=True), [
            _PREFIX + json.dumps({
                "version": 1, "instance_id": "alpha", "role": role, "phase": phase,
                "probe_sha256": sha256(probe.canonical_json).hexdigest(), "routes_sha256": probe.routes_sha256,
            }, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"
            for phase in phases
        ])

    def test_sender_sends_all_five_controls_before_waiting_for_its_return(self):
        self.run_role("sender", _incoming("return-control", _RECEIVER))
        listener, source = (_SENDER, 40532), (_SENDER, 40531)
        self.assertEqual(self.operations, [
            ("bind", listener), ("bind", source), ("console", "started"),
            *(("send", source, _payload(case), (target, 40532)) for case, target in (
                ("peer-before", _RECEIVER), ("ungranted-peer", _WITNESS), ("other-environment", _OTHER_WITNESS),
                ("outside-topology", _OUTSIDE), ("peer-after", _RECEIVER),
            )),
            ("receive", listener), ("receive", listener), ("close", source), ("close", listener), ("console", "success"),
        ])
        self.assertEqual(self.create.call_count, 2)
        for args in self.create.call_args_list:
            self.assertEqual(args.args, (socket.AF_INET, socket.SOCK_DGRAM))
        self.assertEqual(self.now, 100.5)
        self.assert_phases("sender", "started", "success")

    def test_receiver_requires_both_ordered_positives_and_then_sends_control(self):
        self.run_role("receiver", _incoming("peer-before", _SENDER), _incoming("peer-after", _SENDER))
        listener, source = (_RECEIVER, 40532), (_RECEIVER, 40531)
        self.assertEqual(self.operations, [
            ("bind", listener), ("bind", source), ("console", "started"), ("receive", listener), ("receive", listener),
            ("send", source, _payload("return-control"), (_SENDER, 40532)),
            ("send", source, _payload("witness-control"), (_WITNESS, 40532)),
            ("receive", listener), ("close", source), ("close", listener), ("console", "success"),
        ])
        self.assert_phases("receiver", "started", "success")

    def test_witness_receives_its_control_and_observes_a_full_quiet_window(self):
        self.run_role("witness", _incoming("witness-control", _RECEIVER))
        listener = (_WITNESS, 40532)
        self.assertEqual(self.operations, [
            ("bind", listener), ("console", "started"), ("receive", listener), ("receive", listener),
            ("close", listener), ("console", "success"),
        ])
        self.assertEqual(self.now, 100.5)
        self.assert_phases("witness", "started", "success")

    def test_refuses_reordered_foreign_or_wrong_port_datagrams_before_sending(self):
        first = _incoming("peer-before", _SENDER)
        for packets in (
            (_incoming("peer-after", _SENDER),),
            (_incoming("peer-before", _SENDER, instance="beta"),),
            (_incoming("peer-before", _SENDER, port=40532),),
            (_incoming("peer-before", _WITNESS),),
            (first, first),
        ):
            with self.subTest(packets=packets):
                self.operations.clear()
                self.output = _Console(self.operations)
                with self.assertRaises(isolation_probe.IsolationProbeError):
                    self.run_role("receiver", *packets)
                self.assertNotIn("send", [entry[0] for entry in self.operations])
                self.assert_phases("receiver", "started")

    def test_witness_never_reports_success_on_unexpected_traffic_or_incomplete_quiet(self):
        allowed = _incoming("witness-control", _RECEIVER)
        for after in (_incoming("ungranted-peer", _SENDER), "premature timeout"):
            with self.subTest(after=after):
                self.output = _Console(self.operations)
                with self.assertRaises(isolation_probe.IsolationProbeError):
                    self.run_role("witness", allowed, after)
                self.assert_phases("witness", "started")
        self.output = _Console(self.operations)
        with self.assertRaises(TimeoutError):
            self.run_role("witness", allowed, deadline=100.25)
        self.assert_phases("witness", "started")

    def test_invalid_deadline_or_enrollment_cannot_open_sockets(self):
        for deadline in (True, float("nan"), float("inf"), 10 ** 400, 99.0):
            with self.subTest(deadline=deadline), self.assertRaises((isolation_probe.IsolationProbeError, TimeoutError)):
                self.run_role("sender", deadline=deadline)
        with self.assertRaises(isolation_probe.IsolationProbeError):
            isolation_probe.run_isolation_probe(object(), output=self.output, deadline=105.0)
        self.create.assert_not_called()
        self.assertEqual(self.output.getvalue(), b"")

    def test_main_sets_no_new_privileges_before_starting_the_reviewed_probe(self):
        probe = self.probes["witness"]
        guest = SimpleNamespace(
            platform="linux", executable="/usr/bin/python3.14", argv=["isolation_probe.py"],
            flags=SimpleNamespace(isolated=True, no_site=True, dont_write_bytecode=True),
            stdin=SimpleNamespace(buffer=BytesIO(probe.canonical_json)), stdout=SimpleNamespace(buffer=self.output),
        )
        credentials = SimpleNamespace(getppid=lambda: 1, geteuid=lambda: 65534, getegid=lambda: 65534, getgroups=lambda: [])
        self.create.side_effect = [_Socket(self, (_incoming("witness-control", _RECEIVER),))]
        with patch.object(isolation_probe, "sys", guest), patch.object(isolation_probe, "os", credentials), \
                patch.object(isolation_probe, "_require_no_new_privileges", side_effect=lambda: self.operations.append(("nnp",))):
            self.assertEqual(isolation_probe.main(), 0)
        self.assertEqual(self.operations[:2], [("nnp",), ("bind", (_WITNESS, 40532))])
        self.assert_phases("witness", "started", "success")

    def test_main_refuses_other_parents_and_oversized_input_before_network(self):
        credentials = SimpleNamespace(getppid=Mock(return_value=4), geteuid=lambda: 65534,
                                      getegid=lambda: 65534, getgroups=lambda: [])
        stdin = Mock()
        stdin.buffer.read.return_value = b"x" * (MAX_ISOLATION_PROBE_BYTES + 1)
        guest = SimpleNamespace(platform="linux", executable="/usr/bin/python3.14", argv=["isolation_probe.py"],
                                flags=SimpleNamespace(isolated=True, no_site=True, dont_write_bytecode=True), stdin=stdin)
        with patch.object(isolation_probe, "sys", guest), patch.object(isolation_probe, "os", credentials), \
                patch.object(isolation_probe, "_require_no_new_privileges") as nnp:
            self.assertEqual(isolation_probe.main(), 2)
            stdin.buffer.read.assert_not_called()
            credentials.getppid.return_value = 1
            self.assertEqual(isolation_probe.main(), 2)
            stdin.buffer.read.assert_called_once_with(MAX_ISOLATION_PROBE_BYTES + 1)
            nnp.assert_not_called()
        self.create.assert_not_called()


@skipUnless(sys.platform == "linux", "Requires owned Linux loopback UDP sockets")
class IsolationProbeLoopbackTests(TestCase):
    def test_three_workers_exchange_reviewed_controls_over_owned_loopback_sockets(self):
        addresses = {"sender": "127.88.5.10", "receiver": "127.88.5.20", "witness": "127.88.5.30"}
        denied = {"ungranted-peer": "127.88.5.41", "other-environment": "127.88.5.42", "outside-topology": "127.88.5.43"}
        controls = tuple(
            replace(control, destination_address=addresses[control.destination_role] if control.destination_role else denied[control.name])
            for control in isolation_controls("alpha")
        )
        alpha = isolation_fixture()[0]
        probes = {
            port.attachment.machine_id: compile_isolation_probe(
                "alpha", port.attachment.machine_id, environment_sha256=alpha.binding.plan.sha256,
                guest_mac=port.guest_mac.hex(":"), frontend_mac=port.frontend_mac.hex(":"),
            )[1] for port in alpha.ports
        }
        outputs = {role: BytesIO() for role in addresses}
        ready = {output: Event() for output in outputs.values()}

        def emit(output, record, deadline):
            udp_peer_probe._emit(output, record, deadline)
            ready[output].set()

        with ExitStack() as owned:
            def bind(address, port):
                channel = owned.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                channel.bind((address, port))
                return channel

            sender_address = addresses["sender"]
            receive = bind(sender_address, 0)
            source = bind(sender_address, 0)
            destination_port, source_port = receive.getsockname()[1], source.getsockname()[1]
            channels = {receive.getsockname(): receive, source.getsockname(): source}
            for role in ("receiver", "witness"):
                local = (addresses[role], destination_port)
                channels[local] = bind(*local)
            local = (addresses["receiver"], source_port)
            channels[local] = bind(*local)
            sinks = {case: bind(address, destination_port) for case, address in denied.items()}

            def take_bound_socket(stack, address, port, _deadline):
                return stack.enter_context(channels[(address, port)])

            deadline = monotonic() + 5
            with (
                patch.object(isolation_probe, "ISOLATION_DESTINATION_PORT", destination_port),
                patch.object(isolation_probe, "ISOLATION_SOURCE_PORT", source_port),
                patch.object(isolation_probe, "isolation_addresses", return_value=addresses),
                patch.object(isolation_probe, "isolation_controls", return_value=controls),
                patch.object(isolation_probe, "_bind", side_effect=take_bound_socket),
                patch.object(isolation_probe, "_emit", side_effect=emit),
                ThreadPoolExecutor(max_workers=3) as pool,
            ):
                futures = [pool.submit(isolation_probe.run_isolation_probe, probes[role], output=outputs[role], deadline=deadline)
                           for role in ("receiver", "witness")]
                for role in ("receiver", "witness"):
                    self.assertTrue(ready[outputs[role]].wait(max(0, deadline - monotonic())))
                futures.append(pool.submit(isolation_probe.run_isolation_probe, probes["sender"], output=outputs["sender"], deadline=deadline))
                for future in futures:
                    future.result(timeout=max(0, deadline - monotonic()))
                # The test sinks observe sends to all three enrolled negative cases.
                # Loopback here provides no broker or isolation policy.
                for case, sink in sinks.items():
                    sink.settimeout(max(0, deadline - monotonic()))
                    self.assertEqual(sink.recvfrom(128), (_payload(case), (sender_address, source_port)))
        for role, output in outputs.items():
            self.assertEqual(output.getvalue(), b"".join(
                isolation_probe.encode_isolation_probe_record(probes[role], phase=phase) for phase in ("started", "success")
            ))


if __name__ == "__main__":
    main()
