# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise managed UDP startup, retirement and capture through the entry point."""

from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import replace
from errno import ENOSPC
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import qemu_udp_probe_cli as probe_cli, udp_peer_probe_packet
from chameleon.config import read_json_object
from chameleon.console_capture import ActiveConsolePrefix, LogIdentity
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.network_attribution import NetworkAttachment, NetworkEnvironmentBindings
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet import EthernetPort
from chameleon.network_peer_port import EthernetPeerRouter
from chameleon.probe_profile import UDP_PEER_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_batch_journal import BatchGeneration, BatchMember, BatchOperation, BatchOwner, BatchPhase
from chameleon.qemu_ethernet_environment import EthernetDelivery, EthernetExchange
from chameleon.qemu_ethernet_service import EthernetPortCapture, EthernetServiceResult
from chameleon.qemu_managed_batch import ManagedQemuEthernetBatch
from chameleon.qemu_native_launcher import NativeQemuEthernetBatch, NativeQemuExit, NativeQemuGuest, NativeQemuLaunchPolicy
from chameleon.qemu_native_state import NativeQemuStateEnrollment, create_native_qemu_state, open_native_qemu_state
from chameleon.qemu_udp_peer_qualification import (
    NativeUdpProbeActiveRun, NativeUdpProbeGuest, check_native_udp_peer_probe, run_native_udp_peer_probe,
    udp_probe_publication_enrollment_sha256,
)
from chameleon.qemu_udp_probe_config import NativeUdpProbeConfiguration
from chameleon.qemu_udp_probe_consoles import NativeUdpProbeConsole
from chameleon.scoped_route_probe_receipt import ScopedRouteProbeReceipt
from chameleon.udp_peer_probe_enrollment import (
    CONTROL_PAYLOAD, CONTROL_PORT, DENIED_PAYLOAD, PROBE_PAYLOAD, RECEIVER_PORT, SENDER_PORT, compile_udp_peer_probe,
    enrolled_udp_payload,
)
from chameleon.virtualization import LabBinding
from test_boot_artifacts import UID, policy as boot_policy
from test_qemu_batch_journal import DEPLOYMENT, RUN
from test_qemu_dns_environment import EXECUTABLE, NAMESPACE
from test_udp_peer_probe_evidence import packet, transcript


class NativeUdpPeerQualificationTests(unittest.TestCase):
    def setUp(self):
        example = Path(__file__).resolve().parents[1] / "examples/networks/udp-peer.json"
        plan = validate_network_environment(read_json_object(example))
        names = ("sender", "receiver")
        attachments = tuple(NetworkAttachment(role, f"{role}-segment", "eth", role, "port", "generation")
                            for role in names)
        self.environment = NetworkEnvironmentBindings("udp-world", plan, attachments)
        self.namespace = PinnedNetworkNamespace(24, 25, NAMESPACE)
        self.cancel = Event()
        self.budget = Budget(RUN, monotonic() + 8, self.cancel)
        self.policy = NativeQemuLaunchPolicy(EXECUTABLE.sha256, UID, "chameleon-qemu", 128 * 1024, 2, 1024)
        self.enroll_fixtures()
        self.sender_handle, self.receiver_handle = Mock(writer_fd=31), Mock(writer_fd=32)
        self.sender_handle.read_stopped.side_effect = lambda: self.stopped("sender", self.sender_bytes)
        self.receiver_handle.read_stopped.side_effect = lambda: self.stopped("receiver", self.receiver_bytes)
        self.receiver_handle.read_prefix.side_effect = self.read_receiver
        self.sender_port, self.receiver_port = self.sender.guest.port, self.receiver.guest.port
        roster = tuple(BatchMember(self.environment.instance_id, item.guest.port.attachment.machine_id,
                                   item.guest.binding.domain_uuid) for item in (self.sender, self.receiver))
        self.state = NativeQemuStateEnrollment(PurePosixPath("/var/lib/chameleon/state"), UID, 7, 20, 21, DEPLOYMENT, roster)
        self.owners = tuple(BatchOwner(RUN, NAMESPACE.boot_id, member, f"{number:032x}")
                            for number, member in enumerate(roster, 1))
        self.exits = tuple(NativeQemuExit(owner, BatchGeneration(300 + number, 44, f"{number:064x}"))
                           for number, owner in enumerate(self.owners, 1))
        self.active = None
        self.events = []
        self.batch = Mock()
        self.batch.active_run_id.side_effect = lambda: self.active
        self.batch.serve.side_effect = self.serve
        self.batch.require_clean_exits.side_effect = self.observe_exit
        self.batch.stop.side_effect = self.stop
        module = "chameleon.qemu_udp_peer_qualification"
        self.open_batch = self.enterContext(patch(f"{module}.open_native_qemu_ethernet_batch", side_effect=self.native_batch))
        self.open_console = self.enterContext(patch(f"{module}.open_native_udp_probe_console", side_effect=self.console))
        self.enterContext(patch(f"{module}.sleep"))

    def enroll_fixtures(self, instance_id=None):
        macs = ("02:00:00:00:00:01", "02:00:00:00:00:02")
        self.probes = compile_udp_peer_probe(
            self.environment.plan, sender="sender", receiver="receiver", sender_mac=macs[0], receiver_mac=macs[1],
            instance_id=instance_id,
        )
        ((self.sender, self.sender_bytes), (self.receiver, self.receiver_bytes)) = (
            self.guest(index, attachment, mac, probe)
            for index, (attachment, mac, probe) in enumerate(zip(self.environment.attachments, macs, self.probes, strict=True), 1)
        )
        self.receiver_ready = self.receiver_bytes[:self.receiver_bytes.index(b"guest status")]

    def guest(self, index, attachment, mac, probe):
        port = EthernetPort(self.environment.instance_id, attachment, bytes.fromhex(mac.replace(":", "")),
                            bytes((2, 250, 0, 0, 0, index)))
        directory = f"/var/lib/chameleon/udp-{index}"
        base = boot_policy(directory)
        digest = f"{index:064x}"
        boot = replace(base, initrd=replace(base.initrd, sha256=digest))
        domain = LabBinding(f"b13f0a5e-7e21-4a3e-9655-{index:012x}", "blank", f"{directory}/base.qcow2", "c" * 64, "d" * 64)
        native = NativeQemuGuest(domain, port, boot, UDP_PEER_PROBE_KERNEL_COMMAND_LINE, 1, 512, 5)
        routes = compile_scoped_guest_routes(self.environment.plan, attachment.machine_id, mac)
        image = ScopedRouteProbeReceipt(
            native.kernel_cmdline, routes.machine_id, routes.environment_sha256, routes.sha256,
            "4" * 64, "5" * 64, "6" * 64, digest, 4096 + index, probe.sha256,
        )
        console = NativeUdpProbeConsole(PurePosixPath(f"{directory}/serial"), LogIdentity(7, 40 + index), LogIdentity(7, 50 + index))
        return NativeUdpProbeGuest(native, image, console), transcript(routes, probe)

    @contextmanager
    def native_batch(self, *_args, open_console, **_kwargs):
        self.launch_console = open_console
        self.events.append("lease acquired")
        try:
            yield self.batch
        finally:
            self.events.append("lease released")

    @contextmanager
    def console(self, enrollment, *, owner_uid, max_bytes):
        self.assertEqual((owner_uid, max_bytes), (self.policy.uid, 128 * 1024))
        yield self.sender_handle if enrollment == self.sender.console else self.receiver_handle

    def serve(self, namespace, *, budget, max_ports, max_frames_per_port, operator_authorized, startup, scope):
        self.assertEqual((namespace, budget, max_ports, max_frames_per_port, operator_authorized, scope),
                         (self.namespace, self.budget, 2, 128, True, "udp-qualification-v1"))
        self.active = RUN
        self.assertEqual(startup.order, (self.receiver_port, self.sender_port))
        for owner, expected in zip(self.owners, (31, 32), strict=True):
            with self.launch_console(owner, budget) as fd:
                self.assertEqual(fd, expected)
        for port in startup.order:
            self.events.append("resume " + port.attachment.machine_id)
            startup.after_resume(port, budget)
        return (self.broker_result(),)

    def broker_result(self):
        router = EthernetPeerRouter(self.environment, (self.sender_port, self.receiver_port))
        flows = (
            (self.sender_port, self.probes[0], SENDER_PORT, RECEIVER_PORT, PROBE_PAYLOAD),
            (self.receiver_port, self.probes[1], RECEIVER_PORT, SENDER_PORT, DENIED_PAYLOAD),
            (self.receiver_port, self.probes[1], RECEIVER_PORT, CONTROL_PORT, CONTROL_PAYLOAD),
        )
        exchanges = []
        for port, probe, source, destination, payload in flows:
            raw = packet(port, probe.local_address, probe.peer_address, source, destination, enrolled_udp_payload(payload, probe))
            routed = router.route(port, raw)
            delivery = None if routed is None else EthernetDelivery(port, routed.egress, routed.decision, routed.kind, routed.frame)
            exchanges.append(EthernetExchange(port, raw, delivery))
        captures = (EthernetPortCapture(self.sender_port, (exchanges[0],), True, (4,)),
                    EthernetPortCapture(self.receiver_port, tuple(exchanges[1:]), True, (5, 6)))
        return EthernetServiceResult(self.environment.instance_id, "ports-closed", None, captures,
                                     False, 2, 7, self.environment.plan.sha256)

    def read_receiver(self, previous):
        self.events.append("read receiver readiness")
        if previous is None:
            data = self.receiver_ready[:self.receiver_ready.index(b"CHAMELEON_")]
        else:
            self.assertTrue(self.receiver_ready.startswith(previous.data))
            data = self.receiver_ready
        return ActiveConsolePrefix(self.receiver.console.identity, len(data), data)

    def observe_exit(self, *, budget):
        self.assertIs(budget, self.budget)
        self.events.append("exits proved")
        return self.exits

    def stopped(self, role, raw):
        self.assertIn("exits proved", self.events)
        self.events.append("capture " + role)
        return raw

    def stop(self, *, budget):
        self.assertEqual(budget.run_id, RUN)
        self.assertIsNone(budget.cancellation)
        self.assertGreater(budget.deadline, monotonic())
        self.events.append("retired")
        self.active = None

    def run_probe(self, **changes):
        values = dict(sender=self.sender, receiver=self.receiver, policy=self.policy, namespace=self.namespace,
                      budget=self.budget, cleanup_seconds=5, operator_authorized=True)
        return run_native_udp_peer_probe(self.state, self.environment, **(values | changes))

    def test_verified_captures_return_after_receiver_first_startup_clean_exits_and_retirement(self):
        def reserve_output():
            self.assertEqual(self.events, ["lease acquired"])
            self.open_console.assert_not_called()
            self.batch.serve.assert_not_called()
            self.events.append("output reserved")

        observations = []

        def publish_retired(result, bind_publication):
            self.assertEqual(self.events[-1], "retired")
            self.assertIsNone(self.active)
            self.assertEqual(result.exits, self.exits)
            bind_publication("1" * 64, 20, 21)
            self.events.append("published")
            observations.append(result)

        result = self.run_probe(reserve_output=reserve_output, publish_retired=publish_retired)
        self.assertEqual(self.events, [
            "lease acquired", "output reserved", "resume receiver", "read receiver readiness", "read receiver readiness",
            "resume sender", "exits proved", "capture sender", "capture receiver", "retired", "published", "lease released",
        ])
        self.assertEqual(observations, [result])
        self.batch.record_udp_probe_packet_publication.assert_called_once_with(
            RUN, self.exits, manifest_sha256="1" * 64, directory_device=20, directory_inode=21,
            enrollment_sha256=udp_probe_publication_enrollment_sha256(
                self.state, self.environment, sender=self.sender, receiver=self.receiver, policy=self.policy, namespace=NAMESPACE,
            ),
        )
        self.assertEqual(result.receiver_startup_prefix, self.receiver_ready)
        self.assertEqual(result.receiver_started.route.console_sha256, sha256(self.receiver_ready).hexdigest())
        self.assertEqual((result.exits, result.broker_capture), (self.exits, self.broker_result()))
        self.assertEqual(self.open_batch.call_args.kwargs["guests"], (
            replace(self.sender.guest, initrd_bytes=4097), replace(self.receiver.guest, initrd_bytes=4098),
        ))
        self.assertIsNone(self.sender.guest.initrd_bytes)
        self.assertIsNone(self.receiver.guest.initrd_bytes)
        self.assertEqual(tuple(exchange.outcome for exchange in result.evidence.exchanges),
                         ("probe-forwarded", "reply-denied", "control-forwarded"))
        self.assertIsNone(self.active)

    def test_cancellation_during_receiver_readiness_prevents_sender_and_retires_with_fresh_budget(self):
        def cancel(previous):
            self.cancel.set()
            return self.read_receiver(previous)

        self.receiver_handle.read_prefix.side_effect = cancel
        with self.assertRaises(RunCancelled):
            self.run_probe()
        self.assertNotIn("resume sender", self.events)
        self.sender_handle.read_stopped.assert_not_called()
        self.batch.require_clean_exits.assert_not_called()
        self.assertEqual(self.events[-2:], ["retired", "lease released"])

    def test_tagged_images_select_exact_instance_wire_checks_through_managed_start_and_collection(self):
        self.enroll_fixtures(self.environment.instance_id)
        result = self.run_probe()
        self.assertIsNotNone(result.evidence.traffic_tag_sha256)
        self.assertEqual(result.evidence.traffic_tag_sha256, self.probes[0].traffic_tag_sha256)
        self.assertEqual(result.receiver_started.probe_sha256, self.probes[1].sha256)
        self.assertEqual((result.sender_console, result.receiver_console), (self.sender_bytes, self.receiver_bytes))
        self.assertEqual(self.events[-2:], ["retired", "lease released"])

    def test_nonclean_exit_and_changed_retained_readiness_each_refuse_result(self):
        self.batch.require_clean_exits.side_effect = RecoveryRequired("unforced exit unavailable")
        with self.assertRaisesRegex(RecoveryRequired, "unforced exit unavailable"):
            self.run_probe()
        self.sender_handle.read_stopped.assert_not_called()
        self.assertEqual(self.events[-2:], ["retired", "lease released"])

        self.events.clear()
        self.batch.require_clean_exits.side_effect = self.observe_exit
        self.receiver_bytes = b"different header\n" + self.receiver_bytes
        with self.assertRaisesRegex(ContainmentRejected, "lost its admitted readiness prefix"):
            self.run_probe()
        self.assertEqual(self.events[-2:], ["retired", "lease released"])

    def test_declines_wrong_image_and_console_alias_and_preserves_an_existing_pending_run(self):
        for changes in (
            dict(sender=replace(self.sender, image=replace(self.sender.image, routes_sha256="8" * 64))),
            dict(receiver=replace(self.receiver, console=self.sender.console)),
        ):
            with self.subTest(changes=tuple(changes)), self.assertRaises(ContainmentRejected):
                self.run_probe(**changes)
        self.open_batch.assert_not_called()
        self.active = "8" * 32
        reserve_output = Mock()
        with self.assertRaisesRegex(NativeUdpProbeActiveRun, "Retire the existing") as error:
            self.run_probe(reserve_output=reserve_output)
        self.assertEqual(error.exception.run_id, "8" * 32)
        reserve_output.assert_not_called()
        self.open_console.assert_not_called()
        self.batch.serve.assert_not_called()
        self.batch.stop.assert_not_called()
        self.assertEqual(self.active, "8" * 32)

    def test_failed_or_cancelled_output_reservation_never_opens_console_or_reserves_run(self):
        for reserve_output, error in ((Mock(side_effect=PermissionError), PermissionError), (self.cancel.set, RunCancelled)):
            with self.subTest(error=error):
                self.events.clear()
                with self.assertRaises(error):
                    self.run_probe(reserve_output=reserve_output)
                self.assertEqual(self.events, ["lease acquired", "lease released"])
                self.assertIsNone(self.active)
        self.open_console.assert_not_called()
        self.batch.serve.assert_not_called()
        self.batch.stop.assert_not_called()

    def test_conflicting_initrd_extent_refuses_before_reservation_and_preserves_existing_run_priority(self):
        conflicting = replace(self.receiver, guest=replace(self.receiver.guest, initrd_bytes=4097))
        reserve_output = Mock()
        with self.assertRaisesRegex(ContainmentRejected, "initrd extent"):
            self.run_probe(receiver=conflicting, reserve_output=reserve_output)
        self.assertIsNone(self.active)

        self.active = "8" * 32
        with self.assertRaises(NativeUdpProbeActiveRun) as error:
            self.run_probe(receiver=conflicting, reserve_output=reserve_output)
        self.assertEqual(error.exception.run_id, self.active)
        reserve_output.assert_not_called()
        self.open_console.assert_not_called()
        self.batch.serve.assert_not_called()
        self.batch.stop.assert_not_called()

    def test_cleanup_failure_does_not_return_a_qualification(self):
        self.batch.stop.side_effect = RecoveryRequired("retirement unresolved")
        publish_retired = Mock()
        with self.assertRaisesRegex(RecoveryRequired, "retirement unresolved"):
            self.run_probe(publish_retired=publish_retired)
        publish_retired.assert_not_called()
        self.assertEqual(self.active, RUN)
        self.assertEqual(self.events[-1], "lease released")

    def test_publication_failure_does_not_reopen_or_repeat_verified_retirement(self):
        failure = OSError("scripted publication failure")

        def publish_retired(_result, _bind_publication):
            self.assertEqual(self.events[-1], "retired")
            self.assertIsNone(self.active)
            self.events.append("publication error")
            raise failure

        with self.assertRaises(OSError) as caught:
            self.run_probe(publish_retired=publish_retired)
        self.assertIs(caught.exception, failure)
        self.assertEqual(self.events[-3:], ["retired", "publication error", "lease released"])
        self.batch.stop.assert_called_once()
        self.batch.record_udp_probe_packet_publication.assert_not_called()

    @unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires an unprivileged Linux native state lease")
    def test_recovers_staged_packet_through_public_cli_after_runtime_publication_failure(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        output_root = root / "packets"
        output_root.mkdir(mode=0o700)
        self.policy = replace(self.policy, uid=os.geteuid())
        self.state = create_native_qemu_state(
            PurePosixPath(root / "state"), deployment_sha256=DEPLOYMENT, members=self.state.members, operator_authorized=True,
        )
        config = NativeUdpProbeConfiguration(self.state, self.environment, self.sender, self.receiver, self.policy, NAMESPACE)
        provider = Mock()
        provider.read_boot_id.return_value = NAMESPACE.boot_id
        provider.stop_verified.return_value = True

        with open_native_qemu_state(self.state, operator_authorized=True) as lease, ExitStack() as files:
            journal = lease.journal
            self.batch.active_run_id.side_effect = journal.active_run_id
            environments = (self.environment,)
            managed = ManagedQemuEthernetBatch(journal, provider, environments)
            native = NativeQemuEthernetBatch(
                lease, provider, environments, self.namespace, {}, policy=self.policy,
                prepare_inputs=lambda _: nullcontext(), recovery_only=False,
            )

            def serve(*args, **kwargs):
                owners = {owner.member: owner for owner in journal.reserve(RUN, NAMESPACE.boot_id)}
                self.exits = tuple(replace(entry, owner=owners[entry.owner.member]) for entry in self.exits)
                self.owners = tuple(entry.owner for entry in self.exits)
                for entry in self.exits:
                    journal.acknowledge(journal.begin(entry.owner, BatchOperation.START_PAUSED), generation=entry.generation)
                for entry in self.exits:
                    journal.acknowledge(journal.begin(entry.owner, BatchOperation.RESUME))
                return self.serve(*args, **kwargs)

            def observe_exits(*, budget):
                exits = self.observe_exit(budget=budget)
                native._clean_exits.update(exits)
                return exits

            output = None

            def reserve_output():
                nonlocal output
                output = files.enter_context(udp_peer_probe_packet.open_udp_probe_packet_output(
                    output_root, owner_uid=self.policy.uid, run_id=RUN,
                ))

            def publish_retired(result, bind_publication):
                self.assertIsNone(journal.active_run_id())
                self.assertTrue(all(state.phase is BatchPhase.RETIRED for state in journal.states(RUN)))
                self.assertIsNotNone(output)
                output.publish(self.environment, sender=self.sender_port, receiver=self.receiver_port,
                               result=result, bind_publication=bind_publication)

            self.batch.serve.side_effect = serve
            self.batch.require_clean_exits.side_effect = observe_exits
            self.batch.stop.side_effect = managed.stop
            self.batch.record_udp_probe_packet_publication.side_effect = native.record_udp_probe_packet_publication
            with (
                patch.object(udp_peer_probe_packet, "_install_completion_marker", side_effect=OSError(ENOSPC, "scripted rename")),
                self.assertRaises(OSError) as caught,
            ):
                self.run_probe(reserve_output=reserve_output, publish_retired=publish_retired)
            self.assertEqual(caught.exception.errno, ENOSPC)
            self.batch.record_udp_probe_packet_publication.assert_called_once()

        directory = output_root / RUN
        self.assertTrue((directory / "complete.pending").is_file())
        self.assertFalse((directory / "complete.json").exists())
        effects = provider.mock_calls[:]
        with (
            patch.object(probe_cli, "load_native_udp_probe_config", return_value=config),
            patch.object(probe_cli, "pin_network_namespace", side_effect=AssertionError("publication opened a live namespace")),
        ):
            code, reopened = probe_cli.resume_udp_probe_publication_command(
                root / "topology.json", lab=root / "lab.json", output=output_root, run_id=RUN, operator_authorized=True, timeout=10,
            )
        self.assertEqual((code, reopened), (0, {"ok": True, **udp_peer_probe_packet.verify_udp_probe_packet(directory)}))
        self.assertFalse((directory / "complete.pending").exists())
        self.assertEqual(provider.mock_calls, effects)
        self.open_batch.assert_called_once()

    def test_check_opens_the_exact_enrollments_under_lease_without_start_or_retirement(self):
        def check(*, budget):
            self.assertEqual(budget, self.budget)
            self.assertEqual(self.events, ["lease acquired"])
            self.assertEqual([call.args[0] for call in self.open_console.call_args_list],
                             [self.sender.console, self.receiver.console])

        self.batch.check_launch_ready.side_effect = check
        check_native_udp_peer_probe(
            self.state, self.environment, sender=self.sender, receiver=self.receiver, policy=self.policy,
            namespace=self.namespace, budget=self.budget, operator_authorized=True,
        )
        self.assertEqual(self.events, ["lease acquired", "lease released"])
        self.batch.check_launch_ready.assert_called_once_with(budget=self.budget)
        self.batch.serve.assert_not_called()
        self.batch.stop.assert_not_called()

    def test_check_of_pending_deployment_reports_the_original_run_and_refuses_console_admission(self):
        self.active = "7" * 32
        with self.assertRaises(NativeUdpProbeActiveRun) as raised:
            check_native_udp_peer_probe(
                self.state, self.environment, sender=self.sender, receiver=self.receiver, policy=self.policy,
                namespace=self.namespace, budget=self.budget, operator_authorized=True,
            )
        self.assertEqual(raised.exception.run_id, self.active)
        self.batch.check_launch_ready.assert_not_called()
        self.open_console.assert_not_called()
        self.batch.stop.assert_not_called()
