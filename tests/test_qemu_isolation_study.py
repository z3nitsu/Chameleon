# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the managed isolation study with owned streams and a scripted provider."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext
from dataclasses import asdict, replace
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import socket
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, monotonic_ns
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon import qemu_isolation_cli as cli, qemu_isolation_study as study, qemu_managed_batch, qemu_native_launcher
from chameleon import udp_peer_probe_packet
from chameleon.broker_isolation import _exercise
from chameleon.broker_isolation_fixture import bind_isolation_fixture, isolation_fixture
from chameleon.cgroup_workload_evidence import CGROUP_WORKLOAD_ARTIFACT, encode_cgroup_workload
from chameleon.console_capture import ActiveConsolePrefix, LogIdentity
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired
from chameleon.evidence_manifest import canonical_json
from chameleon.host_link_identity import pin_network_namespace
from chameleon.isolation_probe import encode_isolation_probe_record
from chameleon.isolation_probe_console import IsolationProbeConsoleError, find_isolation_probe_started
from chameleon.isolation_probe_enrollment import compile_isolation_probe
from chameleon.isolation_study_packet import (
    open_isolation_study_output, publish_isolation_study_packet, verify_isolation_study_packet,
)
from chameleon.native_paused_enrollment import native_paused_enrollment_sha256, verify_native_paused_enrollment
from chameleon.network_dns_port import DnsEthernetSession
from chameleon.network_peer_port import EthernetPeerRouter
from chameleon.network_policy import NetworkPolicy
from chameleon.probe_profile import ISOLATION_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_batch_journal import BatchGeneration, BatchMember, BatchOperation, BatchPhase
from chameleon.qemu_dns_environment import QemuDnsPortCandidate
from chameleon.qemu_dns_session import QemuDnsPortEnrollment
from chameleon.qemu_ethernet_environment import _QemuEthernetEnvironment
from chameleon.qemu_managed_batch import StartedBatchPort
from chameleon.qemu_native_firmware import NATIVE_QEMU_FIRMWARE_FILES, NativeQemuFirmware
from chameleon.qemu_native_launcher import NativeQemuEthernetBatch, NativeQemuExit, NativeQemuGuest, NativeQemuLaunchPolicy
from chameleon.qemu_native_state import create_native_qemu_state, open_native_qemu_state
from chameleon.qemu_stream_launch import NativeQemuBinding, QemuStreamLaunchProfile
from chameleon.qemu_stream_network import QemuFrameStream
from chameleon.qemu_udp_probe_consoles import observe_empty_udp_probe_console
from chameleon.scoped_route_probe_console import expected_scoped_route_readiness
from chameleon.scoped_route_probe_receipt import ScopedIsolationProbeReceipt
from cgroup_fixtures import memory_sample, namespace_sample
from test_boot_artifacts import policy as boot_policy
from test_qemu_batch_journal import DEPLOYMENT, RUN, _GUARD
from test_qemu_dns_environment import EXECUTABLE, receipt


def _groups(root, uid):
    groups = []
    for fixture in isolation_fixture():
        guests = []
        for port in fixture.ports:
            instance, role = port.instance_id, port.attachment.machine_id
            routes, probe = compile_isolation_probe(
                instance, role, environment_sha256=fixture.binding.plan.sha256,
                guest_mac=port.guest_mac.hex(":"), frontend_mac=port.frontend_mac.hex(":"),
            )
            index = 3 * len(groups) + len(guests) + 1
            digest = f"{index:064x}"
            boot = boot_policy(f"/private/isolation-test/{index}", owner_uid=uid)
            boot = replace(boot, initrd=replace(boot.initrd, sha256=digest))
            binding = NativeQemuBinding(f"b13f0a5e-7e21-4a3e-9655-{index:012x}")
            guest = NativeQemuGuest(binding, port, boot, ISOLATION_PROBE_KERNEL_COMMAND_LINE, 1, 128, 5)
            image = ScopedIsolationProbeReceipt(
                guest.kernel_cmdline, role, routes.environment_sha256, routes.sha256,
                "4" * 64, "5" * 64, "6" * 64, digest, 8192 + index, probe.sha256,
            )
            parent = root / f"console-{index}"
            parent.mkdir(mode=0o700)
            path = parent / "serial"
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            console = observe_empty_udp_probe_console(PurePosixPath(path), owner_uid=uid)
            guests.append(study.NativeIsolationGuest(guest, image, console))
        groups.append(study.NativeIsolationEnvironment(fixture.binding, tuple(guests)))
    return tuple(groups)


class IsolationListenerStartupTests(unittest.TestCase):
    def test_samples_original_prefixes_in_resume_order_after_out_of_order_readiness(self):
        fixture = isolation_fixture()[0]
        listeners, sources, samples = [], {}, []
        ports = tuple(port for port in fixture.ports if port.attachment.machine_id != "sender")
        for index, port in enumerate(ports, 1):
            role = port.attachment.machine_id
            member = BatchMember(port.instance_id, role, f"b13f0a5e-7e21-4a3e-9655-{index:012x}")
            routes, probe = compile_isolation_probe(
                port.instance_id, role, environment_sha256=fixture.binding.plan.sha256,
                guest_mac=port.guest_mac.hex(":"), frontend_mac=port.frontend_mac.hex(":"),
            )
            listeners.append(SimpleNamespace(member=member, probe=probe, routes=routes))
            early = b"kernel startup\r\n" + expected_scoped_route_readiness(routes)
            full = early + encode_isolation_probe_record(probe, phase="started").replace(b"\n", b"\r\n")
            identity = LogIdentity(1, index)
            samples.append(ActiveConsolePrefix(identity, len(full), full))
            sources[member] = Mock()
            if index == 1:
                incomplete = ActiveConsolePrefix(identity, len(early), early)
                sources[member].read_prefix.side_effect = (incomplete, samples[-1])
            else:
                sources[member].read_prefix.return_value = samples[-1]

        with patch.object(study, "monotonic_ns", side_effect=(10, 20, 30)), patch.object(study, "sleep"):
            result = study._ready_listeners(tuple(listeners), sources, Budget(RUN, monotonic() + 5), 4096)

        self.assertEqual(result, tuple(study.NativeIsolationListenerStartup(listener.member, sampled_at, prefix.data)
                                       for listener, sampled_at, prefix in zip(listeners, (30, 20), samples, strict=True)))
        self.assertEqual(sources[listeners[0].member].read_prefix.call_args.args, (incomplete,))
        sources[listeners[1].member].read_prefix.assert_called_once_with(None)


@unittest.skipUnless(sys.platform == "linux", "Requires Linux native state and anonymous Unix socketpairs")
class NativeIsolationStudyTests(unittest.TestCase):
    def setUp(self):
        uid = os.geteuid()
        if uid == 0:
            self.skipTest("Native journal and console enrollment require an unprivileged owner")
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.groups = _groups(self.root, uid)
        self.guests = tuple(guest for group in self.groups for guest in group.guests)
        self.guests_by_member = {guest.member: guest for guest in self.guests}
        self.listeners = tuple(guest for guest in self.guests if guest.probe.role != "sender")
        self.order = self.listeners + tuple(guest for guest in self.guests if guest.probe.role == "sender")
        self.state = create_native_qemu_state(self.root / "state", deployment_sha256=DEPLOYMENT,
                                              members=tuple(self.guests_by_member), operator_authorized=True)
        firmware = NativeQemuFirmware("/private/isolation-test/firmware", 0, tuple((name, "7" * 64) for name in NATIVE_QEMU_FIRMWARE_FILES))
        self.policy = NativeQemuLaunchPolicy(EXECUTABLE.sha256, uid, "chameleon-qemu", 128 * 1024, 6, 768, firmware=firmware)
        self.namespace = self.enterContext(pin_network_namespace())
        self.owned = self.enterContext(ExitStack())
        self.provider = Mock()
        self.provider.read_boot_id.return_value = self.namespace.identity.boot_id
        self.provider.verify_paused.side_effect = self.verify_paused
        self.provider.stop_verified.return_value = True
        self.attachments, self.children, self.peers, self.writers, self.resumed = {}, {}, {}, {}, []
        self.listener_prefixes = {}
        self.future = None
        self.invalid_listener = None
        self.packet_root = self.root / "packets"
        self.packet_root.mkdir(mode=0o700)
        self.enterContext(patch.object(study, "open_native_qemu_ethernet_batch", side_effect=self.attach_provider))
        self.enterContext(patch.object(qemu_managed_batch, "open_enrolled_qemu_ethernet_environments", side_effect=self.open_streams))
        self.wait_exit = self.enterContext(patch.object(qemu_native_launcher, "_wait_owned_clean_exit", side_effect=self.observe_exit))
        self.final_inventory = self.enterContext(patch.object(qemu_native_launcher, "require_loopback_only"))
        self.cgroup_open = self.enterContext(patch.object(study, "open_current_cgroup", side_effect=AssertionError("Unexpected cgroup measurement")))

    @contextmanager
    def attach_provider(self, state, environments, *, guests, policy, namespace, open_console, operator_authorized):
        self.assertIs(state, self.state)
        self.assertIs(policy, self.policy)
        self.assertIs(namespace, self.namespace)
        self.assertIs(operator_authorized, True)
        self.assertEqual(tuple(guest.initrd_bytes for guest in guests), tuple(entry.image.archive_bytes for entry in self.guests))
        with open_native_qemu_state(state, operator_authorized=True) as lease, ThreadPoolExecutor(max_workers=1) as fixture:
            self.journal = lease.journal

            def start(intent, budget):
                self.assertEqual(intent.operation, BatchOperation.START_PAUSED)
                self.assertEqual(self.journal.native_namespace(RUN), namespace.identity)
                guest = self.guests_by_member[intent.owner.member].guest
                index = len(self.children) + 1
                port = guest.port
                broker, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
                self.peers[port] = self.owned.enter_context(peer)
                profile = QemuStreamLaunchProfile(
                    guest.binding, f"chameleon-{intent.owner.launch_id}", None,
                    guest.boot_artifacts.kernel.path, guest.boot_artifacts.initrd.path, guest.kernel_cmdline,
                    port.guest_mac, 34, guest.pci_slot, expected_monitor_fd=35,
                )
                candidate = QemuDnsPortCandidate(QemuDnsPortEnrollment(guest.binding.domain_uuid, port),
                                                self.owned.enter_context(broker), 100 + index, profile,
                                                200 + index, 300 + index, EXECUTABLE)
                attachment = receipt(candidate, index)
                self.attachments[port] = attachment
                generation = BatchGeneration(attachment.pid, attachment.start_ticks, attachment.argv_sha256)
                self.journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=namespace.identity)
                guard = replace(_GUARD, pid=generation.pid, boot_id=intent.owner.boot_id, start_ticks=generation.start_ticks,
                                process_inode=1000 + index, pidfd_inode=2000 + index)
                self.journal.record_native_guard(intent, identity=guard, argv_sha256=generation.argv_sha256)
                self.children[intent.owner] = qemu_native_launcher._OwnedNativeQemuChild(NativeQemuExit(intent.owner, generation), Mock(), 400 + index)
                with open_console(intent.owner, budget) as writer:
                    self.writers[intent.owner.member] = writer
                return StartedBatchPort(candidate, generation)

            def resume(intent, budget):
                self.assertEqual(intent.operation, BatchOperation.RESUME)
                entry = self.order[len(self.resumed)]
                self.assertEqual((intent.owner.member, intent.generation), (entry.member, self.children[intent.owner].identity.generation))
                if entry.probe.role == "sender":
                    states = {state.owner.member: state for state in self.journal.states(RUN)}
                    for listener in self.listeners:
                        self.assertIs(states[listener.member].phase, BatchPhase.RUNNING)
                        self.assertIsNone(states[listener.member].pending)
                        raw = Path(listener.console.path).read_bytes()
                        self.assertIsNotNone(find_isolation_probe_started(raw, routes=listener.routes, probe=listener.probe))
                        self.listener_prefixes.setdefault(listener.member, raw)
                raw = expected_scoped_route_readiness(entry.routes) + encode_isolation_probe_record(entry.probe, phase="started")
                if entry.probe.role != "sender":
                    raw = b"kernel startup\r\n" + raw.replace(b"\n", b"\r\n")
                if entry.member == self.invalid_listener:
                    raw = raw.replace(entry.probe.sha256.encode("ascii"), b"0" * 64)
                self.assertEqual(os.write(self.writers[entry.member], raw), len(raw))
                self.resumed.append(entry.member)
                if len(self.resumed) == len(self.order):
                    self.future = fixture.submit(self.traffic, budget.deadline)
                return True

            self.provider.start_paused.side_effect = start
            self.provider.resume.side_effect = resume
            batch = NativeQemuEthernetBatch(lease, self.provider, environments, namespace, {RUN: self.children},
                                             policy=policy, prepare_inputs=lambda _: nullcontext(), recovery_only=False)
            with patch.object(batch, "_prepare_launch", return_value=nullcontext()):
                yield batch

    @contextmanager
    def open_streams(self, inventory, *, scope, **_kwargs):
        self.assertEqual(scope, "udp-qualification-v1")
        with ExitStack() as owned:
            barrier = object()
            runtimes = []
            for environment, entries in inventory:
                policy = NetworkPolicy((environment,))
                sessions = tuple((DnsEthernetSession(
                    policy, item.enrollment.port, owned.enter_context(QemuFrameStream(item.broker, duplex=True)),
                ), self.attachments[item.enrollment.port]) for item in entries)
                runtimes.append(_QemuEthernetEnvironment(environment, sessions, service_batch=barrier, service_batch_size=len(inventory)))
            yield tuple(runtimes)

    def verify_paused(self, owner, generation, port, attachment, budget):
        self.assertEqual(budget.run_id, RUN)
        self.assertEqual(port, self.guests_by_member[owner.member].guest.port)
        self.assertEqual(attachment, self.attachments[port])
        self.assertEqual(generation, self.children[owner].identity.generation)
        self.assertEqual(len(self.writers), 6)
        return True

    def traffic(self, deadline):
        fixtures = bind_isolation_fixture(tuple((group.environment, tuple(guest.guest.port for guest in group.guests))
                                                 for group in self.groups))
        with ExitStack() as owned:
            peers = {port: (owned.enter_context(QemuFrameStream(sock, duplex=True)), sock) for port, sock in self.peers.items()}
            received = _exercise(fixtures, peers, deadline)
            expected = {port: [] for port in peers}
            for fixture in fixtures:
                router = EthernetPeerRouter(fixture.binding, fixture.ports)
                for case in fixture.cases:
                    if case.egress is not None:
                        expected[case.egress].append(router.route(case.ingress, case.frame).frame.hex())
            self.assertEqual(received, expected)
            for guest in self.guests:
                record = encode_isolation_probe_record(guest.probe, phase="success")
                self.assertEqual(os.write(self.writers[guest.member], record), len(record))

    def observe_exit(self, child, budget):
        self.assertIsNotNone(self.future)
        self.future.result(timeout=max(0, budget.deadline - monotonic()))
        self.assertEqual(child.identity, self.children[child.identity.owner].identity)

    def run_study(self, reserve, *, budget=None, **options):
        return study.run_native_isolation_study(self.state, self.groups, policy=self.policy, namespace=self.namespace,
                                                budget=budget or Budget(RUN, monotonic() + 12), cleanup_seconds=5,
                                                operator_authorized=True, reserve_output=reserve, **options)

    def script_cgroup(
        self, execution_budget, *, limit=1048576, changed_final_scope=False, changed_final_limit=False, peak_rollback_at=None,
    ):
        observations = []
        phases = iter(("before", "admitted", "retired"))
        group = Mock(observer_namespaces=namespace_sample({})["observer_namespaces"],
                     boot_id=self.namespace.identity.boot_id, pid=3001, scope_sha256="c" * 64)

        def observe(budget, *, expected_pids, retain_membership):
            phase = next(phases)
            self.assertIs(retain_membership, True)
            self.assertEqual(budget.run_id, RUN)
            pids = {group.pid}
            if phase == "before":
                self.assertIs(budget, execution_budget)
                self.assertIsNone(self.journal.active_run_id())
                self.provider.start_paused.assert_not_called()
                self.assertEqual(tuple(self.packet_root.iterdir()), ())
            elif phase == "admitted":
                self.assertIs(budget, execution_budget)
                self.assertEqual(self.journal.active_run_id(), RUN)
                self.assertEqual(self.provider.verify_paused.call_count, 6)
                self.provider.resume.assert_not_called()
                states = self.journal.states(RUN)
                self.assertEqual(len(states), 6)
                self.assertTrue(all(row.phase is BatchPhase.PAUSED and row.pending is None for row in states))
                self.assertEqual({row.generation for row in states}, {child.identity.generation for child in self.children.values()})
                pids.update(row.generation.pid for row in states)
            else:
                self.assertIsNot(budget, execution_budget)
                self.assertIsNone(budget.cancellation)
                self.assertEqual(self.provider.stop_verified.call_count, 6)
                self.assertTrue(all(call.args[1] is budget for call in self.provider.stop_verified.call_args_list))
                self.final_inventory.assert_called_once()
                self.assertIsNone(self.journal.active_run_id())
                self.assertTrue(all(row.phase is BatchPhase.RETIRED for row in self.journal.states(RUN)))
            self.assertEqual(expected_pids, frozenset(pids))
            start = monotonic_ns()
            usage, peak = {"before": (11, 200), "admitted": (21, 400), "retired": (31, 800)}[phase]
            if phase == peak_rollback_at:
                peak = 150
            raw = {"memory.current": "100\n", "memory.peak": f"{peak}\n",
                   "cpu.stat": f"usage_usec {usage}\nuser_usec {usage - 1}\nsystem_usec 1\n",
                   "cgroup.stat": "nr_descendants 0\nnr_dying_descendants 0\n"}
            membership = {"before": "".join(f"{pid}\n" for pid in sorted(pids)),
                          "after": "".join(f"{pid}\n" for pid in sorted(pids, reverse=True))}
            scope = "d" * 64 if phase == "retired" and changed_final_scope else group.scope_sha256
            observations.append(phase)
            sample = {"schema_version": 2, "scope": "current-cgroup-v2-counters", "scope_sha256": scope,
                    "window_start_ns": start, "window_end_ns": monotonic_ns(), "process_count": len(pids),
                    "descendants": 0, "dying_descendants": 0, "memory_current_bytes": 100,
                    "lifetime_memory_peak_bytes": peak, "cpu_usage_usec": usage, "cpu_user_usec": usage - 1,
                    "cpu_system_usec": 1, "raw": raw, "membership": membership}
            return namespace_sample(memory_sample(sample, limit=2097152 if phase == "retired" and changed_final_limit else limit))

        @contextmanager
        def open_cgroup(*, budget, workload_controls):
            self.assertIs(workload_controls, True)
            self.assertIs(budget, execution_budget)
            self.assertIsNone(self.journal.active_run_id())
            observations.append("open")
            try:
                yield group
            finally:
                observations.append("close")

        group.observe.side_effect = observe
        self.cgroup_open.side_effect = open_cgroup
        return observations

    def qualify_paused(self):
        return study.qualify_native_isolation_study_paused(
            self.state, self.groups, policy=self.policy, namespace=self.namespace,
            budget=Budget(RUN, monotonic() + 5), operator_authorized=True, cleanup_seconds=5,
        )

    def assert_retired(self):
        with open_native_qemu_state(self.state, operator_authorized=True) as lease:
            self.assertIsNone(lease.journal.active_run_id())
            self.assertEqual(lease.journal.native_namespace(RUN), self.namespace.identity)
            states = lease.journal.states(RUN)
            self.assertTrue(all(state.phase is BatchPhase.RETIRED and state.pending is None for state in states))
            self.assertEqual({state.owner: state.generation for state in states},
                             {owner: child.identity.generation for owner, child in self.children.items()})
        self.final_inventory.assert_called_once()
        self.assertEqual([call.args[0].owner.member for call in self.provider.stop_verified.call_args_list],
                         sorted(self.state.members, reverse=True))

    def test_listener_barrier_original_exits_and_broker_denials_survive_packet_reopen(self):
        with ExitStack() as publication:
            output = None

            def reserve():
                nonlocal output
                self.assertIsNone(self.journal.active_run_id())
                output = publication.enter_context(open_isolation_study_output(self.packet_root, owner_uid=self.policy.uid, run_id=RUN))

            result = self.run_study(reserve)
            self.assertIsNone(result.workload)
            self.cgroup_open.assert_not_called()
            self.assert_retired()
            self.assertEqual(self.wait_exit.call_count, 6)
            self.assertCountEqual(result.exits, (child.identity for child in self.children.values()))
            self.assertEqual(tuple(member for member, _ in result.resume_ack_ns), tuple(entry.member for entry in self.order))
            stamps = tuple(stamp for _, stamp in result.resume_ack_ns)
            self.assertLessEqual(stamps[3], result.listener_barrier_ns)
            self.assertLessEqual(result.listener_barrier_ns, stamps[4])
            samples = result.listener_startup
            self.assertIsNotNone(samples)
            stopped = dict(result.consoles)
            for sample, listener in zip(samples, self.listeners, strict=True):
                self.assertEqual(sample.member, listener.member)
                self.assertLessEqual(stamps[3], sample.monotonic_ns)
                self.assertLessEqual(sample.monotonic_ns, result.listener_barrier_ns)
                self.assertEqual(sample.prefix, self.listener_prefixes[listener.member])
                self.assertEqual(sample.prefix, stopped[listener.guest.port][:len(sample.prefix)])
            self.assertFalse((self.packet_root / RUN / "complete.json").exists())
            report = publish_isolation_study_packet(output, self.groups, result)

        self.assertEqual(report, verify_isolation_study_packet(self.packet_root / RUN))
        self.assertEqual(report["version"], 3)
        self.assertEqual(report["listener_startup"], [
            {**asdict(sample.member), "monotonic_ns": sample.monotonic_ns, "length": len(sample.prefix),
             "sha256": sha256(sample.prefix).hexdigest()} for sample in samples
        ])
        self.assertEqual((len(report["recorded_clean_exits"]), len(report["consoles"]), len(report["controls"])), (6, 6, 14))
        self.assertCountEqual([(row["instance_id"], row["case"]) for row in report["controls"] if row["egress_machine"] is None],
                              [(instance, case) for instance in ("alpha", "beta")
                               for case in ("ungranted-peer", "other-environment", "outside-topology")])

    def test_resumes_fully_staged_publication_after_rename_failure_without_provider_operations(self):
        config = SimpleNamespace(state=self.state, groups=self.groups, policy=self.policy, namespace=self.namespace.identity)
        lab = self.root / "lab.json"
        with patch.object(cli, "load_native_isolation_config", return_value=config):
            with (
                patch.object(cli, "uuid4", return_value=SimpleNamespace(hex=RUN)),
                patch.object(cli, "pin_network_namespace", return_value=nullcontext(self.namespace)),
                patch.object(udp_peer_probe_packet, "_install_completion_marker", side_effect=OSError("marker interrupted")),
            ):
                code, failed = cli.qualify_isolation_study_command(
                    lab=lab, output=self.packet_root, operator_authorized=True, timeout=12, cleanup_timeout=5,
                )
            self.assertEqual((code, failed["ok"], failed["attempt_id"], failed["publication_receipt_recorded"]), (1, False, RUN, True))
            self.assert_retired()
            directory = self.packet_root / RUN
            self.assertFalse((directory / "complete.json").exists())
            staged = (directory / "complete.pending").read_bytes()
            manifest = sha256(staged).hexdigest()
            enrollment = study.isolation_paused_enrollment_sha256(self.state, self.groups, self.policy, self.namespace.identity)
            with open_native_qemu_state(self.state, operator_authorized=True) as lease:
                info = directory.stat()
                receipt = lease.journal.isolation_packet_publication(
                    RUN, enrollment_sha256=enrollment, native_namespace=self.namespace.identity,
                )
                self.assertEqual(receipt, (manifest, info.st_dev, info.st_ino))

            self.provider.reset_mock()
            with patch.object(cli, "pin_network_namespace", side_effect=AssertionError("Publication reopened network scope")):
                for _ in range(2):
                    code, report = cli.resume_isolation_study_publication_command(
                        lab=lab, output=self.packet_root, run_id=RUN, operator_authorized=True, timeout=5,
                    )
                    self.assertEqual((code, report), (0, {"ok": True, **verify_isolation_study_packet(
                        directory, expected_manifest_sha256=manifest,
                    )}))
            self.assertEqual(self.provider.mock_calls, [])
            self.assertEqual((directory / "complete.json").read_bytes(), staged)
            self.assertFalse((directory / "complete.pending").exists())

    def test_invalid_listener_startup_stops_every_original_guest_before_sender_resume(self):
        self.invalid_listener = self.listeners[-1].member
        with ExitStack() as publication:
            def reserve():
                publication.enter_context(open_isolation_study_output(self.packet_root, owner_uid=self.policy.uid, run_id=RUN))

            with self.assertRaises(IsolationProbeConsoleError):
                self.run_study(reserve)
        self.assertEqual(self.resumed, [entry.member for entry in self.listeners])
        self.assertIsNone(self.future)
        self.wait_exit.assert_not_called()
        self.assert_retired()
        self.assertFalse((self.packet_root / RUN / "complete.json").exists())

    def test_measured_study_binds_exact_cgroup_phases_to_the_completed_packet(self):
        self._check_measured_study()

    def test_matching_leaf_limit_allows_measurement_and_publication(self):
        self._check_measured_study(required_leaf_memory_bytes=1048576)

    def _check_measured_study(self, **options):
        budget = Budget(RUN, monotonic() + 12, Event())
        observed = self.script_cgroup(budget)
        with ExitStack() as publication:
            output = None

            def reserve():
                nonlocal output
                self.assertEqual(observed, ["open", "before"])
                output = publication.enter_context(open_isolation_study_output(self.packet_root, owner_uid=self.policy.uid, run_id=RUN))

            result = self.run_study(reserve, budget=budget, measure_workload_cgroup=True, **options)
            self.assert_retired()
            self.assertEqual(observed, ["open", "before", "admitted", "retired", "close"])
            workload = result.workload
            self.assertIsNotNone(workload)
            self.assertEqual(workload.guests, tuple(sorted((entry.generation for entry in result.exits), key=lambda entry: entry.pid)))
            self.assertEqual([row["process_count"] for row in (workload.before, workload.admitted, workload.retired)], [1, 7, 1])
            self.assertLessEqual(workload.before["window_end_ns"], result.captures[0].window_start_ns)
            self.assertLessEqual(result.captures[0].window_start_ns, workload.admitted["window_start_ns"])
            self.assertLessEqual(workload.admitted["window_end_ns"], result.resume_ack_ns[0][1])
            self.assertLessEqual(result.captures[0].window_end_ns, workload.retired["window_start_ns"])
            report = publish_isolation_study_packet(output, self.groups, result)

        directory = self.packet_root / RUN
        self.assertEqual(report, verify_isolation_study_packet(directory))
        self.assertEqual(report["version"], 3)
        summary = report["workload_resources"]
        self.assertEqual(summary["launch_profile"]["executable_sha256"], self.policy.executable_sha256)
        self.assertEqual(len(summary["launch_profile"]["guests"]), len(result.exits))
        self.assertEqual((summary["scope"], summary["membership_verification"], summary["guest_count"]),
                         ("native-udp-isolation-study-cgroup-v2", "exact-pid-set", 6))
        self.assertEqual((summary["cpu_usage_delta_usec"], summary["memory_peak_before_bytes"], summary["lifetime_memory_peak_bytes"]),
                         (20, 200, 800))
        data = (directory / CGROUP_WORKLOAD_ARTIFACT).read_bytes()
        self.assertEqual(data, encode_cgroup_workload(workload))
        self.assertEqual(summary["artifact_sha256"], sha256(data).hexdigest())
        self.assertEqual(summary["memory_control"]["limit_bytes"], 1048576)

    def test_leaf_limit_requires_measurement_and_a_positive_integer(self):
        reserve = Mock()
        with self.assertRaisesRegex(ContainmentRejected, r"memory\.max"):
            self.run_study(reserve, required_leaf_memory_bytes=1048576)
        for limit in (0, -1, 2**64, True, 1048576.0, "1048576"):
            with self.subTest(limit=limit), self.assertRaisesRegex(ContainmentRejected, r"memory\.max"):
                self.run_study(reserve, measure_workload_cgroup=True, required_leaf_memory_bytes=limit)
        self.cgroup_open.assert_not_called()
        reserve.assert_not_called()
        self.provider.start_paused.assert_not_called()

    def test_leaf_limit_mismatch_releases_the_lease_before_output_or_dispatch(self):
        for observed in (524288, 2097152, None):
            with self.subTest(observed=observed):
                budget = Budget(RUN, monotonic() + 12, Event())
                observations = self.script_cgroup(budget, limit=observed)
                reserve, publish = Mock(), Mock()
                with self.assertRaisesRegex(ContainmentRejected, r"memory\.max"):
                    self.run_study(reserve, budget=budget, measure_workload_cgroup=True,
                                   required_leaf_memory_bytes=1048576, publish_retired=publish)
                self.assertEqual(observations, ["open", "before", "close"])
                reserve.assert_not_called()
                publish.assert_not_called()
                self.provider.start_paused.assert_not_called()
                self.provider.resume.assert_not_called()
                self.assertEqual(tuple(self.packet_root.iterdir()), ())
                with open_native_qemu_state(self.state, operator_authorized=True) as lease:
                    self.assertIsNone(lease.journal.active_run_id())

    def test_changed_final_limit_withholds_publication_after_verified_retirement(self):
        budget = Budget(RUN, monotonic() + 12, Event())
        observations = self.script_cgroup(budget, changed_final_limit=True)
        with ExitStack() as publication:
            def reserve():
                publication.enter_context(open_isolation_study_output(self.packet_root, owner_uid=self.policy.uid, run_id=RUN))

            with self.assertRaisesRegex(ContainmentRejected, "memory.max limit changed"):
                self.run_study(reserve, budget=budget, measure_workload_cgroup=True)
        self.assert_retired()
        self.assertEqual(observations, ["open", "before", "admitted", "retired", "close"])
        self.assertFalse((self.packet_root / RUN / "complete.json").exists())

    def test_decreasing_peak_while_paused_retires_all_guests_without_resume(self):
        budget = Budget(RUN, monotonic() + 12, Event())
        observations = self.script_cgroup(budget, peak_rollback_at="admitted")
        publish = Mock()
        with self.assertRaisesRegex(ContainmentRejected, "cumulative counters decreased"):
            self.run_study(Mock(), budget=budget, measure_workload_cgroup=True, publish_retired=publish)
        self.provider.resume.assert_not_called()
        publish.assert_not_called()
        self.assert_retired()
        self.assertEqual(observations, ["open", "before", "admitted", "close"])

    def test_decreasing_peak_after_retirement_withholds_publication(self):
        budget = Budget(RUN, monotonic() + 12, Event())
        observations = self.script_cgroup(budget, peak_rollback_at="retired")
        publish = Mock()
        with self.assertRaisesRegex(ContainmentRejected, "cumulative counters decreased"):
            self.run_study(Mock(), budget=budget, measure_workload_cgroup=True, publish_retired=publish)
        publish.assert_not_called()
        self.assert_retired()
        self.assertEqual(observations, ["open", "before", "admitted", "retired", "close"])

    def test_changed_final_cgroup_scope_withholds_publication_after_verified_retirement(self):
        budget = Budget(RUN, monotonic() + 12, Event())
        observed = self.script_cgroup(budget, changed_final_scope=True)
        with ExitStack() as publication:
            def reserve():
                publication.enter_context(open_isolation_study_output(self.packet_root, owner_uid=self.policy.uid, run_id=RUN))

            with self.assertRaisesRegex(ContainmentRejected, "cgroup scope changed"):
                self.run_study(reserve, budget=budget, measure_workload_cgroup=True)
        self.assert_retired()
        self.assertEqual(observed, ["open", "before", "admitted", "retired", "close"])
        self.assertEqual(self.wait_exit.call_count, 6)
        self.assertFalse((self.packet_root / RUN / "complete.json").exists())

    def test_paused_qualification_observes_six_exact_guests_without_starting_any_worker(self):
        def verify_paused(owner, generation, port, attachment, budget):
            states = self.journal.states(RUN)
            self.assertEqual(len(states), 6)
            self.assertTrue(all(state.phase is BatchPhase.PAUSED and state.pending is None for state in states))
            self.assertTrue(all(os.fstat(writer).st_size == 0 for writer in self.writers.values()))
            return self.verify_paused(owner, generation, port, attachment, budget)

        self.provider.verify_paused.side_effect = verify_paused
        with (
            patch.object(qemu_managed_batch, "serve_paused_qemu_ethernet_batch") as service,
            patch.object(QemuFrameStream, "read_frame") as read_frame,
            patch.object(QemuFrameStream, "write_frame") as write_frame,
        ):
            report, digest = self.qualify_paused()
        for operation in (service, read_frame, write_frame, self.provider.resume, self.wait_exit):
            operation.assert_not_called()
        calls = [entry[0] for entry in self.provider.mock_calls if entry[0] in ("start_paused", "verify_paused", "stop_verified")]
        self.assertEqual(calls, ["start_paused"] * 6 + ["verify_paused"] * 6 + ["stop_verified"] * 6)
        self.assertCountEqual((call.args[0].member for call in self.provider.verify_paused.call_args_list), self.state.members)
        self.assert_retired()
        self.assertTrue(all(Path(guest.console.path).read_bytes() == b"" for guest in self.guests))
        self.assertEqual(tuple(self.packet_root.iterdir()), ())

        groups = tuple((group.environment, tuple((guest.probe.role, guest.guest, guest.image, guest.console)
                                                for guest in group.guests)) for group in self.groups)
        expected = native_paused_enrollment_sha256("udp-isolation-study", self.state, policy=self.policy,
                                                  namespace=self.namespace.identity, groups=groups)
        self.assertEqual(report, {
            "version": 2, "scope": "native-qemu-batch-paused-qualification", "run_id": RUN,
            "deployment_sha256": DEPLOYMENT, "enrollment_sha256": expected,
            "instances": [{"instance_id": group.environment.instance_id,
                           "environment_sha256": group.environment.plan.sha256,
                           "machine_ids": ["receiver", "sender", "witness"]} for group in self.groups],
        })
        self.assertEqual(digest, sha256(canonical_json(report)).hexdigest())
        with open_native_qemu_state(self.state, operator_authorized=True) as lease:
            retained, retained_digest = lease.journal.paused_report(RUN, native_namespace=self.namespace.identity)
        self.assertEqual((retained, retained_digest), (report, digest))
        self.assertEqual(verify_native_paused_enrollment(retained, expected), "exact-enrollment")
        changed_policy = replace(self.policy, executable_sha256="8" * 64)
        for changed in (
            study.isolation_paused_enrollment_sha256(self.state, self.groups, changed_policy, self.namespace.identity),
            native_paused_enrollment_sha256("udp-peer-batch", self.state, policy=self.policy,
                                            namespace=self.namespace.identity, groups=groups),
        ):
            self.assertNotEqual(changed, expected)
            with self.assertRaisesRegex(RecoveryRequired, "exact enrolled native configuration"):
                verify_native_paused_enrollment(retained, changed)

    def test_paused_report_is_unavailable_when_one_stop_is_unacknowledged(self):
        self.provider.stop_verified.side_effect = [False, True, True, True, True, True]
        with self.assertRaisesRegex(RecoveryRequired, "cleanup remains unresolved"):
            self.qualify_paused()
        self.provider.resume.assert_not_called()
        self.wait_exit.assert_not_called()
        self.final_inventory.assert_not_called()
        self.assertEqual(self.provider.verify_paused.call_count, 6)
        self.assertEqual(self.provider.stop_verified.call_count, 6)
        with open_native_qemu_state(self.state, operator_authorized=True, recover=True) as lease:
            self.assertEqual(lease.journal.active_run_id(), RUN)
            unresolved, = (entry for entry in lease.journal.states(RUN) if entry.phase is not BatchPhase.RETIRED)
            self.assertIs(unresolved.phase, BatchPhase.PAUSED)
            self.assertIs(unresolved.pending.operation, BatchOperation.STOP)
            self.assertEqual(unresolved.generation, self.children[unresolved.owner].identity.generation)
            with self.assertRaisesRegex(RecoveryRequired, "original finished run"):
                lease.journal.paused_report(RUN, native_namespace=self.namespace.identity)


if __name__ == "__main__":
    unittest.main()
