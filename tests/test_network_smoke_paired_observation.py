# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
from threading import Event
from time import monotonic
from unittest.mock import Mock, call, patch

from chameleon import network_smoke_paired_observation as observation
from chameleon.connected_qemu_runtime import ConnectedQemuRuntimeFacts, ConnectedQemuTapFacts, ConnectedQemuThreadFacts
from chameleon.console_capture import ConsoleCaptureError, LogIdentity
from chameleon.controller import Budget, RunCancelled
from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from chameleon.link_runtime import LinkRuntimeArguments, LinkRuntimeFacts
from chameleon.link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from chameleon.network_smoke_definition import build_network_smoke_definition
from chameleon.qemu_runtime import QemuProcessPolicy
from chameleon.route_netlink import LinkIdentity
from chameleon.simulator_link import LinkRole
from chameleon.tap_descriptor import TapDescriptorFacts
from chameleon.virtualization import PreflightError
from test_network_smoke_definition import BOOT, OUTPUT, PAIRED_IMAGE, PEER, ZERO_NIC_IMAGE, inputs, inspected_boot, provider_views
from test_simulator_link import POLICY
from test_smoke_definition import RUN_ID
from test_virtualization import PAUSED_INFO


_BINDING, _ARGUMENTS = inputs(paired=True)
_INACTIVE, _ACTIVE = provider_views(build_network_smoke_definition(_BINDING, **_ARGUMENTS), paired=True)
_ACTIVE_DIGEST = sha256(_ACTIVE).hexdigest()
_BOOT_FILES = inspected_boot()
_DIRECTORY = LogIdentity(_BOOT_FILES.directory_filesystem_device, _BOOT_FILES.directory_inode)
_OUTPUT_IDENTITY = LogIdentity(_DIRECTORY.device, 34)
_TOPOLOGY = LinkTopologyPolicy(
    link=POLICY, namespace=NetworkNamespaceIdentity(boot_id="11111111-1111-4111-8111-111111111111", device=4, inode=4026531840),
    analysis_ifindex=13, simulator_ifindex=14,
)
_NAME = "chameleon-analysis"
_QEMU_UID = 102
_LABEL = f"libvirt-{_BINDING.domain_uuid} (enforce)"
_LEADER = ConnectedQemuThreadFacts(501, 4321, _QEMU_UID, _LABEL)
_LINK_ARGS = LinkRuntimeArguments(
    _BINDING.domain_uuid, 7, _ACTIVE_DIGEST, "1" * 64, POLICY.analysis.tap_name, 31,
    "net0", "hostnet0", POLICY.analysis.mac_address, (0, POLICY.analysis.pci_bus, 0, 0),
)
_RUNTIME = ConnectedQemuRuntimeFacts(
    _NAME, _LEADER.tid, _LEADER.start_ticks, _QEMU_UID, _LABEL, LinkRuntimeFacts(_LINK_ARGS, "2" * 64), (_LEADER,),
)
_TAP = TapDescriptorFacts(
    _TOPOLOGY.namespace, LinkIdentity(_TOPOLOGY.analysis_ifindex, POLICY.analysis.tap_name, True, 12, "tun", "tap", True),
    0x5802,
)
_ATTACHMENT = ConnectedQemuTapFacts(RUN_ID, LinkRole.ANALYSIS, _BINDING.sha256, POLICY.sha256, _RUNTIME, _TAP)


@dataclass(frozen=True)
class _Log:
    pid: int
    cap: int


_LOG = _Log(723, 8 * 1024 * 1024)


def _provider_sample(**changes):
    return tuple(({
        "info": PAUSED_INFO, "reason": b"paused (user)\n", "current": _BINDING.snapshot_name.encode() + b"\n",
        "inactive": _INACTIVE, "snapshot": _ARGUMENTS["snapshot_xml"], "active": _ACTIVE,
    } | changes).values())


class PairedNetworkSmokeObservationTests(unittest.TestCase):
    def setUp(self):
        self.effects = Mock()
        self.runner = Mock(side_effect=_provider_sample() * 2)
        self.log = Mock(return_value=_LOG)
        self.pin = object.__new__(PinnedNetworkNamespace)
        self.pin._identity = _TOPOLOGY.namespace
        self.pin.recheck = Mock()
        self.effects.attach_mock(self.runner, "provider")
        self.effects.attach_mock(self.log, "log")
        self.effects.attach_mock(self.pin.recheck, "namespace")
        self.observer = observation.PairedNetworkSmokeObserver(
            self.runner, pinned=self.pin, inspect_log=self.log, operator_authorized=True,
        )
        self.budget = Budget(RUN_ID, monotonic() + 5)
        self.enrollment = observation.PairedNetworkSmokeEnrollment(
            run_id=RUN_ID, binding=_BINDING, baseline_xml=_ARGUMENTS["baseline_xml"],
            inactive_sha256=sha256(_INACTIVE).hexdigest(), boot_policy=BOOT, boot=_BOOT_FILES,
            qemu_policy=QemuProcessPolicy(_QEMU_UID), log_policy="synthetic-log-policy", log=_LOG,
            output_path=OUTPUT, output_identity=_OUTPUT_IDENTITY, topology=_TOPOLOGY,
            peer_enrollment=PEER, image=PAIRED_IMAGE,
        )
        self.paused_boot = replace(_BOOT_FILES, initrd=replace(_BOOT_FILES.initrd, owner_uid=_QEMU_UID))
        for name, helper, answer in (
            ("tap", "inspect_network_smoke_paired_qemu_tap", _ATTACHMENT),
            ("boot", "inspect_paused_boot_artifacts", self.paused_boot), ("empty", "verify_empty_console", None),
        ):
            mocked = self.enterContext(patch.object(observation, helper, return_value=answer))
            setattr(self, name, mocked)
            self.effects.attach_mock(mocked, name)

    def observe(self, *, enrollment=None, budget=None):
        return self.observer.check_paused(
            self.enrollment if enrollment is None else enrollment, self.budget if budget is None else budget,
        )

    def test_observes_same_role_tap_and_empty_console_between_paused_samples(self):
        paused = self.observe()
        self.assertIs(paused.enrollment, self.enrollment)
        self.assertEqual((paused.attachment, paused.qemu, paused.tap), (_ATTACHMENT, _RUNTIME, _TAP))
        self.assertEqual((paused.active_xml_sha256, paused.directory_identity, paused.log, paused.boot),
                         (_ACTIVE_DIGEST, _DIRECTORY, _LOG, self.paused_boot))
        self.assertEqual(self.tap.call_args_list, [call(
            paused.active, _BINDING, domain_name=_NAME, kernel_path=BOOT.kernel.path, initrd_path=BOOT.initrd.path,
            policy=self.enrollment.qemu_policy, topology=_TOPOLOGY, pinned=self.pin, budget=self.budget,
            operator_authorized=True,
        )] * 2)
        self.assertEqual(self.log.call_args_list, [call(self.budget)] * 2)
        self.boot.assert_called_once_with(BOOT, _BOOT_FILES, qemu_uid=_QEMU_UID)
        self.empty.assert_called_once_with(
            Path(OUTPUT), expected_identity=_OUTPUT_IDENTITY, directory_identity=_DIRECTORY, owner_uid=BOOT.directory_owner_uid,
            qemu_uid=None,
        )
        sample = ["namespace", *(["provider"] * 6), "tap", "log", "namespace"]
        self.assertEqual([entry[0] for entry in self.effects.mock_calls], sample + ["boot", "empty"] + sample)
        query = (
            ("dominfo", (), 8192), ("domstate", ("--reason",), 8192), ("snapshot-current", ("--name",), 8192),
            ("dumpxml", ("--inactive",), 256 * 1024), ("snapshot-dumpxml", ("--snapshotname", _BINDING.snapshot_name), 256 * 1024),
            ("dumpxml", (), 256 * 1024),
        )
        prefix = ("/usr/bin/virsh", "--connect", "qemu:///system", "--readonly", "--no-pkttyagent", "--quiet")
        self.assertEqual(self.runner.call_args_list, [
            call((*prefix, command, "--domain", _BINDING.domain_uuid, *options), bound, budget=self.budget)
            for command, options, bound in query
        ] * 2)

    def test_rejects_missing_authorization_pin_or_log_observer(self):
        for changes in ({"operator_authorized": False}, {"pinned": None}, {"inspect_log": None}):
            base = {"pinned": self.pin, "inspect_log": self.log, "operator_authorized": True}
            with self.subTest(changes=changes), self.assertRaisesRegex(PreflightError, "authorized TAP"):
                observation.PairedNetworkSmokeObserver(self.runner, **(base | changes))
        self.assertEqual(self.effects.mock_calls, [])

    def test_rejects_foreign_run_boot_image_console_or_namespace_before_provider_io(self):
        for changes in ({"image": ZERO_NIC_IMAGE}, {"boot": replace(_BOOT_FILES, initrd=replace(_BOOT_FILES.initrd, file_bytes=31))},
                        {"output_path": OUTPUT + ".old"}, {"log": None}):
            with self.subTest(changes=changes), self.assertRaises(PreflightError):
                self.observe(enrollment=replace(self.enrollment, **changes))
        for budget in (replace(self.budget, run_id="f" * 32), replace(self.budget, deadline=float("inf"))):
            with self.subTest(budget=budget), self.assertRaises(PreflightError):
                self.observe(budget=budget)
        self.pin._identity = replace(_TOPOLOGY.namespace, inode=_TOPOLOGY.namespace.inode + 1)
        with self.assertRaisesRegex(PreflightError, "namespace pin differs"):
            self.observe()
        self.assertEqual(self.effects.mock_calls, [])

    def test_rejects_snapshot_and_inactive_drift_before_touching_console(self):
        for changes in ({"current": b"foreign-snapshot\n"}, {"snapshot": _ARGUMENTS["snapshot_xml"] + b"\n"},
                        {"inactive": _INACTIVE + b"\n"}, {"reason": b"paused (ioerror)\n"}):
            self.runner.side_effect = _provider_sample(**changes)
            with self.subTest(changes=tuple(changes)), self.assertRaises(PreflightError):
                self.observe()
        self.tap.assert_not_called()
        self.empty.assert_not_called()

    def test_fences_foreign_attachment_and_generation_changes(self):
        for wrong in (replace(_ATTACHMENT, role=LinkRole.SIMULATOR), replace(_ATTACHMENT, run_id="3" * 32),
                      replace(_ATTACHMENT, descriptor=replace(_TAP, link=replace(_TAP.link, ifindex=14)))):
            self.runner.side_effect = _provider_sample()
            self.tap.return_value = wrong
            with self.subTest(wrong=wrong):
                with self.assertRaisesRegex(PreflightError, "enrolled analysis endpoint") as raised:
                    self.observe()
                self.assertIs(type(raised.exception), observation.AnalysisTapMismatch)
        self.log.assert_not_called()
        self.empty.assert_not_called()
        self.runner.side_effect = _provider_sample() * 2
        self.tap.side_effect = (_ATTACHMENT, replace(_ATTACHMENT, runtime=replace(_RUNTIME, start_ticks=5555)))
        with self.assertRaisesRegex(PreflightError, "QEMU TAP changed"):
            self.observe()
        self.empty.assert_called_once()

    def test_rejects_and_distinguishes_thread_only_changes_between_paused_samples(self):
        worker = replace(_LEADER, tid=502)
        with_worker = replace(_ATTACHMENT, runtime=replace(_RUNTIME, threads=(_LEADER, worker)))
        replacement = replace(worker, start_ticks=worker.start_ticks + 1)
        replaced = replace(_ATTACHMENT, runtime=replace(_RUNTIME, threads=(_LEADER, replacement)))
        mixed = replace(with_worker, descriptor=replace(_TAP, native_flags=_TAP.native_flags ^ 1))
        for case, first, last, expected in (
            ("added", _ATTACHMENT, with_worker, observation.PausedAnalysisSampleThreadsChanged),
            ("removed", with_worker, _ATTACHMENT, observation.PausedAnalysisSampleThreadsChanged),
            ("replaced", with_worker, replaced, observation.PausedAnalysisSampleThreadsChanged),
            ("mixed", _ATTACHMENT, mixed, observation.PausedAnalysisSampleChanged),
        ):
            with self.subTest(case=case):
                self.runner.side_effect = _provider_sample() * 2
                self.tap.side_effect = (first, last)
                with self.assertRaises(PreflightError) as raised:
                    self.observe()
                self.assertIs(type(raised.exception), expected)

    def test_rejects_active_xml_drift_even_with_same_endpoint_and_live_tap(self):
        changed = _ACTIVE + b"\n"
        changed_runtime = replace(_RUNTIME, link=replace(_RUNTIME.link, arguments=replace(
            _LINK_ARGS, domain_xml_sha256=sha256(changed).hexdigest(),
        )))
        self.runner.side_effect = _provider_sample() + _provider_sample(active=changed)
        self.tap.side_effect = (_ATTACHMENT, replace(_ATTACHMENT, runtime=changed_runtime))
        with self.assertRaisesRegex(observation.PausedAnalysisSampleChanged, "domain or QEMU TAP changed") as raised:
            self.observe()
        self.assertIs(type(raised.exception), observation.PausedAnalysisSampleChanged)

    def test_refuses_log_drift_at_either_sample(self):
        for ordinal, logs in enumerate(((_Log(724, _LOG.cap),), (_LOG, _Log(_LOG.pid, _LOG.cap // 2)))):
            self.runner.side_effect = _provider_sample() * 2
            self.log.side_effect = logs
            self.empty.reset_mock()
            with self.subTest(ordinal=ordinal):
                with self.assertRaisesRegex(PreflightError, "logging identity or bounds changed") as raised:
                    self.observe()
                self.assertIs(type(raised.exception), observation.AnalysisLoggerChanged)
                self.assertEqual(self.empty.call_count, ordinal)

    def test_namespace_drift_refuses_the_final_sample(self):
        self.pin.recheck.side_effect = (None, None, None, HostLinkIdentityError("host boot changed"))
        with self.assertRaisesRegex(PreflightError, "host boot or namespace changed"):
            self.observe()
        self.empty.assert_called_once()

    def test_ineligible_remeasured_archive_or_console_aborts_before_second_sample(self):
        self.boot.return_value = replace(_BOOT_FILES, initrd=replace(_BOOT_FILES.initrd, sha256="4" * 64))
        with self.assertRaisesRegex(PreflightError, "paired image"):
            self.observe()
        self.empty.assert_not_called()
        self.boot.return_value = self.paused_boot
        self.runner.side_effect = _provider_sample()
        self.empty.side_effect = ConsoleCaptureError("nonempty")
        with self.assertRaisesRegex(PreflightError, "could not be verified empty") as raised:
            self.observe()
        self.assertIs(type(raised.exception), observation.PausedAnalysisConsoleRejected)
        self.assertIs(raised.exception.__cause__, self.empty.side_effect)

    def test_cancellation_during_console_check_stops_before_reinspection(self):
        cancelled = Event()
        budget = replace(self.budget, cancellation=cancelled)

        def cancel(*_args, **_kwargs):
            cancelled.set()

        self.empty.side_effect = cancel
        with self.assertRaises(RunCancelled):
            self.observe(budget=budget)
        self.assertEqual(self.runner.call_count, 6)
        self.log.assert_called_once_with(budget)


if __name__ == "__main__":
    unittest.main()
