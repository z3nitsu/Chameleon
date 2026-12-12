# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise paired feature attribution across repeated kernel observations."""

from contextlib import nullcontext
from dataclasses import replace
from threading import Event
from time import monotonic, monotonic_ns
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import paired_tap_features as features
from chameleon.connected_qemu_runtime import ConnectedQemuRuntimeError
from chameleon.controller import Budget, ContainmentRejected, RunCancelled
from chameleon.link_topology import LinkTopologyError
from test_link_bridge_state import TOPOLOGY
import test_paired_admission as admission


_ANALYSIS = TOPOLOGY.link.analysis.tap_name
_SIMULATOR = TOPOLOGY.link.simulator.tap_name
_TX = ("tx-checksum-ip-generic",)


class PairedTapFeatureTests(unittest.TestCase):
    def setUp(self):
        self.cancel = Event()
        self.budget = Budget("a" * 32, monotonic() + 5, self.cancel)
        self.indices = {_ANALYSIS: TOPOLOGY.analysis_ifindex, _SIMULATOR: TOPOLOGY.simulator_ifindex}
        self.analysis = features.TapFeatures(
            ifindex=TOPOLOGY.analysis_ifindex, active=(), available=_TX, requested=(), fixed=(),
        )
        self.simulator = replace(self.analysis, ifindex=TOPOLOGY.simulator_ifindex, active=_TX, requested=_TX)
        self.pinned = SimpleNamespace(identity=TOPOLOGY.namespace, recheck=Mock())
        self.pin = self.enterContext(patch.object(
            features, "pin_network_namespace", return_value=nullcontext(self.pinned),
        ))
        self.lookup = self.enterContext(patch.object(
            features.socket, "if_nametoindex", side_effect=self.indices.__getitem__,
        ))
        self.read = self.enterContext(patch.object(features, "_read_features", side_effect=self.sample))

    def sample(self, name, ifindex):
        self.assertEqual(self.indices[name], ifindex)
        return self.analysis if name == _ANALYSIS else self.simulator

    def observe(self):
        return features.inspect_paired_tap_features(TOPOLOGY, self.budget)

    def test_preserves_asymmetric_role_settings_across_both_passes(self):
        result = self.observe()
        self.assertIsInstance(result, features.PairedTapFeatures)
        self.assertEqual(result.namespace, TOPOLOGY.namespace)
        self.assertEqual((result.analysis, result.simulator), (self.analysis, self.simulator))
        self.pin.assert_called_once_with(expected=TOPOLOGY.namespace)
        self.pinned.recheck.assert_called()
        self.assertEqual(self.read.call_args_list, [call(name, index) for name, index in self.indices.items()] * 2)

    def test_rejects_namespace_drift_after_final_read(self):
        def drift(name, ifindex):
            if self.read.call_count == 4:
                self.pinned.recheck.side_effect = LinkTopologyError("namespace changed")
            return self.sample(name, ifindex)

        self.read.side_effect = drift
        with self.assertRaises(LinkTopologyError):
            self.observe()
        self.assertEqual(self.read.call_count, 4)

    def test_rejects_a_name_selecting_the_other_role_before_reading_it(self):
        self.indices[_ANALYSIS] = TOPOLOGY.simulator_ifindex
        with self.assertRaises(LinkTopologyError):
            self.observe()
        self.read.assert_not_called()

    def test_stable_samples_for_the_wrong_device_cannot_be_attributed_to_analysis(self):
        self.read.side_effect = [self.simulator] * 4
        with self.assertRaises(LinkTopologyError):
            self.observe()
        self.read.assert_called_once()

    def test_rejects_name_reuse_during_the_last_device_read(self):
        def change_index(name, ifindex):
            result = self.sample(name, ifindex)
            if self.read.call_count == 4:
                self.indices[name] = ifindex + 50
            return result

        self.read.side_effect = change_index
        with self.assertRaises(LinkTopologyError):
            self.observe()
        self.assertEqual(self.read.call_count, 4)

    def test_any_feature_mask_drift_in_either_role_invalidates_the_pair(self):
        for position, sample in enumerate((self.analysis, self.simulator)):
            for field in ("active", "available", "requested", "fixed"):
                with self.subTest(ifindex=sample.ifindex, mask=field):
                    values = [self.analysis, self.simulator] * 2
                    values[2 + position] = replace(sample, **{field: () if getattr(sample, field) else _TX})
                    self.read.side_effect = values
                    with self.assertRaises(LinkTopologyError):
                        self.observe()

    def test_missing_interface_or_failed_feature_query_refuses_partial_observation(self):
        self.lookup.side_effect = OSError("name disappeared")
        with self.assertRaises(LinkTopologyError):
            self.observe()
        self.read.assert_not_called()
        self.lookup.side_effect = self.indices.__getitem__
        self.read.side_effect = [self.analysis, OSError("device unavailable")]
        with self.assertRaises(LinkTopologyError):
            self.observe()
        self.assertEqual(self.read.call_count, 2)

    def test_expired_budget_stops_before_opening_namespace(self):
        self.budget = replace(self.budget, deadline=0)
        with self.assertRaises(TimeoutError):
            self.observe()
        self.pin.assert_not_called()

    def test_invalid_deadline_cannot_disable_the_budget(self):
        for value in (float("inf"), float("nan"), True):
            with self.subTest(deadline=value), self.assertRaises(LinkTopologyError):
                self.budget = replace(self.budget, deadline=value)
                self.observe()
        self.pin.assert_not_called()

    def test_cancellation_stops_between_devices_and_before_returning_last_sample(self):
        for stop in (1, 4):
            with self.subTest(stop=stop):
                self.cancel.clear()
                self.read.reset_mock()

                def cancel_during_read(name, ifindex):
                    if self.read.call_count == stop:
                        self.cancel.set()
                    return self.sample(name, ifindex)

                self.read.side_effect = cancel_during_read
                with self.assertRaises(RunCancelled):
                    self.observe()
                self.assertEqual(self.read.call_count, stop)


class LiveTapFeatureTests(unittest.TestCase):
    def setUp(self):
        pair = admission.PairedAdmissionTests()
        self.addCleanup(pair.doCleanups)
        pair.setUp()
        self.paused, self.budget = pair.observe(), pair.budget
        self.topology = self.paused.analysis.enrollment.topology
        pinned = SimpleNamespace(identity=self.topology.namespace, recheck=Mock())
        self.pin = self.enterContext(patch.object(features, "pin_network_namespace", return_value=nullcontext(pinned)))
        self.devices = {
            self.topology.link.analysis.tap_name: self.topology.analysis_ifindex,
            self.topology.link.simulator.tap_name: self.topology.simulator_ifindex,
        }
        self.enterContext(patch.object(features.socket, "if_nametoindex", side_effect=self.devices.__getitem__))
        self.read = self.enterContext(patch.object(features, "_read_features", side_effect=self.sample))
        self.analysis = self.enterContext(patch.object(
            features, "inspect_network_smoke_paired_qemu_runtime", return_value=self.paused.analysis.qemu,
        ))
        self.simulator = self.enterContext(patch.object(
            features, "inspect_paired_simulator_qemu_runtime", return_value=self.paused.simulator.qemu,
        ))

    def sample(self, name, index):
        self.assertEqual(self.devices[name], index)
        return features.TapFeatures(index, active=_TX, available=_TX, requested=_TX, fixed=())

    def observe(self, *, drained_records=3):
        return features.observe_live_tap_features(self.paused, self.budget, drained_records=drained_records)

    def test_brackets_device_samples_with_both_running_roles_and_preserves_drain_count(self):
        ordered = Mock()
        ordered.attach_mock(self.analysis, "analysis")
        ordered.attach_mock(self.simulator, "simulator")
        ordered.attach_mock(self.read, "read")
        for role, reader in ((self.paused.analysis, self.analysis), (self.paused.simulator, self.simulator)):
            # Running TAP reads can advance the position without changing the descriptor identity.
            link = replace(role.qemu.link, fdinfo_sha256="f" * 64, zero_position_sha256=role.qemu.link.fdinfo_sha256)
            reader.return_value = replace(role.qemu, link=link)
        before = monotonic_ns()
        result = self.observe()
        self.assertLessEqual(result.after_ns, monotonic_ns())
        self.assertLessEqual(before, result.before_ns)
        self.assertLessEqual(result.before_ns, result.after_ns)
        self.assertEqual((result.run_id, result.drained_records), (self.budget.run_id, 3))
        self.assertEqual(result.features.namespace, self.topology.namespace)
        indices = result.features.analysis.ifindex, result.features.simulator.ifindex
        self.assertEqual(indices, tuple(self.devices.values()))
        self.pin.assert_called_once_with(expected=self.topology.namespace)
        self.assertEqual([item[0] for item in ordered.mock_calls],
                         ["analysis", "simulator", "read", "read", "read", "read", "analysis", "simulator"])
        for role, reader in ((self.paused.analysis, self.analysis), (self.paused.simulator, self.simulator)):
            enrollment = role.enrollment
            self.assertEqual(reader.call_args_list, [call(
                role.active, enrollment.binding, domain_name=role.qemu.domain_name,
                kernel_path=enrollment.boot_policy.kernel.path, initrd_path=enrollment.boot_policy.initrd.path,
                policy=enrollment.qemu_policy, after_resume=True,
            )] * 2)

    def test_rejects_process_or_descriptor_identity_drift_in_either_role_before_or_after_reading(self):
        for name in ("analysis", "simulator"):
            reader = getattr(self, name)
            original = getattr(self.paused, name).qemu
            link, args = original.link, original.link.arguments
            changes = {
                "pid": replace(original, pid=original.pid + 1),
                "start": replace(original, start_ticks=original.start_ticks + 1),
                "domain": replace(original, domain_name="other"),
                "descriptor": replace(original, link=replace(link, arguments=replace(args, tap_fd=args.tap_fd + 1))),
                "identity": replace(original, link=replace(link, zero_position_sha256="e" * 64)),
            }
            for changed, sample in changes.items():
                for after in (False, True):
                    with self.subTest(role=name, field=changed, after=after):
                        self.read.reset_mock()
                        reader.side_effect = [original, sample] if after else [sample]
                        with self.assertRaises(ContainmentRejected):
                            self.observe()
                        self.assertEqual(self.read.call_count, 4 if after else 0)
            reader.side_effect = None

    def test_missing_process_at_final_check_invalidates_an_otherwise_complete_sample(self):
        for reader in (self.analysis, self.simulator):
            with self.subTest(role=reader.return_value.domain_name):
                self.read.reset_mock()
                reader.side_effect = [reader.return_value, ConnectedQemuRuntimeError("process disappeared")]
                with self.assertRaises(ConnectedQemuRuntimeError):
                    self.observe()
                self.assertEqual(self.read.call_count, 4)
                reader.side_effect = None

    def test_expired_budget_and_foreign_run_refused_before_process_access(self):
        for count in (True, -1, 513):
            with self.subTest(count=count), self.assertRaises(ContainmentRejected):
                self.observe(drained_records=count)
        for deadline in (True, float("inf"), float("nan")):
            self.budget = replace(self.budget, deadline=deadline)
            with self.subTest(deadline=deadline), self.assertRaises(LinkTopologyError):
                self.observe()
        self.budget = replace(self.budget, deadline=0)
        with self.assertRaises(TimeoutError):
            self.observe()
        self.budget = replace(self.budget, deadline=monotonic() + 5, run_id="b" * 32)
        with self.assertRaises(ContainmentRejected):
            self.observe()
        self.analysis.assert_not_called()
        self.simulator.assert_not_called()
        self.pin.assert_not_called()

    def test_foreign_enrollment_or_different_namespace_cannot_supply_a_role(self):
        original = self.paused
        for name in ("analysis", "simulator"):
            role = getattr(original, name)
            namespace = replace(self.topology.namespace, inode=self.topology.namespace.inode + 1)
            for mismatch in ({"run_id": "b" * 32}, {"topology": replace(self.topology, namespace=namespace)}):
                with self.subTest(role=name, mismatch=next(iter(mismatch))):
                    foreign = replace(role, enrollment=replace(role.enrollment, **mismatch))
                    self.paused = replace(original, **{name: foreign})
                    with self.assertRaises(ContainmentRejected):
                        self.observe()
                    self.pin.assert_not_called()

    def test_cancellation_during_last_process_check_withholds_the_sample(self):
        cancellation = Event()
        self.budget = replace(self.budget, cancellation=cancellation)

        def cancel_on_recheck(*args, **kwargs):
            if self.simulator.call_count == 2:
                cancellation.set()
            return self.paused.simulator.qemu

        self.simulator.side_effect = cancel_on_recheck
        with self.assertRaises(RunCancelled):
            self.observe()
        self.assertEqual(self.read.call_count, 4)

    def test_refuses_negative_or_untyped_drain_counts_before_sampling(self):
        for count in (-1, True, 1.0):
            with self.subTest(count=count), self.assertRaises(ContainmentRejected):
                self.observe(drained_records=count)
        self.analysis.assert_not_called()
        self.simulator.assert_not_called()
        self.pin.assert_not_called()
