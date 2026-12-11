# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import contextmanager
from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import simulator_netem as netem, simulator_qdisc_sample as sampler
from chameleon.controller import RunCancelled
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.route_netlink import LinkIdentity
from chameleon.simulation import NetemPlan
from test_simulator_netem import PFIFO, listing, shaped


BOOT = "11111111-2222-4333-8444-555555555555"
NAMESPACE = NetworkNamespaceIdentity(boot_id=BOOT, device=12, inode=80)
KERNEL = "7.0.0-44-generic"
VERSION = ("/usr/sbin/tc", "-Version")
VERSION_BYTES = b"tc utility, iproute2-6.19.0, libbpf 1.6\n"
READ = ("/usr/sbin/tc", "-json", "-details", "-statistics", "qdisc", "show", "dev", "eth0", "invisible")
STATS = {"bytes": 100, "packets": 2, "drops": 0, "overlimits": 0, "requeues": 0, "backlog": 0, "qlen": 0}
UNSHAPED = netem.SimulatorNetemObservation(9, KERNEL, "6.19.0", None, "pfifo_fast", "0:", None, listing(PFIFO))


class SimulatorQdiscSamplerTests(unittest.TestCase):
    def setUp(self):
        self.link = LinkIdentity(9, "eth0", True, None, "virtio_net", None, None, num_tx_queues=1)
        self.namespace = SimpleNamespace(identity=NAMESPACE, recheck=Mock())
        self.released = False

        @contextmanager
        def held():
            try:
                yield self.namespace
            finally:
                self.released = True

        self.pin = self.enterContext(patch.object(sampler, "pin_network_namespace", side_effect=held))
        self.guard = self.enterContext(patch.object(netem, "_require_paired_init", return_value=KERNEL))
        self.binary = self.enterContext(patch.object(netem, "_tc_identity", return_value=(12, 45)))
        self.inspect = self.enterContext(patch.object(netem, "_inspect_egress", return_value=self.link))
        self.execute = self.enterContext(patch.object(netem, "_run_tc", return_value=VERSION_BYTES))
        self.clock = self.enterContext(patch.object(netem, "monotonic", return_value=10.0))
        self.ns = self.enterContext(patch.object(sampler, "monotonic_ns", side_effect=(10**10, 10**10 + 1)))

    def test_exact_read_commands_and_one_pin_across_two_sample_deadlines(self):
        first = listing(PFIFO | STATS)
        last = listing(PFIFO | STATS | {"bytes": 200, "packets": 4})
        self.execute.side_effect = (VERSION_BYTES, first, last)
        self.ns.side_effect = (10**10, 10**10 + 50, 2 * 10**10, 2 * 10**10 + 80)
        with sampler.open_simulator_qdisc_sampler(UNSHAPED, deadline=12.0) as held:
            before = held.sample(deadline=13.0)
            self.clock.return_value = 20.0
            after = held.sample(deadline=28.0)
            self.assertFalse(self.released)
        self.assertTrue(self.released)
        self.pin.assert_called_once_with()
        self.assertEqual((before.namespace, after.namespace), (NAMESPACE, NAMESPACE))
        self.assertEqual((before.before_ns, before.after_ns, before.raw_qdisc), (10**10, 10**10 + 50, first))
        self.assertEqual((after.before_ns, after.after_ns, after.raw_qdisc), (2 * 10**10, 2 * 10**10 + 80, last))
        self.assertEqual(self.execute.call_args_list, [call(VERSION, 12.0), call(READ, 13.0), call(READ, 25.0)])
        with self.assertRaisesRegex(netem.SimulatorNetemError, "no longer active"):
            held.sample(deadline=28.0)

    def test_refuses_bad_retained_state_before_opening_the_guest_scope(self):
        for changed in (
            replace(UNSHAPED, ifindex=True), replace(UNSHAPED, qdisc_handle="1:"),
            replace(UNSHAPED, observed_seed=0), replace(UNSHAPED, raw_qdisc=listing()),
        ):
            with self.subTest(changed=changed), self.assertRaises(netem.SimulatorNetemError):
                with sampler.open_simulator_qdisc_sampler(changed, deadline=13.0):
                    self.fail("Invalid retained observation acquired a pin")
        for deadline in (10.0, float("nan"), float("inf"), True, 10**400):
            with self.subTest(deadline=deadline), self.assertRaises(netem.SimulatorNetemError):
                with sampler.open_simulator_qdisc_sampler(UNSHAPED, deadline=deadline):
                    self.fail("Invalid deadline acquired a pin")
        self.pin.assert_not_called()
        self.execute.assert_not_called()

    def test_refuses_changed_kernel_ifindex_or_tc_version_on_entry(self):
        for changed, reason in (
            (replace(UNSHAPED, kernel_release="7.0.0-45-generic"), "kernel"),
            (replace(UNSHAPED, ifindex=10), "ifindex"),
            (replace(UNSHAPED, tc_version="7.0.0"), "tc version"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(netem.SimulatorNetemError, reason):
                with sampler.open_simulator_qdisc_sampler(changed, deadline=12.0):
                    self.fail("A different guest scope authorized sampling")
        self.assertEqual(self.execute.call_args_list, [call(VERSION, 12.0)])

    def test_link_drift_after_stats_read_invalidates_the_held_context(self):
        def read(*args):
            self.inspect.return_value = replace(self.link, ifindex=10)
            return listing(PFIFO | STATS)

        with sampler.open_simulator_qdisc_sampler(UNSHAPED, deadline=12.0) as held:
            self.execute.side_effect = read
            with self.assertRaisesRegex(netem.SimulatorNetemError, "changed"):
                held.sample(deadline=13.0)
            self.inspect.return_value = self.link
            with self.assertRaisesRegex(netem.SimulatorNetemError, "no longer active"):
                held.sample(deadline=13.0)
        self.assertEqual(self.execute.call_args_list, [call(VERSION, 12.0), call(READ, 13.0)])

    def test_binary_or_namespace_drift_stops_before_stats_read(self):
        for change in ("binary", "namespace"):
            with self.subTest(change=change), sampler.open_simulator_qdisc_sampler(UNSHAPED, deadline=12.0) as held:
                self.binary.return_value = (12, 46) if change == "binary" else (12, 45)
                self.namespace.identity = replace(NAMESPACE, inode=81) if change == "namespace" else NAMESPACE
                with self.assertRaises(netem.SimulatorNetemError):
                    held.sample(deadline=13.0)
                self.binary.return_value, self.namespace.identity = (12, 45), NAMESPACE
                self.ns.side_effect = (10**10, 10**10 + 1)
        self.assertEqual(self.execute.call_args_list, [call(VERSION, 12.0), call(VERSION, 12.0)])

    def test_requires_exact_drained_statistics_and_original_delay_only_seed(self):
        plan = NetemPlan(120, 0, None)
        original = shaped(loss=0)
        observation = netem.SimulatorNetemObservation(9, KERNEL, "6.19.0", plan, "netem", "1:", 7, listing(original))
        changed_seed = shaped(loss=0, seed=8)
        for raw, message in (
            (listing(original | STATS | {"qlen": 1}), "statistics could not be verified"),
            (listing(changed_seed | STATS), "seed changed"),
        ):
            self.execute.side_effect = (VERSION_BYTES, raw)
            self.ns.side_effect = (10**10, 10**10 + 1)
            with self.subTest(message=message), sampler.open_simulator_qdisc_sampler(observation, deadline=12.0) as held:
                with self.assertRaisesRegex(netem.SimulatorNetemError, message):
                    held.sample(deadline=13.0)

    def test_long_or_reversed_clock_brackets_are_refused(self):
        for after in (10**10 - 1, 10**10 + sampler.MAX_SIMULATOR_QDISC_SAMPLE_NS + 1):
            self.execute.side_effect = (VERSION_BYTES, listing(PFIFO | STATS))
            self.ns.side_effect = (10**10, after)
            with self.subTest(after=after), sampler.open_simulator_qdisc_sampler(UNSHAPED, deadline=12.0) as held:
                with self.assertRaisesRegex(netem.SimulatorNetemError, "bounded guest observation"):
                    held.sample(deadline=20.0)

    def test_sample_and_context_propagate_real_cancellation(self):
        for cancelled in (RunCancelled("test"), KeyboardInterrupt(), InterruptedError(), TimeoutError()):
            self.execute.side_effect = (VERSION_BYTES, cancelled)
            self.ns.side_effect = (10**10, 10**10 + 1)
            self.released = False
            with self.subTest(cancelled=cancelled), self.assertRaises(type(cancelled)) as caught:
                with sampler.open_simulator_qdisc_sampler(UNSHAPED, deadline=12.0) as held:
                    held.sample(deadline=13.0)
            self.assertIs(caught.exception, cancelled)
            self.assertTrue(self.released)
