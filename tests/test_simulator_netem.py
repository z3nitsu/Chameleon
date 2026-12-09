# SPDX-License-Identifier: GPL-3.0-or-later

import json
import stat
import unittest
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from chameleon import simulator_netem as netem
from chameleon.simulation import NetemPlan


TC = "/usr/sbin/tc"
VERSION = (TC, "-Version")
READ = (TC, "-json", "-details", "qdisc", "show", "dev", "eth0", "invisible")
ADD = (TC, "qdisc", "add", "dev", "eth0", "root", "handle", "1:", "netem", "limit", "1000")
DEADLINE = 20.0
PFIFO = {"kind": "pfifo_fast", "handle": "0:", "root": True, "refcnt": 2, "options": {
    "bands": 3, "priomap": [1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1], "multiqueue": False,
}}


def listing(*rows):
    return json.dumps(rows).encode("ascii") + b"\n"


def shaped(*, delay=120, loss=5, seed=7):
    options = {"limit": 1000, "ecn": False, "gap": 0, "seed": seed}
    if delay:
        options["delay"] = {"delay": delay / 1000, "jitter": 0, "correlation": 0}
    if loss:
        options["loss-random"] = {"loss": loss / 100, "correlation": 0}
    return {"kind": "netem", "handle": "1:", "root": True, "options": options}


class SimulatorNetemTests(unittest.TestCase):
    def setUp(self):
        self.namespace = Mock()
        self.link = SimpleNamespace(ifindex=9)
        self.guard = self.enterContext(patch.object(netem, "_require_paired_init", return_value="7.0.0-44-generic"))
        self.binary = self.enterContext(patch.object(netem, "_tc_identity", return_value=(1, 2)))
        self.inspect = self.enterContext(patch.object(netem, "_inspect_egress", return_value=self.link))
        self.enterContext(patch.object(netem, "pin_network_namespace", return_value=nullcontext(self.namespace)))
        self.execute = self.enterContext(patch.object(netem, "_run_tc"))
        self.enterContext(patch.object(netem, "monotonic", return_value=10.0))

    def configure(self, plan, *readbacks):
        self.execute.reset_mock()
        self.execute.side_effect = (b"tc utility, iproute2-6.19.0, libbpf 1.6\n", *readbacks)
        return netem.configure_simulator_netem(plan, deadline=DEADLINE)

    def test_unshaped_retains_default_pfifo_with_no_mutation(self):
        raw = listing(PFIFO)
        result = self.configure(None, raw)
        self.assertEqual(result, netem.SimulatorNetemObservation(9, "7.0.0-44-generic", "6.19.0", None,
                                                                "pfifo_fast", "0:", None, raw))
        self.assertEqual(self.execute.call_args_list, [call(VERSION, DEADLINE), call(READ, DEADLINE)])
        self.namespace.recheck.assert_called_once_with()

    def test_applies_and_verifies_the_exact_fixed_egress_options(self):
        plan = NetemPlan(120, 5, 7)
        readback = listing(shaped())
        result = self.configure(plan, listing(PFIFO), b"", readback)
        self.assertEqual((result.qdisc_kind, result.qdisc_handle, result.plan, result.observed_seed, result.raw_qdisc),
                         ("netem", "1:", plan, 7, readback))
        self.assertEqual(self.execute.call_args_list, [
            call(VERSION, DEADLINE), call(READ, DEADLINE),
            call((*ADD, "delay", "120ms", "loss", "random", "5%", "seed", "7"), DEADLINE), call(READ, DEADLINE),
        ])
        self.assertEqual(self.namespace.recheck.call_count, 2)

    def test_delay_only_and_loss_only_render_no_unrequested_controls(self):
        for plan, row, options in (
            (NetemPlan(2000, 0, None), shaped(delay=2000, loss=0, seed=2**64 - 1), ("delay", "2000ms")),
            (NetemPlan(0, 100, 2**32 - 1), shaped(delay=0, loss=100, seed=2**32 - 1),
             ("loss", "random", "100%", "seed", str(2**32 - 1))),
        ):
            with self.subTest(plan=plan):
                result = self.configure(plan, listing(PFIFO), b"", listing(row))
                self.assertEqual(self.execute.call_args_list[2], call((*ADD, *options), DEADLINE))
                self.assertEqual(result.observed_seed, row["options"]["seed"])

    def test_unknown_default_extra_roots_and_ingress_prevent_application(self):
        for raw in (
            listing(), listing(PFIFO, {"kind": "ingress", "parent": "ffff:fff1"}), listing(PFIFO | {"kind": "mq"}),
            listing(PFIFO | {"kind": "noqueue", "options": {}}), listing(PFIFO | {"handle": "a:"}),
            listing(PFIFO | {"dev": "eth1"}), listing(PFIFO | {"offloaded": True}), listing(PFIFO | {"root": False}),
            listing(PFIFO | {"options": PFIFO["options"] | {"multiqueue": True}}),
            listing(PFIFO | {"options": PFIFO["options"] | {"priomap": [True, *PFIFO["options"]["priomap"][1:]]}}),
            b'[ {"kind":"pfifo_fast", "kind":"netem"} ]', b"x" * (netem._MAX_OUTPUT_BYTES + 1),
        ):
            with self.subTest(raw=raw[:120]), self.assertRaises(netem.SimulatorNetemError):
                self.configure(NetemPlan(120, 5, 7), raw)
            self.assertEqual(self.execute.call_args_list, [call(VERSION, DEADLINE), call(READ, DEADLINE)])

    def test_refuses_unreported_or_changed_shaping_and_extra_options(self):
        plan = NetemPlan(120, 5, 7)
        options = shaped()["options"]
        bad_options = (
            {key: value for key, value in options.items() if key != "seed"},
            options | {"seed": 8}, options | {"seed": 7.0}, options | {"limit": 999}, options | {"gap": True},
            options | {"ecn": True}, options | {"delay": {"delay": 120, "jitter": 0, "correlation": 0}},
            options | {"delay": {"delay": 0.12, "jitter": 0.01, "correlation": 0}},
            options | {"loss-random": {"loss": 5, "correlation": 0}},
            options | {"loss-random": {"loss": 0.05, "correlation": 0.01}},
            options | {"corrupt": {"corrupt": 0.2}}, options | {"rate": {}},
        )
        for malformed in bad_options:
            with self.subTest(malformed=malformed), self.assertRaises(netem.SimulatorNetemError):
                self.configure(plan, listing(PFIFO), b"", listing(shaped() | {"options": malformed}))
        with self.assertRaises(netem.SimulatorNetemError):
            self.configure(plan, listing(PFIFO), b"unexpected stdout", listing(shaped()))
        self.assertEqual(len(self.execute.call_args_list), 3)

    def test_invalid_plan_or_deadline_stops_before_any_commands(self):
        cases = (object(), NetemPlan(0, 0, None), NetemPlan(True, 0, None), NetemPlan(2001, 0, None),
                 NetemPlan(1, -1, None), NetemPlan(1, 101, 1), NetemPlan(1, 2, None), NetemPlan(1, 2, True),
                 NetemPlan(1, 2, 0), NetemPlan(1, 2, 2**32), NetemPlan(1, 0, 7))
        for plan in cases:
            with self.subTest(plan=plan), self.assertRaises(netem.SimulatorNetemError):
                netem.configure_simulator_netem(plan, deadline=DEADLINE)
        for deadline in (10.0, float("nan"), float("inf"), True, 10**400):
            with self.subTest(deadline=deadline), self.assertRaises(netem.SimulatorNetemError):
                netem.configure_simulator_netem(None, deadline=deadline)
        self.guard.assert_not_called()
        self.execute.assert_not_called()

    def test_link_binary_or_namespace_drift_prevents_success(self):
        self.inspect.side_effect = [self.link, SimpleNamespace(ifindex=10)]
        with self.assertRaisesRegex(netem.SimulatorNetemError, "changed"):
            self.configure(NetemPlan(120, 5, 7), listing(PFIFO))
        self.assertEqual(self.execute.call_args_list, [call(VERSION, DEADLINE), call(READ, DEADLINE)])
        self.inspect.side_effect = [self.link] * 3
        self.binary.side_effect = [(1, 2), (1, 2), (1, 3)]
        with self.assertRaisesRegex(netem.SimulatorNetemError, "changed"):
            self.configure(NetemPlan(120, 5, 7), listing(PFIFO), b"", listing(shaped()))
        self.inspect.side_effect = None
        self.binary.side_effect = None
        self.namespace.recheck.side_effect = netem.LinkTopologyError("changed")
        with self.assertRaisesRegex(netem.SimulatorNetemError, "could not be established"):
            self.configure(None, listing(PFIFO))


class SimulatorNetemGateTests(unittest.TestCase):
    def test_inspects_only_the_up_independent_single_queue_eth0(self):
        fields = dict(admin_up=True, master_ifindex=None, num_tx_queues=1, ifindex=9)
        with (
            patch.object(netem.socket, "if_nametoindex", return_value=9) as index,
            patch.object(netem, "inspect_link", return_value=SimpleNamespace(**fields)) as inspect,
        ):
            self.assertEqual(netem._inspect_egress().ifindex, 9)
            index.assert_called_once_with("eth0")
            inspect.assert_called_once_with(9, expected_name="eth0")
            for wrong in ({"admin_up": False}, {"master_ifindex": 3}, {"num_tx_queues": 2}, {"num_tx_queues": None}):
                inspect.return_value = SimpleNamespace(**(fields | wrong))
                with self.subTest(wrong=wrong), self.assertRaisesRegex(netem.SimulatorNetemError, "single-queue"):
                    netem._inspect_egress()

    def test_only_root_linux_pid_one_with_single_pre_separator_paired_marker_passes(self):
        identity = SimpleNamespace(machine="x86_64", release="7.0.0-44-generic")
        with (
            patch.object(netem.sys, "platform", "linux"),
            patch.object(netem.os, "getpid", return_value=1) as pid,
            patch.object(netem.os, "geteuid", return_value=0, create=True) as uid,
            patch.object(netem.os, "uname", return_value=identity, create=True),
            patch.object(netem, "_open_directory", return_value=4), patch.object(netem, "_require_procfs"),
            patch.object(netem, "_read_entry") as read,
        ):
            read.return_value = b"quiet chameleon.simulator=paired-v1 -- chameleon.simulator=probe-v1\n"
            self.assertEqual(netem._require_paired_init(), identity.release)
            read.assert_called_once_with(4, "cmdline", 4096)
            for arguments in (b"quiet", b"chameleon.simulator=probe-v1", b"quiet --\tchameleon.simulator=paired-v1",
                              b"chameleon.simulator=paired-v1 chameleon.simulator=probe-v1"):
                with self.subTest(arguments=arguments), self.assertRaisesRegex(netem.SimulatorNetemError, "boot marker"):
                    read.return_value = arguments
                    netem._require_paired_init()
            read.reset_mock()
            for proc, owner in ((2, 0), (1, 1000)):
                pid.return_value, uid.return_value = proc, owner
                with self.assertRaisesRegex(netem.SimulatorNetemError, "PID 1"):
                    netem._require_paired_init()
            read.assert_not_called()

    def test_installed_tc_path_and_ancestors_must_be_root_controlled(self):
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        file = SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFREG | 0o755, st_uid=0, st_size=42,
                               st_mtime_ns=3, st_ctime_ns=4)
        calls = [call(path, follow_symlinks=False) for path in ("/", "/usr", "/usr/sbin", TC)]
        with patch.object(netem.os, "stat", side_effect=[directory, directory, directory, file]) as read:
            self.assertEqual(netem._tc_identity(), (1, 2, file.st_mode, 0, 42, 3, 4))
            self.assertEqual(read.call_args_list, calls)
        for invalid in (stat.S_IFLNK | 0o777, stat.S_IFREG | 0o775, stat.S_IFREG | stat.S_ISUID | 0o755):
            changed = SimpleNamespace(**(vars(file) | {"st_mode": invalid}))
            with (
                self.subTest(mode=invalid), patch.object(netem.os, "stat", side_effect=[directory, directory, directory, changed]),
                self.assertRaisesRegex(netem.SimulatorNetemError, "executable"),
            ):
                netem._tc_identity()


class SimulatorNetemTransportTests(unittest.TestCase):
    def run_script(self, events_for, reads, *, pending=False):
        process = Mock()
        process.wait.return_value = 0
        process.poll.return_value = None if pending else 0
        stdout = SimpleNamespace(fileobj=process.stdout, fd=3)
        stderr = SimpleNamespace(fileobj=process.stderr, fd=4)
        selector = Mock()
        events = [[(stdout if pipe == "out" else stderr, 1) for pipe in event] for event in events_for]
        selector.get_map.side_effect = [True] * len(events) + [False]
        selector.select.side_effect = events
        with (
            patch.object(netem, "monotonic", return_value=10.0),
            patch.object(netem.selectors, "DefaultSelector", return_value=nullcontext(selector)),
            patch.object(netem.subprocess, "Popen", return_value=process) as launch,
            patch.object(netem.os, "read", side_effect=reads) as receive,
        ):
            try:
                return netem._run_tc(READ, DEADLINE)
            finally:
                launch.assert_called_once_with(
                    READ, cwd="/", env={"LC_ALL": "C"}, stdin=netem.subprocess.DEVNULL, stdout=netem.subprocess.PIPE,
                    stderr=netem.subprocess.PIPE, close_fds=True, bufsize=0,
                )
                process.stdout.close.assert_called_once_with()
                process.stderr.close.assert_called_once_with()
                if pending:
                    process.kill.assert_called_once_with()
                    process.wait.assert_called_once_with(timeout=0.25)
                if reads:
                    self.assertLessEqual(receive.call_args_list[0].args[1], netem._MAX_OUTPUT_BYTES + 1)

    def test_reads_finite_stdout_and_requires_clean_stderr(self):
        sample = listing(PFIFO)
        self.assertEqual(self.run_script((("out",), ("out", "err")), (sample, b"", b"")), sample)
        with self.assertRaisesRegex(netem.SimulatorNetemError, "diagnostics"):
            self.run_script((("err",),), (b"D",), pending=True)

    def test_aborts_and_reaps_on_output_overflow_or_timeout(self):
        with self.assertRaisesRegex(netem.SimulatorNetemError, "byte limit"):
            self.run_script((("out",),), (b"x" * (netem._MAX_OUTPUT_BYTES + 1),), pending=True)
        with self.assertRaisesRegex(netem.SimulatorNetemError, "timed out"):
            self.run_script(((),), (), pending=True)
