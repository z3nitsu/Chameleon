# SPDX-License-Identifier: GPL-3.0-or-later

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext
from dataclasses import replace
from hashlib import sha256
import os
import sys
from threading import get_native_id
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import connected_qemu_runtime as runtime, link_runtime, qemu_runtime
from chameleon.controller import Budget
from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from chameleon.link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from chameleon.probe_profile import (
    NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE, NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE, PROBE_KERNEL_COMMAND_LINE,
    SIMULATOR_PAIRED_KERNEL_COMMAND_LINE, SIMULATOR_PROBE_KERNEL_COMMAND_LINE,
)
from chameleon.route_netlink import LinkIdentity
from chameleon.simulator_link import LinkRole
from chameleon.tap_descriptor import TapDescriptorFacts
from test_link_runtime import (
    _FDINFO, _SIMULATOR_BINDING, _SIMULATOR_NAME, _TAP, _TAP_FD, _argv, _endpoint_pair, _network_smoke_argv,
    _simulator_argv,
)
from test_qemu_runtime import BINDING, DOMAIN, INITRD, KERNEL, LABEL, PID, POLICY, UID, UUID, proc_stat, proc_status
from test_simulator_link import ANALYSIS, POLICY as LINK_POLICY, SIMULATOR


_PID_DIR = str(PID)
_PID_ENTRY = f"{DOMAIN}.pid"
_FD_NAME = str(_TAP_FD)
_WORKER = 904
_TASK_NAMES = (_PID_DIR, str(_WORKER))
_OBSERVER_PID = 9801
_OBSERVER_TID = 9802
_OBSERVER_THREAD = f"{_OBSERVER_PID}/task/{_OBSERVER_TID}"
_OBSERVER_STATUS = f"NStgid:\t{_OBSERVER_PID}\nNSpid:\t{_OBSERVER_TID}\n".encode("ascii")
_OBSERVER_STATUS_PATH = f"task/{_OBSERVER_TID}", "status"
_TAP_NAMESPACE = NetworkNamespaceIdentity(boot_id="01234567-89ab-4cde-8f01-23456789abcd", device=3, inode=42)
_TOPOLOGY = LinkTopologyPolicy(link=LINK_POLICY, namespace=_TAP_NAMESPACE, analysis_ifindex=21, simulator_ifindex=22)


def _task_stat(tid, start):
    return proc_stat(start).replace(f"{PID} (".encode(), f"{tid} (".encode(), 1)


def _position(fdinfo, value):
    return fdinfo.replace(b"pos:\t0\n", b"pos:\t" + value + b"\n", 1)


def _task_status(tid):
    status = proc_status().replace(f"Pid:\t{PID}\n".encode(), f"Pid:\t{tid}\n".encode(), 1)
    return status + b"CapPrm:\t0000000000000000\nThreads:\t2\n"


class ConnectedQemuRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.endpoint = _endpoint_pair().analysis
        self.calls = []
        self.argv = _argv()
        self.defaults = {
            (_PID_DIR, "stat"): proc_stat(),
            (_PID_DIR, "cmdline"): self.argv,
            ("fdinfo", _FD_NAME): _FDINFO,
        }
        for tid, start in ((PID, 8413), (_WORKER, 8418)):
            self.defaults[(f"task/{tid}", "stat")] = _task_stat(tid, start)
            self.defaults[(f"task/{tid}", "status")] = _task_status(tid)
            self.defaults[(f"task/{tid}/attr/apparmor", "current")] = LABEL

    def inspect(self, *, reads=None, pids=None, procfs_error=None, task_names=None,
                inspector=runtime.inspect_connected_qemu_runtime, **overrides):
        self.calls.clear()
        supplied = {path: deque(values) for path, values in (reads or {}).items()}
        pid_records = deque(pids or ((PID, 100), (PID, 100)))
        scans = deque((_TASK_NAMES,) * 4 if task_names is None else task_names)

        def directory(_stack, name, parent=None, *, trusted_owners=None):
            self.calls.append(("trusted-directory", name, parent, trusted_owners))
            return name

        def proc_directory(_stack, name, *, parent=None):
            self.calls.append(("proc-directory", name, parent))
            if parent == "task" or name in {"attr", "apparmor"}:
                return f"{parent}/{name}"
            return name

        def scandir(directory):
            self.calls.append(("scandir", directory))
            names = scans.popleft()
            if isinstance(names, OSError):
                raise names
            return nullcontext(SimpleNamespace(name=name) for name in names)

        def require_procfs(proc):
            self.calls.append(("procfs", proc))
            if procfs_error is not None:
                raise procfs_error

        def read_pid_file(parent, name, limit, *, pid_file=False):
            self.calls.append(("pid-record", parent, name, limit, pid_file))
            pid, inode = pid_records.popleft()
            return f"{pid}\n".encode(), SimpleNamespace(
                st_dev=31, st_ino=inode, st_uid=0, st_mode=0o100644, st_size=4, st_ctime_ns=9, st_mtime_ns=8,
            )

        def read_proc(parent, name, limit):
            self.calls.append(("proc-read", parent, name, limit))
            path = parent, name
            value = supplied[path].popleft() if path in supplied else self.defaults[path]
            if isinstance(value, OSError):
                raise value
            return value

        inputs = {
            "endpoint": self.endpoint, "binding": BINDING, "domain_name": DOMAIN,
            "kernel_path": KERNEL, "initrd_path": INITRD, "policy": POLICY,
        } | overrides
        with ExitStack() as stack:
            stack.enter_context(patch.object(runtime.sys, "platform", "linux"))
            stack.enter_context(patch.object(runtime, "_directory", side_effect=directory))
            stack.enter_context(patch.object(runtime, "_proc_directory", side_effect=proc_directory))
            stack.enter_context(patch.object(runtime, "_require_procfs", side_effect=require_procfs))
            stack.enter_context(patch.object(qemu_runtime, "_read_entry", side_effect=read_pid_file))
            stack.enter_context(patch.object(runtime, "_read_proc", side_effect=read_proc))
            stack.enter_context(patch.object(runtime.os, "scandir", side_effect=scandir))
            return inspector(**inputs)

    def fd_reads(self):
        return [call for call in self.calls if call[:2] == ("proc-read", "fdinfo")]

    def inspect_enrolled_tap(self, *, role=LinkRole.ANALYSIS, reads=None, master=None, native_error=None,
                             thread_self=_OBSERVER_THREAD, inspector=runtime.inspect_enrolled_qemu_tap, **overrides):
        self.pinned = PinnedNetworkNamespace(1, 2, _TAP_NAMESPACE)
        self.budget = Budget("a" * 32, monotonic() + 60)
        inputs = {"topology": _TOPOLOGY, "pinned": self.pinned, "budget": self.budget, "operator_authorized": True}
        profile_reads = {_OBSERVER_STATUS_PATH: (_OBSERVER_STATUS,) * 2}
        if role is LinkRole.SIMULATOR:
            inputs.update(endpoint=_endpoint_pair().simulator, binding=_SIMULATOR_BINDING, domain_name=_SIMULATOR_NAME)
            argv = _simulator_argv()
            fdinfo = _FDINFO.replace(ANALYSIS.tap_name.encode(), SIMULATOR.tap_name.encode())
            label = LABEL.replace(UUID.encode(), SIMULATOR.domain_uuid.encode())
            profile_reads |= {(_PID_DIR, "cmdline"): (argv, argv), ("fdinfo", _FD_NAME): (fdinfo, fdinfo)} | {
                (f"task/{tid}/attr/apparmor", "current"): (label, label) for tid in (PID, _WORKER)
            }
        selected = LINK_POLICY.simulator if role is LinkRole.SIMULATOR else LINK_POLICY.analysis
        ifindex = _TOPOLOGY.simulator_ifindex if role is LinkRole.SIMULATOR else _TOPOLOGY.analysis_ifindex
        self.descriptor = TapDescriptorFacts(_TAP_NAMESPACE, LinkIdentity(
            ifindex, selected.tap_name, True, LINK_POLICY.bridge.ifindex if master is None else master,
            "tun", "tap", True, False, 1, False,
        ), 0x5802)

        def observe_tap(*_args, **_kwargs):
            self.calls.append(("native-tap",))
            if native_error is not None:
                raise native_error
            return self.descriptor

        with (
            patch.object(self.pinned, "recheck"),
            patch.object(runtime.os, "getpid", return_value=_OBSERVER_PID),
            patch.object(runtime, "get_native_id", return_value=_OBSERVER_TID),
            patch.object(runtime.os, "readlink", return_value=thread_self) as self.proc_thread,
            patch.object(runtime, "_inspect_qemu_tap_descriptor", side_effect=observe_tap) as self.native_tap,
        ):
            return self.inspect(inspector=inspector, reads=profile_reads | (reads or {}), **(inputs | overrides))

    def test_enrolled_tap_observes_each_role_between_proc_samples(self):
        for role, binding, selected, ifindex in (
            (LinkRole.ANALYSIS, BINDING, ANALYSIS, _TOPOLOGY.analysis_ifindex),
            (LinkRole.SIMULATOR, _SIMULATOR_BINDING, SIMULATOR, _TOPOLOGY.simulator_ifindex),
        ):
            with self.subTest(role=role):
                facts = self.inspect_enrolled_tap(role=role)
                self.proc_thread.assert_any_call("thread-self", dir_fd="proc")
                self.assertIn(("proc-directory", str(_OBSERVER_PID), "proc"), self.calls)
                self.assertIn(("proc-directory", "task", str(_OBSERVER_PID)), self.calls)
                self.assertIn(("proc-directory", str(_OBSERVER_TID), "task"), self.calls)
                self.native_tap.assert_called_once_with(
                    self.pinned, PID, _TAP_FD, ifindex, expected_name=selected.tap_name, budget=self.budget,
                    process_dir=_PID_DIR, start_ticks=8413,
                )
                self.assertEqual((facts.run_id, facts.role, facts.binding_sha256, facts.link_policy_sha256),
                                 (self.budget.run_id, role, binding.sha256, LINK_POLICY.sha256))
                self.assertEqual(facts.descriptor, self.descriptor)
                self.assertEqual((facts.runtime.pid, facts.runtime.start_ticks), (PID, 8413))
                self.assertFalse(facts.runtime.live_containment_verified)
                fd_samples = [i for i, call in enumerate(self.calls) if call[:2] == ("proc-read", "fdinfo")]
                self.assertEqual(len(fd_samples), 2)
                self.assertLess(fd_samples[0], self.calls.index(("native-tap",)))
                self.assertLess(self.calls.index(("native-tap",)), fd_samples[1])

    def test_enrolled_tap_refuses_changes_after_native_observation(self):
        with self.assertRaises(runtime.ConnectedQemuRuntimeError):
            self.inspect_enrolled_tap(reads={(_PID_DIR, "stat"): (proc_stat(), proc_stat(8488))})
        self.native_tap.assert_called_once()
        with self.assertRaises(runtime.ConnectedQemuRuntimeError):
            self.inspect_enrolled_tap(master=31)
        self.native_tap.assert_called_once()

    def test_resumed_simulator_tap_retains_the_first_sample_across_native_inspection(self):
        paused = self.inspect_enrolled_tap(role=LinkRole.SIMULATOR)
        fdinfo = _FDINFO.replace(ANALYSIS.tap_name.encode(), SIMULATOR.tap_name.encode())
        first, second = _position(fdinfo, b"70"), _position(fdinfo, b"147")
        reads = {("fdinfo", _FD_NAME): (first, second)}
        with self.assertRaises(runtime.ConnectedQemuRuntimeError):
            self.inspect_enrolled_tap(role=LinkRole.SIMULATOR, reads=reads)
        self.native_tap.assert_not_called()
        live = self.inspect_enrolled_tap(role=LinkRole.SIMULATOR, reads=reads, after_resume=True)
        self.native_tap.assert_called_once()
        self.assertEqual(live.descriptor, paused.descriptor)
        self.assertEqual(live.runtime.link.identity, paused.runtime.link.identity)
        self.assertEqual(live.runtime.link.fdinfo_sha256, sha256(first).hexdigest())

    def test_resumed_tap_policy_requires_explicit_simulator_selection(self):
        for role, selected in ((LinkRole.ANALYSIS, True), (LinkRole.SIMULATOR, 1), (LinkRole.SIMULATOR, "false")):
            name = LINK_POLICY.simulator.tap_name if role is LinkRole.SIMULATOR else LINK_POLICY.analysis.tap_name
            fdinfo = _position(_FDINFO.replace(ANALYSIS.tap_name.encode(), name.encode()), b"70")
            with self.subTest(role=role, selected=selected), self.assertRaises(runtime.ConnectedQemuRuntimeError):
                self.inspect_enrolled_tap(role=role, reads={("fdinfo", _FD_NAME): (fdinfo, fdinfo)}, after_resume=selected)
            self.native_tap.assert_not_called()

    def test_resumed_tap_refuses_descriptor_drift_around_native_inspection(self):
        fdinfo = _FDINFO.replace(ANALYSIS.tap_name.encode(), SIMULATOR.tap_name.encode())
        first, second = _position(fdinfo, b"70"), _position(fdinfo, b"147")
        for field, changed in (
            (b"flags:\t02104002", b"flags:\t02100002"),
            (b"mnt_id:\t42", b"mnt_id:\t43"),
            (b"ino:\t281", b"ino:\t282"),
            (SIMULATOR.tap_name.encode(), ANALYSIS.tap_name.encode()),
        ):
            reads = {("fdinfo", _FD_NAME): (first, second.replace(field, changed))}
            with self.subTest(field=field), self.assertRaises(runtime.ConnectedQemuRuntimeError):
                self.inspect_enrolled_tap(role=LinkRole.SIMULATOR, reads=reads, after_resume=True)
            self.native_tap.assert_called_once()

    def test_only_paired_boot_profiles_can_observe_a_nonzero_packet_position(self):
        fdinfo = _position(_FDINFO, b"70")
        with self.assertRaises(runtime.ConnectedQemuRuntimeError):
            self.inspect(reads={("fdinfo", _FD_NAME): (fdinfo, fdinfo)})
        with self.assertRaises(link_runtime.LinkRuntimeError):
            link_runtime.inspect_link_runtime(
                self.endpoint, BINDING, argv=self.argv, fdinfo_fd=_TAP_FD, fdinfo=fdinfo,
                domain_name=DOMAIN, kernel_path=KERNEL, initrd_path=INITRD,
            )

    def test_enrolled_tap_preserves_a_timeout_inside_the_native_observation(self):
        expired = TimeoutError("the TAP observation deadline elapsed")
        with self.assertRaises(TimeoutError) as caught:
            self.inspect_enrolled_tap(native_error=expired)
        self.assertIs(caught.exception, expired)
        self.native_tap.assert_called_once()

    def test_enrolled_tap_refuses_unauthorized_or_wrong_scope_before_host_reads(self):
        for overrides in ({"operator_authorized": False}, {"endpoint": _endpoint_pair().simulator}):
            with self.subTest(overrides=tuple(overrides)), self.assertRaises(runtime.ConnectedQemuRuntimeError):
                self.inspect_enrolled_tap(**overrides)
            self.assertEqual(self.calls, [])
            self.proc_thread.assert_not_called()
            self.native_tap.assert_not_called()

    def test_enrolled_tap_refuses_a_mismatched_proc_thread_reference(self):
        with self.assertRaises(runtime.ConnectedQemuRuntimeError):
            self.inspect_enrolled_tap(thread_self="1/task/1")
        self.proc_thread.assert_called()
        self.native_tap.assert_not_called()

    def test_enrolled_tap_refuses_nested_proc_ids_even_with_matching_thread_reference(self):
        for field in (b"NStgid", b"NSpid"):
            nested = _OBSERVER_STATUS.replace(field + b":\t", field + b":\t23001\t")
            with self.subTest(field=field), self.assertRaises(runtime.ConnectedQemuRuntimeError):
                self.inspect_enrolled_tap(reads={_OBSERVER_STATUS_PATH: (nested,)})
            self.proc_thread.assert_any_call("thread-self", dir_fd="proc")
            self.native_tap.assert_not_called()

    def test_paired_simulator_observes_its_generations_and_tap_fd(self):
        endpoint = _endpoint_pair().simulator
        argv = _simulator_argv()
        fdinfo = _FDINFO.replace(ANALYSIS.tap_name.encode(), SIMULATOR.tap_name.encode())
        label = LABEL.replace(UUID.encode(), SIMULATOR.domain_uuid.encode())
        reads = {(_PID_DIR, "cmdline"): (argv, argv), ("fdinfo", _FD_NAME): (fdinfo, fdinfo)} | {
            (f"task/{tid}/attr/apparmor", "current"): (label, label) for tid in (PID, _WORKER)
        }
        inputs = dict(inspector=runtime.inspect_paired_simulator_qemu_runtime, endpoint=endpoint,
                      binding=_SIMULATOR_BINDING, domain_name=_SIMULATOR_NAME)
        facts = self.inspect(reads=reads, **inputs)
        self.assertEqual((facts.domain_name, facts.pid, facts.start_ticks), (_SIMULATOR_NAME, PID, 8413))
        self.assertEqual((facts.link.arguments.tap_name, facts.link.arguments.tap_fd), (SIMULATOR.tap_name, _TAP_FD))
        self.assertEqual(facts.link.arguments.argv_sha256, sha256(argv).hexdigest())
        self.assertEqual(facts.link.arguments.domain_xml_sha256, endpoint.domain_xml_sha256)
        self.assertEqual(facts.link.fdinfo_sha256, sha256(fdinfo).hexdigest())
        self.assertEqual(facts.threads, (
            runtime.ConnectedQemuThreadFacts(PID, 8413, UID, label.decode()),
            runtime.ConnectedQemuThreadFacts(_WORKER, 8418, UID, label.decode()),
        ))
        self.assertEqual(self.fd_reads(), [("proc-read", "fdinfo", _FD_NAME, 512)] * 2)
        self.assertFalse(facts.live_containment_verified)
        changed = reads | {("fdinfo", _FD_NAME): (fdinfo, fdinfo.replace(b"281", b"282"))}
        with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "fdinfo changed"):
            self.inspect(reads=changed, **inputs)

    def test_connected_observers_reject_opposite_boot_lines_before_reading_fdinfo(self):
        endpoint = _endpoint_pair().simulator
        for inspector, line in (
            (runtime.inspect_paired_simulator_qemu_runtime, PROBE_KERNEL_COMMAND_LINE),
            (runtime.inspect_paired_simulator_qemu_runtime, NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE),
            (runtime.inspect_connected_qemu_runtime, SIMULATOR_PAIRED_KERNEL_COMMAND_LINE),
            (runtime.inspect_connected_qemu_runtime, NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE),
        ):
            with self.subTest(inspector=inspector.__name__), self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "direct boot artifacts"):
                self.inspect(inspector=inspector, endpoint=endpoint, binding=_SIMULATOR_BINDING, domain_name=_SIMULATOR_NAME,
                             reads={(_PID_DIR, "cmdline"): (_simulator_argv(line),)})
            self.assertEqual(self.fd_reads(), [])

    def test_paired_network_smoke_pins_analysis_runtime_and_actual_tap(self):
        argv = _network_smoke_argv()
        reads = {(_PID_DIR, "cmdline"): (argv, argv)}
        facts = self.inspect(inspector=runtime.inspect_network_smoke_paired_qemu_runtime, reads=reads)
        self.assertEqual((facts.pid, facts.start_ticks, facts.link.arguments.tap_name), (PID, 8413, ANALYSIS.tap_name))
        self.assertEqual(facts.link.arguments.argv_sha256, sha256(argv).hexdigest())
        self.assertEqual(facts.link.fdinfo_sha256, sha256(_FDINFO).hexdigest())
        tapped = self.inspect_enrolled_tap(inspector=runtime.inspect_network_smoke_paired_qemu_tap, reads=reads)
        self.assertEqual((tapped.role, tapped.binding_sha256, tapped.runtime), (LinkRole.ANALYSIS, BINDING.sha256, facts))
        self.assertEqual(tapped.descriptor, self.descriptor)
        self.native_tap.assert_called_once_with(
            self.pinned, PID, _TAP_FD, _TOPOLOGY.analysis_ifindex, expected_name=ANALYSIS.tap_name,
            budget=self.budget, process_dir=_PID_DIR, start_ticks=8413,
        )

    def test_paired_runtime_accepts_packet_positions_only_after_resume(self):
        for inspector, saved, endpoint, binding, name, argv in (
            (runtime.inspect_paired_simulator_qemu_runtime, link_runtime.inspect_paired_simulator_link_runtime,
             _endpoint_pair().simulator, _SIMULATOR_BINDING, _SIMULATOR_NAME, _simulator_argv()),
            (runtime.inspect_network_smoke_paired_qemu_runtime, link_runtime.inspect_network_smoke_paired_link_runtime,
             self.endpoint, BINDING, DOMAIN, _network_smoke_argv()),
        ):
            with self.subTest(name=name):
                inputs = dict(inspector=inspector, endpoint=endpoint, binding=binding, domain_name=name)
                label = LABEL.replace(UUID.encode(), binding.domain_uuid.encode())
                reads = {(_PID_DIR, "cmdline"): (argv, argv)} | {
                    (f"task/{tid}/attr/apparmor", "current"): (label, label) for tid in (PID, _WORKER)
                }
                fdinfo = _FDINFO.replace(ANALYSIS.tap_name.encode(), endpoint.tap_name.encode())
                first, second = _position(fdinfo, b"70"), _position(fdinfo, b"147")
                paused = self.inspect(**inputs, reads=reads | {("fdinfo", _FD_NAME): (fdinfo, fdinfo)})
                for samples in ((first, first), (fdinfo, second)):
                    with self.assertRaises(runtime.ConnectedQemuRuntimeError):
                        self.inspect(**inputs, reads=reads | {("fdinfo", _FD_NAME): samples})
                with self.assertRaises(link_runtime.LinkRuntimeError):
                    saved(endpoint, binding, argv=argv, fdinfo_fd=_TAP_FD, fdinfo=first,
                          domain_name=name, kernel_path=KERNEL, initrd_path=INITRD)
                live = self.inspect(**inputs, after_resume=True, reads=reads | {("fdinfo", _FD_NAME): (first, second)})
                self.assertEqual(paused.link.identity, (paused.link.arguments, sha256(fdinfo).hexdigest()))
                self.assertEqual(live.link.identity, paused.link.identity)
                self.assertEqual(live.link.fdinfo_sha256, sha256(first).hexdigest())
                self.assertTrue(paused.same_runtime(live))
                self.assertFalse(paused.same_runtime(replace(live, start_ticks=8414)))
                self.assertFalse(paused.same_runtime(replace(live, threads=live.threads[:1])))
                other = first.replace(b"ino:\t281", b"ino:\t282")
                drift = self.inspect(**inputs, after_resume=True, reads=reads | {("fdinfo", _FD_NAME): (other, other)})
                self.assertFalse(paused.same_runtime(drift))

    def test_resumed_runtime_rechecks_canonical_bounded_positions_in_both_samples(self):
        inputs = dict(inspector=runtime.inspect_network_smoke_paired_qemu_runtime, after_resume=True)
        reads = {(_PID_DIR, "cmdline"): (_network_smoke_argv(),) * 2}
        maximum = _position(_FDINFO, b"2147483647")
        facts = self.inspect(**inputs, reads=reads | {("fdinfo", _FD_NAME): (_FDINFO, maximum)})
        self.assertEqual(facts.link.fdinfo_sha256, sha256(_FDINFO).hexdigest())
        for value in (b"", b"-1", b"+1", b"00", b"070", b" 70", b"70\npos:\t0", b"2147483648", b"1" * 11, b"\xff"):
            invalid = _position(_FDINFO, value)
            for index, samples in enumerate(((invalid, maximum), (maximum, invalid))):
                with self.subTest(value=value, index=index), self.assertRaises(runtime.ConnectedQemuRuntimeError):
                    self.inspect(**inputs, reads=reads | {("fdinfo", _FD_NAME): samples})

    def test_paired_network_smoke_rejects_wrong_markers_before_fdinfo_or_native_tap(self):
        for line in (
            PROBE_KERNEL_COMMAND_LINE, SIMULATOR_PROBE_KERNEL_COMMAND_LINE, SIMULATOR_PAIRED_KERNEL_COMMAND_LINE,
            NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE, NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE + " ",
        ):
            reads = {(_PID_DIR, "cmdline"): (_network_smoke_argv(line),)}
            with self.subTest(line=line):
                with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "direct boot artifacts"):
                    self.inspect(inspector=runtime.inspect_network_smoke_paired_qemu_runtime, reads=reads)
                self.assertEqual(self.fd_reads(), [])
                with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "direct boot artifacts"):
                    self.inspect_enrolled_tap(inspector=runtime.inspect_network_smoke_paired_qemu_tap, reads=reads)
                self.native_tap.assert_not_called()
                self.assertEqual(self.fd_reads(), [])
        with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "direct boot artifacts"):
            self.inspect_enrolled_tap(reads={(_PID_DIR, "cmdline"): (_network_smoke_argv(),)})
        self.native_tap.assert_not_called()

    def test_paired_network_smoke_tap_refuses_simulator_or_unauthorized_scope_before_proc_reads(self):
        for overrides in ({"role": LinkRole.SIMULATOR}, {"operator_authorized": False}):
            with self.subTest(overrides=overrides), self.assertRaises(runtime.ConnectedQemuRuntimeError):
                self.inspect_enrolled_tap(inspector=runtime.inspect_network_smoke_paired_qemu_tap, **overrides)
            self.assertEqual(self.calls, [])
            self.proc_thread.assert_not_called()
            self.native_tap.assert_not_called()

    def test_observes_the_same_process_generation_and_only_the_enrolled_argv_descriptor(self):
        facts = self.inspect(task_names=(_TASK_NAMES[::-1], _TASK_NAMES, _TASK_NAMES[::-1], _TASK_NAMES))
        self.assertEqual((facts.domain_name, facts.pid, facts.start_ticks, facts.leader_uid), (DOMAIN, PID, 8413, UID))
        self.assertEqual(facts.leader_apparmor_label, LABEL.decode())
        self.assertEqual(
            (facts.leader_effective_capabilities, facts.leader_no_new_privs, facts.leader_seccomp_mode), (0, True, 2),
        )
        self.assertEqual(facts.link.arguments.domain_uuid, BINDING.domain_uuid)
        self.assertEqual(facts.link.arguments.domain_xml_sha256, self.endpoint.domain_xml_sha256)
        self.assertEqual(facts.link.arguments.active_id, self.endpoint.active_id)
        self.assertEqual(facts.link.arguments.tap_name, self.endpoint.tap_name)
        self.assertEqual(facts.link.arguments.tap_fd, _TAP_FD)
        self.assertEqual(facts.link.arguments.argv_sha256, sha256(self.argv).hexdigest())
        self.assertEqual(facts.link.fdinfo_sha256, sha256(_FDINFO).hexdigest())
        self.assertFalse(facts.executable_identity_verified)
        self.assertFalse(facts.live_containment_verified)
        self.assertFalse(facts.link.live_containment_verified)
        self.assertEqual(facts.threads, (
            runtime.ConnectedQemuThreadFacts(PID, 8413, UID, LABEL.decode()),
            runtime.ConnectedQemuThreadFacts(_WORKER, 8418, UID, LABEL.decode()),
        ))
        self.assertEqual(self.calls[:10], [
            ("trusted-directory", "/", None, (0,)),
            ("trusted-directory", "run", "/", (0,)),
            ("trusted-directory", "libvirt", "run", (0,)),
            ("trusted-directory", "qemu", "libvirt", (0, UID)),
            ("trusted-directory", "proc", "/", (0,)),
            ("procfs", "proc"),
            ("pid-record", "qemu", _PID_ENTRY, 32, True),
            ("proc-directory", _PID_DIR, "proc"),
            ("proc-read", _PID_DIR, "stat", 4096),
            ("proc-read", _PID_DIR, "cmdline", 65536),
        ])
        self.assertEqual(self.calls[-2:], [
            ("pid-record", "qemu", _PID_ENTRY, 32, True),
            ("proc-read", _PID_DIR, "stat", 4096),
        ])
        self.assertEqual(self.calls.count(("proc-directory", "task", _PID_DIR)), 1)
        scans = [index for index, call in enumerate(self.calls) if call == ("scandir", "task/.")]
        descriptors = [index for index, call in enumerate(self.calls) if call[:2] == ("proc-read", "fdinfo")]
        self.assertEqual(len(scans), 4)
        self.assertEqual(len(descriptors), 2)
        self.assertLess(scans[1], descriptors[0])
        self.assertLess(descriptors[1], scans[2])
        for tid in (PID, _WORKER):
            task = f"task/{tid}"
            self.assertEqual(self.calls.count(("proc-directory", str(tid), "task")), 1)
            for parent, name, limit in ((task, "status", 16384), (f"{task}/attr/apparmor", "current", 256)):
                checks = [
                    index for index, call in enumerate(self.calls) if call == ("proc-read", parent, name, limit)
                ]
                self.assertEqual(len(checks), 2)
                self.assertLess(scans[0], checks[0])
                self.assertLess(checks[0], scans[1])
                self.assertLess(scans[2], checks[1])
                self.assertLess(checks[1], scans[3])

    def test_refuses_a_different_domain_without_opening_any_host_paths(self):
        for overrides in (
            {"domain_name": "other-domain"}, {"domain_name": "../foreign"},
            {"endpoint": replace(self.endpoint, active_id=None)},
            {"endpoint": replace(self.endpoint, domain_without_interface=b"<!DOCTYPE domain><domain/>")},
        ):
            with self.subTest(overrides=overrides.keys()), self.assertRaises(runtime.ConnectedQemuRuntimeError):
                self.inspect(**overrides)
            self.assertEqual(self.calls, [])

    def test_refuses_untrusted_procfs_before_consulting_a_process(self):
        error = HostLinkIdentityError("The fixed /proc directory must be a Linux proc filesystem")
        with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "must be a Linux proc"):
            self.inspect(procfs_error=error)
        self.assertEqual(self.calls[-1], ("procfs", "proc"))

    def test_refuses_denied_fdinfo_without_disclosing_os_detail(self):
        with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "could not be read safely") as caught:
            self.inspect(reads={("fdinfo", _FD_NAME): [PermissionError("private kernel detail")]})
        self.assertNotIn("private kernel detail", str(caught.exception))
        self.assertEqual(self.fd_reads(), [("proc-read", "fdinfo", _FD_NAME, 512)])

    def test_refuses_alternate_descriptor_path_even_when_enrolled_fd_is_present(self):
        alternate = str(_TAP_FD + 1)
        raw = _argv(netdev=_TAP | {"fd": alternate})
        with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "could not be read safely"):
            self.inspect(reads={(_PID_DIR, "cmdline"): [raw], ("fdinfo", alternate): [FileNotFoundError()]})
        self.assertEqual(self.fd_reads(), [("proc-read", "fdinfo", alternate, 512)])

    def test_refuses_conflicting_descriptor_and_argv_before_fdinfo_access(self):
        with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "conflicts"):
            self.inspect(reads={(_PID_DIR, "cmdline"): [_argv(netdev=_TAP | {"fd": "33"})]})
        self.assertEqual(self.fd_reads(), [])
        self.assertNotIn(("proc-directory", "fdinfo", _PID_DIR), self.calls)

    def test_refuses_a_different_interface_on_the_exact_descriptor(self):
        wrong_interface = _FDINFO.replace(self.endpoint.tap_name.encode(), b"other0")
        with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "enrolled interface"):
            self.inspect(reads={("fdinfo", _FD_NAME): [wrong_interface]})

    def test_refuses_argv_and_fdinfo_drift(self):
        for path, changed in (
            ((_PID_DIR, "cmdline"), _argv(netdev=_TAP | {"fd": str(_TAP_FD + 1)})),
            (("fdinfo", _FD_NAME), _FDINFO.replace(b"ino:\t281", b"ino:\t280")),
        ):
            with self.subTest(path=path), self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "changed"):
                self.inspect(reads={path: [self.defaults[path], changed]})

    def test_refuses_generation_and_pid_record_drift(self):
        for changed in (
            {"reads": {(_PID_DIR, "stat"): [proc_stat(), proc_stat(8488)]}},
            {"pids": [(PID, 100), (PID, 101)]},
            {"pids": [(PID, 100), (PID + 1, 100)]},
        ):
            with self.subTest(changed=changed), self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "changed"):
                self.inspect(**changed)

    def test_refuses_confinement_changes_during_observation(self):
        for path, changed, expected in (
            ((f"task/{PID}", "status"), _task_status(PID).replace(b"Seccomp:\t2", b"Seccomp:\t0"),
             "confinement policy"),
            ((f"task/{_WORKER}/attr/apparmor", "current"), LABEL.replace(b"(enforce)", b"(complain)"),
             "enforcing AppArmor"),
        ):
            with self.subTest(path=path), self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, expected):
                self.inspect(reads={path: [self.defaults[path], changed]})

    def test_refuses_worker_identity_or_policy_mismatch_before_the_fd_lookup(self):
        status = _task_status(_WORKER)
        for old, new in (
            (f"Pid:\t{_WORKER}\n".encode(), b"Pid:\t99\n"), (f"Tgid:\t{PID}\n".encode(), b"Tgid:\t99\n"),
            (b"Uid:\t107\t107\t107\t107", b"Uid:\t0\t107\t107\t107"), (b"NoNewPrivs:\t1", b"NoNewPrivs:\t0"),
            (b"CapEff:\t0000000000000000", b"CapEff:\t0000000000000010"), (b"Seccomp:\t2", b"Seccomp:\t0"),
            (b"CapPrm:\t0000000000000000\n", b"CapPrm:\t0000000000000010\n"),
            (b"CapPrm:\t0000000000000000\n", b""),
            (b"Threads:\t2\n", b"Threads:\t3\n"), (b"Threads:\t2\n", b""),
            (b"Threads:\t2\n", b"Threads:\t2\nThreads:\t2\n"),
        ):
            with self.subTest(field=old), self.assertRaises(runtime.ConnectedQemuRuntimeError):
                self.assertIn(old, status)
                self.inspect(reads={(f"task/{_WORKER}", "status"): [status.replace(old, new)]})
            self.assertEqual(self.fd_reads(), [])

    def test_refuses_disappearing_or_replaced_worker_at_the_same_tid(self):
        stable = _task_stat(_WORKER, 8418)
        changed = _task_stat(_WORKER, 8421)
        for sequence in ([stable, stable, changed, changed], [stable, stable, FileNotFoundError()]):
            with self.subTest(sequence=sequence), self.assertRaises(runtime.ConnectedQemuRuntimeError):
                self.inspect(reads={(f"task/{_WORKER}", "stat"): sequence})
            self.assertEqual(len(self.fd_reads()), 2)
            self.assertEqual(self.calls.count(("proc-directory", str(_WORKER), "task")), 1)

    def test_refuses_unstable_or_unavailable_task_membership(self):
        for sequence in (
            (_TASK_NAMES, (_PID_DIR,)), (_TASK_NAMES, _TASK_NAMES, (_PID_DIR,)),
            (_TASK_NAMES, _TASK_NAMES, _TASK_NAMES, (*_TASK_NAMES, "932")),
            ((_PID_DIR, _PID_DIR),), ((str(_WORKER),),), ((_PID_DIR, "00904"),),
            ((_PID_DIR, "2147483648"),), (PermissionError(),),
        ):
            with self.subTest(sequence=sequence), self.assertRaises(runtime.ConnectedQemuRuntimeError):
                self.inspect(task_names=sequence)

    def test_thread_enumeration_refuses_at_the_capacity_without_opening_unbounded_paths(self):
        consumed = []

        def many_task_names():
            for tid in range(PID, PID + 100):
                consumed.append(tid)
                yield str(tid)

        with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "inspection limit"):
            self.inspect(task_names=(many_task_names(),))
        self.assertEqual(len(consumed), 65)
        self.assertNotIn(("proc-directory", _PID_DIR, "task"), self.calls)
        self.assertEqual(self.fd_reads(), [])

    def test_refuses_non_linux_before_opening_paths(self):
        with patch.object(runtime.sys, "platform", "win32"), patch.object(runtime, "_directory") as directory:
            with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "requires the supported Linux"):
                runtime.inspect_connected_qemu_runtime(
                    self.endpoint, BINDING, domain_name=DOMAIN, kernel_path=KERNEL, initrd_path=INITRD, policy=POLICY,
                )
        directory.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" and os.getpid() > 1, "requires native Linux procfs and a non-init process")
class NativeConnectedQemuTaskTests(unittest.TestCase):
    def test_reads_a_live_worker_generation_from_the_calling_process(self):
        with ThreadPoolExecutor(max_workers=1) as worker, ExitStack() as stack:
            tid = worker.submit(get_native_id).result(timeout=2)
            pid = os.getpid()
            proc = runtime._proc_directory(stack, "/proc")
            runtime._require_procfs(proc)
            process = runtime._proc_directory(stack, str(pid), parent=proc)
            tasks = runtime._proc_directory(stack, "task", parent=process)
            members = runtime._thread_ids(tasks, pid)
            self.assertIn(tid, members)
            self.assertIn(pid, members)
            self.assertNotEqual(tid, pid)
            pinned_worker = runtime._proc_directory(stack, str(tid), parent=tasks)
            started = runtime._start_ticks(runtime._read_proc(pinned_worker, "stat", runtime._MAX_STAT), tid)
            self.assertEqual(runtime._thread_ids(tasks, pid), members)
            self.assertGreater(started, 0)


if __name__ == "__main__":
    unittest.main()
