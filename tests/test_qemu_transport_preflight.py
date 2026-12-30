# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import ExitStack, contextmanager, nullcontext
from errno import EACCES, ENOSYS, EPERM
import os
import socket
import subprocess
import sys
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import qemu_transport_preflight as probe
from chameleon.config import ConfigurationError
from chameleon.controller import Budget, RunCancelled
from chameleon.unix_diag_capability import UnixDiagCapabilityError
from chameleon.unix_stream_peer import UnixStreamPeerError


class TransportScopeTests(unittest.TestCase):
    def test_loopback_inventory_uses_the_transport_deadline(self):
        namespace = Mock(_proc_fd=15)
        budget = Budget("1" * 32, monotonic() + 10)
        with (
            patch.object(probe, "require_loopback_only") as inventory,
            patch.object(probe, "_require_caller_pid_namespace"),
            patch.object(probe, "_descend", return_value=16),
            patch.object(probe, "_read_entry", return_value=b""),
            patch.object(probe, "_require_no_launch_capabilities"),
            patch.object(probe, "_require_recoverable_scope") as recoverable,
        ):
            probe._require_scope(namespace, budget)
        inventory.assert_called_once_with(deadline=budget.deadline)
        self.assertEqual(recoverable.call_args.args[1:], (15, 16, b""))


class QemuTransportPreflightTests(unittest.TestCase):
    def setUp(self):
        self.namespace = Mock(_proc_fd=15, identity=SimpleNamespace(boot_id="boot"))
        self.scope = self.enterContext(patch.object(probe, "_require_scope"))
        self.controller_guard = self.enterContext(patch.object(probe, "require_current_qemu_guard_identity"))
        self.platform = self.enterContext(patch.object(probe, "_require_platform", return_value=(1000, 1000)))
        self.enterContext(patch.object(probe, "pin_network_namespace", return_value=nullcontext(self.namespace)))
        self.capability = self.enterContext(patch.object(probe, "hold_unix_diag_capability"))
        self.capability.return_value = nullcontext(Mock(source="live-module"))
        self.broker, self.peer = Mock(), Mock()
        self.peer.fileno.return_value = 17
        self.exited = []
        for endpoint in (self.broker, self.peer):
            endpoint.__enter__ = Mock(return_value=endpoint)
            endpoint.__exit__ = Mock(side_effect=lambda *args, endpoint=endpoint: self.exited.append(endpoint))
        self.enterContext(patch.object(probe.socket, "AF_UNIX", 1, create=True))
        self.pair = self.enterContext(patch.object(probe.socket, "socketpair", return_value=(self.broker, self.peer)))
        self.diagnose = self.enterContext(patch.object(probe, "inspect_unix_stream_pair"))
        self.hold = self.enterContext(patch.object(probe, "_hold_child", side_effect=self._held))
        self.enterContext(patch.object(probe, "_open_directory", side_effect=(18, 19)))
        self.enterContext(patch.object(probe, "_require_guest_namespace"))
        self.enterContext(patch.object(probe, "_require_process_anchor"))
        self.guard = SimpleNamespace(boot_id="boot", process_device=1, process_inode=44, proc_mount_device=1, proc_mount_inode=33)
        self.guard_identity = self.enterContext(patch.object(probe, "read_qemu_guard_identity", return_value=self.guard))
        self.enterContext(patch.object(probe, "_socket_inode", return_value=55))
        self.enterContext(patch.object(probe.os, "fstat", side_effect=lambda fd: SimpleNamespace(
            st_dev=1, st_ino={15: 33, 17: 55, 18: 44}[fd],
        )))
        self.compare = self.enterContext(patch.object(probe, "_syscall")).return_value
        self.compare.side_effect = (20, 0)
        self.enterContext(patch.object(probe, "_adopt_sample", return_value=Mock()))
        self.enterContext(patch.object(probe, "_observe_stream", return_value="same-cookie"))
        self.enterContext(patch.object(probe.select, "POLLIN", 1, create=True))
        self.enterContext(patch.object(probe.select, "poll", create=True, return_value=Mock(poll=Mock(return_value=[]))))

    @contextmanager
    def _held(self, peer, uid, gid, budget, *, threaded=False):
        self.assertEqual((peer, uid, gid), (self.peer, 1000, 1000))
        self.threaded = threaded
        try:
            yield 333, 21
        finally:
            self.exited.append("child")

    def check(self):
        return probe.check_native_transport_primitives(operator_authorized=True, timeout=10)

    def test_denied_input_queries_nothing(self):
        for authorized, timeout in ((False, 10), (1, 10), (True, False), (True, 0), (True, 61)):
            with self.subTest(authorized=authorized, timeout=timeout), self.assertRaises(ConfigurationError):
                probe.check_native_transport_primitives(operator_authorized=authorized, timeout=timeout)
        self.platform.assert_not_called()
        self.controller_guard.assert_not_called()
        self.pair.assert_not_called()

    def test_scope_and_availability_must_pass_before_any_sockets_or_child(self):
        self.scope.side_effect = probe.ContainmentRejected("The caller scope differs")
        status, report = self.check()
        self.assertEqual((status, report["failed_stage"], report["checks"]), (1, "scope", {}))
        self.controller_guard.assert_not_called()
        self.scope.side_effect = None
        self.capability.side_effect = UnixDiagCapabilityError("No already loaded handler")
        status, report = self.check()
        self.assertEqual((status, report["failed_stage"], report["checks"]), (
            1, "unix_diag_availability", {"scope": True, "controller_guard_identity": True},
        ))
        self.pair.assert_not_called()
        self.hold.assert_not_called()

    def test_controller_guard_refusal_prevents_transport_and_child_activity(self):
        def refuse(namespace, budget):
            self.scope.assert_called_once_with(namespace, budget)
            self.assertIs(namespace, self.namespace)
            self.capability.assert_not_called()
            raise probe.QemuGuardIdentityError("The controller guard identity could not be established.")

        self.controller_guard.side_effect = refuse
        status, report = self.check()
        self.assertEqual((status, report["failed_stage"], report["checks"]), (1, "controller_guard_identity", {"scope": True}))
        self.assertEqual(report["error"], "The controller guard identity could not be established.")
        self.pair.assert_not_called()
        self.hold.assert_not_called()
        self.guard_identity.assert_not_called()

    def test_diag_refusal_closes_endpoints_before_any_child(self):
        try:
            raise PermissionError(EACCES, "private detail")
        except PermissionError as exc:
            error = UnixStreamPeerError("Could not verify the private pair")
            error.__cause__ = exc
        self.diagnose.side_effect = error
        status, report = self.check()
        self.assertEqual((status, report["failed_stage"]), (1, "reciprocal_sock_diag"))
        self.assertIn("EACCES", report["error"])
        self.assertNotIn("private detail", report["error"])
        self.hold.assert_not_called()
        self.assertEqual(self.exited, [self.peer, self.broker])

    def test_success_observes_only_the_known_socket_and_child(self):
        status, report = self.check()
        self.assertIs(self.threaded, False)
        self.assertEqual((status, report), (0, {
            "ok": True, "scope": "native-transport-primitives", "live_containment_verified": False,
            "checks": {"scope": True, "controller_guard_identity": True,
                       "unix_diag_availability": "live-module", "reciprocal_sock_diag": True,
                       "owned_child": True, "pidfd_getfd": True, "kcmp_file": True},
        }))
        self.controller_guard.assert_called_once_with(*self.scope.call_args_list[0].args)
        self.assertEqual(self.scope.call_args_list, [self.controller_guard.call_args] * 2)
        self.pair.assert_called_once_with(socket.AF_UNIX, socket.SOCK_STREAM)
        duplicate, compare = [item.args for item in self.compare.call_args_list]
        self.assertEqual((duplicate[0], tuple(value.value for value in duplicate[1:])), (probe._SYS_PIDFD_GETFD, (21, 17, 0)))
        self.assertEqual((compare[0], tuple(value.value for value in compare[1:])),
                         (probe._SYS_KCMP, (333, probe.get_native_id(), 0, 17, 20)))
        self.assertEqual(self.guard_identity.call_count, 2)
        self.assertEqual(self.exited, ["child", self.peer, self.broker])

    def test_pidfd_getfd_denial_is_distinct_and_still_releases_child(self):
        self.compare.side_effect = (-1,)
        with patch.object(probe.ctypes, "get_errno", return_value=EPERM):
            status, report = self.check()
        self.assertEqual((status, report["failed_stage"], report["checks"]["owned_child"]), (1, "pidfd_getfd", True))
        self.assertIn("was denied (EPERM)", report["error"])
        self.assertEqual(self.compare.call_count, 1)
        self.assertEqual(self.exited, ["child", self.peer, self.broker])

    def test_kcmp_unavailable_is_distinct_from_successful_fd_sampling(self):
        self.compare.side_effect = (20, -1)
        with patch.object(probe.ctypes, "get_errno", return_value=ENOSYS):
            status, report = self.check()
        self.assertEqual((status, report["failed_stage"], report["checks"]["pidfd_getfd"]), (1, "kcmp_file", True))
        self.assertIn("is unavailable (ENOSYS)", report["error"])
        self.assertEqual(self.exited, ["child", self.peer, self.broker])

    def test_changed_generation_after_kcmp_refuses_observation(self):
        replaced = SimpleNamespace(**(vars(self.guard) | {"process_inode": 99}))
        self.guard_identity.side_effect = (self.guard, replaced)
        status, report = self.check()
        self.assertEqual((status, report["failed_stage"]), (1, "kcmp_file"))
        self.assertNotIn("kcmp_file", report["checks"])
        self.assertEqual(self.exited, ["child", self.peer, self.broker])

    def managed(self, budget, *, source_uid=1000, **options):
        return probe.require_native_transport_access(
            self.namespace, budget, source_uid=source_uid, apparmor_profile="chameleon-transport-test", **options,
        )

    def observe_apparmor(self):
        self.enterContext(patch.object(probe, "_require_caller_pid_namespace"))
        self.enterContext(patch.object(probe, "_descend", return_value=22))
        return self.enterContext(patch.object(probe, "_require_apparmor"))

    def test_managed_proof_brackets_syscalls_with_exact_controller_and_child_labels(self):
        label = self.observe_apparmor()
        samples = []
        label.side_effect = lambda stack, fd, profile: samples.append((fd, profile, self.compare.call_count))
        budget = Budget("1" * 32, monotonic() + 10)
        self.assertIsNone(self.managed(budget))
        self.assertIs(self.threaded, False)
        self.assertEqual(samples, [
            (22, "chameleon-transport-test", 0), (18, "chameleon-transport-test", 0),
            (18, "chameleon-transport-test", 2), (22, "chameleon-transport-test", 2),
        ])
        self.assertEqual(self.scope.call_args_list, [call(self.namespace, budget)] * 2)
        self.controller_guard.assert_called_once_with(self.namespace, budget)
        self.assertEqual(self.platform.call_count, 2)
        self.assertEqual(self.exited, ["child", self.peer, self.broker])

    def test_shared_files_probe_runs_after_socket_comparison_before_child_cleanup(self):
        self.observe_apparmor()
        budget = Budget("1" * 32, monotonic() + 10)

        def shared(process, pid, active):
            self.assertEqual((process, pid, active), (18, 333, budget))
            self.assertIs(self.threaded, True)
            self.assertEqual(self.compare.call_count, 2)
            self.assertEqual(self.exited, [])

        with patch.object(probe, "_check_shared_files", side_effect=shared) as check:
            self.assertIsNone(self.managed(budget, require_shared_files=True))
        check.assert_called_once()
        self.assertEqual(self.exited, ["child", self.peer, self.broker])

    def test_shared_files_denial_releases_child_and_reports_fixed_stage(self):
        self.observe_apparmor()
        with (patch.object(probe, "_check_shared_files", side_effect=probe._TransportProbeError("private detail")),
              self.assertRaises(probe.NativeTransportReadinessError) as denied):
            self.managed(Budget("1" * 32, monotonic() + 10), require_shared_files=True)
        self.assertEqual(denied.exception.stage, "kcmp_files")
        self.assertNotIn("private detail", str(denied.exception))
        self.assertEqual(self.exited, ["child", self.peer, self.broker])

    def test_shared_files_timeout_releases_child_without_reclassifying_failure(self):
        self.observe_apparmor()
        expired = TimeoutError("existing deadline")
        with (patch.object(probe, "_check_shared_files", side_effect=expired),
              self.assertRaises(TimeoutError) as failed):
            self.managed(Budget("1" * 32, monotonic() + 10), require_shared_files=True)
        self.assertIs(failed.exception, expired)
        self.assertEqual(self.exited, ["child", self.peer, self.broker])

    def test_managed_wrong_enrolled_uid_or_controller_label_opens_no_probe_resources(self):
        label = self.observe_apparmor()
        budget = Budget("1" * 32, monotonic() + 10)
        with self.assertRaises(probe.NativeTransportReadinessError) as mismatch:
            self.managed(budget, source_uid=1001)
        self.assertEqual(mismatch.exception.stage, "scope")
        label.assert_not_called()
        label.side_effect = probe.ContainmentRejected("private label")
        with self.assertRaises(probe.NativeTransportReadinessError) as denied:
            self.managed(budget)
        self.assertEqual(denied.exception.stage, "controller_apparmor")
        self.assertNotIn("private label", str(denied.exception))
        self.scope.assert_not_called()
        self.capability.assert_not_called()
        self.pair.assert_not_called()
        self.hold.assert_not_called()

    def test_managed_child_label_drift_refuses_retaining_transport_success(self):
        label = self.observe_apparmor()
        label.side_effect = (None, None, PermissionError(EACCES, "private filename"))
        with self.assertRaises(probe.NativeTransportReadinessError) as denied:
            self.managed(Budget("1" * 32, monotonic() + 10))
        self.assertEqual(denied.exception.stage, "owned_child_apparmor")
        self.assertIn("EACCES", str(denied.exception))
        self.assertNotIn("private filename", str(denied.exception))
        self.assertEqual(self.compare.call_count, 2)
        self.assertEqual(self.exited, ["child", self.peer, self.broker])

    def test_managed_kcmp_denial_keeps_only_fixed_stage_and_errno(self):
        self.observe_apparmor()
        self.compare.side_effect = (20, -1)
        with (
            patch.object(probe.ctypes, "get_errno", return_value=EPERM),
            self.assertRaises(probe.NativeTransportReadinessError) as denied,
        ):
            self.managed(Budget("1" * 32, monotonic() + 10))
        self.assertEqual(denied.exception.stage, "kcmp_file")
        self.assertIn("EPERM", str(denied.exception))
        self.assertEqual(self.exited, ["child", self.peer, self.broker])

    def test_managed_deadline_during_held_child_preserves_timeout_and_releases_child(self):
        self.observe_apparmor()
        expired = TimeoutError("existing absolute deadline")
        self.guard_identity.side_effect = expired
        with self.assertRaises(TimeoutError) as denied:
            self.managed(Budget("1" * 32, monotonic() + 10))
        self.assertIs(denied.exception, expired)
        self.assertEqual(self.exited, ["child", self.peer, self.broker])

    def test_managed_scope_cancellation_never_starts_transport_or_child(self):
        self.observe_apparmor()
        cancelled = RunCancelled("stopped")
        self.scope.side_effect = cancelled
        with self.assertRaises(RunCancelled) as denied:
            self.managed(Budget("1" * 32, monotonic() + 10))
        self.assertIs(denied.exception, cancelled)
        self.pair.assert_not_called()
        self.hold.assert_not_called()

    def test_managed_child_release_failure_refuses_readiness_after_successful_syscalls(self):
        self.observe_apparmor()

        @contextmanager
        def held(*args, **kwargs):
            with self._held(*args, **kwargs) as child:
                yield child
                raise probe._ChildCleanupError("private detail")

        self.hold.side_effect = held
        with self.assertRaises(probe.NativeTransportReadinessError) as denied:
            self.managed(Budget("1" * 32, monotonic() + 10))
        self.assertEqual(denied.exception.stage, "cleanup")
        self.assertNotIn("private detail", str(denied.exception))
        self.assertEqual(self.compare.call_count, 2)
        self.assertEqual(self.exited, ["child", self.peer, self.broker])


class SharedFilesTests(unittest.TestCase):
    def setUp(self):
        self.budget = Budget("1" * 32, monotonic() + 10)
        self.enterContext(patch.object(probe, "_open_directory", return_value=19))
        self.tasks = self.enterContext(patch.object(probe, "_thread_ids", return_value=(333, 444)))
        self.enterContext(patch.object(probe, "_read_entry", return_value=b"worker"))
        self.ticks = self.enterContext(patch.object(probe, "_start_ticks", return_value=100))
        self.compare = self.enterContext(patch.object(probe, "_syscall")).return_value
        self.compare.return_value = 0

    def test_stable_worker_shares_the_leader_table(self):
        probe._check_shared_files(18, 333, self.budget)
        self.compare.assert_called_once()
        number, *args = self.compare.call_args.args
        self.assertEqual((number, tuple(arg.value for arg in args)), (probe._SYS_KCMP, (333, 444, 2, 0, 0)))
        self.assertEqual(self.tasks.call_count, 2)
        self.assertEqual(self.ticks.call_count, 2)

    def test_missing_extra_or_replaced_worker_fails_closed(self):
        for tasks in ((333,), (333, 444, 555)):
            self.tasks.return_value = tasks
            with self.subTest(tasks=tasks), self.assertRaises(probe._TransportProbeError):
                probe._check_shared_files(18, 333, self.budget)
        self.compare.assert_not_called()
        self.tasks.side_effect = ((333, 444), (333, 555))
        with self.assertRaises(probe._TransportProbeError):
            probe._check_shared_files(18, 333, self.budget)
        self.tasks.side_effect = None
        self.tasks.return_value = (333, 444)
        self.ticks.side_effect = (100, 101)
        with self.assertRaises(probe._TransportProbeError):
            probe._check_shared_files(18, 333, self.budget)

    def test_denied_or_split_table_is_not_readiness(self):
        for result in (-1, 1):
            self.compare.return_value = result
            with (self.subTest(result=result), patch.object(probe.ctypes, "get_errno", return_value=EPERM),
                  self.assertRaises(probe._TransportProbeError)):
                probe._check_shared_files(18, 333, self.budget)

    def test_expired_budget_prevents_comparison(self):
        with self.assertRaises(TimeoutError):
            probe._check_shared_files(18, 333, Budget(self.budget.run_id, monotonic() - 1))
        self.compare.assert_not_called()


class OwnedTransportChildTests(unittest.TestCase):
    def setUp(self):
        self.budget = Budget("1" * 32, monotonic() + 10)
        self.peer = Mock(fileno=Mock(return_value=17))
        self.calls = Mock()
        self.child = self.calls.child
        self.child.pid = 333
        self.child.wait.return_value = 0
        self.enterContext(patch.object(probe.os, "pipe2", side_effect=((31, 32), (33, 34)), create=True))
        self.enterContext(patch.object(probe.os, "O_CLOEXEC", 0x80000, create=True))
        self.enterContext(patch.object(probe.os, "P_PIDFD", 3, create=True))
        for name in ("WEXITED", "WNOHANG", "WNOWAIT"):
            self.enterContext(patch.object(probe.os, name, 1, create=True))
        self.enterContext(patch.object(probe.os, "close", self.calls.close))
        self.enterContext(patch.object(probe.os, "get_inheritable", return_value=False))
        self.pidfd = self.enterContext(patch.object(probe.os, "pidfd_open", return_value=21, create=True))
        self.enterContext(patch.object(probe.os, "waitid", return_value=None, create=True))
        self.spawn = self.enterContext(patch.object(probe.subprocess, "Popen", return_value=self.child))
        self.ready = self.enterContext(patch.object(probe, "_wait_child_ready"))
        self.enterContext(patch.object(probe.signal, "SIGKILL", 9, create=True))
        self.kill = self.enterContext(patch.object(probe.signal, "pidfd_send_signal", create=True))

    def test_body_failure_releases_the_exact_child_before_closing_pidfd(self):
        with self.assertRaises(TimeoutError), probe._hold_child(self.peer, 1000, 1000, self.budget) as owned:
            self.assertEqual(owned, (333, 21))
            raise TimeoutError
        self.assertEqual(self.spawn.call_args.kwargs["pass_fds"], (17,))
        self.assertEqual(self.spawn.call_args.kwargs["executable"], "/proc/self/exe")
        self.assertEqual(self.spawn.call_args.args[0][:5], ("/proc/self/exe", "-I", "-S", "-B", "-c"))
        self.assertEqual(self.spawn.call_args.kwargs["env"], {})
        self.assertEqual(self.calls.mock_calls, [call.close(34), call.close(31), call.close(32),
                                                 call.child.wait(timeout=1.0), call.close(21), call.close(33)])
        self.kill.assert_not_called()

    def test_failed_pidfd_acquisition_closes_hold_pipe_before_wait_without_signal(self):
        self.pidfd.side_effect = PermissionError(EPERM, "private detail")
        with self.assertRaises(PermissionError), probe._hold_child(self.peer, 1000, 1000, self.budget):
            self.fail("An unpinned child was exposed")
        self.assertEqual(self.calls.mock_calls, [call.close(34), call.close(31), call.close(32),
                                                 call.child.wait(timeout=1.0), call.close(33)])
        self.kill.assert_not_called()

    def test_timeout_cleanup_signals_only_the_verified_pidfd(self):
        self.child.wait.side_effect = (subprocess.TimeoutExpired("fixed child", 1), -9)
        with self.assertRaises(probe._ChildCleanupError), probe._hold_child(self.peer, 1000, 1000, self.budget):
            pass
        self.kill.assert_called_once_with(21, probe.signal.SIGKILL)
        self.assertEqual(self.child.wait.call_count, 2)


@unittest.skipUnless(sys.platform == "linux" and getattr(os, "geteuid", lambda: 0)() != 0 and hasattr(os, "pidfd_open"),
                     "Requires an unprivileged Linux owned child and anonymous AF_UNIX sockets")
class NativeOwnedTransportChildTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("CHAMELEON_TEST_WINDOWS_CHANNELS") == "1", "Private socket diagnostics opt-in")
    def test_threaded_child_shares_files_and_is_reaped(self):
        budget = Budget("1" * 32, monotonic() + 10)
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with (left, right, probe.pin_network_namespace() as ns,
              probe._hold_child(right, os.geteuid(), os.getegid(), budget, threaded=True) as (pid, _),
              ExitStack() as stack):
            process = probe._open_directory(stack, str(pid), parent=ns._proc_fd)
            probe._check_shared_files(process, pid, budget)
        with self.assertRaises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)

    def test_fixture_child_handshakes_and_is_reaped_without_socket_io(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with left, right, probe._hold_child(right, os.geteuid(), os.getegid(), Budget("1" * 32, monotonic() + 10)) as (pid, fd):
            self.assertGreater(pid, 1)
            self.assertFalse(os.get_inheritable(fd))
        with self.assertRaises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)
