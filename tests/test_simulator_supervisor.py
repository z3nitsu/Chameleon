# SPDX-License-Identifier: GPL-3.0-or-later

import stat
import subprocess
import unittest
from contextlib import nullcontext
from pathlib import Path
from threading import Event
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from chameleon import simulator_supervisor as supervisor
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget, RunCancelled
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.simulator_listeners import SimulatorListenerError, SimulatorListenersPending
from chameleon.simulator_local_probe import SimulatorLocalUnready
from chameleon.simulator_provider import SimulatorProvider
from chameleon.simulator_readiness import (
    DnsReadinessReply, SimulatorReadinessError, _readiness_profile, encode_simulator_readiness,
)
from chameleon.simulator_service_plan import SimulatorServicePlan
from chameleon.simulator_supervisor import SimulatorProviderPins, SimulatorSupervisorError, supervise_simulator
from chameleon.worlds import load_world

from test_simulator_local_probe import REPLY, dns_reply


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class SimulatorSupervisorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.world = load_world(EXAMPLES / "ghost-internet.v1.json")
        identity = NetworkNamespaceIdentity(boot_id="01234567-89ab-4cde-8f01-23456789abcd", device=7, inode=42)
        self.pinned = PinnedNetworkNamespace(0, 1, identity)
        self.frame = encode_simulator_readiness(
            self.world, dns_udp=DnsReadinessReply(100, dns_reply(100)),
            dns_tcp=DnsReadinessReply(101, dns_reply(101)), http=REPLY,
        )
        self.dns = Mock(pid=501)
        self.http = Mock(pid=502)
        for process in (self.dns, self.http):
            process.poll.return_value = None
            process.wait.return_value = 0
        self.cancel = Event()
        self.args = {
            "workspace": Path("/guest/run"), "pins": SimulatorProviderPins("a" * 64, "b" * 64),
            "pinned": self.pinned, "expected_uid": 1000, "expected_gid": 1000,
            "operator_authorized": True, "budget": Budget("c" * 32, monotonic() + 8, self.cancel),
        }
        self.enterContext(patch.object(self.pinned, "recheck"))
        self.enterContext(patch.object(supervisor, "sys", SimpleNamespace(platform="linux")))
        self.enterContext(patch.object(supervisor, "signal", SimpleNamespace(SIGQUIT=3)))
        self.enterContext(patch.object(supervisor, "os", SimpleNamespace(fstat=lambda _: SimpleNamespace(st_dev=7, st_ino=11))))
        self.authorize = self.enterContext(patch.object(supervisor, "_require_service_credentials"))
        self.workspace = self.enterContext(patch.object(supervisor, "open_simulator_workspace", return_value=nullcontext(10)))
        self.stage = self.enterContext(patch.object(supervisor, "stage_simulator_service_plan", side_effect=self.plan))
        self.channel = self.enterContext(patch.object(supervisor, "_open_log", side_effect=lambda fd, name: nullcontext(name)))
        self.http_access = Mock()
        self.http_access.read_prefix.return_value = b""
        self.open_http_access = self.enterContext(patch.object(
            supervisor, "_open_http_access_reader", return_value=nullcontext(self.http_access),
        ))
        self.pin_provider = self.enterContext(patch.object(supervisor, "open_simulator_provider", side_effect=(
            nullcontext(31), nullcontext(32),
        )))
        self.launch = self.enterContext(patch.object(supervisor, "launch_simulator_provider", side_effect=(self.dns, self.http)))
        self.clean = self.enterContext(patch.object(supervisor, "require_clean_simulator_listeners"))
        self.listeners = self.enterContext(patch.object(supervisor, "require_simulator_listeners"))
        self.enterContext(patch.object(supervisor, "_executables_ready", side_effect=self.check_executables))
        self.probe = self.enterContext(patch.object(supervisor, "probe_local_simulator", return_value=self.frame))
        self.pause = self.enterContext(patch.object(supervisor, "sleep"))

    @staticmethod
    def plan(world, workspace):
        export, configs = _readiness_profile(world)
        return SimulatorServicePlan(world.sha256, configs, export.dns_response is not None,
                                    export.http_status_code is not None, LogIdentity(7, 11))

    @staticmethod
    def check_executables(children):
        supervisor._require_alive(children)
        return True

    def test_start_waits_for_owned_listeners_and_rechecks_after_real_frame_validation(self):
        effects = Mock()
        for name, effect in (("reader", self.open_http_access), ("launch", self.launch), ("probe", self.probe),
                             ("prefix", self.http_access.read_prefix)):
            effects.attach_mock(effect, name)
        self.listeners.side_effect = [SimulatorListenersPending("binding pending"), None, None, None, None]
        self.probe.side_effect = [SimulatorLocalUnready("binding starting"), self.frame]
        with supervise_simulator(self.world, **self.args) as active:
            self.assertEqual(active.readiness_frame, self.frame)
            self.assertEqual(active.plan.world_sha256, self.world.sha256)
            active.check_running()
            self.dns.terminate.assert_not_called()

        self.clean.assert_called_once_with(self.pinned)
        self.assertEqual(self.pin_provider.call_args_list, [call(SimulatorProvider.DNS, "a" * 64), call(SimulatorProvider.HTTP, "b" * 64)])
        self.assertEqual(self.launch.call_args_list, [
            call(SimulatorProvider.DNS, 31, 10, stdout="dns.log", stderr="dns-error.log"),
            call(SimulatorProvider.HTTP, 32, 10, stdout="http-access.log", stderr="http-error.log"),
        ])
        self.open_http_access.assert_called_once_with(10, "http-access.log", LogIdentity(7, 11), self.args["expected_uid"])
        self.assertEqual([item[0] for item in effects.mock_calls], ["launch", "reader", "launch", "probe", "probe", "prefix"])
        self.assertEqual(self.listeners.call_args_list, [call(self.pinned, dns_pid=501, http_pid=502)] * 5)
        self.assertEqual([item.kwargs["deadline"] for item in self.probe.call_args_list], [self.args["budget"].deadline] * 2)
        self.assertEqual(self.pause.call_count, 2)
        self.dns.terminate.assert_called_once_with()
        self.http.send_signal.assert_called_once_with(3)

    def test_nonempty_access_log_after_local_readiness_never_yields_services(self):
        self.http_access.read_prefix.return_value = b"unexpected row\n"
        with (
            self.assertRaisesRegex(SimulatorSupervisorError, "not empty after local readiness"),
            supervise_simulator(self.world, **self.args),
        ):
            self.fail("local readiness supplied a prior access row")
        self.probe.assert_called_once()
        self.dns.wait.assert_called()
        self.http.wait.assert_called()

    def test_partial_launch_failure_reaps_the_started_child(self):
        self.launch.side_effect = [self.dns, OSError("could not start HTTP")]
        with self.assertRaisesRegex(OSError, "could not start HTTP"), supervise_simulator(self.world, **self.args):
            self.fail("a partial launch supplied readiness")
        self.probe.assert_not_called()
        self.dns.terminate.assert_called_once()
        self.dns.wait.assert_called()
        self.http.send_signal.assert_not_called()

    def test_conflicting_listener_refuses_readiness_before_any_probe(self):
        self.listeners.side_effect = SimulatorListenerError("another process owns port")
        with self.assertRaisesRegex(SimulatorListenerError, "another process"), supervise_simulator(self.world, **self.args):
            self.fail("an unowned listener supplied readiness")
        self.probe.assert_not_called()
        self.dns.terminate.assert_called_once()

    def test_invalid_frame_is_never_retried_or_published(self):
        self.probe.return_value = b"unverified console data"
        with self.assertRaises(SimulatorReadinessError), supervise_simulator(self.world, **self.args):
            self.fail("unverified bytes were reported as readiness")
        self.probe.assert_called_once()
        self.pause.assert_not_called()
        self.dns.wait.assert_called()
        self.http.wait.assert_called()

    def test_disabled_dns_provider_is_neither_opened_nor_launched(self):
        self.world = load_world(EXAMPLES / "custom.v1.json")
        response = REPLY.replace(b"200 OK", b"503 Service Unavailable", 1)
        self.probe.return_value = encode_simulator_readiness(self.world, dns_udp=None, dns_tcp=None, http=response)
        self.args["pins"] = SimulatorProviderPins(http_sha256="b" * 64)
        self.pin_provider.side_effect = None
        self.pin_provider.return_value = nullcontext(32)
        self.launch.side_effect = None
        self.launch.return_value = self.http
        with supervise_simulator(self.world, **self.args):
            pass

        self.pin_provider.assert_called_once_with(SimulatorProvider.HTTP, "b" * 64)
        self.launch.assert_called_once_with(SimulatorProvider.HTTP, 32, 10, stdout="http-access.log", stderr="http-error.log")
        self.assertEqual(self.listeners.call_args_list, [call(self.pinned, dns_pid=None, http_pid=502)] * 2)
        self.dns.poll.assert_not_called()

    def test_cleanup_escalates_only_the_child_that_exceeds_the_grace_period(self):
        self.http.wait.side_effect = [subprocess.TimeoutExpired("http", 1), -9]
        with supervise_simulator(self.world, **self.args):
            pass
        self.http.send_signal.assert_called_once_with(3)
        self.http.kill.assert_called_once_with()
        self.dns.kill.assert_not_called()
        self.assertEqual(self.http.wait.call_count, 2)

    def test_cancelled_probe_reaps_both_children_without_reporting_readiness(self):
        def cancel(*args, **kwargs):
            self.cancel.set()
            return self.frame

        self.probe.side_effect = cancel
        with self.assertRaises(RunCancelled), supervise_simulator(self.world, **self.args):
            self.fail("cancelled startup reached readiness")
        self.dns.terminate.assert_called_once()
        self.http.send_signal.assert_called_once()

    def test_credential_failure_or_prior_listener_prevents_provider_launch(self):
        self.authorize.side_effect = SimulatorSupervisorError("unexpected runtime capability")
        with self.assertRaisesRegex(SimulatorSupervisorError, "runtime capability"), supervise_simulator(self.world, **self.args):
            self.fail("unexpected credentials reached launch")
        self.workspace.assert_not_called()
        self.authorize.side_effect = None
        self.clean.side_effect = SimulatorListenerError("prior listener")
        with self.assertRaisesRegex(SimulatorListenerError, "prior listener"), supervise_simulator(self.world, **self.args):
            self.fail("prior listener reached launch")
        self.launch.assert_not_called()


class SimulatorAccessLogTests(unittest.TestCase):
    def setUp(self):
        self.content = b""
        self.file = SimpleNamespace(st_dev=7, st_ino=21, st_uid=1000, st_mode=stat.S_IFREG | 0o600, st_nlink=1)
        self.workspace = SimpleNamespace(st_dev=7, st_ino=11, st_uid=1000, st_mode=stat.S_IFDIR | 0o700)
        self.named = self.file
        self.os = SimpleNamespace(
            O_RDONLY=0, O_NONBLOCK=0x800, O_CLOEXEC=0x80000, O_NOFOLLOW=0x20000,
            open=Mock(return_value=32), close=Mock(), fstat=Mock(side_effect=self.fstat), stat=Mock(side_effect=self.stat),
            pread=Mock(side_effect=lambda _, extent, offset: self.content[offset:offset + extent]),
        )
        self.enterContext(patch.object(supervisor, "os", self.os))

    def fstat(self, fd):
        if fd == 10:
            return self.workspace
        self.assertIn(fd, (31, 32))
        return SimpleNamespace(**vars(self.file), st_size=len(self.content))

    def stat(self, name, *, dir_fd, follow_symlinks):
        self.assertEqual((name, dir_fd, follow_symlinks), ("http-access.log", 10, False))
        return SimpleNamespace(**vars(self.named), st_size=len(self.content))

    def reader(self):
        return supervisor._open_http_access_reader(10, SimpleNamespace(fileno=lambda: 31), LogIdentity(7, 11), 1000)

    def test_anchors_before_launch_and_preserves_a_bounded_append_prefix(self):
        with self.reader() as reader:
            self.os.open.assert_called_once_with("http-access.log", 0xA0800, dir_fd=10)
            self.assertEqual(reader.read_prefix(), b"")
            self.content = b"first line\npartial"
            self.assertEqual(reader.read_prefix(), self.content)
            self.content += b" remainder\n"
            self.assertEqual(reader.read_prefix(), self.content)
            self.content += b"x" * 24000
            self.assertEqual(reader.read_prefix(), self.content[:16 * 1024 + 1])
            self.os.close.assert_not_called()
        self.os.close.assert_called_once_with(32)

    def test_rejects_truncation_or_rewrite_after_observing_bytes(self):
        for data in (b"first", b"other line\n"):
            with self.subTest(data=data):
                self.content = b""
                with self.reader() as reader:
                    self.content = b"first line\n"
                    self.assertEqual(reader.read_prefix(), self.content)
                    self.content = data
                    with self.assertRaisesRegex(SimulatorSupervisorError, "rewritten|truncated"):
                        reader.read_prefix()

    def test_rejects_foreign_path_symlink_or_replaced_workspace(self):
        for changes in ({"st_ino": 22}, {"st_mode": stat.S_IFLNK | 0o777}):
            with self.subTest(changes=changes), self.reader() as reader:
                self.named = SimpleNamespace(**(vars(self.file) | changes))
                with self.assertRaisesRegex(SimulatorSupervisorError, "private enrolled inode"):
                    reader.read_prefix()
                self.named = self.file
        with self.reader() as reader:
            self.workspace.st_ino += 1
            with self.assertRaisesRegex(SimulatorSupervisorError, "workspace changed"):
                reader.read_prefix()

    def test_rejects_wrong_initial_inode_and_releases_open_reader(self):
        self.named = SimpleNamespace(**(vars(self.file) | {"st_ino": 22}))
        with self.assertRaisesRegex(SimulatorSupervisorError, "private enrolled inode"), self.reader():
            self.fail("a replacement output file became the HTTP source")
        self.os.close.assert_called_once_with(32)


class SimulatorCredentialTests(unittest.TestCase):
    def test_capabilities_and_no_new_privs_are_checked_for_the_launching_thread(self):
        ids = SimpleNamespace(
            getresuid=lambda: (1000, 1000, 1000), getresgid=lambda: (1001, 1001, 1001),
            getgroups=lambda: [], getpid=lambda: 81,
        )
        status = (
            b"CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n"
            b"CapAmb:\t0000000000000000\nNoNewPrivs:\t1\n"
        )
        with (
            patch.object(supervisor, "os", ids),
            patch.object(supervisor, "get_native_id", return_value=182),
            patch.object(supervisor, "_open_directory", return_value=5),
            patch.object(supervisor, "_require_procfs"),
            patch.object(supervisor, "_descend", return_value=6) as descend,
            patch.object(supervisor, "_read_entry", return_value=status) as read,
        ):
            supervisor._require_service_credentials(1000, 1001)
            self.assertEqual(descend.call_args.args[1:], (5, "81", "task", "182"))
            self.assertEqual(read.call_args.args[:2], (6, "status"))
            for invalid in (status[:-2] + b"0\n", status + b"NoNewPrivs:\t1\n",
                            status.replace(b"CapAmb:\t0000000000000000", b"CapAmb:\t0000000000000400")):
                with self.subTest(status=invalid), self.assertRaises(SimulatorSupervisorError):
                    read.return_value = invalid
                    supervisor._require_service_credentials(1000, 1001)
