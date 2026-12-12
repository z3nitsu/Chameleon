# SPDX-License-Identifier: GPL-3.0-or-later

import json
import stat
import unittest
from base64 import b64decode
from contextlib import ExitStack, nullcontext
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch, sentinel

from chameleon import simulator_init as init, simulator_qdisc_window as window
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.network_smoke_enrollment import AnalysisPeerEnrollment
from chameleon.simulation import compile_simulation
from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_peer import SimulatorPeerNeighborObservation
from chameleon.simulator_peer_enrollment import SimulatorPeerEnrollment
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.worlds import load_world


class SimulatorBootGuardTests(unittest.TestCase):
    def setUp(self):
        self.open = self.enterContext(patch.object(init, "_open_directory", return_value=61))
        self.mount = self.enterContext(patch.object(init, "_require_procfs"))
        self.read = self.enterContext(patch.object(init, "_read_entry"))
        self.interfaces = self.enterContext(patch.object(init.os, "listdir", return_value=["lo"]))

    def test_accepts_exact_pre_separator_marker_and_only_loopback(self):
        self.read.return_value = b"quiet chameleon.simulator=probe-v1 -- chameleon.simulator=other\n"
        self.assertEqual(init._boot_profile(), init._BOOT_MARKER)
        self.assertEqual(self.open.call_args.args[1:], ("/proc",))
        self.mount.assert_called_once_with(61)
        self.read.assert_called_once_with(61, "cmdline", 4096)
        self.interfaces.assert_called_once_with("/sys/class/net")

    def test_refuses_missing_wrong_duplicate_or_post_separator_marker(self):
        for parameters in (
            b"quiet\n", b"quiet chameleon.simulator=another\n", b"quiet chameleon.simulator\n",
            b"quiet untrusted-chameleon.simulator=probe-v1\n",
            b"chameleon.simulator=probe-v1 chameleon.simulator=probe-v1\n",
            b"chameleon.simulator=probe-v1 chameleon.simulator=another\n",
            b"quiet -- chameleon.simulator=probe-v1\n", b"quiet --\tchameleon.simulator=probe-v1\n",
        ):
            with self.subTest(parameters=parameters), self.assertRaisesRegex(init.SimulatorInitError, "boot marker"):
                self.read.return_value = parameters
                init._boot_profile()
        self.interfaces.assert_not_called()

    def test_refuses_missing_or_additional_interfaces(self):
        self.read.return_value = b"chameleon.simulator=probe-v1\n"
        for names in ([], ["eth0"], ["eth0", "lo"], ["lo", "lo"]):
            with self.subTest(names=names), self.assertRaisesRegex(init.SimulatorInitError, "interface inventory"):
                self.interfaces.return_value = names
                init._boot_profile()

    def test_paired_marker_requires_only_the_two_enrolled_interface_names(self):
        self.read.return_value = b"quiet chameleon.simulator=paired-v1\n"
        self.interfaces.return_value = ["lo", "eth0"]
        self.assertEqual(init._boot_profile(), init._PAIRED_BOOT_MARKER)
        for interfaces in (["lo"], ["lo", "eth0", "eth1"], ["lo", "ens3"]):
            with self.subTest(interfaces=interfaces), self.assertRaises(init.SimulatorInitError):
                self.interfaces.return_value = interfaces
                init._boot_profile()

    def test_proc_failure_never_reaches_interface_check(self):
        self.mount.side_effect = OSError("unavailable")
        with self.assertRaises(OSError):
            init._boot_profile()
        self.read.assert_not_called()
        self.interfaces.assert_not_called()


class SimulatorPairedSetupTests(unittest.TestCase):
    def setUp(self):
        world = load_world(Path(__file__).resolve().parents[1] / "examples" / "slow-internet.v1.json")
        self.boot = enroll_simulator_boot(world, SimulatorProviderPins("a" * 64, "b" * 64))
        self.peer = SimulatorPeerEnrollment("02:00:00:00:00:02", "c" * 64, self.boot.sha256)
        self.enterContext(patch.object(init, "_read_enrollment", return_value=self.boot.canonical_json))
        self.records = {init._PEER_ENROLLMENT: self.peer.canonical_json}
        self.enterContext(patch.object(init, "_read_boot_record", side_effect=self.read_boot_record))
        self.configure = self.enterContext(patch.object(init, "configure_simulator_peer"))
        self.load_module = self.enterContext(patch.object(init, "_load_netem_module"))
        self.qdisc = b'[{"kind":"netem","handle":"1:","root":true}]\n'
        self.netem = self.enterContext(patch.object(
            init, "configure_simulator_netem", return_value=SimpleNamespace(
                ifindex=2, kernel_release="7.0.0", tc_version="7.0.0", raw_qdisc=self.qdisc,
            ),
        ))

    def read_boot_record(self, name, maximum):
        if name not in self.records:
            raise FileNotFoundError(name)
        raw = self.records[name]
        self.assertLessEqual(len(raw), maximum)
        return raw

    def test_links_the_verified_qdisc_readback_to_both_enrollments(self):
        paired = init._configure_paired_boot(12.5)
        self.assertEqual((paired.boot, paired.peer, paired.netem), (self.boot, self.peer, self.netem.return_value))
        self.assertIsNone(paired.analysis_enrollment)
        self.assertIsNone(paired.neighbors)
        marker, payload = paired.link_frame.split(b" ", 1)
        self.assertEqual(marker, b"CHAMELEON_SIMULATOR_LINK_V1")
        record = json.loads(payload)
        self.assertEqual(record["peer_enrollment_sha256"], self.peer.sha256)
        self.assertEqual(record["world_sha256"], self.boot.world.sha256)
        self.assertEqual(record["link_policy_sha256"], self.peer.link_policy_sha256)
        self.assertEqual(record["qdisc_sha256"], sha256(self.qdisc).hexdigest())
        self.assertEqual(b64decode(record["qdisc_base64"]), self.qdisc)
        self.configure.assert_called_once_with(self.peer.simulator_mac, deadline=12.5)
        self.load_module.assert_called_once_with(12.5)
        self.netem.assert_called_once_with(compile_simulation(self.boot.world).netem, deadline=12.5)

    def test_refuses_a_mismatched_peer_before_configuring_the_link(self):
        self.records[init._PEER_ENROLLMENT] = SimulatorPeerEnrollment(self.peer.simulator_mac, "c" * 64, "d" * 64).canonical_json
        with self.assertRaisesRegex(init.SimulatorInitError, "differs from the main boot"):
            init._configure_paired_boot(12.5)
        self.configure.assert_not_called()
        self.load_module.assert_not_called()
        self.netem.assert_not_called()

    def test_permanent_neighbor_boot_uses_exact_analysis_mac_and_keeps_readback(self):
        analysis = AnalysisPeerEnrollment("02:00:00:00:00:01", self.peer.link_policy_sha256)
        self.records[init.DNS_QDISC_ANALYSIS_PEER_FILE] = analysis.canonical_json
        legacy = init._configure_paired_boot(12.5)
        self.configure.assert_called_once_with(self.peer.simulator_mac, deadline=12.5)
        self.assertEqual(legacy.analysis_enrollment, analysis.canonical_json)
        self.assertIsNone(legacy.neighbors)

        self.records[init.DNS_QDISC_PERMANENT_NEIGHBORS_FILE] = init.DNS_QDISC_PERMANENT_NEIGHBORS_MARKER
        namespace = NetworkNamespaceIdentity(boot_id="11111111-2222-4333-8444-555555555555", device=7, inode=31)
        neighbors = SimulatorPeerNeighborObservation(namespace, 2, "192.0.2.1", analysis.analysis_mac,
                                                     b"neighbor", b"[]\n", self.peer.simulator_mac)
        self.configure.reset_mock(return_value=True)
        self.configure.return_value = neighbors
        modern = init._configure_paired_boot(12.5)
        self.configure.assert_called_once_with(self.peer.simulator_mac, peer_mac=analysis.analysis_mac, deadline=12.5)
        self.assertEqual(modern.analysis_enrollment, analysis.canonical_json)
        self.assertIs(modern.neighbors, neighbors)

    def test_invalid_marker_or_analysis_sidecar_never_configures_network(self):
        marker = init.DNS_QDISC_PERMANENT_NEIGHBORS_MARKER
        failed_cases = (
            (b"wrong", None, init.SimulatorInitError),
            (marker, None, init.SimulatorInitError),
            (marker, AnalysisPeerEnrollment(self.peer.simulator_mac, self.peer.link_policy_sha256), window.SimulatorQdiscWindowError),
            (marker, AnalysisPeerEnrollment("02:00:00:00:00:01", "d" * 64), window.SimulatorQdiscWindowError),
        )
        for raw_marker, analysis, error in failed_cases:
            with self.subTest(marker=raw_marker, analysis=analysis), self.assertRaises(error):
                self.records[init.DNS_QDISC_PERMANENT_NEIGHBORS_FILE] = raw_marker
                if analysis is not None:
                    self.records[init.DNS_QDISC_ANALYSIS_PEER_FILE] = analysis.canonical_json
                init._configure_paired_boot(12.5)
        self.configure.assert_not_called()
        self.load_module.assert_not_called()
        self.netem.assert_not_called()

    def test_ordinary_permanent_neighbor_preserves_the_regular_worker_profile(self):
        analysis = AnalysisPeerEnrollment("02:00:00:00:00:01", self.peer.link_policy_sha256)
        self.records[init.ANALYSIS_NEIGHBOR_FILE] = analysis.canonical_json
        namespace = NetworkNamespaceIdentity(boot_id="11111111-2222-4333-8444-555555555555", device=7, inode=31)
        observed = SimulatorPeerNeighborObservation(
            namespace, 2, "192.0.2.1", analysis.analysis_mac, b"neighbor", b"[]\n", self.peer.simulator_mac,
        )
        self.configure.return_value = observed
        paired = init._configure_paired_boot(12.5)
        self.configure.assert_called_once_with(self.peer.simulator_mac, peer_mac=analysis.analysis_mac, deadline=12.5)
        self.assertIsNone(paired.analysis_enrollment)
        self.assertIs(paired.neighbors, observed)
        self.netem.assert_called_once_with(compile_simulation(self.boot.world).netem, deadline=12.5)
        for bad in (
            None, replace(observed, ifindex=3), replace(observed, peer_address="192.0.2.2"),
            replace(observed, peer_mac=self.peer.simulator_mac), replace(observed, local_mac=analysis.analysis_mac),
        ):
            with self.subTest(bad=bad), self.assertRaises(init.SimulatorInitError):
                self.configure.return_value = bad
                init._configure_paired_boot(12.5)

    def test_ordinary_neighbor_rejects_ambiguous_or_invalid_sidecars_before_link_setup(self):
        analysis = AnalysisPeerEnrollment("02:00:00:00:00:01", self.peer.link_policy_sha256)
        marker = {init.DNS_QDISC_PERMANENT_NEIGHBORS_FILE: init.DNS_QDISC_PERMANENT_NEIGHBORS_MARKER}
        queue = {init.DNS_QDISC_ANALYSIS_PEER_FILE: analysis.canonical_json}
        for raw, extra in (
            (analysis.canonical_json, queue), (analysis.canonical_json, marker), (analysis.canonical_json, queue | marker),
            (replace(analysis, analysis_mac=self.peer.simulator_mac).canonical_json, {}),
            (replace(analysis, link_policy_sha256="d" * 64).canonical_json, {}),
            (analysis.canonical_json + b"\n", {}),
        ):
            with self.subTest(raw=raw, extra=extra), self.assertRaises(init.SimulatorInitError):
                self.records = {init._PEER_ENROLLMENT: self.peer.canonical_json, init.ANALYSIS_NEIGHBOR_FILE: raw, **extra}
                init._configure_paired_boot(12.5)
        self.configure.assert_not_called()
        self.load_module.assert_not_called()
        self.netem.assert_not_called()


class SimulatorModuleHandoffTests(unittest.TestCase):
    def test_inserts_only_the_sealed_module_descriptor(self):
        raw = b"reviewed module fixture"
        stream = Mock()
        stream.write.return_value = len(raw)
        fake = SimpleNamespace(
            uname=lambda: SimpleNamespace(release="7.0.0-lab"), MFD_CLOEXEC=1, MFD_ALLOW_SEALING=2,
            SEEK_SET=0, memfd_create=Mock(return_value=7), fdopen=Mock(return_value=nullcontext(stream)),
            close=Mock(), lseek=Mock(), path=SimpleNamespace(isdir=Mock(return_value=True)),
        )
        fcntl = SimpleNamespace(
            fcntl=Mock(), F_ADD_SEALS=100, F_SEAL_WRITE=1, F_SEAL_SHRINK=2, F_SEAL_GROW=4, F_SEAL_SEAL=8,
        )
        with (
            patch.object(init, "os", fake), patch.dict(init.sys.modules, {"fcntl": fcntl}),
            patch.object(init, "_read_boot_record", return_value=raw),
            patch.object(init, "validate_netem_module", return_value="7.0.0-lab"),
            patch.object(init, "monotonic", return_value=5),
            patch.object(init.subprocess, "run") as run,
        ):
            stream.write.return_value -= 1
            with self.assertRaisesRegex(init.SimulatorInitError, "complete netem module"):
                init._load_netem_module(10)
            run.assert_not_called()
            fake.close.assert_called_once_with(7)
            fake.close.reset_mock()
            stream.write.reset_mock()
            stream.write.return_value = len(raw)
            init._load_netem_module(10)
        stream.write.assert_called_once_with(raw)
        fcntl.fcntl.assert_called_once_with(7, 100, 15)
        self.assertEqual(run.call_args.args[0], ("/bin/busybox", "insmod", "/proc/self/fd/7"))
        self.assertEqual(run.call_args.kwargs["pass_fds"], (7,))
        self.assertTrue(run.call_args.kwargs["check"])
        fake.close.assert_called_once_with(7)

    def test_absent_or_incompatible_module_never_calls_insmod(self):
        fake = SimpleNamespace(uname=lambda: SimpleNamespace(release="7.0.0-lab"), memfd_create=Mock())
        with (
            patch.object(init, "os", fake), patch.dict(init.sys.modules, {"fcntl": SimpleNamespace()}),
            patch.object(init, "_read_boot_record", side_effect=FileNotFoundError) as read,
            patch.object(init, "validate_netem_module", return_value="7.0.0-other") as verify,
            patch.object(init.subprocess, "run") as run,
        ):
            init._load_netem_module(10)
            verify.assert_not_called()
            read.side_effect = None
            read.return_value = b"reviewed module fixture"
            with self.assertRaisesRegex(init.SimulatorInitError, "different guest kernel"):
                init._load_netem_module(10)
            fake.memfd_create.assert_not_called()
            run.assert_not_called()


class SimulatorInitConsoleTests(unittest.TestCase):
    def setUp(self):
        self.termios = SimpleNamespace(
            IXON=0x400, IXOFF=0x1000, IXANY=0x800, OPOST=0x1, CRTSCTS=0x80000000,
            CSIZE=0x30, PARENB=0x100, CSTOPB=0x40, CLOCAL=0x800, CS8=0x30, B115200=4098,
            TCSANOW=0, tcgetattr=Mock(), tcsetattr=Mock(),
        )
        attrs = [0x8 | 0x1C00, 0x4 | 0x1, 0x80 | 0x80000160, 0x10, 13, 13, [b"\0"]]
        self.termios.tcgetattr.return_value = attrs
        self.enterContext(patch.dict(init.sys.modules, {"termios": self.termios}))

        self.flags = {"O_CLOEXEC": 0o2000000, "O_NONBLOCK": 0o4000, "O_NOCTTY": 0o400, "O_NOFOLLOW": 0o400000}
        for flag, value in self.flags.items():
            self.enterContext(patch.object(init.os, flag, value, create=True))
        self.enterContext(patch.object(init.os, "major", lambda number: number >> 8, create=True))
        self.enterContext(patch.object(init.os, "minor", lambda number: number & 0xFF, create=True))
        self.open = self.enterContext(patch.object(init.os, "open", return_value=57))
        self.close = self.enterContext(patch.object(init.os, "close"))
        self.info = {"st_dev": 7, "st_ino": 17, "st_mode": stat.S_IFCHR | 0o660, "st_uid": 0, "st_gid": 20,
                     "st_rdev": (4 << 8) | 64}
        self.fstat = self.enterContext(patch.object(init.os, "fstat", return_value=SimpleNamespace(**self.info)))
        self.lstat = self.enterContext(patch.object(init.os, "stat", return_value=SimpleNamespace(**self.info)))

    def test_opens_the_enrolled_output_only_uart_and_sets_8n1_without_translation(self):
        with ExitStack() as owners:
            self.assertEqual(init._open_console(owners), 57)
            self.close.assert_not_called()
        self.open.assert_called_once_with("/dev/ttyS0", init.os.O_WRONLY | sum(self.flags.values()))
        self.fstat.assert_called_once_with(57)
        self.lstat.assert_called_once_with("/dev/ttyS0", follow_symlinks=False)
        self.termios.tcgetattr.assert_called_once_with(57)
        self.termios.tcsetattr.assert_called_once_with(57, self.termios.TCSANOW, [
            0x8, 0x4, 0x80 | self.termios.CS8 | self.termios.CLOCAL, 0x10,
            self.termios.B115200, self.termios.B115200, [b"\0"],
        ])
        self.close.assert_called_once_with(57)

    def test_closes_rejected_console_without_touching_terminal_attributes(self):
        for overrides in (
            {"st_mode": stat.S_IFREG | 0o600}, {"st_uid": 1000}, {"st_mode": stat.S_IFCHR | 0o666},
            {"st_mode": stat.S_IFCHR | 0o604}, {"st_mode": stat.S_IFCHR | 0o640, "st_gid": init.SIMULATOR_GID},
            {"st_rdev": (5 << 8) | 1}, {"st_rdev": (4 << 8) | 65}, {"st_ino": 18},
        ):
            self.close.reset_mock()
            self.fstat.return_value = SimpleNamespace(**(self.info | overrides))
            with self.subTest(overrides=overrides), ExitStack() as owners:
                with self.assertRaisesRegex(init.SimulatorInitError, "UART"):
                    init._open_console(owners)
            self.close.assert_called_once_with(57)
        self.termios.tcgetattr.assert_not_called()
        self.termios.tcsetattr.assert_not_called()

    def test_terminal_setup_failure_closes_the_console(self):
        self.termios.tcsetattr.side_effect = OSError("unavailable")
        with self.assertRaises(OSError), ExitStack() as owners:
            init._open_console(owners)
        self.close.assert_called_once_with(57)


class SimulatorInitWorkerTests(unittest.TestCase):
    def test_worker_uses_only_the_actual_handoff_fds_and_credentials(self):
        for namespace, console in ((3, 4), (4, 5)):
            calls = Mock()
            calls.launch.return_value = sentinel.worker
            with (
                self.subTest(namespace=namespace, console=console),
                patch.object(init, "_require_no_new_privileges", calls.no_new_privileges),
                patch.object(init.subprocess, "Popen", calls.launch),
            ):
                self.assertIs(init._start_worker(namespace, console), sentinel.worker)
                self.assertEqual([call[0] for call in calls.mock_calls], ["no_new_privileges", "launch"])
                calls.launch.assert_called_once_with(
                    ("/usr/bin/python3.14", "-I", "-S", "-B", "-m", "chameleon.simulator_entry", str(namespace), str(console)),
                    cwd="/", env={}, stdin=init.subprocess.DEVNULL, stdout=init.subprocess.DEVNULL,
                    stderr=init.subprocess.DEVNULL, close_fds=True, pass_fds=(namespace, console), user=init.SIMULATOR_UID,
                    group=init.SIMULATOR_GID, extra_groups=(), umask=0o077, start_new_session=True,
                )

    def test_rejects_wrong_descriptors_before_privilege_or_process_calls(self):
        with (
            patch.object(init, "_require_no_new_privileges") as no_new_privileges,
            patch.object(init.subprocess, "Popen") as launch,
        ):
            for descriptors in ((3, 3), (2, 4), (-1, 4), (4, True), ("4", 5), (4, 2**31)):
                with self.subTest(descriptors=descriptors), self.assertRaisesRegex(init.SimulatorInitError, "handoff"):
                    init._start_worker(*descriptors)
        no_new_privileges.assert_not_called()
        launch.assert_not_called()

    def test_no_new_privileges_failure_prevents_worker_launch(self):
        prctl = Mock(return_value=-1)
        with (
            patch.object(init.ctypes, "CDLL", return_value=SimpleNamespace(prctl=prctl)) as libc,
            patch.object(init.subprocess, "Popen") as launch,
        ):
            with self.assertRaisesRegex(init.SimulatorInitError, "no new privileges"):
                init._start_worker(3, 4)
        libc.assert_called_once_with(None, use_errno=True)
        prctl.assert_called_once_with(38, 1, 0, 0, 0)
        launch.assert_not_called()


class SimulatorWorkerWaitTests(unittest.TestCase):
    def _timeout(self):
        return init.subprocess.TimeoutExpired("simulator worker", 1.0)

    def test_returns_worker_status_within_the_poll_bound(self):
        worker = Mock()
        worker.wait.side_effect = [self._timeout(), 7]
        with patch.object(init, "monotonic", side_effect=[10.0, 10.0, 10.25]):
            self.assertEqual(init._wait_for_worker(worker, lambda: False), 7)
        self.assertEqual(worker.mock_calls, [call.wait(timeout=0.25), call.wait(timeout=0.25)])

    def test_requests_termination_on_cancellation_or_deadline(self):
        for stopped in (False, True):
            worker = Mock()
            worker.wait.return_value = -init.signal.SIGTERM
            with (
                self.subTest(stopped=stopped),
                patch.object(init, "_WORKER_SECONDS", 1.0),
                patch.object(init, "monotonic", side_effect=[10.0, 11.0]),
            ):
                self.assertEqual(init._wait_for_worker(worker, lambda: stopped), -init.signal.SIGTERM)
            self.assertEqual(worker.mock_calls, [call.terminate(), call.wait(timeout=3.0)])

    def test_bounds_forced_stop_and_reports_unreaped_worker(self):
        for final in (-9, self._timeout()):
            worker = Mock()
            worker.wait.side_effect = [self._timeout(), final]
            with self.subTest(final=final), patch.object(init, "monotonic", return_value=10.0):
                if isinstance(final, Exception):
                    with self.assertRaises(init.subprocess.TimeoutExpired):
                        init._wait_for_worker(worker, lambda: True)
                else:
                    self.assertEqual(init._wait_for_worker(worker, lambda: True), final)
            self.assertEqual(worker.mock_calls, [
                call.terminate(), call.wait(timeout=3.0), call.kill(), call.wait(timeout=3.0),
            ])


class SimulatorInitMainTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(init.sys, "platform", "linux"))
        self.enterContext(patch.object(init.sys, "executable", "/usr/bin/python3.14"))
        self.enterContext(patch.object(init.sys, "argv", ["simulator_init.py"]))
        self.enterContext(patch.object(init.os, "getpid", return_value=1))
        self.enterContext(patch.object(init.os, "geteuid", return_value=0, create=True))
        self.enterContext(patch.object(init.os, "uname", return_value=SimpleNamespace(machine="x86_64"), create=True))
        self.enterContext(patch.object(init.os, "O_CLOEXEC", 0o2000000, create=True))
        self.events = Mock()
        self.worker = Mock()
        self.worker.poll.return_value = 7
        self.events.open.return_value = 3
        self.events.launch.return_value = self.worker
        self.events.wait.return_value = 7
        self.enterContext(patch.object(init.os, "open", self.events.open))
        self.enterContext(patch.object(init.os, "close", self.events.close))
        self.enterContext(patch.object(init.os, "write", self.events.write))
        self.enterContext(patch.object(init.signal, "signal", self.events.signal))
        self.enterContext(patch.object(init, "_boot_profile", self.events.guard))
        self.enterContext(patch.object(init, "_open_console", side_effect=self._console))
        self.enterContext(patch.object(init, "_start_worker", self.events.launch))
        self.enterContext(patch.object(init, "_wait_for_worker", self.events.wait))
        self.enterContext(patch.object(init, "_poweroff", self.events.poweroff))

    def _console(self, owners):
        owners.callback(self.events.close, 4)
        return 4

    def test_refuses_unsupported_invocation_before_boot_or_guest_side_effects(self):
        cases = (
            (init.sys, "platform", "win32"), (init.sys, "executable", "/usr/local/bin/python3.14"),
            (init.sys, "argv", ["simulator_init.py", "extra"]), (init.os, "getpid", lambda: 2),
            (init.os, "geteuid", lambda: 10000), (init.os, "uname", lambda: SimpleNamespace(machine="aarch64")),
        )
        for owner, name, value in cases:
            with self.subTest(name=name), patch.object(owner, name, value):
                self.assertEqual(init.main(), 2)
        self.assertEqual(self.events.mock_calls, [])

    def test_binds_stdio_handoff_and_stop_callback_then_powers_off(self):
        def wait(worker, stop_requested):
            self.assertIs(worker, self.worker)
            self.assertFalse(stop_requested())
            callback = self.events.signal.call_args_list[-1].args[1]
            callback(init.signal.SIGTERM, None)
            self.assertTrue(stop_requested())
            return 7

        self.events.wait.side_effect = wait
        self.events.poweroff.side_effect = SystemExit("test poweroff")
        with self.assertRaisesRegex(SystemExit, "test poweroff"):
            init.main()
        self.events.guard.assert_called_once_with()
        self.events.open.assert_called_once_with("/proc/self/ns/net", init.os.O_RDONLY | init.os.O_CLOEXEC)
        self.events.launch.assert_called_once_with(3, 4)
        self.assertEqual([item.args[0] for item in self.events.signal.call_args_list], [init.signal.SIGINT, init.signal.SIGTERM])
        self.assertEqual(self.events.mock_calls[-4:], [
            call.write(4, b"\nCHAMELEON_SIMULATOR_INIT_V1 WORKER_EXIT 7\n"),
            call.close(4), call.close(3), call.poweroff(),
        ])

    def test_paired_main_hands_original_neighbor_and_boot_bytes_to_qdisc_window(self):
        self.events.guard.return_value = init._PAIRED_BOOT_MARKER
        paired = init._PairedBoot(sentinel.boot, sentinel.peer, sentinel.netem, b"link", b"analysis peer", sentinel.neighbors)

        def run(**options):
            self.assertIs(options["boot"], paired.boot)
            self.assertIs(options["peer"], paired.peer)
            self.assertIs(options["neighbors"], paired.neighbors)
            self.assertIs(options["analysis_enrollment"], paired.analysis_enrollment)
            self.assertIs(options["start_worker"](), self.worker)

        with patch.object(init, "_configure_paired_boot", return_value=paired), patch.object(window, "run_simulator_qdisc_window", side_effect=run):
            self.assertEqual(init.main(), 0)
        self.events.launch.assert_called_once_with(3, 4)
        self.events.wait.assert_not_called()
        self.events.poweroff.assert_called_once_with()

    def test_permanent_neighbor_marker_is_forbidden_in_probe_profile(self):
        self.events.guard.return_value = init._BOOT_MARKER
        with (
            patch.object(init, "_read_boot_record", return_value=init.DNS_QDISC_PERMANENT_NEIGHBORS_MARKER),
            self.assertRaisesRegex(init.SimulatorInitError, "require paired boot"),
        ):
            init.main()
        self.events.open.assert_not_called()
        self.events.launch.assert_not_called()
        self.events.poweroff.assert_called_once_with()

    def test_probe_rejects_analysis_sidecars_even_without_queue_marker(self):
        self.events.guard.return_value = init._BOOT_MARKER
        for sidecar in (init.ANALYSIS_NEIGHBOR_FILE, init.DNS_QDISC_ANALYSIS_PEER_FILE):
            def read(name, maximum):
                if name == sidecar:
                    return b"unexpected"
                raise FileNotFoundError(name)

            with self.subTest(sidecar=sidecar), patch.object(init, "_read_boot_record", side_effect=read):
                with self.assertRaisesRegex(init.SimulatorInitError, "require paired boot"):
                    init.main()
        self.events.open.assert_not_called()
        self.events.launch.assert_not_called()

    def test_ordinary_permanent_neighbor_starts_services_without_waiting_for_a_terminal_query(self):
        self.events.guard.return_value = init._PAIRED_BOOT_MARKER
        paired = init._PairedBoot(sentinel.boot, sentinel.peer, sentinel.netem, b"link", None, sentinel.neighbors)
        with (
            patch.object(init, "_configure_paired_boot", return_value=paired),
            patch.object(init, "_console_writer", return_value=sentinel.writer),
            patch.object(init, "_write_console_frame") as emit,
            patch.object(window, "run_simulator_qdisc_window") as queue,
        ):
            init.main()
        queue.assert_not_called()
        self.assertEqual(emit.call_args.args[:3], (4, sentinel.writer, b"link"))
        self.events.launch.assert_called_once_with(3, 4)
        self.events.wait.assert_called_once()
        self.events.poweroff.assert_called_once_with()

    def test_queue_failure_reports_only_reviewed_locations_and_preserves_shutdown(self):
        self.events.guard.return_value = init._PAIRED_BOOT_MARKER
        paired = init._PairedBoot(sentinel.boot, sentinel.peer, sentinel.netem, b"link", b"peer", sentinel.neighbors)
        error = RuntimeError("private path and untrusted\nconsole bytes")

        def fail(**options):
            try:
                window._stop_worker(Mock(poll=Mock(return_value=1)), require_clean_exit=True)
            except window.SimulatorQdiscWindowError as cause:
                raise error from cause

        with (
            patch.object(init, "_configure_paired_boot", return_value=paired),
            patch.object(window, "run_simulator_qdisc_window", side_effect=fail),
            self.assertRaises(RuntimeError) as caught,
        ):
            init.main()
        self.assertIs(caught.exception, error)
        self.events.write.assert_called_once()
        descriptor, frame = self.events.write.call_args.args
        self.assertEqual(descriptor, 4)
        self.assertRegex(frame, rb"\A\nCHAMELEON_SIMULATOR_INIT_V1 QDISC_FAILURE unknown simulator_qdisc_window:[1-9][0-9]{0,5}\n\Z")
        self.assertEqual(self.events.mock_calls[-3:], [call.close(4), call.close(3), call.poweroff()])

    def test_queue_diagnostic_bounds_a_cyclic_cause_and_tolerates_a_full_uart(self):
        error = OSError("private details")
        error.__cause__ = error
        self.events.write.side_effect = BlockingIOError()
        init._report_queue_failure(4, error)
        self.events.write.assert_called_once_with(4, b"\nCHAMELEON_SIMULATOR_INIT_V1 QDISC_FAILURE unknown unknown unknown\n")

    def test_launch_failure_still_closes_handoff_and_requests_poweroff(self):
        self.events.launch.side_effect = OSError("launch failed")
        with self.assertRaises(OSError):
            init.main()
        self.assertEqual(self.events.mock_calls[-3:], [call.close(4), call.close(3), call.poweroff()])
        self.events.wait.assert_not_called()
        self.events.write.assert_not_called()

    def test_failed_boot_guard_parks_without_launch_or_poweroff(self):
        self.events.guard.side_effect = init.SimulatorInitError("probe guard failed")
        self.events.park.side_effect = SystemExit("test park")
        with patch.object(init, "_park", self.events.park), self.assertRaisesRegex(SystemExit, "test park"):
            init.main()
        self.assertEqual(self.events.mock_calls, [call.guard(), call.park()])

    def test_wait_failure_writes_only_a_verified_exit_status(self):
        self.events.wait.side_effect = init.subprocess.TimeoutExpired("simulator worker", 3.0)
        for observed in (None, -9):
            self.events.write.reset_mock()
            self.worker.poll.return_value = observed
            with self.subTest(observed=observed), self.assertRaises(init.subprocess.TimeoutExpired):
                init.main()
            if observed is None:
                self.events.write.assert_not_called()
            else:
                self.events.write.assert_called_once_with(4, b"\nCHAMELEON_SIMULATOR_INIT_V1 WORKER_EXIT -9\n")


class SimulatorInitPoweroffTests(unittest.TestCase):
    def test_parks_after_the_bounded_poweroff_attempt(self):
        with (
            patch.object(init.subprocess, "run", side_effect=OSError("unavailable")) as command,
            patch.object(init.signal, "pause", side_effect=InterruptedError("test park"), create=True) as park,
            self.assertRaisesRegex(InterruptedError, "test park"),
        ):
            init._poweroff()
        command.assert_called_once_with(
            ("/bin/busybox", "poweroff", "-f"), stdin=init.subprocess.DEVNULL, stdout=init.subprocess.DEVNULL,
            stderr=init.subprocess.DEVNULL, check=False, timeout=2.0, close_fds=True, env={},
        )
        park.assert_called_once_with()
