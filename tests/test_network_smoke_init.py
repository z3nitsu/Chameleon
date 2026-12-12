# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import nullcontext
from hashlib import sha256
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

from chameleon import network_smoke_init as init
from chameleon.network_smoke_enrollment import (
    DNS_QDISC_SIMULATOR_NEIGHBOR_FILE, MAX_ANALYSIS_PEER_BYTES, NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256,
    NETWORK_SMOKE_FILES_FIXTURE_SHA256, NETWORK_SMOKE_FIXTURE_SHA256, NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE,
    SimulatorNeighborEnrollment, decode_analysis_peer, enroll_analysis_peer,
)
from chameleon.simulator_peer import SimulatorPeerError
from test_simulator_link import POLICY


ZERO_NIC = b"chameleon.analysis=zero-nic-v1"
PAIRED = b"chameleon.analysis=paired-v1"
PEER = enroll_analysis_peer(POLICY)
SIDE_CAR = "analysis-peer.v1.json"
PEER_DIR = "/etc/chameleon"


class AnalysisBootProfileTests(unittest.TestCase):
    def setUp(self):
        self.open = self.enterContext(patch.object(init, "_open_directory", return_value=60))
        self.mount = self.enterContext(patch.object(init, "_require_procfs"))
        self.read = self.enterContext(patch.object(init, "_read_entry"))
        self.os = SimpleNamespace(ST_RDONLY=1, fstatvfs=Mock(return_value=SimpleNamespace(f_flag=1)))
        self.enterContext(patch.object(init, "os", self.os))

    def test_accepts_exact_profiles_before_init_arguments_on_read_only_procfs(self):
        for marker in (ZERO_NIC, PAIRED):
            self.read.return_value = b"quiet " + marker + b" -- benign\n"
            with self.subTest(marker=marker):
                self.assertEqual(init._boot_profile(), marker)
        self.assertEqual([entry.args[1] for entry in self.open.call_args_list], ["/proc"] * 2)
        self.assertEqual(self.mount.call_args_list, [call(60)] * 2)
        self.assertEqual(self.os.fstatvfs.call_args_list, [call(60)] * 2)
        self.assertEqual(self.read.call_args_list, [call(60, "cmdline", 4096)] * 2)

    def test_refuses_absent_mixed_quoted_or_post_separator_profiles(self):
        for cmdline in (
            b"quiet\n", b"chameleon.analysis=probe-v2\n", b"chameleon.analysis\n", ZERO_NIC,
            ZERO_NIC + b" " + ZERO_NIC + b"\n", ZERO_NIC + b" " + PAIRED + b"\n",
            PAIRED + b" chameleon.simulator=paired-v1\n", PAIRED + b" -- chameleon.simulator=probe-v1\n",
            b'"' + PAIRED + b'"\n', b"'" + ZERO_NIC + b"'\n", b"quiet x=\\y " + ZERO_NIC + b"\n",
            b"-- " + PAIRED + b"\n", PAIRED + b" -- " + PAIRED + b"\n",
        ):
            self.read.return_value = cmdline
            with self.subTest(cmdline=cmdline), self.assertRaises(ValueError):
                init._boot_profile()

    def test_refuses_writable_proc_before_reading_the_boot_profile(self):
        self.os.fstatvfs.return_value = SimpleNamespace(f_flag=0)
        with self.assertRaisesRegex(ValueError, "read-only procfs"):
            init._boot_profile()
        self.read.assert_not_called()


class AnalysisPeerSidecarTests(unittest.TestCase):
    def setUp(self):
        self.raw = PEER.canonical_json
        self.file = SimpleNamespace(st_mode=stat.S_IFREG | 0o444, st_uid=0, st_gid=0, st_nlink=1,
                                    st_dev=2, st_ino=90, st_size=len(self.raw), st_mtime_ns=8, st_ctime_ns=9)
        self.directory = SimpleNamespace(fd=60, initial=SimpleNamespace(st_dev=2, st_mode=stat.S_IFDIR | 0o755))
        self.reader = Mock()
        self.reader.read.return_value = self.raw
        self.os = SimpleNamespace(open=Mock(return_value=61), close=Mock(), fdopen=Mock(return_value=nullcontext(self.reader)),
                                  fstat=Mock(return_value=self.file))
        self.chain = self.enterContext(patch.object(init, "_directory_chain", return_value=[self.directory]))
        self.entry = self.enterContext(patch.object(init, "_entry_stat", return_value=self.file))
        self.recheck = self.enterContext(patch.object(init, "_check_chain"))
        self.enterContext(patch.object(init, "_linux_flags", return_value=(0x10000, 0x20000)))
        self.enterContext(patch.object(init, "os", self.os))

    def test_neighbor_records_are_optional_exclusive_and_bound_to_the_installed_fixture(self):
        neighbor = SimulatorNeighborEnrollment(POLICY.simulator.mac_address, POLICY.sha256)
        self.reader.read.return_value = neighbor.canonical_json
        self.file.st_size = len(neighbor.canonical_json)
        fixture = Mock()
        supervisor = SimpleNamespace(_network_fixture=fixture)
        self.enterContext(patch.dict(sys.modules, {"chameleon.network_smoke_supervisor": supervisor}))
        present = set()

        def lookup(name, fd):
            self.assertEqual(fd, 60)
            if name not in present:
                raise FileNotFoundError
            return self.file

        self.entry.side_effect = lookup
        self.assertIsNone(init._read_simulator_neighbor())
        fixture.assert_not_called()
        for name, digest in (
            (NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE, NETWORK_SMOKE_FILES_FIXTURE_SHA256),
            (DNS_QDISC_SIMULATOR_NEIGHBOR_FILE, NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256),
        ):
            with self.subTest(name=name):
                present = {name}
                fixture.return_value = ("fixture", digest)
                self.assertEqual(init._read_simulator_neighbor(), neighbor)
                self.os.open.assert_called_once_with(name, 0x20000, dir_fd=60)
                self.os.open.reset_mock()
                profiles = {NETWORK_SMOKE_FIXTURE_SHA256, NETWORK_SMOKE_FILES_FIXTURE_SHA256, NETWORK_SMOKE_DNS_QDISC_FIXTURE_SHA256}
                for other in profiles - {digest}:
                    fixture.return_value = ("fixture", other)
                    with self.assertRaisesRegex(ValueError, "installed network fixture"):
                        init._read_simulator_neighbor()
                    self.os.open.assert_not_called()
        present = {NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE, DNS_QDISC_SIMULATOR_NEIGHBOR_FILE}
        with self.assertRaisesRegex(ValueError, "conflicting simulator neighbor"):
            init._read_simulator_neighbor()
        self.os.open.assert_not_called()

    def test_selected_neighbor_must_remain_present_and_canonical(self):
        supervisor = SimpleNamespace(_network_fixture=lambda: ("fixture", NETWORK_SMOKE_FILES_FIXTURE_SHA256))
        self.enterContext(patch.dict(sys.modules, {"chameleon.network_smoke_supervisor": supervisor}))
        self.entry.side_effect = (FileNotFoundError(), self.file, FileNotFoundError())
        with self.assertRaises(FileNotFoundError):
            init._read_simulator_neighbor()
        self.os.open.assert_not_called()
        self.entry.side_effect = (FileNotFoundError(), self.file, self.file, self.file)
        with self.assertRaisesRegex(ValueError, "simulator neighbor enrollment"):
            init._read_simulator_neighbor()
        self.os.close.assert_called_once_with(61)

    def test_sidecar_is_anchored_bounded_and_binds_only_the_enrolled_analysis_role(self):
        result = init._read_peer()
        expected = (
            f'{{"analysis_mac":"{POLICY.analysis.mac_address}","link_policy_sha256":"{POLICY.sha256}","version":1}}'
        ).encode("ascii")
        self.assertEqual(result, PEER)
        self.assertEqual(result.canonical_json, expected)
        self.assertEqual(result.sha256, sha256(expected).hexdigest())
        self.assertEqual(self.chain.call_args.args[:3], (PEER_DIR, 0, 0x10000))
        self.assertEqual(self.entry.call_args_list, [call(SIDE_CAR, 60)] * 2)
        self.os.open.assert_called_once_with(SIDE_CAR, 0x20000, dir_fd=60)
        self.os.fdopen.assert_called_once_with(61, "rb", closefd=False)
        self.reader.read.assert_called_once_with(MAX_ANALYSIS_PEER_BYTES + 1)
        self.assertEqual(self.os.fstat.call_args_list, [call(61), call(61)])
        self.recheck.assert_called_once_with([self.directory])
        self.os.close.assert_called_once_with(61)

    def test_refuses_noncanonical_or_unknown_sidecar_fields(self):
        for raw in (self.raw + b"\n", self.raw.replace(b'"version":1', b'"version":true'),
                    self.raw.replace(b'"version":1', b'"version":1,"version":1'),
                    self.raw.replace(b'"version":1', b'"version":1,"interface":"eth0"'),
                    self.raw.replace(POLICY.analysis.mac_address.encode(), b"ff:00:00:00:00:01")):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                decode_analysis_peer(raw)
        self.file.st_size += 1
        self.reader.read.return_value = self.raw + b"\n"
        with self.assertRaisesRegex(ValueError, "canonical bytes"):
            init._read_peer()
        self.os.close.assert_called_once_with(61)

    def test_refuses_writable_linked_foreign_or_overlong_sidecars_before_opening(self):
        for changes in ({"st_mode": stat.S_IFREG | 0o644}, {"st_mode": stat.S_IFLNK | 0o444},
                        {"st_nlink": 2}, {"st_uid": 1000}, {"st_dev": 9},
                        {"st_size": 0}, {"st_size": MAX_ANALYSIS_PEER_BYTES + 1}):
            self.entry.return_value = SimpleNamespace(**(vars(self.file) | changes))
            with self.subTest(changes=changes), self.assertRaisesRegex(ValueError, "immutable file profile"):
                init._read_peer()
        self.os.open.assert_not_called()
        self.reader.read.assert_not_called()

    def test_refuses_sidecar_below_a_writable_ancestor_before_lookup(self):
        writable = SimpleNamespace(initial=SimpleNamespace(st_mode=stat.S_IFDIR | 0o775))
        self.chain.return_value = [writable, self.directory]
        with self.assertRaisesRegex(ValueError, "writable ancestor"):
            init._read_peer()
        self.entry.assert_not_called()
        self.os.open.assert_not_called()

    def test_refuses_file_extent_drift_or_entry_replacement_and_closes_the_fd(self):
        self.reader.read.return_value = self.raw[:-1]
        with self.assertRaisesRegex(ValueError, "changed during inspection"):
            init._read_peer()
        self.reader.read.return_value = self.raw
        self.entry.side_effect = (self.file, SimpleNamespace(**(vars(self.file) | {"st_ino": 99})))
        with self.assertRaisesRegex(ValueError, "changed during inspection"):
            init._read_peer()
        self.assertEqual(self.os.close.call_args_list, [call(61)] * 2)
        self.recheck.assert_not_called()


class AnalysisNetworkPreparationTests(unittest.TestCase):
    def setUp(self):
        self.names = ["lo"]
        self.os = SimpleNamespace(scandir=Mock(side_effect=self._scandir), path=SimpleNamespace(lexists=Mock(return_value=False)))
        self.enterContext(patch.object(init, "os", self.os))
        self.root = self.enterContext(patch.object(init, "_open_directory", return_value=70))
        self.sysfs = self.enterContext(patch.object(init, "_require_sysfs"))
        self.descend = self.enterContext(patch.object(init, "_descend", return_value=71))
        self.peer = self.enterContext(patch.object(init, "_read_peer", return_value=PEER))
        self.neighbor = self.enterContext(patch.object(init, "_read_simulator_neighbor", return_value=None))
        self.configure = self.enterContext(patch.object(init, "configure_analysis_peer"))
        self.enterContext(patch.object(init, "monotonic", return_value=102.5))

    def _scandir(self, fd):
        self.assertEqual(fd, 71)
        return nullcontext(SimpleNamespace(name=name) for name in self.names)

    def test_zero_nic_requires_loopback_and_absent_sidecar_without_configuring_a_peer(self):
        init._prepare_network(ZERO_NIC)
        self.assertEqual(self.root.call_args.args[1], "/sys")
        self.sysfs.assert_called_once_with(70)
        self.assertEqual(self.descend.call_args.args[1:], (70, "class", "net"))
        self.assertEqual(self.os.path.lexists.call_args_list, [
            call(f"{PEER_DIR}/{SIDE_CAR}"), call(f"{PEER_DIR}/{DNS_QDISC_SIMULATOR_NEIGHBOR_FILE}"),
            call(f"{PEER_DIR}/{NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE}"),
        ])
        for sidecar in (SIDE_CAR, DNS_QDISC_SIMULATOR_NEIGHBOR_FILE, NETWORK_SMOKE_SIMULATOR_NEIGHBOR_FILE):
            self.os.path.lexists.side_effect = {f"{PEER_DIR}/{sidecar}"}.__contains__
            with self.subTest(sidecar=sidecar), self.assertRaisesRegex(ValueError, "cannot contain a paired peer"):
                init._prepare_network(ZERO_NIC)
        self.os.path.lexists.reset_mock()
        self.names = ["lo", "eth0"]
        with self.assertRaisesRegex(ValueError, "interface inventory"):
            init._prepare_network(ZERO_NIC)
        self.os.path.lexists.assert_not_called()
        self.peer.assert_not_called()
        self.neighbor.assert_not_called()
        self.configure.assert_not_called()

    def test_permanent_simulator_neighbor_is_bound_to_the_exact_analysis_link(self):
        self.names = ["eth0", "lo"]
        self.neighbor.return_value = SimulatorNeighborEnrollment(POLICY.simulator.mac_address, POLICY.sha256)
        init._prepare_network(PAIRED)
        self.configure.assert_called_once_with(PEER.analysis_mac, peer_mac=POLICY.simulator.mac_address, deadline=112.5)
        self.configure.reset_mock()
        for neighbor in (
            SimulatorNeighborEnrollment(POLICY.simulator.mac_address, "1" * 64),
            SimulatorNeighborEnrollment(PEER.analysis_mac, POLICY.sha256),
        ):
            with self.subTest(neighbor=neighbor), self.assertRaisesRegex(ValueError, "enrolled analysis link"):
                self.neighbor.return_value = neighbor
                init._prepare_network(PAIRED)
        self.configure.assert_not_called()

    def test_paired_uses_only_enrolled_mac_and_refuses_extra_interfaces_or_bad_readback(self):
        self.names = ["eth0", "lo"]
        init._prepare_network(PAIRED)
        self.peer.assert_called_once_with()
        self.configure.assert_called_once_with(POLICY.analysis.mac_address, deadline=112.5)
        self.os.path.lexists.assert_not_called()
        self.names += ["eth1"]
        with self.assertRaisesRegex(ValueError, "interface inventory"):
            init._prepare_network(PAIRED)
        self.configure.assert_called_once()

        self.names = ["lo", "eth0"]
        refusal = SimulatorPeerError("the guest link readback did not match")
        self.configure.side_effect = refusal
        with self.assertRaises(SimulatorPeerError) as caught:
            init._prepare_network(PAIRED)
        self.assertIs(caught.exception, refusal)


class AnalysisMainTests(unittest.TestCase):
    def setUp(self):
        self.effects = Mock()
        self.effects.boot.return_value = PAIRED
        self.effects.fixture.return_value = 7
        self.sys = SimpleNamespace(platform="linux", argv=["network_smoke_init.py"], executable="/usr/bin/python3.14",
                                   flags=SimpleNamespace(isolated=1, no_site=1, dont_write_bytecode=1))
        self.os = SimpleNamespace(getpid=lambda: 1, geteuid=lambda: 0, uname=lambda: SimpleNamespace(machine="x86_64"))
        for patcher in (
            patch.object(init, "sys", self.sys), patch.object(init, "os", self.os),
            patch.object(init, "_boot_profile", self.effects.boot), patch.object(init, "_verify_console", self.effects.console),
            patch.object(init, "_prepare_network", self.effects.prepare), patch.object(init, "_poweroff", self.effects.poweroff),
            patch.object(init, "_park", self.effects.park),
            patch.dict(sys.modules, {"chameleon.network_smoke_supervisor": SimpleNamespace(run_network_smoke=self.effects.fixture)}),
        ):
            self.enterContext(patcher)

    def test_checks_boot_and_output_console_then_prepares_and_runs_only_the_fixed_fixture(self):
        self.assertEqual(init.main(), 7)
        self.assertEqual(self.effects.mock_calls, [call.boot(), call.console(), call.prepare(PAIRED), call.fixture(), call.poweroff()])

    def test_preparation_or_fixture_exception_still_requests_poweroff(self):
        for step in ("prepare", "fixture"):
            self.effects.reset_mock(side_effect=True)
            failed_step = getattr(self.effects, step)
            expected = OSError(f"{step} refused")
            failed_step.side_effect = expected
            with self.subTest(step=step), self.assertRaises(OSError) as caught:
                init.main()
            self.assertIs(caught.exception, expected)
            self.assertEqual(self.effects.mock_calls[-1], call.poweroff())
            if step == "prepare":
                self.effects.fixture.assert_not_called()

    def test_bad_boot_parks_and_unauthorized_invocations_never_run_the_fixture(self):
        cases = (
            (self.sys, "platform", "win32"), (self.sys, "argv", ["init", "arg"]),
            (self.sys, "executable", "/usr/local/bin/python3.14"), (self.os, "getpid", lambda: 2),
            (self.os, "geteuid", lambda: 1000), (self.os, "uname", lambda: SimpleNamespace(machine="aarch64")),
            *((self.sys.flags, flag, 0) for flag in ("isolated", "no_site", "dont_write_bytecode")),
        )
        for owner, name, value in cases:
            with self.subTest(guard=name), patch.object(owner, name, value):
                self.assertEqual(init.main(), 2)
        self.assertEqual(self.effects.mock_calls, [])

        self.effects.boot.side_effect = ValueError("unreviewed boot profile")
        self.effects.park.side_effect = SystemExit("fake park")
        with self.assertRaisesRegex(SystemExit, "fake park"):
            init.main()
        self.assertEqual(self.effects.mock_calls, [call.boot(), call.park()])


class AnalysisConsoleAndPoweroffTests(unittest.TestCase):
    def test_verifies_the_exact_write_only_root_uart_on_standard_output(self):
        uart = SimpleNamespace(st_mode=stat.S_IFCHR | 0o620, st_uid=0, st_rdev=1088)
        native_os = SimpleNamespace(fstat=Mock(return_value=uart), major=Mock(return_value=4), minor=Mock(return_value=64),
                                    O_ACCMODE=3, O_WRONLY=1)
        fcntl = SimpleNamespace(F_GETFL=3, fcntl=Mock(return_value=1))
        with patch.object(init, "os", native_os), patch.dict(sys.modules, {"fcntl": fcntl}):
            init._verify_console()
            native_os.fstat.assert_called_once_with(1)
            native_os.major.assert_called_once_with(1088)
            native_os.minor.assert_called_once_with(1088)
            fcntl.fcntl.assert_called_once_with(1, 3)
            fcntl.fcntl.return_value = 2
            with self.assertRaisesRegex(ValueError, "output-only UART"):
                init._verify_console()
            fcntl.fcntl.return_value = 1
            native_os.minor.return_value = 65
            with self.assertRaisesRegex(ValueError, "output-only UART"):
                init._verify_console()

    def test_poweroff_uses_fixed_bounded_command_and_parks_when_the_command_fails(self):
        with (
            patch.object(init.subprocess, "run", side_effect=OSError("fake failure")) as command,
            patch.object(init, "_park", side_effect=SystemExit("fake park")) as park,
            self.assertRaisesRegex(SystemExit, "fake park"),
        ):
            init._poweroff()
        command.assert_called_once_with(
            ("/bin/busybox", "poweroff", "-f"), stdin=init.subprocess.DEVNULL, stdout=init.subprocess.DEVNULL,
            stderr=init.subprocess.DEVNULL, check=False, timeout=2.0, env={}, close_fds=True,
        )
        park.assert_called_once_with()
