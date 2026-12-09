# SPDX-License-Identifier: GPL-3.0-or-later

import json
import unittest
from contextlib import nullcontext
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from chameleon import simulator_peer as peer


MAC = "02:00:00:00:00:02"
ANALYSIS_MAC = "02:00:00:00:00:01"
ADDRESS = ("-j", "address", "show")
ROUTES4 = ("-j", "-4", "route", "show", "table", "all")
ROUTES6 = ("-j", "-6", "route", "show", "table", "all")
LO_UP = ("link", "set", "dev", "lo", "up")
ETH_UP = ("link", "set", "dev", "eth0", "up")
PEER_ADDRESS = ("-4", "address", "add", "192.0.2.2/30", "dev", "eth0")
ANALYSIS_ADDRESS = ("-4", "address", "add", "192.0.2.1/30", "dev", "eth0")


def address(name: str, value: str, prefix: int, scope: str) -> dict:
    return dict(family="inet", local=value, prefixlen=prefix, scope=scope, label=name,
                valid_life_time=4294967295, preferred_life_time=4294967295)


def interfaces(*, loopback_up: bool = False, linked: bool = False, mac: str = MAC,
               local_ip: str = "192.0.2.2") -> list[dict]:
    lo_flags = ["LOOPBACK", "UP", "LOWER_UP"] if loopback_up or linked else ["LOOPBACK"]
    lo_addresses = [address("lo", "127.0.0.1", 8, "host")] if loopback_up or linked else []
    eth_flags = ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"] if linked else ["BROADCAST", "MULTICAST"]
    eth_addresses = [address("eth0", local_ip, 30, "global")] if linked else []
    return [
        dict(ifname="lo", ifindex=1, flags=lo_flags, addr_info=lo_addresses, address="00:00:00:00:00:00",
             link_type="loopback", mtu=65536, operstate="UNKNOWN"),
        dict(ifname="eth0", ifindex=2, flags=eth_flags, addr_info=eth_addresses, address=mac,
             link_type="ether", mtu=1500, operstate="UP" if linked else "DOWN"),
    ]


def routes(*, loopback_up: bool = False, linked: bool = False, local_ip: str = "192.0.2.2") -> list[dict]:
    loopback = dict(dev="lo", table="local", protocol="kernel", prefsrc="127.0.0.1", flags=[])
    ethernet = dict(dev="eth0", protocol="kernel", prefsrc=local_ip, flags=[])
    rows = []
    if loopback_up or linked:
        rows.extend((
            loopback | dict(dst="127.0.0.0/8", type="local", scope="host"),
            loopback | dict(dst="127.0.0.1", type="local", scope="host"),
            loopback | dict(dst="127.255.255.255", type="broadcast", scope="link"),
        ))
    if linked:
        rows.extend((
            ethernet | dict(dst="192.0.2.0/30", scope="link"),
            ethernet | dict(dst=local_ip, type="local", table="local", scope="host"),
            ethernet | dict(dst="192.0.2.3", type="broadcast", table="local", scope="link"),
        ))
    return rows


def reply(value: object) -> bytes:
    return json.dumps(value).encode("ascii")


class SimulatorPeerSetupTests(unittest.TestCase):
    def setUp(self) -> None:
        self.deadline = monotonic() + 1
        self.system = SimpleNamespace(platform="linux")
        self.process = SimpleNamespace(getpid=Mock(return_value=1), geteuid=Mock(return_value=0))
        self.pinned = SimpleNamespace(_proc_fd=6, recheck=Mock())
        self.enterContext(patch.object(peer, "sys", self.system))
        self.enterContext(patch.object(peer, "os", self.process))
        self.pin = self.enterContext(patch.object(peer, "pin_network_namespace", return_value=nullcontext(self.pinned)))
        self.sysfs_open = self.enterContext(patch.object(peer, "_open_directory", return_value=9))
        self.sysfs_check = self.enterContext(patch.object(peer, "_require_sysfs"))
        self.marker = self.enterContext(patch.object(peer, "_require_marker"))
        self.controls = self.enterContext(patch.object(peer, "_require_controls"))
        self.driver = self.enterContext(patch.object(peer, "_require_driver"))
        self.ip = self.enterContext(patch.object(peer, "_run_ip"))

    def script(self, *, before=None, after=None, ipv4_before=None, ipv4_after=None, ipv6_before=None):
        self.ip.side_effect = (
            reply(interfaces() if before is None else before), reply([] if ipv6_before is None else ipv6_before),
            reply([] if ipv4_before is None else ipv4_before), b"", b"", b"",
            reply(interfaces(linked=True) if after is None else after), reply([]),
            reply(routes(linked=True) if ipv4_after is None else ipv4_after),
        )

    def verify(self, mac: str = MAC) -> None:
        peer.configure_simulator_peer(mac, deadline=self.deadline)

    def test_runs_only_fixed_queries_then_up_and_address_for_the_verified_links(self) -> None:
        self.script()
        self.verify()
        self.assertEqual(self.ip.call_args_list, [call(command, self.deadline) for command in (
            ADDRESS, ROUTES6, ROUTES4, LO_UP, ETH_UP, PEER_ADDRESS, ADDRESS, ROUTES6, ROUTES4,
        )])
        self.assertEqual(self.driver.call_args_list, [call(9, {"lo": 1, "eth0": 2})] * 2)
        self.assertEqual(self.controls.call_args_list, [call(6, peer._SIMULATOR)] * 2)
        self.marker.assert_called_once_with(6, peer._SIMULATOR)
        self.sysfs_check.assert_called_once_with(9)

    def test_analysis_sets_only_its_fixed_address_and_rechecks_the_enrolled_link(self) -> None:
        self.script(
            before=interfaces(mac=ANALYSIS_MAC),
            after=interfaces(linked=True, mac=ANALYSIS_MAC, local_ip="192.0.2.1"),
            ipv4_after=routes(linked=True, local_ip="192.0.2.1"),
        )
        peer.configure_analysis_peer(ANALYSIS_MAC, deadline=self.deadline)
        self.assertEqual(self.ip.call_args_list, [call(command, self.deadline) for command in (
            ADDRESS, ROUTES6, ROUTES4, LO_UP, ETH_UP, ANALYSIS_ADDRESS, ADDRESS, ROUTES6, ROUTES4,
        )])
        self.assertEqual(self.controls.call_args_list, [call(6, peer._ANALYSIS)] * 2)
        self.marker.assert_called_once_with(6, peer._ANALYSIS)
        self.assertEqual(self.driver.call_args_list, [call(9, {"lo": 1, "eth0": 2})] * 2)

    def test_analysis_refuses_the_simulator_address_or_simulator_routes(self) -> None:
        for local_ip, route_ip, error in (
            ("192.0.2.2", "192.0.2.1", "fixed profile"), ("192.0.2.1", "192.0.2.2", "unexpected IPv4 route"),
        ):
            self.script(before=interfaces(mac=ANALYSIS_MAC), after=interfaces(linked=True, mac=ANALYSIS_MAC, local_ip=local_ip),
                        ipv4_after=routes(linked=True, local_ip=route_ip))
            with self.subTest(local_ip=local_ip, route_ip=route_ip), self.assertRaisesRegex(peer.SimulatorPeerError, error):
                peer.configure_analysis_peer(ANALYSIS_MAC, deadline=self.deadline)

    def test_accepts_only_the_standard_existing_loopback_and_connected_routes(self) -> None:
        after = routes(linked=True)
        after[-3] |= {"type": "unicast", "table": "main", "flags": ["linkdown"]}
        self.script(before=interfaces(loopback_up=True), ipv4_before=routes(loopback_up=True), ipv4_after=after)
        self.verify()

    def test_refuses_wrong_pid_uid_platform_mac_or_deadline_before_observation(self) -> None:
        for platform, pid, uid, mac in (
            ("win32", 1, 0, MAC), ("linux", 2, 0, MAC), ("linux", 1, 10000, MAC),
            ("linux", 1, 0, "52:00:00:00:00:0A"), ("linux", 1, 0, "00:00:00:00:00:02"),
            ("linux", 1, 0, "03:00:00:00:00:02"),
        ):
            with self.subTest(platform=platform, pid=pid, uid=uid, mac=mac), self.assertRaises(peer.SimulatorPeerError):
                self.system.platform = platform
                self.process.getpid.return_value = pid
                self.process.geteuid.return_value = uid
                self.verify(mac)
        for deadline, error in (
            (float("inf"), peer.SimulatorPeerError), (True, peer.SimulatorPeerError), (0, TimeoutError),
        ):
            with self.subTest(deadline=deadline), self.assertRaises(error):
                peer.configure_simulator_peer(MAC, deadline=deadline)
        self.pin.assert_not_called()
        self.ip.assert_not_called()

    def test_rejects_alternate_interfaces_wrong_mac_kind_or_extra_addresses_before_mutation(self) -> None:
        for updates in (
            {"ifname": "eth1"}, {"ifindex": 1}, {"master": "bridge0"}, {"link_netnsid": 0},
            {"linkinfo": {"info_kind": "veth"}}, {"address": "02:00:00:00:00:03"}, {"link_type": "none"},
            {"addr_info": [address("eth0", "192.0.2.2", 30, "global")]},
            {"addr_info": [{"family": "inet6", "local": "fe80::1"}]},
        ):
            before = interfaces()
            before[-1].update(updates)
            self.ip.reset_mock()
            self.script(before=before)
            with self.subTest(updates=updates), self.assertRaises(peer.SimulatorPeerError):
                self.verify()
            self.ip.assert_called_once_with(ADDRESS, self.deadline)
        self.ip.reset_mock()
        self.script(before=[*interfaces(), {"ifname": "eth1", "ifindex": 3}])
        with self.assertRaises(peer.SimulatorPeerError):
            self.verify()
        self.ip.assert_called_once_with(ADDRESS, self.deadline)

    def test_rejects_preexisting_ipv4_and_ipv6_routes_and_failed_driver_check(self) -> None:
        self.script(ipv4_before=[{"dst": "default", "gateway": "192.0.2.1", "dev": "eth0"}])
        with self.assertRaisesRegex(peer.SimulatorPeerError, "unexpected IPv4 route"):
            self.verify()
        self.assertEqual(self.ip.call_args_list, [call(cmd, self.deadline) for cmd in (ADDRESS, ROUTES6, ROUTES4)])
        self.ip.reset_mock()
        self.script(ipv6_before=[{"dst": "default", "dev": "eth0"}])
        with self.assertRaisesRegex(peer.SimulatorPeerError, "unexpected IPv6 route"):
            self.verify()
        self.assertEqual(self.ip.call_args_list, [call(cmd, self.deadline) for cmd in (ADDRESS, ROUTES6)])
        self.ip.reset_mock()
        self.script()
        self.driver.side_effect = peer.SimulatorPeerError("wrong native driver")
        with self.assertRaisesRegex(peer.SimulatorPeerError, "wrong native driver"):
            self.verify()
        self.assertEqual(self.ip.call_args_list, [call(cmd, self.deadline) for cmd in (ADDRESS, ROUTES6, ROUTES4)])

    def test_rejects_post_setup_identity_drift_route_changes_and_wrong_lifetime(self) -> None:
        after = interfaces(linked=True)
        after[1]["ifindex"] = 4
        self.script(after=after)
        with self.assertRaisesRegex(peer.SimulatorPeerError, "changed identity"):
            self.verify()
        after = interfaces(linked=True)
        after[1]["addr_info"][0]["valid_life_time"] = 4294967295.0
        self.script(after=after)
        with self.assertRaisesRegex(peer.SimulatorPeerError, "fixed profile"):
            self.verify()
        for result in (
            routes(linked=True)[:-1],
            routes(linked=True) + [{"dst": "default", "dev": "eth0", "gateway": "192.0.2.1"}],
            routes(linked=True) + routes(linked=True)[-1:],
        ):
            with self.subTest(result=result), self.assertRaisesRegex(peer.SimulatorPeerError, "IPv4 route"):
                self.script(ipv4_after=result)
                self.verify()

    def test_malformed_response_or_unexpected_mutation_output_stops_before_next_mutation(self) -> None:
        for raw in (b"", b"{}", b'[0]', b'[{"flags":[],"flags":[]}]', b'[{"x":NaN}]', b" " * (32 * 1024 + 1)):
            self.ip.reset_mock()
            self.ip.side_effect = [raw]
            with self.subTest(raw=raw[:40]), self.assertRaises(peer.SimulatorPeerError):
                self.verify()
            self.ip.assert_called_once_with(ADDRESS, self.deadline)
        self.ip.reset_mock()
        self.ip.side_effect = [reply(interfaces()), b"[]", b"[]", b"unreviewed output"]
        with self.assertRaisesRegex(peer.SimulatorPeerError, "unexpected output"):
            self.verify()
        self.assertEqual(self.ip.call_args_list[-1], call(LO_UP, self.deadline))

    def test_rejects_a_failed_boot_marker_before_invoking_ip(self) -> None:
        self.marker.side_effect = peer.SimulatorPeerError("wrong boot marker")
        with self.assertRaisesRegex(peer.SimulatorPeerError, "wrong boot marker"):
            self.verify()
        self.ip.assert_not_called()
        self.sysfs_open.assert_not_called()


class SimulatorPeerNativeShapeTests(unittest.TestCase):
    def test_boot_marker_must_be_unique_unquoted_and_before_init_arguments(self) -> None:
        marker = b"chameleon.simulator=paired-v1"
        for value in (
            b"quiet\n", b"chameleon.simulator=probe-v1\n", b" -- " + marker + b"\n", marker + b" " + marker + b"\n",
            b'another-option="before ' + marker + b' after"\n', marker,
        ):
            with (
                self.subTest(value=value),
                patch.object(peer, "_read_entry", return_value=value),
                self.assertRaises(peer.SimulatorPeerError),
            ):
                peer._require_marker(6, peer._SIMULATOR)
        with patch.object(peer, "_read_entry", return_value=b"quiet " + marker + b" -- --init-opt\n") as read:
            peer._require_marker(6, peer._SIMULATOR)
        read.assert_called_once_with(6, "cmdline", 4096)

    def test_analysis_requires_the_exact_marker_and_rejects_mixed_roles(self) -> None:
        analysis = b"chameleon.analysis=paired-v1"
        simulator = b"chameleon.simulator=paired-v1"
        with patch.object(peer, "_read_entry", return_value=b"quiet " + analysis + b"\n"):
            peer._require_marker(6, peer._ANALYSIS)
        for profile, value in (
            (peer._ANALYSIS, simulator), (peer._SIMULATOR, analysis),
            (peer._ANALYSIS, b"ignored=" + analysis), (peer._ANALYSIS, analysis + b" " + analysis),
            (peer._ANALYSIS, b"-- " + analysis), (peer._ANALYSIS, analysis + b" -- " + simulator),
            (peer._ANALYSIS, analysis + b" chameleon.simulator"), (peer._SIMULATOR, simulator + b" " + analysis),
        ):
            with (
                self.subTest(profile=profile, value=value),
                patch.object(peer, "_read_entry", return_value=value + b"\n"),
                self.assertRaisesRegex(peer.SimulatorPeerError, "boot marker"),
            ):
                peer._require_marker(6, profile)

    def test_required_controls_are_read_only_and_each_ipv4_ipv6_scope_is_checked(self) -> None:
        os_stub = SimpleNamespace(ST_RDONLY=1, fstatvfs=Mock(return_value=SimpleNamespace(f_flag=1)))
        network = ("sys", "net")
        descendants = Mock(side_effect=lambda stack, root, *steps: root + steps)
        reads = Mock(side_effect=lambda path, name, limit: {
            "ip_unprivileged_port_start": b"53\n", "disable_ipv6": b"1\n",
        }.get(name, b"0\n"))
        with (
            patch.object(peer, "os", os_stub), patch.object(peer, "_descend", descendants),
            patch.object(peer, "_open_directory", side_effect=lambda stack, name, *, parent: parent + (name,)),
            patch.object(peer, "_read_entry", reads),
        ):
            peer._require_controls((), peer._SIMULATOR)
            self.assertEqual(reads.call_args_list, [
                call((*network, "ipv4"), "ip_forward", 2),
                call((*network, "ipv4"), "ip_unprivileged_port_start", 3),
                *(call((*network, "ipv4", "conf", device), setting, 2)
                  for device in ("all", "default", "lo", "eth0")
                  for setting in ("forwarding", "proxy_arp", "proxy_arp_pvlan")),
                *(call((*network, "ipv6", "conf", device), "disable_ipv6", 2) for device in ("lo", "eth0")),
            ])
            os_stub.fstatvfs.return_value.f_flag = 0
            with self.assertRaisesRegex(peer.SimulatorPeerError, "read-only proc"):
                peer._require_controls((), peer._SIMULATOR)

    def test_analysis_requires_unprivileged_port_floor_1024_and_simulator_requires_53(self) -> None:
        os_stub = SimpleNamespace(ST_RDONLY=1, fstatvfs=Mock(return_value=SimpleNamespace(f_flag=1)))
        with (
            patch.object(peer, "os", os_stub), patch.object(peer, "_descend", return_value=6),
            patch.object(peer, "_open_directory", return_value=6), patch.object(peer, "_read_entry") as reads,
        ):
            for accepted, rejected, floor in (
                (peer._ANALYSIS, peer._SIMULATOR, b"1024\n"), (peer._SIMULATOR, peer._ANALYSIS, b"53\n"),
            ):
                reads.side_effect = lambda path, name, limit: {"ip_unprivileged_port_start": floor,
                                                               "disable_ipv6": b"1\n"}.get(name, b"0\n")
                peer._require_controls(6, accepted)
                reads.assert_any_call(6, "ip_unprivileged_port_start", len(floor))
                with self.assertRaisesRegex(peer.SimulatorPeerError, "IPv4 control"):
                    peer._require_controls(6, rejected)

    def test_driver_check_compares_real_driver_inode_and_disclosed_ifindices(self) -> None:
        infos = {10: SimpleNamespace(st_dev=3, st_ino=1), 12: SimpleNamespace(st_dev=3, st_ino=20),
                 21: SimpleNamespace(st_dev=3, st_ino=6), 22: SimpleNamespace(st_dev=3, st_ino=7)}
        os_stub = SimpleNamespace(
            O_RDONLY=0, O_DIRECTORY=1, O_CLOEXEC=2, close=Mock(), fstat=Mock(side_effect=infos.get),
            open=Mock(side_effect=lambda name, flags, *, dir_fd: {"lo": 21, "eth0": 22}[name]),
            stat=Mock(side_effect=(infos[12], infos[10], infos[22])),
            scandir=Mock(side_effect=lambda _: nullcontext(iter((
                SimpleNamespace(name="lo"), SimpleNamespace(name="eth0"),
            )))),
        )
        with (
            patch.object(peer, "os", os_stub), patch.object(peer, "_descend", side_effect=(11, 12, 11, 12)),
            patch.object(peer, "_read_entry", side_effect=(b"1\n", b"2\n", b"1\n", b"2\n")),
        ):
            peer._require_driver(10, {"lo": 1, "eth0": 2})
            os_stub.stat.assert_any_call("device/driver", dir_fd=22)
            with self.assertRaisesRegex(peer.SimulatorPeerError, "virtio_net"):
                peer._require_driver(10, {"lo": 1, "eth0": 2})

    def test_ip_subprocess_is_fixed_bounded_and_never_uses_a_shell(self) -> None:
        selector = Mock()
        process = Mock()
        process.poll.return_value = 0
        process.wait.return_value = 0
        process.stdout.fileno.return_value = 9
        process.stderr.fileno.return_value = 10
        registered = {}
        selector.register.side_effect = lambda fileobj, _: registered.update({
            fileobj: SimpleNamespace(fileobj=fileobj, fd=fileobj.fileno()),
        })
        selector.unregister.side_effect = registered.pop
        selector.get_map.side_effect = lambda: registered
        selector.select.side_effect = lambda _: [(key, 1) for key in registered.values()]
        os_stub = SimpleNamespace(read=Mock(side_effect=[b"[]\n", b"", b""]))
        with (
            patch.object(peer.subprocess, "Popen", return_value=process) as popen,
            patch.object(peer.selectors, "DefaultSelector", return_value=nullcontext(selector)),
            patch.object(peer, "os", os_stub),
        ):
            self.assertEqual(peer._run_ip(ROUTES6, monotonic() + 1), b"[]\n")
            popen.assert_called_once_with(
                ("/usr/sbin/ip", *ROUTES6), cwd="/", stdin=peer.subprocess.DEVNULL, stdout=peer.subprocess.PIPE,
                stderr=peer.subprocess.PIPE, close_fds=True, env={"LC_ALL": "C"},
            )
            process.stdout.close.assert_called_once()
            process.stderr.close.assert_called_once()
            with self.assertRaises(peer.SimulatorPeerError):
                peer._run_ip(("route", "flush", "table", "all"), monotonic() + 1)
            popen.assert_called_once()
            os_stub.read.side_effect = [b"[]\n", b"D"]
            with self.assertRaisesRegex(peer.SimulatorPeerError, "reported diagnostics"):
                peer._run_ip(ROUTES6, monotonic() + 1)
            os_stub.read.assert_called_with(10, 1)
