# SPDX-License-Identifier: GPL-3.0-or-later
"""Script the fixed guest route setup without touching any real interface."""

import unittest
from contextlib import nullcontext
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from chameleon import guest_scoped_network as scoped, simulator_peer
from chameleon.broker_isolation_fixture import isolation_fixture
from chameleon.guest_route_enrollment import ScopedGuestRoutes
from chameleon.isolation_probe_enrollment import compile_isolation_probe
from test_simulator_peer import ADDRESS, ETH_UP, LO_UP, ROUTES4, ROUTES6, interfaces, reply, routes


MARKER = b"chameleon.analysis=scoped-routes-v1"
ENROLLMENT = ScopedGuestRoutes("b" * 64, "analysis-1", "02:00:00:00:00:48", "10.72.8.12",
                               ("10.72.8.2", "10.72.8.100", "198.51.100.9"))
RULES4 = ("-j", "-4", "rule", "show")
QUERIES = (ADDRESS, ROUTES6, ROUTES4, RULES4)
ADD_ADDRESS = ("-4", "address", "add", "10.72.8.12/32", "dev", "eth0")
ADD_ROUTES = tuple(
    ("-4", "route", "add", f"{destination}/32", "dev", "eth0", "scope", "link", "proto", "static", "src", "10.72.8.12")
    for destination in ("10.72.8.2", "10.72.8.100", "198.51.100.9")
)
UPDATES = (LO_UP, ETH_UP, ADD_ADDRESS, *ADD_ROUTES)


def rules():
    return [
        {"priority": 0, "src": "all", "table": "local"},
        {"priority": 32766, "src": "all", "table": "main"},
        {"priority": 32767, "src": "all", "table": "default"},
    ]


def configured_interfaces(enrollment=ENROLLMENT):
    rows = interfaces(linked=True, mac=enrollment.guest_mac, local_ip=enrollment.address)
    rows[1]["addr_info"][0]["prefixlen"] = 32
    return rows


def configured_routes(enrollment=ENROLLMENT):
    return routes(loopback_up=True) + [
        {"dst": enrollment.address, "dev": "eth0", "type": "local", "table": "local", "protocol": "kernel",
         "scope": "host", "prefsrc": enrollment.address, "flags": []},
        *({"dst": dest, "dev": "eth0", "protocol": "static", "scope": "link", "prefsrc": enrollment.address, "flags": []}
          for dest in enrollment.destinations),
    ]


def isolation_role(role):
    fixture = isolation_fixture()[0]
    port = next(port for port in fixture.ports if port.attachment.machine_id == role)
    return compile_isolation_probe(
        "alpha", role, environment_sha256=fixture.binding.plan.sha256,
        guest_mac=port.guest_mac.hex(":"), frontend_mac=port.frontend_mac.hex(":"),
    )


class GuestScopedNetworkTests(unittest.TestCase):
    def setUp(self):
        self.deadline = monotonic() + 5
        self.platform = SimpleNamespace(platform="linux")
        self.process = SimpleNamespace(getpid=Mock(return_value=1), geteuid=Mock(return_value=0))
        self.pinned = SimpleNamespace(_proc_fd=6, recheck=Mock())
        self.enterContext(patch.object(scoped, "sys", self.platform))
        self.enterContext(patch.object(scoped, "os", self.process))
        self.pin = self.enterContext(patch.object(scoped, "pin_network_namespace", return_value=nullcontext(self.pinned)))
        self.sysfs = self.enterContext(patch.object(scoped, "_open_directory", return_value=9))
        self.require_sysfs = self.enterContext(patch.object(scoped, "_require_sysfs"))
        self.controls = self.enterContext(patch.object(scoped, "_require_controls"))
        self.driver = self.enterContext(patch.object(scoped, "_require_driver"))
        self.marker = self.enterContext(patch.object(scoped, "_require_marker", wraps=scoped._require_marker))
        self.cmdline = self.enterContext(patch.object(simulator_peer, "_read_entry", return_value=b"quiet " + MARKER + b"\n"))
        self.ip = self.enterContext(patch.object(scoped, "_execute_ip"))

    def script(self, *, before=None, ipv4_before=None, ipv6_before=None, rules_before=None,
               after=None, ipv4_after=None, ipv6_after=None, rules_after=None, updates=None):
        self.ip.reset_mock()
        self.ip.side_effect = (
            reply(interfaces(mac=ENROLLMENT.guest_mac) if before is None else before),
            reply([] if ipv6_before is None else ipv6_before),
            reply([] if ipv4_before is None else ipv4_before),
            reply(rules() if rules_before is None else rules_before),
            *([b""] * len(UPDATES) if updates is None else updates),
            reply(configured_interfaces() if after is None else after),
            reply([] if ipv6_after is None else ipv6_after),
            reply(configured_routes() if ipv4_after is None else ipv4_after),
            reply(rules() if rules_after is None else rules_after),
        )

    def configure(self, **kwargs):
        scoped.configure_scoped_guest_routes(ENROLLMENT, **({"deadline": self.deadline} | kwargs))

    def ip_commands(self):
        return [request.args[0] for request in self.ip.call_args_list]

    def test_two_phase_configuration_adds_only_enrolled_ipv4_host_routes(self):
        post_routes = configured_routes()
        post_routes[-1].update(type="unicast", table="main", flags=["linkdown"])
        self.script(before=interfaces(loopback_up=True, mac=ENROLLMENT.guest_mac),
                    ipv4_before=routes(loopback_up=True), ipv4_after=post_routes)
        self.configure()
        self.assertEqual(self.ip.call_args_list, [call(argv, self.deadline) for argv in (*QUERIES, *UPDATES, *QUERIES)])
        self.cmdline.assert_called_with(6, "cmdline", 4096)
        profile = self.marker.call_args.args[1]
        self.assertEqual((profile.marker, profile.address, profile.port_floor), (MARKER, ENROLLMENT.address, 1024))
        self.require_sysfs.assert_called_once_with(9)
        self.assertEqual(self.driver.call_args_list, [call(9, {"lo": 1, "eth0": 2})] * 2)
        self.assertEqual(self.controls.call_args_list, [call(6, profile)] * 2)
        self.assertGreaterEqual(self.pinned.recheck.call_count, len(UPDATES) + 1)

    def test_declines_wrong_guest_marker_and_privilege_before_issuing_commands(self):
        for owner, member, value in ((self.platform, "platform", "win32"), (self.process, "getpid", lambda: 2),
                                     (self.process, "geteuid", lambda: 1000)):
            with self.subTest(member=member), patch.object(owner, member, value), self.assertRaises(scoped.ScopedGuestNetworkError):
                self.configure()
        self.pin.assert_not_called()
        for marker in (b"chameleon.analysis=paired-v1\n", b"-- " + MARKER + b"\n", b'"' + MARKER + b'"\n',
                       MARKER + b" " + MARKER + b"\n", MARKER + b" chameleon.simulator=paired-v1\n"):
            self.cmdline.return_value = marker
            with self.subTest(marker=marker), self.assertRaises(scoped.ScopedGuestNetworkError):
                self.configure()
        self.ip.assert_not_called()

    def test_dns_route_setup_requires_the_exact_datagram_marker(self):
        marker = b"chameleon.analysis=scoped-dns-v1"
        self.cmdline.return_value = marker + b"\n"
        self.script()
        self.configure(udp_probe=True, dns_probe=True)
        self.assertEqual(self.marker.call_args.args[1].marker, marker)
        self.assertEqual(self.ip_commands(), [*QUERIES, *UPDATES, *QUERIES])

        self.ip.reset_mock()
        for options in ({"udp_probe": True}, {"dns_probe": True}, {}):
            with self.subTest(options=options), self.assertRaises(scoped.ScopedGuestNetworkError):
                self.configure(**options)
        self.cmdline.return_value = b"chameleon.analysis=scoped-udp-v1\n"
        with self.assertRaises(scoped.ScopedGuestNetworkError):
            self.configure(udp_probe=True, dns_probe=True)
        self.ip.assert_not_called()

    def test_refuses_expired_or_invalid_setup_deadline_before_observation(self):
        for deadline in (float("nan"), float("inf"), True):
            with self.subTest(deadline=deadline), self.assertRaises(scoped.ScopedGuestNetworkError):
                self.configure(deadline=deadline)
        with self.assertRaises(TimeoutError):
            self.configure(deadline=monotonic() - 1)
        self.pin.assert_not_called()
        self.ip.assert_not_called()

    def isolation_script(self, enrollment, probe, *, before_neighbors=(), after_neighbors=None, after_proxies=()):
        self.cmdline.return_value = b"chameleon.analysis=scoped-isolation-v1\n"
        fixed_neighbors = [
            {"dst": destination, "dev": "eth0", "lladdr": probe.frontend_mac, "state": ["PERMANENT"]}
            for destination in enrollment.destinations
        ]
        before = (reply(interfaces(mac=enrollment.guest_mac)), reply([]), reply([]), reply(rules()),
                  reply(before_neighbors), reply([]))
        after = (reply(configured_interfaces(enrollment)), reply([]), reply(configured_routes(enrollment)), reply(rules()),
                 reply(fixed_neighbors if after_neighbors is None else after_neighbors), reply(after_proxies))
        self.ip.reset_mock()
        self.ip.side_effect = (*before, *([b""] * (3 + 2 * len(enrollment.destinations))), *after)

    def test_isolation_routes_and_neighbors_match_the_fixed_sender_controls(self):
        enrollment, probe = isolation_role("sender")
        self.isolation_script(enrollment, probe)
        scoped.configure_scoped_guest_routes(enrollment, deadline=self.deadline, isolation_probe=probe)
        targets = ("192.0.2.11", "192.0.2.12", "198.51.100.10", "203.0.113.10")
        routes_to_targets = tuple(
            ("-4", "route", "add", f"{dst}/32", "dev", "eth0", "scope", "link", "proto", "static", "src", "192.0.2.10")
            for dst in targets
        )
        neighbors_to_targets = tuple(
            ("-4", "neigh", "add", dst, "lladdr", probe.frontend_mac, "nud", "permanent", "dev", "eth0") for dst in targets
        )
        queries = (*QUERIES, ("-j", "-4", "neigh", "show", "nud", "all"), ("-j", "-4", "neigh", "show", "proxy"))
        addr = ("-4", "address", "add", "192.0.2.10/32", "dev", "eth0")
        self.assertEqual(self.ip_commands(), [*queries, LO_UP, ETH_UP, addr, *routes_to_targets, *neighbors_to_targets, *queries])
        self.assertEqual(self.marker.call_args.args[1].marker, b"chameleon.analysis=scoped-isolation-v1")

    def test_isolation_refuses_preexisting_missing_or_nonpermanent_neighbors(self):
        enrollment, probe = isolation_role("sender")
        foreign = {"dst": "192.0.2.11", "dev": "eth0", "lladdr": probe.frontend_mac, "state": ["REACHABLE"]}
        self.isolation_script(enrollment, probe, before_neighbors=[foreign])
        with self.assertRaisesRegex(scoped.ScopedGuestNetworkError, "unexpected IPv4 neighbor"):
            scoped.configure_scoped_guest_routes(enrollment, deadline=self.deadline, isolation_probe=probe)
        self.assertTrue(all(command[0] == "-j" for command in self.ip_commands()))
        for options in ({"after_neighbors": []}, {"after_neighbors": [foreign]}, {"after_proxies": [foreign]}):
            with self.subTest(options=options):
                self.isolation_script(enrollment, probe, **options)
                with self.assertRaisesRegex(scoped.ScopedGuestNetworkError, "IPv4 neighbor"):
                    scoped.configure_scoped_guest_routes(enrollment, deadline=self.deadline, isolation_probe=probe)

    def test_isolation_witness_checks_receive_policy_and_never_adds_a_peer_route(self):
        enrollment, probe = isolation_role("witness")
        self.isolation_script(enrollment, probe)
        with patch.object(scoped, "_descend", side_effect=(30, 31, 32, 33)), patch.object(scoped, "_read_entry", return_value=b"0\n") as read:
            scoped.configure_scoped_guest_routes(enrollment, deadline=self.deadline, isolation_probe=probe)
        self.assertEqual(read.call_args_list, [call(fd, "rp_filter", 2) for fd in (30, 31, 32, 33)])
        mutations = [cmd for cmd in self.ip_commands() if cmd[0] != "-j"]
        self.assertEqual(mutations, [LO_UP, ETH_UP, ("-4", "address", "add", "192.0.2.11/32", "dev", "eth0")])

        self.isolation_script(enrollment, probe)
        with patch.object(scoped, "_descend", return_value=30), patch.object(scoped, "_read_entry", return_value=b"2\n"):
            with self.assertRaisesRegex(scoped.ScopedGuestNetworkError, "route-free receive control"):
                scoped.configure_scoped_guest_routes(enrollment, deadline=self.deadline, isolation_probe=probe)
        self.assertTrue(all(command[0] == "-j" for command in self.ip_commands()))

    def test_declines_existing_gateway_or_extra_rule_before_any_change(self):
        self.script(ipv4_before=[{"dst": "default", "gateway": "10.72.8.1", "dev": "eth0", "flags": []}])
        with self.assertRaises(scoped.ScopedGuestNetworkError):
            self.configure()
        self.assertEqual(self.ip_commands(), list(QUERIES[:3]))

        self.script(rules_before=rules() + [{"priority": 100, "src": "all", "table": "100"}])
        with self.assertRaises(scoped.ScopedGuestNetworkError):
            self.configure()
        self.assertEqual(self.ip_commands(), list(QUERIES))

    def test_declines_missing_unexpected_or_aliased_post_configuration(self):
        moved = configured_interfaces()
        moved[1]["ifindex"] = 5
        wider = configured_interfaces()
        wider[1]["addr_info"][0]["prefixlen"] = 24
        expected = configured_routes()
        other_gateway = [*expected[:-1], expected[-1] | {"gateway": "10.72.8.1"}]
        for label, input_rows, checked_post in (
            ("missing selected peer", {"ipv4_after": expected[:-1]}, 3),
            ("route via gateway", {"ipv4_after": other_gateway}, 3),
            ("additional IPv6 route", {"ipv6_after": [{"dst": "default", "dev": "eth0"}]}, 2),
            ("additional IPv4 default", {"ipv4_after": [*expected, {"dst": "default", "dev": "eth0", "flags": []}]}, 3),
            ("nonstandard post rule", {"rules_after": [{**entry, "src": "10.72.8.12"} for entry in rules()]}, 4),
            ("replaced link identity", {"after": moved}, 1), ("on-link subnet instead of only a host address", {"after": wider}, 1),
        ):
            with self.subTest(label=label):
                self.script(**input_rows)
                with self.assertRaises(scoped.ScopedGuestNetworkError):
                    self.configure()
                self.assertEqual(self.ip_commands(), list((*QUERIES, *UPDATES, *QUERIES[:checked_post])))

    def test_a_failed_or_unexpected_mutation_stops_without_further_operations(self):
        for failure in (OSError("scripted route installation failure"), b"unexpected diagnostic\n"):
            with self.subTest(failure=failure):
                self.script(updates=[b"", b"", b"", failure])
                with self.assertRaises(scoped.ScopedGuestNetworkError):
                    self.configure()
                self.assertEqual(self.ip_commands(), list((*QUERIES, *UPDATES[:4])))


if __name__ == "__main__":
    unittest.main()
