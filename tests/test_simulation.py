# SPDX-License-Identifier: GPL-3.0-or-later

import json
import unittest
from dataclasses import replace

from chameleon.simulation import SimulationError, compile_simulation
from chameleon.worlds import WorldPlan, validate_world


def world(name, dns_response=None, http_status=None, **shaping):
    dns = {"mode": "disabled"} if dns_response is None else {"mode": "simulated", "response": dns_response}
    http = {"enabled": False} if http_status is None else {"enabled": True, "status_code": http_status}
    return {
        "name": name,
        "version": 1,
        "network": {"external_access": False, "dns": dns, "http": http, **shaping},
        "experiment": {"restore_snapshot": True},
    }


def export(world_settings):
    return compile_simulation(validate_world(world_settings)).to_dict()


class SimulationTests(unittest.TestCase):
    def test_blackout_has_no_simulation_services_files_or_shaping(self):
        plan = validate_world(world("blackout"))
        self.assertEqual(
            compile_simulation(plan).to_dict(),
            {
                "format_version": 1,
                "scope": "configuration-only",
                "world_sha256": plan.sha256,
                "services": {},
                "files": {},
                "netem": None,
            },
        )

    def test_ghost_exports_only_fixed_offline_dns_and_http_configurations(self):
        result = export(world("ghost-internet", "address", 200))
        files = result["files"]
        self.assertEqual(set(files), {"Corefile", "fixture.test.zone", "nginx.conf"})
        self.assertEqual(
            files["Corefile"],
            "fixture.test:53 {\n    bind 192.0.2.2\n    file fixture.test.zone {\n        reload 0\n    }\n}\n",
        )
        self.assertIn("$ORIGIN fixture.test.\n", files["fixture.test.zone"])
        self.assertIn("@ IN A 192.0.2.2\n", files["fixture.test.zone"])
        self.assertEqual(
            result["services"],
            {
                "dns": {
                    "tool": "coredns", "config": "Corefile", "bind_address": "192.0.2.2",
                    "port": 53, "protocols": ["tcp", "udp"], "zone": "fixture.test", "response": "address",
                },
                "http": {
                    "tool": "nginx", "config": "nginx.conf", "bind_address": "192.0.2.2",
                    "port": 8080, "protocols": ["tcp"], "hosts": ["fixture.test", "192.0.2.2"],
                    "status_code": 200, "body": "Chameleon fixture\n",
                    "capture": {
                        "format": "chameleon_http_v1", "schema_version": 1,
                        "transport": "private-supervised-stdout", "path": "/dev/stdout",
                    },
                },
            },
        )
        nginx = files["nginx.conf"]
        self.assertEqual(
            [line.strip() for line in nginx.splitlines() if line.strip().startswith("listen ")],
            ["listen 192.0.2.2:8080 default_server;", "listen 192.0.2.2:8080;"],
        )
        self.assertIn('server_name "";\n        return 421;', nginx)
        self.assertIn(
            'server_name fixture.test 192.0.2.2;\n'
            '        access_log /dev/stdout chameleon_http_v1 if=$chameleon_analysis_peer;\n'
            '        return 200 "Chameleon fixture\\n";',
            nginx,
        )
        self.assertIn("log_format chameleon_http_v1 escape=json", nginx)
        self.assertIn('{"schema_version":1,"msec":"$msec","host":"$http_host",', nginx)
        self.assertIn('"method":"$request_method","target":"$request_uri","server_addr":"$server_addr",', nginx)
        self.assertIn('"server_port":"$server_port","status":"$status"}', nginx)
        self.assertEqual(nginx.count("access_log /dev/stdout"), 1)
        for directive in ("include ", "proxy_pass ", "resolver ", "root ", "alias "):
            with self.subTest(directive=directive):
                self.assertNotIn(directive, nginx)
        self.assertIsNone(result["netem"])

    def test_generated_access_log_uses_enrolled_peer_address(self):
        for name, dns, status in (("ghost-internet", "address", 200), ("broken-internet", "nxdomain", 503)):
            with self.subTest(world=name):
                nginx = export(world(name, dns, status))["files"]["nginx.conf"]
                self.assertIn("    map $remote_addr $chameleon_analysis_peer {\n"
                              "        default 0;\n        192.0.2.1 1;\n    }", nginx)
                self.assertIn("access_log /dev/stdout chameleon_http_v1 if=$chameleon_analysis_peer;", nginx)

    def test_broken_exports_nxdomain_and_independent_literal_ip_http_503(self):
        result = export(world("broken-internet", "nxdomain", 503))
        files = result["files"]
        self.assertEqual(set(files), {"Corefile", "nginx.conf"})
        self.assertEqual(
            files["Corefile"],
            "fixture.test:53 {\n    bind 192.0.2.2\n    template IN ANY {\n        rcode NXDOMAIN\n    }\n}\n",
        )
        self.assertIn('return 503 "Chameleon fixture\\n";', files["nginx.conf"])
        self.assertIn("server_name fixture.test 192.0.2.2;", files["nginx.conf"])
        self.assertEqual(result["services"]["dns"]["response"], "nxdomain")
        self.assertEqual(result["services"]["http"]["status_code"], 503)

    def test_slow_emits_structured_directional_netem_and_is_deterministic(self):
        value = world("slow-internet", "address", 200, latency_ms=150, packet_loss_percent=5, loss_seed=7)
        plan = validate_world(value)
        first = compile_simulation(plan).to_dict()
        second = export(dict(reversed(value.items())))
        self.assertEqual(json.dumps(first), json.dumps(second))
        self.assertEqual(first["world_sha256"], plan.sha256)
        self.assertEqual(
            first["netem"],
            {
                "delay_ms": 150,
                "packet_loss_percent": 5,
                "loss_seed": 7,
                "direction": "simulator-egress",
                "queue_limit_packets": 1000,
            },
        )
        self.assertEqual(first["files"], export(world("ghost-internet", "address", 200))["files"])

    def test_custom_omits_disabled_services_and_uses_resolved_loss_seed(self):
        dns_only = export(world("custom", "nxdomain", latency_ms=23))
        self.assertEqual(set(dns_only["files"]), {"Corefile"})
        self.assertEqual(set(dns_only["services"]), {"dns"})
        self.assertIsNone(dns_only["netem"]["loss_seed"])

        http_only = export(world("custom", http_status=503, packet_loss_percent=100))
        self.assertEqual(set(http_only["files"]), {"nginx.conf"})
        self.assertEqual(set(http_only["services"]), {"http"})
        self.assertEqual(http_only["netem"]["loss_seed"], 1)

    def test_compiler_rejects_forged_plan_settings_and_code_injection(self):
        for element in (
            {"external_access": True},
            {"dns": {"mode": "simulated", "response": "address", "upstream": "203.0.113.2"}},
            {"dns": {"mode": "simulated", "response": "address\n    forward . 203.0.113.2"}},
            {"http": {"enabled": True, "status_code": "200; include private.conf"}},
            {"http": {"enabled": True, "status_code": 200, "bind_address": "0.0.0.0"}},
            {"http": {"enabled": True, "status_code": 200, "host": "outside.fixture.test"}},
            {"packet_loss_percent": -1},
            {"latency_ms": "10;"},
        ):
            value = world("ghost-internet", "address", 200)
            value["network"].update(element)
            forged = WorldPlan(json.dumps(value, sort_keys=True, separators=(",", ":")).encode(), 60)
            with self.subTest(element=element), self.assertRaises(SimulationError):
                compile_simulation(forged)

    def test_compiler_rejects_invalid_or_noncanonical_plan(self):
        valid = validate_world(world("blackout"))
        for plan in (
            replace(valid, timeout_seconds=valid.timeout_seconds + 1),
            replace(valid, canonical_json=valid.canonical_json + b"\n"),
            replace(valid, canonical_json=b"{"),
            replace(valid, canonical_json=valid.canonical_json.replace(b'"version":1', b'"version":2,"version":1')),
            replace(valid, canonical_json=b" " * (64 * 1024 + 1)),
        ):
            with self.subTest(size=len(plan.canonical_json)), self.assertRaises(SimulationError):
                compile_simulation(plan)
