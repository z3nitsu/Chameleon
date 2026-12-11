# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace
from hashlib import sha256

from chameleon.broker_isolation_fixture import isolation_fixture
from chameleon.guest_route_enrollment import decode_scoped_guest_routes
from chameleon.isolation_probe_enrollment import (
    ISOLATION_DESTINATION_PORT, ISOLATION_INSTANCES, ISOLATION_PROBE_FILE, ISOLATION_ROLES, ISOLATION_SOURCE_PORT,
    MAX_ISOLATION_PROBE_BYTES, IsolationProbeEnrollmentError, compile_isolation_probe, decode_isolation_probe,
    isolation_addresses, isolation_controls, require_isolation_probe_routes,
)
from chameleon.network_frames import UdpFrame, decode_network_frame


_ALPHA = "44c973ffe070317632e750407abe749fecc73c9e8b6e3cc9726154ace4699606"
_BETA = "29a915cd2a044fbfa9e358de7db3b7148685cff4552af0a61a39a2db24b2ac56"
_GUEST_MAC = "02:00:00:00:00:01"
_FRONTEND_MAC = "02:00:00:00:01:01"


class IsolationProbeEnrollmentTests(unittest.TestCase):
    def test_shared_fixture_preserves_all_original_topologies_and_frames(self):
        expected = {
            "alpha": (_ALPHA, "7a1a2820bf86b657d71a27a3a651097857d6a15c0866811c959a50d792f697ad"),
            "beta": (_BETA, "671f5eb81fc0aaea2002de4a469176539631985c621da2151936b315c19cc9ab"),
        }
        fixtures = isolation_fixture()
        self.assertEqual(tuple(item.binding.instance_id for item in fixtures), ISOLATION_INSTANCES)
        self.assertEqual((ISOLATION_SOURCE_PORT, ISOLATION_DESTINATION_PORT), (40531, 40532))
        for fixture in fixtures:
            instance = fixture.binding.instance_id
            with self.subTest(instance=instance):
                self.assertEqual(tuple(port.attachment.machine_id for port in fixture.ports), ISOLATION_ROLES)
                topology_digest, frames_digest = expected[instance]
                self.assertEqual(fixture.binding.plan.sha256, topology_digest)
                self.assertEqual(sha256(b"".join(case.frame for case in fixture.cases)).hexdigest(), frames_digest)
                addresses = isolation_addresses(instance)
                for case, control in zip(fixture.cases, isolation_controls(instance), strict=True):
                    self.assertEqual(case.name, control.name)
                    self.assertEqual(case.ingress.attachment.machine_id, control.source_role)
                    self.assertEqual(case.egress.attachment.machine_id if case.egress else None, control.destination_role)
                    frame = decode_network_frame(case.frame)
                    self.assertIsInstance(frame, UdpFrame)
                    self.assertEqual(frame.source_address, addresses[control.source_role])
                    self.assertEqual(frame.destination_address, control.destination_address)
                    self.assertEqual(frame.payload, control.payload)

    def test_exact_route_targets_for_all_six_roles(self):
        self.assertEqual(ISOLATION_PROBE_FILE, "isolation-probe.v1.json")
        for instance, digest, witness in (("alpha", _ALPHA, "192.0.2.11"), ("beta", _BETA, "192.0.2.12")):
            expected = {
                "sender": ("192.0.2.10", ("192.0.2.11", "192.0.2.12", "198.51.100.10", "203.0.113.10")),
                "receiver": ("198.51.100.10", ("192.0.2.10", witness)),
                "witness": (witness, ()),
            }
            for role, (address, destinations) in expected.items():
                with self.subTest(instance=instance, role=role):
                    routes, probe = compile_isolation_probe(
                        instance, role, environment_sha256=digest, guest_mac=_GUEST_MAC, frontend_mac=_FRONTEND_MAC,
                    )
                    self.assertEqual((routes.machine_id, routes.address, routes.destinations), (role, address, destinations))
                    self.assertEqual(routes.environment_sha256, digest)
                    self.assertEqual(probe.routes_sha256, routes.sha256)
                    self.assertEqual(probe.sha256, sha256(probe.canonical_json).hexdigest())
                    self.assertEqual(decode_isolation_probe(probe.canonical_json), probe)
                    self.assertEqual(decode_scoped_guest_routes(routes.canonical_json), routes)
                    require_isolation_probe_routes(probe, routes)

    def test_decoder_rejects_noncanonical_or_out_of_scope_sidecars(self):
        _, probe = compile_isolation_probe(
            "alpha", "sender", environment_sha256=_ALPHA, guest_mac=_GUEST_MAC, frontend_mac=_FRONTEND_MAC,
        )
        raw = probe.canonical_json
        self.assertEqual(raw, (
            f'{{"frontend_mac":"{_FRONTEND_MAC}","instance_id":"alpha","role":"sender",'
            f'"routes_sha256":"{probe.routes_sha256}","version":1}}'
        ).encode("ascii"))
        invalid = (
            b"", b" " * (MAX_ISOLATION_PROBE_BYTES + 1), raw + b"\n",
            raw.replace(b'"version":1', b'"version":true'),
            raw.replace(b'"version":1', b'"version":1,"version":1'),
            raw.replace(b'"version":1', b'"version":1,"unknown":null'),
            raw.replace(b'"alpha"', b'"gamma"'), raw.replace(b'"sender"', b'"other"'),
            raw.replace(probe.routes_sha256.encode("ascii"), b"F" * 64),
        )
        for value in invalid:
            with self.subTest(value=value[:80]), self.assertRaises(IsolationProbeEnrollmentError):
                decode_isolation_probe(value)

    def test_route_verifier_checks_semantics_even_with_coherent_digests(self):
        routes, probe = compile_isolation_probe(
            "alpha", "witness", environment_sha256=_ALPHA, guest_mac=_GUEST_MAC, frontend_mac=_FRONTEND_MAC,
        )
        cases = (
            replace(routes, environment_sha256=_BETA),
            replace(routes, machine_id="sender"),
            replace(routes, address="192.0.2.12"),
            replace(routes, destinations=("192.0.2.10",)),
            replace(routes, guest_mac=_FRONTEND_MAC),
        )
        for new_routes in cases:
            with self.subTest(routes=new_routes), self.assertRaises(IsolationProbeEnrollmentError):
                require_isolation_probe_routes(replace(probe, routes_sha256=new_routes.sha256), new_routes)
        with self.assertRaises(IsolationProbeEnrollmentError):
            require_isolation_probe_routes(replace(probe, routes_sha256="0" * 64), routes)

    def test_compiler_refuses_foreign_topology_or_unreviewed_mac(self):
        with self.assertRaisesRegex(IsolationProbeEnrollmentError, "fixture topology digest"):
            compile_isolation_probe(
                "alpha", "sender", environment_sha256=_BETA, guest_mac=_GUEST_MAC, frontend_mac=_FRONTEND_MAC,
            )
        for guest, frontend in (
            (_GUEST_MAC, _GUEST_MAC), (_GUEST_MAC, "00:00:00:00:01:01"),
            (_GUEST_MAC, "03:00:00:00:01:01"), ("00:00:00:00:00:01", _FRONTEND_MAC),
        ):
            with self.subTest(guest=guest, frontend=frontend), self.assertRaises(IsolationProbeEnrollmentError):
                compile_isolation_probe("alpha", "sender", environment_sha256=_ALPHA, guest_mac=guest, frontend_mac=frontend)
