# SPDX-License-Identifier: GPL-3.0-or-later

import json
import unittest
from dataclasses import FrozenInstanceError, replace
from hashlib import sha256

from chameleon.evidence_manifest import canonical_json
from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_peer_enrollment import (
    MAX_SIMULATOR_PEER_BYTES,
    SimulatorPeerEnrollment,
    SimulatorPeerEnrollmentError,
    decode_simulator_peer,
    enroll_simulator_peer,
)
from test_simulator_boot import BOTH, GHOST
from test_simulator_link import POLICY


BOOT = enroll_simulator_boot(GHOST, BOTH)


class SimulatorPeerEnrollmentTests(unittest.TestCase):
    def test_canonical_record_contains_only_simulator_role_and_reviewed_digests(self):
        peer = enroll_simulator_peer(BOOT, POLICY)
        expected = (
            f'{{"boot_enrollment_sha256":"{BOOT.sha256}","link_policy_sha256":"{POLICY.sha256}",'
            f'"simulator_mac":"{POLICY.simulator.mac_address}","version":1}}'
        ).encode("ascii")
        self.assertEqual(peer.canonical_json, expected)
        self.assertEqual(peer.sha256, sha256(expected).hexdigest())
        self.assertEqual(decode_simulator_peer(expected), peer)
        self.assertEqual(peer.simulator_mac, POLICY.simulator.mac_address)
        with self.assertRaises(FrozenInstanceError):
            peer.simulator_mac = POLICY.analysis.mac_address

    def test_digests_change_even_if_the_simulator_mac_and_world_are_unchanged(self):
        initial = enroll_simulator_peer(BOOT, POLICY)
        changed_link = replace(POLICY, analysis=replace(POLICY.analysis, tap_name="analysis2"))
        changed_boot = enroll_simulator_boot(GHOST, replace(BOTH, dns_sha256="c" * 64))
        for changed in (enroll_simulator_peer(BOOT, changed_link), enroll_simulator_peer(changed_boot, POLICY)):
            with self.subTest(peer=changed):
                self.assertEqual(changed.simulator_mac, initial.simulator_mac)
                self.assertNotEqual(changed.canonical_json, initial.canonical_json)
                self.assertNotEqual(changed.sha256, initial.sha256)
        self.assertEqual(changed_boot.world.sha256, BOOT.world.sha256)

    def test_requires_typed_enrollments(self):
        for inputs in ((BOOT.canonical_json, POLICY), (BOOT, POLICY.sha256), (BOOT, None)):
            with self.subTest(input_types=tuple(map(type, inputs))), self.assertRaises(SimulatorPeerEnrollmentError):
                enroll_simulator_peer(*inputs)

    def test_only_canonical_local_unicast_macs_are_allowed(self):
        for mac in ("02:ab:00:00:00:00", "a6:00:00:00:00:01", "fe:ff:ff:ff:ff:ff"):
            with self.subTest(mac=mac):
                record = SimulatorPeerEnrollment(mac, POLICY.sha256, BOOT.sha256)
                self.assertEqual(decode_simulator_peer(record.canonical_json).simulator_mac, mac)
        for mac in (
            "00:00:00:00:00:02", "01:00:00:00:00:02", "03:00:00:00:00:02", "ff:ff:ff:ff:ff:ff",
            "02:AB:00:00:00:02", "2:ab:00:00:00:02", "02-ab-00-00-00-02", "02:ab:00:00:00:02\n", None,
        ):
            with self.subTest(mac=mac), self.assertRaises(SimulatorPeerEnrollmentError):
                SimulatorPeerEnrollment(mac, POLICY.sha256, BOOT.sha256)

    def test_rejects_malformed_digest_values_for_both_bindings(self):
        peer = enroll_simulator_peer(BOOT, POLICY)
        for field in ("link_policy_sha256", "boot_enrollment_sha256"):
            for value in ("A" * 64, "a" * 63, "g" * 64, "a" * 64 + "\n", 1, None):
                with self.subTest(field=field, value=value), self.assertRaises(SimulatorPeerEnrollmentError):
                    replace(peer, **{field: value})

    def test_rejects_noncanonical_or_open_schema_payloads(self):
        valid = enroll_simulator_peer(BOOT, POLICY).canonical_json
        record = json.loads(valid)
        unknown = canonical_json({**record, "analysis_mac": POLICY.analysis.mac_address})
        missing = canonical_json({key: value for key, value in record.items() if key != "boot_enrollment_sha256"})
        duplicate = valid.replace(b'"version":1', b'"version":1,"version":1')
        permuted = json.dumps(dict(reversed(tuple(record.items()))), separators=(",", ":")).encode()
        escaped = valid.replace(b'"simulator_mac"', br'"simulator_\u006dac"')
        versions = [canonical_json({**record, "version": version}) for version in (True, 1.0, "1", 2)]
        for raw in (unknown, missing, duplicate, permuted, escaped, valid + b"\n", *versions):
            with self.subTest(raw=raw), self.assertRaises(SimulatorPeerEnrollmentError):
                decode_simulator_peer(raw)

    def test_rejects_invalid_utf8_json_types_and_payload_extents(self):
        valid = enroll_simulator_peer(BOOT, POLICY).canonical_json
        self.assertLessEqual(len(valid), MAX_SIMULATOR_PEER_BYTES)
        for raw in (
            b"", b"\xff", b"[]", b'{"version":NaN}', b"{" + b" " * MAX_SIMULATOR_PEER_BYTES,
            bytearray(valid), memoryview(valid), valid.decode(),
        ):
            with self.subTest(raw_type=type(raw)), self.assertRaises(SimulatorPeerEnrollmentError):
                decode_simulator_peer(raw)
