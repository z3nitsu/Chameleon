# SPDX-License-Identifier: GPL-3.0-or-later

import json
import unittest
from base64 import b64decode, b64encode
from hashlib import sha256
from ipaddress import IPv4Address
from pathlib import Path
from struct import pack

from chameleon.evidence_manifest import canonical_json
from chameleon.simulation import HTTP_BODY, SIMULATOR_ADDRESS, compile_simulation
from chameleon.simulator_dns import DNS_REPLY_LIMIT, build_dns_readiness_query
from chameleon.simulator_http import HTTP_REPLY_LIMIT
from chameleon.simulator_readiness import (
    MAX_SIMULATOR_READINESS_BYTES,
    SIMULATOR_READINESS_PREFIX,
    DnsReadinessReply,
    SimulatorReadiness,
    SimulatorReadinessError,
    decode_simulator_readiness,
    encode_simulator_readiness,
)
from chameleon.worlds import load_world, validate_world


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
UDP_TRANSACTION = 0x7126
TCP_TRANSACTION = 0x369A
DNS_HEADER_BYTES = 12


def dns_reply(transaction: int, *, nxdomain: bool = False) -> DnsReadinessReply:
    answer = b"" if nxdomain else (
        b"\xc0\x0c" + pack("!HHIH", 1, 1, 30, 4) + IPv4Address(SIMULATOR_ADDRESS).packed
    )
    header = pack("!6H", transaction, 0x8403 if nxdomain else 0x8400, 1, int(not nxdomain), 0, 0)
    question = build_dns_readiness_query(transaction)[DNS_HEADER_BYTES:]
    return DnsReadinessReply(transaction, header + question + answer)


def http_reply(status: int) -> bytes:
    body = HTTP_BODY.encode("ascii")
    reason = "OK" if status == 200 else "Service Unavailable"
    return f"HTTP/1.1 {status} {reason}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii") + body


def configuration_digest(world) -> str:
    return sha256(canonical_json(compile_simulation(world).to_dict()["files"])).hexdigest()


def frame(data: dict[str, object]) -> bytes:
    return SIMULATOR_READINESS_PREFIX + canonical_json(data) + b"\n"


def wire(raw: bytes) -> str:
    return b64encode(raw).decode("ascii")


class SimulatorReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.ghost = load_world(EXAMPLES / "ghost-internet.v1.json")
        self.udp = dns_reply(UDP_TRANSACTION)
        self.tcp = dns_reply(TCP_TRANSACTION)
        self.http = http_reply(200)
        self.configuration = configuration_digest(self.ghost)
        self.data = {
            "world_sha256": self.ghost.sha256, "configuration_sha256": self.configuration,
            "dns_udp": {"transaction": self.udp.transaction, "wire": wire(self.udp.raw)},
            "dns_tcp": {"transaction": self.tcp.transaction, "wire": wire(self.tcp.raw)},
            "http": wire(self.http),
        }

    def test_ghost_round_trip_preserves_provider_shaped_replies_and_identity(self):
        encoded = encode_simulator_readiness(self.ghost, dns_udp=self.udp, dns_tcp=self.tcp, http=self.http)
        self.assertEqual(encoded, frame(self.data))
        self.assertEqual(decode_simulator_readiness(encoded, world=self.ghost),
                         SimulatorReadiness(self.ghost.sha256, self.configuration, self.udp, self.tcp, self.http))

    def test_broken_round_trip_requires_exact_nxdomain_and_fixed_503_body(self):
        broken = load_world(EXAMPLES / "broken-internet.v1.json")
        udp = dns_reply(UDP_TRANSACTION, nxdomain=True)
        tcp = dns_reply(TCP_TRANSACTION, nxdomain=True)
        http = http_reply(503)
        encoded = encode_simulator_readiness(broken, dns_udp=udp, dns_tcp=tcp, http=http)
        got = decode_simulator_readiness(encoded, world=broken)
        self.assertEqual(got, SimulatorReadiness(broken.sha256, configuration_digest(broken), udp, tcp, http))
        with self.assertRaises(SimulatorReadinessError):
            encode_simulator_readiness(broken, dns_udp=self.udp, dns_tcp=tcp, http=http)
        with self.assertRaises(SimulatorReadinessError):
            encode_simulator_readiness(broken, dns_udp=udp, dns_tcp=tcp, http=self.http)

    def test_custom_round_trips_with_either_service_disabled(self):
        http_only = load_world(EXAMPLES / "custom.v1.json")
        settings = http_only.settings()
        settings["network"].update(dns={"mode": "simulated", "response": "address"}, http={"enabled": False})
        dns_only = validate_world(settings)
        for world, udp, tcp, http in (
            (http_only, None, None, http_reply(503)), (dns_only, self.udp, self.tcp, None),
        ):
            with self.subTest(world=world):
                encoded = encode_simulator_readiness(world, dns_udp=udp, dns_tcp=tcp, http=http)
                self.assertEqual(decode_simulator_readiness(encoded, world=world),
                                 SimulatorReadiness(world.sha256, configuration_digest(world), udp, tcp, http))
                data = json.loads(encoded[len(SIMULATOR_READINESS_PREFIX):])
                unexpected = {"dns_udp": self.data["dns_udp"]} if udp is None else {"http": wire(self.http)}
                with self.assertRaises(SimulatorReadinessError):
                    decode_simulator_readiness(frame(data | unexpected), world=world)
        with self.assertRaises(SimulatorReadinessError):
            encode_simulator_readiness(http_only, dns_udp=self.udp, dns_tcp=None, http=http_reply(503))
        with self.assertRaises(SimulatorReadinessError):
            encode_simulator_readiness(dns_only, dns_udp=self.udp, dns_tcp=self.tcp, http=self.http)

    def test_refuses_blackout_and_stale_world_or_configuration(self):
        blackout = load_world(EXAMPLES / "blackout.v1.json")
        with self.assertRaises(SimulatorReadinessError):
            encode_simulator_readiness(blackout, dns_udp=None, dns_tcp=None, http=None)
        with self.assertRaises(SimulatorReadinessError):
            decode_simulator_readiness(frame(self.data), world=blackout)

        settings = self.ghost.settings()
        settings["experiment"]["timeout_seconds"] += 1
        different_world = validate_world(settings)
        self.assertNotEqual(different_world.sha256, self.ghost.sha256)
        self.assertEqual(configuration_digest(different_world), self.configuration)
        with self.assertRaises(SimulatorReadinessError):
            decode_simulator_readiness(frame(self.data), world=different_world)
        for field in ("world_sha256", "configuration_sha256"):
            with self.subTest(field=field), self.assertRaises(SimulatorReadinessError):
                decode_simulator_readiness(frame(self.data | {field: "f" * 64}), world=self.ghost)

    def test_dns_transport_records_require_distinct_transaction_ids_and_matching_wire(self):
        swapped = {
            "dns_udp": {"transaction": self.udp.transaction, "wire": wire(self.tcp.raw)},
            "dns_tcp": {"transaction": self.tcp.transaction, "wire": wire(self.udp.raw)},
        }
        for mismatched in (swapped, {"dns_tcp": self.data["dns_udp"]}, {"dns_tcp": self.data["dns_tcp"] | {"transaction": True}}):
            with self.subTest(mismatched=mismatched), self.assertRaises(SimulatorReadinessError):
                decode_simulator_readiness(frame(self.data | mismatched), world=self.ghost)
        with self.assertRaises(SimulatorReadinessError):
            encode_simulator_readiness(self.ghost, dns_udp=self.udp, dns_tcp=self.udp, http=self.http)
        with self.assertRaises(SimulatorReadinessError):
            encode_simulator_readiness(self.ghost, dns_udp=DnsReadinessReply(self.udp.transaction, self.tcp.raw),
                                       dns_tcp=self.tcp, http=self.http)

    def test_requires_every_enabled_observation_and_the_exact_record_schema(self):
        for field in ("dns_udp", "dns_tcp", "http"):
            with self.subTest(field=field), self.assertRaises(SimulatorReadinessError):
                decode_simulator_readiness(frame(self.data | {field: None}), world=self.ghost)
        for wrong in (
            {name: value for name, value in self.data.items() if name != "dns_tcp"},
            self.data | {"status": "ready"},
            self.data | {"dns_udp": self.data["dns_udp"] | {"protocol": "udp"}},
        ):
            with self.subTest(wrong=wrong), self.assertRaises(SimulatorReadinessError):
                decode_simulator_readiness(frame(wrong), world=self.ghost)

    def test_rejects_truncated_duplicate_overlong_and_noncanonical_frames(self):
        valid = frame(self.data)
        for raw in (
            b"", valid[1:], valid[:-1], valid[:-10] + b"\n", valid + valid, valid + b"\n",
            valid[:-1] + b" " * MAX_SIMULATOR_READINESS_BYTES + b"\n",
            SIMULATOR_READINESS_PREFIX + json.dumps(self.data).encode("ascii") + b"\n",
        ):
            with self.subTest(length=len(raw)), self.assertRaises(SimulatorReadinessError):
                decode_simulator_readiness(raw, world=self.ghost)

    def test_rejects_duplicate_json_keys_and_noncanonical_base64_pad_bits(self):
        valid = frame(self.data)
        duplicate_outer = valid.replace(b'{"configuration_sha256":', b'{"world_sha256":null,"configuration_sha256":', 1)
        duplicate_inner = valid.replace(b'"dns_udp":{"transaction":', b'"dns_udp":{"transaction":null,"transaction":', 1)
        for raw in (duplicate_outer, duplicate_inner):
            with self.subTest(raw=raw), self.assertRaisesRegex(SimulatorReadinessError, "invalid JSON framing"):
                decode_simulator_readiness(raw, world=self.ghost)

        canonical = wire(self.udp.raw)
        self.assertTrue(canonical.endswith("=="))
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        uncanonical = canonical[:-3] + alphabet[alphabet.index(canonical[-3]) + 1] + "=="
        self.assertNotEqual(uncanonical, canonical)
        self.assertEqual(b64decode(uncanonical, validate=True), self.udp.raw)
        for invalid in (uncanonical, canonical[:-1], canonical + "=", canonical[:4] + "\n" + canonical[4:], "é", "", 123):
            with self.subTest(invalid=invalid), self.assertRaises(SimulatorReadinessError):
                udp = self.data["dns_udp"] | {"wire": invalid}
                decode_simulator_readiness(frame(self.data | {"dns_udp": udp}), world=self.ghost)

    def test_rejects_bad_or_overlong_wire_even_with_canonical_encoding(self):
        for dns in (self.udp.raw[:-1], self.udp.raw[:-1] + b"\x09", b"a" * (DNS_REPLY_LIMIT + 1)):
            with self.subTest(dns=dns[:24]), self.assertRaises(SimulatorReadinessError):
                udp = self.data["dns_udp"] | {"wire": wire(dns)}
                decode_simulator_readiness(frame(self.data | {"dns_udp": udp}), world=self.ghost)
        for http in (self.http[:-1], self.http[:-2] + b"!\n", self.http + b"extra", b"a" * (HTTP_REPLY_LIMIT + 1)):
            with self.subTest(http=http[:24]), self.assertRaises(SimulatorReadinessError):
                decode_simulator_readiness(frame(self.data | {"http": wire(http)}), world=self.ghost)
