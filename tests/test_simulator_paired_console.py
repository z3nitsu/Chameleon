# SPDX-License-Identifier: GPL-3.0-or-later

from base64 import b64encode
from dataclasses import FrozenInstanceError, replace
from hashlib import sha256
from pathlib import Path
import unittest
from unittest.mock import patch

from chameleon.evidence_manifest import canonical_json
from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from chameleon.simulator_netem import SimulatorNetemObservation
from chameleon.simulator_paired_console import (
    MAX_SIMULATOR_LINK_RECORD_BYTES,
    SIMULATOR_LINK_RECORD_PREFIX,
    PairedSimulatorConsoleReadiness,
    SimulatorPairedConsoleError,
    find_paired_simulator_readiness,
)
from chameleon.simulator_peer_enrollment import enroll_simulator_peer
from chameleon.simulator_readiness import SIMULATOR_READINESS_PREFIX, encode_simulator_readiness
from chameleon.worlds import load_world
from test_simulator_boot import BOTH, GHOST
from test_simulator_link import POLICY
from test_simulator_readiness import TCP_TRANSACTION, UDP_TRANSACTION, dns_reply, http_reply


BOOT = enroll_simulator_boot(GHOST, BOTH)
PEER = enroll_simulator_peer(BOOT, POLICY)
BASELINE = (
    b'[{"kind":"pfifo_fast","handle":"0:","root":true,"dev":"eth0","refcnt":2,"options":'
    b'{"bands":3,"multiqueue":false,"priomap":[1,2,2,2,1,2,0,0,1,1,1,1,1,1,1,1]}}]\n'
)


def link_frame(raw=BASELINE, *, boot=BOOT, peer=PEER, **overrides):
    record = {
        "version": 1, "world_sha256": boot.world.sha256, "peer_enrollment_sha256": peer.sha256,
        "link_policy_sha256": peer.link_policy_sha256, "ifindex": 7, "kernel_release": "7.0.0-18-generic",
        "tc_version": "7.0.0", "qdisc_sha256": sha256(raw).hexdigest(), "qdisc_base64": b64encode(raw).decode(),
    } | overrides
    return SIMULATOR_LINK_RECORD_PREFIX + canonical_json(record) + b"\n"


def ready_frame(boot=BOOT):
    return encode_simulator_readiness(
        boot.world, dns_udp=dns_reply(UDP_TRANSACTION), dns_tcp=dns_reply(TCP_TRANSACTION), http=http_reply(200),
    )


def read(prefix, *, boot=BOOT, peer=PEER):
    return find_paired_simulator_readiness(prefix, boot=boot, peer=peer)


class SimulatorPairedConsoleTests(unittest.TestCase):
    def test_decodes_exact_frame_emitted_by_guest_init_with_mocked_link_io(self):
        from chameleon import simulator_init

        observed = SimulatorNetemObservation(7, "7.0.0-18-generic", "7.0.0", None, "pfifo_fast", "0:", None, BASELINE)

        def read_record(name, _maximum):
            if name == simulator_init._PEER_ENROLLMENT:
                return PEER.canonical_json
            raise FileNotFoundError(name)

        with (
            patch.object(simulator_init, "_read_enrollment", return_value=BOOT.canonical_json),
            patch.object(simulator_init, "_read_boot_record", side_effect=read_record),
            patch.object(simulator_init, "configure_simulator_peer"),
            patch.object(simulator_init, "configure_simulator_netem", return_value=observed),
        ):
            emitted = simulator_init._configure_paired_boot(20.0).link_frame
        self.assertEqual(emitted, link_frame())
        result = read(emitted + ready_frame())
        self.assertEqual(result.link.raw_qdisc, observed.raw_qdisc)

    def test_retains_original_offsets_for_binary_chatter_and_serial_crlf(self):
        before = b"\xffboot chatter\r\n"
        between = b"provider stdout\n"
        after = b"last partial guest line"
        for ending in (b"\n", b"\r\n"):
            with self.subTest(ending=ending):
                link = link_frame()[:-1] + ending
                ready = ready_frame()[:-1] + ending
                prefix = before + link + between + ready + after
                result = read(prefix)
                self.assertIsInstance(result, PairedSimulatorConsoleReadiness)
                self.assertEqual((result.link.offset, result.link.length), (len(before), len(link)))
                self.assertEqual((result.service.offset, result.service.length), (len(before + link + between), len(ready)))
                self.assertEqual(prefix[result.link.offset:result.link.offset + result.link.length], link)
                self.assertEqual(prefix[result.service.offset:result.service.offset + result.service.length], ready)
                self.assertEqual(result.prefix_sha256, sha256(prefix).hexdigest())
                self.assertEqual(result.link.raw_qdisc, BASELINE)
                self.assertEqual(result.link.qdisc_sha256, sha256(BASELINE).hexdigest())
                self.assertEqual((result.link.ifindex, result.link.kernel_release, result.link.tc_version),
                                 (7, "7.0.0-18-generic", "7.0.0"))
                self.assertEqual((result.link.world_sha256, result.link.peer_enrollment_sha256, result.link.link_policy_sha256),
                                 (BOOT.world.sha256, PEER.sha256, POLICY.sha256))
                self.assertIsNone(result.link.observed_seed)
                self.assertEqual(result.service.readiness.world_sha256, BOOT.world.sha256)
                with self.assertRaises(FrozenInstanceError):
                    result.link.ifindex = 8

    def test_gates_readiness_on_full_lines_and_ignores_unanchored_markers(self):
        link, service = link_frame(), ready_frame()
        for waiting in (b"", b"embedded " + link + b"embedded " + service, link[:-1], link[:-1] + b"\r",
                        SIMULATOR_LINK_RECORD_PREFIX[:-1], link, link + SIMULATOR_READINESS_PREFIX[:-1],
                        link + service[:-1], link + service[:-1] + b"\r"):
            with self.subTest(length=len(waiting)):
                self.assertIsNone(read(waiting))
        with self.assertRaisesRegex(SimulatorPairedConsoleError, "precedes"):
            read(b"embedded " + link + service)

    def test_refuses_early_ready_and_duplicates_even_when_the_last_record_is_unfinished(self):
        link, service = link_frame(), ready_frame()
        for reversed_prefix in (service, service + link, SIMULATOR_READINESS_PREFIX, SIMULATOR_READINESS_PREFIX[:-1]):
            with self.subTest(length=len(reversed_prefix)), self.assertRaisesRegex(SimulatorPairedConsoleError, "precedes"):
                read(reversed_prefix)
        for duplicate in (link + link, link + SIMULATOR_LINK_RECORD_PREFIX[:-1], link + service + link):
            with self.subTest(length=len(duplicate)), self.assertRaisesRegex(SimulatorPairedConsoleError, "multiple link"):
                read(duplicate)
        for invalid in (link + service + SIMULATOR_READINESS_PREFIX[:-1], link + SIMULATOR_READINESS_PREFIX + b"{}\n"):
            with self.subTest(length=len(invalid)), self.assertRaisesRegex(SimulatorPairedConsoleError, "service readiness"):
                read(invalid)

    def test_refuses_wrong_hashes_or_mismatched_boot_and_sidecar_before_readiness(self):
        other_boot = enroll_simulator_boot(GHOST, replace(BOTH, dns_sha256="c" * 64))
        with self.assertRaisesRegex(SimulatorPairedConsoleError, "main boot record"):
            read(b"", boot=other_boot)
        for key in ("world_sha256", "peer_enrollment_sha256", "link_policy_sha256"):
            with self.subTest(key=key), self.assertRaisesRegex(SimulatorPairedConsoleError, "reviewed world or peer"):
                read(link_frame(**{key: "f" * 64}))
        with self.assertRaisesRegex(SimulatorPairedConsoleError, "qdisc digest"):
            read(link_frame(qdisc_sha256="f" * 64))

    def test_refuses_noncanonical_schema_and_invalid_metadata_before_readiness(self):
        link = link_frame()
        for broken in (link.replace(b'"version":1', b'"version":1,"version":1'),
                       link.replace(b'"version":1', b'"version": 1'), link.replace(b'\n', b'\r\r\n'),
                       SIMULATOR_LINK_RECORD_PREFIX[:-1] + b"\n", SIMULATOR_READINESS_PREFIX[:-1] + b"\n",
                       link_frame(version=True), link_frame(version=2), link_frame(extra="unknown")):
            with self.subTest(broken=broken[-40:]), self.assertRaises(SimulatorPairedConsoleError):
                read(broken)
        for fields in ({"ifindex": 0}, {"ifindex": True}, {"ifindex": 2**31}, {"ifindex": "7"},
                       {"kernel_release": "7.0 0"}, {"kernel_release": "7" * 129},
                       {"tc_version": "iproute2-7.0.0"}, {"tc_version": "7" * 49}):
            with self.subTest(fields=fields), self.assertRaisesRegex(SimulatorPairedConsoleError, "metadata"):
                read(link_frame(**fields))

    def test_refuses_overlong_records_noncanonical_base64_and_exhausted_prefix(self):
        for encoding in ("AB==", "@@@=", "YQ==\n", "é", "", 23):
            with self.subTest(encoding=encoding), self.assertRaisesRegex(SimulatorPairedConsoleError, "encoding"):
                read(link_frame(qdisc_base64=encoding))
        with self.assertRaisesRegex(SimulatorPairedConsoleError, "encoding"):
            read(link_frame(b"x" * 8193))
        with self.assertRaisesRegex(SimulatorPairedConsoleError, "link record exceeds"):
            read(SIMULATOR_LINK_RECORD_PREFIX + b"X" * MAX_SIMULATOR_LINK_RECORD_BYTES)
        with self.assertRaisesRegex(SimulatorPairedConsoleError, "before readiness"):
            read(b"x" * MAX_SIMULATOR_STARTUP_BYTES)
        for badly_bounded in (bytearray(link_frame()), b"x" * (MAX_SIMULATOR_STARTUP_BYTES + 1)):
            with self.subTest(length=len(badly_bounded)), self.assertRaisesRegex(SimulatorPairedConsoleError, "bounded"):
                read(badly_bounded)

    def test_rechecks_unshaped_qdisc_instead_of_accepting_a_matching_raw_digest(self):
        for wrong in (BASELINE.replace(b'"eth0"', b'"eth1"'), BASELINE.replace(b'"bands":3', b'"bands":2'),
                      BASELINE.replace(b'"bands":3', b'"bands":3,"bands":3'), b"[]"):
            with self.subTest(qdisc=wrong), self.assertRaisesRegex(SimulatorPairedConsoleError, "qdisc readback"):
                read(link_frame(wrong))

    def test_rechecks_shaped_qdisc_effective_values_against_the_compiled_world(self):
        slow = load_world(Path(__file__).resolve().parents[1] / "examples" / "slow-internet.v1.json")
        boot = enroll_simulator_boot(slow, BOTH)
        peer = enroll_simulator_peer(boot, POLICY)
        raw = (
            b'[{"kind":"netem","handle":"1:","root":true,"options":{"limit":1000,"ecn":false,"gap":0,"seed":1,'
            b'"delay":{"delay":0.15,"jitter":0,"correlation":0},"loss-random":{"loss":0.05,"correlation":0}}}]\n'
        )
        outcome = read(link_frame(raw, boot=boot, peer=peer) + ready_frame(boot), boot=boot, peer=peer)
        self.assertEqual((outcome.link.raw_qdisc, outcome.link.observed_seed), (raw, 1))
        for changed in (BASELINE, raw.replace(b"0.15", b"0.25"), raw.replace(b"0.05", b"0.10"),
                        raw.replace(b'"seed":1', b'"seed":2'), raw.replace(b'"limit":1000', b'"limit":2000')):
            with self.subTest(qdisc=changed), self.assertRaisesRegex(SimulatorPairedConsoleError, "qdisc readback"):
                read(link_frame(changed, boot=boot, peer=peer), boot=boot, peer=peer)
