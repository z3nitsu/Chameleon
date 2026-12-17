# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise interruption qualification with offline TAP frames and enrolled worlds."""

from dataclasses import replace
from hashlib import sha256
import unittest

from chameleon.config import ConfigurationError
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256, NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256
from chameleon.packet_capture_pcap import MAX_MANAGED_PCAP_RECORDS, PacketCapturePcap
from chameleon.packet_socket_observation import PacketSocketAbsence, PacketSocketExclusivity, PacketSocketIdentity
from chameleon.paired_dns_capture_evidence import PairedPacketPrefix
from chameleon.pcap import PcapIssue
from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_peer_enrollment import enroll_simulator_peer
from chameleon.worlds import load_world
from fixtures.network_smoke import DNS_HEADER, DNS_QUESTION
from chameleon.paired_interruption_prefix import verify_interrupted_exchange, verify_reference_exchange
from test_paired_dns_capture_evidence import RUN, auxdata, capture, envelope
from test_paired_dns_measurement import udp_checksum_frame
import test_paired_idle_preflight as idle_fixture
from test_pcap import frame
from test_simulator_boot import BOTH, BROKEN, EXAMPLES, HTTP_ONLY
from test_simulator_dns import A_RECORD, NS_RECORD, SOA_RECORD, TRANSACTION, response


def packet(payload, *, reply=False, form="partial", **fields):
    raw = frame(payload, response=reply, **fields)
    if reply:
        raw = raw[6:12] + raw[:6] + raw[12:]
    return udp_checksum_frame(raw, form)


def query(transaction=TRANSACTION):
    return DNS_HEADER.pack(transaction, 0, 1, 0, 0, 0) + DNS_QUESTION


def enrolled_world(lab, world, pins=BOTH):
    simulator = lab.simulator
    boot = enroll_simulator_boot(world, pins)
    peer = enroll_simulator_peer(boot, simulator.topology.link)
    digest = sha256(boot.canonical_json + peer.canonical_json).hexdigest()
    image = replace(simulator.image, enrollment_sha256=boot.sha256, peer_enrollment_sha256=peer.sha256,
                    archive_sha256=digest)
    paths = replace(simulator.boot, initrd=replace(simulator.boot.initrd, sha256=digest))
    simulator = replace(simulator, simulator_boot=boot, peer_enrollment=peer, image=image, boot=paths)
    return replace(lab, simulator=simulator, analysis=replace(lab.analysis, peer_boot=paths))


class PairedInterruptionPrefixTests(unittest.TestCase):
    def setUp(self):
        fixture = idle_fixture.PairedIdlePreflightTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.legacy = fixture.lab
        analysis = self.legacy.analysis
        image = replace(analysis.image, fixture_sha256=NETWORK_SMOKE_FILES_FIXTURE_SHA256)
        self.lab = replace(self.legacy, analysis=replace(analysis, image=image))
        topology = self.lab.analysis.topology
        identity = PacketSocketIdentity(ifindex=topology.analysis_ifindex, inode=12345, uid=1000)
        self.before = PacketSocketExclusivity(topology.namespace, 100, 110, identity)
        self.request = packet(query())
        self.answer = response(answers=(A_RECORD,), authorities=(NS_RECORD,))
        self.reply = packet(self.answer, reply=True)
        self.sample = self.prefix(self.request, self.reply)

    def prefix(self, *frames, status=9, before=None):
        before = before or self.before
        return PairedPacketPrefix(
            run_id=RUN, before=before, after=replace(before, before_ns=120, after_ns=130),
            packet_records=len(frames), pcap=capture(*frames).to_bytes(), include_tcp=False, limit=None,
            packet_auxdata=tuple(auxdata(item, status) for item in frames),
        )

    def refuse(self, prefix, **options):
        with self.assertRaises(ConfigurationError):
            verify_interrupted_exchange(prefix, **({"lab": self.lab, "run_id": RUN} | options))

    def test_accepts_fixture_wire_with_variable_id_port_and_offload_without_promoting_prefix(self):
        for transaction, port, form, status in ((0, 51023, "partial", 9), (65535, 44009, "full", 129),
                                                (TRANSACTION, 35791, "partial", 1)):
            with self.subTest(transaction=transaction, form=form):
                answer = response(transaction=transaction, answers=(A_RECORD,), authorities=(NS_RECORD,))
                prefix = self.prefix(packet(query(transaction), client_port=port, form=form),
                                     packet(answer, client_port=port, form=form, reply=True), status=status)
                original = prefix.pcap, prefix.metadata_bytes
                self.assertIsNone(verify_interrupted_exchange(prefix, lab=self.lab, run_id=RUN))
                self.assertEqual((prefix.pcap, prefix.metadata_bytes), original)
                self.assertIn(b'"capture_completeness":"incomplete"', prefix.metadata_bytes)
                self.assertNotIn(b"kernel_packets", prefix.metadata_bytes)

    def test_prefix_and_closed_reference_must_fit_their_own_execution_windows(self):
        end = self.before.before_ns + self.lab.run_spec.timeout_seconds * 1_000_000_000
        last = replace(self.sample.after, before_ns=end - 10, after_ns=end)
        verify_interrupted_exchange(replace(self.sample, after=last), lab=self.lab, run_id=RUN)
        with self.assertRaisesRegex(ConfigurationError, "execution"):
            verify_interrupted_exchange(
                replace(self.sample, after=replace(last, after_ns=end + 1)), lab=self.lab, run_id=RUN,
            )

        closed = PacketSocketAbsence(self.before.namespace, end - 10, end)
        reference = envelope(
            capture(self.request, self.reply), before=self.before, after=self.sample.after, closed=closed,
            packet_auxdata=self.sample.packet_auxdata,
        )
        verify_reference_exchange(reference, self.lab)
        with self.assertRaisesRegex(ConfigurationError, "unretained"):
            verify_reference_exchange(replace(reference, kernel_packets=reference.packet_records + 1), self.lab)
        with self.assertRaisesRegex(ConfigurationError, "execution"):
            verify_reference_exchange(replace(reference, closed=replace(closed, after_ns=end + 1)), self.lab)

    def test_response_must_match_the_enrolled_world(self):
        broken = enrolled_world(self.lab, BROKEN)
        negative = response(flags=0x8403, authorities=(SOA_RECORD,))
        prefix = self.prefix(self.request, packet(negative, reply=True))
        self.assertIsNone(verify_interrupted_exchange(prefix, lab=broken, run_id=RUN))
        self.refuse(prefix)
        self.refuse(self.sample, lab=broken)
        self.refuse(self.sample, lab=enrolled_world(self.lab, HTTP_ONLY, replace(BOTH, dns_sha256=None)))
        self.refuse(self.sample, lab=enrolled_world(self.lab, load_world(EXAMPLES / "dns-full-loss.v1.json")))

    def test_requires_the_selected_ordinary_v2_run_and_its_analysis_tap(self):
        analysis = self.lab.analysis
        measurement = replace(analysis, image=replace(analysis.image, fixture_sha256=NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256))
        for lab in (None, self.legacy, replace(self.lab, analysis=measurement)):
            self.refuse(self.sample, lab=lab)
        for run in (None, True, "b" * 32):
            self.refuse(self.sample, run_id=run)
        for before in (
            replace(self.before, namespace=replace(self.before.namespace, inode=999)),
            replace(self.before, identity=replace(self.before.identity, ifindex=999)),
        ):
            self.refuse(self.prefix(self.request, self.reply, before=before))

    def test_requires_exactly_one_exchange_in_a_dns_only_unlimited_prefix(self):
        self.refuse(envelope(capture(self.request, self.reply)))
        self.refuse(replace(self.sample, include_tcp=True))
        at_limit = self.prefix(*([self.request] * MAX_MANAGED_PCAP_RECORDS))
        self.refuse(replace(at_limit, limit=PcapIssue.RECORD_LIMIT))
        for frames in ((self.request,), (self.reply, self.request), (self.request, self.request),
                       (self.reply, self.reply), (self.request, self.reply, self.reply)):
            self.refuse(self.prefix(*frames))
        backwards = PacketCapturePcap()
        backwards.append(self.request, seconds=100, nanoseconds=123)
        backwards.append(self.reply, seconds=100, nanoseconds=122)
        self.refuse(replace(self.sample, pcap=backwards.to_bytes()))

    def test_rejects_peer_substitution_and_unpaired_udp_ports(self):
        for field in ({"client_ip": b"\xc0\x00\x02\x03"}, {"server_ip": b"\xc0\x00\x02\x03"},
                      {"client_port": 53001}, {"service_port": 5353}):
            self.refuse(self.prefix(self.request, packet(self.answer, reply=True, **field)))
        self.refuse(self.prefix(b"\x04" + self.request[1:], self.reply))
        self.refuse(self.prefix(self.request, self.reply[:6] + b"\x04" + self.reply[7:]))

    def test_rejects_bad_ipv4_and_missing_or_incorrect_udp_checksums(self):
        for index in (24, 40):
            corrupt = self.request[:index] + bytes((self.request[index] ^ 1,)) + self.request[index + 1:]
            self.refuse(self.prefix(corrupt, self.reply))
        self.refuse(self.prefix(self.request, packet(self.answer, reply=True, form="omitted")))
        self.refuse(self.prefix(self.request, self.reply + b"\xff"))

    def test_offload_seed_cannot_substitute_for_exact_dns_validation(self):
        for payload in (query() + b"\0", query().replace(b"fixture", b"Fixture"),
                        DNS_HEADER.pack(TRANSACTION, 0x100, 1, 0, 0, 0) + DNS_QUESTION):
            self.refuse(self.prefix(packet(payload), self.reply))
        for payload in (
            response(transaction=TRANSACTION + 1, answers=(A_RECORD,)),
            response(flags=0x8000, answers=(A_RECORD,)), response(answers=()),
            response(answers=(A_RECORD[:-1] + b"\x03",)), response(answers=(A_RECORD, A_RECORD)),
            self.answer.replace(b"fixture", b"Fixture"), self.answer + b"\0",
        ):
            self.refuse(self.prefix(self.request, packet(payload, reply=True)))
