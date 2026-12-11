# SPDX-License-Identifier: GPL-3.0-or-later

from base64 import b64encode
from dataclasses import replace
from hashlib import sha256
import json
import unittest

from chameleon.evidence_manifest import canonical_json
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.paired_qdisc_console import (
    MAX_PAIRED_QDISC_CONSOLE_BYTES, MAX_PAIRED_QDISC_RECORD_BYTES, MAX_PAIRED_QDISC_WINDOW_NS, PAIRED_QDISC_RECORD_PREFIX,
    QDISC_SAMPLE_MAX_BRACKET_NS, PairedQdiscConsoleError, encode_paired_qdisc_sample, verify_paired_qdisc_console,
)
from chameleon.qdisc_statistics import QdiscCounterDelta
from chameleon.simulation import compile_simulation
from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_netem import SimulatorNetemObservation
from chameleon.simulator_peer_enrollment import enroll_simulator_peer
from chameleon.simulator_qdisc_sample import SimulatorQdiscSample
from chameleon.worlds import validate_world
from test_simulator_boot import BOTH, GHOST
from test_simulator_link import POLICY
from test_simulator_paired_console import BASELINE, BOOT, PEER, link_frame, ready_frame


_NAMESPACE = NetworkNamespaceIdentity(boot_id="842cdc07-cc4b-4c27-8dbd-467426e5f4b3", device=7, inode=31)
_OBSERVATION = SimulatorNetemObservation(7, "7.0.0-18-generic", "7.0.0", None, "pfifo_fast", "0:", None, BASELINE)


def _listing(settings, *, bytes_count=0, packets=0, drops=0, **changes):
    listing = json.loads(settings)
    listing[0].update({"bytes": bytes_count, "packets": packets, "drops": drops, "overlimits": 0, "requeues": 0,
                       "backlog": 0, "qlen": 0} | changes)
    return canonical_json(listing) + b"\n"


def _record_with(record, **changes):
    data = json.loads(record[len(PAIRED_QDISC_RECORD_PREFIX):])
    return PAIRED_QDISC_RECORD_PREFIX + canonical_json(data | changes) + b"\n"


def _record_listing(record, listing):
    return _record_with(record, qdisc_sha256=sha256(listing).hexdigest(), qdisc_base64=b64encode(listing).decode("ascii"))


class PairedQdiscConsoleTests(unittest.TestCase):
    def setUp(self):
        self.before = SimulatorQdiscSample(_NAMESPACE, 1_000, 1_010, _listing(BASELINE, bytes_count=100, packets=1, drops=2))
        self.after = SimulatorQdiscSample(_NAMESPACE, 1_110, 1_130, _listing(BASELINE, bytes_count=500, packets=5, drops=3))
        self.link = link_frame()
        self.ready = ready_frame()
        self.first = encode_paired_qdisc_sample("before", boot=BOOT, peer=PEER, observation=_OBSERVATION, sample=self.before)
        self.last = encode_paired_qdisc_sample("after", boot=BOOT, peer=PEER, observation=_OBSERVATION, sample=self.after)
        self.startup = self.link + self.first + self.ready

    def verify(self, console, *, startup=None, **options):
        if startup is None:
            startup = self.startup
        return verify_paired_qdisc_console(console, startup_prefix=startup, **({"boot": BOOT, "peer": PEER} | options))

    def test_round_trip_preserves_original_serial_records_and_guest_monotonic_bounds(self):
        chatter = b"\xff kernel boot\r\n"
        first = self.first[:-1] + b"\r\n"
        last = self.last[:-1] + b"\r\n"
        startup = chatter + self.link + first + self.ready + b"provider diagnostics\n"
        full = startup + chatter + last + b"trailing guest bytes without a newline"
        observation = self.verify(full, startup=startup, artifact_id="simulator-serial")
        self.assertEqual(observation.delta, QdiscCounterDelta(400, 4, 1))
        for sample, readback, line, offset, phase in (
            (self.before, observation.before, first, len(chatter + self.link), "before"),
            (self.after, observation.after, last, len(startup + chatter), "after"),
        ):
            self.assertEqual((readback.phase, readback.namespace, readback.before_ns, readback.after_ns),
                             (phase, sample.namespace, sample.before_ns, sample.after_ns))
            self.assertEqual((readback.raw_qdisc, readback.qdisc_sha256), (sample.raw_qdisc, sha256(sample.raw_qdisc).hexdigest()))
            self.assertEqual((readback.raw_ref.artifact_id, readback.offset, readback.length), ("simulator-serial", offset, len(line)))
            self.assertEqual(full[readback.offset:readback.offset + readback.length], line)

    def test_requires_original_startup_and_both_samples_in_the_enrolled_order(self):
        for raw, startup in (
            (self.link + self.ready + self.first + self.last, self.link + self.ready + self.first),
            (self.first + self.link + self.ready + self.last, self.first + self.link + self.ready),
            (self.startup + self.last + b"end\n", self.startup + self.last),
            (self.link + self.ready + self.last, self.link + self.ready),
            (self.startup + self.last + self.link, self.startup),
        ):
            with self.subTest(raw_bytes=len(raw), startup_bytes=len(startup)), self.assertRaises(PairedQdiscConsoleError):
                self.verify(raw, startup=startup)
        changed = b"x" + self.startup[1:] + self.last
        with self.assertRaisesRegex(PairedQdiscConsoleError, "preserve its original startup prefix"):
            self.verify(changed)

    def test_refuses_duplicate_malformed_and_truncated_markers_at_any_point(self):
        for appended in (
            self.last, self.first, self.last[:-1], PAIRED_QDISC_RECORD_PREFIX[:-3],
            PAIRED_QDISC_RECORD_PREFIX.replace(b"V1", b"V2") + b"{}\n",
            PAIRED_QDISC_RECORD_PREFIX + b"x" * MAX_PAIRED_QDISC_RECORD_BYTES + b"\n",
            b"unexpected embedded " + PAIRED_QDISC_RECORD_PREFIX + b"{}\n",
            self.last.replace(b'"version":1', b'"version":1,"version":1'),
        ):
            with self.subTest(appended=appended[:65]), self.assertRaises(PairedQdiscConsoleError):
                self.verify(self.startup + self.last + appended)
        for console in (self.startup + self.last + b"x" * MAX_PAIRED_QDISC_CONSOLE_BYTES, bytearray(self.startup + self.last)):
            with self.assertRaises(PairedQdiscConsoleError):
                self.verify(console)

    def test_refuses_changed_identity_brackets_listing_and_counters(self):
        for changes in (
            {"world_sha256": "0" * 64}, {"peer_enrollment_sha256": "0" * 64}, {"link_policy_sha256": "0" * 64},
            {"ifindex": 8}, {"ifindex": 7.0}, {"kernel_release": "7.0.0-19-generic"}, {"tc_version": "7.0.1"},
            {"namespace": {"boot_id": _NAMESPACE.boot_id, "device": 7, "inode": 32}},
            {"namespace": {"boot_id": _NAMESPACE.boot_id, "device": 7, "inode": True}},
            {"after_ns": self.after.before_ns + QDISC_SAMPLE_MAX_BRACKET_NS + 1}, {"after_ns": True},
            {"before_ns": 1_009, "after_ns": 1_012},
            {"before_ns": self.before.before_ns + MAX_PAIRED_QDISC_WINDOW_NS, "after_ns": self.before.before_ns + MAX_PAIRED_QDISC_WINDOW_NS + 1},
            {"qdisc_sha256": "0" * 64}, {"qdisc_base64": "AB=="}, {"extra": "unreviewed"},
        ):
            with self.subTest(changes=changes), self.assertRaises(PairedQdiscConsoleError):
                self.verify(self.startup + _record_with(self.last, **changes))
        for listing in (
            _listing(BASELINE, bytes_count=90, packets=1, drops=3),
            _listing(BASELINE, bytes_count=500, packets=5, drops=3, qlen=1),
            _listing(BASELINE, bytes_count=500, packets=5, drops=3).replace(b"pfifo_fast", b"netem"),
        ):
            with self.subTest(listing=listing), self.assertRaises(PairedQdiscConsoleError):
                self.verify(self.startup + _record_listing(self.last, listing))

    def test_delay_only_shape_requires_the_same_observed_seed_as_startup(self):
        settings = GHOST.settings()
        settings["name"] = "custom"
        settings["network"]["latency_ms"] = 150
        world = validate_world(settings)
        boot = enroll_simulator_boot(world, BOTH)
        peer = enroll_simulator_peer(boot, POLICY)
        scheduler = canonical_json([{"kind": "netem", "handle": "1:", "root": True, "options": {
            "limit": 1000, "ecn": False, "gap": 0, "seed": 12, "delay": {"delay": 0.15, "jitter": 0, "correlation": 0},
        }}]) + b"\n"
        observation = replace(_OBSERVATION, plan=compile_simulation(world).netem, qdisc_kind="netem", qdisc_handle="1:",
                              observed_seed=12, raw_qdisc=scheduler)
        before, after = replace(self.before, raw_qdisc=_listing(scheduler)), replace(self.after, raw_qdisc=_listing(scheduler, drops=3))
        first = encode_paired_qdisc_sample("before", boot=boot, peer=peer, observation=observation, sample=before)
        last = encode_paired_qdisc_sample("after", boot=boot, peer=peer, observation=observation, sample=after)
        startup = link_frame(scheduler, boot=boot, peer=peer) + first + ready_frame(boot)
        result = self.verify(startup + last, startup=startup, boot=boot, peer=peer)
        self.assertEqual((result.before.counters.seed, result.after.counters.seed, result.delta.drops), (12, 12, 3))
        changed = after.raw_qdisc.replace(b'"seed":12', b'"seed":13')
        with self.assertRaisesRegex(PairedQdiscConsoleError, "seed differs"):
            self.verify(startup + _record_listing(last, changed), startup=startup, boot=boot, peer=peer)
        with self.assertRaisesRegex(PairedQdiscConsoleError, "seed differs"):
            encode_paired_qdisc_sample("after", boot=boot, peer=peer, observation=observation,
                                       sample=replace(after, raw_qdisc=changed))
