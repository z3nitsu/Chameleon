# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from struct import pack
import unittest
from unittest.mock import patch

from chameleon import qemu_resource_capture
from chameleon.events import ClockBasis, EventType, ResourceSample
from chameleon.paired_resource_evidence import (
    MAX_PAIRED_RESOURCE_BYTES, PAIRED_RESOURCE_COLLECTORS, PAIRED_RESOURCE_KIND,
    PairedResourceCapture, PairedResourceEvidenceError, encode_paired_resources, normalize_paired_resources,
    read_paired_resources,
)
from chameleon.qemu_resource_capture import (
    MAX_QEMU_RESOURCE_SAMPLES, MAX_QEMU_RESOURCE_STAT_BYTES, QEMU_RESOURCE_CLOCK_DOMAIN, encode_qemu_resource_capture,
)
from test_qemu_resource_capture import PID, RUN, START, frame, observation


DEPLOYMENT = "ca" * 32
ANALYSIS = PID, START
SIMULATOR = PID + 1, START + 1
ARTIFACT = f"{PAIRED_RESOURCE_KIND}-analysis"


def envelope(analysis: bytes, simulator: bytes, *, a=ANALYSIS, s=SIMULATOR) -> bytes:
    return pack(
        ">8s16s32sIQIQII", b"CHAMQRP1", bytes.fromhex(RUN), bytes.fromhex(DEPLOYMENT),
        *a, *s, len(analysis), len(simulator),
    ) + analysis + simulator


def saved(capture: bytes, **scope) -> PairedResourceCapture:
    return read_paired_resources(capture, **({"run_id": RUN, "deployment_sha256": DEPLOYMENT} | scope))


class PairedResourceEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.analysis = ((100, observation()), (200, observation(user=32, system=8, rss=280)))
        self.simulator = ((150, observation(pid=SIMULATOR[0], start=SIMULATOR[1], user=7, system=3, rss=15)),)
        self.capture = PairedResourceCapture(RUN, DEPLOYMENT, ANALYSIS, SIMULATOR, self.analysis, self.simulator)
        self.analysis_bytes, self.simulator_bytes = (
            encode_qemu_resource_capture(samples, experiment_id=RUN) for samples in (self.analysis, self.simulator)
        )

    def test_combined_bytes_and_role_locators_match_the_original_inner_records(self):
        encoded = encode_paired_resources(self.capture)
        self.assertEqual(encoded, envelope(self.analysis_bytes, self.simulator_bytes))
        self.assertEqual(saved(encoded), self.capture)
        self.assertEqual(encode_paired_resources(saved(encoded)), encoded)
        events = normalize_paired_resources(self.capture, experiment_id=RUN, artifact_id=ARTIFACT)
        a, s = PAIRED_RESOURCE_COLLECTORS
        self.assertEqual([event.collector for event in events], [a, a, s])
        self.assertEqual([event.source_sequence for event in events], [1, 2, 1])
        self.assertEqual([event.event_id for event in events], [f"{a.id}-1", f"{a.id}-2", f"{s.id}-1"])
        self.assertEqual([event.observed_at.timestamp for event in events], [100, 200, 150])
        self.assertEqual([event.payload for event in events], [
            ResourceSample("host", None, 370_000_000, 287 * 4096, None, None),
            ResourceSample("host", None, 400_000_000, 280 * 4096, None, None),
            ResourceSample("host", None, 100_000_000, 15 * 4096, None, None),
        ])
        for event, (timestamp, observed) in zip(events, self.analysis + self.simulator, strict=True):
            ref = event.raw_ref
            self.assertEqual(event.experiment_id, RUN)
            self.assertIs(event.event_type, EventType.RESOURCE_SAMPLE)
            self.assertIs(event.observed_at.basis, ClockBasis.MONOTONIC)
            self.assertEqual(event.observed_at.clock_domain, QEMU_RESOURCE_CLOCK_DOMAIN)
            self.assertEqual(ref.artifact_id, ARTIFACT)
            self.assertEqual(encoded[ref.offset:ref.offset + ref.length], frame(timestamp, observed))

    def test_read_parses_each_stat_record_once_without_constructing_events(self):
        encoded = encode_paired_resources(self.capture)
        with (
            patch.object(qemu_resource_capture, "_observation", wraps=qemu_resource_capture._observation) as parse,
            patch.object(qemu_resource_capture.Event, "from_mapping", side_effect=AssertionError("read built an event")),
        ):
            self.assertEqual(saved(encoded), self.capture)
        self.assertEqual(parse.call_count, len(self.analysis) + len(self.simulator))

    def test_either_role_can_be_encoded_alone_with_both_generation_pins(self):
        for role, empty_field, first, second in (
            (0, "simulator_samples", self.analysis_bytes, b""), (1, "analysis_samples", b"", self.simulator_bytes),
        ):
            with self.subTest(role=role):
                capture = replace(self.capture, **{empty_field: ()})
                encoded = encode_paired_resources(capture)
                self.assertEqual(encoded, envelope(first, second))
                self.assertEqual(saved(encoded), capture)
                self.assertEqual((capture.analysis_generation, capture.simulator_generation), (ANALYSIS, SIMULATOR))
                events = normalize_paired_resources(capture, experiment_id=RUN, artifact_id=ARTIFACT)
                self.assertEqual({event.collector for event in events}, {PAIRED_RESOURCE_COLLECTORS[role]})
                ref = events[0].raw_ref
                self.assertEqual(encoded[ref.offset:ref.offset + ref.length], (first or second)[25:25 + ref.length])

    def test_rejects_wrong_scope_or_artifact_id(self):
        raw = encode_paired_resources(self.capture)
        for scope in ({"run_id": "e" * 32}, {"deployment_sha256": "e" * 64}, {"deployment_sha256": DEPLOYMENT.upper()}):
            with self.subTest(scope=scope), self.assertRaises(PairedResourceEvidenceError):
                saved(raw, **scope)
        for experiment, artifact in (("e" * 32, ARTIFACT), (RUN, "../trace")):
            with self.subTest(experiment=experiment, artifact=artifact), self.assertRaises(PairedResourceEvidenceError):
                normalize_paired_resources(self.capture, experiment_id=experiment, artifact_id=artifact)

    def test_refuses_swapped_sections_corrupted_records_and_invalid_extents(self):
        raw = encode_paired_resources(self.capture)
        for changed in (
            raw[:-1], raw + b"\n", b"?" + raw[1:], bytearray(raw), envelope(b"", b""),
            envelope(self.simulator_bytes, self.analysis_bytes), envelope(self.analysis_bytes, self.simulator_bytes, a=(PID, START + 1)),
            envelope(self.analysis_bytes, self.simulator_bytes, s=(PID, START + 1)),
            envelope(b"X" + self.analysis_bytes[1:], self.simulator_bytes),
            envelope(self.analysis_bytes[:25], self.simulator_bytes), b"x" * (MAX_PAIRED_RESOURCE_BYTES + 1),
        ):
            with self.subTest(size=len(changed)), self.assertRaises(PairedResourceEvidenceError):
                saved(changed)

    def test_refuses_unobserved_or_inconsistent_typed_captures(self):
        for fields in (
            {"analysis_samples": (), "simulator_samples": ()}, {"analysis_generation": (True, START)},
            {"simulator_generation": (PID, START + 1)}, {"simulator_samples": self.analysis},
            {"analysis_samples": self.analysis * MAX_QEMU_RESOURCE_SAMPLES},
            {"analysis_samples": ((100, observation(page=65536)),)},
        ):
            with self.subTest(fields=fields.keys()), self.assertRaises(PairedResourceEvidenceError):
                replace(self.capture, **fields)
        first, second = self.analysis
        lower_cpu = (second[0], observation(user=30))
        for bad in ((second, first), (first, lower_cpu), ((first[0], replace(first[1], user_ticks=90)),)):
            with self.subTest(samples=len(bad)), self.assertRaises(PairedResourceEvidenceError):
                encode_paired_resources(replace(self.capture, analysis_samples=bad))

    def test_exact_maximum_round_trips_both_roles(self):
        roles = []
        for pid, start in (ANALYSIS, SIMULATOR):
            base = observation(pid=pid, start=start, comm=b"")
            largest = observation(pid=pid, start=start, comm=b"x" * (MAX_QEMU_RESOURCE_STAT_BYTES - len(base.raw_stat)))
            self.assertEqual(len(largest.raw_stat), MAX_QEMU_RESOURCE_STAT_BYTES)
            roles.append(tuple((timestamp, largest) for timestamp in range(MAX_QEMU_RESOURCE_SAMPLES)))
        capture = replace(self.capture, analysis_samples=roles[0], simulator_samples=roles[1])
        raw = encode_paired_resources(capture)
        self.assertEqual(len(raw), MAX_PAIRED_RESOURCE_BYTES)
        self.assertEqual(saved(raw), capture)
