# SPDX-License-Identifier: GPL-3.0-or-later

import unittest
from dataclasses import replace
from struct import pack

from chameleon.events import MAX_COUNTER, ClockBasis, EventType, ResourceSample
from chameleon.qemu_resource_capture import (
    MAX_QEMU_RESOURCE_CAPTURE_BYTES,
    MAX_QEMU_RESOURCE_SAMPLES,
    MAX_QEMU_RESOURCE_STAT_BYTES,
    QEMU_RESOURCE_CLOCK_DOMAIN,
    QEMU_RESOURCE_COLLECTOR,
    QemuResourceCaptureError,
    encode_qemu_resource_capture,
    normalize_qemu_resource_capture,
)
from chameleon.qemu_resources import StatByteRange, _parse_stat


RUN = "0123456789abcdef" * 2
ARTIFACT = "qemu-resource-samples"
PID, START, HZ, PAGE = 872, 8413, 100, 4096
HEADER = b"CHAMQRC1" + bytes.fromhex(RUN)
RECORD_FMT = ">IQIIQH"


def observation(*, pid=PID, start=START, rate=HZ, page=PAGE, user=31, system=6, rss=287, comm=b"qemu ) task\n\xff"):
    fields = {14: user, 15: system, 16: 50, 17: 31, 20: 2, 22: start, 24: rss, 43: 11}
    tail = b" ".join(str(fields.get(number, 0)).encode("ascii") for number in range(4, 53))
    raw = f"{pid} (".encode("ascii") + comm + b") S " + tail + b"\n"
    return _parse_stat(raw, pid=pid, start_ticks=start, clock_ticks_per_second=rate, page_size_bytes=page)


def frame(timestamp, sample, *, length=None, pid=None, rate=None, page=None):
    return pack(RECORD_FMT, sample.pid if pid is None else pid, sample.start_ticks,
                sample.clock_ticks_per_second if rate is None else rate, sample.page_size_bytes if page is None else page,
                timestamp, len(sample.raw_stat) if length is None else length) + sample.raw_stat


def capture(*samples):
    return encode_qemu_resource_capture(samples, experiment_id=RUN)


def normalize(raw, **options):
    return normalize_qemu_resource_capture(raw, **({"experiment_id": RUN, "artifact_id": ARTIFACT} | options))


class QemuResourceCaptureTests(unittest.TestCase):
    def test_deterministic_bytes_and_whole_record_references(self):
        first = observation(user=31, system=6, rss=287)
        second = observation(user=32, system=8, rss=0)
        first_raw, second_raw = frame(123, first), frame(456, second)
        expected = HEADER + b"\x02" + first_raw + second_raw

        encoded = capture((123, first), (456, second))
        self.assertEqual(encoded, expected)
        self.assertEqual(encoded, encode_qemu_resource_capture(iter(((123, first), (456, second))), experiment_id=RUN))
        events = normalize(encoded, source_sequence_start=9)
        self.assertEqual([event.event_id for event in events], ["host-qemu-stat-9", "host-qemu-stat-10"])
        self.assertEqual([event.source_sequence for event in events], [9, 10])
        self.assertEqual([event.payload for event in events], [
            ResourceSample("host", None, 370_000_000, 287 * PAGE, None, None),
            ResourceSample("host", None, 400_000_000, 0, None, None),
        ])
        self.assertEqual([event.observed_at.timestamp for event in events], [123, 456])
        for event, record, offset in zip(events, (first_raw, second_raw), (len(HEADER) + 1, len(HEADER) + 1 + len(first_raw))):
            self.assertEqual(event.experiment_id, RUN)
            self.assertIs(event.event_type, EventType.RESOURCE_SAMPLE)
            self.assertEqual(event.collector, QEMU_RESOURCE_COLLECTOR)
            self.assertIs(event.observed_at.basis, ClockBasis.MONOTONIC)
            self.assertEqual(event.observed_at.clock_domain, QEMU_RESOURCE_CLOCK_DOMAIN)
            self.assertEqual((event.raw_ref.artifact_id, event.raw_ref.offset, event.raw_ref.length), (ARTIFACT, offset, len(record)))
            self.assertEqual(encoded[offset:offset + event.raw_ref.length], record)
            self.assertNotIn("pid", event.to_dict()["payload"])

    def test_converts_observed_units_and_allows_quantized_cpu_ties(self):
        first = observation(rate=3, page=65536, user=1, system=1, rss=1)
        second = observation(rate=3, page=65536, user=1, system=1, rss=2)
        events = normalize(capture((0, first), (1, second)))
        self.assertEqual([event.payload.cpu_time_ns for event in events], [666_666_666, 666_666_666])
        self.assertEqual([event.payload.memory_bytes for event in events], [65536, 131072])

    def test_requires_exact_run_artifact_and_source_sequence(self):
        sample = observation()
        raw = capture((3, sample), (4, sample))
        for options in (
            {"experiment_id": "f" * 32}, {"experiment_id": "bad"}, {"artifact_id": "../artifact"},
            {"source_sequence_start": MAX_COUNTER}, {"source_sequence_start": 0}, {"source_sequence_start": True},
        ):
            with self.subTest(options=options), self.assertRaises(QemuResourceCaptureError):
                normalize(raw, **options)
        self.assertEqual(normalize(capture((3, sample)), source_sequence_start=MAX_COUNTER)[0].source_sequence, MAX_COUNTER)
        with self.assertRaises(QemuResourceCaptureError):
            encode_qemu_resource_capture(((3, sample),), experiment_id="x" * 32)

    def test_rejects_absent_overrun_truncated_and_trailing_bytes(self):
        sample = observation()
        good = capture((1, sample))
        for value in (
            b"", bytearray(good), good[:24], good[:26], good[:-1], good + b"\n", b"!" + good[1:],
            HEADER + b"\x00", HEADER + b"\x02" + frame(1, sample), HEADER + b"\x41" + frame(1, sample),
            HEADER + b"\x01" + frame(1, sample, length=0),
            HEADER + b"\x01" + frame(1, sample, length=len(sample.raw_stat) + 1),
            HEADER + b"\x01" + frame(1, sample, length=MAX_QEMU_RESOURCE_STAT_BYTES + 1),
            b"x" * (MAX_QEMU_RESOURCE_CAPTURE_BYTES + 1),
        ):
            with self.subTest(input_type=type(value), size=len(value)), self.assertRaises(QemuResourceCaptureError):
                normalize(value)
        for records in ((), ((1,),), ((1, "not a sample"),), None):
            with self.subTest(records=records), self.assertRaises(QemuResourceCaptureError):
                encode_qemu_resource_capture(records, experiment_id=RUN)

    def test_checks_external_generation_even_for_internally_consistent_samples(self):
        data = capture((1, observation()), (2, observation()))
        self.assertEqual(normalize(data, expected_generation=(PID, START)), normalize(data))
        for changed in ((PID + 1, START), (PID, START + 1), (PID, float(START)), (PID,), [PID, START]):
            with self.subTest(generation=changed), self.assertRaisesRegex(QemuResourceCaptureError, "admitted"):
                normalize(data, expected_generation=changed)

    def test_enforces_sample_and_raw_size_caps(self):
        base = observation(comm=b"")
        record = observation(comm=b"x" * (MAX_QEMU_RESOURCE_STAT_BYTES - len(base.raw_stat)))
        self.assertEqual(len(record.raw_stat), MAX_QEMU_RESOURCE_STAT_BYTES)
        data = capture(*((sequence, record) for sequence in range(MAX_QEMU_RESOURCE_SAMPLES)))
        self.assertEqual(len(data), MAX_QEMU_RESOURCE_CAPTURE_BYTES)
        self.assertEqual(len(normalize(data)), MAX_QEMU_RESOURCE_SAMPLES)
        with self.assertRaises(QemuResourceCaptureError):
            capture(*((sequence, record) for sequence in range(MAX_QEMU_RESOURCE_SAMPLES + 1)))
        with self.assertRaises(QemuResourceCaptureError):
            capture((1, replace(record, raw_stat=record.raw_stat + b"x")))

    def test_rejects_generation_units_and_counter_drift_in_both_directions(self):
        first = observation()
        for time, sample in (
            (3, observation(pid=PID + 1)), (3, observation(start=START + 1)),
            (3, observation(rate=250)), (3, observation(page=65536)),
            (2, first), (1, first), (MAX_COUNTER, first),
            (3, observation(user=30, system=7)), (3, observation(system=5)),
        ):
            with self.subTest(time=time, sample=sample):
                with self.assertRaises(QemuResourceCaptureError):
                    capture((2, first), (time, sample))
                with self.assertRaises(QemuResourceCaptureError):
                    normalize(HEADER + b"\x02" + frame(2, first) + frame(time, sample))
        with self.assertRaises(QemuResourceCaptureError):
            capture((True, first))

    def test_checks_raw_stat_agreement_and_types(self):
        sample = observation(rss=1)
        for changed in (
            replace(sample, pid=PID + 1), replace(sample, user_ticks=1), replace(sample, rss_pages=True),
            replace(sample, pid_range=StatByteRange(False, len(str(PID)))), replace(sample, raw_stat=bytearray(sample.raw_stat)),
        ):
            with self.subTest(sample=changed), self.assertRaises(QemuResourceCaptureError):
                capture((1, changed))
        for altered in (frame(1, sample, pid=PID + 1), frame(1, sample, rate=0), frame(1, sample, page=4097),
                        frame(1, sample)[:-1] + b"x"):
            with self.subTest(frame_length=len(altered)), self.assertRaises(QemuResourceCaptureError):
                normalize(HEADER + b"\x01" + altered)

    def test_rejects_overflow_of_normalized_integer_metrics(self):
        for sample in (observation(user=2**64 - 1), observation(rss=MAX_COUNTER // PAGE + 1)):
            with self.subTest(sample=sample):
                with self.assertRaisesRegex(QemuResourceCaptureError, "normalized evidence range"):
                    capture((1, sample))
                with self.assertRaisesRegex(QemuResourceCaptureError, "normalized evidence range"):
                    normalize(HEADER + b"\x01" + frame(1, sample))


if __name__ == "__main__":
    unittest.main()
