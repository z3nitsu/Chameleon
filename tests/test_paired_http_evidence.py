# SPDX-License-Identifier: GPL-3.0-or-later

"""Synthetic paired logs exercised through the production console codecs."""

from dataclasses import replace
from hashlib import sha256
import unittest

from chameleon.config import decode_json_object
from chameleon.console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from chameleon.evidence_manifest import canonical_json
from chameleon.events import EventType
from chameleon.http_log import HTTP_LOG_COLLECTOR, HttpLogIssue
from chameleon.paired_http_console import (
    MAX_PAIRED_HTTP_CONSOLE_BYTES, MAX_PAIRED_HTTP_RECORDS, encode_http_console_limit,
    encode_http_console_row, encode_http_console_source,
)
from chameleon.paired_http_evidence import (
    MAX_PAIRED_HTTP_INDEX_BYTES, PAIRED_HTTP_CONSOLE_ARTIFACT, PAIRED_HTTP_LOG_ARTIFACT,
    PairedHttpEvidence, PairedHttpEvidenceError, require_paired_http_startup_source,
)
from chameleon.paired_network_smoke_evidence import (
    PAIRED_STARTUP_ARTIFACT, PairedNetworkSmokeProvenance, PairedNetworkSmokeRole,
)
from test_http_log import LINE, line
from test_network_smoke_definition import BOOT as ANALYSIS_BOOT, PAIRED_IMAGE, PEER as ANALYSIS_PEER, inputs
from test_network_smoke_store import DEPLOYMENT, RUN
from test_simulator_paired_console import link_frame, ready_frame
from test_simulator_paired_definition import BOOT, BOOT_POLICY, IMAGE, PEER, bind


def _range(data, ref):
    return data[ref["offset"]:ref["offset"] + ref["length"]]


class PairedHttpEvidenceTests(unittest.TestCase):
    def setUp(self):
        analysis, _ = inputs(paired=True)
        self.provenance = PairedNetworkSmokeProvenance(
            deployment_sha256=DEPLOYMENT, pair_enrollment_sha256="3" * 64,
            analysis=PairedNetworkSmokeRole.from_binding(analysis, ANALYSIS_BOOT),
            simulator=PairedNetworkSmokeRole.from_binding(bind(), BOOT_POLICY),
            analysis_image=PAIRED_IMAGE, analysis_peer=ANALYSIS_PEER, simulator_image=IMAGE,
            simulator_boot=BOOT, simulator_peer=PEER,
        )
        self.link = link_frame()
        self.ready = ready_frame()
        self.source = encode_http_console_source(BOOT).replace(b"\n", b"\r\n")
        self.prefix = b"\xff boot chatter\n" + self.link + self.source + self.ready + b"unfinished non-frame console line"
        self.first_frame = encode_http_console_row(LINE, offset=0).replace(b"\n", b"\r\n")
        self.raw_other = line(msec="1735689600.124")
        self.second_frame = encode_http_console_row(self.raw_other, offset=len(LINE))

    def _capture(self, data, *, end=CaptureEnd.EOF, size=None):
        return ConsoleCaptureResult(data, end, len(data) if size is None else size, LogIdentity(1, 2))

    def _stage(self, capture, **overrides):
        arguments = {"run_id": RUN, "provenance": self.provenance, "startup_prefix": self.prefix, "capture": capture}
        return PairedHttpEvidence.from_capture(**(arguments | overrides))

    def _decode(self, item, **overrides):
        arguments = {
            "index_bytes": item.index_bytes, "run_id": RUN, "provenance": self.provenance,
            "startup_prefix": self.prefix, "console": item.console, "raw_log": item.raw_log,
        }
        return PairedHttpEvidence.decode(**(arguments | overrides))

    def test_round_trip_exact_console_raw_rows_source_and_readiness_locators(self):
        ready = require_paired_http_startup_source(self.prefix, provenance=self.provenance)
        self.assertEqual(self.prefix[ready.offset:ready.offset + ready.length], self.source)
        console = self.prefix + b"\n" + self.first_frame + b"other log output\n" + self.second_frame
        item = self._stage(self._capture(console))
        self.assertEqual(item.console, console)
        self.assertEqual(item.raw_log, LINE + self.raw_other)
        self.assertEqual(item.capture_completeness, "unknown")
        self.assertEqual(item.limit_reasons, ())
        self.assertEqual(self._decode(item), item)
        index = decode_json_object(item.index_bytes)
        self.assertEqual(item.index_bytes, canonical_json(index) + b"\n")
        self.assertEqual(index["experiment_id"], RUN)
        self.assertEqual(index["boot_enrollment_sha256"], BOOT.sha256)
        self.assertEqual(index["provenance_sha256"], sha256(self.provenance.encoded()).hexdigest())
        for label, data in (("startup", self.prefix), ("console", console), ("raw_log", item.raw_log)):
            with self.subTest(label=label):
                self.assertEqual(index[label]["sha256"], sha256(data).hexdigest())
                self.assertEqual(index[label]["size_bytes"], len(data))
        self.assertEqual(index["startup"]["service"]["artifact_id"], PAIRED_STARTUP_ARTIFACT)
        self.assertEqual(_range(self.prefix, index["startup"]["service"]), self.ready)
        self.assertEqual(index["source"]["artifact_id"], PAIRED_HTTP_CONSOLE_ARTIFACT)
        self.assertEqual(_range(console, index["source"]), self.source)
        frames, rows = (self.first_frame, self.second_frame), (LINE, self.raw_other)
        for entry, frame, row in zip(index["rows"], frames, rows, strict=True):
            self.assertEqual(entry["console"]["artifact_id"], PAIRED_HTTP_CONSOLE_ARTIFACT)
            self.assertEqual(entry["raw_log"]["artifact_id"], PAIRED_HTTP_LOG_ARTIFACT)
            self.assertEqual(_range(console, entry["console"]), frame)
            self.assertEqual(_range(item.raw_log, entry["raw_log"]), row)
            self.assertEqual(entry["raw_sha256"], sha256(row).hexdigest())
        events = item.normalize().events
        self.assertEqual([event.event_type for event in events], [EventType.HTTP_REQUEST, EventType.HTTP_RESPONSE] * 2)
        self.assertEqual([event.raw_ref.offset for event in events], [0, 0, len(LINE), len(LINE)])
        for event in events:
            self.assertEqual(event.collector, HTTP_LOG_COLLECTOR)
            self.assertEqual(event.raw_ref.artifact_id, PAIRED_HTTP_LOG_ARTIFACT)

    def test_requires_an_unmodified_admitted_prefix_with_source_before_service(self):
        valid_capture = self._capture(self.prefix + b"\n" + self.first_frame)
        for prefix in (self.link + self.ready, self.link + self.ready + self.source, self.link + self.source):
            with self.subTest(prefix=prefix), self.assertRaises(PairedHttpEvidenceError):
                require_paired_http_startup_source(prefix, provenance=self.provenance)
        for first in (b"\xfe", b"missing "):
            with self.subTest(first=first), self.assertRaises(PairedHttpEvidenceError):
                data = first + valid_capture.data[1:]
                self._stage(replace(valid_capture, data=data, size_bytes=len(data)))
        with self.assertRaises(PairedHttpEvidenceError):
            self._stage(valid_capture, startup_prefix=self.prefix + b"\n" + self.first_frame)

    def test_overflow_truncated_tail_and_export_limit_keep_positive_bytes(self):
        valid = self.prefix + b"\n" + self.first_frame
        truncated = valid + self.second_frame[:-4]
        for data, end, size, reasons in (
            (valid, CaptureEnd.OVERFLOW, len(valid) + 5, ("host-console-overflow",)),
            (truncated, CaptureEnd.EOF, len(truncated), ("truncated-export-tail",)),
            (truncated, CaptureEnd.OVERFLOW, len(truncated) + 5, ("host-console-overflow", "truncated-export-tail")),
            (valid + encode_http_console_limit(offset=len(LINE)), CaptureEnd.EOF, None, ("guest-export-limit",)),
        ):
            with self.subTest(reasons=reasons):
                item = self._stage(self._capture(data, end=end, size=size))
                self.assertEqual(item.limit_reasons, reasons)
                self.assertEqual(item.raw_log, LINE)
                self.assertEqual(item.capture_completeness, "unknown")
                self.assertEqual(item.normalize().health.capture_completeness, "unknown")
                self.assertEqual(len(item.normalize().events), 2)
                self.assertEqual(self._decode(item), item)

    def test_final_console_refuses_additional_link_or_service_readiness_markers(self):
        original = self.prefix + b"\n" + self.first_frame
        for record in (self.link, self.ready):
            for suffix in (record, record.split(b" ", 1)[0]):
                with self.subTest(suffix=suffix), self.assertRaisesRegex(PairedHttpEvidenceError, "conflicting startup"):
                    self._stage(self._capture(original + suffix))

    def test_empty_or_outside_scope_rows_do_not_claim_absence(self):
        source_only = self._stage(self._capture(self.prefix))
        self.assertEqual(source_only.raw_log, b"")
        self.assertEqual(source_only.normalize().events, ())
        self.assertEqual(source_only.capture_completeness, "unknown")
        self.assertEqual(self._decode(source_only), source_only)
        other = line(method="POST")
        item = self._stage(self._capture(self.prefix + b"\n" + encode_http_console_row(other, offset=0)))
        self.assertEqual(item.raw_log, other)
        self.assertEqual(item.normalize().events, ())
        self.assertEqual(dict(item.normalize().health.issues), {HttpLogIssue.OUTSIDE_SCOPE: 1})

    def test_reopen_refuses_same_size_raw_console_index_and_provenance_changes(self):
        item = self._stage(self._capture(self.prefix + b"\n" + self.first_frame))
        for label, changes in (
            ("rewritten log", {"raw_log": item.raw_log.replace(b"200", b"503")}),
            ("rewritten console", {"console": item.console[:-2] + b"\n\n"}),
            ("shorter index", {"index_bytes": item.index_bytes[:-1]}),
            ("unrelated run", {"run_id": "b" * 32}),
            ("different deployment", {"provenance": replace(self.provenance, deployment_sha256="8" * 64)}),
        ):
            with self.subTest(label=label), self.assertRaises(PairedHttpEvidenceError):
                self._decode(item, **changes)
        index = decode_json_object(item.index_bytes)
        index["rows"][0]["console"]["offset"] += 1
        with self.assertRaises(PairedHttpEvidenceError):
            self._decode(item, index_bytes=canonical_json(index) + b"\n")

    def test_rejects_invalid_host_extent_and_oversized_artifacts(self):
        for capture in (
            self._capture(self.prefix, end=CaptureEnd.OVERFLOW),
            self._capture(self.prefix, size=len(self.prefix) + 1),
            self._capture(self.prefix, size=True),
            self._capture(self.prefix.ljust(MAX_PAIRED_HTTP_CONSOLE_BYTES + 1, b"B")),
        ):
            with self.subTest(end=capture.end, size=capture.size_bytes), self.assertRaises(PairedHttpEvidenceError):
                self._stage(capture)
        item = self._stage(self._capture(self.prefix))
        with self.assertRaises(PairedHttpEvidenceError):
            self._decode(item, index_bytes=b" " * (MAX_PAIRED_HTTP_INDEX_BYTES + 1))

    def test_maximum_row_count_keeps_index_within_bound(self):
        frames = b"".join(encode_http_console_row(LINE, offset=i * len(LINE)) for i in range(MAX_PAIRED_HTTP_RECORDS))
        item = self._stage(self._capture(self.prefix + b"\n" + frames))
        self.assertEqual(item.raw_log, LINE * MAX_PAIRED_HTTP_RECORDS)
        self.assertLessEqual(len(item.index_bytes), MAX_PAIRED_HTTP_INDEX_BYTES)
        self.assertEqual(self._decode(item), item)
