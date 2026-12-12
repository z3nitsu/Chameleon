# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure retained paired controller stages against the corresponding sealed evidence."""

from hashlib import sha256
import sys
import unittest

from chameleon.evidence_allocation import EvidenceAllocationError, measure_evidence_allocation
import test_fixture_network_corroboration as network
from test_http_log import LINE
from test_network_smoke_store import RUN
import test_paired_dns_measurement_evidence as measurement
import test_paired_http_store as http
import test_paired_packet_prefix_inspection as interrupted


_PAIRED_FILES = {"reservation.json", "simulator-startup.stage", "console.stage"}


def _spool(bundle):
    return bundle._path.parent / ".network-smoke" / bundle.manifest.run.experiment_id


def _measure(bundle):
    return measure_evidence_allocation(
        bundle._path.parent, bundle.manifest.run.experiment_id,
        manifest_sha256=bundle.manifest.sha256, include_spool=True,
    )


@unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation metadata")
class PairedSpoolAllocationTests(unittest.TestCase):
    def fixture(self, case):
        fixture = case()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        return fixture

    def check_allocation(self, bundle, *stages):
        spool = _spool(bundle)
        self.assertEqual({entry.name for entry in spool.iterdir()}, _PAIRED_FILES | set(stages))
        files = {
            entry.name: {
                "logical_bytes": entry.stat().st_size, "allocated_bytes": entry.stat().st_blocks * 512,
                "sha256": sha256(entry.read_bytes()).hexdigest(),
            }
            for entry in spool.iterdir()
        }
        directories = (bundle._path, spool)
        directory_bytes = sum(directory.stat().st_blocks * 512 for directory in directories)
        file_bytes = sum(entry.stat().st_blocks * 512 for directory in directories for entry in directory.iterdir())
        report = _measure(bundle)
        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(report["scope"], "managed-evidence-filesystem-allocation")
        self.assertEqual(report["experiment_id"], bundle.manifest.run.experiment_id)
        self.assertEqual(report["manifest_sha256"], bundle.manifest.sha256)
        self.assertEqual(report["spool"], {
            "kind": "network-smoke", "directory_allocated_bytes": spool.stat().st_blocks * 512, "files": files,
        })
        self.assertEqual(report["components"]["spool"], {
            "files": len(files), "logical_bytes": sum(item["logical_bytes"] for item in files.values()),
            "allocated_bytes": sum(item["allocated_bytes"] for item in files.values()),
        })
        self.assertEqual(report["directory_allocated_bytes"], directory_bytes)
        self.assertEqual(report["total_allocated_bytes"], directory_bytes + file_bytes)

    def test_transport_and_http_stages_must_match_even_when_replacements_are_valid_and_equal_length(self):
        fixture = self.fixture(network.FixtureNetworkCorroborationTests)
        original, other = (
            fixture.paired(
                frames=(*network.exchange(transaction=transaction), *network.handshake()),
                http_lines=(line,), include_tcp=True, retain_scope=True,
            )
            for transaction, line in ((123, LINE), (124, LINE.replace(b".123", b".124")))
        )
        stages = ("paired-dns.stage", "paired-http.stage")
        for bundle in (original, other):
            self.check_allocation(bundle, *stages)
        for name in stages:
            with self.subTest(stage=name):
                path = _spool(original) / name
                saved, replacement = path.read_bytes(), (_spool(other) / name).read_bytes()
                self.assertEqual(len(saved), len(replacement))
                self.assertNotEqual(saved, replacement)
                path.write_bytes(replacement)
                try:
                    with self.assertRaises(EvidenceAllocationError):
                        _measure(original)
                finally:
                    path.write_bytes(saved)

    def test_http_rejection_marker_is_counted_and_required_only_for_a_rejected_export(self):
        fixture = self.fixture(http.PairedHttpStoreTests)
        fixture._prepare()
        fixture.store.stage_http_export_rejection(RUN)
        rejected = fixture.store.publish(fixture._terminal())
        unavailable = fixture._publish_http_run("d" * 32, retain_capture=False)
        self.check_allocation(rejected, "paired-http.rejected")
        self.check_allocation(unavailable)
        marker = _spool(rejected) / "paired-http.rejected"
        unexpected = _spool(unavailable) / marker.name
        unexpected.write_bytes(marker.read_bytes())
        unexpected.chmod(0o600)
        with self.assertRaises(EvidenceAllocationError):
            _measure(unavailable)
        marker.unlink()
        with self.assertRaises(EvidenceAllocationError):
            _measure(rejected)

    def test_queue_measurement_requires_all_staged_samples_and_startup(self):
        fixture = self.fixture(measurement.PairedDnsMeasurementEvidenceTests)
        bundle = fixture.seal_queue()
        self.check_allocation(bundle, "paired-dns.stage", "paired-qdisc.stage")
        for name in ("simulator-startup.stage", "paired-qdisc.stage"):
            with self.subTest(stage=name):
                path = _spool(bundle) / name
                saved = path.read_bytes()
                path.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
                try:
                    with self.assertRaises(EvidenceAllocationError):
                        _measure(bundle)
                finally:
                    path.write_bytes(saved)

    def test_interrupted_transport_prefix_is_counted_and_cannot_be_omitted(self):
        fixture = self.fixture(interrupted.PairedPacketPrefixInspectionTests)
        bundle, prefix, _ = fixture.publish(tcp=True)
        packet = _spool(bundle) / "paired-dns.stage"
        self.assertEqual(packet.read_bytes(), prefix.metadata_bytes + prefix.pcap)
        self.check_allocation(bundle, "paired-dns.stage", "paired-http.stage")
        packet.unlink()
        with self.assertRaises(EvidenceAllocationError):
            _measure(bundle)
