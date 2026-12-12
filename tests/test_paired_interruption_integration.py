# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise paired interruption qualification with a scripted provider and durable evidence."""

from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import sqlite3
from threading import Event
import unittest
from unittest.mock import patch

from chameleon import paired_network_smoke_session as session, paired_tap_features as features
from chameleon.config import ConfigurationError, decode_json_object
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome
from chameleon.events import EventType
from chameleon.evidence_manifest import canonical_json
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256
from chameleon.network_smoke_evidence import _CONSOLE_ID, _INTERRUPTED_LIMITATION
from chameleon.network_smoke_store import read_paired_packet_prefix
from chameleon.packet_capture_pcap import PacketCapturePcap, iter_managed_pcap
from chameleon.paired_dns_capture import PairedDnsCaptureCheckpoint
from chameleon.paired_dns_capture_evidence import PairedPacketPrefix
from chameleon.paired_startup_journals import verify_paired_startup_journals
from tools import qualify_paired_interruption as qualification
from test_network_smoke_files_evidence import _transcript
from test_paired_dns_measurement import udp_checksum_frame
import test_paired_network_smoke_backend as provider
import test_paired_packet_prefix_session as fixture


class PairedInterruptionIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture.PairedPacketPrefixSessionTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.scenario = self.fixture.scenario
        self.dns = self.fixture.dns

        # Re-enroll the scripted analysis role with the v2 image and its matching trace.
        pair = self.scenario.fixture
        analysis = pair.analysis
        digest = sha256(b"synthetic paired v2 analysis image").hexdigest()
        image = replace(analysis.image, fixture_sha256=NETWORK_SMOKE_FILES_FIXTURE_SHA256, archive_sha256=digest)
        policy = replace(analysis.boot_policy, initrd=replace(analysis.boot_policy.initrd, sha256=digest))
        boot = replace(analysis.boot, initrd=replace(analysis.boot.initrd, sha256=digest))
        pair.analysis = replace(analysis, image=image, boot=boot, boot_policy=policy)
        pair.a_paused = replace(pair.a_paused, enrollment=pair.analysis, boot=boot)
        self.scenario.paused[fixture.ANALYSIS] = pair.a_paused
        lab = self.scenario.lab
        self.scenario.lab = replace(lab, analysis=replace(lab.analysis, image=image, boot=policy),
                                    simulator=replace(lab.simulator, peer_boot=policy))

    def _run_with_checkpoint(self, checkpoint, *, on_tap_sample=None):
        active = self.dns.session()
        active._controller(allow_new=True)
        self.fixture._observe_drain(checkpoint)
        cancel = Event()
        observer = qualification._InterruptAfterExchange(self.scenario.lab, cancel)
        with patch.object(provider, "transcript", return_value=_transcript(0)[:3]):
            record = active.run(on_packet_checkpoint=observer, cancellation=cancel, on_tap_sample=on_tap_sample)
        self.assertEqual(self.dns.finish_budgets, [])
        self.assertFalse(self.dns.handle_open)
        self.assertEqual(self.scenario.states, {fixture.ANALYSIS: "blank", fixture.SIMULATOR: "blank"})
        # Verify the real temporary journal owner outside the scripted provider's UID mapping.
        self.enterContext(patch.object(type(self.scenario.root), "lstat", self.dns.real_lstat))
        return record, observer.prefix, cancel

    def _interrupt(self, *, on_tap_sample=None):
        result = self.dns.result
        writer = PacketCapturePcap()
        for row, form in zip(iter_managed_pcap(result.pcap), ("partial", "full"), strict=True):
            writer.append(udp_checksum_frame(row.frame, form), seconds=row.seconds, nanoseconds=row.nanoseconds)
        checkpoint = PairedDnsCaptureCheckpoint(
            run_id=result.run_id, before=result.before, after=result.after, pcap=writer.to_bytes(),
            packet_records=writer.record_count, limit=writer.limit, packet_auxdata=result.packet_auxdata,
        )
        record, prefix, cancel = self._run_with_checkpoint(checkpoint, on_tap_sample=on_tap_sample)
        self.assertFalse(cancel.is_set())
        self.assertEqual(prefix, PairedPacketPrefix.from_checkpoint(checkpoint, include_tcp=False))
        self.assertEqual((record.outcome, record.cleanup, record.evidence, record.pending, record.exit_code),
                         (Outcome.CANCELLED, CleanupStatus.VERIFIED, EvidenceStatus.PARTIAL, False, None))
        return record, prefix

    def _verify(self, record, prefix):
        return qualification._verify_run(self.scenario.root, self.scenario.evidence, self.scenario.lab, record, prefix)

    def test_completed_source_with_tcp_and_dns_is_an_eligible_reference_only_at_its_pin(self):
        self.dns.configure_capture(include_tcp=True)
        result = self.dns.result
        writer = PacketCapturePcap()
        for i, row in enumerate(iter_managed_pcap(result.pcap)):
            frame = udp_checksum_frame(row.frame, "partial") if i in (0, 2) else row.frame
            writer.append(frame, seconds=row.seconds, nanoseconds=row.nanoseconds)
        self.dns.result = replace(result, pcap=writer.to_bytes(), kernel_packets=writer.record_count, kernel_drops=0)
        with patch.object(provider, "transcript", return_value=_transcript(0)[:3]):
            record = self.dns.session(capture_tcp=True).run()
        self.assertEqual((record.outcome, record.exit_code), (Outcome.COMPLETED, 0))
        self.enterContext(patch.object(type(self.scenario.root), "lstat", self.dns.real_lstat))
        bundle = self.scenario.bundle()
        args = self.scenario.root, self.scenario.evidence, self.scenario.lab, record.run_id
        qualification._verify_reference(*args, bundle.manifest.sha256)
        with self.assertRaisesRegex(ConfigurationError, "digest"):
            qualification._verify_reference(*args, "0" * 64)

    def test_interruption_retains_the_triggering_exchange_and_both_reset_acknowledgments(self):
        record, prefix = self._interrupt()
        bundle = self.scenario.bundle()
        self.assertEqual(read_paired_packet_prefix(bundle), prefix)
        events = bundle.verify()
        self.assertEqual([event.event_type for event in events], [
            EventType.PROCESS_START, EventType.FILE_CREATE, EventType.FILE_MODIFY, EventType.FILE_DELETE,
            EventType.PROCESS_EXIT, EventType.FIXTURE_EXIT,
        ])
        startup = verify_paired_startup_journals(
            self.scenario.root, self.scenario.lab, run_id=record.run_id, manifest_sha256=bundle.manifest.sha256,
        )
        for role in ("analysis", "simulator"):
            self.assertTrue(startup["roles"][role]["resume_acknowledged"])
            self.assertEqual(startup["roles"][role]["acknowledged_operations"][-1], "reset")
        self.assertEqual([(row["phase"], row["error"]) for row in startup["diagnostics"]], [("execute", "RunCancelled")])
        report = self._verify(record, prefix)
        self.assertEqual(report["run_id"], record.run_id)
        self.assertEqual(report["manifest_sha256"], bundle.manifest.sha256)
        self.assertEqual(report["packet_records"], 2)
        self.assertEqual(report["pcap_sha256"], sha256(prefix.pcap).hexdigest())
        self.assertEqual(report["metadata_sha256"], sha256(prefix.metadata_bytes).hexdigest())
        self.assertEqual((report["packet_coverage"], report["packet_events"]), ("unavailable", 0))
        self.assertEqual(report["guest_events"], len(events))
        self.assertIs(report["replay_refused"], True)

    def test_tap_samples_are_limited_to_live_polls_before_interruption_and_cleanup(self):
        roster = self.scenario.paused
        topology = self.scenario.lab.analysis.topology
        device = features.TapFeatures(topology.analysis_ifindex, (), (), (), ())
        reading = features.PairedTapFeatures(
            topology.namespace, device, replace(device, ifindex=topology.simulator_ifindex),
        )
        observed = []

        def receive(sample):
            self.assertEqual(self.scenario.states, {fixture.ANALYSIS: "running", fixture.SIMULATOR: "running"})
            self.assertTrue(self.dns.handle_open)
            observed.append(sample)

        role = fixture.dns_fixture._PollingRole
        wait = role.wait_for_shutdown

        def polls(driver, budget, paused, *, poll):
            poll(budget)
            poll(budget)
            self.dns.checkpoint = self.fixture.checkpoint()
            poll(budget)
            return wait(driver, budget, paused, poll=poll)

        with (
            patch.object(role, "wait_for_shutdown", polls),
            patch.object(features, "monotonic_ns", side_effect=[309, 310, 328, 329]),
            patch.object(features, "inspect_paired_tap_features", return_value=reading) as read,
            patch.object(features, "inspect_network_smoke_paired_qemu_runtime", return_value=roster[fixture.ANALYSIS].qemu),
            patch.object(features, "inspect_paired_simulator_qemu_runtime", return_value=roster[fixture.SIMULATOR].qemu),
        ):
            record, prefix = self._interrupt(on_tap_sample=receive)
        self.assertEqual(read.call_count, 2)
        self.assertEqual([row.drained_records for row in observed], [0, 1])
        self.assertEqual({row.run_id for row in observed}, {record.run_id})
        self.assertEqual(self._verify(record, prefix)["packet_coverage"], "unavailable")
        report = qualification._tap_report(self.scenario.lab, prefix, reading, observed, reading)
        self.assertEqual([row["drained_records"] for row in report["live"]], [0, 1])

    def test_request_alone_is_retained_without_triggering_qualification_cancellation(self):
        checkpoint = self.fixture.checkpoint()
        record, prefix, cancel = self._run_with_checkpoint(checkpoint)
        self.assertFalse(cancel.is_set())
        self.assertIsNone(prefix)
        self.assertEqual((record.outcome, record.cleanup, record.pending), (Outcome.FAILED, CleanupStatus.VERIFIED, False))
        retained = read_paired_packet_prefix(self.scenario.bundle())
        self.assertEqual(retained, PairedPacketPrefix.from_checkpoint(checkpoint, include_tcp=False))

    def test_same_pcap_with_a_different_socket_window_cannot_replace_the_trigger(self):
        record, prefix = self._interrupt()
        changed = replace(prefix, after=replace(prefix.after, after_ns=prefix.after.after_ns + 1))
        with self.assertRaisesRegex(ConfigurationError, "differs from the triggering batch"):
            self._verify(record, changed)

    def test_resealed_guest_events_without_the_analysis_console_cannot_qualify(self):
        record, prefix = self._interrupt()
        events = self.scenario.bundle().verify()
        directory = self.scenario.evidence / record.run_id
        path = directory / "manifest.json"
        manifest = decode_json_object(path.read_bytes())
        manifest["artifacts"] = [item for item in manifest["artifacts"] if item["artifact_id"] != _CONSOLE_ID]
        for suffix in ("raw", "json"):
            (directory / f"artifact-{_CONSOLE_ID}.{suffix}").unlink()
        path.write_bytes(canonical_json(manifest) + b"\n")
        self.assertEqual(self.scenario.bundle().verify(), events)
        with self.assertRaises(ConfigurationError):
            self._verify(record, prefix)

    def test_resealed_guest_console_requires_the_original_interruption_marker(self):
        record, prefix = self._interrupt()
        events = self.scenario.bundle().verify()
        path = self.scenario.evidence / record.run_id / "manifest.json"
        manifest = decode_json_object(path.read_bytes())
        manifest["limitations"].remove(_INTERRUPTED_LIMITATION)
        path.write_bytes(canonical_json(manifest) + b"\n")
        self.assertEqual(self.scenario.bundle().verify(), events)
        with self.assertRaises(ConfigurationError):
            self._verify(record, prefix)

    def test_interruption_requires_both_durable_resets_even_with_a_verified_bundle(self):
        record, prefix = self._interrupt()
        with closing(sqlite3.connect(self.scenario.root / session._SIMULATOR_DB)) as db, db:
            self.assertEqual(db.execute(
                "UPDATE mutations SET acknowledged_utc = NULL WHERE operation = 'reset' AND run_id = ?", (record.run_id,),
            ).rowcount, 1)
        self.assertEqual(read_paired_packet_prefix(self.scenario.bundle()), prefix)
        with self.assertRaisesRegex(ConfigurationError, "startup evidence and journals"):
            self._verify(record, prefix)
