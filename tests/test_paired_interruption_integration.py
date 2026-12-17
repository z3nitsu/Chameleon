# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise paired interruption qualification with a scripted provider and durable evidence."""

from contextlib import closing, nullcontext
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch
from uuid import UUID

from chameleon import paired_network_smoke_session as session, paired_tap_features as features
from chameleon.config import ConfigurationError, decode_json_object
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome, Phase
from chameleon.events import EventType
from chameleon.evidence_manifest import canonical_json
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FILES_FIXTURE_SHA256
from chameleon.network_smoke_evidence import _CONSOLE_ID, _INTERRUPTED_LIMITATION
from chameleon.network_smoke_store import PACKET_PREFIX_PCAP_ARTIFACT, TRANSPORT_PCAP_ARTIFACT, read_paired_packet_prefix
from chameleon.packet_capture_pcap import PacketCapturePcap, iter_managed_pcap
from chameleon.paired_dns_capture import PairedDnsCaptureCheckpoint
from chameleon.paired_dns_capture_evidence import PairedPacketPrefix
from chameleon.paired_idle_preflight import PairedIdlePreflight
from chameleon.paired_interruption_receipt import verify_paired_interruption
from chameleon.paired_resource_evidence import PAIRED_RESOURCE_COLLECTORS
from chameleon.paired_startup_journals import verify_paired_startup_journals
from tools import qualify_paired_interruption as qualification
from test_libvirt_control import STORAGE
from test_controller_status import append_validation_refusal, place_validation_refusal
from test_network_smoke_files_evidence import _transcript
import test_paired_admission as admission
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
        completed_captures = len(self.dns.finish_budgets)
        active = self.dns.session()
        active._controller(allow_new=True)
        self.fixture._observe_drain(checkpoint)
        cancel = Event()
        observer = qualification._InterruptAfterExchange(self.scenario.lab, cancel)
        with patch.object(provider, "transcript", return_value=_transcript(0)[:3]):
            record = active.run(on_packet_checkpoint=observer, cancellation=cancel, on_tap_sample=on_tap_sample)
        self.assertEqual(len(self.dns.finish_budgets), completed_captures)
        self.assertFalse(self.dns.handle_open)
        self.assertEqual(self.scenario.states, {fixture.ANALYSIS: "blank", fixture.SIMULATOR: "blank"})
        # Verify the real temporary journal owner outside the scripted provider's UID mapping.
        self.enterContext(patch.object(type(self.scenario.root), "lstat", self.dns.real_lstat))
        return record, observer.prefix, cancel

    def _exchange_checkpoint(self):
        result = self.dns.result
        writer = PacketCapturePcap()
        for row, form in zip(iter_managed_pcap(result.pcap), ("partial", "full"), strict=True):
            writer.append(udp_checksum_frame(row.frame, form), seconds=row.seconds, nanoseconds=row.nanoseconds)
        return PairedDnsCaptureCheckpoint(
            run_id=result.run_id, before=result.before, after=result.after, pcap=writer.to_bytes(),
            packet_records=writer.record_count, limit=writer.limit, packet_auxdata=result.packet_auxdata,
        )

    def _interrupt(self, *, on_tap_sample=None):
        checkpoint = self._exchange_checkpoint()
        record, prefix, cancel = self._run_with_checkpoint(checkpoint, on_tap_sample=on_tap_sample)
        self.assertFalse(cancel.is_set())
        self.assertEqual(prefix, PairedPacketPrefix.from_checkpoint(checkpoint, include_tcp=False))
        self.assertEqual((record.outcome, record.cleanup, record.evidence, record.pending, record.exit_code),
                         (Outcome.CANCELLED, CleanupStatus.VERIFIED, EvidenceStatus.PARTIAL, False, None))
        return record, prefix

    def _verify(self, record, prefix):
        return qualification._verify_run(self.scenario.root, self.scenario.evidence, self.scenario.lab, record, prefix)

    def _complete_reference(self, *, unretained=0):
        self.dns.configure_capture(include_tcp=True)
        result = self.dns.result
        writer = PacketCapturePcap()
        for i, row in enumerate(iter_managed_pcap(result.pcap)):
            frame = udp_checksum_frame(row.frame, "partial") if i in (0, 2) else row.frame
            writer.append(frame, seconds=row.seconds, nanoseconds=row.nanoseconds)
        self.dns.result = replace(result, pcap=writer.to_bytes(), kernel_packets=writer.record_count + unretained, kernel_drops=0)
        with patch.object(provider, "transcript", return_value=_transcript(0)[:3]):
            record = self.dns.session(capture_tcp=True).run()
        self.assertEqual((record.outcome, record.exit_code), (Outcome.COMPLETED, 0))
        self.assertEqual(len(self.dns.finish_budgets), 1)
        with patch.object(type(self.scenario.root), "lstat", self.dns.real_lstat):
            digest = self.scenario.bundle().manifest.sha256
            qualification._verify_reference(
                self.scenario.root, self.scenario.evidence, self.scenario.lab, record.run_id, digest,
            )
        return record.run_id, digest

    def test_closed_reference_requires_every_counted_packet_even_without_drops(self):
        with self.assertRaisesRegex(ConfigurationError, "unretained"):
            self._complete_reference(unretained=1)

    def test_completed_source_with_tcp_and_dns_is_an_eligible_reference_only_at_its_pin(self):
        reference, _ = self._complete_reference()
        self.enterContext(patch.object(type(self.scenario.root), "lstat", self.dns.real_lstat))
        with self.assertRaisesRegex(ConfigurationError, "digest"):
            qualification._verify_reference(
                self.scenario.root, self.scenario.evidence, self.scenario.lab, reference, "0" * 64,
            )

    def _next_run(self, *, reused_definitions=None, reused_generation=None, start_offset=100):
        # Rebind the scripted provider's console paths and domain definitions. Both
        # sessions use the original state, enrollment, controller and role journals.
        scenario = self.scenario
        pair = scenario.fixture
        previous = scenario.run_id
        run_id = scenario.run_id = "2" * 32
        self.enterContext(patch.object(provider.controller, "uuid4", return_value=UUID(run_id)))
        self.enterContext(patch.object(admission, "_RUN", run_id))
        pair.before, pair.after = admission.host_facts(100, 120, attached=False), admission.host_facts(140, 170)
        scenario.reset_link = admission.host_facts(240, 265, attached=False)

        def rebind(xml):
            return xml.replace(previous.encode(), run_id.encode())

        for role, inactive, active in (
            (fixture.ANALYSIS, admission.a._INACTIVE, admission.a._ACTIVE),
            (fixture.SIMULATOR, admission.s.INACTIVE, admission.s.ACTIVE),
        ):
            paused = scenario.paused[role]
            output = paused.enrollment.output_identity
            definition = (reused_definitions or {}).get(role, rebind(inactive))
            enrolled = replace(
                paused.enrollment, run_id=run_id, inactive_sha256=sha256(definition).hexdigest(),
                output_path=paused.enrollment.output_path.replace(previous, run_id),
                output_identity=replace(output, inode=output.inode + 100),
            )
            projection = replace(
                paused.active, domain_xml_sha256=sha256(rebind(active)).hexdigest(),
                domain_without_interface=rebind(paused.active.domain_without_interface),
            )
            process = paused.qemu
            arguments = replace(process.link.arguments, domain_xml_sha256=projection.domain_xml_sha256)
            # A reused simulator still requires an earlier or simultaneous analysis start.
            simultaneous = reused_generation is fixture.SIMULATOR and role is fixture.ANALYSIS
            tick_delta = start_offset if role is fixture.ANALYSIS else 100
            if role is reused_generation or simultaneous:
                tick_delta = 0
            pid_delta = 1000 if tick_delta == 0 and role is not reused_generation else 0
            runtime = replace(
                process, pid=process.pid + pid_delta, start_ticks=process.start_ticks + tick_delta,
                link=replace(process.link, arguments=arguments),
                threads=tuple(replace(thread, tid=thread.tid + pid_delta, start_ticks=thread.start_ticks + tick_delta)
                              for thread in process.threads),
            )
            serial, diagnostics = scenario.writers[role]
            serial = replace(serial, run_id=run_id, runtime=runtime, output=enrolled.output_identity)
            diagnostics = replace(diagnostics, run_id=run_id, runtime=runtime)
            paused = replace(paused, enrollment=enrolled, active=projection)
            if role is fixture.ANALYSIS:
                serial = replace(serial, active_xml_sha256=projection.domain_xml_sha256)
                paused = replace(paused, attachment=replace(paused.attachment, run_id=run_id, runtime=runtime))
                pair.analysis, pair.a_paused = enrolled, paused
            else:
                paused = replace(paused, qemu=runtime)
                pair.simulator, pair.s_paused = enrolled, paused
            scenario.writers[role] = serial, diagnostics
            scenario.paused[role] = paused
        analysis, simulator = scenario.writers[fixture.ANALYSIS], scenario.writers[fixture.SIMULATOR]
        scenario.logs = provider.PairedDirectLogFacts(pair.provider, analysis[0], simulator[0], analysis[1], simulator[1])
        self.dns.configure_capture()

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

    def test_interruption_matches_the_external_idle_provider_and_host_policy_to_sealed_admission(self):
        record, prefix = self._interrupt()
        scenario = self.scenario
        pair = scenario.fixture
        idle = PairedIdlePreflight(
            scenario.lab.sha256, pair.provider, admission.host_facts(30, 60, attached=False),
            STORAGE, replace(STORAGE, inode=STORAGE.inode + 1), pair.analysis.boot, pair.simulator.boot,
        )

        def verify(expected):
            return qualification._verify_run(
                scenario.root, scenario.evidence, scenario.lab, record, prefix, expected_idle=expected,
            )

        self.assertEqual(verify(idle), self._verify(record, prefix))
        changed = replace(pair.provider.config, config_ctime_ns=pair.provider.config.config_ctime_ns + 1)
        for field, value in (
            ("deployment_sha256", "0" * 64),
            ("provider", replace(pair.provider, config=changed)),
            ("link", replace(idle.link, ruleset_generation=idle.link.ruleset_generation + 1)),
        ):
            with self.subTest(field=field), self.assertRaisesRegex(ConfigurationError, "recorded admission"):
                verify(replace(idle, **{field: value}))

    def _interrupt_with_tap_samples(self):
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
        report = qualification._tap_report(self.scenario.lab, prefix, reading, observed, reading)
        self.assertEqual([row["drained_records"] for row in report["live"]], [0, 1])
        return record, prefix, report

    def test_tap_samples_are_limited_to_live_polls_before_interruption_and_cleanup(self):
        record, prefix, _ = self._interrupt_with_tap_samples()
        self.assertEqual(self._verify(record, prefix)["packet_coverage"], "unavailable")

    def _qualify(self, *, observe_taps=False, reused_definitions=None, reused_generation=None, start_offset=100):
        reference, digest = self._complete_reference()
        self._next_run(reused_definitions=reused_definitions, reused_generation=reused_generation, start_offset=start_offset)
        if observe_taps:
            record, prefix, taps = self._interrupt_with_tap_samples()
        else:
            record, prefix = self._interrupt()
        self.assertNotEqual(record.run_id, reference)
        state, evidence, lab = self.scenario.root, self.scenario.evidence, self.scenario.lab
        qualification._verify_reference(state, evidence, lab, reference, digest)
        result = self._verify(record, prefix)
        if observe_taps:
            result["tap_features"] = taps
        self._reset_provider_mocks()
        return qualification.interruption_report(lab, reference, digest, result)

    def _reset_provider_mocks(self):
        self.scenario.registration.reset_mock()
        self.scenario.bootstrap.reset_mock()
        provider.backend.inspect_paired_direct_provider.reset_mock()
        provider.backend.inspect_connected_link_before_capture.reset_mock()

    def _receipt(self, report):
        path = Path(self.enterContext(TemporaryDirectory())).resolve() / "receipt.json"
        raw = (json.dumps(report, sort_keys=True) + "\n").encode()
        path.touch(mode=0o600)
        path.write_bytes(raw)
        return path, sha256(raw).hexdigest()

    def _verify_history(self, receipt, digest, **options):
        scenario = self.scenario

        def snapshot():
            return {path: (path.stat().st_mtime_ns, path.read_bytes())
                    for path in (*scenario.root.rglob("*"), receipt) if path.is_file()}

        files, mutations = snapshot(), tuple(scenario.mutations)
        try:
            return verify_paired_interruption(
                scenario.root, scenario.lab, receipt=receipt, receipt_sha256=digest, **options,
            )
        finally:
            self.assertEqual(snapshot(), files)
            self.assertEqual(tuple(scenario.mutations), mutations)
            scenario.registration.assert_not_called()
            scenario.bootstrap.assert_not_called()
            provider.backend.inspect_paired_direct_provider.assert_not_called()
            provider.backend.inspect_connected_link_before_capture.assert_not_called()

    def test_historical_readback_preserves_both_runs_and_checks_the_exact_receipt(self):
        report = self._qualify()
        path, digest = self._receipt(report)
        result = self._verify_history(path, digest)
        self.assertIs(result["ok"], True)
        self.assertEqual(result["scope"], "paired-interruption-journals")
        self.assertEqual(result["receipt_sha256"], digest)
        self.assertIs(result["live_provider_checked"], False)
        self.assertLess(result["reference_last_sequence"], result["interruption_first_sequence"])
        self.assertIs(result["tap_features_recorded"], False)
        for key in ("run_id", "reference", "manifest_sha256", "reference_manifest_sha256", "guest_events", "pcap_sha256"):
            self.assertEqual(result[key], report[key])
        with self.assertRaises(ConfigurationError):
            self._verify_history(path, report["manifest_sha256"])
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaises(ConfigurationError):
            self._verify_history(path, digest)
        swapped = report | {
            "manifest_sha256": report["reference_manifest_sha256"],
            "reference_manifest_sha256": report["manifest_sha256"],
        }
        with self.assertRaises(ConfigurationError):
            self._verify_history(*self._receipt(swapped))
        altered = report | {"guest_events": report["guest_events"] + 1}
        with self.assertRaises(ConfigurationError):
            self._verify_history(*self._receipt(altered))

    def test_historical_readback_checks_live_tap_samples_against_the_sealed_prefix(self):
        report = self._qualify(observe_taps=True)
        result = self._verify_history(*self._receipt(report), evidence_root=self.scenario.evidence)
        self.assertIs(result["tap_features_recorded"], True)
        report["tap_features"]["live"][-1]["drained_records"] = report["packet_records"]
        with self.assertRaises(ConfigurationError):
            self._verify_history(*self._receipt(report))

    def test_historical_readback_rejects_a_prefix_claiming_no_capture_was_committed(self):
        report = self._qualify(observe_taps=True)
        self.assertEqual(self._verify_history(*self._receipt(report))["packet_records"], 2)
        path = self.scenario.evidence / report["run_id"] / "manifest.json"
        original = path.read_bytes()
        for limitation in (
            "Managed DNS capture was selected and no capture was committed.",
            "Managed packet capture was selected and no capture was committed.",
        ):
            with self.subTest(limitation=limitation):
                manifest = decode_json_object(original)
                manifest["limitations"].append(limitation)
                path.write_bytes(canonical_json(manifest) + b"\n")
                changed = report | {"manifest_sha256": self.scenario.bundle().manifest.sha256}
                receipt = self._receipt(changed)
                with self.assertRaises(ConfigurationError):
                    self._verify_history(*receipt)

    def test_historical_readback_rejects_extra_resource_collectors_even_without_samples(self):
        reference, digest = self._complete_reference()
        self._next_run()
        lab, state = self.scenario.lab, self.scenario.root
        active = session.PairedNetworkSmokeSession(
            lab, state, operator_authorized=True, capture_dns=True, capture_resources=True,
        )
        with (
            patch.object(self.dns, "session", return_value=active),
            patch.object(provider.backend, "inspect_qemu_resources", side_effect=provider.backend.QemuResourceError),
        ):
            record, prefix = self._interrupt()
        bundle = self.scenario.bundle()
        events = bundle.verify()
        self.assertEqual(read_paired_packet_prefix(bundle), prefix)
        self.assertFalse(any(event.event_type is EventType.RESOURCE_SAMPLE for event in events))
        resources = [scope for scope in bundle.manifest.coverage if scope.event_type is EventType.RESOURCE_SAMPLE]
        self.assertEqual({scope.collector_id for scope in resources}, {source.id for source in PAIRED_RESOURCE_COLLECTORS})
        self.assertEqual({scope.status for scope in resources}, {"unavailable"})
        pin = bundle.manifest.sha256
        verify_paired_startup_journals(state, lab, run_id=record.run_id, manifest_sha256=pin)
        report = qualification.interruption_report(lab, reference, digest, {
            "run_id": record.run_id, "manifest_sha256": pin, "packet_records": prefix.packet_records,
            "pcap_sha256": prefix.pcap_sha256, "metadata_sha256": sha256(prefix.metadata_bytes).hexdigest(),
            "packet_coverage": "unavailable", "packet_events": 0, "replay_refused": True,
            "guest_events": len(events), "cleanup": record.cleanup, "outcome": record.outcome, "evidence": record.evidence,
        })
        receipt = self._receipt(report)
        self._reset_provider_mocks()
        with self.assertRaises(ConfigurationError):
            self._verify_history(*receipt)

    def test_historical_readback_rejects_changed_evidence_or_lost_resets_in_either_run(self):
        report = self._qualify()
        receipt = self._receipt(report)
        self.assertIs(self._verify_history(*receipt)["ok"], True)
        for key, artifact in (("reference", TRANSPORT_PCAP_ARTIFACT), ("run_id", PACKET_PREFIX_PCAP_ARTIFACT)):
            run_id = report[key]
            with self.subTest(run=key, change="pcap"):
                path = self.scenario.evidence / run_id / f"artifact-{artifact}.raw"
                original = path.read_bytes()
                try:
                    path.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
                    with self.assertRaises(ConfigurationError):
                        self._verify_history(*receipt)
                finally:
                    path.write_bytes(original)
            with self.subTest(run=key, change="reset"):
                path = self.scenario.root / session._SIMULATOR_DB
                original = path.read_bytes()
                try:
                    with closing(sqlite3.connect(path)) as db, db:
                        self.assertEqual(db.execute(
                            "UPDATE mutations SET acknowledged_utc = NULL WHERE operation = 'reset' AND run_id = ?",
                            (run_id,),
                        ).rowcount, 1)
                    with self.assertRaises(ConfigurationError):
                        self._verify_history(*receipt)
                finally:
                    path.write_bytes(original)

    def _reject_reused_definition(self, role, original):
        # Each run still verifies on its own, including its sealed admission and role journals.
        report = self._qualify(reused_definitions={role: original})
        with self.assertRaisesRegex(ConfigurationError, "distinct fixture definitions"):
            qualification.verify_interruption_order(self.scenario.root, report["reference"], report["run_id"])
        with self.assertRaisesRegex(ConfigurationError, "distinct fixture definitions"):
            self._verify_history(*self._receipt(report))

    def test_interruption_rejects_reference_analysis_definition(self):
        self._reject_reused_definition(fixture.ANALYSIS, admission.a._INACTIVE)

    def test_interruption_rejects_reference_simulator_definition(self):
        self._reject_reused_definition(fixture.SIMULATOR, admission.s.INACTIVE)

    def test_interruption_rejects_reference_definition_from_other_role(self):
        self._reject_reused_definition(fixture.ANALYSIS, admission.s.INACTIVE)

    def _reject_reused_generation(self, role):
        # The individual admissions and TAP checks agree, but reset must retire both processes.
        report = self._qualify(observe_taps=True, reused_generation=role)
        with self.assertRaisesRegex(ConfigurationError, "distinct QEMU generations"):
            qualification.verify_interruption_order(self.scenario.root, report["reference"], report["run_id"])
        with self.assertRaisesRegex(ConfigurationError, "distinct QEMU generations"):
            self._verify_history(*self._receipt(report), require_tap_features=True)

    def test_interruption_rejects_reference_analysis_generation(self):
        self._reject_reused_generation(fixture.ANALYSIS)

    def test_interruption_rejects_reference_simulator_generation(self):
        self._reject_reused_generation(fixture.SIMULATOR)

    def test_interruption_cannot_predate_the_reference_even_with_four_distinct_processes(self):
        # Both launches have valid internal order and all four identities are distinct.
        report = self._qualify(observe_taps=True, start_offset=-1)
        with self.assertRaisesRegex(ConfigurationError, "start ticks"):
            qualification.verify_interruption_order(self.scenario.root, report["reference"], report["run_id"])
        with self.assertRaisesRegex(ConfigurationError, "start ticks"):
            self._verify_history(*self._receipt(report), require_tap_features=True)

    def test_distinct_interruption_process_can_share_a_start_tick_with_the_reference(self):
        report = self._qualify(observe_taps=True, start_offset=0)
        self.assertIs(self._verify_history(*self._receipt(report), require_tap_features=True)["ok"], True)

    def test_interruption_rejects_reassigned_generation_even_with_new_active_id(self):
        report = self._qualify()
        with closing(sqlite3.connect(self.scenario.root / session._ANALYSIS_DB)) as db:
            generation = db.execute(
                "SELECT pid, start_ticks FROM enrollments WHERE run_id = ?", (report["reference"],),
            ).fetchone()
        with closing(sqlite3.connect(self.scenario.root / session._SIMULATOR_DB)) as db, db:
            db.execute("UPDATE enrollments SET pid=?, start_ticks=?, active_id=99 WHERE run_id=?",
                       (*generation, report["run_id"]))
        with self.assertRaisesRegex(ConfigurationError, "distinct QEMU generations"):
            qualification.verify_interruption_order(self.scenario.root, report["reference"], report["run_id"])

    def test_historical_readback_requires_the_reference_to_precede_the_interruption(self):
        report = self._qualify()
        receipt = self._receipt(report)
        with closing(sqlite3.connect(self.scenario.root / session._CONTROLLER_DB)) as db, db:
            last = db.execute("SELECT MAX(sequence) FROM events").fetchone()[0]
            self.assertGreater(db.execute(
                "UPDATE events SET sequence = sequence + ? WHERE run_id = ?", (last, report["reference"]),
            ).rowcount, 0)
        qualification._verify_reference(
            self.scenario.root, self.scenario.evidence, self.scenario.lab,
            report["reference"], report["reference_manifest_sha256"],
        )
        with self.assertRaises(ConfigurationError):
            self._verify_history(*receipt)
        with self.assertRaisesRegex(ConfigurationError, "controller journal"):
            qualification.verify_interruption_order(self.scenario.root, report["reference"], report["run_id"])

    def test_unrelated_controller_events_between_runs_but_not_during_publication(self):
        report = self._qualify()
        receipt = self._receipt(report)
        path = self.scenario.root / session._CONTROLLER_DB
        other = append_validation_refusal(path)
        place_validation_refusal(path, other, report["reference"], Phase.PUBLISH)
        self.assertTrue(self._verify_history(*receipt)["ok"])
        for key in ("reference", "run_id"):
            with self.subTest(run=key):
                place_validation_refusal(path, other, report[key], Phase.FINISH)
                with self.assertRaises(ConfigurationError):
                    self._verify_history(*receipt)

    def test_controller_reservation_cannot_enclose_the_reference_and_interruption(self):
        receipt = self._receipt(self._qualify())
        append_validation_refusal(self.scenario.root / session._CONTROLLER_DB, enclosing=True)
        with self.assertRaises(ConfigurationError):
            self._verify_history(*receipt)

    def test_forced_analysis_shutdown_contradicts_both_natural_shutdowns(self):
        report = self._qualify()
        receipt = self._receipt(report)
        path = self.scenario.root / session._ANALYSIS_DB
        original = path.read_bytes()
        for key in ("reference", "run_id"):
            with self.subTest(run=key):
                try:
                    with closing(sqlite3.connect(path)) as db, db:
                        # Make room after resume without changing the order within or between runs.
                        last = db.execute("SELECT MAX(sequence) FROM mutations").fetchone()[0]
                        db.execute("UPDATE mutations SET sequence = 2 * sequence + ?", (last,))
                        self.assertEqual(db.execute(
                            "INSERT INTO mutations (sequence, run_id, operation, started_utc, acknowledged_utc) "
                            "SELECT sequence + 1, run_id, 'stop', acknowledged_utc, acknowledged_utc FROM mutations "
                            "WHERE run_id = ? AND operation = 'resume'", (report[key],),
                        ).rowcount, 1)
                    with self.assertRaisesRegex(ConfigurationError, "natural analysis shutdown"):
                        self._verify_history(*receipt)
                finally:
                    path.write_bytes(original)

    def test_historical_readback_requires_ordered_mutations_in_each_role_journal(self):
        report = self._qualify()
        receipt = self._receipt(report)
        for name in (session._ANALYSIS_DB, session._SIMULATOR_DB):
            path = self.scenario.root / name
            original = path.read_bytes()
            for order in ("reversed", "interleaved", "enclosing"):
                with self.subTest(journal=name, order=order):
                    try:
                        with closing(sqlite3.connect(path)) as db, db:
                            last = db.execute("SELECT MAX(sequence) FROM mutations").fetchone()[0]
                            if order == "reversed":
                                self.assertGreater(db.execute(
                                    "UPDATE mutations SET sequence = sequence + ? WHERE run_id = ?",
                                    (last, report["reference"]),
                                ).rowcount, 0)
                            elif order == "enclosing":
                                # Move only the reference reset past the entire second run.
                                self.assertEqual(db.execute(
                                    "UPDATE mutations SET sequence = sequence + ? WHERE run_id = ? AND operation = 'reset'",
                                    (last, report["reference"]),
                                ).rowcount, 1)
                            else:
                                # Put the reference reset after the next restore but before its definition.
                                self.assertGreater(db.execute(
                                    "UPDATE mutations SET sequence = sequence + ? WHERE run_id = ? AND operation != 'restore'",
                                    (last, report["run_id"]),
                                ).rowcount, 0)
                                self.assertEqual(db.execute(
                                    "UPDATE mutations SET sequence = sequence + ? WHERE run_id = ? AND operation = 'reset'",
                                    (last, report["reference"]),
                                ).rowcount, 1)
                        # Reversing two intact histories preserves each individual run.
                        # Both kinds of overlap contradict the exclusive lease of both runs.
                        with self.assertRaises(ConfigurationError) if order != "reversed" else nullcontext():
                            qualification._verify_reference(
                                self.scenario.root, self.scenario.evidence, self.scenario.lab,
                                report["reference"], report["reference_manifest_sha256"],
                            )
                        with self.assertRaises(ConfigurationError) if order != "reversed" else nullcontext():
                            verify_paired_startup_journals(
                                self.scenario.root, self.scenario.lab, run_id=report["run_id"],
                                manifest_sha256=report["manifest_sha256"],
                            )
                        with self.assertRaises(ConfigurationError):
                            self._verify_history(*receipt)
                    finally:
                        path.write_bytes(original)

    def test_role_mutation_sequences_can_have_gaps_and_independent_numbering(self):
        report = self._qualify()
        receipt = self._receipt(report)
        with closing(sqlite3.connect(self.scenario.root / session._ANALYSIS_DB)) as db, db:
            # Other runs can separate the two selected runs in a journal.
            last = db.execute("SELECT MAX(sequence) FROM mutations").fetchone()[0]
            for key, offset in (("run_id", 2 * last), ("reference", last)):
                self.assertGreater(db.execute(
                    "UPDATE mutations SET sequence = sequence + ? WHERE run_id = ?", (offset, report[key]),
                ).rowcount, 0)
        self.assertIs(self._verify_history(*receipt)["ok"], True)

    def test_overlong_exchange_is_retained_without_triggering_qualification_cancellation(self):
        checkpoint = self._exchange_checkpoint()
        end = checkpoint.before.before_ns + self.scenario.lab.run_spec.timeout_seconds * 1_000_000_000
        checkpoint = replace(checkpoint, after=replace(checkpoint.after, before_ns=end - 1, after_ns=end + 1))
        self._assert_rejected_checkpoint_retained(checkpoint)

    def test_request_alone_is_retained_without_triggering_qualification_cancellation(self):
        self._assert_rejected_checkpoint_retained(self.fixture.checkpoint())

    def _assert_rejected_checkpoint_retained(self, checkpoint):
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
