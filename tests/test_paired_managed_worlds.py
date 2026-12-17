# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import unittest
from unittest.mock import patch

from chameleon.config import ConfigurationError
from chameleon.controller import CleanupStatus, Controller, EvidenceStatus, Outcome
from chameleon.events import EventType, RawReference
from chameleon.paired_network_smoke_evidence import (
    PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_COLLECTOR, verify_paired_network_smoke_readiness,
)
from chameleon.paired_network_smoke_session import PairedNetworkSmokeSession
from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_paired_console import find_paired_simulator_readiness
from chameleon.simulator_paired_definition import build_paired_simulator_definition, validate_paired_simulator_definition
from chameleon.simulator_peer_enrollment import enroll_simulator_peer
from chameleon.simulator_readiness import encode_simulator_readiness
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.smoke_journal import Mutation
from chameleon.worlds import load_world, validate_world
from fixtures import blackout_smoke_supervisor as supervisor
from test_fixture_receipts import network
from test_network_smoke_evidence import transcript
import test_paired_network_smoke_backend as fixture
from test_simulator_paired_console import BASELINE, link_frame
from test_simulator_paired_definition import SNAPSHOT, active_view
from test_simulator_readiness import TCP_TRANSACTION, UDP_TRANSACTION, dns_reply, http_reply


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
SLOW_QDISC = (
    b'[{"kind":"netem","handle":"1:","root":true,"options":{"limit":1000,"ecn":false,"gap":0,"seed":1,'
    b'"delay":{"delay":0.15,"jitter":0,"correlation":0},"loss-random":{"loss":0.05,"correlation":0}}}]\n'
)
CUSTOM_QDISC = (
    b'[{"kind":"netem","handle":"1:","root":true,"options":{"limit":1000,"ecn":false,"gap":0,"seed":42,'
    b'"delay":{"delay":0.10,"jitter":0,"correlation":0}}}]\n'
)


def analysis_transcript(dns_rcode, http_status):
    probes = (("dns_reply", "rcode", dns_rcode), ("http_reply", "status_code", http_status))
    stdout = b"".join(
        network(event, outcome="unavailable", error="socket-error") if value is None
        else network(event, outcome="observed", **{key: value})
        for event, key, value in probes
    )
    exit_code = int(dns_rcode is None or http_status is None)
    stdout += network("fixture_completed", exit_code=exit_code)
    _, trace, _ = transcript(exit_code)
    captured = supervisor._Capture(outcome="exited", returncode=exit_code)
    captured.trace.append(trace)
    captured.stdout.append(stdout)
    output = BytesIO()
    supervisor._emit(output, captured, prefix=supervisor._NETWORK_PREFIX)
    return output.getvalue(), stdout, exit_code


class PairedManagedWorldTests(unittest.TestCase):
    def setUp(self):
        self.scenario = fixture.PairedNetworkSmokeBackendTests()
        self.addCleanup(self.scenario.doCleanups)
        self.scenario.setUp()
        self.ghost_deployment = self.scenario.lab.sha256

    def enroll_world(self, world):
        scenario = self.scenario
        enrolled = scenario.fixture.simulator
        network = world.settings()["network"]
        pins = SimulatorProviderPins(
            dns_sha256="a" * 64 if network["dns"]["mode"] == "simulated" else None,
            http_sha256="b" * 64 if network["http"]["enabled"] else None,
        )
        boot = enroll_simulator_boot(world, pins)
        peer = enroll_simulator_peer(boot, enrolled.topology.link)
        # A portable fixture receipt models a fresh image for this enrollment.
        archive_sha256 = sha256(boot.canonical_json + peer.canonical_json).hexdigest()
        image = replace(enrolled.image, enrollment_sha256=boot.sha256, peer_enrollment_sha256=peer.sha256,
                        archive_sha256=archive_sha256)
        paths = replace(enrolled.boot_policy, initrd=replace(enrolled.boot_policy.initrd, sha256=archive_sha256))
        observed_boot = replace(enrolled.boot, initrd=replace(enrolled.boot.initrd, sha256=archive_sha256))
        xml_enrollment = dict(
            baseline_xml=enrolled.baseline_xml, snapshot_xml=SNAPSHOT, boot_policy=paths, run_id=scenario.run_id,
            link_policy=enrolled.topology.link, simulator_boot=boot, peer_enrollment=peer, image=image,
        )
        inactive = build_paired_simulator_definition(enrolled.binding, **xml_enrollment)
        inactive_sha256 = sha256(inactive).hexdigest()
        active = validate_paired_simulator_definition(
            enrolled.binding, **xml_enrollment, inactive_xml=inactive, inactive_sha256=inactive_sha256,
            active_xml=active_view(inactive), active_id=8,
        ).active
        pair = scenario.fixture
        pair.simulator = replace(enrolled, simulator_boot=boot, peer_enrollment=peer, image=image,
                                 boot_policy=paths, boot=observed_boot, inactive_sha256=inactive_sha256)
        pair.s_paused = replace(pair.s_paused, enrollment=pair.simulator, active=active, boot=observed_boot)
        scenario.paused[fixture.SIMULATOR] = pair.s_paused
        scenario.lab = replace(scenario.lab, simulator=replace(
            scenario.lab.simulator, simulator_boot=boot, peer_enrollment=peer, image=image, boot=paths,
        ), analysis=replace(scenario.lab.analysis, peer_boot=paths))
        return boot, peer

    def run_world(self, world, *, qdisc, dns_rcode, http_status, seed):
        scenario = self.scenario
        boot, peer = self.enroll_world(world)
        link = link_frame(qdisc, boot=boot, peer=peer)
        dns = tuple(
            None if dns_rcode is None else dns_reply(transaction, nxdomain=dns_rcode == 3)
            for transaction in (UDP_TRANSACTION, TCP_TRANSACTION)
        )
        http = http_reply(http_status) if http_status is not None else None
        service = encode_simulator_readiness(world, dns_udp=dns[0], dns_tcp=dns[1], http=http)
        scenario.prefix = b"isolated fixture boot\n" + link + service
        scenario.ready = find_paired_simulator_readiness(scenario.prefix, boot=boot, peer=peer)
        self.assertIsNotNone(scenario.ready)
        capture, stdout, exit_code = analysis_transcript(dns_rcode, http_status)
        scripted_capture = fixture._ScriptedRole.capture_admitted

        def capture_admitted(role, budget, paused):
            original = scripted_capture(role, budget, paused)
            return replace(original, data=capture, size_bytes=len(capture))

        with patch.object(fixture._ScriptedRole, "capture_admitted", new=capture_admitted):
            result = scenario.session().run()
        self.assertEqual((result.outcome, result.cleanup, result.evidence, result.exit_code, result.pending),
                         (Outcome.COMPLETED, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE, exit_code, False))
        self.assertEqual((result.spec.world_sha256, result.spec.timeout_seconds), (world.sha256, world.timeout_seconds))
        self.assertNotEqual(scenario.lab.sha256, self.ghost_deployment)
        bundle = scenario.bundle()
        self.assertEqual(bundle.inspect(RawReference("fixture-stdout", 0, len(stdout))), stdout)
        fixture_exit, = (event for event in bundle.verify() if event.event_type is EventType.FIXTURE_EXIT)
        self.assertEqual(fixture_exit.payload.exit_code, exit_code)
        metadata = bundle.manifest.run.to_dict()
        self.assertEqual((metadata["world"], metadata["world_sha256"]), (world.settings(), world.sha256))
        self.assertEqual(metadata["lab"]["binding_sha256"], scenario.lab.sha256)
        sealed = verify_paired_network_smoke_readiness(bundle, scenario.lab.provenance)
        self.assertEqual(sealed.link.world_sha256, world.sha256)
        self.assertEqual(sealed.link.peer_enrollment_sha256, peer.sha256)
        self.assertEqual((sealed.link.raw_qdisc, sealed.link.observed_seed), (qdisc, seed))
        replies = sealed.service.readiness
        self.assertEqual((replies.configuration_sha256, replies.dns_udp, replies.dns_tcp, replies.http),
                         (boot.configuration_sha256, *dns, http))
        for record, original in ((sealed.link, link), (sealed.service, service)):
            self.assertEqual(bundle.inspect(RawReference(PAIRED_STARTUP_ARTIFACT, record.offset, record.length)), original)
        self.assertFalse(any(item.collector_id == PAIRED_STARTUP_COLLECTOR.id for item in bundle.manifest.coverage))
        return result

    def test_broken_retains_unshaped_link_nxdomain_and_fixed_503(self):
        world = load_world(EXAMPLES / "broken-internet.v1.json")
        self.run_world(world, qdisc=BASELINE, dns_rcode=3, http_status=503, seed=None)

    def test_slow_retains_seeded_latency_and_loss_in_its_sealed_world(self):
        world = load_world(EXAMPLES / "slow-internet.v1.json")
        original = self.run_world(world, qdisc=SLOW_QDISC, dns_rcode=0, http_status=200, seed=1)
        session = self.scenario.session()
        with (
            patch.object(session, "_controller", wraps=session._controller) as prepare,
            patch.object(Controller, "run", return_value=original) as dispatch,
        ):
            self.assertIs(session.replay(original.run_id), original)
        self.assertEqual(self.scenario.qualification.call_count, 2)
        prepare.assert_called_once_with(
            allow_new=False, replay_of=original.run_id, replay_source_manifest_sha256=self.scenario.bundle().manifest.sha256,
            launch=self.scenario.scripted_qualification(self.scenario.lab, self.scenario.root, None),
        )
        dispatch.assert_called_once_with(original.spec, cancellation=None)

    def test_http_only_custom_retains_latency_and_enabled_service_reply(self):
        settings = load_world(EXAMPLES / "custom.v1.json").settings()
        settings["experiment"]["timeout_seconds"] = 37
        world = validate_world(settings)
        verified = self.run_world(world, qdisc=CUSTOM_QDISC, dns_rcode=None, http_status=503, seed=42)
        self.assertEqual(verified.exit_code, 1)

    def test_slow_keeps_analysis_paused_when_original_qdisc_differs_from_claim(self):
        scenario = self.scenario
        world = load_world(EXAMPLES / "slow-internet.v1.json")
        boot, peer = self.enroll_world(world)
        service = encode_simulator_readiness(
            world, dns_udp=dns_reply(UDP_TRANSACTION), dns_tcp=dns_reply(TCP_TRANSACTION), http=http_reply(200),
        )
        valid = link_frame(SLOW_QDISC, boot=boot, peer=peer)
        scenario.ready = find_paired_simulator_readiness(valid + service, boot=boot, peer=peer)
        self.assertIsNotNone(scenario.ready)
        changed = link_frame(SLOW_QDISC.replace(b'"seed":1', b'"seed":2'), boot=boot, peer=peer)
        scenario.prefix = changed + service
        result = scenario.session().run()
        self.assertEqual((result.outcome, result.cleanup, result.evidence, result.pending),
                         (Outcome.FAILED, CleanupStatus.VERIFIED, EvidenceStatus.UNAVAILABLE, False))
        self.assertIn((fixture.SIMULATOR, Mutation.RESUME), scenario.mutations)
        self.assertNotIn((fixture.ANALYSIS, Mutation.RESUME), scenario.mutations)
        self.assertEqual(scenario.states, {fixture.ANALYSIS: "blank", fixture.SIMULATOR: "blank"})

    def test_dns_only_custom_refuses_http_capture_before_state_or_provider_work(self):
        settings = load_world(EXAMPLES / "broken-internet.v1.json").settings()
        settings["name"] = "custom"
        settings["network"]["http"] = {"enabled": False}
        self.enroll_world(validate_world(settings))
        scenario = self.scenario
        with self.assertRaisesRegex(ConfigurationError, "enabled HTTP simulator"):
            PairedNetworkSmokeSession(scenario.lab, scenario.root, operator_authorized=True, capture_http=True)
        scenario.registration.assert_not_called()
        self.assertFalse(scenario.evidence.exists())
        self.assertEqual(scenario.mutations, [])
