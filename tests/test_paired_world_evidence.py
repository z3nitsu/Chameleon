# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify durable paired evidence against synthetic connected world enrollments."""

from dataclasses import replace
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.console_capture import CaptureEnd, ConsoleCaptureResult, LogIdentity
from chameleon.controller import CleanupStatus, EvidenceStatus, Outcome, RunRecord, RunSpec
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import EvidenceError
from chameleon.events import EventType, RawReference
from chameleon.fixture_receipts import FixtureId
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_SHA256
from chameleon.network_smoke_store import NetworkSmokeEvidenceStore, read_paired_http_evidence
from chameleon.paired_http_console import encode_http_console_row, encode_http_console_source
from chameleon.paired_http_evidence import PairedHttpEvidence
from chameleon.paired_network_smoke_evidence import (
    PAIRED_ENROLLMENT_ARTIFACT, PAIRED_ENROLLMENT_COLLECTOR, PairedNetworkSmokeProvenance, PairedNetworkSmokeRole,
    read_paired_network_smoke_provenance, verify_paired_network_smoke_readiness,
)
from chameleon.replay import prepare_bundle_replay
from chameleon.simulation import compile_simulation
from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_peer_enrollment import enroll_simulator_peer
from chameleon.simulator_readiness import encode_simulator_readiness
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.worlds import load_world, validate_world
from test_http_log import line
from test_network_smoke_definition import BOOT as ANALYSIS_BOOT, PAIRED_IMAGE, PEER as ANALYSIS_PEER, inputs
from test_network_smoke_evidence import result, transcript
from test_network_smoke_store import DEPLOYMENT, EXAMPLES, RUN
from test_simulator_boot import BOTH
from test_simulator_link import POLICY
from test_simulator_paired_console import BASELINE, link_frame
from test_simulator_paired_definition import BOOT_POLICY, IMAGE, bind
from test_simulator_readiness import TCP_TRANSACTION, UDP_TRANSACTION, dns_reply, http_reply


_SLOW_QDISC = (
    b'[{"kind":"netem","handle":"1:","root":true,"options":{"limit":1000,"ecn":false,"gap":0,"seed":1,'
    b'"delay":{"delay":0.15,"jitter":0,"correlation":0},"loss-random":{"loss":0.05,"correlation":0}}}]\n'
)


def _world(name):
    return load_world(EXAMPLES / f"{name}.v1.json")


def _spec(world):
    return RunSpec(FixtureId.NETWORK, NETWORK_SMOKE_FIXTURE_SHA256, world.sha256, world.timeout_seconds)


def _prefix(paired, *, qdisc=BASELINE, capture_http=False):
    boot = paired.simulator_boot
    profile = compile_simulation(boot.world)
    nxdomain = profile.dns_response == "nxdomain"
    ready = encode_simulator_readiness(
        boot.world,
        dns_udp=dns_reply(UDP_TRANSACTION, nxdomain=nxdomain) if profile.dns_response else None,
        dns_tcp=dns_reply(TCP_TRANSACTION, nxdomain=nxdomain) if profile.dns_response else None,
        http=http_reply(profile.http_status_code) if profile.http_status_code is not None else None,
    )
    source = encode_http_console_source(boot) if capture_http else b""
    return link_frame(qdisc, boot=boot, peer=paired.simulator_peer) + source + ready


class PairedWorldEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.store = NetworkSmokeEvidenceStore(self.root)
        self.analysis, _ = inputs(paired=True)

    def _paired(self, world, pins=BOTH):
        boot = enroll_simulator_boot(world, pins)
        peer = enroll_simulator_peer(boot, POLICY)
        return PairedNetworkSmokeProvenance(
            deployment_sha256=DEPLOYMENT, pair_enrollment_sha256="3" * 64,
            analysis=PairedNetworkSmokeRole.from_binding(self.analysis, ANALYSIS_BOOT),
            simulator=PairedNetworkSmokeRole.from_binding(bind(), BOOT_POLICY),
            analysis_image=PAIRED_IMAGE, analysis_peer=ANALYSIS_PEER,
            simulator_image=replace(IMAGE, enrollment_sha256=boot.sha256, peer_enrollment_sha256=peer.sha256),
            simulator_boot=boot, simulator_peer=peer,
        )

    def _reserve(self, paired, *, world=None, **overrides):
        world = paired.simulator_boot.world if world is None else world
        parameters = {
            "world": world, "spec": _spec(world), "lab_binding_sha256": DEPLOYMENT,
            "vm_uuid": self.analysis.domain_uuid, "snapshot_name": self.analysis.snapshot_name,
            "baseline_sha256": self.analysis.snapshot_xml_sha256, "paired": paired,
        }
        self.store.reserve(RUN, **(parameters | overrides))

    def _terminal(self, world, *, complete=False):
        return RunRecord(
            RUN, "paired-analysis-lab", DEPLOYMENT, _spec(world), "2026-12-08T00:00:00Z", "2026-12-08T00:00:02Z",
            Outcome.COMPLETED if complete else Outcome.CANCELLED, 0 if complete else None,
            EvidenceStatus.COMPLETE if complete else EvidenceStatus.UNAVAILABLE, CleanupStatus.VERIFIED, True, True,
        )

    def test_broken_internet_seals_exact_enrollment_nxdomain_503_and_http_observation(self):
        world = _world("broken-internet")
        paired = self._paired(world)
        self._reserve(paired, capture_http=True)
        prefix = _prefix(paired, capture_http=True)
        self.store.stage_simulator_readiness(RUN, prefix)
        self.store.stage_capture(RUN, result(transcript(0)[0]))
        console = prefix + encode_http_console_row(line(status="503"), offset=0)
        evidence = PairedHttpEvidence.from_capture(
            run_id=RUN, provenance=paired, startup_prefix=prefix,
            capture=ConsoleCaptureResult(console, CaptureEnd.EOF, len(console), LogIdentity(1, 2)),
        )
        self.store.stage_http_capture(RUN, evidence)
        bundle = NetworkSmokeEvidenceStore(self.root).publish(self._terminal(world, complete=True))
        self.assertEqual(read_paired_network_smoke_provenance(bundle), paired)
        self.assertEqual(prepare_bundle_replay(bundle).run_spec(), _spec(world))
        readiness = verify_paired_network_smoke_readiness(bundle, paired).service.readiness
        self.assertEqual(readiness.dns_udp, dns_reply(UDP_TRANSACTION, nxdomain=True))
        self.assertEqual(readiness.dns_tcp, dns_reply(TCP_TRANSACTION, nxdomain=True))
        self.assertEqual(readiness.http, http_reply(503))
        response = read_paired_http_evidence(bundle).normalize().events[-1]
        self.assertIs(response.event_type, EventType.HTTP_RESPONSE)
        self.assertEqual(response.payload.status_code, 503)

    def test_slow_internet_reopens_and_verifies_the_shaped_console_readback(self):
        world = _world("slow-internet")
        paired = self._paired(world)
        self._reserve(paired)
        with self.assertRaisesRegex(EvidenceError, "does not establish local readiness"):
            self.store.stage_simulator_readiness(RUN, _prefix(paired, qdisc=_SLOW_QDISC.replace(b'"seed":1', b'"seed":2')))
        self.store.stage_simulator_readiness(RUN, _prefix(paired, qdisc=_SLOW_QDISC))
        bundle = NetworkSmokeEvidenceStore(self.root).publish(self._terminal(world))
        self.assertEqual(read_paired_network_smoke_provenance(bundle), paired)
        readiness = verify_paired_network_smoke_readiness(bundle, paired)
        self.assertEqual(readiness.link.raw_qdisc, _SLOW_QDISC)
        self.assertEqual(readiness.link.observed_seed, 1)

    def test_dns_only_custom_preserves_startup_and_rejects_selecting_http(self):
        custom = _world("ghost-internet").settings()
        custom["name"] = "custom"
        custom["network"]["http"] = {"enabled": False}
        world = validate_world(custom)
        paired = self._paired(world, SimulatorProviderPins(dns_sha256=BOTH.dns_sha256, http_sha256=None))
        with self.assertRaisesRegex(EvidenceError, "HTTP enabled in the enrolled simulator world"):
            self._reserve(paired, capture_http=True)
        self.assertFalse((self.root / ".network-smoke").exists())
        self._reserve(paired)
        self.store.stage_simulator_readiness(RUN, _prefix(paired))
        bundle = self.store.publish(self._terminal(world))
        self.assertEqual(read_paired_network_smoke_provenance(bundle), paired)
        readiness = verify_paired_network_smoke_readiness(bundle, paired).service.readiness
        self.assertIsNone(readiness.http)
        self.assertEqual(readiness.dns_udp, dns_reply(UDP_TRANSACTION))

    def test_reservation_refuses_a_different_enrolled_world_blackout_and_forged_plan(self):
        world = _world("broken-internet")
        paired = self._paired(world)
        with self.assertRaisesRegex(EvidenceError, "exact enrolled connected world"):
            self._reserve(paired, world=_world("ghost-internet"))
        for wrong in (_world("blackout"), replace(world, canonical_json=world.canonical_json + b"\n"),
                      replace(world, timeout_seconds=world.timeout_seconds + 1)):
            with self.subTest(wrong=wrong), self.assertRaisesRegex(EvidenceError, "reserved world plan is invalid"):
                self._reserve(paired, world=wrong)
        self.assertFalse((self.root / ".network-smoke").exists())

    def test_provenance_refuses_a_cross_world_boot_peer_or_forged_plan(self):
        world = _world("broken-internet")
        paired = self._paired(world)
        ghost = self._paired(_world("ghost-internet"))
        for components in ({"simulator_boot": ghost.simulator_boot}, {"simulator_peer": ghost.simulator_peer}):
            with (
                self.subTest(components=components),
                self.assertRaisesRegex(EvidenceError, "image or peer enrollment differs"),
            ):
                replace(paired, **components)
        forged_boot = replace(paired.simulator_boot)
        object.__setattr__(forged_boot, "world", replace(world, canonical_json=world.canonical_json + b" "))
        with self.assertRaisesRegex(EvidenceError, "canonical connected simulator world"):
            replace(paired, simulator_boot=forged_boot)
        object.__setattr__(forged_boot, "world", ghost.simulator_boot.world)
        with self.assertRaisesRegex(EvidenceError, "boot differs from its canonical enrollment"):
            replace(paired, simulator_boot=forged_boot)

    def test_sealed_reader_refuses_metadata_for_a_different_connected_world(self):
        world = _world("broken-internet")
        paired = self._paired(world)
        self._reserve(paired)
        bundle = self.store.publish(self._terminal(world))
        metadata = bundle.manifest.run.to_dict()
        ghost = _world("ghost-internet")
        metadata.update(world=ghost.settings(), world_sha256=ghost.sha256)
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        writer = EvidenceWriter(root, metadata)
        sealed = bundle.inspect(RawReference(PAIRED_ENROLLMENT_ARTIFACT, 0, len(paired.encoded())))
        writer.add_artifact(PAIRED_ENROLLMENT_ARTIFACT, PAIRED_ENROLLMENT_COLLECTOR.id, BytesIO(sealed))
        writer.seal(ended_at="2026-12-08T00:00:02Z", outcome="cancelled", exit_code=None, cleanup="verified",
                    coverage=[], limitations=[])
        changed = EvidenceBundle.open(root, RUN)
        changed.verify()
        with self.assertRaisesRegex(EvidenceError, "sealed paired provenance differs from the run metadata"):
            read_paired_network_smoke_provenance(changed)
