# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise zero-NIC admission, prefix recovery and sealed resource verification."""

from base64 import b64decode
from dataclasses import replace
from hashlib import sha256
import json
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon import smoke_evidence
from chameleon.controller import Budget, EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.events import EventType
from chameleon.network_smoke_resources import MAX_ZERO_NIC_ADMISSION_BYTES, ZERO_NIC_ADMISSION, read_zero_nic_resource_events
from chameleon.network_smoke_store import NetworkSmokeEvidenceStore
from chameleon.qemu_resource_capture import encode_qemu_resource_capture
from chameleon.replay import ReplayError, prepare_bundle_replay
from chameleon.research_api import ResearchAPI, ResearchAPIError
from chameleon.smoke_journal import ProcessGeneration
from test_network_smoke_evidence import result
import test_network_smoke_store as fixture
from test_qemu_resource_capture import PID, START, frame, observation


RUN = fixture.RUN
GENERATION = ProcessGeneration(7, PID, START)
FIRST = (100_000, observation())
LAST = (1_300_000_000, observation(user=48, rss=400))


def capture(*entries, run_id=RUN):
    return encode_qemu_resource_capture(entries, experiment_id=run_id)


class ZeroNicResourceTests(unittest.TestCase):
    def setUp(self):
        self.lab = fixture.NetworkSmokeStoreTests()
        self.addCleanup(self.lab.doCleanups)
        self.lab.setUp()
        self.store = self.lab.store
        self.prefix = self.lab.stage / "resources.stage"
        self.admission = self.lab.stage / f"{ZERO_NIC_ADMISSION}.stage"

    def prepare(self):
        self.store.reserve(RUN, **self.lab.reservation, capture_resources=True)
        self.store.stage_zero_nic_admission(RUN, GENERATION)
        self.store.stage_zero_nic_resources(RUN, capture(FIRST))

    def test_unselected_and_pre_admission_captures_cannot_enter_the_spool(self):
        self.store.reserve(RUN, **self.lab.reservation)
        with self.assertRaises(EvidenceError):
            self.store.stage_zero_nic_admission(RUN, GENERATION)
        with self.assertRaises(EvidenceError):
            self.store.stage_zero_nic_resources(RUN, capture(FIRST))
        self.assertFalse(self.prefix.exists())
        self.assertFalse(self.admission.exists())
        self.prefix.write_bytes(capture(FIRST))
        with self.assertRaises(EvidenceError):
            self.store.observation(RUN)

    def test_reservation_must_precede_admission_and_pin_the_selected_roster(self):
        with self.assertRaises(EvidenceError):
            self.store.reserve(RUN, **self.lab.reservation, capture_resources=1)
        self.store.reserve(RUN, **self.lab.reservation, capture_resources=True)
        for action in (
            lambda: self.store.stage_zero_nic_resources(RUN, capture(FIRST)),
            lambda: self.store.stage_capture(RUN, result(self.lab.raw)),
            lambda: self.store.stage_zero_nic_admission(RUN, replace(GENERATION, pid=1)),
            lambda: self.store.reserve(RUN, **self.lab.reservation),
        ):
            with self.assertRaises(EvidenceError):
                action()
        self.assertFalse(self.store.has_capture(RUN))
        reservation = self.lab.stage / "reservation.json"
        metadata = json.loads(reservation.read_bytes())
        self.assertEqual(metadata["schema_version"], 8)
        for version in (1, 6, 7, 9):
            reservation.write_bytes(canonical_json(metadata | {"schema_version": version}) + b"\n")
            with self.subTest(version=version), self.assertRaises(EvidenceError):
                self.store.stage_zero_nic_admission(RUN, GENERATION)

    def test_reopened_store_cannot_replace_or_rebind_the_original_sample_prefix(self):
        self.prepare()
        reopened = NetworkSmokeEvidenceStore(self.lab.root)
        reopened.stage_zero_nic_admission(RUN, GENERATION)
        with self.assertRaises(EvidenceError):
            reopened.stage_zero_nic_admission(RUN, replace(GENERATION, active_id=9))
        for bad in (
            capture(FIRST, run_id="d" * 32), capture((FIRST[0], observation(start=START + 1))),
            capture((FIRST[0], observation(pid=PID + 1))), capture((FIRST[0], observation(rss=284)), LAST),
            capture((FIRST[0] + 1, FIRST[1]), LAST), capture(FIRST) + b"!",
        ):
            with self.assertRaises(EvidenceError):
                reopened.stage_zero_nic_resources(RUN, bad)
        self.assertEqual(self.prefix.read_bytes(), capture(FIRST))
        reopened.stage_zero_nic_resources(RUN, capture(FIRST, LAST))
        with self.assertRaises(EvidenceError):
            reopened.stage_zero_nic_resources(RUN, capture(FIRST))
        reopened.stage_capture(RUN, result(self.lab.raw))
        sealed = reopened.publish(self.lab.terminal())
        reopened.stage_zero_nic_resources(RUN, capture(FIRST, LAST))
        with self.assertRaises(EvidenceError):
            reopened.stage_zero_nic_resources(RUN, capture(FIRST, LAST, (LAST[0] + 1, LAST[1])))
        api = ResearchAPI(self.lab.root)
        pin = sealed.manifest.sha256
        page = api.events(RUN, event_type=EventType.RESOURCE_SAMPLE, manifest_sha256=pin)
        self.assertEqual(page.events, read_zero_nic_resource_events(sealed, verified_events=sealed.verify()))
        for event, sample in zip(page.events, (FIRST, LAST), strict=True):
            raw = api.inspect(RUN, event.event_id, manifest_sha256=pin).to_dict()
            self.assertEqual(b64decode(raw["data"], validate=True), frame(*sample))

    def test_lost_sync_can_recover_only_the_validated_prefix_without_a_console(self):
        self.prepare()
        with (
            patch.object(smoke_evidence, "_sync_directory", side_effect=OSError),
            self.assertRaises(smoke_evidence.SmokeResourceWriteError),
        ):
            self.store.stage_zero_nic_resources(RUN, capture(FIRST, LAST))
        reopened = NetworkSmokeEvidenceStore(self.lab.root)
        recovered = self.lab.terminal(outcome=Outcome.FAILED, exit_code=None, evidence=EvidenceStatus.UNAVAILABLE)
        status = reopened.publish_terminal(recovered, Budget(RUN, monotonic() + 10))
        self.assertIs(status, EvidenceStatus.PARTIAL)
        bundle = EvidenceBundle.open(self.lab.root, RUN)
        self.assertEqual(len(bundle.verify()), 2)
        api = ResearchAPI(self.lab.root)
        self.assertEqual(api.events(RUN, manifest_sha256=bundle.manifest.sha256).events, bundle.verify())
        with self.assertRaises(ReplayError):
            prepare_bundle_replay(bundle)
        self.reseal_with_invalid_admissions(bundle)

    def test_resealed_admission_cannot_redirect_completed_replay_or_inspection(self):
        self.prepare()
        self.store.stage_capture(RUN, result(self.lab.raw))
        bundle = self.store.publish(self.lab.terminal())
        prepare_bundle_replay(bundle, require_network_smoke_analysis=True)
        self.reseal_with_invalid_admissions(bundle)

    def reseal_with_invalid_admissions(self, bundle):
        directory = self.lab.root / RUN
        manifest = bundle.manifest.to_dict()
        entry, = [item for item in manifest["artifacts"] if item["artifact_id"] == ZERO_NIC_ADMISSION]
        path = directory / f"artifact-{ZERO_NIC_ADMISSION}.raw"
        data = json.loads(path.read_bytes())
        events = bundle.verify()
        alternatives = [
            {"run_id": "d" * 32}, {"deployment_sha256": "4" * 64}, {"vm_uuid": "09999999-9999-4999-8999-999999999999"},
            {"process": dict(data["process"], pid=PID + 1)}, {"process": dict(data["process"], start_ticks=START + 1)},
            {"process": dict(data["process"], active_id=True)}, {"schema_version": 2}, {"extra": 1},
        ]
        invalid = [canonical_json(data | changes) + b"\n" for changes in alternatives]
        invalid += [b" " * (MAX_ZERO_NIC_ADMISSION_BYTES + 1), b"{", canonical_json(data) + b"\n\n"]
        api = ResearchAPI(self.lab.root)
        for index, raw in enumerate(invalid):
            with self.subTest(index=index):
                path.write_bytes(raw)
                entry.update(size_bytes=len(raw), sha256=sha256(raw).hexdigest())
                (directory / "manifest.json").write_bytes(canonical_json(manifest) + b"\n")
                changed = EvidenceBundle.open(self.lab.root, RUN)
                self.assertEqual(changed.verify(), events)
                with self.assertRaises(EvidenceError):
                    read_zero_nic_resource_events(changed, verified_events=events)
                with self.assertRaises(ResearchAPIError):
                    api.events(RUN, manifest_sha256=changed.manifest.sha256)
                with self.assertRaises(ReplayError):
                    prepare_bundle_replay(changed, manifest_sha256=changed.manifest.sha256)


if __name__ == "__main__":
    unittest.main()
