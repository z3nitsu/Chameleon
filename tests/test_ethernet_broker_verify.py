# SPDX-License-Identifier: GPL-3.0-or-later

from io import BytesIO
import json
from pathlib import Path
from struct import Struct
from tempfile import TemporaryDirectory
import unittest

from chameleon.ethernet_broker_verify import verify_ethernet_broker_events
from chameleon.evidence import EvidenceBundle, EvidenceError, EvidenceWriter
from test_evidence import RUN_ID, metadata, seal


_COLLECTOR = {"id": "ethernet-broker", "version": "1.0.0"}
_ONE = "ethernet-frames-1"
_TWO = "ethernet-frames-2"
_INPUT = bytes(range(14))
_OUTPUT = bytes(range(14, 28))
_HEADER = Struct("!4sHHH")
_NO_OUTPUT = {
    "environment_id": "test-environment", "ingress_machine": "sender", "ingress_network": "inbound",
    "disposition": "no-output",
}
_WRITTEN = _NO_OUTPUT | {
    "disposition": "written", "delivery_kind": "udp", "egress_machine": "receiver", "egress_network": "outbound",
}
_LOST = _NO_OUTPUT | {
    "disposition": "simulated-loss", "impairment_attempt": 1, "wait_ns": 0,
    "egress_machine": "receiver", "egress_network": "outbound",
}


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _row(
    *, payload=_NO_OUTPUT, time=100, ordinal=1, port_sequence=1, artifact=_ONE, offset=0,
    raw_metadata=None, ingress=_INPUT, egress=b"", magic=b"CHE1",
):
    if raw_metadata is None:
        raw_metadata = _json({"completed_ns": time, "payload": payload, "port_sequence": port_sequence})
    raw = _HEADER.pack(magic, len(raw_metadata), len(ingress), len(egress)) + raw_metadata + ingress + egress
    event = {
        "schema_version": 1, "experiment_id": RUN_ID, "event_id": f"ethernet-exchange-{ordinal}",
        "event_type": "ethernet-exchange", "collector": _COLLECTOR, "source_sequence": ordinal,
        "observed_at": {"clock_domain": "ethernet-broker", "basis": "monotonic", "timestamp": time},
        "raw_ref": {"artifact_id": artifact, "offset": offset, "length": len(raw)}, "payload": payload,
    }
    return raw, event


class EthernetBrokerVerificationTests(unittest.TestCase):
    def _bundle(self, artifacts, events, *, collector=_COLLECTOR):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        writer = EvidenceWriter(root, metadata() | {"collectors": [collector], "required_coverage": []})
        for name, raw in artifacts.items():
            writer.add_artifact(name, collector["id"], BytesIO(raw))
        for event in events:
            writer.add_event(event)
        seal(writer, [], outcome="interrupted", exit_code=None)
        return EvidenceBundle.open(root, RUN_ID), root / RUN_ID

    def test_verified_stream_and_projection_allow_independent_port_clock_order(self):
        first, event1 = _row(payload=_WRITTEN, time=200, egress=_OUTPUT)
        second, event2 = _row(payload=_NO_OUTPUT | {"ingress_machine": "other"}, time=100, ordinal=2, offset=len(first))
        third, event3 = _row(payload=_LOST, time=200, ordinal=3, port_sequence=2, artifact=_TWO, egress=_OUTPUT)
        bundle, _ = self._bundle({_ONE: first + second, _TWO: third, "ethernet-inventory": b"{}"},
                                 [event1, event2, event3])
        verify_ethernet_broker_events(bundle, bundle.verify())
        with bundle.open_artifact(_TWO) as stream:
            self.assertEqual(stream.read(_HEADER.size), third[:_HEADER.size])
            self.assertEqual(stream.read(len(third)), third[_HEADER.size:])
        self.assertTrue(stream.closed)

    def test_absence_allowed_but_missing_unknown_and_modified_artifacts_refused(self):
        absent, _ = self._bundle({"ethernet-inventory": b"{}"}, [])
        verify_ethernet_broker_events(absent, absent.verify())
        for name in ("not-retained", "../ethernet-inventory"):
            with self.subTest(name=name), self.assertRaises(EvidenceError), absent.open_artifact(name):
                self.fail("Unexpected artifact opened")

        raw, event = _row()
        bundle, path = self._bundle({_ONE: raw}, [event])
        retained = bundle.verify()
        (path / f"artifact-{_ONE}.raw").write_bytes(raw[:-1] + b"x")
        with self.assertRaisesRegex(EvidenceError, "integrity"):
            verify_ethernet_broker_events(bundle, retained)

    def test_resealed_metadata_cannot_change_the_port_sequence_timestamp_or_projection(self):
        expected = {"completed_ns": 100, "payload": _NO_OUTPUT, "port_sequence": 1}
        for spoof in (
            _json(expected | {"completed_ns": 101}), _json(expected | {"port_sequence": True}),
            _json(expected | {"port_sequence": 2}), _json(expected | {"payload": _NO_OUTPUT | {"ingress_machine": "other"}}),
            _json(expected)[:-1] + b',"port_sequence":1}', _json(expected) + b" ",
        ):
            with self.subTest(metadata=spoof):
                raw, event = _row(raw_metadata=spoof)
                bundle, _ = self._bundle({_ONE: raw}, [event])
                with self.assertRaisesRegex(EvidenceError, "metadata"):
                    verify_ethernet_broker_events(bundle, bundle.verify())

    def test_resealed_row_framing_and_disposition_are_checked(self):
        for edits in (
            {"ingress": _INPUT[:-1]}, {"egress": _OUTPUT}, {"payload": _WRITTEN},
            {"payload": _LOST}, {"payload": _WRITTEN, "egress": b"x" * 1515}, {"magic": b"CHE2"},
        ):
            with self.subTest(edits=edits):
                raw, event = _row(**edits)
                bundle, _ = self._bundle({_ONE: raw}, [event])
                with self.assertRaisesRegex(EvidenceError, "framing|disposition"):
                    verify_ethernet_broker_events(bundle, bundle.verify())

    def test_resealed_locators_must_tile_all_frame_artifacts(self):
        raw, event = _row()
        for shards, events in (
            ({_ONE: raw + b"trailing"}, [event]), ({_ONE: raw, _TWO: raw}, [event]), ({_TWO: raw}, []),
            ({_ONE: b" " + raw}, [event | {"raw_ref": event["raw_ref"] | {"offset": 1}}]),
            ({_ONE: raw}, [event | {"raw_ref": event["raw_ref"] | {"length": len(raw) - 1}}]),
        ):
            with self.subTest(shards=tuple(shards), events=events):
                bundle, _ = self._bundle(shards, events)
                with self.assertRaises(EvidenceError):
                    verify_ethernet_broker_events(bundle, bundle.verify())

    def test_collector_identity_event_sequence_and_port_clock_are_pinned(self):
        raw, event = _row()
        earlier, earlier_event = _row(time=99, port_sequence=2, ordinal=2, offset=len(raw))
        regressed, _ = self._bundle({_ONE: raw + earlier}, [event, earlier_event])
        with self.assertRaisesRegex(EvidenceError, "time"):
            verify_ethernet_broker_events(regressed, regressed.verify())
        for changed in (
            {"event_id": "ethernet-exchange-2"}, {"source_sequence": 2},
            {"event_type": "lifecycle", "payload": {"phase": "reserve"}},
            {"observed_at": event["observed_at"] | {"clock_domain": "another-clock"}},
        ):
            with self.subTest(changed=changed):
                bundle, _ = self._bundle({_ONE: raw}, [event | changed])
                with self.assertRaisesRegex(EvidenceError, "identity"):
                    verify_ethernet_broker_events(bundle, bundle.verify())
        bad_collector = _COLLECTOR | {"version": "2.0.0"}
        bundle, _ = self._bundle({_ONE: raw}, [event | {"collector": bad_collector}], collector=bad_collector)
        with self.assertRaisesRegex(EvidenceError, "version"):
            verify_ethernet_broker_events(bundle, bundle.verify())


if __name__ == "__main__":
    unittest.main()
