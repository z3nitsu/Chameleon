# SPDX-License-Identifier: GPL-3.0-or-later

import json
import unittest
from dataclasses import FrozenInstanceError

from chameleon.events import (
    MAX_COUNTER,
    MAX_DNS_ANSWERS,
    MAX_PATH_BYTES,
    ClockBasis,
    ConnectionAttempt,
    ConnectionOutcome,
    DnsQuery,
    DnsResponse,
    EthernetBrokerExchange,
    Event,
    EventType,
    EventValidationError,
    FileActivity,
    FixtureExit,
    HttpRequest,
    HttpResponse,
    InboundConnection,
    Lifecycle,
    ObservationTime,
    ProcessExit,
    ProcessStart,
    RegistryActivity,
    ResourceSample,
)


def sample(event_type: str = "lifecycle", payload: dict[str, object] | None = None) -> dict:
    return {
        "schema_version": 1,
        "experiment_id": "12345678123442348234123456789abc",
        "event_id": "event-1",
        "event_type": event_type,
        "collector": {"id": "test-collector", "version": "1.0.0"},
        "source_sequence": 1,
        "observed_at": {"clock_domain": "guest", "basis": "utc", "timestamp": "2026-12-08T15:00:00.125Z"},
        "raw_ref": {"artifact_id": "collector-raw", "offset": 17, "length": 42},
        "payload": {"phase": "execute"} if payload is None else payload,
    }


class NormalizedEventTests(unittest.TestCase):
    def test_each_event_has_a_typed_payload_and_round_trips(self) -> None:
        key = {"key_path": r"HKEY_LOCAL_MACHINE\Software\Example", "view": "64-bit"}
        cases = [
            (EventType.PROCESS_START, {"pid": 3, "parent_pid": 1, "executable": "/usr/bin/python3"}, ProcessStart),
            (EventType.PROCESS_EXIT, {"pid": 3, "exit_code": 0}, ProcessExit),
            (EventType.FILE_CREATE, {"path": "activity.txt", "pid": 3}, FileActivity),
            (EventType.FILE_CREATE_OR_OVERWRITE, {"path": "activity.txt", "pid": 3}, FileActivity),
            (EventType.FILE_MODIFY, {"path": "activity.txt"}, FileActivity),
            (EventType.FILE_DELETE, {"path": "activity.txt"}, FileActivity),
            (EventType.REGISTRY_KEY_CREATE, key, RegistryActivity),
            (EventType.REGISTRY_KEY_DELETE, key, RegistryActivity),
            (EventType.REGISTRY_VALUE_SET, dict(key, value_name="Example"), RegistryActivity),
            (EventType.REGISTRY_VALUE_DELETE, dict(key, value_name=""), RegistryActivity),
            (EventType.DNS_QUERY, {"name": "fixture.test.", "query_type": 1}, DnsQuery),
            (EventType.DNS_RESPONSE, {"name": "fixture.test.", "query_type": 1, "response_code": 3}, DnsResponse),
            (EventType.HTTP_REQUEST, {"method": "GET", "target": "/fixture", "host": "fixture.test"}, HttpRequest),
            (EventType.HTTP_RESPONSE, {"status_code": 503, "request_event_id": "http-request-1"}, HttpResponse),
            (
                EventType.CONNECTION_ATTEMPT,
                {"protocol": "tcp", "destination_ip": "2001:db8::1", "destination_port": 8080},
                ConnectionAttempt,
            ),
            (
                EventType.CONNECTION_INBOUND,
                {"pid": 4, "protocol": "udp", "source_ip": "2001:db8::1", "source_port": 0,
                 "destination_ip": "2001:db8::2", "destination_port": 65535},
                InboundConnection,
            ),
            (EventType.CONNECTION_OUTCOME, {"outcome": "failed", "attempt_event_id": "attempt-1"}, ConnectionOutcome),
            (EventType.ETHERNET_EXCHANGE, {"environment_id": "lab", "ingress_machine": "peer", "ingress_network": "lan",
                                           "disposition": "no-output"}, EthernetBrokerExchange),
            (EventType.FIXTURE_EXIT, {"fixture_id": "blackout-smoke", "exit_code": 2}, FixtureExit),
            (EventType.RESOURCE_SAMPLE, {"scope": "process", "pid": 1, "cpu_time_ns": 0}, ResourceSample),
            (EventType.LIFECYCLE, {"phase": "execute"}, Lifecycle),
        ]
        self.assertEqual({kind for kind, _, _ in cases}, set(EventType))
        for kind, payload, payload_type in cases:
            with self.subTest(event_type=kind):
                event = Event.from_mapping(sample(kind.value, payload))
                self.assertIs(event.event_type, kind)
                self.assertIsInstance(event.payload, payload_type)
                self.assertEqual(event.to_dict(), sample(kind.value, payload))
                self.assertEqual(Event.from_mapping(event.to_dict()), event)
                serialized = event.canonical_json()
                self.assertEqual(Event.from_mapping(json.loads(serialized)), event)
                self.assertEqual(Event.from_mapping(json.loads(serialized)).canonical_json(), serialized)

    def test_canonical_encoding_preserves_untrusted_text_as_data(self) -> None:
        path = "scratch/résultat\n\u001b.txt"
        event = Event.from_mapping(sample("file-create", {"path": path}))
        serialized = event.canonical_json()
        self.assertEqual(json.loads(serialized)["payload"]["path"], path)
        self.assertIn("résultat".encode("utf-8"), serialized)
        self.assertNotIn(b"\n", serialized)
        self.assertNotIn(b"\x1b", serialized)
        self.assertEqual(Event.from_mapping(dict(reversed(list(event.to_dict().items())))).canonical_json(), serialized)
        self.assertEqual(
            (event.raw_ref.artifact_id, event.raw_ref.offset, event.raw_ref.length),
            ("collector-raw", 17, 42),
        )

    def test_parsed_values_are_independent_of_input_and_exported_mappings(self) -> None:
        payload = {"name": "fixture.test.", "query_type": 1, "response_code": 0, "answers": ["192.0.2.1"]}
        data = sample("dns-response", payload)
        event = Event.from_mapping(data)
        data["collector"]["id"] = "changed"
        payload["answers"].append("192.0.2.2")
        event.to_dict()["payload"]["answers"].append("192.0.2.3")
        self.assertEqual(event.collector.id, "test-collector")
        self.assertEqual(event.payload.answers, ("192.0.2.1",))
        with self.assertRaises(FrozenInstanceError):
            event.event_id = "changed"

    def test_absent_measurements_and_links_get_no_fabricated_defaults(self) -> None:
        options = [
            ("process-start", {"pid": 1}),
            ("process-exit", {"pid": 1}),
            ("http-response", {"status_code": 200}),
            ("connection-outcome", {"outcome": "timed-out"}),
            ("resource-sample", {"scope": "guest", "memory_bytes": 0}),
        ]
        for kind, payload in options:
            with self.subTest(event_type=kind):
                self.assertEqual(Event.from_mapping(sample(kind, payload)).to_dict()["payload"], payload)
        payload = {"name": "fixture.test.", "query_type": 1, "response_code": 0}
        omitted = Event.from_mapping(sample("dns-response", payload))
        observed_empty = Event.from_mapping(sample("dns-response", dict(payload, answers=[])))
        self.assertIsNone(omitted.payload.answers)
        self.assertEqual(observed_empty.payload.answers, ())
        self.assertNotIn("answers", omitted.to_dict()["payload"])
        self.assertEqual(observed_empty.to_dict()["payload"]["answers"], [])

    def test_clock_records_preserve_explicit_basis_and_validate_values(self) -> None:
        examples = [
            (ClockBasis.UTC, "2026-12-08T15:00:00Z"),
            (ClockBasis.UTC, "2026-12-08T15:00:00.123456+00:00"),
            (ClockBasis.MONOTONIC, 0),
        ]
        for basis, timestamp in examples:
            data = {"clock_domain": "guest", "basis": basis.value, "timestamp": timestamp}
            observed = ObservationTime.from_mapping(data)
            self.assertEqual(observed.to_dict(), data)
            self.assertIs(observed.basis, basis)
        cases = [
            ("unknown", 0), ([], 0), ("monotonic", True), ("monotonic", -1), ("monotonic", MAX_COUNTER + 1),
            ("utc", 0), ("utc", "2026-02-30T15:00:00Z"), ("utc", "2026-12-08T15:00:00+01:00"),
            ("utc", "2026-12-08T15:00:00"), ("utc", "2026-12-08T15:00:00.1234567Z"),
        ]
        for basis, timestamp in cases:
            with self.subTest(basis=basis, timestamp=timestamp):
                with self.assertRaises(EventValidationError):
                    ObservationTime.from_mapping({"clock_domain": "guest", "basis": basis, "timestamp": timestamp})

    def test_invalid_envelopes_reject_unknown_keys_and_wrong_scalar_types(self) -> None:
        cases = [
            ("schema_version", True), ("schema_version", 2), ("experiment_id", "run-1"), ("event_id", "a" * 65),
            ("event_id", "external/id"), ("event_type", []), ("event_type", "future-event"), ("source_sequence", 0),
            ("source_sequence", 1.0), ("source_sequence", True), ("source_sequence", MAX_COUNTER + 1),
            ("collector", {"id": "collector"}), ("collector", {"id": "collector", "version": "1", "extra": 0}),
            ("observed_at", {"clock_domain": "", "basis": "monotonic", "timestamp": 0}),
            ("payload", {"phase": "execute", "unrecognized": 0}), ("raw_ref", None), ("unrecognized", 0),
        ]
        for key, value in cases:
            with self.subTest(key=key, value=value), self.assertRaises(EventValidationError):
                Event.from_mapping(dict(sample(), **{key: value}))
        incomplete = sample()
        del incomplete["raw_ref"]
        with self.assertRaises(EventValidationError):
            Event(incomplete)

    def test_raw_reference_requires_bounded_nonempty_range_and_identifier(self) -> None:
        for key, value in [
            ("artifact_id", "dir/file"), ("offset", -1), ("offset", True), ("offset", MAX_COUNTER),
            ("length", 0), ("length", MAX_COUNTER), ("extra", 0),
        ]:
            data = sample()
            data["raw_ref"][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(EventValidationError):
                Event.from_mapping(data)
        data = sample()
        data["raw_ref"] = {"artifact_id": "raw", "offset": MAX_COUNTER - 1, "length": 1}
        self.assertEqual(Event.from_mapping(data).raw_ref.length, 1)

    def test_payload_constraints_reject_missing_contradictory_and_oversized_values(self) -> None:
        cases = [
            ("process-start", {"pid": True}),
            ("process-start", {"pid": 1, "parent_pid": None}),
            ("process-exit", {"pid": 1, "exit_code": 1, "signal": 9}),
            ("dns-response", {"name": "fixture.test", "query_type": 1, "response_code": 4096}),
            ("dns-response", {"name": "fixture.test", "query_type": 1, "response_code": 0, "answers": ["text"] * 17}),
            ("http-request", {"method": "GET invalid", "target": "/fixture"}),
            ("http-response", {"status_code": 600}),
            ("connection-attempt", {"protocol": "tcp", "destination_ip": "fixture.test", "destination_port": 8080}),
            ("connection-outcome", {"outcome": "connected", "error": "unexpected"}),
            ("fixture-exit", {"fixture_id": "fixture", "exit_code": 2**31}),
            ("resource-sample", {"scope": "process", "cpu_time_ns": 0}),
            ("resource-sample", {"scope": "guest", "pid": 1, "cpu_time_ns": 0}),
            ("resource-sample", {"scope": "guest"}),
            ("file-delete", {}),
            ("file-delete", {"path": "é" * (MAX_PATH_BYTES // 2 + 1)}),
            ("file-delete", {"path": "scratch\x00"}),
            ("file-delete", {"path": "\udfff"}),
        ]
        for kind, payload in cases:
            with self.subTest(event_type=kind), self.assertRaises(EventValidationError):
                Event.from_mapping(sample(kind, payload))
        payload = {"name": "fixture.test", "query_type": 1, "response_code": 0, "answers": ["text"] * MAX_DNS_ANSWERS}
        event = Event.from_mapping(sample("dns-response", payload))
        self.assertEqual(len(event.payload.answers), MAX_DNS_ANSWERS)
