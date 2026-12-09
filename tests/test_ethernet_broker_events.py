# SPDX-License-Identifier: GPL-3.0-or-later

import json
import unittest

from chameleon.events import MAX_COUNTER, EthernetBrokerExchange, Event, EventType, EventValidationError
from chameleon.normalization import normalize_events
from test_events import sample


_INGRESS = {"environment_id": "fixture_lab", "ingress_machine": "analysis-a", "ingress_network": "segment-1"}
_EGRESS = {"egress_machine": "analysis-b", "egress_network": "segment-2"}
_NO_OUTPUT = _INGRESS | {"disposition": "no-output"}
_WRITTEN = _INGRESS | _EGRESS | {"disposition": "written", "delivery_kind": "tcp-service"}
_LOSS = _INGRESS | _EGRESS | {"disposition": "simulated-loss", "impairment_attempt": 1, "wait_ns": 0}


def _event(payload: dict[str, object], sequence: int = 1) -> Event:
    return Event(sample("ethernet-exchange", payload) | {"event_id": f"exchange-{sequence}", "source_sequence": sequence})


class EthernetBrokerEventTests(unittest.TestCase):
    def test_known_dispositions_round_trip_without_inventing_optional_facts(self):
        written = [_WRITTEN | {"delivery_kind": kind} for kind in ("arp", "dns", "udp", "tcp", "tcp-service")]
        shaped = _WRITTEN | {"impairment_attempt": MAX_COUNTER, "wait_ns": MAX_COUNTER}
        for payload in (_NO_OUTPUT, _LOSS, shaped, *written):
            with self.subTest(payload=payload):
                event = _event(payload)
                self.assertIs(event.event_type, EventType.ETHERNET_EXCHANGE)
                self.assertIsInstance(event.payload, EthernetBrokerExchange)
                for key in ("egress_machine", "egress_network", "delivery_kind", "impairment_attempt", "wait_ns"):
                    self.assertEqual(getattr(event.payload, key), payload.get(key))
                self.assertEqual(event.to_dict()["payload"], payload)
                self.assertEqual(Event(json.loads(event.canonical_json())), event)

    def test_requires_exact_conditional_fields_for_each_disposition(self):
        omitted = (
            (_WRITTEN, "egress_machine"), (_WRITTEN, "egress_network"), (_WRITTEN, "delivery_kind"),
            (_LOSS, "egress_machine"), (_LOSS, "egress_network"), (_LOSS, "impairment_attempt"), (_LOSS, "wait_ns"),
            (_NO_OUTPUT, "environment_id"), (_NO_OUTPUT, "ingress_machine"), (_NO_OUTPUT, "ingress_network"),
            (_NO_OUTPUT, "disposition"),
        )
        for payload, field in omitted:
            with self.subTest(payload=payload, missing=field), self.assertRaises(EventValidationError):
                _event({key: value for key, value in payload.items() if key != field})

        for changed in (
            _NO_OUTPUT | _EGRESS, _NO_OUTPUT | {"egress_machine": "other"}, _NO_OUTPUT | {"egress_network": "other"},
            _NO_OUTPUT | {"delivery_kind": "udp"}, _LOSS | {"delivery_kind": "udp"},
            _WRITTEN | {"wait_ns": 0}, _WRITTEN | {"impairment_attempt": 1},
            _NO_OUTPUT | {"impairment_attempt": 1, "wait_ns": 0}, _LOSS | {"wait_ns": 1},
        ):
            with self.subTest(payload=changed), self.assertRaises(EventValidationError):
                _event(changed)

    def test_refuses_unknown_facts_and_invalid_identifiers_and_counters(self):
        for key in (*_INGRESS, *_EGRESS):
            for identifier in (None, "", "A", "a/b", "a" * 65):
                with self.subTest(field=key, identifier=identifier), self.assertRaises(EventValidationError):
                    _event(_WRITTEN | {key: identifier})

        for change in (
            {"delivery_kind": None}, {"delivery_kind": "guest-delivered"}, {"disposition": "denied"},
            {"guest_received": True}, {"policy_denied": True},
            *({"impairment_attempt": invalid, "wait_ns": 0} for invalid in (None, 0, -1, True, 1.5, MAX_COUNTER + 1)),
            *({"impairment_attempt": 1, "wait_ns": invalid} for invalid in (None, -1, True, 1.5, MAX_COUNTER + 1)),
        ):
            with self.subTest(change=change), self.assertRaises(EventValidationError):
                _event(_WRITTEN | change)

    def test_normalization_ignores_shaping_measurements_and_keeps_exact_broker_facts(self):
        observations = (
            _WRITTEN | {"impairment_attempt": 1, "wait_ns": 150_000_000},
            _WRITTEN | {"impairment_attempt": 9, "wait_ns": 150_990_000},
            _WRITTEN, _LOSS, _NO_OUTPUT,
            _WRITTEN | {"environment_id": "other-lab"}, _WRITTEN | {"ingress_machine": "other-ingress"},
            _WRITTEN | {"egress_network": "other-egress"}, _WRITTEN | {"delivery_kind": "tcp"},
        )
        events = tuple(_event(payload, sequence) for sequence, payload in enumerate(observations, 1))
        normalized = normalize_events(events, "network-smoke")
        self.assertEqual([json.loads(item.key) for item in normalized[:3]], [_WRITTEN] * 3)
        self.assertEqual(json.loads(normalized[3].key), _INGRESS | _EGRESS | {"disposition": "simulated-loss"})
        self.assertEqual(json.loads(normalized[4].key), _NO_OUTPUT)
        self.assertEqual([json.loads(item.key) for item in normalized[5:]], list(observations[5:]))
        for item, original in zip(normalized, events, strict=True):
            self.assertIs(item.event, original)
            self.assertTrue(item.comparable)
            self.assertEqual(item.limitations, ())


if __name__ == "__main__":
    unittest.main()
