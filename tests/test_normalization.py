# SPDX-License-Identifier: GPL-3.0-or-later

import json
import unittest

from chameleon.blackout_profile import BLACKOUT_SMOKE_FIXTURE_ID, BLACKOUT_SMOKE_FIXTURE_SHA256
from chameleon.events import Event
from chameleon.normalization import (
    MAX_KEY_BYTES,
    MAX_LINEAGE_DEPTH,
    NormalizationError,
    normalize_events,
)


def event(kind, event_id, sequence, payload, *, collector="observer", run="1" * 32, version="1"):
    return Event.from_mapping({
        "schema_version": 1,
        "experiment_id": run,
        "event_id": event_id,
        "event_type": kind,
        "collector": {"id": collector, "version": version},
        "source_sequence": sequence,
        "observed_at": {"clock_domain": "observer", "basis": "monotonic", "timestamp": sequence * 100},
        "raw_ref": {"artifact_id": "original", "offset": sequence, "length": 1},
        "payload": payload,
    })


def normalize(*events, fixture_id="blackout-smoke"):
    return normalize_events(events, fixture_id)


class ProcessNormalizationTests(unittest.TestCase):
    def test_blackout_root_requires_original_event_collector_and_fixture_scope(self):
        launch = event("process-start", "start", 1, {"pid": 10, "executable": "/usr/bin/python3.14"},
                       collector="blackout-smoke-strace")
        other = Event.from_mapping(launch.to_dict())
        self.assertEqual(launch, other)
        unrelated = event("process-start", "other", 1, {"pid": 10, "executable": "/usr/bin/python3.14"})
        digest = BLACKOUT_SMOKE_FIXTURE_SHA256
        self.assertFalse(normalize_events((launch,), BLACKOUT_SMOKE_FIXTURE_ID, fixture_sha256=digest)[0].comparable)
        for stream, root, pin in (((launch,), other, digest), ((unrelated,), unrelated, digest), ((launch,), launch, "0" * 64)):
            with self.subTest(stream=stream, pin=pin), self.assertRaises(NormalizationError):
                normalize_events(stream, BLACKOUT_SMOKE_FIXTURE_ID, fixture_sha256=pin, verified_blackout_root=root)

    def test_pid_and_scratch_names_vary_without_changing_comparison_keys(self):
        def observations(parent, child, run, scratch):
            return (
                event("process-start", "start-parent", 1, {
                    "pid": parent, "parent_pid": 0, "executable": "/usr/bin/python3",
                }, run=run),
                event("process-start", "start-child", 2, {
                    "pid": child, "parent_pid": parent, "executable": "/usr/bin/python3",
                }, run=run),
                event("file-create", "file", 3, {
                    "pid": child, "path": f"/tmp/chameleon-blackout-{scratch}/activity.txt",
                }, run=run),
                event("process-exit", "exit-child", 4, {"pid": child, "exit_code": 0}, run=run),
            )

        first = observations(12, 20, "1" * 32, "a1_45678")
        second = observations(21, 34, "2" * 32, "z_234567")
        baseline = normalize(*first)
        treatment = normalize(*second)
        self.assertEqual([item.key for item in baseline], [item.key for item in treatment])
        self.assertTrue(all(item.comparable for item in baseline))
        for original, normalized in zip(first, baseline, strict=True):
            self.assertIs(normalized.event, original)
            self.assertNotIn("pid", json.loads(normalized.key))
            self.assertNotIn("parent_pid", json.loads(normalized.key))
            self.assertEqual(normalized.limitations, ())
        expected = {"anchor": "observed-parent-pid-zero", "lineage": ["/usr/bin/python3", "/usr/bin/python3"]}
        self.assertEqual(json.loads(baseline[2].key), {"process": expected, "path": {"fixture_temp": "activity.txt"}})
        self.assertEqual(json.loads(baseline[3].key), {"process": expected, "exit_code": 0})

    def test_process_identity_changes_with_an_observed_ancestor(self):
        def observations(parent_image):
            return normalize(
                event("process-start", "parent", 1, {"pid": 1, "parent_pid": 0, "executable": parent_image}),
                event("process-start", "child", 2, {"pid": 2, "parent_pid": 1, "executable": "/fixture"}),
            )

        self.assertNotEqual(observations("/parent-a")[1].key, observations("/parent-b")[1].key)

    def test_missing_and_cross_source_ancestry_cannot_establish_a_process_key(self):
        result = normalize(
            event("process-start", "missing-executable", 1, {"pid": 1, "parent_pid": 0}),
            event("process-start", "missing-parent", 2, {"pid": 2, "executable": "/fixture"}),
            event("process-start", "unknown-parent", 3, {"pid": 3, "parent_pid": 57, "executable": "/fixture"}),
            event("process-start", "self-parent", 4, {"pid": 4, "parent_pid": 4, "executable": "/fixture"}),
            event("process-start", "known", 5, {"pid": 7, "parent_pid": 0, "executable": "/fixture"}),
            event("file-modify", "foreign-collector-file", 1, {"pid": 7, "path": "/data"}, collector="other"),
            event("file-delete", "unknown-actor-file", 6, {"path": "/data"}),
            event("file-create", "different-run-file", 1, {"pid": 7, "path": "/data"}, run="2" * 32),
            event("file-create", "different-version-file", 1, {"pid": 7, "path": "/data"}, version="2"),
        )
        self.assertEqual([item.comparable for item in result], [False] * 4 + [True, False, True, False, False])
        self.assertEqual(json.loads(result[6].key), {"path": "/data"})
        self.assertTrue(all("pid" not in json.loads(item.key) for item in result))

    def test_reuse_requires_an_observed_lifetime_boundary(self):
        result = normalize(
            event("process-start", "start-one", 1, {"pid": 8, "parent_pid": 0, "executable": "/bin/one"}),
            event("process-exit", "exit-one", 2, {"pid": 8, "exit_code": 0}),
            event("file-create", "after-exit", 3, {"pid": 8, "path": "/data"}),
            event("process-start", "start-two", 4, {"pid": 8, "parent_pid": 0, "executable": "/bin/two"}),
            event("file-create", "second-file", 5, {"pid": 8, "path": "/data"}),
            event("process-start", "overlap", 6, {"pid": 8, "parent_pid": 0, "executable": "/bin/three"}),
            event("file-create", "ambiguous-file", 7, {"pid": 8, "path": "/data"}),
            event("process-exit", "ambiguous-exit", 8, {"pid": 8, "signal": 15}),
        )
        self.assertEqual([item.comparable for item in result], [True, True, False, True, True, False, False, False])
        self.assertEqual(json.loads(result[4].key)["process"]["lineage"], ["/bin/two"])
        self.assertIn("without an observed exit", result[7].limitations[0])

    def test_repeated_lineages_keep_separate_events_and_group_only_by_signature(self):
        first, second = normalize(
            event("process-start", "first", 1, {"pid": 8, "parent_pid": 0, "executable": "/bin/task"}),
            event("process-start", "second", 2, {"pid": 9, "parent_pid": 0, "executable": "/bin/task"}),
        )
        self.assertTrue(first.comparable and second.comparable)
        self.assertEqual(first.key, second.key)
        self.assertNotEqual(first.event.event_id, second.event.event_id)

    def test_sequence_gap_stops_using_prior_pid_lifetimes(self):
        result = normalize(
            event("process-start", "before-gap", 1, {"pid": 5, "parent_pid": 0, "executable": "/bin/task"}),
            event("file-create", "after-gap", 3, {"pid": 5, "path": "/data"}),
            event("process-start", "new-start", 4, {"pid": 5, "parent_pid": 0, "executable": "/bin/other"}),
            event("file-create", "new-file", 5, {"pid": 5, "path": "/data"}),
        )
        self.assertEqual([item.comparable for item in result], [True, False, True, True])
        self.assertEqual(json.loads(result[3].key)["process"]["lineage"], ["/bin/other"])

    def test_lineage_depth_and_byte_limits_abstain_and_keep_original(self):
        events = tuple(
            event("process-start", f"start-{pid}", pid, {"pid": pid, "parent_pid": pid - 1, "executable": "/bin/task"})
            for pid in range(1, MAX_LINEAGE_DEPTH + 2)
        )
        result = normalize(*events)
        self.assertTrue(all(item.comparable for item in result[:-1]))
        self.assertFalse(result[-1].comparable)
        self.assertIn("lineage exceeds", result[-1].limitations[0])
        self.assertIs(result[-1].event, events[-1])

        large = event("process-start", "large", 1, {"pid": 1, "parent_pid": 0, "executable": "/" + "a" * 4095})
        (result,) = normalize(large)
        self.assertFalse(result.comparable)
        self.assertIn("lineage exceeds", result.limitations[0])


class ObservationNormalizationTests(unittest.TestCase):
    def test_fixture_temp_rule_changes_only_exact_reviewed_paths(self):
        temp = "/tmp/chameleon-blackout-1234_abc"
        paths = (temp, f"{temp}/activity.txt", f"{temp}/other.txt", f"/other{temp}/activity.txt", f"{temp}/")
        events = tuple(
            event("file-delete", f"file-{seq}", seq, {"path": path})
            for seq, path in enumerate(paths, start=1)
        )
        parsed = [json.loads(item.key)["path"] for item in normalize(*events)]
        self.assertEqual(parsed, [{"fixture_temp": ""}, {"fixture_temp": "activity.txt"}, *paths[2:]])
        self.assertEqual(
            [json.loads(item.key)["path"] for item in normalize(*events, fixture_id="network-smoke")], list(paths)
        )

    def test_dns_name_and_answer_normalization_distinguishes_missing_from_empty(self):
        names = ("Fixture.TEST.", "fixture.test", "LoCaLhOsT.", "localhost", ".", "ESC\\.A.Test.", "A..TEST.")
        queries = tuple(
            event("dns-query", f"query-{seq}", seq, {"query_type": 1, "name": name})
            for seq, name in enumerate(names, start=1)
        )
        parsed = [json.loads(item.key)["name"] for item in normalize(*queries)]
        self.assertEqual(parsed, ["fixture.test", "fixture.test", "localhost.", "localhost", *names[4:]])

        payload = {"name": "Fixture.TEST.", "query_type": 16, "response_code": 0}
        absent, empty, present = normalize(
            event("dns-response", "absent", 1, payload),
            event("dns-response", "empty", 2, {**payload, "answers": []}),
            event("dns-response", "present", 3, {**payload, "answers": ["CaseSensitive.TEXT."]}),
        )
        self.assertNotIn("answers", json.loads(absent.key))
        self.assertEqual(json.loads(empty.key)["answers"], [])
        self.assertEqual(json.loads(present.key)["answers"], ["CaseSensitive.TEXT."])

    def test_http_response_matches_observed_request_content_instead_of_its_id(self):
        def observations(request_id, *, host=None):
            request = {"method": "GET", "target": "/fixture"}
            if host is not None:
                request["host"] = host
            return normalize(
                event("http-request", request_id, 1, request),
                event("http-response", "response", 2, {"status_code": 200, "request_event_id": request_id}),
            )

        first = observations("http-request-one")
        second = observations("http-request-two")
        self.assertTrue(all(item.comparable for item in first + second))
        self.assertEqual(first[1].key, second[1].key)
        self.assertEqual(json.loads(first[1].key), {"request": {"method": "GET", "target": "/fixture"}, "status_code": 200})
        self.assertNotEqual(first[1].key, observations("request-three", host="fixture.test")[1].key)

    def test_http_response_with_absent_forward_wrong_kind_or_cross_source_ref_abstains(self):
        request = {"method": "GET", "target": "/fixture"}
        status = {"status_code": 503}
        result = normalize(
            event("http-response", "absent", 1, status),
            event("http-response", "forward", 2, {**status, "request_event_id": "request"}),
            event("http-request", "request", 3, request),
            event("dns-query", "wrong-type", 4, {"name": "fixture.test", "query_type": 1}),
            event("http-response", "wrong", 5, {**status, "request_event_id": "wrong-type"}),
            event("http-response", "foreign", 1, {**status, "request_event_id": "request"}, collector="other"),
        )
        self.assertEqual([item.comparable for item in result], [False, False, True, True, False, False])
        for item in (result[0], result[1], result[4], result[5]):
            self.assertIn("prior HTTP request", item.limitations[0])
            self.assertEqual(json.loads(item.key), status)

    def test_connection_outcome_resolves_attempt_and_detects_mixed_process_lifetimes(self):
        attempt = {"protocol": "tcp", "destination_ip": "192.0.2.2", "destination_port": 8080, "pid": 11}
        outcome = {"outcome": "failed", "attempt_event_id": "attempt", "error": "refused"}
        result = normalize(
            event("process-start", "first-start", 1, {"pid": 11, "parent_pid": 0, "executable": "/bin/task"}),
            event("connection-attempt", "attempt", 2, attempt),
            event("connection-outcome", "first-outcome", 3, {**outcome, "pid": 11}),
            event("process-exit", "first-exit", 4, {"pid": 11, "exit_code": 0}),
            event("process-start", "new-start", 5, {"pid": 11, "parent_pid": 0, "executable": "/bin/task"}),
            event("connection-outcome", "reused-pid", 6, {**outcome, "pid": 11}),
            event("connection-outcome", "foreign", 1, outcome, collector="other"),
            event("connection-outcome", "no-ref", 7, {"outcome": "connected"}),
        )
        resolved = json.loads(result[2].key)
        self.assertTrue(result[2].comparable)
        self.assertEqual(resolved["attempt"]["destination_ip"], "192.0.2.2")
        self.assertEqual(resolved["attempt"]["destination_port"], 8080)
        self.assertEqual(resolved["attempt"]["process"], resolved["process"])
        self.assertNotIn("attempt_event_id", resolved)
        self.assertFalse(result[5].comparable)
        self.assertIn("lifetime", result[5].limitations[0])
        self.assertFalse(result[6].comparable)
        self.assertFalse(result[7].comparable)

    def test_lifecycle_and_fixture_exit_comparable_resources_separate(self):
        result = normalize(
            event("lifecycle", "start", 1, {"phase": "execute"}),
            event("lifecycle", "error", 2, {"phase": "execute", "error": "guest stopped"}),
            event("fixture-exit", "exit", 3, {"fixture_id": "blackout-smoke", "exit_code": 0}),
            event("fixture-exit", "wrong-fixture", 4, {"fixture_id": "network-smoke", "exit_code": 0}),
            event("resource-sample", "resources", 5, {"scope": "guest", "cpu_time_ns": 12}),
        )
        self.assertEqual([item.comparable for item in result], [True, True, True, False, False])
        self.assertEqual(json.loads(result[0].key), {"phase": "execute"})
        self.assertEqual(json.loads(result[1].key), {"phase": "execute", "error": "guest stopped"})
        self.assertEqual(json.loads(result[2].key), {"fixture_id": "blackout-smoke", "exit_code": 0})
        self.assertIn("separate measurement", result[4].limitations[0])
        self.assertEqual(result[4].event.payload.cpu_time_ns, 12)

    def test_bounded_key_and_ambiguous_sequences_fail_closed(self):
        raw = event("dns-response", "large", 1, {
            "query_type": 16, "name": "fixture.test", "response_code": 0, "answers": ["\x01" * 512] * 16,
        })
        self.assertGreater(len(raw.canonical_json()), MAX_KEY_BYTES)
        (result,) = normalize(raw)
        self.assertFalse(result.comparable)
        self.assertIn("key exceeds", result.limitations[0])
        self.assertIs(result.event, raw)
        self.assertEqual(json.loads(result.key), {})

        with self.assertRaisesRegex(NormalizationError, "Duplicate event identity"):
            normalize(raw, raw)
        with self.assertRaisesRegex(NormalizationError, "increasing event sequences"):
            normalize(raw, event("dns-query", "same-sequence", 1, {"query_type": 1, "name": "fixture.test"}))
