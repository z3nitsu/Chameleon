# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify ordered service observations against sealed standalone and shared traces."""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.application_guest import plan_settings
from chameleon.application_packets import PacketScheduler
from chameleon.application_sequences import compare_service_order
from chameleon.comparison import compare_bundles
from chameleon.comparison_verification import summarize_report
from chameleon.evidence_manifest import canonical_json
from test_application_group import observation
from test_application_services import BASE
from test_application_shared_trace import seal_shared_records, shared_bundle, shared_records
from test_application_trace import write_bundle
from test_application_worlds import world_console


_NETWORK = ("dns-query", "dns-response", "http-request", "http-response")


class ApplicationSequenceTests(unittest.TestCase):
    def setUp(self):
        directory = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.root = directory / "evidence"
        self.root.mkdir(mode=0o700)
        self.saved = directory / "comparison.json"

    def summarize(self, baseline, candidate):
        report = compare_bundles(baseline, candidate).to_dict()
        raw = canonical_json(report)
        self.saved.write_bytes(raw)
        result = summarize_report(self.saved, self.root, report_sha256=sha256(raw).hexdigest())
        sequences = result["service_sequences"]
        self.assertEqual(result["service_order"], compare_service_order(sequences))
        self.assertEqual(sequences["version"], 1)
        for side in ("baseline", "candidate"):
            self.assertEqual([(row["experiment_id"], row["manifest_sha256"]) for row in sequences[side]["runs"]],
                             [(row["experiment_id"], row["manifest_sha256"]) for row in report[side]["runs"]])
        return sequences

    def assert_order(self, sequences, counts, ordinal=None):
        difference = None
        if ordinal is not None:
            difference = {"ordinal": ordinal}
            for side in ("baseline", "candidate"):
                run = sequences[side]["runs"][0]
                item = run["exchanges"][ordinal - 1]
                request = item["request_ref"]
                difference[side] = {
                    "experiment_id": run["experiment_id"], "event_id": request["event_id"],
                    "raw_ref": request["raw_ref"], "protocol": item["protocol"], "request": item["request"],
                    "outcome": item["outcome"], "code": item["code"],
                }
        before = canonical_json(sequences)
        self.assertEqual(compare_service_order(sequences), {
            "baseline_patterns": counts[0], "candidate_patterns": counts[1], "shared_patterns": counts[2],
            "baseline_without_exchanges": sequences["baseline"]["without_exchanges"],
            "candidate_without_exchanges": sequences["candidate"]["without_exchanges"],
            "first_consistent_difference": difference,
        })
        self.assertEqual(canonical_json(sequences), before)

    def assert_records(self, run, bundle, coverage):
        self.assertEqual(run["experiment_id"], bundle.manifest.run.experiment_id)
        self.assertEqual(run["manifest_sha256"], bundle.manifest.sha256)
        self.assertEqual(run["coverage"], dict.fromkeys(_NETWORK, coverage))
        events = iter(event for event in bundle.verify() if event.event_type.value in _NETWORK)

        def check_reference(ref, kind):
            event = next(events)
            self.assertEqual(event.event_type.value, kind)
            row = event.to_dict()
            self.assertEqual(ref, {key: row[key] for key in ("event_id", "source_sequence", "observed_at", "raw_ref")})
            return row["payload"], bundle.inspect(event.raw_ref)

        records = []
        for ordinal, exchange in enumerate(run["exchanges"], 1):
            self.assertEqual(exchange["ordinal"], ordinal)
            dns = exchange["protocol"] == "dns"
            if dns:
                self.assertNotIn("earlier_dns_ordinals", exchange)
            else:
                self.assertIsInstance(exchange["earlier_dns_ordinals"], list)
            request, raw = check_reference(exchange["request_ref"], "dns-query" if dns else "http-request")
            self.assertEqual(exchange["request"], request)
            records.append(raw)
            if exchange["outcome"] == "dropped":
                self.assertIsNone(exchange["response_ref"])
                self.assertIsNone(exchange["code"])
                continue
            self.assertEqual(exchange["outcome"], "written")
            reply, original = check_reference(exchange["response_ref"], "dns-response" if dns else "http-response")
            self.assertEqual(original, raw)
            self.assertEqual(exchange["code"], reply["response_code" if dns else "status_code"])
            if not dns:
                self.assertEqual(reply["request_event_id"], exchange["request_ref"]["event_id"])
        self.assertIsNone(next(events, None))
        return records

    def test_prior_queries_are_run_local_even_for_tied_partial_nxdomain_exchanges(self):
        raw = (
            b"HTTP 12 Api.fixture.test /before 503\n"
            b"DNS 12 API.fixture.test 3\n"
            b"DNS 12 fixture.test 3\n"
            b"HTTP 12 api.FIXTURE.test /first 503\n"
            b"DNS 12 api.fixture.test 3\n"
            b"HTTP 12 Api.fixture.test /retry 503\n"
            b"DNS 12 api.fixture.test 3\n"
        )
        settings = plan_settings("broken-internet")
        partial = write_bundle(self.root, world_console("broken-internet", exchanges=raw + b"PARTIAL\n"),
                               run_id="a" * 32, **settings)
        alone = b"HTTP 13 api.fixture.test /retry 503\n"
        other = write_bundle(self.root, world_console("broken-internet", exchanges=alone), run_id="b" * 32, **settings)
        control = write_bundle(self.root, world_console(), **plan_settings("ghost-internet"))
        first, second = self.summarize([other, partial], [control])["baseline"]["runs"]
        self.assertEqual(self.assert_records(first, partial, "partial"), raw.splitlines(keepends=True))
        exchanges = first["exchanges"]
        self.assertEqual([item["earlier_dns_ordinals"] for item in exchanges if item["protocol"] == "http"],
                         [[], [2], [2, 5]])
        self.assertEqual([exchanges[i]["code"] for i in (1, 4, 6)], [3, 3, 3])
        self.assertEqual(exchanges[1]["request"]["name"], "API.fixture.test")
        self.assertEqual(exchanges[3]["request"]["host"], "api.FIXTURE.test")
        self.assertEqual(self.assert_records(second, other, "complete"), [alone])
        self.assertEqual(second["exchanges"][0]["earlier_dns_ordinals"], [])

    def test_shared_https_matches_dns_without_changing_the_recorded_authority(self):
        route = {"host": "api.fixture.test", "target": "/health"}
        run_id, records = shared_records(BASE, route=route)
        receipt = json.loads(records["receipt.json"])
        retired = receipt["stages"]["retired"]
        services = retired["facts"]["services"]
        dns = dict(observation(BASE), host=route["host"], started_ns=50, ready_ns=50, finished_ns=51)
        services["attempts"][0]["attempt"] = 2
        services["tls_starts"][0]["attempt"] = 2
        services["attempts"].insert(0, dns)
        records["retired.json"] = canonical_json(retired)
        records["receipt.json"] = canonical_json(receipt)
        bundle = seal_shared_records(self.root, run_id, records)
        control = shared_bundle(self.root, BASE, route=route)
        sequences = self.summarize([bundle], [control])
        run, = sequences["baseline"]["runs"]
        self.assertEqual(self.assert_records(run, bundle, "partial"), list(map(canonical_json, services["attempts"])))
        query, request = run["exchanges"]
        self.assertEqual(query["request"]["name"], "api.fixture.test")
        self.assertEqual(request["request"]["host"], "api.fixture.test:443")
        self.assertEqual(request["earlier_dns_ordinals"], [1])
        self.assertEqual(sequences["candidate"]["runs"][0]["exchanges"][0]["earlier_dns_ordinals"], [])

    def test_shared_same_codes_different_outage_order_and_repeated_patterns(self):
        def cohort(first, codes):
            policy = replace(BASE, http_outage={"first": first, "count": 1})
            return [shared_bundle(self.root, policy, None, http_codes=codes) for _ in range(2)]

        early, late = (503, 200, 200), (200, 503, 200)
        baseline, candidate = cohort(1, early), cohort(2, late)
        sequences = self.summarize(baseline, candidate)
        self.assert_order(sequences, (1, 1, 0), ordinal=1)
        for side, bundles, expected in (("baseline", baseline, early), ("candidate", candidate, late)):
            self.assertEqual([pattern["run_indexes"] for pattern in sequences[side]["patterns"]], [[0, 1]])
            pattern, = sequences[side]["patterns"]
            self.assertEqual([entry["code"] for entry in pattern["sequence"]], list(expected))
            self.assertEqual(sequences[side]["without_exchanges"], [])
            by_id = {bundle.manifest.run.experiment_id: bundle for bundle in bundles}
            for run in sequences[side]["runs"]:
                records = self.assert_records(run, by_id[run["experiment_id"]], "partial")
                self.assertEqual([item["code"] for item in run["exchanges"]], list(expected))
                for item, raw in zip(run["exchanges"], records, strict=True):
                    attempt = json.loads(raw)
                    self.assertEqual((item["ordinal"], item["protocol"], item["code"]),
                                     (attempt["attempt"], "http", attempt["code"]))
                    for field, stamp in (("request_ref", "started_ns"), ("response_ref", "finished_ns")):
                        self.assertEqual(item[field]["raw_ref"]["artifact_id"], "application-retired")
                        self.assertEqual(item[field]["observed_at"], {
                            "basis": "monotonic", "clock_domain": "simulator", "timestamp": attempt[stamp],
                        })

    def test_explicit_dns_drop_and_unobserved_service_have_distinct_evidence(self):
        dropped = shared_bundle(self.root, replace(BASE, loss_percent=100), "dns")
        idle = shared_bundle(self.root, BASE, None)
        sequences = self.summarize([dropped], [idle])
        run, = sequences["baseline"]["runs"]
        raw, = self.assert_records(run, dropped, "partial")
        exchange, = run["exchanges"]
        self.assertEqual((exchange["protocol"], exchange["outcome"]), ("dns", "dropped"))
        self.assertEqual(json.loads(raw)["outcome"], "dropped")
        self.assertEqual([p["run_indexes"] for p in sequences["baseline"]["patterns"]], [[0]])
        empty, = sequences["candidate"]["runs"]
        self.assert_records(empty, idle, "unavailable")
        self.assertEqual((empty["exchanges"], sequences["candidate"]["patterns"]), ([], []))
        self.assert_order(sequences, (1, 0, 0))
        written = shared_bundle(self.root, BASE, "dns")
        self.assert_order(self.summarize([dropped], [written]), (1, 1, 0), ordinal=1)

    def test_only_ordinals_present_and_consistent_in_every_repeat_can_distinguish_cohorts(self):
        def guest(char, *targets):
            exchanges = b"".join(f"HTTP 12 fixture.test /{target} 200\n".encode() for target in targets)
            return write_bundle(self.root, world_console(exchanges=exchanges), run_id=char * 32,
                                **plan_settings("ghost-internet"))

        baseline = [guest("a", "one", "same", "left"), guest("b", "two", "same", "left")]
        candidate = [guest("c", "three", "same", "right"), guest("d", "three", "same", "right")]
        self.assert_order(self.summarize(baseline, candidate), (2, 1, 0), ordinal=3)
        short = guest("1", "three", "same")
        self.assert_order(self.summarize(baseline, [candidate[0], short]), (2, 2, 0))
        idle = guest("e")
        mixed = self.summarize([idle, *baseline], candidate)
        self.assertEqual(mixed["baseline"]["without_exchanges"], [2])
        self.assert_order(mixed, (2, 1, 0))
        shared = guest("f", "one", "same", "left")
        self.assert_order(self.summarize([baseline[0]], [shared, *candidate]), (1, 2, 1))

    def test_packet_queue_drops_do_not_turn_an_https_write_into_a_response_drop(self):
        scheduler = PacketScheduler(None)
        route = {"host": "api.fixture.test", "target": "/health"}
        control = shared_bundle(self.root, BASE, scheduler=scheduler)
        shaped = shared_bundle(self.root, replace(BASE, loss_percent=10), scheduler=scheduler,
                               route=route, counters=(12, 1, 0))
        run, = self.summarize([control], [shaped])["candidate"]["runs"]
        raw, = self.assert_records(run, shaped, "partial")
        exchange, = run["exchanges"]
        self.assertEqual(json.loads(raw)["protocol"], "https")
        self.assertEqual((exchange["protocol"], exchange["outcome"], exchange["code"]), ("https", "written", 200))
        self.assertEqual(exchange["request"], {"method": "GET", "host": "api.fixture.test:443", "target": "/health"})

    def test_equal_guest_times_preserve_console_order_and_group_only_matching_sequences(self):
        dns = b"DNS 12 fixture.test 0\n"
        http = b"HTTP 12 fixture.test / 200\n"
        first, second = (http + dns) * 4, (dns + http) * 4
        inputs = (first, second, first.replace(b"12", b"13"), first.replace(b"/ ", b"/other "))
        guests = [write_bundle(self.root, world_console(exchanges=raw), run_id=char * 32,
                               **plan_settings("ghost-internet")) for char, raw in zip("abcd", inputs, strict=True)]
        partial = write_bundle(self.root, world_console(exchanges=dns + b"PARTIAL\n"), **plan_settings("ghost-internet"))
        sequences = self.summarize(guests[::-1], [partial])
        baseline = sequences["baseline"]
        self.assertCountEqual([pattern["run_indexes"] for pattern in baseline["patterns"]], [[0, 2], [1], [3]])
        for run, bundle, raw in zip(baseline["runs"], guests, inputs, strict=True):
            self.assertEqual(self.assert_records(run, bundle, "complete"), raw.splitlines(keepends=True))
            for item in run["exchanges"]:
                self.assertEqual(item["request_ref"]["observed_at"]["clock_domain"], "guest")
                self.assertEqual(item["request_ref"]["observed_at"], item["response_ref"]["observed_at"])
                self.assertEqual(item["request_ref"]["raw_ref"]["artifact_id"], "application-console")
        run, = sequences["candidate"]["runs"]
        self.assertEqual(self.assert_records(run, partial, "partial"), [dns])

    def test_disabled_and_idle_standalone_both_lack_patterns_but_retain_coverage(self):
        disabled = write_bundle(self.root, world_console("blackout"), **plan_settings("blackout"))
        idle = write_bundle(self.root, world_console(exchanges=b""), **plan_settings("ghost-internet"))
        sequences = self.summarize([disabled], [idle])
        self.assert_order(sequences, (0, 0, 0))
        for side, bundle, status in (("baseline", disabled, "unsupported"), ("candidate", idle, "complete")):
            run, = sequences[side]["runs"]
            self.assert_records(run, bundle, status)
            self.assertEqual(sequences[side]["without_exchanges"], [0])
            self.assertEqual((run["exchanges"], sequences[side]["patterns"]), ([], []))
