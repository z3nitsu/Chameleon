# SPDX-License-Identifier: GPL-3.0-or-later
"""Cross-world comparison of observations from independent simulator ports."""

from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from uuid import uuid4

from chameleon.application_guest import plan_settings
from chameleon.application_packets import port_policy
from chameleon.application_recovery import _validate_prefix
from chameleon.application_run import _validate_receipt
from chameleon.application_trace import _ARTIFACTS, _project
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.config import ConfigurationError
from chameleon.evidence import EvidenceBundle, EvidenceError, EvidenceWriter
from chameleon.evidence_manifest import RunMetadata, canonical_json
from chameleon.network_service_wire import http_response_bytes
from chameleon.replay import prepare_replay
from chameleon.research_api import ResearchAPI
from chameleon.worlds import validate_recorded_world, validate_world
from test_application_group import channel, observation
from test_application_services import BASE
from test_application_trace import journal
from test_application_worlds import world_console


def shared_records(policy, protocol="https", *, scheduler=None, counters=(12, 0, 0), route=None,
                  session=None, legacy=False, group_sha256=None, member_index=0, http_codes=()):
    run = uuid4().hex
    raw = (world_console("blackout").replace(b"3 blackout", b"4 shared")
           .replace(b"NETWORK disabled", b"NETWORK shared").replace(b"END 3", b"END 4"))
    if scheduler:
        fields = (policy.delay_ms, policy.loss_percent, policy.seed, *counters)
        netem = b"CHAMELEON NETEM lo 1: 128 " + b" ".join(str(n).encode() for n in fields)
        raw = (raw.replace(b"4 shared", b"5 packets").replace(b"END 4", b"END 5")
               .replace(b"CHAMELEON EXIT", netem + b"\nCHAMELEON EXIT"))
    records = journal(raw, run_id=run, **plan_settings(None, policy, scheduler))
    receipt = json.loads(records["receipt.json"])
    if scheduler:
        receipt["result"]["packet_queue"] = dict(zip(("sent", "dropped", "queued"), counters, strict=True))
    stages = receipt["stages"]
    stages["admitted"]["facts"].update(channel(Barrier(1)).identity)
    attempts = [observation(port_policy(policy, scheduler is not None), protocol)] if protocol else []
    for i, code in enumerate(http_codes, 1):
        attempts.append(dict(observation(policy, "http"), attempt=i, code=code, started_ns=i * 100,
                             ready_ns=i * 100, finished_ns=i * 100 + 1,
                             response_sha256=sha256(http_response_bytes(code)).hexdigest()))
    if route:
        attempts[0].update(route)
    stages["retired"]["facts"]["services"] = dict(complete=True, attempts=attempts)
    if not legacy:
        admission = stages["admitted"]["facts"]
        admission["session"] = session or uuid4().hex
        if group_sha256 is not None:
            admission["group_sha256"] = group_sha256
            stages["owner"]["facts"].update(pid=43 + member_index, process_inode=91 + member_index,
                                              pidfd_inode=200 + member_index)
            receipt["console_lease"]["inode"] = 42 + member_index
        binding = {"version": 1, "session": admission["session"], "group_sha256": admission["group_sha256"]}
        receipt["service_session"] = binding
        records["start.json"] = canonical_json({**json.loads(records["start.json"]), "service_session": binding,
                                                "console_lease": receipt["console_lease"]})
        if protocol == "https":
            stages["retired"]["facts"]["services"]["tls_starts"] = [
                {"attempt": 1, "started_ns": 75, "frame_bytes": 50, "frame_sha256": "c" * 64}
            ]
    for name, event in stages.items():
        records[name + ".json"] = canonical_json(event)
    records["receipt.json"] = canonical_json(receipt)
    return run, records


def shared_bundle(root, policy, protocol="https", **options):
    return seal_shared_records(root, *shared_records(policy, protocol, **options))


def seal_shared_records(root, run, records):
    metadata, rows, final = _project(run, records)
    writer = EvidenceWriter(root, metadata)
    for key, name in _ARTIFACTS.items():
        writer.add_artifact(key, "application-trace", BytesIO(records[name]))
    for row in rows:
        writer.add_event(row)
    writer.seal(**final)
    return EvidenceBundle.open(root, run)


class SharedTraceTests(unittest.TestCase):
    def test_one_service_at_a_time_across_repeated_response_traces(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        healthy = replace(BASE, broken=None, dns_response="address", http_status=200, https_status=200)
        worlds = {healthy.world().sha256}
        for protocol, change, codes in (("dns", {"dns_response": "nxdomain"}, (0, 3)),
                                        ("http", {"http_status": 503}, (200, 503)),
                                        ("https", {"https_status": 503}, (200, 503))):
            policy = replace(healthy, **change)
            self.assertNotIn(policy.world().sha256, worlds)
            worlds.add(policy.world().sha256)
            with self.subTest(protocol=protocol):
                cohorts = []
                for service, code in zip((healthy, policy), codes, strict=True):
                    options = dict(protocol=None, http_codes=(code,)) if protocol == "http" else dict(protocol=protocol)
                    cohorts.append([shared_bundle(root, service, **options) for _ in range(3)])
                report = compare_bundles(*cohorts).to_dict()
                row, = report["application_responses"]
                self.assertTrue(row["observed_codes_differ"])
                self.assertEqual(report["candidate"]["world"], policy.world().settings())
                for side, code in zip(("baseline", "candidate"), codes, strict=True):
                    result, = row[side]
                    self.assertEqual(result["code"], code)
                    self.assertEqual([item["observations"] for item in result["runs"]], [1, 1, 1])
                run = cohorts[1][0].manifest.run.experiment_id
                self.assertEqual(ResearchAPI(root).recorded_world(run).world, policy.world())
                self.assertEqual(prepare_replay(root, run).world, policy.world())

    def test_explicit_responses_require_complete_canonical_session_records(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        policy = replace(BASE, broken=None, dns_response="address", http_status=200,
                         https_status=503, delay_ms=10, loss_percent=10, seed=7)
        data = shared_bundle(root, policy, None).manifest.run.to_dict()
        world = data["world"]
        self.assertEqual(validate_recorded_world(world), policy.world())
        with self.assertRaises(ConfigurationError):
            validate_world(world)
        with self.assertRaises(ConfigurationError):
            port_policy(policy, True)
        with self.assertRaises(ConfigurationError):
            shared_bundle(root, policy, None, legacy=True)
        with self.assertRaises(EvidenceError):
            RunMetadata.from_mapping(dict(data, collectors=[{"id": "application-trace", "version": "5"}]))
        for change in ({"external_access": True}, {"dns": {"mode": "disabled"}}, {"latency_ms": 251},
                       {"https": {"enabled": False}}, {"http": {"enabled": True, "status_code": 200.0}},
                       {"loss_seed": False}, {"packet_loss_percent": 0}):
            with self.subTest(change=change), self.assertRaises(ConfigurationError):
                validate_recorded_world(dict(world, network=dict(world["network"], **change)))
        run, records = shared_records(policy, None)
        plan = json.loads(records["plan.json"])
        for service in (dict(plan["service"], broken=None), dict(plan["service"], http_outage=None),
                        dict(plan["service"], https_status=200)):
            records["plan.json"] = canonical_json(dict(plan, service=service))
            with self.assertRaises(ConfigurationError):
                _validate_prefix(records.__getitem__, set(), run)

    def test_outage_binds_retained_records_and_compares_repetitions(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        outage = replace(BASE, http_outage={"first": 2, "count": 1})
        controls = [shared_bundle(root, BASE, None, http_codes=(200, 200, 200)) for _ in range(2)]
        treated = [shared_bundle(root, outage, None, http_codes=(200, 503, 200)) for _ in range(2)]
        report = compare_bundles(controls, treated).to_dict()
        self.assertEqual(report["candidate"]["world"], outage.world().settings())
        self.assertEqual(report["application_network"]["layer"], "response")
        row, = report["application_responses"]
        self.assertTrue(row["observed_codes_differ"])
        for side, expected in (("baseline", {200: [3, 3]}), ("candidate", {200: [2, 2], 503: [1, 1]})):
            self.assertEqual({r["code"]: [run["observations"] for run in r["runs"]] for r in row[side]}, expected)
        run_id = treated[0].manifest.run.experiment_id
        self.assertEqual(ResearchAPI(root).recorded_world(run_id).world, outage.world())
        self.assertEqual(prepare_replay(root, run_id).world, outage.world())
        with self.assertRaises(ComparisonError):
            compare_bundles(controls, [treated[0], shared_bundle(root, BASE, None)])
        with self.assertRaises(ValueError):
            shared_bundle(root, outage, None, http_codes=(200, 200, 503))
        with self.assertRaises(ValueError):
            shared_bundle(root, outage, None, legacy=True)
        with self.assertRaises(ConfigurationError):
            port_policy(outage, True)

    def test_quiet_receipt_and_recovery_prefix_reject_changed_world_even_with_fresh_plan_pin(self):
        policy = replace(BASE, http_outage={"first": 2, "count": 1})
        run, records = shared_records(policy, None)
        receipt = json.loads(records["receipt.json"])
        start = json.loads(records["start.json"])
        _validate_receipt(run, receipt, records.__getitem__)
        original = json.loads(records["plan.json"])
        for change in ({"world_sha256": BASE.world().sha256}, {"service": BASE.settings()},
                       {"service": replace(policy, http_outage={"first": 1, "count": 1}).settings()}):
            records["plan.json"] = canonical_json({**original, **change})
            pin = sha256(records["plan.json"]).hexdigest()
            records["start.json"] = canonical_json(dict(start, plan_sha256=pin))
            with self.assertRaises(ConfigurationError):
                _validate_receipt(run, dict(receipt, plan_sha256=pin), records.__getitem__)
            with self.assertRaises(ConfigurationError):
                _validate_prefix(records.__getitem__, set(), run)

    def test_outage_world_is_closed_and_restricted_to_response_evidence(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        policy = replace(BASE, http_outage={"first": 1, "count": 2})
        bundle = shared_bundle(root, policy, None)
        data = bundle.manifest.run.to_dict()
        world = data["world"]
        self.assertEqual(validate_recorded_world(world), policy.world())
        with self.assertRaises(ConfigurationError):
            validate_world(world)
        for change in ({"version": 2.0}, {"name": "ghost-internet"}, {"network": {}},
                       {"network": dict(world["network"], external_access=0)},
                       {"experiment": dict(world["experiment"], timeout_seconds=3.0)}):
            with self.assertRaises(ConfigurationError):
                validate_recorded_world({**world, **change})
        for change in ({"fixture": dict(data["fixture"], id="network-smoke")},
                       {"collectors": [{"id": "application-trace", "version": "5"}]}):
            with self.assertRaises(EvidenceError):
                RunMetadata.from_mapping({**data, **change})

    def test_network_measurements_distinguish_response_drops_and_legacy_coverage(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        baseline = shared_bundle(root, BASE, legacy=True)
        old = shared_bundle(root, BASE, legacy=True)
        self.assertNotIn("application_network", compare_bundles([baseline], [old]).to_dict())
        dropped = shared_bundle(root, replace(BASE, loss_percent=100))
        network = compare_bundles([baseline], [dropped]).to_dict()["application_network"]
        self.assertEqual(network["layer"], "response")
        first, last = network["runs"]
        self.assertIsNone(first["tls_starts"])
        self.assertEqual((last["tls_starts"], last["requests"], last["written"], last["dropped"]), (1, 1, 0, 1))
        self.assertIsNone(last["packet_queue"])
        repeated = shared_bundle(root, BASE, session=last["session"])
        with self.assertRaises(ComparisonError):
            compare_bundles([repeated], [dropped])

    def test_service_evidence_is_bound_to_machine_environment_and_certificate(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        a = shared_bundle(root, replace(BASE, delay_ms=10))
        b = shared_bundle(root, replace(BASE, broken=True, delay_ms=5))
        response = a.verify()[-1]
        self.assertEqual(response.observed_at.clock_domain, "simulator")
        self.assertEqual(json.loads(a.inspect(response.raw_ref))["protocol"], "https")
        row, = compare_bundles([a], [b]).to_dict()["application_responses"]
        self.assertEqual(row["request"]["host"], "fixture.test:443")
        self.assertTrue(row["observed_codes_differ"])
        for change in (dict(machine="beta"), dict(environment="green"), dict(certificate_sha256="2" * 64)):
            with self.assertRaises(ComparisonError):
                compare_bundles([a], [shared_bundle(root, replace(BASE, **change))])

    def test_dropped_or_unobserved_reply_never_becomes_a_response(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        a = shared_bundle(root, BASE, "dns")
        for other in (shared_bundle(root, replace(BASE, loss_percent=100), "dns"), shared_bundle(root, BASE, None)):
            row, = compare_bundles([a], [other]).to_dict()["application_responses"]
            self.assertEqual(row["candidate"], [])
            self.assertIsNone(row["observed_codes_differ"])
