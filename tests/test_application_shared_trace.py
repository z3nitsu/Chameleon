# SPDX-License-Identifier: GPL-3.0-or-later
"""Cross-world comparison of observations from independent simulator ports."""

from dataclasses import replace
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from uuid import uuid4

from chameleon.application_guest import plan_settings
from chameleon.application_packets import port_policy
from chameleon.application_trace import _ARTIFACTS, _project
from chameleon.comparison import ComparisonError, compare_bundles
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import canonical_json
from test_application_group import channel, observation
from test_application_services import BASE
from test_application_trace import journal
from test_application_worlds import world_console


def shared_bundle(root, policy, protocol="https", *, scheduler=None, counters=(12, 0, 0), route=None,
                  session=None, legacy=False, group_sha256=None, member_index=0):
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
    metadata, rows, final = _project(run, records)
    writer = EvidenceWriter(root, metadata)
    for key, name in _ARTIFACTS.items():
        writer.add_artifact(key, "application-trace", BytesIO(records[name]))
    for row in rows:
        writer.add_event(row)
    writer.seal(**final)
    return EvidenceBundle.open(root, run)


class SharedTraceTests(unittest.TestCase):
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
