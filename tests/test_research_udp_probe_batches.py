# SPDX-License-Identifier: GPL-3.0-or-later
"""Research the original bytes of independently verified UDP packet batches."""

from base64 import b64decode, b64encode
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.cgroup_workload_evidence import CGROUP_WORKLOAD_ARTIFACT
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.udp_peer_probe_batch_packet import (
    BATCH_UDP_PROBE_SCOPE, _read_verified_udp_probe_batch_packet, verify_udp_probe_batch_packet,
)
from cgroup_fixtures import with_memory_control, with_observer_namespaces
from test_native_workload_study import launch_profile
import test_research_http as http_fixture
import test_udp_peer_probe_batch_packet as batch_fixture
import test_udp_peer_probe_packet as single_fixture


_RUN = batch_fixture.RUN
_SINGLE_RUN = single_fixture._RUN


class ResearchUdpProbeBatchTests(unittest.TestCase):
    def setUp(self):
        self.batch = batch_fixture.UdpPeerProbeBatchPacketTests()
        self.addCleanup(self.batch.doCleanups)
        self.batch.setUp()
        self.marker, self.report = self.batch.make_packet()
        self.digest = self.report["manifest_sha256"]
        self.single = single_fixture.UdpPeerProbePacketTests()
        self.addCleanup(self.single.doCleanups)
        self.single.setUp()
        self.single.root = self.batch.root
        _, self.single_report = self.single.make_packet()
        self.primary = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.api = ResearchAPI(self.primary, udp_packet_root=self.batch.root)

    def assert_problem(self, expected, operation, *args, **kwargs):
        with self.assertRaises(ResearchAPIError) as caught:
            operation(*args, **kwargs)
        self.assertIs(caught.exception.problem, expected)
        self.assertNotIn(str(self.batch.root), str(caught.exception))

    def test_inventory_and_detail_preserve_both_packet_formats(self):
        self.assertEqual(self.api.list_udp_probe_packets(limit=1), {
            "configured": True, "run_ids": [_SINGLE_RUN], "next_after_run_id": _SINGLE_RUN,
        })
        self.assertEqual(self.api.list_udp_probe_packets(after_run_id=_SINGLE_RUN), {
            "configured": True, "run_ids": [_RUN], "next_after_run_id": None,
        })
        report = self.api.udp_probe_packet(_RUN)
        self.assertEqual(report, verify_udp_probe_batch_packet(self.batch.directory))
        self.assertEqual(report, self.report)
        self.assertEqual(report["scope"], BATCH_UDP_PROBE_SCOPE)
        self.assertEqual(self.api.udp_probe_packet(_SINGLE_RUN), self.single_report)

    def test_each_exchange_reads_its_exact_flattened_artifact_span(self):
        texts = {}
        for pair in self.report["pairs"]:
            instance = pair["instance_id"]
            artifact = f"{instance}.broker.jsonl"
            broker = (self.batch.directory / artifact).read_bytes()
            for exchange in pair["exchanges"]:
                offset, length, outcome = exchange["offset"], exchange["length"], exchange["outcome"]
                with self.subTest(instance=instance, outcome=outcome):
                    selected = self.api.inspect_udp_probe_exchange(_RUN, outcome, manifest_sha256=self.digest, instance_id=instance)
                    self.assertEqual(selected, {
                        "run_id": _RUN, "manifest_sha256": self.digest, "outcome": outcome, "instance_id": instance,
                        "artifact": artifact, "offset": offset, "length": length,
                        "text": broker[offset:offset + length].decode("ascii"),
                    })
                    texts[instance, outcome] = selected["text"]
        self.assertNotEqual(texts["alpha", "reply-denied"], texts["beta", "reply-denied"])

    def test_batch_selector_is_required_and_single_selector_is_refused(self):
        for invalid in (None, "../beta", "Alpha", "", True):
            with self.subTest(instance=invalid):
                self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.inspect_udp_probe_exchange,
                                    _RUN, "reply-denied", manifest_sha256=self.digest, instance_id=invalid)
        self.assert_problem(ResearchProblem.NOT_FOUND, self.api.inspect_udp_probe_exchange,
                            _RUN, "reply-denied", manifest_sha256=self.digest, instance_id="foreign")

        single_digest = self.single_report["manifest_sha256"]
        self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.inspect_udp_probe_exchange,
                            _SINGLE_RUN, "reply-denied", manifest_sha256=single_digest, instance_id="alpha")
        evidence = self.api.inspect_udp_probe_exchange(_SINGLE_RUN, "reply-denied", manifest_sha256=single_digest)
        self.assertEqual(evidence["artifact"], "broker.jsonl")
        self.assertNotIn("instance_id", evidence)

    def test_batch_exchange_requires_every_pair_to_verify(self):
        foreign = self.batch.directory / "beta.broker.jsonl"
        raw = foreign.read_bytes()
        foreign.write_bytes(b"!" + raw[1:])
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.udp_probe_packet, _RUN)
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.inspect_udp_probe_exchange,
                            _RUN, "reply-denied", manifest_sha256=self.digest, instance_id="alpha")

    def test_selected_bytes_come_from_the_same_verified_read(self):
        artifact = self.batch.directory / "alpha.broker.jsonl"
        original = artifact.read_bytes()

        def replace_after_read(directory):
            verified = _read_verified_udp_probe_batch_packet(directory)
            artifact.write_bytes(b"!" + original[1:])
            return verified

        with patch("chameleon.research_api._read_verified_udp_probe_batch_packet", side_effect=replace_after_read) as read:
            selected = self.api.inspect_udp_probe_exchange(_RUN, "probe-forwarded", manifest_sha256=self.digest, instance_id="alpha")
        read.assert_called_once_with(self.batch.directory)
        self.assertEqual(selected["offset"], 0)
        self.assertEqual(selected["text"].encode("ascii"), original.splitlines(keepends=True)[0])
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.inspect_udp_probe_exchange,
                            _RUN, "probe-forwarded", manifest_sha256=self.digest, instance_id="alpha")

    def test_replacement_between_scope_selection_and_verification_is_refused(self):
        def replace_before_read(directory):
            self.marker["receiver_barrier_ns"] += 1
            self.batch.install_marker(self.marker)
            return _read_verified_udp_probe_batch_packet(directory)

        with patch("chameleon.research_api._read_verified_udp_probe_batch_packet", side_effect=replace_before_read):
            self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.udp_probe_packet, _RUN)
        changed_digest = self.api.udp_probe_packet(_RUN)["manifest_sha256"]
        self.assertNotEqual(changed_digest, self.digest)
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.inspect_udp_probe_exchange,
                            _RUN, "probe-forwarded", manifest_sha256=self.digest, instance_id="alpha")

    def test_workload_inspection_returns_the_original_bytes_of_one_verified_snapshot(self):
        _, report = self.batch.make_packet(result=self.batch.measured_result())
        digest = report["manifest_sha256"]
        artifact = self.batch.directory / CGROUP_WORKLOAD_ARTIFACT
        original = artifact.read_bytes()
        checksum = sha256(original).hexdigest()
        self.assertEqual(self.api.udp_probe_packet(_RUN)["workload_resources"]["artifact_sha256"], checksum)

        def replace_after_read(directory):
            verified = _read_verified_udp_probe_batch_packet(directory)
            artifact.write_bytes(b"!" + original[1:])
            return verified

        with patch("chameleon.research_api._read_verified_udp_probe_batch_packet", side_effect=replace_after_read) as read:
            selected = self.api.inspect_udp_probe_workload_resources(_RUN, manifest_sha256=digest)
        read.assert_called_once_with(self.batch.directory)
        self.assertEqual(selected, {
            "run_id": _RUN, "manifest_sha256": digest, "artifact": CGROUP_WORKLOAD_ARTIFACT,
            "artifact_sha256": checksum, "data": b64encode(original).decode("ascii"),
        })
        self.assert_problem(ResearchProblem.INCOMPATIBLE, self.api.inspect_udp_probe_workload_resources,
                            _RUN, manifest_sha256=digest)

    def test_workload_inspection_rejects_invalid_direct_pins_and_absent_data(self):
        for malformed in (None, True, "A" * 64, "0" * 63):
            with self.subTest(pin=malformed):
                self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.inspect_udp_probe_workload_resources,
                                    _RUN, manifest_sha256=malformed)
        self.assert_problem(ResearchProblem.NOT_FOUND, self.api.inspect_udp_probe_workload_resources,
                            _RUN, manifest_sha256=self.digest)
        self.assert_problem(ResearchProblem.NOT_FOUND, self.api.inspect_udp_probe_workload_resources,
                            _SINGLE_RUN, manifest_sha256=self.single_report["manifest_sha256"])

    def test_unknown_or_oversized_marker_never_selects_a_verifier(self):
        self.marker["scope"] = "unknown-scope"
        self.batch.install_marker(self.marker)
        with (
            patch("chameleon.research_api._read_verified_udp_probe_batch_packet") as batch_verify,
            patch("chameleon.research_api._read_verified_udp_probe_packet") as single_verify,
        ):
            self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.udp_probe_packet, _RUN)
            (self.batch.directory / "complete.json").write_bytes(b" " * (128 * 1024 + 1))
            self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.udp_probe_packet, _RUN)
            batch_verify.assert_not_called()
            single_verify.assert_not_called()

    def test_http_requires_one_valid_instance_for_a_batch_exchange(self):
        client = http_fixture.ResearchHTTPTests()
        self.addCleanup(client.doCleanups)
        client.setUp()
        client.server._api = self.api
        detail = f"/api/v1/udp-probes/{_RUN}"
        route = f"{detail}/exchanges/reply-denied?manifest_sha256={self.digest}"

        self.assertEqual(client.exchange("GET", detail)[0::2], (200, json.loads(json.dumps(self.report))))
        result = client.exchange("GET", f"{route}&instance_id=beta")
        self.assertEqual((result[0], result[2]["artifact"], result[2]["instance_id"]), (200, "beta.broker.jsonl", "beta"))
        for query in ("", "&instance_id=alpha&instance_id=beta", "&instance_id=alpha&offset=0"):
            client.assert_error(client.exchange("GET", route + query), 400, "invalid_request")
        client.assert_error(client.exchange("GET", f"{route}&instance_id=foreign"), 404, "not_found")
        client.assert_error(client.exchange("GET", f"{detail}?instance_id=alpha"), 400, "invalid_request")

    def test_http_workload_retains_exact_numeric_memory_counters(self):
        client = http_fixture.ResearchHTTPTests()
        self.addCleanup(client.doCleanups)
        client.setUp()
        client.server._api = self.api
        result = self.batch.measured_result(exact_membership=True)
        profile = launch_profile(tuple(role.guest for pair in self.batch.pairs for role in (pair.sender, pair.receiver)))
        maximum = 2**64 - 1
        measured = with_memory_control(replace(result.workload, launch_profile=profile),
                                       limit=maximum, events=(1, 2**53 + 1, 3, 0, 0))
        self.batch.make_packet(result=replace(result, workload=measured))
        status, _, detail = client.exchange("GET", f"/api/v1/udp-probes/{_RUN}")
        self.assertEqual(status, 200)
        self.assertEqual(detail["workload_resources"]["memory_control"], {
            "limit_bytes": maximum, "events_delta": {"low": 1, "high": 2**53 + 1, "max": 3, "oom": 0, "oom_kill": 0},
        })

    def test_http_workload_preserves_numeric_namespace_ids_and_raw_bytes(self):
        client = http_fixture.ResearchHTTPTests()
        self.addCleanup(client.doCleanups)
        client.setUp()
        client.server._api = self.api
        result = self.batch.measured_result(exact_membership=True)
        profile = launch_profile(tuple(role.guest for pair in self.batch.pairs for role in (pair.sender, pair.receiver)))
        measured = with_memory_control(replace(result.workload, launch_profile=profile))
        namespaces = {"pid": {"device": 4, "inode": 2**53 + 1}, "time": {"device": 4, "inode": 2**64 - 1}}
        self.batch.make_packet(result=replace(result, workload=with_observer_namespaces(measured, namespaces)))
        route = f"/api/v1/udp-probes/{_RUN}"
        status, _, detail = client.exchange("GET", route)
        self.assertEqual(status, 200)
        self.assertEqual(detail["workload_resources"]["observer_namespaces"], namespaces)
        status, _, receipt = client.exchange("GET", f"{route}/workload-resources?manifest_sha256={detail['manifest_sha256']}")
        self.assertEqual(status, 200)
        raw = b64decode(receipt["data"], validate=True)
        self.assertEqual(raw, (self.batch.directory / CGROUP_WORKLOAD_ARTIFACT).read_bytes())
        for phase in ("before", "admitted", "retired"):
            self.assertEqual(json.loads(raw)[phase]["observer_namespaces"], namespaces)

    def test_http_workload_requires_authorization_a_closed_query_and_a_current_verified_packet(self):
        client = http_fixture.ResearchHTTPTests()
        self.addCleanup(client.doCleanups)
        client.setUp()
        client.server._api = self.api
        route = f"/api/v1/udp-probes/{_RUN}/workload-resources"
        single_route = f"/api/v1/udp-probes/{_SINGLE_RUN}/workload-resources"
        client.assert_error(client.exchange("GET", f"{route}?manifest_sha256={self.digest}"), 404, "not_found")
        client.assert_error(client.exchange("GET", f"{single_route}?manifest_sha256={self.single_report['manifest_sha256']}"),
                            404, "not_found")

        marker, report = self.batch.make_packet(result=self.batch.measured_result())
        digest = report["manifest_sha256"]
        pinned = f"{route}?manifest_sha256={digest}"
        with patch.object(self.api, "inspect_udp_probe_workload_resources") as inspect:
            client.assert_error(client.exchange("GET", pinned, authorize=False), 401, "unauthorized")
            client.assert_error(client.exchange("POST", pinned, body={}), 405, "method_not_allowed")
            for invalid in (route, f"{route}?manifest_sha256=1", f"{pinned}&manifest_sha256={digest}",
                            f"{pinned}&path=workload-resources", f"{pinned}&instance_id=alpha"):
                with self.subTest(query=invalid):
                    client.assert_error(client.exchange("GET", invalid), 400, "invalid_request")
            inspect.assert_not_called()

        original = (self.batch.directory / CGROUP_WORKLOAD_ARTIFACT).read_bytes()
        expected = {"run_id": _RUN, "manifest_sha256": digest, "artifact": CGROUP_WORKLOAD_ARTIFACT,
                    "artifact_sha256": sha256(original).hexdigest(), "data": b64encode(original).decode("ascii")}
        self.assertEqual(client.exchange("GET", pinned)[0::2], (200, expected))

        replaced = json.loads(original)
        retired = replaced["retired"]
        peak = retired["lifetime_memory_peak_bytes"] + 1
        retired["lifetime_memory_peak_bytes"] = peak
        retired["raw"]["memory.peak"] = f"{peak}\n"
        replacement = batch_fixture._json(replaced)
        self.batch.rewrite(marker, CGROUP_WORKLOAD_ARTIFACT, replacement)
        self.batch.install_marker(marker)
        current_report = self.api.udp_probe_packet(_RUN)
        current = current_report["manifest_sha256"]
        self.assertEqual(current_report["workload_resources"]["lifetime_memory_peak_bytes"], peak)
        self.assertNotEqual(current, digest)
        client.assert_error(client.exchange("GET", pinned), 409, "incompatible")
        current_url = f"{route}?manifest_sha256={current}"
        self.assertEqual(client.exchange("GET", current_url)[0::2], (200, expected | {
            "manifest_sha256": current, "artifact_sha256": sha256(replacement).hexdigest(),
            "data": b64encode(replacement).decode("ascii"),
        }))

        unrelated = self.batch.directory / "beta.broker.jsonl"
        unrelated.write_bytes(b"!" + unrelated.read_bytes()[1:])
        client.assert_error(client.exchange("GET", current_url), 409, "incompatible")


if __name__ == "__main__":
    unittest.main()
