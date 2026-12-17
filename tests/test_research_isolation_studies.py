# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect exact retained isolation bytes through the read-only research API."""

from base64 import b64decode
from dataclasses import replace
from hashlib import sha256
from http.client import HTTPResponse
import json
from pathlib import Path
from socketserver import TCPServer
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import isolation_study_packet as packet
from chameleon.research_api import ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.research_http import create_research_server
from cgroup_fixtures import with_memory_control, with_observer_namespaces
from test_isolation_study_packet import RUN, listener_observations, original_observations
from test_native_workload_study import launch_profile
from test_research_http import _RequestStream


_COLLECTION = "/api/v1/isolation-studies"
_DETAIL = f"{_COLLECTION}/{RUN}"


class ResearchIsolationStudyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.primary = self.root / "runs"
        self.studies = self.root / "isolation"
        self.directory = self.studies / RUN
        self.primary.mkdir()
        self.directory.mkdir(parents=True)
        self.api = ResearchAPI(self.primary, isolation_study_root=self.studies)
        groups, result = listener_observations(measured=True)
        high = 1 << 53
        workload = result.workload
        self.assertIsNotNone(workload)
        observations = {}
        for field, delta in (("before", 1), ("admitted", 5), ("retired", 15)):
            row = getattr(workload, field)
            peak = high + delta
            observations[field] = row | {
                "window_start_ns": row["window_start_ns"] + high, "window_end_ns": row["window_end_ns"] + high,
                "lifetime_memory_peak_bytes": peak, "raw": row["raw"] | {"memory.peak": f"{peak}\n"},
            }
        captures = tuple(replace(
            capture, window_start_ns=capture.window_start_ns + high, window_end_ns=capture.window_end_ns + high,
            captures=tuple(replace(port, completed_ns=tuple(when + high for when in port.completed_ns))
                           for port in capture.captures),
        ) for capture in result.captures)
        shifted = replace(
            result, captures=captures, listener_barrier_ns=result.listener_barrier_ns + high,
            resume_ack_ns=tuple((member, when + high) for member, when in result.resume_ack_ns),
            listener_startup=tuple(replace(sample, monotonic_ns=sample.monotonic_ns + high) for sample in result.listener_startup),
            workload=replace(workload, **observations),
        )
        self.install(groups, shifted)

    def install(self, groups, result):
        self.payloads, self.manifest = packet._prepare_packet(RUN, groups, result)
        for name, raw in self.payloads.items():
            (self.directory / name).write_bytes(raw)
        (self.directory / "complete.json").write_bytes(self.manifest)
        self.pin = sha256(self.manifest).hexdigest()

    def require_problem(self, problem, function, *args, **kwargs):
        with self.assertRaises(ResearchAPIError) as error:
            function(*args, **kwargs)
        self.assertIs(error.exception.problem, problem)
        self.assertNotIn(str(self.root), str(error.exception))

    def inspect(self, kind, **selectors):
        return self.api.inspect_isolation_study_artifact(RUN, kind, manifest_sha256=self.pin, **selectors)

    def test_leaf_limit_preserves_unavailable_unbounded_zero_and_wide_values(self):
        self.assertNotIn("memory_control", self.api.isolation_study(RUN)["workload_resources"])
        groups, result = listener_observations(measured=True)
        profile = launch_profile(tuple(item.guest for group in groups for item in group.guests))
        workload = replace(result.workload, launch_profile=profile)
        maximum = 2**64 - 1
        for limit in (None, 0, maximum):
            with self.subTest(limit=limit):
                measured = with_memory_control(workload, limit=limit, events=(0, maximum, 2, 1, 0))
                self.install(groups, replace(result, workload=measured))
                detail = self.api.isolation_study(RUN)["workload_resources"]
                self.assertEqual(detail["memory_control"], {
                    "limit_bytes": None if limit is None else str(limit),
                    "events_delta": {"low": "0", "high": str(maximum), "max": "2", "oom": "1", "oom_kill": "0"},
                })
                self.assertEqual(b64decode(self.inspect("workload")["data"]), self.payloads[detail["artifact"]])

    def test_observer_namespace_ids_are_decimal_strings_over_numeric_artifacts(self):
        groups, result = listener_observations(measured=True)
        profile = launch_profile(tuple(item.guest for group in groups for item in group.guests))
        measured = with_memory_control(replace(result.workload, launch_profile=profile))
        namespaces = {"pid": {"device": 4, "inode": 2**53 + 1}, "time": {"device": 4, "inode": 2**64 - 1}}
        self.install(groups, replace(result, workload=with_observer_namespaces(measured, namespaces)))
        detail = self.api.isolation_study(RUN)["workload_resources"]
        self.assertEqual(detail["observer_namespaces"], {
            name: {key: str(value) for key, value in pair.items()} for name, pair in namespaces.items()
        })
        raw = b64decode(self.inspect("workload")["data"], validate=True)
        self.assertEqual(raw, self.payloads[detail["artifact"]])
        for phase in ("before", "admitted", "retired"):
            self.assertEqual(json.loads(raw)[phase]["observer_namespaces"], namespaces)

    def test_separate_inventory_and_exact_browser_precision(self):
        self.assertEqual(self.api.list_isolation_studies(), {"configured": True, "run_ids": [RUN], "next_after_run_id": None})
        self.assertEqual(self.api.list_isolation_studies(after_run_id=RUN)["run_ids"], [])
        configured_elsewhere = ResearchAPI(self.primary, udp_packet_root=self.studies)
        self.assertEqual(configured_elsewhere.list_isolation_studies(),
                         {"configured": False, "run_ids": [], "next_after_run_id": None})
        self.require_problem(ResearchProblem.NOT_FOUND, configured_elsewhere.isolation_study, RUN)
        for field in ("candidate_root", "udp_packet_root", "dns_study_root"):
            with self.subTest(field=field):
                self.require_problem(ResearchProblem.INVALID_REQUEST, ResearchAPI, self.primary,
                                     isolation_study_root=self.studies, **{field: self.studies})
        self.require_problem(ResearchProblem.INVALID_REQUEST, ResearchAPI, self.primary, isolation_study_root=self.primary)

        offline = packet.verify_isolation_study_packet(self.directory)
        detail = self.api.isolation_study(RUN)
        self.assertEqual(detail["manifest_sha256"], self.pin)
        for name in ("window_start_ns", "window_end_ns", "listener_barrier_ns"):
            self.assertEqual(detail[name], str(offline[name]))
        self.assertEqual(detail["controls"][0]["completed_ns"], str(offline["controls"][0]["completed_ns"]))
        self.assertEqual(detail["resume_ack_ns"][0]["monotonic_ns"], str(offline["resume_ack_ns"][0]["monotonic_ns"]))
        self.assertEqual(detail["listener_startup"], [
            {**row, "monotonic_ns": str(row["monotonic_ns"])} for row in offline["listener_startup"]
        ])
        self.assertEqual(detail["workload_resources"]["lifetime_memory_peak_bytes"], str((1 << 53) + 15))
        self.assertEqual(detail["recorded_clean_exits"][0]["generation"]["start_ticks"], "51")

    def test_fixed_selectors_read_exact_bytes_from_one_verified_snapshot(self):
        queries = (
            ("broker", {"instance_id": "alpha", "case": "ungranted-peer"}, "broker.jsonl"),
            ("console", {"instance_id": "beta", "role": "witness", "phase": "success"}, "beta.witness.console"),
            ("console", {"instance_id": "beta", "role": "witness", "phase": "startup-prefix"}, "beta.witness.console"),
            ("workload", {}, "workload-resources.json"),
        )
        for kind, selectors, name in queries:
            with self.subTest(kind=kind), patch.object(packet, "_read_file", wraps=packet._read_file) as reads:
                receipt = self.inspect(kind, **selectors)
                self.assertEqual(sum(call.args[0].name == name for call in reads.call_args_list), 1)
                self.assertEqual(receipt["artifact"], name)
                offset, length = receipt["offset"], receipt["length"]
                exact = self.payloads[name][offset:offset + length]
                self.assertEqual(receipt["sha256"], sha256(exact).hexdigest())
                self.assertEqual(b64decode(receipt["data"], validate=True), exact)
                self.assertEqual(receipt, packet.inspect_isolation_study_artifact(
                    self.directory, manifest_sha256=self.pin, kind=kind, **selectors,
                ))
                self.assertEqual({key: receipt[key] for key in selectors}, selectors)
                if kind == "workload":
                    self.assertEqual(exact, self.payloads[name])
                if selectors.get("phase") == "startup-prefix":
                    sample = next(row for row in self.api.isolation_study(RUN)["listener_startup"]
                                  if (row["instance_id"], row["machine_id"]) == ("beta", "witness"))
                    self.assertEqual((offset, length, receipt["sha256"]), (0, sample["length"], sample["sha256"]))
        self.require_problem(ResearchProblem.NOT_FOUND, self.inspect, "console",
                             instance_id="alpha", role="sender", phase="startup-prefix")

    def test_pin_or_unrelated_artifact_failure_withholds_original_bytes(self):
        selectors = {"instance_id": "alpha", "case": "peer-before"}
        # Replace the marker with a different valid report over the same run and artifacts.
        changed = json.loads(self.manifest)
        changed["listener_barrier_ns"] += 1
        replacement = packet._json(changed)
        (self.directory / "complete.json").write_bytes(replacement)
        with patch.object(packet, "_read_file", wraps=packet._read_file) as reads:
            self.require_problem(ResearchProblem.INCOMPATIBLE, self.inspect, "broker", **selectors)
            self.assertEqual([call.args[0].name for call in reads.call_args_list], ["complete.json"])
        self.pin = sha256(replacement).hexdigest()
        self.assertEqual(self.api.isolation_study(RUN)["manifest_sha256"], self.pin)
        self.assertEqual(self.inspect("broker", **selectors)["manifest_sha256"], self.pin)
        self.require_problem(ResearchProblem.INVALID_REQUEST, self.inspect, "console",
                             instance_id="alpha", role="receiver", phase="../raw")
        (self.directory / "beta.witness.console").write_bytes(b"changed\n")
        self.require_problem(ResearchProblem.UNAVAILABLE, self.inspect, "broker", **selectors)

    def test_unmeasured_packet_requires_no_workload_and_replaced_root_is_refused(self):
        groups, result = original_observations()
        (self.directory / "workload-resources.json").unlink()
        self.install(groups, result)
        self.require_problem(ResearchProblem.NOT_FOUND, self.inspect, "workload")
        self.require_problem(ResearchProblem.NOT_FOUND, self.inspect, "console",
                             instance_id="alpha", role="receiver", phase="startup-prefix")
        self.assertTrue({"workload_resources", "listener_startup"}.isdisjoint(self.api.isolation_study(RUN)))
        self.studies.rename(self.root / "retired")
        self.studies.mkdir()
        self.require_problem(ResearchProblem.UNAVAILABLE, self.api.list_isolation_studies)

    def test_authenticated_http_routes_require_exact_fields(self):
        def fake_bind(server, address, handler):
            server.server_address = (address[0], 42100)
            server.RequestHandlerClass = handler

        with patch.object(TCPServer, "__init__", fake_bind):
            server = create_research_server(self.api)

        def request(target, *, authorize=True, host="127.0.0.1:42100"):
            authorization = f"Authorization: Bearer {server.bearer_token}\r\n" if authorize else ""
            raw = f"GET {target} HTTP/1.1\r\nHost: {host}\r\n{authorization}\r\n".encode("ascii")
            stream = _RequestStream(raw, close_input=True, chunk_size=4096)
            server.RequestHandlerClass(stream, ("127.0.0.1", 2), server)
            response = HTTPResponse(stream)
            response.begin()
            return response.status, json.loads(response.read())

        self.assertEqual(request(_COLLECTION), (200, self.api.list_isolation_studies()))
        self.assertEqual(request(_DETAIL), (200, self.api.isolation_study(RUN)))
        broker = f"{_DETAIL}/artifacts/broker?instance_id=alpha&case=peer-before&manifest_sha256={self.pin}"
        self.assertEqual(request(broker), (200, self.inspect("broker", instance_id="alpha", case="peer-before")))
        self.assertEqual(request(broker, authorize=False)[0], 401)
        self.assertEqual(request(broker, host="other.invalid")[0], 403)
        self.assertEqual(request(broker + "&case=peer-after")[0], 400)
        self.assertEqual(request(f"{_DETAIL}/artifacts/workload?manifest_sha256={self.pin}&offset=1")[0], 400)
        self.assertEqual(request(f"{_DETAIL}/artifacts/console?manifest_sha256={self.pin}&instance_id=alpha&role=sender")[0], 400)
        self.assertEqual(request(broker.replace(self.pin, "0" * 64))[0], 409)
