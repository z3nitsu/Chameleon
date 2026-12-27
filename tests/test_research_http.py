# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import socket
import tempfile
import unittest
from base64 import b64decode
from contextlib import redirect_stdout
from dataclasses import asdict
from errno import EACCES, EADDRNOTAVAIL, EAFNOSUPPORT, EPERM
from hashlib import sha256
from http.client import HTTPConnection, HTTPResponse
from pathlib import Path
from socketserver import TCPServer
from threading import Thread
from unittest.mock import Mock, call, patch

import test_broker_isolation as isolation_fixture
import test_controller as controller_fixture
import test_enterprise_demo as enterprise_fixture
import test_evidence as evidence_fixture
import test_fixture_network_corroboration as corroboration_fixture
from chameleon.__main__ import main
from chameleon.config import MAX_CONFIG_BYTES
from chameleon.controller import Controller
from chameleon.enterprise_demo_evidence import MAX_ENTERPRISE_DEMO_PACKET_BYTES
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import canonical_json
from chameleon.events import RawReference
from chameleon.research_api import MAX_RUN_PAGE, ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.research_http import MAX_BODY_BYTES, MAX_HEADER_BYTES, MAX_NETWORK_FLOW_REQUEST_BYTES, create_research_server
from chameleon.worlds import load_world
from test_campaign_research import standalone_fixture
from test_research_dns_studies import DNS_INSTANCE, DNS_MACHINE, DNS_RUN, DNS_WINDOW_START, make_dns_study_packet

FIRST = evidence_fixture.RUN_ID
SECOND = "b" * 32
MISSING = "c" * 32
RAW = b"<>\xff\x00xx\r\n"
RUNS = "/api/v1/runs"
EVENTS = f"{RUNS}/{FIRST}/events"
COMPARE = "/api/v1/compare"
REPLAY = "/api/v1/replay/prepare"
VERIFY_REPLAY = "/api/v1/replay/verify"
CONTROLLER_STATUS = "/api/v1/controller/status"
CAMPAIGN_STATUS = "/api/v1/campaign/status"
CAMPAIGN_VALIDATE = "/api/v1/campaign/validate"
CAMPAIGN_VERIFY = "/api/v1/campaign/verify"
NETWORK_VALIDATE = "/api/v1/network/validate"
NETWORK_INSPECT_FLOW = "/api/v1/network/inspect-flow"
BROKER_ISOLATION_VERIFY = "/api/v1/network/broker-isolation/verify"
ENTERPRISE_DEMO_VERIFY = "/api/v1/network/enterprise-demo/verify"
UDP_PROBES = "/api/v1/udp-probes"
UDP_MANIFEST = "a1" * 32
DNS_STUDIES = "/api/v1/dns-studies"


def seal(
    root: Path, run_id: str, world_name: str = "blackout", *, replay_of: str | None = None,
    replay_source_manifest_sha256: str | None = None,
) -> None:
    metadata = evidence_fixture.metadata()
    world = load_world(evidence_fixture.REPOSITORY / "examples" / f"{world_name}.v1.json")
    metadata.update(experiment_id=run_id, world=world.settings(), world_sha256=world.sha256)
    metadata["replay_of"] = replay_of
    if replay_source_manifest_sha256 is not None:
        metadata["replay_source_manifest_sha256"] = replay_source_manifest_sha256
    writer = EvidenceWriter(root, metadata)
    writer.add_artifact("source-log", "test-source", io.BytesIO(b"start\n" + RAW + b"finish\n"))
    event = evidence_fixture.observed()
    event["experiment_id"] = run_id
    writer.add_event(event)
    evidence_fixture.seal(writer, [evidence_fixture.coverage()])


class _RequestStream:
    """Accepted connection for testing HTTP bytes without network permission."""

    def __init__(self, payload: bytes, *, close_input: bool, chunk_size: int) -> None:
        self.input = io.BytesIO(payload)
        self.output = b""
        self.close_input = close_input
        self.chunk_size = chunk_size

    def recv(self, amount: int) -> bytes:
        received = self.input.read(min(amount, self.chunk_size))
        if not received and not self.close_input:
            raise TimeoutError
        return received

    def settimeout(self, seconds: float) -> None:
        pass

    def sendall(self, payload: bytes) -> None:
        self.output += payload

    def makefile(self, mode: str) -> io.BytesIO:
        return io.BytesIO(self.output)


class ResearchHTTPTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.api = ResearchAPI(self.root)
        self.server = self._server_without_socket()
        self.authorization = f"Bearer {self.server.bearer_token}"
        self.host = f"127.0.0.1:{self.server.port}"

    def _server_without_socket(self):
        def bind(server, address, handler):
            self.assertEqual(address, ("127.0.0.1", 0))
            server.server_address = (address[0], 41170)
            server.RequestHandlerClass = handler

        with patch.object(TCPServer, "__init__", bind):
            return create_research_server(self.api)

    def _response(self, response: HTTPResponse):
        headers = {name.lower(): value for name, value in response.getheaders()}
        body = response.read()
        self.assertEqual(headers["content-type"], "application/json; charset=utf-8")
        self.assertEqual(headers["connection"], "close")
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertFalse(any(name.startswith("access-control-") for name in headers))
        if body:
            self.assertEqual(int(headers["content-length"]), len(body))
        return response.status, headers, json.loads(body) if body else None

    def exchange(self, method: str, path: str, *, body: object = None, extra: dict[str, str] | None = None,
                 authorize: bool = True):
        headers = {"Host": self.host}
        if authorize:
            headers["Authorization"] = self.authorization
        payload = b""
        if body is not None:
            headers["Content-Type"] = "application/json"
            payload = json.dumps(body).encode("utf-8")
        if method == "POST" or payload:
            headers["Content-Length"] = str(len(payload))
        headers.update(extra or {})
        request = f"{method} {path} HTTP/1.1\r\n"
        request += "".join(f"{name}: {value}\r\n" for name, value in headers.items())
        return self.raw(request.encode("ascii") + b"\r\n" + payload)

    def raw(self, payload: bytes, *, close_input: bool = False, chunk_size: int = 4096):
        stream = _RequestStream(payload, close_input=close_input, chunk_size=chunk_size)
        self.server.RequestHandlerClass(stream, ("127.0.0.1", 2), self.server)
        response = HTTPResponse(stream, method="HEAD" if payload.startswith(b"HEAD ") else None)
        response.begin()
        return self._response(response)

    def headers(self, method: str, target: str) -> bytes:
        return (f"{method} {target} HTTP/1.1\r\nHost: {self.host}\r\n"
                f"Authorization: {self.authorization}\r\n").encode("ascii")

    def assert_error(self, result, status: int, code: str) -> None:
        actual, _, body = result
        self.assertEqual(actual, status)
        self.assertEqual(set(body), {"error"})
        self.assertEqual(set(body["error"]), {"code", "message"})
        self.assertEqual(body["error"]["code"], code)
        self.assertNotIn(str(self.root), body["error"]["message"])
        self.assertNotIn(self.server.bearer_token, body["error"]["message"])

    def _controller(self, state: Path):
        backend = controller_fixture.RecordingBackend()
        publisher = controller_fixture.RecordingPublisher()
        control = Controller(
            state / "controller.sqlite3", controller_fixture.LAB_ID, backend,
            lab_binding_sha256=controller_fixture.LAB_BINDING_SHA256, publisher=publisher,
        )
        return control, backend, publisher

    def test_campaign_routes_require_authentication_and_never_launch(self) -> None:
        request = {"campaign_sha256": "a" * 64}
        for method, route, body in (("GET", CAMPAIGN_STATUS, None), ("POST", CAMPAIGN_VALIDATE, {}),
                                    ("POST", CAMPAIGN_VERIFY, request)):
            with self.subTest(route=route):
                self.assert_error(self.exchange(method, route, body=body, authorize=False), 401, "unauthorized")
                self.assert_error(self.exchange(method, route + "?root=other", body=body), 400, "invalid_request")
                wrong = self.exchange("POST", route, body={}) if method == "GET" else self.exchange("GET", route)
                self.assert_error(wrong, 405, "method_not_allowed")
        self.assertEqual(self.exchange("GET", CAMPAIGN_STATUS)[::2], (200, {"configured": False}))
        self.assert_error(self.exchange("GET", CAMPAIGN_STATUS, body=request), 400, "invalid_request")
        self.assert_error(self.exchange("POST", CAMPAIGN_VERIFY, body=request), 400, "invalid_request")
        with patch("chameleon.application_run.provision") as provision:
            for action in ("launch", "run", "run-shared", "resume"):
                route = f"/api/v1/campaign/{action}"
                self.assert_error(self.exchange("POST", route, body={"authorized": True}), 404, "not_found")
            provision.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])

    def test_campaign_validation_accepts_only_schedule_choices(self) -> None:
        schedule = dict(version=1, kind="standalone", worlds=["ghost-internet", "blackout"], repeat=2)
        status, _, preview = self.exchange("POST", CAMPAIGN_VALIDATE, body=schedule)
        self.assertEqual(status, 200)
        self.assertEqual(preview, dict(schedule=schedule, schedule_sha256=sha256(canonical_json(schedule)).hexdigest(),
                                      guest_count=4, session_count=4, execution_allowed=False))
        oversized = self.headers("POST", CAMPAIGN_VALIDATE) + (
            f"Content-Length: {MAX_CONFIG_BYTES + 1}\r\nContent-Type: application/json\r\n\r\n"
        ).encode("ascii")
        self.assert_error(self.raw(oversized), 413, "limit_exceeded")
        for bad in ([schedule], {"schedule": schedule}, dict(schedule, repeat=True), dict(schedule, authorized=True),
                    dict(schedule, profile="private-path"), dict(schedule, worlds=["blackout", "blackout"])):
            with self.subTest(body=bad):
                self.assert_error(self.exchange("POST", CAMPAIGN_VALIDATE, body=bad), 400, "invalid_request")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_campaign_verification_requires_a_pin_and_operator_enrolled_roots(self) -> None:
        primary, output = self.root.resolve() / "evidence", self.root.resolve() / "reports"
        for directory in (primary, output):
            directory.mkdir(mode=0o700)
        plan, digest = standalone_fixture(primary, output)
        self.server._api = ResearchAPI(primary, campaign_root=output, campaign_plan_sha256=plan)
        status, _, published = self.exchange("GET", CAMPAIGN_STATUS)
        self.assertEqual(status, 200)
        self.assertEqual((published["phase"], published["plan_sha256"]), ("published", plan))
        request = {"campaign_sha256": digest}
        for bad in ({}, [request], {"campaign_sha256": "../campaign.json"}, dict(request, root=str(output)),
                    dict(request, plan_sha256=plan), dict(request, key="private-key")):
            with self.subTest(body=bad):
                self.assert_error(self.exchange("POST", CAMPAIGN_VERIFY, body=bad), 400, "invalid_request")
        status, _, verified = self.exchange("POST", CAMPAIGN_VERIFY, body=request)
        self.assertEqual(status, 200)
        self.assertEqual(verified["phase"], "verified")
        self.assertEqual(len(verified["comparisons"]), 1)
        self.assertNotIn(self.root.name, json.dumps([published, verified]))
        (output / "comparison-broken-internet.html").write_bytes(b"changed")
        self.assert_error(self.exchange("POST", CAMPAIGN_VERIFY, body=request), 503, "unavailable")

    def test_controller_status_is_opt_in_and_refuses_request_selectors(self) -> None:
        with patch("chameleon.research_api.inspect_controller_status") as inspect:
            status, _, body = self.exchange("GET", CONTROLLER_STATUS)
            self.assertEqual((status, body), (200, {"configured": False}))
            self.assert_error(self.exchange("GET", CONTROLLER_STATUS, authorize=False), 401, "unauthorized")
            self.assert_error(self.exchange("GET", CONTROLLER_STATUS, extra={"Host": "foreign.invalid"}), 403, "forbidden")
            self.assert_error(
                self.exchange("GET", CONTROLLER_STATUS, extra={"Origin": "http://foreign.invalid"}), 403, "forbidden",
            )
            self.assert_error(self.exchange("POST", CONTROLLER_STATUS, body={}), 405, "method_not_allowed")
            self.assert_error(self.exchange("GET", CONTROLLER_STATUS, body={}), 400, "invalid_request")
            for query in ("?source=candidate", "?path=state", f"?run_id={FIRST}"):
                self.assert_error(self.exchange("GET", CONTROLLER_STATUS + query), 400, "invalid_request")
            self.assert_error(self.exchange("GET", CONTROLLER_STATUS + f"/{FIRST}"), 404, "not_found")
            inspect.assert_not_called()

    def test_controller_status_reads_recovery_and_publication_without_effects(self) -> None:
        state = self.root.resolve() / "state"
        state.mkdir(mode=0o700)
        control, backend, publisher = self._controller(state)
        self.server._api = ResearchAPI(self.root, controller_state=state)
        backend.hooks["reset"] = controller_fixture._fail

        def read_status():
            files = {path.name: path.read_bytes() for path in state.iterdir() if path.is_file()}
            calls, records = backend.calls.copy(), publisher.records.copy()
            status, _, body = self.exchange("GET", CONTROLLER_STATUS)
            self.assertEqual(status, 200)
            self.assertEqual(set(body), {"configured", "status", "lease", "record", "latest_event"})
            self.assertIs(body["configured"], True)
            self.assertEqual({path.name: path.read_bytes() for path in state.iterdir() if path.is_file()}, files)
            self.assertEqual((backend.calls, publisher.records), (calls, records))
            return body

        pending = control.run(controller_fixture.SPEC)
        body = read_status()
        self.assertEqual((body["status"], body["record"]), ("recovery-required", asdict(pending)))
        backend.hooks.clear()

        def fail_publication(_record, _budget):
            raise RuntimeError("private publisher detail")

        publisher.hook = fail_publication
        publication_pending = control.recover(expected_run_id=pending.run_id)
        body = read_status()
        self.assertEqual((body["status"], body["record"]), ("publication-pending", asdict(publication_pending)))
        self.assertEqual(body["latest_event"]["error"], "RuntimeError")
        self.assertNotIn("private publisher detail", json.dumps(body))
        publisher.hook = None
        control.recover(expected_run_id=pending.run_id)
        body = read_status()
        self.assertEqual((body["status"], body["record"], body["latest_event"]), ("no-pending-run", None, None))

    def test_controller_status_never_reads_replacement_state(self) -> None:
        state = self.root.resolve() / "state"
        state.mkdir(mode=0o700)
        self._controller(state)
        self.server._api = ResearchAPI(self.root, controller_state=state)
        state.rename(state.with_name("retired"))
        state.mkdir(mode=0o700)
        self._controller(state)
        with patch("chameleon.research_api.inspect_controller_status") as inspect:
            self.assert_error(self.exchange("GET", CONTROLLER_STATUS), 503, "unavailable")
            inspect.assert_not_called()
        with self.assertRaises(ResearchAPIError) as rejected:
            ResearchAPI(self.root, controller_state=state / "missing")
        self.assertIs(rejected.exception.problem, ResearchProblem.UNAVAILABLE)
        self.assertNotIn(str(self.root), str(rejected.exception))

    def test_research_cli_enrolls_status_before_starting_the_server(self) -> None:
        state = self.root.resolve() / "state"
        state.mkdir(mode=0o700)
        self._controller(state)
        with patch("chameleon.research_http.create_research_server") as factory, redirect_stdout(io.StringIO()):
            server = factory.return_value
            server.origin, server.bearer_token = self.server.origin, self.server.bearer_token
            server.serve_forever.side_effect = KeyboardInterrupt
            self.assertEqual(main(["research", "serve", str(self.root), "--controller-state", str(state)]), 0)
        enrolled_api, = factory.call_args.args
        self.assertIs(enrolled_api.controller_status()["configured"], True)

    def test_research_cli_passes_independent_optional_packet_roots_to_api(self) -> None:
        packets, dns, isolation = (self.root / name for name in ("packets", "dns", "isolation"))
        reports, pin = self.root / "reports", "a" * 64
        for options, expected_udp, expected_dns, expected_isolation, expected_campaign in (
            ((), None, None, None, None),
            (("--udp-packet-root", str(packets)), packets, None, None, None),
            (("--dns-study-root", str(dns)), None, dns, None, None),
            (("--isolation-study-root", str(isolation)), None, None, isolation, None),
            (("--campaign-root", str(reports), "--campaign-plan-sha256", pin), None, None, None, reports),
            (("--udp-packet-root", str(packets), "--dns-study-root", str(dns),
              "--isolation-study-root", str(isolation)), packets, dns, isolation, None),
        ):
            with (
                self.subTest(options=options), patch("chameleon.research_api.ResearchAPI") as api,
                patch("chameleon.research_http.create_research_server") as factory, redirect_stdout(io.StringIO()),
            ):
                server = factory.return_value
                server.origin, server.bearer_token = self.server.origin, self.server.bearer_token
                server.serve_forever.side_effect = KeyboardInterrupt
                self.assertEqual(main(["research", "serve", str(self.root), *options]), 0)
                api.assert_called_once_with(
                    self.root, candidate_root=None, controller_state=None, udp_packet_root=expected_udp,
                    dns_study_root=expected_dns, isolation_study_root=expected_isolation,
                    campaign_root=expected_campaign, campaign_plan_sha256=pin if expected_campaign else None,
                )
                factory.assert_called_once_with(api.return_value, port=0, workspace=False)

    def test_dns_study_routes_verify_and_read_original_packet_bytes(self) -> None:
        detail = f"{DNS_STUDIES}/{DNS_RUN}"
        self.assertEqual(self.exchange("GET", DNS_STUDIES)[0::2], (200, {
            "configured": False, "run_ids": [], "next_after_run_id": None,
        }))
        self.assert_error(self.exchange("GET", detail), 404, "not_found")
        studies = self.root / "studies"
        studies.mkdir()
        packet, verified = make_dns_study_packet(studies)
        self.server._api = ResearchAPI(self.root, dns_study_root=studies)
        digest = verified["manifest_sha256"]
        self.assertEqual(self.exchange("GET", f"{DNS_STUDIES}?limit=1")[0::2], (200, {
            "configured": True, "run_ids": [DNS_RUN], "next_after_run_id": None,
        }))
        self.assertEqual(self.exchange("GET", f"{DNS_STUDIES}?after_run_id={DNS_RUN}")[2]["run_ids"], [])
        status, _, report = self.exchange("GET", detail)
        self.assertEqual((status, report["manifest_sha256"], report["window_start_ns"]), (200, digest, str(DNS_WINDOW_START)))
        selector = f"manifest_sha256={digest}&instance_id={DNS_INSTANCE}&machine_id={DNS_MACHINE}"
        for kind in ("broker", "console"):
            path = f"{detail}/artifacts/{kind}?{selector}"
            with self.subTest(kind=kind):
                status, _, receipt = self.exchange("GET", path)
                self.assertEqual(status, 200)
                self.assertEqual((receipt["run_id"], receipt["manifest_sha256"], receipt["encoding"]), (DNS_RUN, digest, "base64"))
                raw = (packet / receipt["artifact"]).read_bytes()
                offset = receipt["offset"]
                self.assertEqual(b64decode(receipt["data"], validate=True), raw[offset:offset + receipt["length"]])
        stale = selector.replace(digest, UDP_MANIFEST)
        self.assert_error(self.exchange("GET", f"{detail}/artifacts/broker?{stale}"), 503, "unavailable")
        (packet / receipt["artifact"]).write_bytes(b"tampered console")
        self.assert_error(self.exchange("GET", detail), 503, "unavailable")
        self.assert_error(self.exchange("GET", f"{detail}/artifacts/broker?{selector}"), 503, "unavailable")

    def test_dns_studies_require_authorization_and_closed_query_fields(self) -> None:
        detail = f"{DNS_STUDIES}/{DNS_RUN}"
        artifact = f"{detail}/artifacts/console"
        selector = f"manifest_sha256={UDP_MANIFEST}&instance_id={DNS_INSTANCE}&machine_id={DNS_MACHINE}"
        pinned = f"{artifact}?{selector}"
        for path in (DNS_STUDIES, detail, pinned):
            self.assert_error(self.exchange("GET", path, authorize=False), 401, "unauthorized")
            self.assert_error(self.exchange("GET", path, extra={"Origin": "http://foreign.invalid"}), 403, "forbidden")
        for path in (
            f"{DNS_STUDIES}?root=private", f"{DNS_STUDIES}?limit=01", f"{detail}?source=primary", artifact,
            f"{artifact}?manifest_sha256={UDP_MANIFEST}&instance_id={DNS_INSTANCE}", f"{pinned}&path=other",
            f"{pinned}&machine_id={DNS_MACHINE}", f"{artifact}?{selector.replace(UDP_MANIFEST, 'abc')}",
            pinned.replace(DNS_MACHINE, "%2e%2e"), f"{DNS_STUDIES}/bad/artifacts/console?{selector}",
        ):
            with self.subTest(path=path):
                self.assert_error(self.exchange("GET", path), 400, "invalid_request")
        self.assert_error(self.exchange("GET", f"{detail}/artifacts/other"), 404, "not_found")
        self.assert_error(self.exchange("GET", pinned, body={"bytes": "unexpected"}), 400, "invalid_request")
        self.assert_error(self.exchange("POST", pinned, body={}), 405, "method_not_allowed")

    def test_udp_packet_inventory_is_disabled_by_default(self) -> None:
        self.assertEqual(self.exchange("GET", UDP_PROBES)[0::2], (200, {
            "configured": False, "run_ids": [], "next_after_run_id": None,
        }))
        self.assert_error(self.exchange("GET", f"{UDP_PROBES}/{FIRST}"), 404, "not_found")
        path = f"{UDP_PROBES}/{FIRST}/exchanges/probe-forwarded?manifest_sha256={UDP_MANIFEST}"
        self.assert_error(self.exchange("GET", path), 404, "not_found")

    def test_udp_packet_routes_pass_exact_paging_runs_and_exchange_pins(self) -> None:
        api = Mock(spec=("list_udp_probe_packets", "udp_probe_packet", "inspect_udp_probe_exchange"))
        self.server._api = api
        page = {"configured": True, "run_ids": [FIRST], "next_after_run_id": None}
        packet = {"run_id": FIRST, "manifest_sha256": UDP_MANIFEST}
        api.list_udp_probe_packets.return_value = page
        api.udp_probe_packet.return_value = packet
        self.assertEqual(self.exchange("GET", UDP_PROBES)[0::2], (200, page))
        self.assertEqual(self.exchange("GET", f"{UDP_PROBES}?after_run_id={SECOND}&limit=2")[0::2], (200, page))
        self.assertEqual(api.list_udp_probe_packets.call_args_list,
                         [call(after_run_id=None, limit=MAX_RUN_PAGE), call(after_run_id=SECOND, limit=2)])
        self.assertEqual(self.exchange("GET", f"{UDP_PROBES}/{FIRST}")[0::2], (200, packet))
        api.udp_probe_packet.assert_called_once_with(FIRST)

        for outcome in ("probe-forwarded", "reply-denied", "control-forwarded"):
            with self.subTest(outcome=outcome):
                inspection = {"outcome": outcome, "manifest_sha256": UDP_MANIFEST}
                api.inspect_udp_probe_exchange.return_value = inspection
                path = f"{UDP_PROBES}/{FIRST}/exchanges/{outcome}?manifest_sha256={UDP_MANIFEST}"
                self.assertEqual(self.exchange("GET", path)[0::2], (200, inspection))
                api.inspect_udp_probe_exchange.assert_called_with(FIRST, outcome, manifest_sha256=UDP_MANIFEST)
        self.assertEqual(api.inspect_udp_probe_exchange.call_count, 3)

    def test_udp_packet_routes_reject_selectors_body_and_unauthenticated_requests(self) -> None:
        api = Mock(spec=("list_udp_probe_packets", "udp_probe_packet", "inspect_udp_probe_exchange"))
        self.server._api = api
        packet = f"{UDP_PROBES}/{FIRST}"
        exchange = f"{packet}/exchanges/probe-forwarded"
        pinned = f"{exchange}?manifest_sha256={UDP_MANIFEST}"
        for path in (
            f"{UDP_PROBES}?source=candidate", f"{UDP_PROBES}?limit=01", f"{packet}?limit=1", exchange,
            f"{exchange}?manifest_sha256=abc", f"{pinned}&manifest_sha256={UDP_MANIFEST}", f"{pinned}&path=elsewhere",
        ):
            with self.subTest(path=path):
                self.assert_error(self.exchange("GET", path), 400, "invalid_request")
        self.assert_error(self.exchange("GET", f"{packet}/exchanges/unknown"), 404, "not_found")
        self.assert_error(self.exchange("GET", pinned, authorize=False), 401, "unauthorized")
        self.assert_error(self.exchange("GET", packet, extra={"Host": "other.invalid"}), 403, "forbidden")
        self.assert_error(self.exchange("GET", UDP_PROBES, body={"path": "elsewhere"}), 400, "invalid_request")
        wrong_method = self.exchange("POST", pinned, body={})
        self.assert_error(wrong_method, 405, "method_not_allowed")
        self.assertEqual(wrong_method[1]["allow"], "GET")
        self.assertEqual(api.mock_calls, [])

    def test_real_evidence_routes_preserve_provenance_and_do_not_create_runs(self) -> None:
        seal(self.root, FIRST)
        seal(self.root, SECOND, "slow-internet")
        before = {path.relative_to(self.root): path.read_bytes() for path in self.root.glob("*/*") if path.is_file()}
        status, _, inventory = self.exchange("GET", f"{RUNS}?limit=1")
        self.assertEqual(status, 200)
        self.assertEqual(inventory["verification"], "manifest-only")
        self.assertEqual(inventory["runs"][0]["experiment_id"], FIRST)
        digest = EvidenceBundle.open(self.root, FIRST).manifest.sha256
        self.assertEqual(inventory["runs"][0]["manifest_sha256"], digest)
        self.assertEqual(inventory["next_cursor"], FIRST)
        filters = "event_type=lifecycle&collector_id=test-source&after=0&limit=1"
        status, _, page = self.exchange("GET", f"{EVENTS}?{filters}")
        self.assertEqual(status, 200)
        self.assertEqual(page["events"][0]["event_id"], "first-event")
        self.assertEqual(page["matching_count"], 1)
        status, _, raw = self.exchange("GET", f"{EVENTS}/first-event/raw")
        self.assertEqual(status, 200)
        self.assertEqual(b64decode(raw["data"], validate=True), RAW)
        self.assertEqual(raw["raw_ref"], {"artifact_id": "source-log", "offset": 6, "length": 8})
        status, _, comparison = self.exchange("POST", COMPARE, body={"baseline": [FIRST], "candidate": [SECOND]})
        self.assertEqual(status, 200)
        self.assertEqual(comparison["candidate"]["world"]["name"], "slow-internet")
        status, _, replay = self.exchange("POST", REPLAY, body={"run_id": FIRST})
        self.assertEqual(status, 200)
        self.assertEqual(replay["scope"], "preparation-only")
        self.assertEqual(replay["source_experiment_id"], FIRST)
        self.assertEqual(replay["source_manifest_sha256"], digest)
        pinned = {"run_id": FIRST, "manifest_sha256": digest}
        status, _, same_plan = self.exchange("POST", REPLAY, body=pinned)
        self.assertEqual((status, same_plan), (200, replay))
        self.assert_error(self.exchange("POST", REPLAY, body=pinned | {"manifest_sha256": "0" * 64}), 409, "incompatible")
        self.assert_error(self.exchange("POST", REPLAY, body=pinned | {"manifest_sha256": None}), 400, "invalid_request")
        self.assertNotIn("experiment_id", replay)
        self.assertEqual({path.name for path in self.root.iterdir()}, {FIRST, SECOND})
        self.assertEqual(before, {path.relative_to(self.root): path.read_bytes()
                                  for path in self.root.glob("*/*") if path.is_file()})

    def test_replay_verification_resolves_the_pinned_original_in_the_selected_root(self) -> None:
        candidate = self.root / "candidate"
        candidate.mkdir()
        self.server._api = ResearchAPI(self.root, candidate_root=candidate)
        seal(candidate, FIRST)
        original = EvidenceBundle.open(candidate, FIRST)
        seal(self.root, SECOND, replay_of=FIRST, replay_source_manifest_sha256=original.manifest.sha256)
        successor = EvidenceBundle.open(self.root, SECOND)
        request = {"run_id": SECOND, "manifest_sha256": successor.manifest.sha256, "source": "candidate"}
        before = {path.relative_to(self.root): path.read_bytes() for path in self.root.rglob("*") if path.is_file()}

        status, _, lineage = self.exchange("POST", VERIFY_REPLAY, body=request)
        self.assertEqual((status, lineage["scope"]), (200, "verified-replay-lineage"))
        self.assertEqual(lineage["source"], {
            "experiment_id": FIRST, "manifest_sha256": original.manifest.sha256, "exit_code": 0,
        })
        self.assertEqual(lineage["replay"], {
            "experiment_id": SECOND, "manifest_sha256": successor.manifest.sha256, "exit_code": 0,
        })
        self.assertEqual(before, {path.relative_to(self.root): path.read_bytes()
                                  for path in self.root.rglob("*") if path.is_file()})
        self.assert_error(self.exchange("POST", VERIFY_REPLAY, body={"run_id": SECOND}), 404, "not_found")
        self.assert_error(self.exchange("POST", VERIFY_REPLAY, body=request | {"run_id": FIRST}), 404, "not_found")
        self.assert_error(self.exchange("POST", VERIFY_REPLAY, body=request | {"manifest_sha256": "0" * 64}),
                          409, "incompatible")

        source_path = candidate / FIRST
        artifact = source_path / "artifact-source-log.raw"
        artifact.write_bytes(b"changed")
        unavailable = self.exchange("POST", VERIFY_REPLAY, body=request)
        self.assert_error(unavailable, 503, "unavailable")
        self.assertNotIn(str(candidate), unavailable[2]["error"]["message"])
        artifact.write_bytes(before[artifact.relative_to(self.root)])
        manifest_path = source_path / "manifest.json"
        reseal = json.loads(manifest_path.read_bytes())
        reseal["limitations"].append("Synthetic same-ID replacement manifest")
        manifest_path.write_bytes(canonical_json(reseal) + b"\n")
        self.assertTrue(EvidenceBundle.open(candidate, FIRST).verify())
        self.assert_error(self.exchange("POST", VERIFY_REPLAY, body=request), 409, "incompatible")

    def test_replay_verification_rejects_unpinned_history_and_invalid_requests(self) -> None:
        seal(self.root, FIRST)
        seal(self.root, SECOND, replay_of=FIRST)
        request = {"run_id": SECOND}
        self.assert_error(self.exchange("POST", VERIFY_REPLAY, body=request), 409, "incompatible")
        self.assert_error(self.exchange("POST", VERIFY_REPLAY, body=request, authorize=False), 401, "unauthorized")
        self.assert_error(self.exchange("GET", VERIFY_REPLAY), 405, "method_not_allowed")
        self.assert_error(self.exchange("POST", VERIFY_REPLAY + "?source=candidate", body=request), 400, "invalid_request")
        for body in ({}, {"run_id": 1}, request | {"source": "/tmp/evidence"}, request | {"source": None},
                     request | {"manifest_sha256": None}, request | {"path": "other"}):
            with self.subTest(body=body):
                self.assert_error(self.exchange("POST", VERIFY_REPLAY, body=body), 400, "invalid_request")

    def test_workspace_serves_only_fixed_assets_under_the_evidence_boundary(self) -> None:
        assets = {b"/workspace": (b"<!doctype html><title>Chameleon</title>", b"text/html; charset=utf-8")}
        self.server._workspace = assets
        stream = _RequestStream(f"GET /workspace HTTP/1.1\r\nHost: {self.host}\r\n\r\n".encode("ascii"),
                                close_input=False, chunk_size=4096)
        self.server.RequestHandlerClass(stream, ("127.0.0.1", 2), self.server)
        response = HTTPResponse(stream)
        response.begin()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader("Content-Type"), "text/html; charset=utf-8")
        self.assertIn("default-src 'none'", response.getheader("Content-Security-Policy"))
        self.assertIn("connect-src 'self'", response.getheader("Content-Security-Policy"))
        self.assertEqual(response.getheader("X-Frame-Options"), "DENY")
        self.assertEqual(response.getheader("Cross-Origin-Resource-Policy"), "same-origin")
        self.assertEqual(response.read(), assets[b"/workspace"][0])
        foreign = self.exchange("GET", "/workspace", authorize=False, extra={"Origin": "http://foreign.invalid"})
        self.assert_error(foreign, 403, "forbidden")
        self.assert_error(self.exchange("GET", "/workspace/secret"), 404, "not_found")
        self.assert_error(self.exchange("GET", RUNS, authorize=False), 401, "unauthorized")

    def test_world_validation_uses_the_canonical_schema_and_requires_authentication(self) -> None:
        path = "/api/v1/world/validate"
        example = evidence_fixture.REPOSITORY / "examples" / "slow-internet.v1.json"
        plan = load_world(example)
        self.assert_error(self.exchange("POST", path, body=plan.settings(), authorize=False), 401, "unauthorized")
        status, _, validated = self.exchange("POST", path, body=json.loads(example.read_text(encoding="utf-8")))
        self.assertEqual(status, 200)
        self.assertEqual(validated, {"world": plan.settings(), "world_sha256": plan.sha256})
        unsafe = plan.settings()
        unsafe["network"]["external_access"] = True
        self.assert_error(self.exchange("POST", path, body=unsafe), 400, "invalid_request")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_run_corroboration_uses_selected_root_and_links_original_verified_bytes(self) -> None:
        fixtures = corroboration_fixture.FixtureNetworkCorroborationTests()
        self.addCleanup(fixtures.doCleanups)
        line = corroboration_fixture.LINE
        primary = fixtures.paired(frames=corroboration_fixture.exchange(), http_lines=(line,), retain_scope=True, kernel_drops=0)
        candidate = fixtures.paired(
            frames=corroboration_fixture.exchange(rcode=3), http_lines=(line.replace(b'"status":"200"', b'"status":"503"'),),
            retain_scope=True, kernel_drops=0,
        )
        self.server._api = ResearchAPI(primary._path.parent, candidate_root=candidate._path.parent)
        run_path = f"{RUNS}/{corroboration_fixture.RUN}"
        for bundle, source, expected in ((primary, "", "corroborated"), (candidate, "&source=candidate", "mismatch")):
            with self.subTest(source=source):
                pin = f"manifest_sha256={bundle.manifest.sha256}{source}"
                status, _, report = self.exchange("GET", f"{run_path}/network-corroboration?{pin}")
                self.assertEqual(status, 200)
                self.assertEqual(report, fixtures.corroborate(bundle, scope=None))
                for kind in ("dns", "http"):
                    self.assertEqual(report[kind]["status"], expected)
                    pair, = report[kind]["independent"]["pairs"]
                    for side in ("request", "response"):
                        reference = pair[side]
                        status, _, raw = self.exchange("GET", f"{run_path}/events/{reference['event_id']}/raw?{pin}")
                        self.assertEqual(status, 200)
                        self.assertEqual(raw["raw_ref"], reference["raw_ref"])
                        self.assertEqual(b64decode(raw["data"]), bundle.inspect(RawReference.from_mapping(reference["raw_ref"])))
                    receipt = report[kind]["fixture_receipt"]
                    status, _, raw = self.exchange("GET", f"{run_path}/fixture-receipts/{kind}/raw?{pin}")
                    self.assertEqual(status, 200)
                    self.assertEqual(raw["raw_ref"], receipt["raw_ref"])
                    self.assertEqual(b64decode(raw["data"]), bundle.inspect(RawReference.from_mapping(receipt["raw_ref"])))
        self.assert_error(self.exchange(
            "GET", f"{run_path}/network-corroboration?manifest_sha256={primary.manifest.sha256}&source=candidate",
        ), 409, "incompatible")

    def test_syn_ack_inspection_resolves_only_the_verified_packet_in_the_selected_revision(self) -> None:
        fixtures = corroboration_fixture.FixtureNetworkCorroborationTests()
        self.addCleanup(fixtures.doCleanups)
        syn, middle, ack = corroboration_fixture.handshake()
        ambiguous = fixtures.paired(frames=(syn, syn, middle, ack), include_tcp=True, retain_scope=True, kernel_drops=0)
        unique = fixtures.paired(frames=(syn, middle, ack), include_tcp=True, retain_scope=True, kernel_drops=0)
        self.server._api = ResearchAPI(ambiguous._path.parent, candidate_root=unique._path.parent)
        path = f"{RUNS}/{corroboration_fixture.RUN}/network-corroboration/syn-ack/raw"
        pin = f"manifest_sha256={unique.manifest.sha256}"
        url = f"{path}?{pin}&source=candidate"
        status, _, raw = self.exchange("GET", url)
        self.assertEqual(status, 200)
        self.assertEqual((raw["experiment_id"], raw["event_id"], raw["encoding"]), (corroboration_fixture.RUN, "syn-ack", "base64"))
        ref = fixtures.corroborate(unique, scope=None)["tcp_tap"]["syn_ack"]["raw_ref"]
        self.assertEqual(raw["raw_ref"], ref)
        self.assertEqual(b64decode(raw["data"], validate=True), unique.inspect(RawReference.from_mapping(ref)))
        self.assert_error(self.exchange("GET", f"{path}?manifest_sha256={ambiguous.manifest.sha256}"), 404, "not_found")
        self.assert_error(self.exchange("GET", f"{path}?{pin}"), 409, "incompatible")
        self.assert_error(self.exchange("GET", url, authorize=False), 401, "unauthorized")
        self.assert_error(self.exchange("POST", url), 405, "method_not_allowed")
        with patch("chameleon.research_api.corroborate_fixture_network") as verify:
            for invalid in (path, f"{url}&{pin}", f"{url}&offset=0", f"{url}&artifact_id=fixture-stdout", f"{url}&length=1"):
                self.assert_error(self.exchange("GET", invalid), 400, "invalid_request")
            verify.assert_not_called()
            for forged in ({}, {**ref, "artifact_id": "fixture-stdout", "offset": 0, "length": 1}):
                verify.return_value = {"tcp_tap": {"syn_ack": {"raw_ref": forged}}}
                self.assert_error(self.exchange("GET", url), 503, "unavailable")

    def test_run_corroboration_keeps_unqualified_scope_and_rejects_request_overrides(self) -> None:
        fixtures = corroboration_fixture.FixtureNetworkCorroborationTests()
        self.addCleanup(fixtures.doCleanups)
        legacy = fixtures.paired(frames=corroboration_fixture.exchange(), http_lines=(b'{"malformed":true}\n',))
        self.server._api = ResearchAPI(legacy._path.parent)
        path = f"{RUNS}/{corroboration_fixture.RUN}/network-corroboration"
        pin = f"manifest_sha256={legacy.manifest.sha256}"
        pinned = f"{path}?{pin}"
        status, _, report = self.exchange("GET", pinned)
        self.assertEqual(status, 200)
        self.assertEqual(report, fixtures.corroborate(legacy, scope=None))
        self.assertEqual((report["dns"]["status"], report["http"]["status"]), ("scope-required", "invalid"))
        self.assertEqual(report["dns"]["independent"]["pairs"], [])

        with patch("chameleon.research_api.corroborate_fixture_network") as verify:
            for target in (
                path, f"{path}?source=primary", f"{path}?manifest_sha256=abc", f"{pinned}&{pin}",
                f"{pinned}&source=outside", f"{pinned}&path=outside", f"{pinned}&namespace=8", f"{pinned}&ifindex=19",
                f"{RUNS}/../network-corroboration?{pin}",
            ):
                with self.subTest(target=target):
                    self.assert_error(self.exchange("GET", target), 400, "invalid_request")
            self.assert_error(self.exchange("GET", pinned, authorize=False), 401, "unauthorized")
            self.assert_error(self.exchange("GET", pinned, extra={"Host": "foreign.invalid"}), 403, "forbidden")
            self.assert_error(self.exchange("GET", pinned, body={"source": "primary"}), 400, "invalid_request")
            self.assert_error(self.exchange("POST", pinned), 405, "method_not_allowed")
            self.assert_error(self.exchange("GET", f"{RUNS}/{SECOND}/network-corroboration?{pin}"), 404, "not_found")
            verify.assert_not_called()
        with patch("chameleon.research_api.corroborate_fixture_network", side_effect=corroboration_fixture.FixtureNetworkCorroborationError(
            "private parser state",
        )):
            response = self.exchange("GET", pinned)
            self.assert_error(response, 503, "unavailable")
            self.assertNotIn("private parser state", response[2]["error"]["message"])

    def test_network_validation_matches_the_cli_without_writing_evidence(self) -> None:
        example = evidence_fixture.REPOSITORY / "examples" / "enterprise-network.v1.json"
        cli = io.StringIO()
        with redirect_stdout(cli):
            self.assertEqual(main(["network", "validate", str(example)]), 0)
        expected = json.loads(cli.getvalue())
        self.assertIs(expected.pop("ok"), True)
        self.assertEqual(set(expected), {"environment", "environment_sha256"})

        raw = example.read_bytes()
        payload = raw.ljust(MAX_CONFIG_BYTES, b" ")
        headers = self.headers("POST", NETWORK_VALIDATE) + (
            f"Content-Length: {len(payload)}\r\nContent-Type: application/json; charset=utf-8\r\n\r\n"
        ).encode("ascii")
        status, _, body = self.raw(headers + payload, chunk_size=1024)
        self.assertEqual((status, body), (200, expected))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_network_validation_enforces_authentication_and_endpoint_body_bounds(self) -> None:
        for path, length in ((NETWORK_VALIDATE, MAX_CONFIG_BYTES + 1),
                             (NETWORK_INSPECT_FLOW, MAX_NETWORK_FLOW_REQUEST_BYTES + 1),
                             ("/api/v1/world/validate", MAX_BODY_BYTES + 1),
                             ("/api/v1/unknown", MAX_BODY_BYTES + 1)):
            with self.subTest(path=path):
                body_headers = f"Content-Length: {length}\r\nContent-Type: application/json\r\n\r\n".encode("ascii")
                self.assert_error(self.raw(self.headers("POST", path) + body_headers), 413, "limit_exceeded")
                unsigned = f"POST {path} HTTP/1.1\r\nHost: {self.host}\r\n".encode("ascii")
                self.assert_error(self.raw(unsigned + body_headers), 401, "unauthorized")

        self.assert_error(self.exchange("GET", NETWORK_VALIDATE), 405, "method_not_allowed")
        self.assert_error(self.exchange("POST", NETWORK_VALIDATE + "?source=candidate", body={}), 400,
                          "invalid_request")
        for header in ("Host", "Origin"):
            self.assert_error(self.exchange("POST", NETWORK_VALIDATE, body={}, extra={header: "other.invalid"}),
                              403, "forbidden")
        self.assert_error(self.exchange("POST", NETWORK_VALIDATE, body={}, extra={"Content-Type": "text/plain"}),
                          415, "unsupported_media_type")

    def test_flow_inspection_checks_one_pinned_topology_without_writing_evidence(self) -> None:
        example = evidence_fixture.REPOSITORY / "examples" / "enterprise-network.v1.json"
        status, _, validated = self.exchange("POST", NETWORK_VALIDATE, body=json.loads(example.read_bytes()))
        self.assertEqual(status, 200)
        flow = {"source": "workstation-a", "destination_address": "10.40.20.10", "protocol": "tcp", "port": 8443}
        request = validated | {"flow": flow}
        self.assert_error(self.exchange("POST", NETWORK_INSPECT_FLOW, body=request, authorize=False), 401, "unauthorized")
        self.assert_error(self.exchange("GET", NETWORK_INSPECT_FLOW), 405, "method_not_allowed")
        self.assert_error(self.exchange("POST", NETWORK_INSPECT_FLOW + "?live=yes", body=request), 400, "invalid_request")

        status, _, result = self.exchange("POST", NETWORK_INSPECT_FLOW, body=request)
        self.assertEqual((status, result), (200, {
            "scope": "configured-network-policy", "environment_sha256": validated["environment_sha256"], "flow": flow,
            "source": {"network_id": "staff", "address": "10.40.10.10"},
            "decision": {"kind": "peer", "destination": "application-server", "network_id": "applications"},
            "shaping": {"delay_ms": 0, "packet_loss_percent": 0, "loss_seed": None},
        }))
        reversed_flow = flow | {"source": "application-server", "destination_address": "10.40.10.10"}
        status, _, result = self.exchange("POST", NETWORK_INSPECT_FLOW, body=request | {"flow": reversed_flow})
        self.assertEqual(status, 200)
        self.assertEqual(result["flow"], reversed_flow)
        self.assertEqual(result["decision"], {"kind": "denied", "reason": "no-matching-policy"})
        self.assertIsNone(result["shaping"])
        self.assertEqual(list(self.root.iterdir()), [])

        changed = request | {"environment": validated["environment"] | {"name": "another-topology"}}
        self.assert_error(self.exchange("POST", NETWORK_INSPECT_FLOW, body=changed), 409, "incompatible")
        for invalid in (
            request | {"environment_sha256": "A" * 64},
            request | {"flow": flow | {"source": "missing"}},
            request | {"flow": flow | {"port": True}},
            request | {"flow": flow | {"destination_address": "::1"}},
            request | {"extra": None},
        ):
            self.assert_error(self.exchange("POST", NETWORK_INSPECT_FLOW, body=invalid), 400, "invalid_request")

    def test_network_validation_rejects_unsafe_topology_and_invalid_json(self) -> None:
        example = evidence_fixture.REPOSITORY / "examples" / "enterprise-network.v1.json"
        topology = json.loads(example.read_bytes())
        self.assert_error(self.exchange("POST", NETWORK_VALIDATE, body={**topology, "path": "other"}),
                          400, "invalid_request")
        topology["networks"][0]["subnet"] = "8.8.8.0/24"
        rejected = self.exchange("POST", NETWORK_VALIDATE, body=topology)
        self.assert_error(rejected, 400, "invalid_request")
        self.assertIn("RFC1918 or TEST-NET", rejected[2]["error"]["message"])

        for raw in (b'{"version":1,"version":1}', b'{"version":NaN}', b'{"name":"\xff"}', b"[]", b"{}{}"):
            with self.subTest(raw=raw):
                headers = self.headers("POST", NETWORK_VALIDATE) + (
                    f"Content-Length: {len(raw)}\r\nContent-Type: application/json\r\n\r\n"
                ).encode("ascii")
                self.assert_error(self.raw(headers + raw), 400, "invalid_request")
        incomplete = (self.headers("POST", NETWORK_VALIDATE)
                      + b"Content-Type: application/json\r\nContent-Length: 8192\r\n\r\n{")
        self.assert_error(self.raw(incomplete), 408, "request_timeout")
        self.assert_error(self.raw(incomplete, close_input=True), 400, "invalid_request")

    def test_broker_isolation_verification_preserves_exact_rows_and_64_bit_timestamps(self) -> None:
        packet = isolation_fixture._packet()
        clock = 2**53 + 1
        for bound in ("window_start_ns", "window_end_ns"):
            packet[bound] += clock
        for environment in packet["environments"]:
            for port in environment["ports"]:
                rows = isolation_fixture._lines(port)
                for row in rows:
                    row["completed_ns"] += clock
                isolation_fixture._set_lines(port, rows)
        raw = canonical_json(packet) + b"\n"
        headers = self.headers("POST", BROKER_ISOLATION_VERIFY) + (
            f"Content-Length: {len(raw)}\r\nContent-Type: application/json; charset=utf-8\r\n\r\n"
        ).encode("ascii")
        status, _, report = self.raw(headers + raw, chunk_size=1024)
        self.assertEqual(status, 200)
        isolation_fixture._assert_report(self, raw, report)
        self.assertEqual(report["window_start_ns"], str(packet["window_start_ns"]))
        self.assertEqual(report["window_end_ns"], str(packet["window_end_ns"]))
        for original, verified in zip(packet["environments"], report["environments"], strict=True):
            self.assertEqual(len(verified["controls"]), 7)
            for control in verified["controls"]:
                port = isolation_fixture._port(original, control["ingress_machine"])
                value = port["broker_jsonl"].encode("ascii")
                offset, length = control["offset"], control["length"]
                self.assertEqual(control["raw_row"].encode("ascii"), value[offset:offset + length])
                self.assertTrue(control["raw_row"].endswith("\n"))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_broker_isolation_verification_requires_authentication_and_closed_bounded_input(self) -> None:
        route = BROKER_ISOLATION_VERIFY
        self.assert_error(self.exchange("POST", route, body={}, authorize=False), 401, "unauthorized")
        self.assert_error(self.exchange("GET", route), 405, "method_not_allowed")
        self.assert_error(self.exchange("POST", route + "?source=primary", body={}), 400, "invalid_request")
        self.assert_error(self.exchange("POST", route, body={}, extra={"Origin": "http://foreign.invalid"}),
                          403, "forbidden")
        self.assert_error(self.exchange("POST", route, body={}, extra={"Content-Type": "text/plain"}),
                          415, "unsupported_media_type")
        beyond = self.headers("POST", route) + b"Content-Type: application/json\r\nContent-Length: 131073\r\n\r\n"
        self.assert_error(self.raw(beyond), 413, "limit_exceeded")

        tampered = isolation_fixture._packet()
        isolation_fixture._port(tampered["environments"][1], "witness")["receive_eof"] = False
        for malformed in (b'{"version":1,"version":1}', b"[]", canonical_json(tampered) + b"\n"):
            with self.subTest(length=len(malformed)):
                request = self.headers("POST", route) + (
                    f"Content-Length: {len(malformed)}\r\nContent-Type: application/json\r\n\r\n"
                ).encode("ascii") + malformed
                self.assert_error(self.raw(request), 400, "invalid_request")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_enterprise_demo_verification_preserves_original_port_frames_and_wide_timestamps(self) -> None:
        packet = enterprise_fixture._offline_packet()
        clock = 2**53 + 1
        for bound in ("window_start_ns", "window_end_ns"):
            packet[bound] += clock
        for instance in packet["instances"]:
            for port in instance["ports"]:
                for exchange in port["exchanges"]:
                    exchange["completed_ns"] += clock

        # Hash the submitted form, including its whitespace, rather than the canonical parsed packet.
        raw = json.dumps(packet, indent=2).encode("ascii") + b"\n"
        headers = self.headers("POST", ENTERPRISE_DEMO_VERIFY) + (
            f"Content-Length: {len(raw)}\r\nContent-Type: application/json; charset=utf-8\r\n\r\n"
        ).encode("ascii")
        status, _, report = self.raw(headers + raw, chunk_size=1024)
        self.assertEqual(status, 200)
        self.assertIs(report["ok"], True)
        self.assertEqual(report["packet_sha256"], sha256(raw).hexdigest())
        self.assertEqual((report["version"], report["scope"], report["instance_count"]), (1, packet["scope"], 2))
        self.assertEqual(report["window_start_ns"], str(packet["window_start_ns"]))
        self.assertEqual(report["window_end_ns"], str(packet["window_end_ns"]))
        for instance, verified in zip(packet["instances"], report["instances"], strict=True):
            self.assertEqual(verified["instance_id"], instance["instance_id"])
            self.assertEqual((verified["peer_deliveries"], verified["peer_denials"]), (1, 1))
            self.assertEqual([tuple(client[field] for field in ("machine_id", "dns_response", "http_status"))
                              for client in verified["clients"]], enterprise_fixture._CLIENTS)
            expected_ports = [
                {**port, "exchanges": [{**exchange, "completed_ns": str(exchange["completed_ns"])}
                                       for exchange in port["exchanges"]]}
                for port in instance["ports"]
            ]
            self.assertEqual(verified["ports"], expected_ports)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_enterprise_routes_are_bound_to_the_retained_workstation_requests(self) -> None:
        packet = enterprise_fixture._offline_packet(proxy=True)

        status, _, report = self.exchange("POST", ENTERPRISE_DEMO_VERIFY, body=packet)
        self.assertEqual(status, 200)
        self.assertEqual(report["version"], 2)
        for instance in report["instances"]:
            self.assertEqual([(client["machine_id"], client["http_proxy"], client["http_port"])
                              for client in instance["clients"]], [
                ("workstation-a", True, 3128), ("workstation-b", False, 8080),
            ])
        for machine in packet["topology"]["machines"]:
            machine["http_proxy"] = machine["id"] == "workstation-b"
        self.assert_error(self.exchange("POST", ENTERPRISE_DEMO_VERIFY, body=packet), 400, "invalid_request")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_enterprise_demo_verification_requires_authentication_and_closed_bounded_input(self) -> None:
        route = ENTERPRISE_DEMO_VERIFY
        self.assert_error(self.exchange("POST", route, body={}, authorize=False), 401, "unauthorized")
        self.assert_error(self.exchange("POST", route, body={}, extra={"Origin": "http://foreign.invalid"}),
                          403, "forbidden")
        self.assert_error(self.exchange("GET", route), 405, "method_not_allowed")
        self.assert_error(self.exchange("POST", route + "?source=primary", body={}), 400, "invalid_request")
        self.assert_error(self.exchange("POST", route, body={}, extra={"Content-Type": "text/plain"}),
                          415, "unsupported_media_type")
        self.assertEqual(MAX_ENTERPRISE_DEMO_PACKET_BYTES, 4 * 1024 * 1024)
        # A header-only oversize request would time out if the handler tried to read its body first.
        beyond = self.headers("POST", route) + (
            f"Content-Type: application/json\r\nContent-Length: {MAX_ENTERPRISE_DEMO_PACKET_BYTES + 1}\r\n\r\n"
        ).encode("ascii")
        self.assert_error(self.raw(beyond), 413, "limit_exceeded")

        crossed = enterprise_fixture._offline_packet()
        first, second = crossed["instances"]
        second["ports"][2]["received"] = first["ports"][2]["received"]
        malformed = (b'{"operator-private-value":0,"operator-private-value":1}', b"\xff", canonical_json(crossed))
        for raw in malformed:
            with self.subTest(length=len(raw)):
                headers = self.headers("POST", route) + (
                    f"Content-Length: {len(raw)}\r\nContent-Type: application/json\r\n\r\n"
                ).encode("ascii")
                result = self.raw(headers + raw)
                self.assert_error(result, 400, "invalid_request")
                self.assertEqual(result[2]["error"]["message"], "The enterprise demo packet could not be verified.")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_default_http_port_uses_the_browser_canonical_authority(self) -> None:
        def bind(server, address, handler):
            self.assertEqual(address, ("127.0.0.1", 80))
            server.server_address, server.RequestHandlerClass = address, handler

        with patch.object(TCPServer, "__init__", bind):
            self.server = create_research_server(self.api, port=80)
        self.assertEqual(self.server.origin, "http://127.0.0.1")
        self.host = "127.0.0.1"
        self.authorization = f"Bearer {self.server.bearer_token}"
        self.assertEqual(self.exchange("GET", RUNS, extra={"Origin": self.server.origin})[0], 200)

    def test_requires_per_instance_credential_exact_host_and_matching_optional_origin(self) -> None:
        self.assertEqual(self.server.server_address, ("127.0.0.1", self.server.port))
        self.assertEqual(self.server.origin, f"http://{self.host}")
        with patch.object(self.api, "list_runs", wraps=self.api.list_runs) as list_runs:
            missing = self.exchange("GET", RUNS, authorize=False)
            self.assert_error(missing, 401, "unauthorized")
            self.assertEqual(missing[1]["www-authenticate"], "Bearer")
            second = self._server_without_socket()
            self.assertNotEqual(second.bearer_token, self.server.bearer_token)
            self.assert_error(self.exchange("GET", RUNS, extra={"Authorization": f"Bearer {second.bearer_token}"}),
                              401, "unauthorized")
            for extra in ({"Host": f"localhost:{self.server.port}"}, {"Origin": "http://example.invalid"},
                          {"Origin": "null"}, {"Origin": self.server.origin + "/"}):
                with self.subTest(extra=extra):
                    self.assert_error(self.exchange("GET", RUNS, extra=extra), 403, "forbidden")
            list_runs.assert_not_called()
            self.assertEqual(self.exchange("GET", RUNS, extra={"Origin": self.server.origin})[0], 200)
            list_runs.assert_called_once()

    def test_listener_restricts_peer_and_requests_exclusive_bind_when_available(self) -> None:
        self.server.socket = Mock(spec=socket.socket)
        self.assertTrue(self.server.verify_request(self.server.socket, ("127.0.0.1", 40512)))
        self.assertFalse(self.server.verify_request(self.server.socket, ("127.0.0.2", 40512)))
        self.assertFalse(self.server.verify_request(self.server.socket, ("192.0.2.1", 40512)))

        def assert_exclusive_before_bind(server):
            server.socket.setsockopt.assert_called_once_with(socket.SOL_SOCKET, 0x1234, 1)

        with patch.object(socket, "SO_EXCLUSIVEADDRUSE", 0x1234, create=True):
            with patch.object(TCPServer, "server_bind", autospec=True, side_effect=assert_exclusive_before_bind):
                self.server.server_bind()

    def test_rejects_malformed_headers_and_framing_before_dispatch(self) -> None:
        prefix = self.headers("GET", RUNS)
        cases = (
            prefix + b"host: duplicate\r\n\r\n",
            prefix + b"authorization: duplicate\r\n\r\n",
            prefix + b"Origin: http://example.invalid\r\norigin: null\r\n\r\n",
            prefix + b"Content-Length: 0\r\ncontent-length: 0\r\n\r\n",
            prefix + b"Content-Length : 0\r\n\r\n",
            prefix + b"X-Test: one\r\n continued\r\n\r\n",
            prefix + b"X-Test: one\x00two\r\n\r\n",
            prefix + b"Content-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            prefix + b"Expect: 100-continue\r\n\r\n",
            prefix + b"Content-Length: 01\r\n\r\n",
            prefix + b"Content-Length: 1\r\n\r\nx",
            b"GET /api/v1/runs HTTP/1.1\r\n\r\n",
        )
        with patch.object(self.api, "list_runs") as list_runs:
            for case in cases:
                self.assert_error(self.raw(case, close_input=True), 400, "invalid_request")
            list_runs.assert_not_called()

    def test_route_and_json_fields_do_not_accept_paths_or_unknown_fields(self) -> None:
        wrong_method = self.exchange("GET", COMPARE)
        self.assert_error(wrong_method, 405, "method_not_allowed")
        self.assertEqual(wrong_method[1]["allow"], "POST")
        self.assertEqual(self.exchange("HEAD", RUNS)[0::2], (405, None))
        self.assert_error(self.exchange("OPTIONS", RUNS, extra={"Origin": "http://example.invalid"}), 403, "forbidden")
        for path in (f"{RUNS}?limit=01", f"{RUNS}?limit=1&limit=2", f"{RUNS}?root=anything",
                     f"{RUNS}/%2e%2e/events", f"{EVENTS}/first-event/raw?offset=0", self.server.origin + RUNS):
            with self.subTest(path=path):
                self.assert_error(self.exchange("GET", path), 400, "invalid_request")
        self.assert_error(self.exchange("GET", "/api/v1/execute"), 404, "not_found")
        unknown_field = self.exchange("POST", REPLAY, body={"run_id": FIRST, "path": "other"})
        self.assert_error(unknown_field, 400, "invalid_request")
        self.assert_error(self.exchange("POST", REPLAY, body=[FIRST]), 400, "invalid_request")
        self.assert_error(self.exchange("POST", COMPARE, body={"baseline": FIRST, "candidate": [SECOND]}),
                          400, "invalid_request")
        duplicate = b'{"run_id":"first","run_id":"second"}'
        headers = self.headers("POST", REPLAY) + f"Content-Length: {len(duplicate)}\r\n".encode("ascii")
        self.assert_error(self.raw(headers + b"Content-Type: application/json\r\n\r\n" + duplicate),
                          400, "invalid_request")
        self.assert_error(self.exchange("POST", REPLAY, body={"run_id": FIRST}, extra={"Content-Type": "text/plain"}),
                          415, "unsupported_media_type")

    def test_maps_research_errors_and_rejects_unverified_evidence(self) -> None:
        self.assert_error(self.exchange("GET", f"{RUNS}/{MISSING}/events"), 404, "not_found")
        self.assert_error(self.exchange("GET", f"{RUNS}/bad/events"), 400, "invalid_request")
        seal(self.root, FIRST)
        (self.root / FIRST / "artifact-source-log.raw").write_bytes(b"corrupt")
        self.assert_error(self.exchange("GET", EVENTS), 503, "unavailable")

    def test_bounds_header_input_body_input_and_serialized_output(self) -> None:
        prefix = self.headers("GET", RUNS)
        self.assert_error(self.raw(prefix + b"X-Large: " + b"x" * MAX_HEADER_BYTES + b"\r\n\r\n"),
                          431, "limit_exceeded")
        prefix = self.headers("POST", REPLAY)
        length = f"Content-Length: {MAX_BODY_BYTES + 1}\r\n".encode("ascii")
        self.assert_error(self.raw(prefix + length + b"Content-Type: application/json\r\n\r\n"), 413, "limit_exceeded")
        seal(self.root, FIRST)
        with patch("chameleon.research_http.MAX_RESPONSE_BYTES", 128):
            self.assert_error(self.exchange("GET", EVENTS), 413, "limit_exceeded")

    def test_stalled_or_trickling_request_exceeds_the_shared_read_deadline(self) -> None:
        incomplete_header = b"GET /api/v1/runs HTTP/1.1\r\nHost: "
        incomplete_body = (self.headers("POST", REPLAY)
                           + b"Content-Type: application/json\r\nContent-Length: 12\r\n\r\n{")
        self.assert_error(self.raw(incomplete_header), 408, "request_timeout")
        self.assert_error(self.raw(incomplete_body), 408, "request_timeout")
        with patch("chameleon.research_http.monotonic", side_effect=[0.0, 0.1, 0.2, 1.7, 2.1]):
            self.assert_error(self.raw(incomplete_header, chunk_size=1), 408, "request_timeout")
        self.assertEqual(self.exchange("GET", RUNS)[0], 200)


class NativeResearchHTTPTests(unittest.TestCase):
    def test_local_socket_serves_authenticated_real_evidence(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        seal(root, FIRST)
        try:
            server = create_research_server(ResearchAPI(root))
            self.addCleanup(server.server_close)
            client = HTTPConnection("127.0.0.1", server.port, timeout=3)
            self.addCleanup(client.close)
            client.connect()
        except OSError as exc:
            if exc.errno in (EACCES, EADDRNOTAVAIL, EAFNOSUPPORT, EPERM) or getattr(exc, "winerror", None) in (
                10013, 10047, 10049,
            ):
                self.skipTest("IPv4 loopback socket access is unavailable.")
            raise

        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        thread.start()
        try:
            client.request("GET", EVENTS)
            response = client.getresponse()
            self.assertEqual(response.status, 401)
            self.assertEqual(json.loads(response.read())["error"]["code"], "unauthorized")
            client.request("GET", EVENTS, headers={"Authorization": f"Bearer {server.bearer_token}"})
            response = client.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(json.loads(response.read())["events"][0]["event_id"], "first-event")
        finally:
            server.shutdown()
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
