# SPDX-License-Identifier: GPL-3.0-or-later
"""Private evidence over a bounded, authenticated IPv4-loopback HTTP connection.

The bearer credential and evidence travel over local plaintext HTTP. An exact
127.0.0.1 bind plus Host and Origin checks are part of this transport's trust
boundary. Serve only in the operator's trusted local environment.
"""

from __future__ import annotations

import hmac
import logging
import os
import re
import secrets
import socket
import stat
import tomllib
from http import HTTPStatus
from itertools import islice
from pathlib import Path
from socketserver import BaseRequestHandler, TCPServer
from time import monotonic

from .broker_isolation import MAX_BROKER_ISOLATION_PACKET_BYTES
from .comparison_verification import MAX_SAVED_REPORT_BYTES
from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .enterprise_demo_evidence import MAX_ENTERPRISE_DEMO_PACKET_BYTES
from .evidence import _read_regular
from .evidence_manifest import EvidenceError, canonical_json
from .network_environment import validate_network_environment
from .network_flow_inspection import inspect_network_flow
from .process_tree import MAX_PROCESS_PAGE
from .research_api import MAX_EVENT_PAGE, MAX_RUN_PAGE, ResearchAPI, ResearchAPIError, ResearchProblem
from .worlds import validate_world


MAX_HEADER_BYTES = 8 * 1024
MAX_BODY_BYTES = 4 * 1024
MAX_NETWORK_FLOW_REQUEST_BYTES = MAX_CONFIG_BYTES + 512
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_MAX_HEADERS = 48
_MAX_TARGET_BYTES = 1024
_READ_SECONDS = 2.0
_WRITE_SECONDS = 2.0
_BIND_ADDRESS = "127.0.0.1"
_TOKEN = re.compile(rb"[-A-Za-z0-9!#$%&'*+.^_`|~]{1,64}")
_TARGET = re.compile(rb"/[a-z0-9/_-]*(?:\?[a-z0-9_=&-]+)?")
_FIELD_VALUE = re.compile(rb"[\x09\x20-\x7e]*")
_LENGTH = re.compile(rb"(?:0|[1-9][0-9]{0,8})")
_CURSOR = re.compile(r"(?:0|[1-9][0-9]{0,4})")
_EVENTS = re.compile(rb"/api/v1/runs/([^/]+)/events")
_EVENT_SEARCH = re.compile(rb"/api/v1/runs/([^/]+)/events/search")
_EVENT_WINDOW = re.compile(rb"/api/v1/runs/([^/]+)/event-window")
_ACTIVITY = re.compile(rb"/api/v1/runs/([^/]+)/(process-tree|file-activity)")
_RECORDED_WORLD = re.compile(rb"/api/v1/runs/([^/]+)/world")
_PAIRED_STARTUP = re.compile(rb"/api/v1/runs/([^/]+)/paired-startup")
_PAIRED_PACKETS = re.compile(rb"/api/v1/runs/([^/]+)/paired-packets")
_NETWORK_CORROBORATION = re.compile(rb"/api/v1/runs/([^/]+)/network-corroboration(/syn-ack/raw)?")
_RAW = re.compile(rb"/api/v1/runs/([^/]+)/events/([^/]+)/raw")
_RECEIPT_RAW = re.compile(rb"/api/v1/runs/([^/]+)/fixture-receipts/([^/]+)/raw")
_NETWORK_VALIDATE = b"/api/v1/network/validate"
_NETWORK_INSPECT_FLOW = b"/api/v1/network/inspect-flow"
_LOWERCASE_SHA256 = re.compile(r"[0-9a-f]{64}")
_BROKER_ISOLATION_VERIFY = b"/api/v1/network/broker-isolation/verify"
_ENTERPRISE_DEMO_VERIFY = b"/api/v1/network/enterprise-demo/verify"
_REPORT_VERIFY = b"/api/v1/reports/verify"
_WORLD_STUDY_VERIFY = b"/api/v1/studies/worlds/verify"
_REPLAY_VERIFY = b"/api/v1/replay/verify"
_UDP_PROBES = re.compile(
    rb"/api/v1/udp-probes(?:/([^/]+)(?:/(workload-resources|exchanges/(?:probe-forwarded|reply-denied|control-forwarded)))?)?",
)
_DNS_STUDIES = re.compile(rb"/api/v1/dns-studies(?:/([^/]+)(?:/artifacts/(broker|console))?)?")
_ISOLATION_STUDIES = re.compile(rb"/api/v1/isolation-studies(?:/([^/]+)(?:/artifacts/(broker|console|workload))?)?")
_WORKSPACE_FILES = {
    b"/workspace": ("workspace.html", b"text/html; charset=utf-8"),
    b"/workspace/app": ("workspace.js", b"text/javascript; charset=utf-8"),
    b"/workspace/style": ("workspace.css", b"text/css; charset=utf-8"),
}
_WORKSPACE_NAMES = frozenset(filename for filename, _ in _WORKSPACE_FILES.values())
_WORKSPACE_DISTRIBUTION = "chameleon-research"
_WORKSPACE_DIST_INFO = re.compile(r"chameleon_research-.+\.dist-info", re.IGNORECASE)
_WORKSPACE_CSP = (
    b"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    b"base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'"
)
_API_STATUS = {
    ResearchProblem.INVALID_REQUEST: HTTPStatus.BAD_REQUEST,
    ResearchProblem.NOT_FOUND: HTTPStatus.NOT_FOUND,
    ResearchProblem.UNAVAILABLE: HTTPStatus.SERVICE_UNAVAILABLE,
    ResearchProblem.LIMIT_EXCEEDED: HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
    ResearchProblem.INCOMPATIBLE: HTTPStatus.CONFLICT,
}
_LOGGER = logging.getLogger(__name__)


class _HTTPProblem(Exception):
    def __init__(self, status: HTTPStatus, code: str, message: str, *, allow: bytes | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.allow = allow


def _invalid(message: str) -> _HTTPProblem:
    return _HTTPProblem(HTTPStatus.BAD_REQUEST, "invalid_request", message)


def _method(actual: bytes, expected: bytes) -> None:
    if actual != expected:
        raise _HTTPProblem(HTTPStatus.METHOD_NOT_ALLOWED, "method_not_allowed", "HTTP method is not allowed.",
                           allow=expected)


def _query(raw: bytes, allowed: tuple[str, ...] = ()) -> dict[str, str]:
    values: dict[str, str] = {}
    if raw:
        for field in raw.decode("ascii").split("&"):
            name, delimiter, value = field.partition("=")
            if not delimiter or not value or "=" in value or name not in allowed or name in values:
                raise _invalid("Unexpected, repeated, or malformed query field.")
            values[name] = value
    return values


def _integer(values: dict[str, str], field: str, default: int) -> int:
    value = values.get(field)
    if value is None:
        return default
    if _CURSOR.fullmatch(value) is None:
        raise _invalid("Numeric query values must be canonical decimal integers.")
    return int(value)


def _check_workspace_path(path: Path, *, directory: bool) -> None:
    metadata = path.lstat()
    expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    if (
        not expected_type(metadata.st_mode)
        or getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or path.resolve(strict=True) != path
    ):
        raise OSError("Workspace path must be canonical and unlinked")


def _read_workspace_file(path: Path, maximum: int) -> bytes:
    _check_workspace_path(path, directory=False)
    with _read_regular(path, maximum) as stream:
        data = stream.read(maximum + 1)
    if not 0 < len(data) <= maximum:
        raise OSError("Workspace file violates size limits")
    return data


def _read_workspace_assets(directory: Path, *, packaged: bool) -> dict[bytes, tuple[bytes, bytes]]:
    _check_workspace_path(directory, directory=True)
    if packaged:
        with os.scandir(directory) as entries:
            names = {entry.name for entry in islice(entries, len(_WORKSPACE_NAMES) + 1)}
        if names != _WORKSPACE_NAMES:
            raise OSError("Packaged workspace files do not match the release layout")
    assets = {}
    for route, (filename, media_type) in _WORKSPACE_FILES.items():
        assets[route] = _read_workspace_file(directory / filename, MAX_RESPONSE_BYTES), media_type
    return assets


def _checkout_workspace(root: Path) -> Path:
    with os.scandir(root) as entries:
        if any(_WORKSPACE_DIST_INFO.fullmatch(entry.name) for entry in entries):
            raise OSError("A local installed distribution cannot use the checkout workspace")
    pyproject = _read_workspace_file(root / "pyproject.toml", MAX_CONFIG_BYTES)
    project = tomllib.loads(pyproject.decode("utf-8")).get("project")
    if not isinstance(project, dict) or project.get("name") != _WORKSPACE_DISTRIBUTION:
        raise OSError("Source project marker does not match Chameleon")
    web = root / "web"
    _check_workspace_path(web, directory=True)
    manifest = decode_json_object(_read_workspace_file(web / "package.json", MAX_CONFIG_BYTES))
    if manifest.get("name") != "chameleon-workspace" or manifest.get("private") is not True:
        raise OSError("Source workspace marker does not match Chameleon")
    _check_workspace_path(web / "build.mjs", directory=False)
    return web / "dist"


def _workspace_assets() -> dict[bytes, tuple[bytes, bytes]]:
    module = Path(__file__)
    if not module.is_absolute():
        raise ConfigurationError("Research workspace package path must be absolute")
    package = module.parent
    bundled = package / "_workspace"
    try:
        _check_workspace_path(package, directory=True)
    except (OSError, RuntimeError) as exc:
        raise ConfigurationError("Research workspace package path is invalid") from exc
    try:
        bundled.lstat()
    except FileNotFoundError:
        pass
    except (OSError, RuntimeError) as exc:
        raise ConfigurationError("Packaged research workspace assets are invalid or incomplete") from exc
    else:
        try:
            return _read_workspace_assets(bundled, packaged=True)
        except (EvidenceError, OSError, RuntimeError) as exc:
            raise ConfigurationError("Packaged research workspace assets are invalid or incomplete") from exc
    try:
        directory = _checkout_workspace(package.parent)
    except (OSError, RuntimeError, ValueError) as exc:
        raise ConfigurationError("This installation does not include the research workspace") from exc
    try:
        return _read_workspace_assets(directory, packaged=False)
    except (EvidenceError, OSError, RuntimeError) as exc:
        raise ConfigurationError("Build the research workspace in web/dist before enabling it") from exc


class ResearchHTTPServer(TCPServer):
    """One synchronous request with bounded socket I/O and a small listen backlog.

    Socket deadlines govern header and body reads and response writes. The
    evidence root must be on trusted local storage for serialized backend reads.
    """

    address_family = socket.AF_INET
    request_queue_size = 4

    def __init__(self, api: ResearchAPI, *, port: int = 0, workspace: bool = False) -> None:
        if not isinstance(api, ResearchAPI):
            raise TypeError("A bound ResearchAPI is required.")
        if type(port) is not int or not 0 <= port <= 65535:
            raise ValueError("The loopback port must be an integer from 0 through 65535.")
        self._api = api
        self._workspace = _workspace_assets() if workspace else {}
        self._bearer_token = secrets.token_urlsafe(32)
        self._authorization = f"Bearer {self._bearer_token}".encode("ascii")
        super().__init__((_BIND_ADDRESS, port), _ResearchHandler)
        bound_port = self.server_address[1]
        authority = _BIND_ADDRESS if bound_port == 80 else f"{_BIND_ADDRESS}:{bound_port}"
        self._host = authority.encode("ascii")
        self._origin = b"http://" + self._host

    def server_bind(self) -> None:
        exclusive = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)
        if exclusive is not None:
            self.socket.setsockopt(socket.SOL_SOCKET, exclusive, 1)
        super().server_bind()

    def verify_request(self, request: socket.socket, client_address: tuple[str, int]) -> bool:
        return client_address[0] == _BIND_ADDRESS

    @property
    def origin(self) -> str:
        return self._origin.decode("ascii")

    @property
    def port(self) -> int:
        return self.server_address[1]

    @property
    def bearer_token(self) -> str:
        return self._bearer_token


def create_research_server(api: ResearchAPI, *, port: int = 0, workspace: bool = False) -> ResearchHTTPServer:
    """Bind the private service and issue its per-instance bearer credential.

    Port zero asks the OS for an ephemeral port. Use ``serve_forever`` to
    start handling requests and ``server_close`` or a context manager to
    close the listener. ``shutdown`` stops a loop running on another thread.
    """
    return ResearchHTTPServer(api, port=port, workspace=workspace)


class _ResearchHandler(BaseRequestHandler):
    request: socket.socket
    server: ResearchHTTPServer

    def _receive(self, amount: int, deadline: float) -> bytes:
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError
        self.request.settimeout(remaining)
        chunk = self.request.recv(amount)
        if monotonic() >= deadline:
            raise TimeoutError
        return chunk

    def _read_headers(self, deadline: float) -> tuple[bytes, bytes, dict[bytes, bytes], bytes]:
        buffer = bytearray()
        boundary = -1
        while boundary < 0:
            if len(buffer) >= MAX_HEADER_BYTES:
                raise _HTTPProblem(HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE, "limit_exceeded",
                                   "Request headers exceed the size limit.")
            previous_length = len(buffer)
            chunk = self._receive(min(4096, MAX_HEADER_BYTES - previous_length), deadline)
            if not chunk:
                raise _invalid("Incomplete HTTP request headers.")
            buffer.extend(chunk)
            boundary = buffer.find(b"\r\n\r\n", max(0, previous_length - 3))

        request_line, *lines = bytes(buffer[:boundary]).split(b"\r\n")
        if len(lines) > _MAX_HEADERS:
            raise _HTTPProblem(HTTPStatus.REQUEST_HEADER_FIELDS_TOO_LARGE, "limit_exceeded",
                               "Request has too many headers.")
        parts = request_line.split(b" ")
        if len(parts) != 3 or parts[2] != b"HTTP/1.1" or not _TOKEN.fullmatch(parts[0]):
            raise _invalid("Expected a single HTTP/1.1 request line.")
        method, target, _ = parts
        if len(target) > _MAX_TARGET_BYTES:
            raise _HTTPProblem(HTTPStatus.REQUEST_URI_TOO_LONG, "limit_exceeded", "Request target is too long.")
        if not _TARGET.fullmatch(target):
            raise _invalid("Expected a canonical origin-form request target.")

        headers: dict[bytes, bytes] = {}
        for line in lines:
            name, delimiter, value = line.partition(b":")
            name = name.lower()
            if not delimiter or not _TOKEN.fullmatch(name) or not _FIELD_VALUE.fullmatch(value) or name in headers:
                raise _invalid("Malformed or duplicate HTTP header.")
            headers[name] = value.strip(b" \t")
        return method, target, headers, bytes(buffer[boundary + 4:])

    def _require_local(self, headers: dict[bytes, bytes]) -> None:
        if b"host" not in headers:
            raise _invalid("The exact local Host header is required.")
        if headers[b"host"] != self.server._host or headers.get(b"origin", self.server._origin) != self.server._origin:
            raise _HTTPProblem(HTTPStatus.FORBIDDEN, "forbidden", "Host or Origin does not match this local service.")

    def _authorize(self, headers: dict[bytes, bytes]) -> None:
        if not hmac.compare_digest(headers.get(b"authorization", b""), self.server._authorization):
            raise _HTTPProblem(HTTPStatus.UNAUTHORIZED, "unauthorized", "A valid bearer credential is required.")

    def _body_length(self, headers: dict[bytes, bytes], *, maximum: int = MAX_BODY_BYTES) -> int:
        if b"transfer-encoding" in headers or b"expect" in headers:
            raise _invalid("Unsupported HTTP request framing.")
        if b"content-encoding" in headers:
            raise _HTTPProblem(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type",
                               "Encoded request bodies are unavailable.")
        declared = headers.get(b"content-length", b"0")
        if not _LENGTH.fullmatch(declared):
            raise _invalid("Invalid Content-Length header.")
        length = int(declared)
        if length > maximum:
            raise _HTTPProblem(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "limit_exceeded", "Request body is too large.")
        return length

    def _json_bytes(
        self, headers: dict[bytes, bytes], prefix: bytes, length: int, deadline: float,
    ) -> bytes:
        media_type = headers.get(b"content-type", b"").lower()
        if media_type not in (b"application/json", b"application/json; charset=utf-8"):
            raise _HTTPProblem(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type",
                               "Expected an application/json request body.")
        if length == 0 or len(prefix) > length:
            raise _invalid("Expected one complete JSON request body.")
        body = bytearray(prefix)
        while len(body) < length:
            chunk = self._receive(length - len(body), deadline)
            if not chunk:
                raise _invalid("Incomplete JSON request body.")
            body.extend(chunk)
        return bytes(body)

    def _json_body(
        self, headers: dict[bytes, bytes], prefix: bytes, length: int, deadline: float,
    ) -> dict[str, object]:
        raw = self._json_bytes(headers, prefix, length, deadline)
        try:
            return decode_json_object(raw)
        except ConfigurationError:
            raise _invalid("Request body must be one strict UTF-8 JSON object.") from None

    def _dispatch(
        self, method: bytes, target: bytes, headers: dict[bytes, bytes], prefix: bytes, deadline: float,
    ) -> dict[str, object]:
        path, _, query = target.partition(b"?")
        api = self.server._api
        if path == _BROKER_ISOLATION_VERIFY:
            _method(method, b"POST")
            _query(query)
            length = self._body_length(headers, maximum=MAX_BROKER_ISOLATION_PACKET_BYTES)
            return api.verify_broker_isolation(self._json_bytes(headers, prefix, length, deadline))

        if path == _ENTERPRISE_DEMO_VERIFY:
            _method(method, b"POST")
            _query(query)
            length = self._body_length(headers, maximum=MAX_ENTERPRISE_DEMO_PACKET_BYTES)
            return api.verify_enterprise_demo(self._json_bytes(headers, prefix, length, deadline))

        if path == _REPORT_VERIFY:
            _method(method, b"POST")
            values = _query(query, ("candidate_source",))
            length = self._body_length(headers, maximum=MAX_SAVED_REPORT_BYTES)
            raw = self._json_bytes(headers, prefix, length, deadline)
            return api.verify_saved_report(raw, candidate_source=values.get("candidate_source"))

        if path == _WORLD_STUDY_VERIFY:
            _method(method, b"POST")
            values = _query(query, ("plan_sha256", "connected_source", "require_resource_intervals"))
            intervals = values.get("require_resource_intervals")
            if intervals is not None and intervals != "true":
                raise _invalid("Set require_resource_intervals to true or omit it.")
            if "plan_sha256" not in values:
                raise _invalid("A world study plan digest is required.")
            length = self._body_length(headers, maximum=MAX_CONFIG_BYTES)
            raw = self._json_bytes(headers, prefix, length, deadline)
            return api.verify_world_study(
                raw, plan_sha256=values["plan_sha256"], connected_source=values.get("connected_source", "primary"),
                require_resource_intervals=intervals == "true",
            )

        if path == b"/api/v1/campaign/validate":
            from .campaign_schedule import validate_schedule

            _method(method, b"POST")
            _query(query)
            length = self._body_length(headers, maximum=MAX_CONFIG_BYTES)
            body = self._json_body(headers, prefix, length, deadline)
            try:
                return validate_schedule(body)
            except ConfigurationError as exc:
                raise _invalid(str(exc)) from None

        if path == _NETWORK_VALIDATE:
            _method(method, b"POST")
            _query(query)
            length = self._body_length(headers, maximum=MAX_CONFIG_BYTES)
            body = self._json_body(headers, prefix, length, deadline)
            try:
                environment = validate_network_environment(body)
            except ConfigurationError as exc:
                raise _invalid(str(exc)) from None
            return {"environment": environment.settings(), "environment_sha256": environment.sha256}

        if path == _NETWORK_INSPECT_FLOW:
            _method(method, b"POST")
            _query(query)
            length = self._body_length(headers, maximum=MAX_NETWORK_FLOW_REQUEST_BYTES)
            body = self._json_body(headers, prefix, length, deadline)
            if body.keys() != {"environment", "environment_sha256", "flow"}:
                raise _invalid("Flow inspection requires a topology, its SHA-256, and one flow.")
            pin = body["environment_sha256"]
            if type(pin) is not str or not _LOWERCASE_SHA256.fullmatch(pin):
                raise _invalid("Flow inspection requires a lowercase topology SHA-256.")
            try:
                environment = validate_network_environment(body["environment"])
                if environment.sha256 != pin:
                    raise _HTTPProblem(HTTPStatus.CONFLICT, "incompatible", "The topology differs from its pinned SHA-256.")
                return inspect_network_flow(environment, body["flow"])
            except ConfigurationError as exc:
                raise _invalid(str(exc)) from None

        length = self._body_length(headers)

        search = _EVENT_SEARCH.fullmatch(path)
        if search:
            _method(method, b"POST")
            _query(query)
            body = self._json_body(headers, prefix, length, deadline)
            required = {"source", "manifest_sha256", "text"}
            if (not required <= body.keys() <= required | {"event_type", "collector_id", "after", "limit"}
                    or any(type(value) is not (int if field in {"after", "limit"} else str)
                           for field, value in body.items())):
                raise _invalid("Invalid event search fields.")
            page = api.events(search[1].decode("ascii"), **body)
            return {**page.to_dict(), "source": body["source"], "manifest_sha256": body["manifest_sha256"]}

        if path == b"/api/v1/campaign/status":
            _method(method, b"GET")
            _query(query)
            if length or prefix:
                raise _invalid("GET requests do not carry a body.")
            return api.campaign_status()

        if path == b"/api/v1/campaign/verify":
            _method(method, b"POST")
            _query(query)
            body = self._json_body(headers, prefix, length, deadline)
            pin = body.get("campaign_sha256")
            if body.keys() != {"campaign_sha256"} or type(pin) is not str or not _LOWERCASE_SHA256.fullmatch(pin):
                raise _invalid("A lowercase campaign SHA-256 is required.")
            return api.verify_campaign(pin)

        if path == _REPLAY_VERIFY:
            _method(method, b"POST")
            _query(query)
            body = self._json_body(headers, prefix, length, deadline)
            if not {"run_id"} <= body.keys() <= {"run_id", "manifest_sha256", "source"} or any(
                type(value) is not str for value in body.values()
            ):
                raise _invalid("Replay verification requires an experiment ID and accepts an optional manifest digest and source.")
            return api.verify_replay(body["run_id"], manifest_sha256=body.get("manifest_sha256"), source=body.get("source"))

        comparisons = (b"/api/v1/compare", b"/api/v1/fixture-profiles", b"/api/v1/platform-observations")
        if path in comparisons or path in (b"/api/v1/replay/prepare", b"/api/v1/world/validate"):
            _method(method, b"POST")
            _query(query)
            body = self._json_body(headers, prefix, length, deadline)
            if path == b"/api/v1/world/validate":
                try:
                    plan = validate_world(body)
                except ConfigurationError as exc:
                    raise _invalid(str(exc)) from None
                return {"world": plan.settings(), "world_sha256": plan.sha256}
            if path in comparisons:
                baseline, candidate = body.get("baseline"), body.get("candidate")
                if (
                    body.keys() != {"baseline", "candidate"}
                    or type(baseline) is not list or type(candidate) is not list
                ):
                    raise _invalid("Comparison requires baseline and candidate experiment ID lists.")
                if path == b"/api/v1/fixture-profiles":
                    return api.fixture_profiles(baseline, candidate)
                if path == b"/api/v1/platform-observations":
                    return api.platform_observations(baseline, candidate)
                return api.compare(baseline, candidate).to_dict()
            if (
                body.keys() not in ({"run_id"}, {"run_id", "manifest_sha256"}) or type(body["run_id"]) is not str
                or ("manifest_sha256" in body and type(body["manifest_sha256"]) is not str)
            ):
                raise _invalid("Replay preparation requires an experiment ID and accepts an optional manifest digest.")
            return api.prepare_replay(body["run_id"], manifest_sha256=body.get("manifest_sha256")).to_dict()

        if path == b"/api/v1/controller/status":
            _method(method, b"GET")
            if length or prefix:
                raise _invalid("GET requests do not carry a body.")
            _query(query)
            return api.controller_status()

        if path == b"/api/v1/runs":
            _method(method, b"GET")
            if length or prefix:
                raise _invalid("GET requests do not carry a body.")
            values = _query(query, ("after_run_id", "limit", "source"))
            return api.list_runs(after_run_id=values.get("after_run_id"),
                                 limit=_integer(values, "limit", MAX_RUN_PAGE), source=values.get("source", "primary")).to_dict()

        events = _EVENTS.fullmatch(path)
        window = _EVENT_WINDOW.fullmatch(path)
        activity = _ACTIVITY.fullmatch(path)
        world = _RECORDED_WORLD.fullmatch(path)
        startup = _PAIRED_STARTUP.fullmatch(path)
        packets = _PAIRED_PACKETS.fullmatch(path)
        corroboration = _NETWORK_CORROBORATION.fullmatch(path)
        raw = _RAW.fullmatch(path)
        receipt = _RECEIPT_RAW.fullmatch(path)
        udp_probe = _UDP_PROBES.fullmatch(path)
        dns_study = _DNS_STUDIES.fullmatch(path)
        isolation_study = _ISOLATION_STUDIES.fullmatch(path)
        if not any((events, window, activity, world, startup, packets, corroboration, raw, receipt, udp_probe, dns_study, isolation_study)):
            raise _HTTPProblem(HTTPStatus.NOT_FOUND, "not_found", "Research resource was not found.")
        _method(method, b"GET")
        if length or prefix:
            raise _invalid("GET requests do not carry a body.")
        if isolation_study is not None:
            raw_run_id, kind = isolation_study.groups()
            if raw_run_id is None:
                values = _query(query, ("after_run_id", "limit"))
                return api.list_isolation_studies(after_run_id=values.get("after_run_id"),
                                                  limit=_integer(values, "limit", MAX_RUN_PAGE))
            run_id = raw_run_id.decode("ascii")
            if kind is None:
                _query(query)
                return api.isolation_study(run_id)
            fields = ("manifest_sha256",) + {
                b"broker": ("instance_id", "case"), b"console": ("instance_id", "role", "phase"), b"workload": (),
            }[kind]
            values = _query(query, fields)
            if values.keys() != set(fields):
                raise _invalid("The manifest SHA-256 and exact isolation artifact selectors are required.")
            return api.inspect_isolation_study_artifact(run_id, kind.decode("ascii"), **values)
        if dns_study is not None:
            raw_run_id, kind = dns_study.groups()
            if raw_run_id is None:
                values = _query(query, ("after_run_id", "limit"))
                return api.list_dns_frontend_studies(after_run_id=values.get("after_run_id"),
                                                    limit=_integer(values, "limit", MAX_RUN_PAGE))
            run_id = raw_run_id.decode("ascii")
            if kind is None:
                _query(query)
                return api.dns_frontend_study(run_id)
            fields = ("manifest_sha256", "instance_id", "machine_id")
            values = _query(query, fields)
            if values.keys() != set(fields):
                raise _invalid("The manifest SHA-256, environment instance, and machine ID are required.")
            return api.inspect_dns_frontend_study_artifact(run_id, kind.decode("ascii"), **values)
        if udp_probe is not None:
            raw_run_id, selected = udp_probe.groups()
            if raw_run_id is None:
                values = _query(query, ("after_run_id", "limit"))
                return api.list_udp_probe_packets(after_run_id=values.get("after_run_id"),
                                                  limit=_integer(values, "limit", MAX_RUN_PAGE))
            run_id = raw_run_id.decode("ascii")
            if selected is None:
                _query(query)
                return api.udp_probe_packet(run_id)
            workload = selected == b"workload-resources"
            fields = ("manifest_sha256",) if workload else ("manifest_sha256", "instance_id")
            values = _query(query, fields)
            if re.fullmatch(r"[0-9a-f]{64}", values.get("manifest_sha256", "")) is None:
                raise _invalid("An exact lowercase manifest SHA-256 digest is required.")
            if workload:
                return api.inspect_udp_probe_workload_resources(run_id, manifest_sha256=values["manifest_sha256"])
            return api.inspect_udp_probe_exchange(run_id, selected.removeprefix(b"exchanges/").decode("ascii"), **values)
        if world is not None:
            values = _query(query, ("source",))
            return api.recorded_world(world[1].decode("ascii"), source=values.get("source", "primary")).to_dict()
        if activity is not None:
            values = _query(query, ("manifest_sha256", "source", "after", "limit"))
            if "manifest_sha256" not in values:
                raise _invalid("An exact lowercase manifest SHA-256 digest is required.")
            project = api.file_activity if activity[2] == b"file-activity" else api.process_tree
            return project(
                activity[1].decode("ascii"), manifest_sha256=values["manifest_sha256"], source=values.get("source", "primary"),
                after=_integer(values, "after", 0), limit=_integer(values, "limit", MAX_PROCESS_PAGE),
            )
        if startup is not None:
            values = _query(query, ("manifest_sha256", "source"))
            if "manifest_sha256" not in values:
                raise _invalid("An exact lowercase manifest SHA-256 digest is required.")
            return api.paired_startup(
                startup[1].decode("ascii"), manifest_sha256=values["manifest_sha256"], source=values.get("source", "primary"),
            )
        if packets is not None:
            values = _query(query, ("manifest_sha256", "source", "record"))
            if "manifest_sha256" not in values:
                raise _invalid("An exact lowercase manifest SHA-256 digest is required.")
            return api.paired_packets(
                packets[1].decode("ascii"), manifest_sha256=values["manifest_sha256"], source=values.get("source", "primary"),
                record=_integer(values, "record", 0) if "record" in values else None,
            )
        if corroboration is not None:
            values = _query(query, ("manifest_sha256", "source"))
            if "manifest_sha256" not in values:
                raise _invalid("An exact lowercase manifest SHA-256 digest is required.")
            run_id = corroboration[1].decode("ascii")
            pin, source = values["manifest_sha256"], values.get("source", "primary")
            if corroboration[2] is not None:
                return api.inspect_tcp_syn_ack(run_id, manifest_sha256=pin, source=source).to_dict()
            return api.network_corroboration(run_id, manifest_sha256=pin, source=source)
        if window is not None:
            values = _query(query, ("anchor_event_id", "limit", "source", "manifest_sha256"))
            if "anchor_event_id" not in values:
                raise _invalid("An anchor event ID is required.")
            return api.event_window(
                window[1].decode("ascii"), values["anchor_event_id"],
                limit=_integer(values, "limit", MAX_EVENT_PAGE), source=values.get("source", "primary"),
                manifest_sha256=values.get("manifest_sha256"),
            ).to_dict()
        if raw is not None:
            values = _query(query, ("source", "manifest_sha256"))
            run_id, event_id = (part.decode("ascii") for part in raw.groups())
            return api.inspect(
                run_id, event_id, source=values.get("source", "primary"), manifest_sha256=values.get("manifest_sha256"),
            ).to_dict()
        if receipt is not None:
            values = _query(query, ("source", "manifest_sha256"))
            run_id, kind = (part.decode("ascii") for part in receipt.groups())
            return api.inspect_fixture_receipt(
                run_id, kind, source=values.get("source", "primary"), manifest_sha256=values.get("manifest_sha256"),
            ).to_dict()
        values = _query(query, ("event_type", "collector_id", "after", "limit", "source", "manifest_sha256"))
        assert events is not None  # Other recognized run resources returned above.
        return api.events(events[1].decode("ascii"), event_type=values.get("event_type"),
                          collector_id=values.get("collector_id"), after=_integer(values, "after", 0),
                          limit=_integer(values, "limit", 32), source=values.get("source", "primary"),
                          manifest_sha256=values.get("manifest_sha256")).to_dict()

    def _reply(
        self, status: HTTPStatus, body: bytes, *, head: bool, allow: bytes | None = None,
        media_type: bytes = b"application/json; charset=utf-8",
    ) -> None:
        headers = (
            f"HTTP/1.1 {status.value} {status.phrase}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Connection: close\r\n"
            "Referrer-Policy: no-referrer\r\n"
            "X-Frame-Options: DENY\r\n"
            "Cross-Origin-Resource-Policy: same-origin\r\n"
        ).encode("ascii") + b"Content-Type: " + media_type + b"\r\nContent-Security-Policy: " + _WORKSPACE_CSP + b"\r\n"
        if status is HTTPStatus.UNAUTHORIZED:
            headers += b"WWW-Authenticate: Bearer\r\n"
        if allow is not None:
            headers += b"Allow: " + allow + b"\r\n"
        try:
            self.request.settimeout(_WRITE_SECONDS)
            self.request.sendall(headers + b"\r\n" + (b"" if head else body))
        except OSError:
            pass  # The client disconnected or stopped reading.

    def handle(self) -> None:
        head = False
        problem = None
        deadline = monotonic() + _READ_SECONDS
        try:
            method, target, headers, prefix = self._read_headers(deadline)
            head = method == b"HEAD"
            self._require_local(headers)
            asset = self.server._workspace.get(target)
            if asset is not None:
                _method(method, b"GET")
                if self._body_length(headers) or prefix:
                    raise _invalid("GET requests do not carry a body.")
                body, media_type = asset
                self._reply(HTTPStatus.OK, body, head=False, media_type=media_type)
                return
            self._authorize(headers)
            result = self._dispatch(method, target, headers, prefix, deadline)
            response = canonical_json(result)
            if len(response) > MAX_RESPONSE_BYTES:
                raise _HTTPProblem(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "limit_exceeded",
                                   "Research response exceeds the size limit.")
        except TimeoutError:
            problem = _HTTPProblem(HTTPStatus.REQUEST_TIMEOUT, "request_timeout", "HTTP request timed out.")
        except _HTTPProblem as exc:
            problem = exc
        except ResearchAPIError as exc:
            problem = _HTTPProblem(_API_STATUS[exc.problem], exc.problem.value, str(exc))
        except OSError:
            return  # Socket closed before there was a response to send.
        except Exception:
            _LOGGER.error("A local research request failed unexpectedly.")
            problem = _HTTPProblem(HTTPStatus.INTERNAL_SERVER_ERROR, "internal_error", "Research request failed.")
        if problem is not None:
            body = canonical_json({"error": {"code": problem.code, "message": str(problem)}})
            self._reply(problem.status, body, head=head, allow=problem.allow)
        else:
            self._reply(HTTPStatus.OK, response, head=head)
