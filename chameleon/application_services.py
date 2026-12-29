# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared service engine for private application channels. No IP transport or upstream resolver."""

from contextlib import ExitStack
from dataclasses import asdict, dataclass
from hashlib import sha256
import os
import re
import ssl
from time import monotonic_ns, sleep

from .config import ConfigurationError
from .network_ethernet_shaping import _seeded_ethernet_drop
from .network_policy import NetworkImpairment
from .network_service_wire import dns_reply, http_reply, http_response_bytes
from .simulation import FIXTURE_ZONE
from .worlds import HttpOutage, MAX_SERVICE_EXCHANGES, WorldPlan, validate_recorded_world

SHARED_COLLECTOR = "application-console-v4"
MAX_EXCHANGES = MAX_SERVICE_EXCHANGES
MAX_RECORDS = 64
RESPONSE_FIELDS = frozenset({"dns_response", "http_status", "https_status"})
SHAPING_FIELDS = frozenset({"delay_ms", "loss_percent", "seed"})
LIMITS = {b"D": 512, b"H": 1024, b"T": 2048, b"R": 0}
_ID = re.compile("[a-z][a-z0-9-]{0,31}")
_HTTPS_NAMES = (FIXTURE_ZONE, f"api.{FIXTURE_ZONE}")
_JSON_BODIES = {"/health": b'{"status":"healthy"}\n', "/version": b'{"version":1}\n'}
_JSON_REQUEST = re.compile(
    rb"GET (/health|/version) HTTP/1\.1\r\n"
    rb"(?i:Host:[ \t]*([a-z.]+)(?::443)?[ \t]*\r\n(?:Connection:[ \t]*close[ \t]*\r\n)?)\r\n"
)


@dataclass(frozen=True, slots=True)
class ServicePolicy:
    environment: str
    machine: str
    certificate_sha256: str
    delay_ms: int
    loss_percent: int
    seed: int
    broken: bool | None = None
    http_outage: HttpOutage | dict | None = None
    dns_response: str | None = None
    http_status: int | None = None
    https_status: int | None = None

    @classmethod
    def from_machine(cls, environment: str, certificate_sha256: str, entry: dict, version: int) -> "ServicePolicy":
        """Accept only the path-free policy fields of the selected group format."""
        fields = SHAPING_FIELDS | (RESPONSE_FIELDS if version == 4 else {"broken"})
        if version == 3:
            fields = fields | {"http_outage"}
        if type(entry) is not dict or entry.keys() != fields | {"id"}:
            raise ConfigurationError("Expected a machine ID and its complete network policy")
        return cls(environment, entry["id"], certificate_sha256, **{k: entry[k] for k in fields})

    def __post_init__(self) -> None:
        if (
            any(type(x) is not str or not _ID.fullmatch(x) for x in (self.environment, self.machine))
            or type(self.certificate_sha256) is not str or not re.fullmatch("[0-9a-f]{64}", self.certificate_sha256)
            or type(self.delay_ms) is not int or not 0 <= self.delay_ms <= 250
            or type(self.loss_percent) is not int or not 0 <= self.loss_percent <= 100
            or type(self.seed) is not int or not 1 <= self.seed < 2**32
            or (not self.loss_percent and self.seed != 1)
        ):
            raise ConfigurationError("Invalid shared application service policy")

        if self.broken is None:
            if (self.http_outage is not None or type(self.dns_response) is not str
                    or self.dns_response not in ("address", "nxdomain")
                    or any(type(code) is not int or code not in (200, 503)
                           for code in (self.http_status, self.https_status))):
                raise ConfigurationError("Choose separate DNS, HTTP and HTTPS responses")
        elif type(self.broken) is not bool or any(getattr(self, key) is not None for key in RESPONSE_FIELDS):
            raise ConfigurationError("Do not combine broken with individual service responses")
        if self.http_outage is not None:
            if self.broken or self.delay_ms or self.loss_percent:
                raise ConfigurationError("HTTP outages require otherwise healthy, unshaped services")
            if type(self.http_outage) is not HttpOutage:
                object.__setattr__(self, "http_outage", HttpOutage.parse(self.http_outage))

    def status(self, protocol: str, http_ordinal: int) -> int:
        if protocol == "dns":
            return 3 if self.broken or self.dns_response == "nxdomain" else 0
        if self.broken is None:
            return self.https_status if protocol == "https" else self.http_status
        outage = self.http_outage
        if protocol == "http" and outage and outage.covers(http_ordinal):
            return 503
        return 503 if self.broken else 200

    def world(self) -> WorldPlan:
        if self.http_outage:
            return self.http_outage.world()
        shaped = self.delay_ms or self.loss_percent
        name = "broken-internet" if self.broken else "ghost-internet"
        if shaped:
            name = "custom" if self.broken else "slow-internet"
        independent = self.broken is None
        return validate_recorded_world({
            "name": "custom" if independent else name, "version": 3 if independent else 1,
            "experiment": {"timeout_seconds": 3, "restore_snapshot": True},
            "network": {
                "external_access": False,
                "dns": {"mode": "simulated", "response": "nxdomain" if self.status("dns", 0) else "address"},
                "http": {"enabled": True, "status_code": self.status("http", 0)},
                **({"https": {"enabled": True, "status_code": self.https_status}} if independent else {}),
                "latency_ms": self.delay_ms, "packet_loss_percent": self.loss_percent,
                **({"loss_seed": self.seed} if self.loss_percent else {}),
            },
        })

    def drops(self, attempt: int) -> bool:
        profile = NetworkImpairment(self.delay_ms, self.loss_percent, self.seed if self.loss_percent else None)
        return _seeded_ethernet_drop(self.machine, profile, attempt)

    def settings(self) -> dict:
        return {key: value for key, value in asdict(self).items() if value is not None}


def validate_group_services(version: int, services: list[dict]) -> None:
    """Check group-wide constraints after validation of individual policies."""
    if any(("dns_response" in service) != (version == 4) for service in services):
        raise ConfigurationError("Individual DNS, HTTP and HTTPS responses require a version four group")
    scheduled = any("http_outage" in service for service in services)
    if scheduled != (version == 3):
        raise ConfigurationError("HTTP outages require a version three group with at least one schedule")
    if scheduled and any(p["delay_ms"] or p["loss_percent"] or p["broken"] for p in services):
        raise ConfigurationError("Use healthy, unshaped peers in HTTP outage groups")


def _validate_tls_starts(data: dict) -> None:
    starts, attempts = data["tls_starts"], data["attempts"]
    if type(starts) is not list or not 1 <= len(starts) <= MAX_EXCHANGES:
        raise ValueError("Invalid TLS journal")
    expected = [item["attempt"] for item in attempts if item["protocol"] == "https"]
    if not data["complete"] and len(starts) == len(expected) + 1 and len(attempts) < MAX_EXCHANGES:
        expected.append(len(attempts) + 1)
    for start, index in zip(starts, expected, strict=True):
        if (type(start) is not dict or start.keys() != {"attempt", "started_ns", "frame_bytes", "frame_sha256"}
                or type(start["attempt"]) is not int or start["attempt"] != index
                or type(start["frame_bytes"]) is not int or not 1 <= start["frame_bytes"] <= LIMITS[b"T"]
                or type(start["frame_sha256"]) is not str or not re.fullmatch("[0-9a-f]{64}", start["frame_sha256"])):
            raise ValueError("Invalid TLS start")
        earliest = attempts[index - 2].get("finished_ns") if index > 1 else 0
        latest = attempts[index - 1]["started_ns"] if index <= len(attempts) else 2**63 - 2
        if earliest is None or type(start["started_ns"]) is not int or not earliest <= start["started_ns"] <= latest:
            raise ValueError("TLS start is outside its exchange interval")


def tls_summary(services: dict) -> dict:
    """Only attribute a start to a request when an HTTPS observation follows it."""
    starts = services.get("tls_starts")
    if not starts:
        return {}
    return {"tls_starts": len(starts), "unresolved_tls_start": starts[-1]["attempt"] > len(services["attempts"])}


def validate_attempts(policy: ServicePolicy, data: dict) -> None:
    if (type(data) is not dict or data.keys() - {"tls_starts"} != {"complete", "attempts"}
            or type(data["complete"]) is not bool
            or type(data["attempts"]) is not list or len(data["attempts"]) > MAX_EXCHANGES):
        raise ValueError("Invalid service journal")
    previous = http_ordinal = 0
    for index, item in enumerate(data["attempts"], 1):
        if type(item) is not dict or item.get("protocol") not in ("dns", "http", "https"):
            raise ValueError("Invalid service observation")
        fields = {"protocol", "attempt", "code", "outcome", "started_ns", "ready_ns",
                  "request_sha256", "response_sha256"}
        sent = "finished_ns" in item
        if sent:
            fields.add("finished_ns")
        if item["protocol"] == "dns" and item.get("host") == _HTTPS_NAMES[1]:
            fields.add("host")
        elif "host" in item or "target" in item:
            if (item["protocol"] != "https" or item.get("host") not in _HTTPS_NAMES
                    or type(item.get("target")) is not str or item["target"] not in _JSON_BODIES):
                raise ValueError("Invalid HTTPS route")
            fields.update(("host", "target"))
        lost = policy.drops(index)
        if item["protocol"] == "http":
            http_ordinal += 1
        code = policy.status(item["protocol"], http_ordinal)
        if (policy.http_outage or policy.broken is None) and item["protocol"] == "http" and not lost:
            if item.get("response_sha256") != sha256(http_response_bytes(code)).hexdigest():
                raise ValueError("HTTP response bytes disagree with the service policy")
        if (
            item.keys() != fields or type(item["attempt"]) is not int or item["attempt"] != index
            or (not sent and (data["complete"] or index != len(data["attempts"])))
            or item["outcome"] != ("dropped" if lost else ("written" if sent else "prepared"))
            or not re.fullmatch("[0-9a-f]{64}", item["request_sha256"])
            or (lost and (item["code"] is not None or item["response_sha256"] is not None))
            or (not lost and (type(item["code"]) is not int or item["code"] != code
                              or not re.fullmatch("[0-9a-f]{64}", item["response_sha256"])))
        ):
            raise ValueError("Inconsistent service observation")
        start, ready = item["started_ns"], item["ready_ns"]
        end = item.get("finished_ns", ready)
        if (any(type(v) is not int for v in (start, ready, end)) or not previous <= start <= ready <= end < 2**63 - 1
                or (not lost and ready - start < policy.delay_ms * 1_000_000)):
            raise ValueError("Inconsistent service timing")
        previous = end
    if "tls_starts" in data:
        _validate_tls_starts(data)


def check_certificate(pem: bytes, pin: str) -> None:
    # Copy exactly one public certificate into the guest, never a combined PEM.
    if (not 0 < len(pem) <= 8192 or sha256(pem).hexdigest() != pin
            or not re.fullmatch(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?", pem)):
        raise ConfigurationError("Require a pinned public simulator certificate")
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=pem.decode("ascii"))
    except (ssl.SSLError, ValueError) as exc:
        raise ConfigurationError("Invalid public simulator certificate") from exc


class _ServerPeer(ssl.SSLObject):
    sni: str | None = None


def _record_sni(peer: _ServerPeer, host: str | None, context: ssl.SSLContext) -> int | None:
    if host not in _HTTPS_NAMES:
        return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
    peer.sni = host
    return None


def _tls_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.num_tickets = 0
    context.sslobject_class = _ServerPeer
    context.sni_callback = _record_sni
    return context


def server_context(pem: bytes, pin: str, key: bytes) -> ssl.SSLContext:
    check_certificate(pem, pin)
    context = _tls_context()
    with ExitStack() as stack:
        paths = []
        for data in (pem, key):
            fd = os.memfd_create("simulator", os.MFD_CLOEXEC)
            stack.callback(os.close, fd)
            os.fchmod(fd, 0o600)
            if os.write(fd, data) != len(data):
                raise ConfigurationError("Incomplete TLS material")
            paths.append(f"/proc/self/fd/{fd}")
        context.load_cert_chain(*paths, password=lambda: b"")
    return context


def _response(policy: ServicePolicy, kind: str, request: bytes, sni: str | None,
              http_ordinal: int) -> tuple[bytes, int, dict]:
    status = policy.status(kind, http_ordinal)
    if kind == "dns":
        api = request[12:16].lower() == b"\x03api"
        response = dns_reply(request, response="nxdomain" if status == 3 else "address",
                             answer_address=None if status == 3 else "127.0.0.1", api=api)
        if api and response is not None:
            return response, status, {"host": _HTTPS_NAMES[1]}
    else:
        if kind == "https":
            match = _JSON_REQUEST.fullmatch(request)
            if match:
                target = match[1].decode("ascii")
                host = match[2].decode("ascii").lower()
                if host not in _HTTPS_NAMES or host != sni:
                    raise ValueError("Unsupported HTTPS origin")
                body = b'{"status":"unavailable"}\n' if status == 503 else _JSON_BODIES[target]
                line = b"503 Service Unavailable" if status == 503 else b"200 OK"
                headers = (b"HTTP/1.1 " + line + b"\r\nContent-Type: application/json\r\n"
                           + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("ascii"))
                return headers + body, status, {"host": host, "target": target}
            if sni != FIXTURE_ZONE:
                raise ValueError("Unsupported HTTPS origin")
        response = http_reply(request, status_code=status, frontend_address="127.0.0.1")
        # Permit one exact origin. The TLS connection additionally requires this SNI.
        if not re.search(rb"\r\nHost:[ \t]*fixture\.test[ \t]*\r\n", request, re.I):
            response = None
    if response is None:
        raise ValueError("Unsupported simulated request")
    return response, status, {}


class _TLS:
    """One finite HTTP transaction over a guest-originated TLS stream."""

    def __init__(self, context: ssl.SSLContext):
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.peer = context.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.request = bytearray()

    def accept(self, data: bytes) -> bytes | None:
        self.incoming.write(data)
        try:
            self.peer.do_handshake()
            while b"\r\n\r\n" not in self.request:
                part = self.peer.read(1025)
                if not part or len(self.request) + len(part) > 1024:
                    raise ValueError("Invalid HTTPS request length")
                self.request.extend(part)
        except ssl.SSLWantReadError:
            return None
        return bytes(self.request)

    def finish(self, reply: bytes) -> bytes:
        if self.peer.write(reply) != len(reply):
            raise ValueError("Short simulated response")
        try:
            self.peer.unwrap()
        except ssl.SSLWantReadError:
            pass
        return self.outgoing.read()


class SharedInternet:
    """A single environment's service implementation, with independent sessions per assigned port."""

    def __init__(self, policies: tuple[ServicePolicy, ...], certificate: bytes, key: bytes):
        if (not policies or len({p.machine for p in policies}) != len(policies)
                or len({(p.environment, p.certificate_sha256) for p in policies}) != 1):
            raise ConfigurationError("Require unique machines in one pinned service environment")
        context = server_context(certificate, policies[0].certificate_sha256, key)
        self.ports = {p.machine: ServicePort(p, context) for p in policies}


class ServicePort:
    """Only the controller selects the policy. A guest never supplies a destination or port identity."""

    def __init__(self, policy: ServicePolicy, context: ssl.SSLContext):
        self.policy = policy
        self.context = context
        self.tls: _TLS | None = None
        self.attempts: list[dict] = []
        self.frames = 0

    def exchange(self, opcode: bytes, payload: bytes) -> tuple[bytes, bytes]:
        self.frames += 1
        if (self.frames > MAX_RECORDS or opcode not in LIMITS or len(payload) > LIMITS[opcode]
                or (not payload) != (opcode == b"R")):
            raise ValueError("Invalid shared service frame")
        if opcode == b"R":
            self.tls = None
            return b"R", b""
        kind = {b"D": "dns", b"H": "http", b"T": "https"}[opcode]
        if opcode == b"T":
            if self.tls is None:
                self.tls = _TLS(self.context)
            request = self.tls.accept(payload)
            if request is None:
                return b"T", self.tls.outgoing.read()
        else:
            request = payload
        if len(self.attempts) >= MAX_EXCHANGES:
            raise ValueError("Shared service exchange limit reached")
        sni = self.tls.peer.sni if opcode == b"T" else None
        http_ordinal = 1 + sum(item["protocol"] == "http" for item in self.attempts)
        reply, code, route = _response(self.policy, kind, request, sni, http_ordinal)
        attempt = len(self.attempts) + 1
        drop = self.policy.drops(attempt)
        start = monotonic_ns()
        deadline = start if drop else start + self.policy.delay_ms * 1_000_000
        while (ready := monotonic_ns()) < deadline:
            sleep((deadline - ready) / 1_000_000_000)
        if opcode == b"T":
            if not drop:
                reply = self.tls.finish(reply)
            self.tls = None
            opcode = b"F"
        self.attempts.append({
            **route,
            "protocol": kind, "attempt": attempt, "code": None if drop else code,
            "outcome": "dropped" if drop else "prepared", "started_ns": start, "ready_ns": ready,
            "request_sha256": sha256(request).hexdigest(),
            "response_sha256": None if drop else sha256(reply).hexdigest(),
        })
        return (b"X", b"") if drop else (opcode, reply)
