# SPDX-License-Identifier: GPL-3.0-or-later
"""Compile reviewed offline-world plans into data for an isolated simulator guest."""

from dataclasses import asdict, dataclass, field
from typing import Literal, cast

from .config import MAX_CONFIG_BYTES, ConfigurationError
from .worlds import WorldPlan, validate_world

ANALYSIS_ADDRESS = "192.0.2.1"
SIMULATOR_ADDRESS = "192.0.2.2"
FIXTURE_ZONE = "fixture.test"
DNS_PORT = 53
HTTP_PORT = 8080
HTTP_PROXY_PORT = 3128
HTTP_BODY = "Chameleon fixture\n"
HTTP_TARGET = "/fixture"
HTTP_LOG_FORMAT = "chameleon_http_v1"
HTTP_LOG_SCHEMA_VERSION = 1

_DNS_CONFIG_NAME = "Corefile"
_DNS_ZONE_NAME = "fixture.test.zone"
_HTTP_CONFIG_NAME = "nginx.conf"


class SimulationError(ConfigurationError):
    """A world could not be compiled into the simulator's supported profile."""


@dataclass(frozen=True, slots=True)
class NetemPlan:
    """Requested egress impairment for the simulator's dedicated guest link."""

    delay_ms: int
    packet_loss_percent: int
    loss_seed: int | None
    direction: Literal["simulator-egress"] = field(default="simulator-egress", init=False)
    queue_limit_packets: int = field(default=1000, init=False)


@dataclass(frozen=True, slots=True)
class SimulationExport:
    """Configuration output whose receipt conveys no deployment or verification."""

    world_sha256: str
    dns_response: Literal["address", "nxdomain"] | None
    http_status_code: Literal[200, 503] | None
    netem: NetemPlan | None

    def to_dict(self) -> dict[str, object]:
        """Return JSON-ready service contracts, generated files, and shaping values."""
        files: dict[str, str] = {}
        services: dict[str, object] = {}
        if self.dns_response is not None:
            files[_DNS_CONFIG_NAME] = _DNS_CONFIGS[self.dns_response]
            if self.dns_response == "address":
                files[_DNS_ZONE_NAME] = _ADDRESS_ZONE
            services["dns"] = {
                "tool": "coredns",
                "config": _DNS_CONFIG_NAME,
                "bind_address": SIMULATOR_ADDRESS,
                "port": DNS_PORT,
                "protocols": ["tcp", "udp"],
                "zone": FIXTURE_ZONE,
                "response": self.dns_response,
            }
        if self.http_status_code is not None:
            files[_HTTP_CONFIG_NAME] = _HTTP_CONFIGS[self.http_status_code]
            services["http"] = {
                "tool": "nginx",
                "config": _HTTP_CONFIG_NAME,
                "bind_address": SIMULATOR_ADDRESS,
                "port": HTTP_PORT,
                "protocols": ["tcp"],
                "hosts": [FIXTURE_ZONE, SIMULATOR_ADDRESS],
                "status_code": self.http_status_code,
                "body": HTTP_BODY,
                "capture": {
                    "format": HTTP_LOG_FORMAT,
                    "schema_version": HTTP_LOG_SCHEMA_VERSION,
                    "transport": "private-supervised-stdout",
                    "path": "/dev/stdout",
                },
            }
        return {
            "format_version": 1,
            "scope": "configuration-only",
            "world_sha256": self.world_sha256,
            "services": services,
            "files": files,
            "netem": None if self.netem is None else asdict(self.netem),
        }


def compile_simulation(plan: WorldPlan) -> SimulationExport:
    """Produce deterministic inputs for CoreDNS, NGINX, and Linux netem.

    Port 53 supports the ordinary guest resolver. Applying the output requires
    independent qualification of the simulator guest, tooling and dedicated link.
    """
    if (
        not isinstance(plan, WorldPlan)
        or not isinstance(plan.canonical_json, bytes)
        or not 0 < len(plan.canonical_json) <= MAX_CONFIG_BYTES
        or type(plan.timeout_seconds) is not int
    ):
        raise SimulationError("Simulation export requires a bounded, validated world plan")
    try:
        settings = plan.settings()
        checked = validate_world(settings)
    except (ValueError, RecursionError) as exc:
        raise SimulationError("Simulation export requires a validated world plan") from exc
    if checked != plan:
        raise SimulationError("Simulation export requires the canonical world settings")

    # The same schema validator establishes these types and combinations.
    network = cast(dict[str, object], settings["network"])
    dns = cast(dict[str, object], network["dns"])
    http = cast(dict[str, object], network["http"])
    delay = cast(int, network.get("latency_ms", 0))
    loss = cast(int, network.get("packet_loss_percent", 0))
    seed = cast(int | None, network.get("loss_seed"))
    return SimulationExport(
        world_sha256=checked.sha256,
        dns_response=cast(Literal["address", "nxdomain"] | None, dns.get("response")),
        http_status_code=cast(Literal[200, 503] | None, http.get("status_code")),
        netem=NetemPlan(delay, loss, seed) if delay or loss else None,
    )


_DNS_CONFIGS = {
    "address": f"""{FIXTURE_ZONE}:{DNS_PORT} {{
    bind {SIMULATOR_ADDRESS}
    file {_DNS_ZONE_NAME} {{
        reload 0
    }}
}}
""",
    "nxdomain": f"""{FIXTURE_ZONE}:{DNS_PORT} {{
    bind {SIMULATOR_ADDRESS}
    template IN ANY {{
        rcode NXDOMAIN
    }}
}}
""",
}
_ADDRESS_ZONE = f"""$ORIGIN {FIXTURE_ZONE}.
$TTL 30
@ IN SOA ns.{FIXTURE_ZONE}. hostmaster.{FIXTURE_ZONE}. (1 60 60 60 30)
@ IN NS ns.{FIXTURE_ZONE}.
@ IN A {SIMULATOR_ADDRESS}
ns IN A {SIMULATOR_ADDRESS}
"""


def _nginx_config(status_code: int) -> str:
    # Relative paths belong to the fresh, private NGINX deployment prefix.
    # Keep every built-in HTTP storage path out of packaged system directories.
    return f"""daemon off;
pid nginx.pid;
error_log stderr warn;
worker_processes 1;

events {{
    worker_connections 128;
}}

http {{
    access_log off;
    map $remote_addr $chameleon_analysis_peer {{
        default 0;
        {ANALYSIS_ADDRESS} 1;
    }}
    log_format {HTTP_LOG_FORMAT} escape=json
        '{{"schema_version":{HTTP_LOG_SCHEMA_VERSION},"msec":"$msec","host":"$http_host",'
        '"method":"$request_method","target":"$request_uri","server_addr":"$server_addr",'
        '"server_port":"$server_port","status":"$status"}}';
    server_tokens off;
    default_type text/plain;
    client_max_body_size 1k;
    client_body_temp_path client_body_temp;
    proxy_temp_path proxy_temp;
    fastcgi_temp_path fastcgi_temp;
    uwsgi_temp_path uwsgi_temp;
    scgi_temp_path scgi_temp;

    server {{
        listen {SIMULATOR_ADDRESS}:{HTTP_PORT} default_server;
        server_name "";
        return 421;
    }}

    server {{
        listen {SIMULATOR_ADDRESS}:{HTTP_PORT};
        server_name {FIXTURE_ZONE} {SIMULATOR_ADDRESS};
        access_log /dev/stdout {HTTP_LOG_FORMAT} if=$chameleon_analysis_peer;
        return {status_code} "{HTTP_BODY.rstrip()}\\n";
    }}
}}
"""


_HTTP_CONFIGS = {200: _nginx_config(200), 503: _nginx_config(503)}
