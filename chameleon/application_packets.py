# SPDX-License-Identifier: GPL-3.0-or-later
"""Guest loopback queue enrollment, independent of the application reply scheduler."""

from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
import re

from .application_services import SHARED_COLLECTOR, ServicePolicy
from .config import ConfigurationError
from .netem_module import MAX_NETEM_MODULE_BYTES, validate_netem_module
from .operator_files import read_operator_file

PACKET_COLLECTOR = "application-console-v5"
SERVICE_COLLECTORS = (SHARED_COLLECTOR, PACKET_COLLECTOR)


@dataclass(frozen=True, slots=True)
class PacketScheduler:
    module_sha256: str | None

    def __post_init__(self):
        if self.module_sha256 is not None and (
            type(self.module_sha256) is not str or not re.fullmatch("[0-9a-f]{64}", self.module_sha256)
        ):
            raise ConfigurationError("Invalid guest netem module pin")

    def verify(self, module: bytes) -> None:
        if self.module_sha256 is None:
            if module:
                raise ConfigurationError("Unexpected guest module for built-in netem")
        elif sha256(module).hexdigest() != self.module_sha256 or not validate_netem_module(module):
            raise ConfigurationError("Guest netem module differs from enrollment")

    def settings(self) -> dict:
        return {"module_sha256": self.module_sha256, "device": "lo", "limit_packets": 128}

    def arguments(self, policy: ServicePolicy) -> str:
        source = "module" if self.module_sha256 else "builtin"
        return f"packets {policy.delay_ms} {policy.loss_percent} {policy.seed} {source}"


def read_scheduler(spec: dict) -> tuple[PacketScheduler, bytes]:
    if type(spec) is not dict or spec.keys() != {"module", "module_sha256"}:
        raise ConfigurationError("Expected a guest packet scheduler enrollment")
    path = spec["module"]
    scheduler = PacketScheduler(spec["module_sha256"])
    if path is None and scheduler.module_sha256 is None:
        return scheduler, b""
    if type(path) is not str or not path.startswith("/") or scheduler.module_sha256 is None:
        raise ConfigurationError("Require a pinned guest module or built-in scheduler")
    module = read_operator_file(Path(path), limit=MAX_NETEM_MODULE_BYTES, label="guest netem module", private=True)
    scheduler.verify(module)
    return scheduler, module


def port_policy(policy: ServicePolicy, packets: bool) -> ServicePolicy:
    if packets and (policy.http_outage or policy.broken is None):
        raise ConfigurationError("Packet shaping requires a version two network policy")
    # The kernel already shapes both directions. Do not impair a second time at the simulator.
    return replace(policy, delay_ms=0, loss_percent=0, seed=1) if packets else policy


def journal_policy(plan: dict) -> ServicePolicy:
    return port_policy(ServicePolicy(**plan["service"]), plan["collector"] == PACKET_COLLECTOR)
