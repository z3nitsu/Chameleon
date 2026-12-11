# SPDX-License-Identifier: GPL-3.0-or-later
"""Identify a reviewed image produced by the scoped route probe builder."""

from dataclasses import asdict, dataclass
import re

from .boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from .network_attribution import _LOGICAL_ID
from .probe_profile import (
    ISOLATION_PROBE_KERNEL_COMMAND_LINE, SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE, SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE,
    UDP_PEER_PROBE_KERNEL_COMMAND_LINE,
)


_DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class _ScopedProbeReceipt:
    """Shared expected boot inputs and hashes for reviewed scoped images."""

    kernel_command_line: str
    machine_id: str
    environment_sha256: str
    routes_sha256: str
    busybox_sha256: str
    runtime_manifest_sha256: str
    init_sha256: str
    archive_sha256: str
    archive_bytes: int

    def _require_profile(self, expected: str, *probe_digests: str) -> None:
        digests = (self.environment_sha256, self.routes_sha256, self.busybox_sha256,
                   self.runtime_manifest_sha256, self.init_sha256, self.archive_sha256, *probe_digests)
        if (
            type(self.kernel_command_line) is not str or self.kernel_command_line != expected
            or type(self.machine_id) is not str or _LOGICAL_ID.fullmatch(self.machine_id) is None
            or any(type(digest) is not str or _DIGEST.fullmatch(digest) is None for digest in digests)
            or type(self.archive_bytes) is not int or not 0 < self.archive_bytes < MAX_BOOT_ARTIFACT_BYTES
        ):
            raise ValueError("The scoped route build receipt is outside its reviewed profile")

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class ScopedRouteProbeReceipt(_ScopedProbeReceipt):
    """Reviewed route-only or UDP peer image."""

    udp_probe_sha256: str | None = None

    def __post_init__(self) -> None:
        if self.udp_probe_sha256 is None:
            self._require_profile(SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE)
        else:
            self._require_profile(UDP_PEER_PROBE_KERNEL_COMMAND_LINE, self.udp_probe_sha256)

    def to_dict(self) -> dict[str, object]:
        data = asdict(self)
        if self.udp_probe_sha256 is None:
            del data["udp_probe_sha256"]
        return data


@dataclass(frozen=True, slots=True)
class ScopedDnsFrontendProbeReceipt(_ScopedProbeReceipt):
    """Reviewed DNS frontend image and its exact guest sidecar digest."""

    dns_probe_sha256: str

    def __post_init__(self) -> None:
        self._require_profile(SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE, self.dns_probe_sha256)


@dataclass(frozen=True, slots=True)
class ScopedIsolationProbeReceipt(_ScopedProbeReceipt):
    """Reviewed image for a fixed role in the UDP isolation fixture."""

    isolation_probe_sha256: str

    def __post_init__(self) -> None:
        self._require_profile(ISOLATION_PROBE_KERNEL_COMMAND_LINE, self.isolation_probe_sha256)
        if self.machine_id not in ("sender", "receiver", "witness"):
            raise ValueError("The isolation image receipt requires a reviewed fixture role")
