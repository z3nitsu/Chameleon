# SPDX-License-Identifier: GPL-3.0-or-later
"""Identify a reviewed image produced by the scoped route probe builder."""

from dataclasses import dataclass
import re

from .boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from .network_attribution import _LOGICAL_ID
from .probe_profile import SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE, UDP_PEER_PROBE_KERNEL_COMMAND_LINE


_DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class ScopedRouteProbeReceipt:
    """Expected boot inputs and hashes for one reviewed route probe image."""

    kernel_command_line: str
    machine_id: str
    environment_sha256: str
    routes_sha256: str
    busybox_sha256: str
    runtime_manifest_sha256: str
    init_sha256: str
    archive_sha256: str
    archive_bytes: int
    udp_probe_sha256: str | None = None

    def __post_init__(self) -> None:
        digests = (self.environment_sha256, self.routes_sha256, self.busybox_sha256,
                   self.runtime_manifest_sha256, self.init_sha256, self.archive_sha256)
        expected = SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE
        if self.udp_probe_sha256 is not None:
            digests += (self.udp_probe_sha256,)
            expected = UDP_PEER_PROBE_KERNEL_COMMAND_LINE
        if (
            type(self.kernel_command_line) is not str or self.kernel_command_line != expected
            or type(self.machine_id) is not str or _LOGICAL_ID.fullmatch(self.machine_id) is None
            or any(type(digest) is not str or _DIGEST.fullmatch(digest) is None for digest in digests)
            or type(self.archive_bytes) is not int or not 0 < self.archive_bytes < MAX_BOOT_ARTIFACT_BYTES
        ):
            raise ValueError("The scoped route build receipt is outside its reviewed profile")
