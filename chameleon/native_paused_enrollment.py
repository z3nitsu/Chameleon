# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind native readiness and qualification to an effective operator enrollment."""

from dataclasses import asdict
from hashlib import sha256
from typing import Literal

from .config import ConfigurationError
from .controller import RecoveryRequired
from .evidence_manifest import canonical_json
from .link_topology import NetworkNamespaceIdentity
from .network_attribution import NetworkEnvironmentBindings
from .paused_report import _SHA256
from .qemu_native_launcher import NativeQemuGuest, NativeQemuLaunchPolicy
from .qemu_native_state import NativeQemuStateEnrollment
from .qemu_udp_probe_consoles import NativeUdpProbeConsole
from .scoped_route_probe_receipt import ScopedDnsFrontendProbeReceipt, ScopedIsolationProbeReceipt, ScopedRouteProbeReceipt
from .udp_peer_probe_trace import udp_probe_port_document
from .virtualization import _QEMU_EMULATOR


type _EnrolledRole = tuple[
    str, NativeQemuGuest, ScopedDnsFrontendProbeReceipt | ScopedIsolationProbeReceipt | ScopedRouteProbeReceipt, NativeUdpProbeConsole,
]


def _role_document(enrollment: _EnrolledRole) -> dict[str, object]:
    role, guest, image, console = enrollment
    return {
        "role": role,
        "binding": asdict(guest.binding),
        "port": udp_probe_port_document(guest.port),
        "boot_artifacts": asdict(guest.boot_artifacts),
        "kernel_command_line": guest.kernel_cmdline,
        "vcpus": guest.vcpus,
        "memory_mib": guest.memory_mib,
        "pci_slot": guest.pci_slot,
        "image": image.to_dict(),
        "console": asdict(console) | {"path": console.path.as_posix()},
    }


def native_paused_enrollment_sha256(
    profile: Literal["dns-frontend-study", "udp-peer-batch", "udp-isolation-study", "udp-peer-probe"],
    state: NativeQemuStateEnrollment, *,
    policy: NativeQemuLaunchPolicy, namespace: NetworkNamespaceIdentity,
    groups: tuple[tuple[NetworkEnvironmentBindings, tuple[_EnrolledRole, ...]], ...],
) -> str:
    """Hash typed enrollment inputs after the caller has validated its study layout."""
    launch_policy = asdict(policy) | {"firmware": policy.firmware.to_dict() if policy.firmware is not None else None}
    if policy.executable_path == _QEMU_EMULATOR:
        del launch_policy["executable_path"]
    document = {
        "version": 1,
        "scope": "native-qemu-paused-enrollment",
        "profile": profile,
        "state": asdict(state) | {
            "root": state.root.as_posix(),
            "members": [asdict(member) for member in sorted(state.members)],
        },
        "policy": launch_policy,
        "namespace": asdict(namespace),
        "environments": [
            {
                "instance_id": environment.instance_id,
                "environment_sha256": environment.plan.sha256,
                "roles": [
                    _role_document(role) for role in sorted(roles, key=lambda row: row[1].port.attachment.machine_id)
                ],
            }
            for environment, roles in sorted(groups, key=lambda group: group[0].instance_id)
        ],
    }
    return sha256(canonical_json(document)).hexdigest()


def require_native_enrollment_sha256(expected_sha256: str, actual_sha256: str) -> None:
    """Check an operator's recorded digest against the current typed enrollment."""
    if type(expected_sha256) is not str or _SHA256.fullmatch(expected_sha256) is None:
        raise ConfigurationError("The native enrollment pin must be a lowercase SHA-256 digest")
    if expected_sha256 != actual_sha256:
        raise ConfigurationError("The native enrollment differs from the supplied SHA-256 pin")


def verify_native_paused_enrollment(
    report: dict[str, object], expected_sha256: str | None,
) -> Literal["exact-enrollment", "legacy-plan-only"]:
    """Verify the selected configuration for a journal-validated paused report."""
    version = report.get("version")
    if type(version) is int and version == 1 and "enrollment_sha256" not in report:
        return "legacy-plan-only"
    if (
        type(version) is int and version == 2 and type(expected_sha256) is str
        and _SHA256.fullmatch(expected_sha256) is not None and report.get("enrollment_sha256") == expected_sha256
    ):
        return "exact-enrollment"
    raise RecoveryRequired("The paused report differs from the exact enrolled native configuration")
