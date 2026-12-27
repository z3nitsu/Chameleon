# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind verified installation inputs to a path-independent, offline Windows machine profile."""

from dataclasses import asdict, dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import sys
from uuid import UUID

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .operator_files import read_operator_file
from .windows_inputs import INPUT_LIMITS, inspect_inputs, verify_windows_inputs


MAX_DISK_BYTES = 256 * 1024**3


def require_operator() -> None:
    if sys.platform != "linux" or not os.geteuid() or os.getresuid() != (os.geteuid(),) * 3:
        raise ConfigurationError("Windows deployment checks require an unprivileged Linux account")


@dataclass(frozen=True)
class _Machine:
    vm_uuid: str
    machine: str
    vcpus: int
    memory_mib: int
    disk_bytes: int

    def __post_init__(self) -> None:
        try:
            if not isinstance(self.vm_uuid, str) or len(self.vm_uuid) != 36:
                raise ValueError
            identifier = UUID(self.vm_uuid)
            if not identifier.int or str(identifier) != self.vm_uuid:
                raise ValueError
        except ValueError:
            raise ConfigurationError("Supply a canonical, nonzero VM UUID") from None
        if not isinstance(self.machine, str) or not re.fullmatch(r"pc-q35-[1-9][0-9]?\.(?:0|[1-9][0-9]?)", self.machine):
            raise ConfigurationError("Use an explicit pc-q35 major.minor machine version")
        if type(self.vcpus) is not int or not 1 <= self.vcpus <= 64:
            raise ConfigurationError("Specify 1 to 64 virtual CPUs")
        if type(self.memory_mib) is not int or not 256 <= self.memory_mib <= 262144:
            raise ConfigurationError("Specify 256 to 262144 MiB of memory")
        if type(self.disk_bytes) is not int or not 0 < self.disk_bytes <= MAX_DISK_BYTES or self.disk_bytes % 512:
            raise ConfigurationError("Use a positive, sector-aligned raw disk size up to 256 GiB")

    def receipt(self, inputs: object) -> dict:
        if not isinstance(inputs, dict) or inputs.keys() != INPUT_LIMITS.keys():
            raise ConfigurationError("Invalid Windows deployment inputs")
        seen = set()
        for role, entry in inputs.items():
            if (
                not isinstance(entry, dict) or entry.keys() != {"bytes", "sha256"}
                or type(entry["bytes"]) is not int or not 0 < entry["bytes"] <= INPUT_LIMITS[role]
                or not isinstance(entry["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])
                or entry["sha256"] in seen
            ):
                raise ConfigurationError("Invalid or repeated Windows deployment input")
            seen.add(entry["sha256"])
        deployment = {
            "schema_version": 1, "kind": "windows-qemu-deployment", **asdict(self), "inputs": inputs,
            "architecture": "x86_64", "accelerator": "kvm", "cpu": "host",
            "firmware": "uefi-pflash", "disk": {"format": "raw", "bus": "sata"},
            "tpm": {"backend": "swtpm", "version": "2.0", "device": "tpm-crb"},
            "network_interfaces": [], "shared_devices": [], "installation_media_attached": False,
        }
        return {
            "ok": True, "guest_started": False, "execution_allowed": False, "deployment": deployment,
            "deployment_sha256": sha256(canonical_json(deployment)).hexdigest(),
        }


def plan_deployment(
    *, vm_uuid: str, machine: str, vcpus: int, memory_mib: int, disk_bytes: int,
    media: tuple[str, str], uefi_code: tuple[str, str], uefi_vars: tuple[str, str],
) -> dict:
    """Record intended post-install topology, without trusting host paths as machine identity."""
    require_operator()
    profile = _Machine(vm_uuid, machine, vcpus, memory_mib, disk_bytes)
    result = verify_windows_inputs(media=media, uefi_code=uefi_code, uefi_vars=uefi_vars)
    return profile.receipt(result["inputs"])


def read_deployment(path: Path, expected_sha256: str) -> dict:
    """Rebuild all policy fields before using even a correctly rehashed receipt."""
    require_operator()
    if not isinstance(expected_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ConfigurationError("Supply a lowercase deployment SHA-256")
    raw = read_operator_file(path, limit=MAX_CONFIG_BYTES, label="Windows deployment", private=True)
    try:
        saved = decode_json_object(raw)
        data = saved["deployment"]
        profile = _Machine(data["vm_uuid"], data["machine"], data["vcpus"], data["memory_mib"], data["disk_bytes"])
        result = profile.receipt(data["inputs"])
        if canonical_json(result) != canonical_json(saved) or result["deployment_sha256"] != expected_sha256:
            raise ValueError
    except (KeyError, TypeError, ValueError, RecursionError):
        raise ConfigurationError("Windows deployment is invalid or differs from its independent digest") from None
    return result


def verify_deployment(
    path: Path, expected_sha256: str, *, media: str, uefi_code: str, uefi_vars: str,
) -> dict:
    """Reopen all three files supplied by the operator and compare sizes as well as digests."""
    receipt, _ = inspect_deployment(
        path, expected_sha256, media=media, uefi_code=uefi_code, uefi_vars=uefi_vars, retain_template=False,
    )
    return receipt


def inspect_deployment(
    path: Path, expected_sha256: str, *, media: str, uefi_code: str, uefi_vars: str, retain_template: bool,
) -> tuple[dict, bytes]:
    receipt = read_deployment(path, expected_sha256)
    inputs = receipt["deployment"]["inputs"]
    checked, template = inspect_inputs(
        retain_template=retain_template,
        media=(media, inputs["media"]["sha256"]), uefi_code=(uefi_code, inputs["uefi_code"]["sha256"]),
        uefi_vars=(uefi_vars, inputs["uefi_vars"]["sha256"]),
    )
    if checked["inputs"] != inputs:
        raise ConfigurationError("Windows deployment input lengths differ")
    return receipt, template
