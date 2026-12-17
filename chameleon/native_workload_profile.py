# SPDX-License-Identifier: GPL-3.0-or-later
"""Native guest launch identities and path-free workload inputs."""

from __future__ import annotations

from collections.abc import Iterable
from hashlib import sha256
from typing import TYPE_CHECKING, cast

from .console_capture import MAX_CONSOLE_BYTES
from .evidence_manifest import EvidenceError, _SHA256, _fields, _matching, _unsigned
from .network_environment import MAX_MACHINES
from .probe_profile import ISOLATION_PROBE_KERNEL_COMMAND_LINE, UDP_PEER_PROBE_KERNEL_COMMAND_LINE
from .qemu_batch_journal import BatchGeneration, BatchMember, distinct_native_arguments, native_starts_in_order
from .qemu_native_firmware import NATIVE_QEMU_FIRMWARE_FILES
from .qemu_stream_launch import NativeQemuBinding, QemuStreamLaunchError, _native_qemu_machine
from .virtualization import _MAX_MEMORY_KIB, _MAX_VCPUS

if TYPE_CHECKING:
    from .qemu_native_launcher import NativeQemuGuest, NativeQemuLaunchPolicy


_PROFILE_FIELDS = {
    "qemu_version", "executable_sha256", "firmware", "serial_limit_bytes", "max_vcpus", "max_memory_mib", "guests",
}
_GUEST_FIELDS = {"vcpus", "memory_mib", "pci_slot", "kernel_sha256", "initrd_sha256", "kernel_cmdline_sha256"}
_MAX_MEMORY_MIB = _MAX_MEMORY_KIB // 1024
_UDP_CMDLINE = sha256(UDP_PEER_PROBE_KERNEL_COMMAND_LINE.encode("ascii")).hexdigest()
_ISOLATION_CMDLINE = sha256(ISOLATION_PROBE_KERNEL_COMMAND_LINE.encode("ascii")).hexdigest()


def require_distinct_guest_arguments(generations: Iterable[BatchGeneration]) -> None:
    """Check the whole native exit roster, including guests on separate segments."""
    if not distinct_native_arguments(generations):
        raise EvidenceError("Distinct guest launches must have distinct argument digests")


def require_native_launches(launches: Iterable[tuple[BatchMember, BatchGeneration]]) -> None:
    """Check native starts across the roster, independent of resume and exit order."""
    roster = tuple(launches)
    require_distinct_guest_arguments(generation for _, generation in roster)
    if not native_starts_in_order(roster):
        raise EvidenceError("Guest start ticks conflict with the batch journal's launch order")


def native_workload_profile(
    policy: NativeQemuLaunchPolicy, guests: tuple[NativeQemuGuest, ...],
) -> dict[str, object]:
    """Project reviewed launch inputs without per-run state, descriptors or private file locations."""
    from .qemu_native_launcher import NativeQemuGuest, NativeQemuLaunchPolicy

    if type(policy) is not NativeQemuLaunchPolicy or policy.firmware is None:
        raise EvidenceError("A native workload requires an enrolled launch policy and firmware")
    if (
        type(guests) is not tuple or not 1 <= len(guests) <= MAX_MACHINES
        or any(type(guest) is not NativeQemuGuest for guest in guests)
    ):
        raise EvidenceError("A native workload requires a bounded roster of enrolled guests")
    domains = {
        guest.binding.domain_uuid: {
            "vcpus": guest.vcpus, "memory_mib": guest.memory_mib, "pci_slot": guest.pci_slot,
            "kernel_sha256": guest.boot_artifacts.kernel.sha256,
            "initrd_sha256": guest.boot_artifacts.initrd.sha256,
            "kernel_cmdline_sha256": sha256(guest.kernel_cmdline.encode("ascii")).hexdigest(),
        }
        for guest in guests
    }
    return validate_workload_profile({
        "qemu_version": list(policy.qemu_version), "executable_sha256": policy.executable_sha256,
        "firmware": dict(policy.firmware.files), "serial_limit_bytes": policy.serial_limit_bytes,
        "max_vcpus": policy.max_vcpus, "max_memory_mib": policy.max_memory_mib,
        "guests": dict(sorted(domains.items())),
    }, guest_count=len(guests))


def validate_workload_profile(value: object, *, guest_count: int) -> dict[str, object]:
    """Check the closed launch profile against the native provider bounds and observed guest count."""
    profile = _fields(value, "native workload profile", _PROFILE_FIELDS)
    guests = profile["guests"]
    if (
        type(guest_count) is not int or not 1 <= guest_count <= MAX_MACHINES
        or type(guests) is not dict or len(guests) != guest_count
    ):
        raise EvidenceError("The workload profile must cover the exact number of distinct guest domains")
    version = profile["qemu_version"]
    if type(version) is not list or len(version) != 3:
        raise EvidenceError("The workload profile requires an exact QEMU version array")
    try:
        _native_qemu_machine(tuple(version))
        for domain in guests:
            NativeQemuBinding(domain)
    except QemuStreamLaunchError as exc:
        raise EvidenceError("Invalid workload QEMU version or guest domain UUID") from exc
    _matching(profile["executable_sha256"], "workload QEMU digest", _SHA256)
    firmware = _fields(profile["firmware"], "workload firmware", set(NATIVE_QEMU_FIRMWARE_FILES))
    for digest in firmware.values():
        _matching(digest, "workload firmware digest", _SHA256)
    if not _unsigned(profile["serial_limit_bytes"], "workload serial limit", MAX_CONSOLE_BYTES):
        raise EvidenceError("The workload requires a positive serial limit")
    max_vcpus = _unsigned(profile["max_vcpus"], "workload vCPU limit", MAX_MACHINES * _MAX_VCPUS)
    max_memory = _unsigned(profile["max_memory_mib"], "workload memory limit", MAX_MACHINES * _MAX_MEMORY_MIB)
    vcpus = memory = 0
    images: set[str] = set()
    commands: set[str] = set()
    for raw in guests.values():
        guest = _fields(raw, "workload guest", _GUEST_FIELDS)
        cpus = _unsigned(guest["vcpus"], "workload guest vCPUs", _MAX_VCPUS)
        mib = _unsigned(guest["memory_mib"], "workload guest memory", _MAX_MEMORY_MIB)
        if not cpus or mib < 128 or not _unsigned(guest["pci_slot"], "workload guest PCI slot", 30):
            raise EvidenceError("Invalid workload guest CPU, memory or PCI assignment")
        vcpus += cpus
        memory += mib
        _matching(guest["kernel_sha256"], "workload kernel digest", _SHA256)
        images.add(_matching(guest["initrd_sha256"], "workload initrd digest", _SHA256))
        commands.add(_matching(guest["kernel_cmdline_sha256"], "workload kernel command digest", _SHA256))
    if vcpus > max_vcpus or memory > max_memory:
        raise EvidenceError("The workload guest assignments exceed the enrolled CPU or memory limit")
    if len(images) != guest_count or commands not in ({_UDP_CMDLINE}, {_ISOLATION_CMDLINE}):
        raise EvidenceError("A native workload requires distinct images with one reviewed kernel command line")
    return profile


def verify_workload_profile_roster(profile: object, domain_initrds: dict[str, str | None]) -> dict[str, object]:
    """Return the profile after matching verified exits and any retained isolation image receipts."""
    if type(domain_initrds) is not dict:
        raise EvidenceError("Missing workload guest roster")
    validated = validate_workload_profile(profile, guest_count=len(domain_initrds))
    guests = cast(dict[str, dict[str, object]], validated["guests"])
    if guests.keys() != domain_initrds.keys():
        raise EvidenceError("The workload guest domains differ from the recorded exits")
    for domain, digest in domain_initrds.items():
        guest = guests[domain]
        command = _UDP_CMDLINE if digest is None else _ISOLATION_CMDLINE
        if guest["kernel_cmdline_sha256"] != command or (digest is not None and guest["initrd_sha256"] != digest):
            raise EvidenceError("The workload guest boot inputs differ from the recorded probe")
    return validated
