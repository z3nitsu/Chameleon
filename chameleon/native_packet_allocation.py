# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure the Linux allocation of a manifest-pinned native network packet."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from itertools import islice
import os
from pathlib import Path
import sys

from .dns_frontend_study_packet import _MAX_MARKER_BYTES, _VerifiedStudy, _verify_dns_study_contents
from .evidence_allocation import (
    EvidenceAllocationError, _AllocationTarget, _STAT_BLOCK_BYTES, _allocation_state, _identity, _observed_file,
)
from .evidence_manifest import EvidenceError, _SHA256, experiment_id
from .isolation_study_packet import (
    MAX_ISOLATION_STUDY_MARKER_BYTES, _VerifiedIsolationStudy, _verify_packet_contents as _verify_isolation_packet,
)
from .udp_peer_probe_batch_packet import _MAX_BATCH_MARKER_BYTES, _VerifiedUdpProbeBatchPacket, _verify_udp_batch_packet_contents
from .udp_peer_probe_packet import _COMPLETE, _MAX_COMPLETE_BYTES, _VerifiedUdpProbePacket, _verify_udp_packet_contents


_VerifiedPacket = _VerifiedUdpProbePacket | _VerifiedUdpProbeBatchPacket | _VerifiedStudy | _VerifiedIsolationStudy
_PACKET_READERS = {
    "udp-probe": (_MAX_COMPLETE_BYTES, _verify_udp_packet_contents),
    "udp-batch": (_MAX_BATCH_MARKER_BYTES, _verify_udp_batch_packet_contents),
    "dns-study": (_MAX_MARKER_BYTES, _verify_dns_study_contents),
    "isolation-study": (MAX_ISOLATION_STUDY_MARKER_BYTES, _verify_isolation_packet),
}


def _require_members(directory: int, flags: int, names: set[str]) -> None:
    scan = os.open(".", flags, dir_fd=directory)
    try:
        with os.scandir(scan) as entries:
            actual = {entry.name for entry in islice(entries, len(names) + 1)}
    finally:
        os.close(scan)
    if actual != names:
        raise EvidenceAllocationError("The native packet has unrecognized or missing files")


def _measure_packet(
    stack: ExitStack, path: Path, *, kind: str, manifest_sha256: str, parent: int, directory: int, flags: int,
    target: _AllocationTarget | None,
) -> tuple[_VerifiedPacket, dict[str, object]]:
    parent_identity = _identity(os.fstat(parent))
    initial = os.fstat(directory)
    if target is not None and (
        type(target) is not _AllocationTarget or path.parent != target.selected_root or path.parent != target.root
        or path.name != target.run_id or parent_identity != target.root_identity or _identity(initial) != target.directory_identity
    ):
        raise EvidenceAllocationError("The selected native packet or its parent changed before allocation measurement")
    state = _allocation_state(initial)
    if parent_identity[0] != initial.st_dev:
        raise EvidenceAllocationError("The native packet is on a different filesystem device than its parent")
    if _identity(path.parent.lstat()) != parent_identity or _allocation_state(path.lstat()) != state:
        raise EvidenceAllocationError("The native packet directory changed while opening")

    observed: dict[str, os.stat_result] = {}

    def read(name: str, maximum: int) -> bytes:
        with _observed_file(directory, name, maximum, initial.st_dev, observed) as stream:
            raw = stream.read(maximum + 1)
        if len(raw) != observed[name].st_size:
            raise EvidenceAllocationError("A native packet file differs from its observed size")
        return raw

    def require_names(names: set[str]) -> None:
        _require_members(directory, flags, names)

    marker_limit, verify = _PACKET_READERS[kind]
    manifest = read(_COMPLETE, marker_limit)
    if sha256(manifest).hexdigest() != manifest_sha256:
        raise EvidenceAllocationError("The native packet completion marker does not match its recorded digest")
    verified = verify(path.name, manifest, read=read, require_names=require_names)
    verification = verified.report

    def recheck(exc_type: type[BaseException] | None = None, *_: object) -> None:
        # A failed comparison has no publishable result. Preserve its original error.
        if exc_type is not None:
            return
        try:
            for name, previous in observed.items():
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if _allocation_state(info) != _allocation_state(previous):
                    raise EvidenceAllocationError("A native packet file changed before allocation verification finished")
            require_names(set(observed))
            if (
                _allocation_state(os.fstat(directory)) != state
                or _allocation_state(os.stat(path.name, dir_fd=parent, follow_symlinks=False)) != state
                or _identity(path.parent.lstat()) != parent_identity or path.resolve(strict=True) != path
            ):
                raise EvidenceAllocationError("The native packet directory changed during allocation measurement")
        except (OSError, RuntimeError) as exc:
            raise EvidenceAllocationError("Could not recheck the measured native packet inventory") from exc

    recheck()
    stack.push(recheck)

    files = [
        {"artifact": name, "logical_bytes": info.st_size, "allocated_bytes": info.st_blocks * _STAT_BLOCK_BYTES}
        for name, info in sorted(observed.items())
    ]
    directory_allocated = initial.st_blocks * _STAT_BLOCK_BYTES
    report: dict[str, object] = {
        "schema_version": 1, "scope": "native-network-packet-filesystem-allocation",
        "packet_scope": verification["scope"], "run_id": path.name, "manifest_sha256": manifest_sha256,
        "checked_at_utc": datetime.now(UTC).isoformat(), "stat_block_bytes": _STAT_BLOCK_BYTES,
        "files": files, "directory_allocated_bytes": directory_allocated,
        "total_logical_bytes": sum(info.st_size for info in observed.values()),
        "total_allocated_bytes": directory_allocated + _STAT_BLOCK_BYTES * sum(info.st_blocks for info in observed.values()),
    }
    if "workload_resources" in verification:
        report["recorded_workload"] = verification["workload_resources"]
    return verified, report


def _close_directory(descriptor: int) -> None:
    try:
        os.close(descriptor)
    except OSError as exc:
        raise EvidenceAllocationError("Could not safely close the native packet directory") from exc


def _hold_native_packet(
    stack: ExitStack, packet: Path, *, kind: str, manifest_sha256: str, target: _AllocationTarget | None,
) -> tuple[_VerifiedPacket, dict[str, object]]:
    if sys.platform != "linux":
        raise EvidenceAllocationError("Native packet allocation measurement requires Linux")
    if type(kind) is not str or kind not in _PACKET_READERS:
        raise EvidenceAllocationError("Select the native packet kind to measure")
    if type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None:
        raise EvidenceAllocationError("Supply a lowercase SHA-256 pin for the packet completion marker")
    if not isinstance(packet, Path):
        raise EvidenceAllocationError("Supply the native packet directory")
    try:
        path = packet.absolute()
        experiment_id(path.name)
        if path.resolve(strict=True) != path:
            raise EvidenceAllocationError("The native packet must be a direct, unlinked directory")
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        parent = os.open(path.parent, flags)
        stack.callback(_close_directory, parent)
        directory = os.open(path.name, flags, dir_fd=parent)
        stack.callback(_close_directory, directory)
        return _measure_packet(
            stack, path, kind=kind, manifest_sha256=manifest_sha256, parent=parent, directory=directory, flags=flags,
            target=target,
        )
    except EvidenceAllocationError:
        raise
    except EvidenceError as exc:
        raise EvidenceAllocationError(str(exc)) from exc
    except (OSError, ValueError, RuntimeError) as exc:
        raise EvidenceAllocationError("Could not safely measure the native packet directory") from exc


@contextmanager
def observe_native_packet_allocation(
    packet: Path, *, kind: str, manifest_sha256: str, target: _AllocationTarget | None = None,
) -> Iterator[tuple[_VerifiedPacket, dict[str, object]]]:
    """Yield the verified packet and allocation, provisional until the final directory checks pass."""
    with ExitStack() as stack:
        # Keep directory descriptors and metadata across a series, without
        # retaining each packet's raw payloads in the suspended generator.
        yield _hold_native_packet(stack, packet, kind=kind, manifest_sha256=manifest_sha256, target=target)


def measure_native_packet_allocation(packet: Path, *, kind: str, manifest_sha256: str) -> dict[str, object]:
    """Replay one packet from held descriptors and measure the same files' allocation."""
    with observe_native_packet_allocation(packet, kind=kind, manifest_sha256=manifest_sha256) as (_, report):
        return report
