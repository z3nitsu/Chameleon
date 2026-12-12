# SPDX-License-Identifier: GPL-3.0-or-later
"""Read direct-file serial attachments for enrolled QEMU profiles."""

from __future__ import annotations

import ctypes
import os
import re
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from pathlib import Path

from .boot_artifacts import BootArtifactsPolicy, _check_chain, _entry_stat, _linux_flags
from .connected_qemu_runtime import (
    ConnectedQemuRuntimeFacts, _require_caller_pid_namespace, inspect_network_smoke_paired_qemu_runtime,
    inspect_paired_simulator_qemu_runtime,
)
from .console_capture import (
    ConsoleCaptureError, LogIdentity, _check_rollovers, _console_directory, _enrolled_console_path,
    _enrolled_console_state, _select_console_owner,
)
from .controller import Budget
from .host_link_identity import _open_directory, _read_entry, _require_procfs, read_host_boot_id
from .link_topology import LinkTopologyPolicy
from .network_smoke_definition import network_smoke_console_path
from .qemu_executable import QemuExecutableFacts, _recheck_qemu_executable, inspect_qemu_executable
from .qemu_runtime import (
    QemuProcessPolicy, QemuRuntimeFacts, _MAX_ARGV, _MAX_NUMBER, _MAX_STAT, _start_ticks,
    inspect_network_smoke_zero_nic_runtime,
)
from .simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from .simulator_link import LinkEndpointProjection
from .simulator_probe_definition import simulator_probe_console_path
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES
from .tap_descriptor import _KCMP_FILE, _SYS_KCMP, _native_abi
from .virtualization import LabBinding, PreflightError, _DIGEST, _UUID


_MAX_FDS = 128
_MAX_FDINFO = 512
_FD_NAME = re.compile(r"0|[1-9][0-9]{0,9}")
_FDINFO = re.compile(
    rb"pos:\t(0|[1-9][0-9]{0,19})\nflags:\t(0[0-7]{1,11})\nmnt_id:\t([1-9][0-9]{0,19})\n"
    rb"ino:\t([1-9][0-9]{0,19})\n",
)
# O_CLOEXEC | O_LARGEFILE | O_NONBLOCK | O_APPEND | O_WRONLY on native x86-64.
_WRITER_FLAGS = 0o2106001


class DirectConsoleAttachmentError(PreflightError):
    """The QEMU process cannot be associated with its enrolled direct console."""


@dataclass(frozen=True, slots=True)
class _DirectConsoleAttachment[RuntimeT]:
    """Two observed append slots sharing the enrolled file's open description."""

    run_id: str
    host_boot_id: str
    binding_sha256: str
    runtime: RuntimeT
    executable: QemuExecutableFacts
    directory: LogIdentity
    output: LogIdentity
    writer_slots: tuple[int, int]
    mount_id: int


@dataclass(frozen=True, slots=True)
class DirectConsoleAttachment(_DirectConsoleAttachment[ConnectedQemuRuntimeFacts]):
    """Direct serial attachment for the enrolled paired simulator."""


@dataclass(frozen=True, slots=True)
class NetworkSmokeDirectConsoleAttachment(_DirectConsoleAttachment[QemuRuntimeFacts]):
    """Direct serial attachment for the enrolled zero-NIC network fixture."""


@dataclass(frozen=True, slots=True)
class PairedNetworkSmokeDirectConsoleAttachment(_DirectConsoleAttachment[ConnectedQemuRuntimeFacts]):
    """Direct serial attachment for the enrolled active analysis projection."""

    active_id: int
    active_xml_sha256: str
    link_policy_sha256: str


def _require_console_ownership(info: os.stat_result, output: LogIdentity, owner_uid: int, group_gid: int) -> None:
    _enrolled_console_state(info, output, owner_uid)
    if info.st_gid != group_gid:
        raise DirectConsoleAttachmentError("The direct console group changed during inspection")


def _writer_slots(
    proc_fd: int, proc_fdinfo: int, console_identity: LogIdentity, owner_uid: int, budget: Budget, *,
    group_gid: int, max_bytes: int,
) -> tuple[tuple[int, int], int]:
    writers = {}
    seen = set()
    with ExitStack() as stack:
        directory = _open_directory(stack, ".", parent=proc_fd)
        with os.scandir(directory) as entries:
            for count, entry in enumerate(entries, 1):
                budget.check()
                if count > _MAX_FDS or not _FD_NAME.fullmatch(entry.name):
                    raise DirectConsoleAttachmentError("The QEMU descriptor inventory exceeds the reviewed profile")
                slot = int(entry.name)
                if slot in seen or slot > _MAX_NUMBER:
                    raise DirectConsoleAttachmentError("The QEMU descriptor inventory has an invalid or repeated slot")
                seen.add(slot)
                metadata = os.stat(entry.name, dir_fd=proc_fd)
                if (metadata.st_dev, metadata.st_ino) != (console_identity.device, console_identity.inode):
                    continue
                if slot < 3:
                    raise DirectConsoleAttachmentError("QEMU standard I/O aliases the enrolled serial sink")
                _require_console_ownership(metadata, console_identity, owner_uid, group_gid)
                if metadata.st_size > max_bytes:
                    raise DirectConsoleAttachmentError("The direct console exceeds its startup byte limit")
                raw = _read_entry(proc_fdinfo, entry.name, _MAX_FDINFO)
                record = _FDINFO.fullmatch(raw)
                if (
                    record is None or int(record[2], 8) != _WRITER_FLAGS or int(record[4]) != console_identity.inode
                    or int(record[1]) > max_bytes
                ):
                    raise DirectConsoleAttachmentError("A direct console descriptor is outside the write-only append profile")
                _require_console_ownership(os.stat(entry.name, dir_fd=proc_fd), console_identity, owner_uid, group_gid)
                writers[slot] = int(record[3])
    if len(writers) != 2 or len(set(writers.values())) != 1:
        raise DirectConsoleAttachmentError("The direct console requires two append aliases on the same mount")
    first, second = sorted(writers)
    return (first, second), writers[first]


def _check_same_writer(pid: int, slots: tuple[int, int]) -> None:
    syscall = ctypes.CDLL(None, use_errno=True).syscall
    syscall.argtypes = (ctypes.c_long,)
    syscall.restype = ctypes.c_long
    first, second = slots
    if syscall(
        _SYS_KCMP, ctypes.c_int(pid), ctypes.c_int(pid), ctypes.c_int(_KCMP_FILE),
        ctypes.c_ulong(first), ctypes.c_ulong(second),
    ) != 0:
        raise DirectConsoleAttachmentError("Linux did not establish a shared QEMU console open file description")


def _require_generation(process: int, *, pid: int, start_ticks: int, argv_sha256: str) -> None:
    if (
        _start_ticks(_read_entry(process, "stat", _MAX_STAT), pid) != start_ticks
        or sha256(_read_entry(process, "cmdline", _MAX_ARGV)).hexdigest() != argv_sha256
    ):
        raise DirectConsoleAttachmentError("The enrolled QEMU generation changed during console observation")


def _require_scope(budget: Budget, operator_authorized: bool) -> None:
    if operator_authorized is not True or not _native_abi():
        raise DirectConsoleAttachmentError("Direct console attribution requires authorized native x86-64 Linux")
    if type(budget) is not Budget or not isfinite(budget.deadline):
        raise DirectConsoleAttachmentError("Direct console attribution requires a finite stage deadline")
    budget.check()


def inspect_paired_direct_console(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, domain_name: str, boot_policy: BootArtifactsPolicy,
    qemu_policy: QemuProcessPolicy, topology: LinkTopologyPolicy, qemu_sha256: str, output: LogIdentity,
    directory: LogIdentity,
    budget: Budget, operator_authorized: bool, after_resume: bool = False,
) -> DirectConsoleAttachment:
    """Attribute direct serial output under the separately enrolled provider lease.

    The caller independently verifies provider state, a fixed direct-file
    logging configuration, and storage bounds for serial output and provider
    diagnostics. Exclude other writers, monitor changes, QEMU re-exec and FD
    rebinding throughout the sample. This read-only check supplies no
    execution authority. Only the running simulator may advance its TAP
    read position between observations of the same descriptor.
    """
    _require_scope(budget, operator_authorized)
    if type(after_resume) is not bool:
        raise DirectConsoleAttachmentError("Simulator resume state requires a Boolean")
    if type(topology) is not LinkTopologyPolicy or type(binding) is not LabBinding or type(endpoint) is not LinkEndpointProjection:
        raise DirectConsoleAttachmentError("Direct console attribution requires an enrolled simulator")
    simulator = topology.link.simulator
    if (
        binding.domain_uuid != simulator.domain_uuid or endpoint.domain_uuid != simulator.domain_uuid
        or endpoint.tap_name != simulator.tap_name or endpoint.mac_address != simulator.mac_address
        or endpoint.pci_address != (0, simulator.pci_bus, 0, 0)
    ):
        raise DirectConsoleAttachmentError("The direct console endpoint differs from the enrolled simulator role")

    def observe_runtime() -> ConnectedQemuRuntimeFacts:
        return inspect_paired_simulator_qemu_runtime(
            endpoint, binding, domain_name=domain_name, kernel_path=boot_policy.kernel.path,
            initrd_path=boot_policy.initrd.path, policy=qemu_policy, after_resume=after_resume,
        )

    host_boot = topology.namespace.boot_id
    runtime, executable, slots, mount = _inspect_direct_console(
        Path(simulator_probe_console_path(boot_policy, budget.run_id)), host_boot, boot_policy.directory_owner_uid,
        qemu_sha256, output, directory, budget, observe_runtime, max_bytes=MAX_SIMULATOR_STARTUP_BYTES,
        after_resume=after_resume,
    )
    return DirectConsoleAttachment(budget.run_id, host_boot, binding.sha256, runtime, executable, directory, output, slots, mount)


def inspect_network_smoke_zero_nic_direct_console(
    binding: LabBinding, *, domain_name: str, active_id: int, boot_policy: BootArtifactsPolicy,
    qemu_policy: QemuProcessPolicy, host_boot_id: str, qemu_sha256: str, output: LogIdentity, directory: LogIdentity,
    budget: Budget, operator_authorized: bool,
) -> NetworkSmokeDirectConsoleAttachment:
    """Observe the fixed analysis fixture's direct append file under the lab lease.

    The caller brackets the observed domain and its XML, verifies the dedicated
    direct-file provider and loaded code, enforces independent writer limits,
    and excludes concurrent file writers, monitor changes and QEMU re-exec.
    Libvirt 12 passes the serial file through a labelled fdset. This observer
    compares the live append slots for the enrolled inode.
    """
    _require_scope(budget, operator_authorized)
    if type(binding) is not LabBinding or type(boot_policy) is not BootArtifactsPolicy:
        raise DirectConsoleAttachmentError("Network smoke direct console attribution requires the enrolled zero-NIC lab")
    if type(host_boot_id) is not str or not _UUID.fullmatch(host_boot_id) or not int(host_boot_id.replace("-", ""), 16):
        raise DirectConsoleAttachmentError("Network smoke direct console attribution requires an enrolled host boot UUID")

    def observe_runtime() -> QemuRuntimeFacts:
        return inspect_network_smoke_zero_nic_runtime(
            binding, domain_name=domain_name, active_id=active_id, kernel_path=boot_policy.kernel.path,
            initrd_path=boot_policy.initrd.path, policy=qemu_policy,
        )

    runtime, executable, slots, mount = _inspect_direct_console(
        Path(network_smoke_console_path(boot_policy, budget.run_id)), host_boot_id, boot_policy.directory_owner_uid,
        qemu_sha256, output, directory, budget, observe_runtime, max_bytes=MAX_SMOKE_CONSOLE_BYTES,
    )
    return NetworkSmokeDirectConsoleAttachment(
        budget.run_id, host_boot_id, binding.sha256, runtime, executable, directory, output, slots, mount,
    )


def inspect_network_smoke_paired_direct_console(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, domain_name: str, active_id: int,
    boot_policy: BootArtifactsPolicy, qemu_policy: QemuProcessPolicy, topology: LinkTopologyPolicy,
    qemu_sha256: str, output: LogIdentity, directory: LogIdentity, budget: Budget, operator_authorized: bool,
) -> PairedNetworkSmokeDirectConsoleAttachment:
    """Observe the direct serial writers of the enrolled paired analysis guest.

    Under the deployment lease, the caller supplies the validated active
    analysis projection, brackets the observation with exact paused provider
    checks, and independently verifies native TAP attachment and log allocation
    limits. The caller excludes other writers and changes to the provider,
    monitor, file descriptions, or mounts throughout the observation.
    """
    _require_scope(budget, operator_authorized)
    if (
        type(topology) is not LinkTopologyPolicy or type(binding) is not LabBinding
        or type(endpoint) is not LinkEndpointProjection or type(boot_policy) is not BootArtifactsPolicy
        or type(qemu_policy) is not QemuProcessPolicy
        or type(active_id) is not int or not 0 < active_id <= _MAX_NUMBER
        or type(endpoint.active_id) is not int or endpoint.active_id != active_id
        or type(endpoint.domain_xml_sha256) is not str or not _DIGEST.fullmatch(endpoint.domain_xml_sha256)
    ):
        raise DirectConsoleAttachmentError("Paired network smoke requires the enrolled active analysis projection")
    analysis = topology.link.analysis
    if (
        binding.domain_uuid != analysis.domain_uuid or endpoint.domain_uuid != analysis.domain_uuid
        or endpoint.tap_name != analysis.tap_name or endpoint.mac_address != analysis.mac_address
        or endpoint.pci_address != (0, analysis.pci_bus, 0, 0)
    ):
        raise DirectConsoleAttachmentError("The direct console endpoint differs from the enrolled analysis role")

    def observe_runtime() -> ConnectedQemuRuntimeFacts:
        return inspect_network_smoke_paired_qemu_runtime(
            endpoint, binding, domain_name=domain_name, kernel_path=boot_policy.kernel.path,
            initrd_path=boot_policy.initrd.path, policy=qemu_policy,
        )

    host_boot = topology.namespace.boot_id
    runtime, executable, slots, mount = _inspect_direct_console(
        Path(network_smoke_console_path(boot_policy, budget.run_id)), host_boot, boot_policy.directory_owner_uid,
        qemu_sha256, output, directory, budget, observe_runtime, max_bytes=MAX_SMOKE_CONSOLE_BYTES,
    )
    return PairedNetworkSmokeDirectConsoleAttachment(
        budget.run_id, host_boot, binding.sha256, runtime, executable, directory, output, slots, mount,
        active_id, endpoint.domain_xml_sha256, topology.link.sha256,
    )


def _inspect_direct_console[RuntimeT: (ConnectedQemuRuntimeFacts, QemuRuntimeFacts)](
    path: Path, host_boot: str, owner: int, qemu_sha256: str, output: LogIdentity, directory: LogIdentity,
    budget: Budget, observe_runtime: Callable[[], RuntimeT], *, max_bytes: int, after_resume: bool = False,
) -> tuple[RuntimeT, QemuExecutableFacts, tuple[int, int], int]:
    try:
        if read_host_boot_id() != host_boot:
            raise DirectConsoleAttachmentError("The current host boot differs from direct console enrollment")
        canonical_path = _enrolled_console_path(path, expected_identity=output, directory_identity=directory, owner_uid=owner)
        budget.check()
        first = observe_runtime()
        argv_sha256 = first.argv_sha256 if isinstance(first, QemuRuntimeFacts) else first.link.arguments.argv_sha256
        qemu_uid = first.uid if isinstance(first, QemuRuntimeFacts) else first.leader_uid
        with ExitStack() as stack:
            flags, _ = _linux_flags()
            chain = _console_directory(canonical_path, directory, owner, flags, stack)
            console_parent = chain[-1].fd
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            _require_caller_pid_namespace(proc)
            process = _open_directory(stack, str(first.pid), parent=proc)
            proc_fd = _open_directory(stack, "fd", parent=process)
            proc_fdinfo = _open_directory(stack, "fdinfo", parent=process)
            _require_generation(process, pid=first.pid, start_ticks=first.start_ticks, argv_sha256=argv_sha256)
            executable = inspect_qemu_executable(process, qemu_sha256, budget)
            initial = _entry_stat(path.name, console_parent)
            writer_uid = _select_console_owner(initial, owner, qemu_uid)
            writer_gid = initial.st_gid
            _enrolled_console_state(initial, output, writer_uid)
            _check_rollovers(path.name, console_parent)
            slots, mount = _writer_slots(
                proc_fd, proc_fdinfo, output, writer_uid, budget, group_gid=writer_gid, max_bytes=max_bytes,
            )
            _require_generation(process, pid=first.pid, start_ticks=first.start_ticks, argv_sha256=argv_sha256)
            budget.check()
            _check_same_writer(first.pid, slots)
            if _writer_slots(
                proc_fd, proc_fdinfo, output, writer_uid, budget, group_gid=writer_gid, max_bytes=max_bytes,
            ) != (slots, mount):
                raise DirectConsoleAttachmentError("QEMU direct console descriptors changed during inspection")
            _require_console_ownership(_entry_stat(path.name, console_parent), output, writer_uid, writer_gid)
            _check_rollovers(path.name, console_parent)
            _check_chain(chain)
            budget.check()
            last = observe_runtime()
            stable = first == last
            if after_resume:
                stable = type(first) is ConnectedQemuRuntimeFacts and first.same_runtime(last)
            if not stable:
                raise DirectConsoleAttachmentError("The enrolled QEMU runtime changed across direct console observations")
            _require_generation(process, pid=first.pid, start_ticks=first.start_ticks, argv_sha256=argv_sha256)
            _recheck_qemu_executable(process, executable, budget)
            if read_host_boot_id() != host_boot:
                raise DirectConsoleAttachmentError("The host boot changed across direct console observations")
            budget.check()
        return first, executable, slots, mount
    except TimeoutError:
        raise
    except (OSError, AttributeError, ConsoleCaptureError) as exc:
        raise DirectConsoleAttachmentError("The QEMU direct console could not be safely verified") from exc
