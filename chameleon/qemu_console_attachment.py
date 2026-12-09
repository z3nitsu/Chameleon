# SPDX-License-Identifier: GPL-3.0-or-later
"""Read the direct-file serial attachment of one enrolled paired simulator."""

from __future__ import annotations

import ctypes
import os
import re
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from math import isfinite
from pathlib import Path

from .boot_artifacts import BootArtifactsPolicy, _check_chain, _entry_stat, _linux_flags
from .connected_qemu_runtime import (
    ConnectedQemuRuntimeFacts, _require_caller_pid_namespace, inspect_paired_simulator_qemu_runtime,
)
from .console_capture import (
    ConsoleCaptureError, LogIdentity, _check_rollovers, _console_directory, _enrolled_console_path,
    _enrolled_console_state,
)
from .controller import Budget
from .host_link_identity import _open_directory, _read_entry, _require_procfs, read_host_boot_id
from .link_topology import LinkTopologyPolicy
from .qemu_executable import QemuExecutableFacts, _recheck_qemu_executable, inspect_qemu_executable
from .qemu_runtime import QemuProcessPolicy, _MAX_ARGV, _MAX_NUMBER, _MAX_STAT, _start_ticks
from .simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from .simulator_link import LinkEndpointProjection
from .simulator_probe_definition import simulator_probe_console_path
from .tap_descriptor import _KCMP_FILE, _SYS_KCMP, _native_abi
from .virtualization import LabBinding, PreflightError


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
    """The paired QEMU process cannot be associated with the enrolled direct console."""


@dataclass(frozen=True, slots=True)
class DirectConsoleAttachment:
    """Two observed append slots sharing the enrolled file's open description."""

    run_id: str
    host_boot_id: str
    binding_sha256: str
    runtime: ConnectedQemuRuntimeFacts
    executable: QemuExecutableFacts
    directory: LogIdentity
    output: LogIdentity
    writer_slots: tuple[int, int]
    mount_id: int


def _writer_slots(
    proc_fd: int, proc_fdinfo: int, console_identity: LogIdentity, owner_uid: int, budget: Budget,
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
                _enrolled_console_state(metadata, console_identity, owner_uid)
                if metadata.st_size > MAX_SIMULATOR_STARTUP_BYTES:
                    raise DirectConsoleAttachmentError("The direct simulator console exceeds its startup byte limit")
                raw = _read_entry(proc_fdinfo, entry.name, _MAX_FDINFO)
                record = _FDINFO.fullmatch(raw)
                if (
                    record is None or int(record[2], 8) != _WRITER_FLAGS or int(record[4]) != console_identity.inode
                    or int(record[1]) > MAX_SIMULATOR_STARTUP_BYTES
                ):
                    raise DirectConsoleAttachmentError("A direct console descriptor is outside the write-only append profile")
                _enrolled_console_state(os.stat(entry.name, dir_fd=proc_fd), console_identity, owner_uid)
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


def _require_generation(process: int, observed: ConnectedQemuRuntimeFacts) -> None:
    if (
        _start_ticks(_read_entry(process, "stat", _MAX_STAT), observed.pid) != observed.start_ticks
        or sha256(_read_entry(process, "cmdline", _MAX_ARGV)).hexdigest() != observed.link.arguments.argv_sha256
    ):
        raise DirectConsoleAttachmentError("The enrolled QEMU generation changed during console observation")


def inspect_paired_direct_console(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, domain_name: str, boot_policy: BootArtifactsPolicy,
    qemu_policy: QemuProcessPolicy, topology: LinkTopologyPolicy, qemu_sha256: str, output: LogIdentity,
    directory: LogIdentity,
    budget: Budget, operator_authorized: bool,
) -> DirectConsoleAttachment:
    """Attribute direct serial output under the separately enrolled provider lease.

    The caller independently verifies provider state, a fixed direct-file
    logging configuration, and storage bounds for serial output and provider
    diagnostics. Exclude other writers, monitor changes, QEMU re-exec and FD
    rebinding throughout the sample. This read-only check supplies no
    execution authority.
    """
    if operator_authorized is not True or not _native_abi():
        raise DirectConsoleAttachmentError("Direct console attribution requires authorized native x86-64 Linux")
    if type(budget) is not Budget or not isfinite(budget.deadline):
        raise DirectConsoleAttachmentError("Direct console attribution requires a finite stage deadline")
    budget.check()
    if type(topology) is not LinkTopologyPolicy or type(binding) is not LabBinding or type(endpoint) is not LinkEndpointProjection:
        raise DirectConsoleAttachmentError("Direct console attribution requires an enrolled simulator")
    simulator = topology.link.simulator
    if (
        binding.domain_uuid != simulator.domain_uuid or endpoint.domain_uuid != simulator.domain_uuid
        or endpoint.tap_name != simulator.tap_name or endpoint.mac_address != simulator.mac_address
        or endpoint.pci_address != (0, simulator.pci_bus, 0, 0)
    ):
        raise DirectConsoleAttachmentError("The direct console endpoint differs from the enrolled simulator role")
    path = Path(simulator_probe_console_path(boot_policy, budget.run_id))
    owner = boot_policy.directory_owner_uid
    host_boot = topology.namespace.boot_id
    try:
        if read_host_boot_id() != host_boot:
            raise DirectConsoleAttachmentError("The current host boot differs from direct console enrollment")
        canonical_path = _enrolled_console_path(path, expected_identity=output, directory_identity=directory, owner_uid=owner)

        def observe_runtime() -> ConnectedQemuRuntimeFacts:
            budget.check()
            return inspect_paired_simulator_qemu_runtime(
                endpoint, binding, domain_name=domain_name, kernel_path=boot_policy.kernel.path,
                initrd_path=boot_policy.initrd.path, policy=qemu_policy,
            )

        first = observe_runtime()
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
            _require_generation(process, first)
            executable = inspect_qemu_executable(process, qemu_sha256, budget)
            _enrolled_console_state(_entry_stat(path.name, console_parent), output, owner)
            _check_rollovers(path.name, console_parent)
            slots, mount = _writer_slots(proc_fd, proc_fdinfo, output, owner, budget)
            _require_generation(process, first)
            budget.check()
            _check_same_writer(first.pid, slots)
            if _writer_slots(proc_fd, proc_fdinfo, output, owner, budget) != (slots, mount):
                raise DirectConsoleAttachmentError("QEMU direct console descriptors changed during inspection")
            _enrolled_console_state(_entry_stat(path.name, console_parent), output, owner)
            _check_rollovers(path.name, console_parent)
            _check_chain(chain)
            if observe_runtime() != first:
                raise DirectConsoleAttachmentError("The enrolled QEMU runtime changed across direct console observations")
            _require_generation(process, first)
            _recheck_qemu_executable(process, executable, budget)
            if read_host_boot_id() != host_boot:
                raise DirectConsoleAttachmentError("The host boot changed across direct console observations")
            budget.check()
        return DirectConsoleAttachment(budget.run_id, host_boot, binding.sha256, first, executable, directory, output, slots, mount)
    except TimeoutError:
        raise
    except (OSError, AttributeError, ConsoleCaptureError) as exc:
        raise DirectConsoleAttachmentError("The paired QEMU direct console could not be safely verified") from exc
