# SPDX-License-Identifier: GPL-3.0-or-later
"""Read process, thread and descriptor observations for one enrolled connected endpoint."""

from __future__ import annotations

import os
import re
import sys
from contextlib import ExitStack
from dataclasses import dataclass, field

from .host_link_identity import _open_directory as _proc_directory
from .host_link_identity import _read_entry as _read_proc
from .host_link_identity import _require_procfs
from .link_runtime import (
    LinkRuntimeFacts, _MAX_FDINFO, inspect_link_argv, inspect_link_runtime, inspect_paired_simulator_link_argv,
    inspect_paired_simulator_link_runtime,
)
from .qemu_runtime import (
    QemuProcessPolicy, _MAX_ARGV, _MAX_LABEL, _MAX_NUMBER, _MAX_STAT, _MAX_STATUS, _bound_bytes,
    _check_apparmor, _check_status, _directory, _read_pid, _start_ticks,
)
from .simulator_link import LinkEndpointProjection
from .virtualization import LabBinding, PreflightError, _IDENTIFIER, _MAX_XML_BYTES, _parse_xml


_MAX_THREADS = 64
_TASK_NAME = re.compile(r"[1-9][0-9]{0,9}")


class ConnectedQemuRuntimeError(PreflightError):
    """The enrolled endpoint could not be observed as a stable QEMU process."""


@dataclass(frozen=True, slots=True)
class ConnectedQemuThreadFacts:
    """Confinement observed for one pinned thread generation."""

    tid: int
    start_ticks: int
    uid: int
    apparmor_label: str
    effective_capabilities: int = field(default=0, init=False)
    permitted_capabilities: int = field(default=0, init=False)
    no_new_privs: bool = field(default=True, init=False)
    seccomp_mode: int = field(default=2, init=False)


@dataclass(frozen=True, slots=True)
class ConnectedQemuRuntimeFacts:
    """Leader and descriptor facts with all observed threads in TID order."""

    domain_name: str
    pid: int
    start_ticks: int
    leader_uid: int
    leader_apparmor_label: str
    link: LinkRuntimeFacts
    threads: tuple[ConnectedQemuThreadFacts, ...]
    leader_effective_capabilities: int = field(default=0, init=False)
    leader_no_new_privs: bool = field(default=True, init=False)
    leader_seccomp_mode: int = field(default=2, init=False)
    executable_identity_verified: bool = field(default=False, init=False)
    live_containment_verified: bool = field(default=False, init=False)


def _check_lookup_identity(endpoint: LinkEndpointProjection, binding: LabBinding, domain_name: str) -> None:
    if (
        not isinstance(endpoint, LinkEndpointProjection) or not isinstance(binding, LabBinding)
        or endpoint.domain_uuid != binding.domain_uuid
        or type(endpoint.active_id) is not int or not 0 < endpoint.active_id <= _MAX_NUMBER
        or not isinstance(domain_name, str) or not _IDENTIFIER.fullmatch(domain_name)
    ):
        raise ConnectedQemuRuntimeError("Connected QEMU inspection requires a bound active endpoint and domain name.")
    raw = endpoint.domain_without_interface
    _bound_bytes(raw, _MAX_XML_BYTES)
    domain = _parse_xml(raw, "connected domain projection")
    if (
        domain.tag != "domain" or domain.attrib != {"type": "kvm", "id": str(endpoint.active_id)}
        or [node.text for node in domain.findall("name")] != [domain_name]
        or [node.text for node in domain.findall("uuid")] != [binding.domain_uuid]
    ):
        raise ConnectedQemuRuntimeError("The PID lookup identity differs from the bound active XML projection.")


def _thread_ids(tasks: int, leader: int) -> tuple[int, ...]:
    seen: set[int] = set()
    with ExitStack() as stack:
        # A fresh directory description gives each scan its own cursor.
        directory = _proc_directory(stack, ".", parent=tasks)
        with os.scandir(directory) as entries:
            for entry in entries:
                if len(seen) == _MAX_THREADS:
                    raise ConnectedQemuRuntimeError("The enrolled QEMU thread group exceeds its inspection limit.")
                if not _TASK_NAME.fullmatch(entry.name):
                    raise ConnectedQemuRuntimeError("The enrolled QEMU task directory contains an invalid thread ID.")
                tid = int(entry.name)
                if not 1 < tid <= _MAX_NUMBER or tid in seen:
                    raise ConnectedQemuRuntimeError("The QEMU task directory has an ambiguous thread identity.")
                seen.add(tid)
    if leader not in seen:
        raise ConnectedQemuRuntimeError("The enrolled QEMU task directory does not contain its thread-group leader.")
    return tuple(sorted(seen))


def _observe_threads(
    tasks: dict[int, int], leader: int, binding: LabBinding, policy: QemuProcessPolicy,
) -> tuple[ConnectedQemuThreadFacts, ...]:
    observed = []
    for tid, task in tasks.items():
        start = _start_ticks(_read_proc(task, "stat", _MAX_STAT), tid)
        _check_status(
            _read_proc(task, "status", _MAX_STATUS), tid, policy,
            tgid=leader, thread_count=len(tasks), require_no_permitted_caps=True,
        )
        with ExitStack() as stack:
            attributes = _proc_directory(stack, "attr", parent=task)
            apparmor = _proc_directory(stack, "apparmor", parent=attributes)
            label = _check_apparmor(_read_proc(apparmor, "current", _MAX_LABEL), binding)
        if _start_ticks(_read_proc(task, "stat", _MAX_STAT), tid) != start:
            raise ConnectedQemuRuntimeError("An enrolled QEMU thread changed generation during inspection.")
        observed.append(ConnectedQemuThreadFacts(tid, start, policy.uid, label))
    return tuple(observed)


def inspect_connected_qemu_runtime(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, domain_name: str,
    kernel_path: str, initrd_path: str, policy: QemuProcessPolicy,
) -> ConnectedQemuRuntimeFacts:
    """Observe one process under the caller's lab lease and paused-domain checks.

    The caller supplies an independently verified active XML projection and
    checks that the same enrolled domain stays paused around this call.
    Task-directory anchors and start ticks bind both observations to the
    same observed generations. The membership and confinement checks are
    samples around the descriptor read. A transient task or state change
    between samples can escape observation. The caller independently
    establishes descriptor-bound TAP kind and namespace, topology, boot
    and console identities, and firewall and host policy.
    """
    return _inspect_connected_qemu_runtime(
        endpoint, binding, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
        policy=policy, paired_simulator=False,
    )


def inspect_paired_simulator_qemu_runtime(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, domain_name: str,
    kernel_path: str, initrd_path: str, policy: QemuProcessPolicy,
) -> ConnectedQemuRuntimeFacts:
    """Observe the paired simulator's fixed invocation and thread generations.

    The caller verifies the simulator's active projection and pause state
    around this observation under its lab lease. Descriptor attachment and
    containment remain independent checks.
    """
    return _inspect_connected_qemu_runtime(
        endpoint, binding, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
        policy=policy, paired_simulator=True,
    )


def _inspect_connected_qemu_runtime(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, domain_name: str,
    kernel_path: str, initrd_path: str, policy: QemuProcessPolicy, paired_simulator: bool,
) -> ConnectedQemuRuntimeFacts:
    if sys.platform != "linux":
        raise ConnectedQemuRuntimeError("Connected QEMU inspection requires the supported Linux host.")
    if not isinstance(policy, QemuProcessPolicy):
        raise ConnectedQemuRuntimeError("Connected QEMU inspection requires an enrolled non-root UID.")
    inspect_argv = inspect_paired_simulator_link_argv if paired_simulator else inspect_link_argv
    inspect_runtime = inspect_paired_simulator_link_runtime if paired_simulator else inspect_link_runtime
    try:
        _check_lookup_identity(endpoint, binding, domain_name)
        with ExitStack() as stack:
            root = _directory(stack, "/", trusted_owners=(0,))
            run = _directory(stack, "run", root, trusted_owners=(0,))
            libvirt = _directory(stack, "libvirt", run, trusted_owners=(0,))
            qemu = _directory(stack, "qemu", libvirt, trusted_owners=(0, policy.uid))
            proc = _directory(stack, "proc", root, trusted_owners=(0,))
            _require_procfs(proc)
            pid, pid_file = _read_pid(qemu, domain_name)
            # The pinned procfs directory stays associated with this task
            # if its numeric PID is reused after exit.
            process = _proc_directory(stack, str(pid), parent=proc)
            start = _start_ticks(_read_proc(process, "stat", _MAX_STAT), pid)
            argv = _read_proc(process, "cmdline", _MAX_ARGV)
            arguments = inspect_argv(
                endpoint, binding, argv=argv, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
            )
            tasks = _proc_directory(stack, "task", parent=process)
            tids = _thread_ids(tasks, pid)
            # Retain each task directory for both samples so numeric TID
            # reuse cannot retarget a later stat or confinement read.
            pinned_tasks = {tid: _proc_directory(stack, str(tid), parent=tasks) for tid in tids}
            threads = _observe_threads(pinned_tasks, pid, binding, policy)
            leader = next(thread for thread in threads if thread.tid == pid)
            if leader.start_ticks != start or _thread_ids(tasks, pid) != tids:
                raise ConnectedQemuRuntimeError("The QEMU leader or thread membership changed during inspection.")
            descriptors = _proc_directory(stack, "fdinfo", parent=process)
            fd_name = str(arguments.tap_fd)
            fdinfo = _read_proc(descriptors, fd_name, _MAX_FDINFO)
            link = inspect_runtime(
                endpoint, binding, argv=argv, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
                fdinfo_fd=arguments.tap_fd, fdinfo=fdinfo,
            )
            if (
                _read_proc(descriptors, fd_name, _MAX_FDINFO) != fdinfo
                or _read_proc(process, "cmdline", _MAX_ARGV) != argv
            ):
                raise ConnectedQemuRuntimeError("The enrolled QEMU argv or TAP fdinfo changed during inspection.")
            if _thread_ids(tasks, pid) != tids:
                raise ConnectedQemuRuntimeError("The enrolled QEMU thread membership changed during inspection.")
            if _observe_threads(pinned_tasks, pid, binding, policy) != threads or _thread_ids(tasks, pid) != tids:
                raise ConnectedQemuRuntimeError("The QEMU thread generations or membership changed during inspection.")
            if (
                _read_pid(qemu, domain_name) != (pid, pid_file)
                or _start_ticks(_read_proc(process, "stat", _MAX_STAT), pid) != start
            ):
                raise ConnectedQemuRuntimeError("The enrolled QEMU PID file or process changed during inspection.")
    except ConnectedQemuRuntimeError:
        raise
    except PreflightError as exc:
        raise ConnectedQemuRuntimeError(str(exc)) from exc
    except OSError:
        raise ConnectedQemuRuntimeError("The enrolled QEMU kernel or PID records could not be read safely.") from None
    return ConnectedQemuRuntimeFacts(domain_name, pid, start, policy.uid, leader.apparmor_label, link, threads)
