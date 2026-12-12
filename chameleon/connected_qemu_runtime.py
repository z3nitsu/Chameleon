# SPDX-License-Identifier: GPL-3.0-or-later
"""Read process, thread and descriptor observations for one enrolled connected endpoint."""

from __future__ import annotations

import os
import re
import sys
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from math import isfinite
from threading import get_native_id

from .controller import Budget
from .host_link_identity import PinnedNetworkNamespace
from .host_link_identity import _open_directory as _proc_directory
from .host_link_identity import _read_entry as _read_proc
from .host_link_identity import _require_procfs
from .link_runtime import LinkRuntimeFacts, _MAX_FDINFO, _inspect_link_argv, _match_link_fdinfo
from .link_topology import LinkTopologyPolicy
from .probe_profile import NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE, PROBE_KERNEL_COMMAND_LINE, SIMULATOR_PAIRED_KERNEL_COMMAND_LINE
from .qemu_runtime import (
    QemuProcessPolicy, _MAX_ARGV, _MAX_LABEL, _MAX_NUMBER, _MAX_STAT, _MAX_STATUS, _bound_bytes,
    _check_apparmor, _check_status, _directory, _read_pid, _start_ticks,
)
from .simulator_link import LinkEndpointProjection, LinkRole
from .tap_descriptor import TapDescriptorFacts, _inspect_qemu_tap_descriptor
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

    def same_runtime(self, other: ConnectedQemuRuntimeFacts) -> bool:
        """Require the same process, threads and TAP identity across live samples."""
        return (
            type(other) is ConnectedQemuRuntimeFacts and self.link.identity == other.link.identity
            and replace(self, link=other.link) == other
        )


@dataclass(frozen=True, slots=True)
class ConnectedQemuTapFacts:
    """Run-scoped runtime and native TAP attachment observations for one role."""

    run_id: str
    role: LinkRole
    binding_sha256: str
    link_policy_sha256: str
    runtime: ConnectedQemuRuntimeFacts
    descriptor: TapDescriptorFacts


@dataclass(frozen=True, slots=True)
class _TapObservationScope:
    pinned: PinnedNetworkNamespace
    ifindex: int
    bridge_ifindex: int
    budget: Budget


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


def _require_caller_pid_namespace(proc: int) -> None:
    pid, tid = str(os.getpid()), str(get_native_id())
    if os.readlink("thread-self", dir_fd=proc) != f"{pid}/task/{tid}":
        raise ConnectedQemuRuntimeError("The QEMU proc mount is outside the calling PID namespace.")
    with ExitStack() as stack:
        process = _proc_directory(stack, pid, parent=proc)
        tasks = _proc_directory(stack, "task", parent=process)
        thread = _proc_directory(stack, tid, parent=tasks)
        status = _read_proc(thread, "status", _MAX_STATUS).splitlines()
    # An ancestor proc mount may show the same numbers by coincidence.
    for field, expected in ((b"NStgid:", pid), (b"NSpid:", tid)):
        columns = [line[len(field):].split() for line in status if line.startswith(field)]
        if columns != [[expected.encode("ascii")]]:
            raise ConnectedQemuRuntimeError("The QEMU proc mount is outside the calling PID namespace.")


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
    runtime, _ = _inspect_connected_qemu_runtime(
        endpoint, binding, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
        policy=policy, kernel_cmdline=PROBE_KERNEL_COMMAND_LINE,
    )
    return runtime


def inspect_paired_simulator_qemu_runtime(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, domain_name: str,
    kernel_path: str, initrd_path: str, policy: QemuProcessPolicy, after_resume: bool = False,
) -> ConnectedQemuRuntimeFacts:
    """Observe the paired simulator's fixed invocation and thread generations.

    The caller verifies the simulator's active projection and lifecycle state
    around this observation under its lab lease. Descriptor attachment and
    containment remain independent checks.
    """
    runtime, _ = _inspect_connected_qemu_runtime(
        endpoint, binding, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
        policy=policy, kernel_cmdline=SIMULATOR_PAIRED_KERNEL_COMMAND_LINE, after_resume=after_resume,
    )
    return runtime


def inspect_network_smoke_paired_qemu_runtime(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, domain_name: str,
    kernel_path: str, initrd_path: str, policy: QemuProcessPolicy, after_resume: bool = False,
) -> ConnectedQemuRuntimeFacts:
    """Observe the fixed paired analysis fixture with the caller's enrolled analysis projection."""
    runtime, _ = _inspect_connected_qemu_runtime(
        endpoint, binding, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
        policy=policy, kernel_cmdline=NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE, after_resume=after_resume,
    )
    return runtime


def inspect_enrolled_qemu_tap(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, domain_name: str,
    kernel_path: str, initrd_path: str, policy: QemuProcessPolicy, topology: LinkTopologyPolicy,
    pinned: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool, after_resume: bool = False,
) -> ConnectedQemuTapFacts:
    """Attribute one enrolled QEMU TAP under the caller's deployment lease.

    The caller brackets this check with the provider's enrolled XML and lifecycle
    checks and excludes concurrent reconfiguration. Existing kernel permissions
    must allow process-descriptor and namespace inspection. No handles leave
    the observer. Use an external watchdog for kernel lock waits. The result
    samples one attachment and carries no execution or containment authority.
    """
    return _inspect_enrolled_qemu_tap(
        endpoint, binding, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path, policy=policy,
        topology=topology, pinned=pinned, budget=budget, operator_authorized=operator_authorized, network_smoke=False,
        after_resume=after_resume,
    )


def inspect_network_smoke_paired_qemu_tap(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, domain_name: str,
    kernel_path: str, initrd_path: str, policy: QemuProcessPolicy, topology: LinkTopologyPolicy,
    pinned: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
) -> ConnectedQemuTapFacts:
    """Attribute only the enrolled analysis TAP for the fixed paired fixture boot."""
    return _inspect_enrolled_qemu_tap(
        endpoint, binding, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path, policy=policy,
        topology=topology, pinned=pinned, budget=budget, operator_authorized=operator_authorized, network_smoke=True,
    )


def _inspect_enrolled_qemu_tap(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, domain_name: str,
    kernel_path: str, initrd_path: str, policy: QemuProcessPolicy, topology: LinkTopologyPolicy,
    pinned: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool, network_smoke: bool,
    after_resume: bool = False,
) -> ConnectedQemuTapFacts:
    if operator_authorized is not True:
        raise ConnectedQemuRuntimeError("QEMU TAP attribution requires explicit operator authorization.")
    if (
        type(endpoint) is not LinkEndpointProjection or type(binding) is not LabBinding
        or type(topology) is not LinkTopologyPolicy or type(pinned) is not PinnedNetworkNamespace
        or pinned.identity != topology.namespace
    ):
        raise ConnectedQemuRuntimeError("QEMU TAP attribution requires the enrolled endpoint and namespace pin.")
    if (
        type(budget) is not Budget or not isfinite(budget.deadline) or not isinstance(budget.run_id, str)
        or not re.fullmatch(r"[0-9a-f]{32}", budget.run_id)
    ):
        raise ConnectedQemuRuntimeError("QEMU TAP attribution requires the enrolled run and a finite deadline.")
    budget.check()
    paired_simulator = not network_smoke and binding.domain_uuid == topology.link.simulator.domain_uuid
    assignment = topology.link.simulator if paired_simulator else topology.link.analysis
    if (
        binding.domain_uuid != assignment.domain_uuid or endpoint.domain_uuid != assignment.domain_uuid
        or endpoint.tap_name != assignment.tap_name or endpoint.mac_address != assignment.mac_address
        or endpoint.pci_address != (0, assignment.pci_bus, 0, 0)
    ):
        raise ConnectedQemuRuntimeError("The active endpoint differs from its enrolled TAP role.")
    scope = _TapObservationScope(
        pinned, topology.simulator_ifindex if paired_simulator else topology.analysis_ifindex,
        topology.link.bridge.ifindex, budget,
    )
    kernel_cmdline = PROBE_KERNEL_COMMAND_LINE
    if network_smoke:
        kernel_cmdline = NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE
    elif paired_simulator:
        kernel_cmdline = SIMULATOR_PAIRED_KERNEL_COMMAND_LINE
    runtime, descriptor = _inspect_connected_qemu_runtime(
        endpoint, binding, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
        policy=policy, kernel_cmdline=kernel_cmdline, tap_scope=scope, after_resume=after_resume is True and paired_simulator,
    )
    if descriptor is None:
        raise ConnectedQemuRuntimeError("The enrolled TAP attachment observation is unavailable.")
    role = LinkRole.SIMULATOR if paired_simulator else LinkRole.ANALYSIS
    return ConnectedQemuTapFacts(budget.run_id, role, binding.sha256, topology.link.sha256, runtime, descriptor)


def _inspect_connected_qemu_runtime(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, domain_name: str,
    kernel_path: str, initrd_path: str, policy: QemuProcessPolicy, kernel_cmdline: str,
    tap_scope: _TapObservationScope | None = None, after_resume: bool = False,
) -> tuple[ConnectedQemuRuntimeFacts, TapDescriptorFacts | None]:
    if sys.platform != "linux":
        raise ConnectedQemuRuntimeError("Connected QEMU inspection requires the supported Linux host.")
    if not isinstance(policy, QemuProcessPolicy):
        raise ConnectedQemuRuntimeError("Connected QEMU inspection requires an enrolled non-root UID.")
    tap = None
    try:
        _check_lookup_identity(endpoint, binding, domain_name)
        with ExitStack() as stack:
            root = _directory(stack, "/", trusted_owners=(0,))
            run = _directory(stack, "run", root, trusted_owners=(0,))
            libvirt = _directory(stack, "libvirt", run, trusted_owners=(0,))
            qemu = _directory(stack, "qemu", libvirt, trusted_owners=(0, policy.uid))
            proc = _directory(stack, "proc", root, trusted_owners=(0,))
            _require_procfs(proc)
            if tap_scope is not None:
                tap_scope.budget.check()
                tap_scope.pinned.recheck()
                _require_caller_pid_namespace(proc)
            pid, pid_file = _read_pid(qemu, domain_name)
            # The pinned procfs directory stays associated with this task
            # if its numeric PID is reused after exit.
            process = _proc_directory(stack, str(pid), parent=proc)
            start = _start_ticks(_read_proc(process, "stat", _MAX_STAT), pid)
            argv = _read_proc(process, "cmdline", _MAX_ARGV)
            arguments = _inspect_link_argv(
                endpoint, binding, argv=argv, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
                kernel_cmdline=kernel_cmdline,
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
            link = _match_link_fdinfo(arguments, fdinfo_fd=arguments.tap_fd, fdinfo=fdinfo, after_resume=after_resume)
            if tap_scope is not None:
                tap_scope.budget.check()
                tap = _inspect_qemu_tap_descriptor(
                    tap_scope.pinned, pid, arguments.tap_fd, tap_scope.ifindex,
                    expected_name=endpoint.tap_name, budget=tap_scope.budget, process_dir=process, start_ticks=start,
                )
                if (
                    tap.namespace != tap_scope.pinned.identity or tap.link.ifindex != tap_scope.ifindex
                    or tap.link.name != endpoint.tap_name or tap.link.master_ifindex != tap_scope.bridge_ifindex
                ):
                    raise ConnectedQemuRuntimeError("The QEMU TAP is outside the enrolled bridge and namespace.")
            final_fdinfo = _read_proc(descriptors, fd_name, _MAX_FDINFO)
            if final_fdinfo != fdinfo and not (
                after_resume is True and _match_link_fdinfo(
                    arguments, fdinfo_fd=arguments.tap_fd, fdinfo=final_fdinfo, after_resume=True,
                ).identity == link.identity
            ):
                raise ConnectedQemuRuntimeError("The enrolled QEMU TAP fdinfo changed during inspection.")
            if _read_proc(process, "cmdline", _MAX_ARGV) != argv:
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
            if tap_scope is not None:
                tap_scope.pinned.recheck()
                tap_scope.budget.check()
    except (ConnectedQemuRuntimeError, TimeoutError):
        raise
    except PreflightError as exc:
        raise ConnectedQemuRuntimeError(str(exc)) from exc
    except OSError:
        raise ConnectedQemuRuntimeError("The enrolled QEMU kernel or PID records could not be read safely.") from None
    return ConnectedQemuRuntimeFacts(domain_name, pid, start, policy.uid, leader.apparmor_label, link, threads), tap
