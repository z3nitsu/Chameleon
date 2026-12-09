# SPDX-License-Identifier: GPL-3.0-or-later
"""Read process and TAP descriptor observations for one enrolled connected endpoint."""

from __future__ import annotations

import sys
from contextlib import ExitStack
from dataclasses import dataclass, field

from .host_link_identity import _open_directory as _proc_directory
from .host_link_identity import _read_entry as _read_proc
from .host_link_identity import _require_procfs
from .link_runtime import LinkRuntimeFacts, _MAX_FDINFO, inspect_link_argv, inspect_link_runtime
from .qemu_runtime import (
    QemuProcessPolicy, _MAX_ARGV, _MAX_LABEL, _MAX_NUMBER, _MAX_STAT, _MAX_STATUS, _bound_bytes,
    _check_apparmor, _check_status, _directory, _read_pid, _start_ticks,
)
from .simulator_link import LinkEndpointProjection
from .virtualization import LabBinding, PreflightError, _IDENTIFIER, _MAX_XML_BYTES, _parse_xml


class ConnectedQemuRuntimeError(PreflightError):
    """The enrolled endpoint could not be observed as a stable QEMU process."""


@dataclass(frozen=True, slots=True)
class ConnectedQemuRuntimeFacts:
    """Thread-group leader and descriptor observations on the enrolled host."""

    domain_name: str
    pid: int
    start_ticks: int
    leader_uid: int
    leader_apparmor_label: str
    link: LinkRuntimeFacts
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


def _check_confinement(process: int, attributes: int, pid: int, policy: QemuProcessPolicy, binding: LabBinding) -> str:
    _check_status(_read_proc(process, "status", _MAX_STATUS), pid, policy)
    return _check_apparmor(_read_proc(attributes, "current", _MAX_LABEL), binding)


def inspect_connected_qemu_runtime(
    endpoint: LinkEndpointProjection, binding: LabBinding, *, domain_name: str,
    kernel_path: str, initrd_path: str, policy: QemuProcessPolicy,
) -> ConnectedQemuRuntimeFacts:
    """Observe one process under the caller's lab lease and paused-domain checks.

    The caller supplies an independently verified active XML projection and
    checks that the same enrolled domain stays paused around this call.
    Start ticks identify a generation within the enrolled host boot. The
    kernel's fdinfo identifies the interface by name. The caller independently
    establishes descriptor-bound TAP kind and namespace, topology, confinement
    of worker tasks, boot and console identities, and firewall and host policy.
    """
    if sys.platform != "linux":
        raise ConnectedQemuRuntimeError("Connected QEMU inspection requires the supported Linux host.")
    if not isinstance(policy, QemuProcessPolicy):
        raise ConnectedQemuRuntimeError("Connected QEMU inspection requires an enrolled non-root UID.")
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
            attributes = _proc_directory(stack, "attr", parent=process)
            start = _start_ticks(_read_proc(process, "stat", _MAX_STAT), pid)
            argv = _read_proc(process, "cmdline", _MAX_ARGV)
            arguments = inspect_link_argv(
                endpoint, binding, argv=argv, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
            )
            label = _check_confinement(process, attributes, pid, policy, binding)
            descriptors = _proc_directory(stack, "fdinfo", parent=process)
            fd_name = str(arguments.tap_fd)
            fdinfo = _read_proc(descriptors, fd_name, _MAX_FDINFO)
            link = inspect_link_runtime(
                endpoint, binding, argv=argv, domain_name=domain_name, kernel_path=kernel_path, initrd_path=initrd_path,
                fdinfo_fd=arguments.tap_fd, fdinfo=fdinfo,
            )
            _check_confinement(process, attributes, pid, policy, binding)
            if (
                _read_proc(descriptors, fd_name, _MAX_FDINFO) != fdinfo
                or _read_proc(process, "cmdline", _MAX_ARGV) != argv
            ):
                raise ConnectedQemuRuntimeError("The enrolled QEMU argv or TAP fdinfo changed during inspection.")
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
    return ConnectedQemuRuntimeFacts(domain_name, pid, start, policy.uid, label, link)
