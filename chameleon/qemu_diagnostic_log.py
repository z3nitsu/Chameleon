# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only verification of QEMU's dedicated direct-file diagnostic stream."""

import os
import re
from contextlib import ExitStack
from dataclasses import dataclass
from functools import partial
from math import isfinite
from pathlib import PurePosixPath

from .boot_artifacts import BootArtifactError, _canonical_path, _check_chain, _directory_chain, _entry_stat, _linux_flags
from .connected_qemu_runtime import ConnectedQemuRuntimeFacts, _require_caller_pid_namespace
from .console_capture import ConsoleCaptureError, LogIdentity, _enrolled_console_state
from .controller import Budget
from .host_link_identity import _open_directory, _read_entry, _require_procfs, read_host_boot_id
from .qemu_console_attachment import (
    DirectConsoleAttachmentError, _FDINFO, _MAX_FDINFO, _check_same_writer, _require_generation,
)
from .qemu_executable import QemuExecutableFacts, _recheck_qemu_executable
from .qemu_runtime import QemuRuntimeFacts
from .tap_descriptor import _native_abi
from .virtualization import PreflightError


_DOMAIN_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}")
# Libvirt opens with O_WRONLY | O_APPEND. Native x86-64 adds O_LARGEFILE.
# The final standard descriptors survive exec.
_DIAGNOSTIC_FLAGS = 0o102001


class QemuDiagnosticLogError(PreflightError):
    """The standard diagnostics do not match the enrolled local log."""


@dataclass(frozen=True, slots=True)
class QemuDiagnosticLog[RuntimeT: (QemuRuntimeFacts, ConnectedQemuRuntimeFacts)]:
    """Observed stdout and stderr aliases of one driver-managed local file."""

    run_id: str
    host_boot_id: str
    runtime: RuntimeT
    directory: LogIdentity
    output: LogIdentity
    mount_id: int


def _check_standard_writers(proc_fd: int, fdinfo: int, output: LogIdentity, mount_id: int, budget: Budget) -> None:
    for slot in ("1", "2"):
        budget.check()
        _enrolled_console_state(os.stat(slot, dir_fd=proc_fd), output, 0)
        record = _FDINFO.fullmatch(_read_entry(fdinfo, slot, _MAX_FDINFO))
        if (
            record is None or int(record[2], 8) != _DIAGNOSTIC_FLAGS
            or int(record[3]) != mount_id or int(record[4]) != output.inode
        ):
            raise QemuDiagnosticLogError("QEMU diagnostics lack the enrolled write-only append descriptors")
        _enrolled_console_state(os.stat(slot, dir_fd=proc_fd), output, 0)


def inspect_qemu_diagnostic_log[RuntimeT: (QemuRuntimeFacts, ConnectedQemuRuntimeFacts)](
    runtime: RuntimeT, executable: QemuExecutableFacts, *, host_boot_id: str,
    directory_path: str, directory: LogIdentity, mount_id: int, serial: LogIdentity,
    budget: Budget, operator_authorized: bool,
) -> QemuDiagnosticLog[RuntimeT]:
    """Match both diagnostic descriptors to a dedicated root-owned provider log.

    The caller owns the paused-domain bracket and has verified the runtime and
    mapped executable. The directory and mount must come from independent
    provider and storage enrollment. The caller enforces hard storage bounds
    and excludes configuration, path, and writer changes for the run. This
    check reads no diagnostic log contents.
    """
    if operator_authorized is not True or not _native_abi():
        raise QemuDiagnosticLogError("Diagnostic log inspection requires authorized native x86-64 Linux")
    if type(budget) is not Budget or not isfinite(budget.deadline):
        raise QemuDiagnosticLogError("Diagnostic log inspection requires a finite stage deadline")
    budget.check()
    if (
        type(runtime) not in (QemuRuntimeFacts, ConnectedQemuRuntimeFacts) or type(executable) is not QemuExecutableFacts
        or type(runtime.domain_name) is not str or not _DOMAIN_NAME.fullmatch(runtime.domain_name)
        or type(runtime.pid) is not int or not 0 < runtime.pid < 2**31
        or not _canonical_path(directory_path) or PurePosixPath(directory_path) == PurePosixPath("/")
        or type(directory) is not LogIdentity or type(serial) is not LogIdentity
        or type(mount_id) is not int or not 0 < mount_id < 2**64
    ):
        raise QemuDiagnosticLogError("Diagnostic logging requires an enrolled domain, file, and mount")
    name = f"{runtime.domain_name}.log"
    argv_sha256 = runtime.argv_sha256 if type(runtime) is QemuRuntimeFacts else runtime.link.arguments.argv_sha256
    try:
        if read_host_boot_id() != host_boot_id:
            raise QemuDiagnosticLogError("The current host boot differs from diagnostic log enrollment")
        with ExitStack() as stack:
            flags, _ = _linux_flags()
            chain = _directory_chain(directory_path, 0, flags, stack)
            anchor = chain[-1]
            if LogIdentity(anchor.initial.st_dev, anchor.initial.st_ino) != directory:
                raise QemuDiagnosticLogError("The provider log directory differs from its enrolled inode")
            original = _entry_stat(name, anchor.fd)
            output = LogIdentity(original.st_dev, original.st_ino)
            if output.device != directory.device or output == serial:
                raise QemuDiagnosticLogError("The diagnostic log is outside its enrolled sink")
            _enrolled_console_state(original, output, 0)
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            _require_caller_pid_namespace(proc)
            process = _open_directory(stack, str(runtime.pid), parent=proc)
            proc_fd = _open_directory(stack, "fd", parent=process)
            fdinfo = _open_directory(stack, "fdinfo", parent=process)
            require_generation = partial(
                _require_generation, process, pid=runtime.pid, start_ticks=runtime.start_ticks,
                argv_sha256=argv_sha256,
            )
            require_generation()
            _recheck_qemu_executable(process, executable, budget)
            _check_standard_writers(proc_fd, fdinfo, output, mount_id, budget)
            require_generation()
            budget.check()
            _check_same_writer(runtime.pid, (1, 2))
            _check_standard_writers(proc_fd, fdinfo, output, mount_id, budget)
            _enrolled_console_state(_entry_stat(name, anchor.fd), output, 0)
            _check_chain(chain)
            require_generation()
            _recheck_qemu_executable(process, executable, budget)
            if read_host_boot_id() != host_boot_id:
                raise QemuDiagnosticLogError("The host boot changed during diagnostic log inspection")
            budget.check()
        return QemuDiagnosticLog(budget.run_id, host_boot_id, runtime, directory, output, mount_id)
    except TimeoutError:
        raise
    except (OSError, AttributeError, BootArtifactError, ConsoleCaptureError, DirectConsoleAttachmentError) as exc:
        raise QemuDiagnosticLogError("The QEMU diagnostic log could not be safely attributed") from exc
