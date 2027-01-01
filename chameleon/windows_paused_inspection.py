# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect a disk-only Windows restore under a trusted, fail-closed host provider."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, field
from hashlib import sha256
from inspect import iscoroutine
import os
from pathlib import Path
import signal
import socket
import stat
from subprocess import Popen
from time import monotonic
from typing import Literal, Protocol

from .connected_qemu_runtime import _require_caller_pid_namespace, _thread_ids
from .controller import Budget, ContainmentRejected, RecoveryRequired
from .host_link_identity import (
    PinnedNetworkNamespace, _boot_id, _identity, _open_directory, _read_entry, _require_procfs, pin_network_namespace,
)
from .link_topology import NetworkNamespaceIdentity
from .qemu_console_attachment import _FD_NAME, _FDINFO, _MAX_FDS, _MAX_FDINFO
from .qemu_executable import PinnedQemuExecutable, _recheck_qemu_executable
from .qemu_guard_identity import _WAIT_SAME_THREAD, _require_guest_namespace
from .qemu_monitor import open_restored_monitor
from .qemu_runtime import _MAX_STAT, _start_ticks
from .qemu_stream_attachment import QemuStreamAttachmentError, _read_generation_argv, _require_same_file
from .qemu_transport_preflight import _syscall
from .route_netlink import require_loopback_only
from .tap_descriptor import _native_abi
from .windows_assignment_file import ASSIGNMENT_FDINFO
from .windows_boot_assignment import AssignmentSource
from .windows_deployment import require_operator
from .windows_inspection_capacity import InspectionResources
from .windows_inspection_channels import InspectionChannels, OriginalChannels, inspect_windows_channels
from .windows_inspection_journal import InspectionJournal
from .windows_inspection_policy import LinuxInspectionPolicy
from .windows_inspection_storage import InspectionStorage
from .windows_inspection_threads import require_inspection_groups
from .windows_installer import RestoredProfile
from .windows_installer_files import _channel, _check_budget
from .windows_provider import PinnedWindowsProvider, WindowsProviderPins, open_windows_provider
from .windows_restored_files import RestoredFiles, claim_restored_files
from .windows_study_trial import StudyTrialPin


def guard_arguments_sha256(arguments: tuple[str, ...]) -> str:
    """Hash NUL-terminated guard arguments without the separately verified executable path."""
    return sha256(b"".join(arg.encode("ascii") + b"\0" for arg in arguments)).hexdigest()


@dataclass(frozen=True, slots=True)
class InspectionChild:
    role: Literal["qemu", "swtpm"]
    arguments: tuple[str, ...]
    pass_fds: tuple[int, ...]
    executable: PinnedQemuExecutable | None = None


@dataclass(frozen=True, slots=True)
class InspectionPlan:
    run_id: str
    profile: RestoredProfile
    claim_sha256: str
    expected_version: tuple[int, int, int]
    qemu: InspectionChild
    tpm: InspectionChild
    # Endpoint inodes in controller, QEMU monitor, QEMU TPM and swtpm order.
    channel_inodes: tuple[int, int, int, int]
    inspection_policy_sha256: str | None = None
    # Exact synchronized claim.json, distinct from the restore marker.
    claim_record_sha256: str = field(kw_only=True)

    def recheck_executables(self) -> None:
        for spec in (self.qemu, self.tpm):
            if spec.executable is not None:
                spec.executable.recheck()


class InspectionChecks(Protocol):
    """Independent deployment evidence, including isolation and retirement proof."""

    def preflight(self, plan: InspectionPlan, budget: Budget) -> bool:
        """Confirm the enrolled deployment, containment controls and available capacity."""
        ...

    def verify_live(self, plan: InspectionPlan, qemu_pid: int, tpm_pid: int, budget: Budget) -> bool:
        """Verify both processes, confinement, arguments, entire FD inventories and reciprocal peers."""
        ...

    def verify_retired(self, plan: InspectionPlan, budget: Budget) -> bool:
        """Confirm retirement after any preflight attempt, even a refusal before launch."""
        ...


class InspectionHost(InspectionChecks, Protocol):
    kind: Literal["scripted", "supervised"]

    def start_guarded(self, child: InspectionChild, release_fd: int, budget: Budget) -> Popen[bytes]:
        """Return a direct guard. Supervised guards send 'R' and EOF on stdout before waiting for '1'."""
        ...

    def verify_waiting(self, child: InspectionChild, pid: int, budget: Budget) -> bool:
        """For a supervised guard, confirm its confinement and scope before release."""
        ...


def _require(condition: bool) -> None:
    if condition is not True:
        if iscoroutine(condition):
            condition.close()
        raise ContainmentRejected("Windows paused inspection could not verify its host or child bindings")


def _check_network(namespace: PinnedNetworkNamespace, budget: Budget) -> None:
    """Require the enrolled namespace to contain only a plain loopback link."""
    budget.check()
    try:
        namespace.recheck()
        require_loopback_only(deadline=budget.deadline)
        namespace.recheck()
    except TimeoutError:
        raise
    except (OSError, ValueError) as exc:
        budget.check()
        raise ContainmentRejected("Windows inspection requires a verified loopback-only namespace") from exc
    budget.check()


def _check_guard_scope(
    process: int, pid: int, namespace: PinnedNetworkNamespace, *, waiting: bool = True,
) -> None:
    """Pin the waiting guard or recheck the TPM threads before QEMU release."""
    try:
        with ExitStack() as stack:
            tasks = _open_directory(stack, "task", parent=process)
            tids = _thread_ids(tasks, pid)
            _require(not waiting or tids == (pid,))
            _require_guest_namespace(process, namespace)
            for tid in tids:
                if tid != pid:
                    _require_guest_namespace(_open_directory(stack, str(tid), parent=tasks), namespace)
            _require(_thread_ids(tasks, pid) == tids)
    except (OSError, ValueError) as exc:
        raise ContainmentRejected("Windows inspection could not verify the child network scope") from exc


def _plan(
    claim: RestoredFiles, run_id: str, controller: int, tpm_control: int, version: tuple[int, int, int],
    provider: PinnedWindowsProvider | None, inspection_policy_sha256: str | None, claim_record_sha256: str,
) -> InspectionPlan:
    p = claim.profile
    channels = (_channel(controller), _channel(p.monitor_fd), _channel(p.tpm_fd), _channel(tpm_control))
    _require(len(set(channels)) == 4)
    qemu, tpm = _inspection_children(p, claim.state_fd, tpm_control, provider)
    return InspectionPlan(
        run_id, p, claim.claim_sha256, version, qemu, tpm, tuple(inode for _, inode in channels),
        inspection_policy_sha256, claim_record_sha256=claim_record_sha256,
    )


def _inspection_children(
    p: RestoredProfile, state_fd: int, tpm_control: int, provider: PinnedWindowsProvider | None,
) -> tuple[InspectionChild, InspectionChild]:
    qemu = InspectionChild(
        "qemu", p.qemu_arguments(), (p.monitor_fd, p.tpm_fd, p.code_fd, p.vars_fd, p.disk_fd),
        provider.qemu if provider else None,
    )
    tpm = InspectionChild("swtpm", (
        "socket", "--tpm2", "--tpmstate", f"dir=/proc/self/fd/{state_fd},mode=0600,lock",
        "--ctrl", f"type=unixio,clientfd={tpm_control},terminate", "--flags", "not-need-init",
    ), (tpm_control, state_fd), provider.swtpm if provider else None)
    return qemu, tpm


@dataclass(frozen=True, slots=True)
class _ReleasePipe:
    reader: int
    writer: int
    original: os.stat_result

    def check(self, process: int, slots: int, inherited: dict[int, tuple[int, int]]) -> set[int]:
        import fcntl
        import select

        # Both ends of an anonymous pipe have the same inode. An inherited
        # writer would prevent EOF when the controller dies before release.
        for fd, mode in ((self.reader, os.O_RDONLY), (self.writer, os.O_WRONLY)):
            _require(os.path.samestat(self.original, os.fstat(fd)) and not os.get_inheritable(fd))
            _require(fcntl.fcntl(fd, fcntl.F_GETFL) & (os.O_ACCMODE | os.O_PATH | os.O_NONBLOCK) == mode)
        name = str(self.reader)
        seen = False
        observed = set()
        with os.scandir(slots) as entries:
            for count, entry in enumerate(entries, 1):
                _require(count <= _MAX_FDS and _FD_NAME.fullmatch(entry.name) is not None)
                number = int(entry.name)
                _require(number not in observed)
                observed.add(number)
                try:
                    info = os.stat(entry.name, dir_fd=slots)
                except FileNotFoundError:
                    # The interpreter can close a transient import descriptor
                    # during startup. The gate itself must remain observable.
                    _require(entry.name != name)
                    continue
                # A socket inherited from another namespace can provide
                # connectivity that a local interface inventory cannot see.
                if stat.S_ISSOCK(info.st_mode):
                    _require(inherited.get(number) == _identity(info))
                if os.path.samestat(self.original, info):
                    _require(entry.name == name and not seen)
                    seen = True
        _require(seen)
        with ExitStack() as stack:
            fdinfo = _open_directory(stack, "fdinfo", parent=process)
            record = _FDINFO.fullmatch(_read_entry(fdinfo, name, _MAX_FDINFO))
            _require(record is not None and int(record[4]) == self.original.st_ino
                     and int(record[2], 8) & ~os.O_CLOEXEC == os.O_RDONLY)
        _require(os.path.samestat(self.original, os.stat(name, dir_fd=slots)))
        watcher = select.poll()
        watcher.register(self.reader, select.POLLIN)
        _require(not watcher.poll(0))
        return observed


def _check_descriptions(pid: int, pidfd: int, numbers: set[int] | tuple[int, ...]) -> None:
    """A second open of the same inode can have different rights, offsets or locks."""
    import select

    watcher = select.poll()
    watcher.register(pidfd, select.POLLIN)
    syscall = _syscall()
    for number in numbers:
        try:
            _require_same_file(syscall, watcher, pid=pid, slot=number, duplicate=number)
        except QemuStreamAttachmentError as exc:
            raise ContainmentRejected("Windows inspection file description could not be verified") from exc


def _check_waiting_files(
    process: int, slots: int, pid: int, pidfd: int, observed: set[int], *,
    inherited: dict[int, tuple[int, int]], reader: int, executable: int,
    assignment: AssignmentSource | None = None, writer_fd: int | None = None,
) -> None:
    """After the readiness pipe closes, a supervised guard has a fixed file table."""
    shared = {*inherited, reader, executable}
    _require(len(shared) == len(inherited) + 2 and min(shared) >= 3)
    _require(observed == {0, 1, 2, *shared})
    _require((assignment is None) == (writer_fd is None))
    if assignment is not None:
        _require(type(assignment) is AssignmentSource and type(writer_fd) is int)
        _require(assignment.fd != writer_fd and {assignment.fd, writer_fd} <= inherited.keys())
        assignment.recheck()
    with ExitStack() as stack:
        fdinfo = _open_directory(stack, "fdinfo", parent=process)
        null = os.stat(os.devnull, follow_symlinks=False)
        _require(stat.S_ISCHR(null.st_mode) and null.st_rdev == os.makedev(1, 3))
        for fd in observed:
            name = str(fd)
            info = os.stat(name, dir_fd=slots)
            # Socket fdinfo may include extra lines after the standard fields.
            raw = _read_entry(fdinfo, name, _MAX_FDINFO)
            assigned = assignment is not None and fd == assignment.fd
            header = ASSIGNMENT_FDINFO.fullmatch(raw) if assigned else _FDINFO.match(raw)
            _require(header is not None and int(header[4]) == info.st_ino)
            flags = int(header[2], 8)
            _require(bool(flags & os.O_CLOEXEC) == (fd == executable))
            if assigned:
                _require(assignment.matches(info) and _identity(info) == inherited[fd])
                _require(flags & (os.O_PATH | os.O_ACCMODE | os.O_NONBLOCK | os.O_APPEND) == os.O_RDONLY)
            elif fd == writer_fd:
                _require(stat.S_ISFIFO(info.st_mode) and _identity(info) == inherited[fd])
                _require(flags == os.O_WRONLY | os.O_NONBLOCK | os.O_APPEND)
            elif fd < 3:
                _require(os.path.samestat(null, info) and flags & (os.O_ACCMODE | os.O_PATH) == os.O_RDWR)
    _check_descriptions(pid, pidfd, shared)


@dataclass(frozen=True, slots=True)
class _OwnedChild:
    process: Popen[bytes]
    pidfd: int
    pid: int
    start_ticks: int
    inherited: dict[int, tuple[int, int]]
    executable: PinnedQemuExecutable | None
    retained: tuple[int, ...]

    def check(
        self, proc: int, *, gate: _ReleasePipe | None = None, namespace: PinnedNetworkNamespace | None = None,
    ) -> None:
        _require(self.process.pid == self.pid and self.process.returncode is None)
        with ExitStack() as stack:
            process = _open_directory(stack, str(self.pid), parent=proc)
            _require(_start_ticks(_read_entry(process, "stat", _MAX_STAT), self.pid) == self.start_ticks)
            slots = _open_directory(stack, "fd", parent=process)
            if gate is not None:
                observed = gate.check(process, slots, self.inherited)
                if self.executable is not None:
                    if namespace is None:
                        raise ContainmentRejected("The waiting guard requires a pinned network namespace")
                    _check_guard_scope(process, self.pid, namespace)
                    self.executable.recheck()
                    fd = self.executable.fd
                    _check_waiting_files(process, slots, self.pid, self.pidfd, observed,
                                         inherited=self.inherited, reader=gate.reader, executable=fd)
                    _require(os.path.samestat(os.fstat(fd), os.stat(str(fd), dir_fd=slots)))
            elif self.executable is not None and namespace is not None:
                _check_guard_scope(process, self.pid, namespace, waiting=False)
            for number, identity in self.inherited.items():
                _require(_identity(os.stat(str(number), dir_fd=slots)) == identity)
            if gate is None and self.executable is not None:
                # The controller closes its copies of the socket endpoints at
                # handoff. Only the storage slots remain pinned in both tables.
                for number in self.retained:
                    _require(_identity(os.fstat(number)) == self.inherited[number])
                _check_descriptions(self.pid, self.pidfd, self.retained)
        _require(_waitable(self.pidfd))

    def check_image(self, proc: int, spec: InspectionChild, budget: Budget) -> None:
        if self.executable is None:
            return
        self.executable.recheck()
        image = self.executable.facts
        expected = b"".join(value.encode("ascii") + b"\0" for value in (image.path, *spec.arguments))
        with ExitStack() as stack:
            process = _open_directory(stack, str(self.pid), parent=proc)
            _recheck_qemu_executable(process, image, budget)
            _require(_read_generation_argv(process, self.pid, self.start_ticks) == expected)


def _waitable(pidfd: int) -> bool:
    # Linux __WNOTHREAD excludes guards owned by a different controller thread.
    status = os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT | _WAIT_SAME_THREAD)
    return status is None


def _wait_guard_ready(fd: int, budget: Budget) -> None:
    """The guard finishes its policy checks and closes stdout before dispatch."""
    import select

    _require(stat.S_ISFIFO(os.fstat(fd).st_mode) and not os.get_inheritable(fd))
    os.set_blocking(fd, False)
    waiter = select.poll()
    waiter.register(fd, select.POLLIN)
    for expected in (b"R", b""):
        while True:
            budget.check()
            events = waiter.poll(min(50, max(0, int((budget.deadline - monotonic()) * 1000))))
            if events:
                _require(len(events) == 1 and events[0][0] == fd
                         and not events[0][1] & ~(select.POLLIN | select.POLLHUP))
                _require(os.read(fd, 2) == expected)
                break
    budget.check()


def _start(
    stack: ExitStack, proc: int, host: InspectionHost, spec: InspectionChild, journal: InspectionJournal,
    plan: InspectionPlan, budget: Budget, before_release: Callable[[], None], namespace: PinnedNetworkNamespace | None,
) -> _OwnedChild:
    from .qemu_native_launcher import _reap_owned_child, _retire_owned_child

    budget.check()
    plan.recheck_executables()
    profile = plan.profile
    retained = ((plan.tpm.pass_fds[1],) if spec is plan.tpm
                else (profile.code_fd, profile.vars_fd, profile.disk_fd))
    inherited = {fd: _identity(os.fstat(fd)) for fd in spec.pass_fds}
    _require(all(number in inherited for number in retained))
    with ExitStack() as gate:
        reader, writer = os.pipe2(os.O_CLOEXEC)
        gate.callback(os.close, writer)
        gate.callback(os.close, reader)
        pipe = _ReleasePipe(reader, writer, os.fstat(reader))
        child = host.start_guarded(spec, reader, budget)
        _require(isinstance(child, Popen) and child.returncode is None)
        if child.stdout is not None:
            gate.callback(child.stdout.close)
        try:
            pidfd = os.pidfd_open(child.pid, 0)
            stack.callback(os.close, pidfd)
            alive = _waitable(pidfd)
        except OSError as exc:
            # No release byte was sent. Closing the writer aborts a blocked
            # guard without ever signalling an unverified numeric PID.
            gate.close()
            _reap_owned_child(child)
            raise RecoveryRequired("Could not pin the Windows inspection guard") from exc
        if not alive:
            _reap_owned_child(child)
            raise ContainmentRejected("Windows inspection guard exited before authorization")
        stack.callback(_retire_owned_child, child, pidfd)
        if spec.executable is not None:
            _require(child.stdout is not None)
            _wait_guard_ready(child.stdout.fileno(), budget)
        with ExitStack() as handles:
            process = _open_directory(handles, str(child.pid), parent=proc)
            ticks = _start_ticks(_read_entry(process, "stat", _MAX_STAT), child.pid)
        owned = _OwnedChild(child, pidfd, child.pid, ticks, inherited, spec.executable, retained)
        owned.check(proc, gate=pipe, namespace=namespace)
        journal.publish(spec.role + ".json", {
            "schema_version": 1, "kind": "windows-guard-intent", "role": spec.role,
            "run_id": budget.run_id, "claim_sha256": plan.claim_sha256, "boot_id": _boot_id(proc),
            "pid": child.pid, "start_ticks": ticks,
            "arguments_sha256": guard_arguments_sha256(spec.arguments),
        }, budget)
        before_release()
        if spec.executable is not None:
            _require(host.verify_waiting(spec, child.pid, budget))
        journal.check()
        owned.check(proc, gate=pipe, namespace=namespace)
        plan.recheck_executables()
        budget.check()
        _require(os.write(writer, b"1") == 1)
    return owned


def _verify_retired(host: InspectionHost, plan: InspectionPlan) -> None:
    # This check also runs on timeout, cancellation and partial startup.
    cleanup = Budget(plan.run_id, monotonic() + 5)
    try:
        _require(host.verify_retired(plan, cleanup))
        cleanup.check()
    except Exception as exc:
        raise RecoveryRequired("Windows inspection scope retirement is unconfirmed") from exc


def _inspect(
    proc: int, host: InspectionHost, plan: InspectionPlan, journal: InspectionJournal, claim: RestoredFiles,
    controller: socket.socket, monitor: socket.socket, link: socket.socket, control: socket.socket, budget: Budget,
    original: OriginalChannels | None,
) -> None:
    from .qemu_native_launcher import _wait_child_clean_exit

    controller_id = _channel(controller.fileno())
    _require(controller_id[1] == plan.channel_inodes[0])
    namespace = None if original is None else original.namespace
    storage = None
    if plan.qemu.executable is not None:
        _require(namespace is not None)
        p = plan.profile
        storage = InspectionStorage(p.code_fd, p.vars_fd, p.disk_fd, claim.state_fd)

    def check_control() -> None:
        _require(_identity(os.fstat(controller.fileno())) == controller_id)
        if plan.qemu.executable is not None and namespace is not None:
            _check_network(namespace, budget)

    def before_tpm() -> None:
        claim.recheck()
        check_control()
        _require(_channel(control.fileno())[1] == plan.channel_inodes[3])

    with ExitStack() as guards:
        before_tpm()
        tpm = _start(guards, proc, host, plan.tpm, journal, plan, budget, before_tpm, namespace)
        control.close()

        def before_qemu() -> None:
            claim.recheck_files()
            check_control()
            _require(_channel(monitor.fileno())[1] == plan.channel_inodes[1])
            _require(_channel(link.fileno())[1] == plan.channel_inodes[2])
            tpm.check(proc, namespace=namespace)

        before_qemu()
        qemu = _start(guards, proc, host, plan.qemu, journal, plan, budget, before_qemu, namespace)
        monitor.close()
        link.close()

        previous: InspectionChannels | None = None

        def check_live() -> None:
            nonlocal previous
            budget.check()
            journal.check()
            tpm.check(proc)
            qemu.check(proc)
            check_control()
            _require(host.verify_live(plan, qemu.pid, tpm.pid, budget))
            qemu.check_image(proc, plan.qemu, budget)
            tpm.check_image(proc, plan.tpm, budget)
            if original is not None:
                current = inspect_windows_channels(
                    controller=controller, qemu_pid=qemu.pid, tpm_pid=tpm.pid,
                    monitor_fd=plan.profile.monitor_fd, link_fd=plan.profile.tpm_fd, control_fd=plan.tpm.pass_fds[0],
                    expected_inodes=plan.channel_inodes, namespace=original.namespace, budget=budget, operator_authorized=True,
                    verify_threads=plan.qemu.executable is not None,
                    profiles=original.profiles, storage=storage,
                )
                original.check(current, previous)
                previous = current
            qemu.check_image(proc, plan.qemu, budget)
            tpm.check_image(proc, plan.tpm, budget)
            check_control()
            tpm.check(proc)
            qemu.check(proc)
            claim.recheck_files()
            journal.check()
            budget.check()

        check_live()
        with open_restored_monitor(
            controller, profile=plan.profile, expected_version=plan.expected_version, budget=budget,
            operator_authorized=True,
        ) as qmp:
            status = qmp.query_status(budget)
            _require(not status.running and status.status == "prelaunch")
            check_live()
            qmp.request_quit(budget)
        for owned in (qemu, tpm):
            _wait_child_clean_exit(owned.process, owned.pidfd, owned.pid, budget)


def inspect_paused_restore(
    state: str, deployment: Path, deployment_sha256: str, snapshot_sha256: str, *,
    registry: Path, journal: Path, code_fd: int, expected_version: tuple[int, int, int],
    budget: Budget, host: InspectionHost, operator_authorized: bool,
    provider_pins: WindowsProviderPins | None = None, expected_namespace: NetworkNamespaceIdentity | None = None,
    expected_provider_sha256: str | None = None, verify_scripted_channels: bool = False,
    profiles: tuple[str, str] | None = None, resources: InspectionResources | None = None,
    trial: StudyTrialPin | None = None, inspection_policy: LinuxInspectionPolicy | None = None,
) -> dict[str, object]:
    """Consume one restore for a prelaunch inspection. Never continue the CPU or retire the UUID."""
    require_operator()
    _check_budget(budget)
    _require(operator_authorized)
    _require(_native_abi() and hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD")
             and hasattr(signal, "pidfd_send_signal") and signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL)
    _require(type(expected_version) is tuple and len(expected_version) == 3 and all(
        type(part) is int and 0 <= part < 2**63 for part in expected_version
    ))
    kind = getattr(host, "kind", None)
    _require(type(kind) is str and kind in ("supervised", "scripted") and all(
        callable(getattr(host, name, None)) for name in ("preflight", "start_guarded", "verify_live", "verify_retired")
    ))
    _require(type(verify_scripted_channels) is bool)
    _require(trial is None or (type(trial) is StudyTrialPin and kind == "supervised"
                               and expected_provider_sha256 is not None))
    _require((kind == "supervised" and type(provider_pins) is WindowsProviderPins
              and type(expected_namespace) is NetworkNamespaceIdentity)
             or (kind == "scripted" and provider_pins is None and expected_namespace is None
                 and profiles is None and resources is None and expected_provider_sha256 is None))
    policy_sha256 = None
    if inspection_policy is not None:
        _require(kind == "supervised" and type(inspection_policy) is LinuxInspectionPolicy)
        _require(type(expected_provider_sha256) is str and expected_provider_sha256 == inspection_policy.provider_sha256
                 and expected_namespace == inspection_policy.namespace
                 and type(profiles) is tuple and profiles == (inspection_policy.qemu_profile, inspection_policy.swtpm_profile)
                 and type(resources) is InspectionResources and resources.capacity == inspection_policy.capacity
                 and resources.namespace.identity == inspection_policy.namespace)
        policy_sha256 = inspection_policy.inspection_policy_sha256
    if kind == "supervised":
        _require(callable(getattr(host, "verify_waiting", None)))
        require_inspection_groups()
    with ExitStack() as stack:
        proc = _open_directory(stack, "/proc")
        _require_procfs(proc)
        _require_caller_pid_namespace(proc)
        provider = None if provider_pins is None else stack.enter_context(open_windows_provider(provider_pins, budget))
        if expected_provider_sha256 is not None:
            _require(type(expected_provider_sha256) is str and provider is not None
                     and expected_provider_sha256 == provider.provider_sha256)
        trial_claim = None
        if trial is not None:
            trial_claim = trial.prepare_claim(
                state, deployment_sha256, snapshot_sha256, provider.provider_sha256, budget.run_id,
            )
            budget.check()
        log = InspectionJournal.open(stack, journal, state, registry)
        controller, monitor = socket.socketpair(socket.AF_UNIX)
        stack.enter_context(controller)
        stack.enter_context(monitor)
        control, link = socket.socketpair(socket.AF_UNIX)
        stack.enter_context(control)
        stack.enter_context(link)
        original = None
        if kind == "supervised" or verify_scripted_channels:
            namespace = stack.enter_context(pin_network_namespace(expected=expected_namespace))
            if kind == "supervised":
                _check_network(namespace, budget)
            original = OriginalChannels.observe(
                namespace, controller, monitor, link, control, budget,
                operator_authorized=operator_authorized, profiles=profiles,
            )
        claim = stack.enter_context(claim_restored_files(
            state, deployment, deployment_sha256, snapshot_sha256, registry=registry, code_fd=code_fd,
            monitor_fd=monitor.fileno(), tpm_fd=link.fileno(), budget=budget, resources=resources, trial=trial_claim,
        ))
        binding = {
            "schema_version": 1, "run_id": budget.run_id, "claim_sha256": claim.claim_sha256,
            "vm_uuid": claim.profile.vm_uuid, "deployment_sha256": deployment_sha256,
            "snapshot_sha256": snapshot_sha256, "qemu_version": list(expected_version), "provider_kind": kind,
        }
        if provider is not None:
            provider.recheck()
            binding.update(schema_version=2, provider_sha256=provider.provider_sha256)
        if trial_claim is not None:
            binding.update(schema_version=3, trial_sha256=trial_claim.trial_sha256)
        if policy_sha256 is not None:
            binding.update(schema_version=4, inspection_policy_sha256=policy_sha256)
        log.publish("claim.json", {**binding, "kind": "windows-paused-claim"}, budget)
        plan = _plan(claim, budget.run_id, controller.fileno(), control.fileno(), expected_version,
                     provider, policy_sha256, log.digests["claim.json"])
        stage = Budget(budget.run_id, min(budget.deadline, monotonic() + 60), budget.cancellation)
        stage.check()
        # A supervisor can reserve resources before returning its preflight decision.
        # Unwind any child guards before checking the scope, while the claim is still held.
        try:
            _require(host.preflight(plan, stage))
            stage.check()
            log.check()
            _inspect(proc, host, plan, log, claim, controller, monitor, link, control, stage, original)
        finally:
            _verify_retired(host, plan)
        stage.check()
        claim.verify_stopped(deployment, deployment_sha256, snapshot_sha256)
        if provider is not None:
            provider.recheck()
            if original is None:
                raise ContainmentRejected("A supervised inspection requires private channels")
            _check_network(original.namespace, budget)
        result = {
            **binding, "kind": "windows-paused-inspection", "status": "prelaunch",
            "records_sha256": log.digests.copy(),
            "resumed": False, "quit_acknowledged": True, "qemu_exit": 0, "swtpm_exit": 0,
            "unchanged": True, "reservation_retired": False, "reusable": False, "execution_allowed": False,
        }
        claim.recheck_files()
        log.publish("result.json", result, budget)
        # A rename may be visible even if sync or readback failed. Only the
        # returned receipt can confirm this publication to the caller.
        claim.recheck_files()
        log.check()
        budget.check()
        return {**result, "ok": True, "result_sha256": log.digests["result.json"]}
