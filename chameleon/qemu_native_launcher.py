# SPDX-License-Identifier: GPL-3.0-or-later
"""Launch owned diskless QEMU guests for the managed private Ethernet provider."""

import os
import re
import select
import signal
import socket
import stat
import subprocess
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
from math import ceil, inf
from threading import get_native_id
from time import monotonic

from .apparmor_label import _APPARMOR_NAME
from .boot_artifacts import MAX_BOOT_ARTIFACT_BYTES, BootArtifactsPolicy, _PinnedBootArtifacts
from .connected_qemu_runtime import _require_caller_pid_namespace, _thread_ids
from .console_capture import LogIdentity, MAX_CONSOLE_BYTES
from .controller import Budget, ContainmentRejected, RecoveryRequired
from .host_link_identity import PinnedNetworkNamespace, _open_directory, _read_entry
from .link_topology import NetworkNamespaceIdentity
from .network_attribution import NetworkAttributor, NetworkEnvironmentBindings
from .network_environment import MAX_MACHINES
from .network_ethernet import EthernetPort
from .qemu_batch_journal import (
    BatchGeneration, BatchIntent, BatchMember, BatchMemberState, BatchOperation, BatchOwner, BatchPhase, QemuBatchJournal,
)
from .qemu_descriptor_capacity import require_native_qemu_descriptor_capacity
from .qemu_direct_launch import build_direct_qemu_argv
from .qemu_dns_environment import QemuDnsPortCandidate
from .qemu_dns_session import QemuDnsPortEnrollment
from .qemu_exec_guard import require_qemu_guard_preflight, spawn_guarded_qemu
from .qemu_guard_identity import (
    _WAIT_SAME_THREAD, _require_apparmor, _require_guest_namespace, _require_no_launch_capabilities,
    read_qemu_guard_identity, require_current_qemu_guard_identity,
)
from .qemu_guard_retirement import _require_initial_pid_namespace, _require_recoverable_scope
from .qemu_executable import PinnedQemuExecutable, QemuExecutableFacts, _recheck_qemu_executable, open_qemu_launch_executable
from .qemu_executable_version import require_qemu_executable_profile
from .qemu_kvm import require_kvm_api
from .qemu_launch_inputs import open_qemu_boot_inputs
from .qemu_managed_batch import (
    ManagedQemuEthernetBatch, QemuEthernetBatchProvider, QemuPausedStartFailure, QemuPausedStartStage, StartedBatchPort,
)
from .qemu_native_firmware import (
    NativeQemuFirmware, PinnedNativeQemuFirmware, open_native_qemu_firmware, require_native_linux_boot_image,
)
from .qemu_native_state import NativeQemuStateEnrollment, NativeQemuStateLease, open_native_qemu_state
from .qemu_qmp_provider import QemuLaunchedGuest, open_qmp_ethernet_batch_provider
from .qemu_runtime import _MAX_ARGV, _MAX_STAT, _MAX_STATUS, QemuProcessPolicy, QemuRuntimeError, _check_status, _start_ticks
from .qemu_stream_launch import (
    NativeQemuBinding, QemuStreamLaunchError, QemuStreamLaunchProfile, _DEFAULT_NATIVE_QEMU_VERSION,
    _NATIVE_BOOT_COMMAND_LINES, _native_qemu_machine, _stream_binding_is_supported,
)
from .qemu_transport_preflight import require_native_transport_access
from .route_netlink import require_loopback_only
from .tap_descriptor import _native_abi
from .unix_diag_capability import hold_unix_diag_capability
from .virtualization import LabBinding, _MAX_MEMORY_KIB, _MAX_VCPUS, _QEMU_EMULATOR, _is_canonical_executable_path


_DIGEST = re.compile(r"[0-9a-f]{64}")
_CLEANUP_SECONDS = 5
_CHECK_INTERVAL_SECONDS = 0.025


def _integer(value: object, minimum: int, maximum: int) -> bool:
    return type(value) is int and minimum <= value <= maximum


@dataclass(frozen=True, slots=True)
class NativeQemuGuest:
    """Dedicated guest identity, reviewed diskless boot bytes and device settings."""

    binding: LabBinding | NativeQemuBinding
    port: EthernetPort
    boot_artifacts: BootArtifactsPolicy
    kernel_cmdline: str
    vcpus: int
    memory_mib: int
    pci_slot: int
    initrd_bytes: int | None = None

    def __post_init__(self) -> None:
        if (
            not _stream_binding_is_supported(self.binding, None) or type(self.port) is not EthernetPort
            or type(self.boot_artifacts) is not BootArtifactsPolicy
            or type(self.kernel_cmdline) is not str or self.kernel_cmdline not in _NATIVE_BOOT_COMMAND_LINES
            or not _integer(self.vcpus, 1, _MAX_VCPUS)
            or not _integer(self.memory_mib, 128, _MAX_MEMORY_KIB // 1024)
            or not _integer(self.pci_slot, 1, 30)
            or (self.initrd_bytes is not None and not _integer(self.initrd_bytes, 1, MAX_BOOT_ARTIFACT_BYTES - 1))
        ):
            raise ContainmentRejected("Native QEMU guest enrollment differs from the reviewed diskless profile")


@dataclass(frozen=True, slots=True)
class NativeQemuLaunchPolicy:
    """Operator-enrolled host identity, confinement and aggregate resource limits."""

    executable_sha256: str
    uid: int
    apparmor_profile: str
    serial_limit_bytes: int
    max_vcpus: int
    max_memory_mib: int
    qemu_version: tuple[int, int, int] = _DEFAULT_NATIVE_QEMU_VERSION
    firmware: NativeQemuFirmware | None = None
    executable_path: str = _QEMU_EMULATOR

    def __post_init__(self) -> None:
        if type(self.apparmor_profile) is not str or _APPARMOR_NAME.fullmatch(self.apparmor_profile) is None:
            raise ContainmentRejected(
                "Native QEMU AppArmor profile names must start with 'chameleon-' followed by "
                "1 to 83 ASCII letters, digits, dots, underscores or hyphens"
            )
        if (
            type(self.executable_sha256) is not str or _DIGEST.fullmatch(self.executable_sha256) is None
            or not _integer(self.uid, 1, 2**32 - 2)
            or not _integer(self.serial_limit_bytes, 1, MAX_CONSOLE_BYTES)
            or not _integer(self.max_vcpus, 1, MAX_MACHINES * _MAX_VCPUS)
            or not _integer(self.max_memory_mib, 128, MAX_MACHINES * (_MAX_MEMORY_KIB // 1024))
            or (self.firmware is not None and type(self.firmware) is not NativeQemuFirmware)
        ):
            raise ContainmentRejected("Native QEMU launch policy requires an enrolled identity and bounded resources")
        if not _is_canonical_executable_path(self.executable_path):
            raise ContainmentRejected("Native QEMU launch policy requires a canonical absolute executable path")
        try:
            _native_qemu_machine(self.qemu_version)
        except QemuStreamLaunchError as exc:
            raise ContainmentRejected("Native QEMU launch policy requires a reviewed exact emulator version") from exc


@dataclass(frozen=True, slots=True)
class NativeQemuExit:
    """A clean, naturally exited direct QEMU child under its original lease."""

    owner: BatchOwner
    generation: BatchGeneration


@dataclass(frozen=True, slots=True)
class _OwnedNativeQemuChild:
    identity: NativeQemuExit
    child: subprocess.Popen[bytes]
    pidfd: int


class NativeQemuEthernetBatch(ManagedQemuEthernetBatch):
    """Managed batch with natural exit observations for its retained children."""

    def __init__(
        self, lease: NativeQemuStateLease, provider: QemuEthernetBatchProvider,
        environments: tuple[NetworkEnvironmentBindings, ...], namespace: PinnedNetworkNamespace,
        children: dict[str, dict[BatchOwner, _OwnedNativeQemuChild]], *, policy: NativeQemuLaunchPolicy,
        prepare_inputs: Callable[[Budget], AbstractContextManager[None]], recovery_only: bool,
    ) -> None:
        super().__init__(lease.journal, provider, environments, recovery_only=recovery_only, native_guard_required=True)
        self._lease = lease
        self._namespace = namespace
        self._launch_policy = policy
        self._prepare_inputs = prepare_inputs
        self._children = children
        self._clean_exits: set[NativeQemuExit] = set()
        self._active = True

    def _prepare_launch(self, namespace: PinnedNetworkNamespace, budget: Budget) -> AbstractContextManager[None]:
        budget.check()
        if not self._active:
            raise RecoveryRequired("The native QEMU batch scope has closed")
        if self._recovery_only:
            raise RecoveryRequired("Native QEMU launch readiness requires a startup lease")
        if namespace is not self._namespace:
            raise ContainmentRejected("Native QEMU launch requires the original enrolled network namespace pin")
        self._lease.recheck()
        self._journal.require_idle_launch_storage()
        require_qemu_guard_preflight(
            source_uid=self._launch_policy.uid, serial_limit_bytes=self._launch_policy.serial_limit_bytes,
        )
        _require_native_launch(self._namespace, self._launch_policy, budget)
        require_current_qemu_guard_identity(self._namespace, budget)
        require_kvm_api(self._namespace, uid=self._launch_policy.uid, budget=budget)
        return self._prepare_inputs(budget)

    def check_launch_ready(self, *, budget: Budget) -> None:
        """Check the idle deployment's prerequisites under its original lease."""
        with self._prepare_launch(self._namespace, budget):
            budget.check()

    def _verify_finished_run(self, budget: Budget) -> None:
        if not self._active:
            raise RecoveryRequired("Native QEMU retirement requires its original state lease")
        try:
            self._lease.recheck()
            self._namespace.recheck()
            self._journal.require_finished_run(budget.run_id, native_namespace=self._namespace.identity)
            self._namespace.recheck()
            self._lease.recheck()
        except (OSError, ValueError) as exc:
            raise RecoveryRequired("Native QEMU cleanup requires the original namespace and state lease") from exc
        budget.check()

    def _verify_retired_environment(self, budget: Budget) -> NetworkNamespaceIdentity:
        budget.check()
        if not self._active:
            raise RecoveryRequired("Native QEMU retirement requires its original state lease")
        try:
            self._lease.recheck()
            self._namespace.recheck()
            observed = self._namespace.identity
            recorded = self._journal.native_namespace(budget.run_id)
            original_boot = recorded.boot_id if recorded is not None else self._journal.states(budget.run_id)[0].owner.boot_id
            if original_boot != observed.boot_id:
                raise RecoveryRequired("Native QEMU retirement requires its original host boot")
            if recorded is not None and recorded != observed:
                raise RecoveryRequired("Native QEMU retirement requires its original network namespace")
            require_loopback_only(deadline=budget.deadline)
            self._namespace.recheck()
            self._lease.recheck()
        except (OSError, ValueError) as exc:
            raise RecoveryRequired("Native QEMU retirement requires a verified loopback-only network namespace") from exc
        budget.check()
        return observed

    def active_run_id(self) -> str | None:
        """Read the current run under its original state lease."""
        if not self._active:
            raise RecoveryRequired("The native QEMU batch scope has closed")
        self._lease.recheck()
        return self._journal.active_run_id()

    def _running_roster(self, budget: Budget) -> tuple[BatchMemberState, ...]:
        budget.check()
        if self.active_run_id() != budget.run_id:
            raise RecoveryRequired("Native QEMU exit proof requires the exact active run")
        self._namespace.recheck()
        states = self._journal.states(budget.run_id)
        children = self._children.get(budget.run_id, {})
        if (
            {state.owner for state in states} != children.keys()
            or any(
                state.phase is not BatchPhase.RUNNING or state.pending is not None or state.generation is None
                or state.owner.boot_id != self._namespace.identity.boot_id
                or children[state.owner].identity != NativeQemuExit(state.owner, state.generation)
                for state in states
            )
        ):
            raise RecoveryRequired("Native QEMU exit proof requires all original guests acknowledged running with no pending mutation")
        return states

    def require_clean_exits(self, *, budget: Budget) -> tuple[NativeQemuExit, ...]:
        """Wait for all acknowledged children to exit zero before a managed stop.

        The original child descriptors remain owned in this scope. This check
        only observes and reaps those children. Guest outcomes and collection
        integrity still require their own evidence.
        """
        if self._recovery_only:
            raise RecoveryRequired("A native recovery scope cannot prove natural guest exits")
        if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf:
            raise ValueError("Native QEMU exit proof requires a finite stage budget")
        before = self._running_roster(budget)
        receipts = []
        for state in before:
            owned = self._children[budget.run_id][state.owner]
            if owned.identity not in self._clean_exits:
                _wait_owned_clean_exit(owned, budget)
                self._clean_exits.add(owned.identity)
            receipts.append(owned.identity)
        if self._running_roster(budget) != before:
            raise RecoveryRequired("The native QEMU run changed during exit observation")
        budget.check()
        return tuple(receipts)

    def record_dns_packet_publication(
        self, run_id: str, exits: tuple[NativeQemuExit, ...], *, enrollment_sha256: str,
        manifest_sha256: str, directory_device: int, directory_inode: int,
    ) -> None:
        """Bind the staged DNS packet to its reviewed enrollment and clean exits."""
        if not self._active or self._recovery_only or not exits or set(exits) != self._clean_exits:
            raise RecoveryRequired("DNS packet publication requires the original native clean exit observations")
        self._namespace.recheck()
        self._lease.journal.record_dns_packet_publication(
            run_id, manifest_sha256=manifest_sha256, directory_device=directory_device, directory_inode=directory_inode,
            generations=tuple((entry.owner, entry.generation) for entry in exits), enrollment_sha256=enrollment_sha256,
            native_namespace=self._namespace.identity,
        )

    def record_isolation_packet_publication(
        self, run_id: str, exits: tuple[NativeQemuExit, ...], *, enrollment_sha256: str,
        manifest_sha256: str, directory_device: int, directory_inode: int,
    ) -> None:
        """Bind the verified isolation result while the original native lease is held."""
        if not self._active or self._recovery_only or not exits or set(exits) != self._clean_exits:
            raise RecoveryRequired("Isolation packet publication requires the original native clean exit observations")
        self._namespace.recheck()
        self._lease.journal.record_isolation_packet_publication(
            run_id, manifest_sha256=manifest_sha256, directory_device=directory_device, directory_inode=directory_inode,
            generations=tuple((entry.owner, entry.generation) for entry in exits), enrollment_sha256=enrollment_sha256,
            native_namespace=self._namespace.identity,
        )

    def record_udp_batch_packet_publication(
        self, run_id: str, exits: tuple[NativeQemuExit, ...], *, enrollment_sha256: str,
        manifest_sha256: str, directory_device: int, directory_inode: int,
    ) -> None:
        """Bind the retained UDP batch to its observed clean exits under the native lease."""
        if not self._active or self._recovery_only or not exits or set(exits) != self._clean_exits:
            raise RecoveryRequired("UDP batch packet publication requires the original native clean exit observations")
        self._namespace.recheck()
        self._lease.journal.record_udp_batch_packet_publication(
            run_id, manifest_sha256=manifest_sha256, directory_device=directory_device, directory_inode=directory_inode,
            generations=tuple((entry.owner, entry.generation) for entry in exits), enrollment_sha256=enrollment_sha256,
            native_namespace=self._namespace.identity,
        )

    def record_udp_probe_packet_publication(
        self, run_id: str, exits: tuple[NativeQemuExit, ...], *, enrollment_sha256: str,
        manifest_sha256: str, directory_device: int, directory_inode: int,
    ) -> None:
        """Bind the single UDP pair's packet to its two original clean exits under the native lease."""
        if not self._active or self._recovery_only or len(exits) != 2 or set(exits) != self._clean_exits:
            raise RecoveryRequired("UDP probe packet publication requires the original native clean exit observations")
        self._namespace.recheck()
        self._lease.journal.record_udp_probe_packet_publication(
            run_id, manifest_sha256=manifest_sha256, directory_device=directory_device, directory_inode=directory_inode,
            generations=tuple((entry.owner, entry.generation) for entry in exits), enrollment_sha256=enrollment_sha256,
            native_namespace=self._namespace.identity,
        )


def _require_native_launch(namespace: PinnedNetworkNamespace, policy: NativeQemuLaunchPolicy, budget: Budget) -> None:
    budget.check()
    if (
        not _native_abi() or not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal")
        or not hasattr(os, "waitid") or not hasattr(os, "P_PIDFD")
        or not hasattr(os, "pipe2") or not hasattr(select, "poll") or os.getresuid() != (policy.uid,) * 3
    ):
        raise ContainmentRejected("Direct QEMU launch requires the enrolled unprivileged Linux process and pidfds")
    if signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL:
        raise ContainmentRejected("Direct QEMU launch requires the default Linux child exit disposition")
    namespace.recheck()
    require_loopback_only(deadline=budget.deadline)
    namespace.recheck()
    proc = namespace._proc_fd
    _require_caller_pid_namespace(proc)
    with ExitStack() as stack:
        caller = _open_directory(stack, str(os.getpid()), parent=proc)
        tasks = _open_directory(stack, "task", parent=caller)
        thread = _open_directory(stack, str(get_native_id()), parent=tasks)
        _require_apparmor(stack, thread, policy.apparmor_profile)
        status = _read_entry(thread, "status", _MAX_STATUS)
        _require_no_launch_capabilities(status)
        _require_recoverable_scope(stack, proc, thread, status)
    # This is a read-only check of already available kernel support.
    with hold_unix_diag_capability(namespace) as capability:
        capability.recheck()
    budget.check()


def _check_serial(serial_fd: int, uid: int) -> LogIdentity:
    import fcntl

    if not _integer(serial_fd, 3, 2**31 - 1):
        raise ContainmentRejected("Native QEMU requires the enrolled output-only serial descriptor")
    info = os.fstat(serial_fd)
    flags = fcntl.fcntl(serial_fd, fcntl.F_GETFL)
    if (
        not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
        or info.st_nlink != 1 or info.st_uid != uid or info.st_size != 0
        or flags & os.O_ACCMODE != os.O_WRONLY or not flags & os.O_APPEND
        or os.get_inheritable(serial_fd)
    ):
        raise ContainmentRejected("Native QEMU serial must be an empty, owned, write-only append file")
    return LogIdentity(info.st_dev, info.st_ino)


def _require_confined_threads(process: int, pid: int, policy: NativeQemuLaunchPolicy, budget: Budget) -> None:
    with ExitStack() as stack:
        tasks = _open_directory(stack, "task", parent=process)
        tids = _thread_ids(tasks, pid)
        for tid in tids:
            budget.check()
            task = _open_directory(stack, str(tid), parent=tasks)
            start = _start_ticks(_read_entry(task, "stat", _MAX_STAT), tid)
            _check_status(
                _read_entry(task, "status", _MAX_STATUS), tid, QemuProcessPolicy(policy.uid),
                tgid=pid, thread_count=len(tids), require_no_permitted_caps=True,
            )
            _require_apparmor(stack, task, policy.apparmor_profile)
            if _start_ticks(_read_entry(task, "stat", _MAX_STAT), tid) != start:
                raise QemuRuntimeError("The direct QEMU thread changed generation during confinement inspection")
        if tids != _thread_ids(tasks, pid):
            raise QemuRuntimeError("The direct QEMU thread inventory changed during confinement inspection")


def _await_confined_qemu(
    child: subprocess.Popen[bytes], pidfd: int, process: int, expected_argv: bytes,
    executable: QemuExecutableFacts, policy: NativeQemuLaunchPolicy, namespace: PinnedNetworkNamespace, budget: Budget,
) -> BatchGeneration:
    """Allow the guard to exec and QEMU to install confinement while CPUs are paused."""
    watcher = select.poll()
    watcher.register(pidfd, select.POLLIN)
    while True:
        budget.check()
        if watcher.poll(0):
            raise ContainmentRejected("The owned QEMU process exited during paused startup")
        raw = _read_entry(process, "cmdline", _MAX_ARGV)
        if raw == expected_argv:
            ticks = _start_ticks(_read_entry(process, "stat", _MAX_STAT), child.pid)
            generation = BatchGeneration(child.pid, ticks, sha256(raw).hexdigest())
            _recheck_qemu_executable(process, executable, budget)
            try:
                _require_confined_threads(process, child.pid, policy, budget)
            except (FileNotFoundError, QemuRuntimeError):
                # QEMU can still be installing its sandbox or creating worker threads.
                pass
            else:
                namespace.recheck()
                _require_guest_namespace(process, namespace)
                require_loopback_only(deadline=budget.deadline)
                _require_guest_namespace(process, namespace)
                namespace.recheck()
                if (
                    _start_ticks(_read_entry(process, "stat", _MAX_STAT), child.pid) != generation.start_ticks
                    or _read_entry(process, "cmdline", _MAX_ARGV) != raw or watcher.poll(0)
                ):
                    raise ContainmentRejected("The owned QEMU generation changed during paused startup")
                budget.check()
                return generation
        delay = min(budget.deadline - monotonic(), _CHECK_INTERVAL_SECONDS)
        if delay > 0 and watcher.poll(ceil(delay * 1000)):
            raise ContainmentRejected("The owned QEMU process exited during paused startup")


def _reap_owned_child(child: subprocess.Popen[bytes]) -> None:
    try:
        child.wait(timeout=_CLEANUP_SECONDS)
    except subprocess.TimeoutExpired as exc:
        raise RecoveryRequired("The owned direct QEMU child could not be reaped within its cleanup budget") from exc


def _wait_owned_clean_exit(owned: _OwnedNativeQemuChild, budget: Budget) -> None:
    _wait_child_clean_exit(owned.child, owned.pidfd, owned.identity.generation.pid, budget)


def _wait_child_clean_exit(child: subprocess.Popen[bytes], pidfd: int, expected_pid: int, budget: Budget) -> None:
    _wait_child_exit_status(child, pidfd, expected_pid, budget, expected_status=0)


def _wait_child_exit_status(
    child: subprocess.Popen[bytes], pidfd: int, expected_pid: int, budget: Budget, *, expected_status: int,
) -> None:
    if child.pid != expected_pid:
        raise RecoveryRequired("The retained native QEMU child differs from its process generation")
    try:
        watcher = select.poll()
        watcher.register(pidfd, select.POLLIN)
        while True:
            budget.check()
            remaining = budget.deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError("The native QEMU exit deadline elapsed")
            events = watcher.poll(ceil(min(remaining, _CHECK_INTERVAL_SECONDS) * 1000))
            budget.check()
            if events:
                break
        if len(events) != 1 or events[0][0] != pidfd or events[0][1] != select.POLLIN:
            raise RecoveryRequired("The retained native QEMU pidfd returned an unexpected exit event")
        # Popen.wait() can report a synthetic zero after an ECHILD. Positively
        # observe the still-waitable child's kernel status before reaping it.
        event = os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT | _WAIT_SAME_THREAD)
    except TimeoutError:
        raise
    except OSError as exc:
        raise RecoveryRequired("The retained native QEMU child could not confirm its exit") from exc
    if (
        event is None or event.si_pid != expected_pid or event.si_signo != signal.SIGCHLD
        or event.si_code != os.CLD_EXITED or event.si_status != expected_status
    ):
        if expected_status == 0:
            raise RecoveryRequired("The retained native QEMU child did not exit normally with status zero")
        raise RecoveryRequired("The retained direct child did not exit normally with the required status")
    budget.check()
    remaining = budget.deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("The native QEMU exit deadline elapsed")
    try:
        code = child.wait(timeout=min(remaining, _CLEANUP_SECONDS))
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError("The native QEMU child could not be reaped within the exit deadline") from exc
    except OSError as exc:
        raise RecoveryRequired("The retained native QEMU child could not be reaped") from exc
    if type(code) is not int or code != expected_status:
        if expected_status == 0:
            raise RecoveryRequired("The native QEMU child reap differs from the observed clean exit")
        raise RecoveryRequired("The direct child reap differs from the observed exit")


def _retire_owned_child(child: subprocess.Popen[bytes], pidfd: int) -> None:
    """Release only the direct child created by this launcher."""
    if child.poll() is None:
        try:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
        except ProcessLookupError:
            pass
    _reap_owned_child(child)


@contextmanager
def _open_direct_qemu_guest(
    intent: BatchIntent, *, journal: QemuBatchJournal, guest: NativeQemuGuest, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, serial_fd: int, budget: Budget, executable: PinnedQemuExecutable,
    boot: _PinnedBootArtifacts, firmware: PinnedNativeQemuFirmware,
    retain_child: Callable[[_OwnedNativeQemuChild], None] | None = None,
    startup_stage: Callable[[QemuPausedStartStage], None] | None = None,
) -> Iterator[QemuLaunchedGuest]:
    """Prepare one guest, then consume its durable launch claim at guard spawn."""
    owner = intent.owner
    if (
        intent.operation is not BatchOperation.START_PAUSED or owner.run_id != budget.run_id
        or owner.boot_id != namespace.identity.boot_id
        or (owner.member.instance_id, owner.member.machine_id, owner.member.domain_uuid)
        != (guest.port.instance_id, guest.port.attachment.machine_id, guest.binding.domain_uuid)
    ):
        raise ContainmentRejected("The native QEMU launch differs from the original batch owner")
    if executable.facts.path != policy.executable_path:
        raise ContainmentRejected("The pinned QEMU executable differs from the enrolled path")
    _require_native_launch(namespace, policy, budget)
    serial_identity = _check_serial(serial_fd, policy.uid)
    kernel_fd, initrd_fd = boot.kernel_fd, boot.initrd_fd
    with ExitStack() as handles:
        broker, ethernet_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        handles.enter_context(broker)
        handles.enter_context(ethernet_child)
        monitor, monitor_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        handles.enter_context(monitor)
        handles.enter_context(monitor_child)
        profile = QemuStreamLaunchProfile(
            binding=guest.binding, domain_name=f"chameleon-{owner.launch_id}", active_id=None,
            kernel_path=f"/proc/self/fd/{kernel_fd}", initrd_path=f"/proc/self/fd/{initrd_fd}",
            kernel_cmdline=guest.kernel_cmdline, expected_mac=guest.port.guest_mac,
            expected_backend_fd=ethernet_child.fileno(), pci_slot=guest.pci_slot,
            expected_monitor_fd=monitor_child.fileno(), native_qemu_version=policy.qemu_version,
            firmware_directory=firmware.directory, native_executable_path=policy.executable_path,
        )
        argv = build_direct_qemu_argv(
            owner, profile, serial_fd=serial_fd, vcpus=guest.vcpus, memory_mib=guest.memory_mib,
        )
        expected = "\0".join((*argv, "")).encode("ascii")
        expected_digest = sha256(expected).hexdigest()
        inherited = (kernel_fd, initrd_fd, serial_fd, ethernet_child.fileno(), monitor_child.fileno())
        namespace.recheck()
        if _check_serial(serial_fd, policy.uid) != serial_identity:
            raise ContainmentRejected("The private QEMU serial inode changed before dispatch")
        with ExitStack() as reader, ExitStack() as writer:
            release_fd, authorize_fd = os.pipe2(os.O_CLOEXEC)
            reader.callback(os.close, release_fd)
            writer.callback(os.close, authorize_fd)
            journal.recheck_storage()
            executable.recheck()
            boot.recheck()
            firmware.recheck()

            def claim_dispatch() -> None:
                journal.claim_start_dispatch(intent, native_guard_required=True, native_namespace=namespace.identity)
                if startup_stage is not None:
                    startup_stage(QemuPausedStartStage.GUARD_STARTUP)

            child = spawn_guarded_qemu(
                argv, executable_fd=executable.fd, inherited=inherited, serial_limit_bytes=policy.serial_limit_bytes,
                source_uid=policy.uid, budget=budget, release_fd=release_fd, firmware_fd=firmware.directory_fd,
                claim_dispatch=claim_dispatch, executable_path=executable.facts.path,
            )
            reader.close()
            try:
                pidfd = os.pidfd_open(child.pid, 0)
            except OSError as exc:
                writer.close()
                _reap_owned_child(child)
                raise RecoveryRequired("The dispatched guard did not yield an exact pidfd and was never authorized to exec") from exc
            handles.callback(os.close, pidfd)
            try:
                event = os.waitid(os.P_PIDFD, pidfd, os.WEXITED | os.WNOHANG | os.WNOWAIT | _WAIT_SAME_THREAD)
            except OSError as exc:
                raise RecoveryRequired("The guard pidfd was not proved waitable by its creating thread") from exc
            if event is not None:
                writer.close()
                _reap_owned_child(child)
                raise ContainmentRejected("The owned native QEMU guard exited before authorization")
            handles.callback(_retire_owned_child, child, pidfd)
            ethernet_child.close()
            monitor_child.close()
            if os.get_inheritable(pidfd):
                raise RecoveryRequired("The owned QEMU pidfd is inheritable")
            budget.check()
            process = _open_directory(handles, str(child.pid), parent=namespace._proc_fd)
            proc_info = os.fstat(process)
            mount_info = os.fstat(namespace._proc_fd)
            guard = read_qemu_guard_identity(child.pid, pidfd, budget)
            _require_initial_pid_namespace(guard.pid_namespace_inode)
            if (
                guard.pid != child.pid or guard.boot_id != owner.boot_id
                or (proc_info.st_dev, proc_info.st_ino) != (guard.process_device, guard.process_inode)
                or (mount_info.st_dev, mount_info.st_ino) != (guard.proc_mount_device, guard.proc_mount_inode)
            ):
                raise RecoveryRequired("The native QEMU guard identity differs from the active launch")
            namespace.recheck()
            journal.record_native_guard(intent, identity=guard, argv_sha256=expected_digest)
            budget.check()
            journal.recheck_storage()
            executable.recheck()
            boot.recheck()
            firmware.recheck()
            budget.check()
            if os.write(authorize_fd, b"\x01") != 1:
                raise RecoveryRequired("The owned QEMU guard did not accept its launch authorization")
            if startup_stage is not None:
                startup_stage(QemuPausedStartStage.QEMU_STARTUP)
        generation = _await_confined_qemu(child, pidfd, process, expected, executable.facts, policy, namespace, budget)
        if generation != BatchGeneration(guard.pid, guard.start_ticks, expected_digest):
            raise ContainmentRejected("The direct QEMU process differs from the dispatched command")
        firmware.recheck()
        namespace.recheck()
        candidate = QemuDnsPortCandidate(
            enrollment=QemuDnsPortEnrollment(guest.binding.domain_uuid, guest.port), broker=broker,
            process_dir=process, profile=profile, pid=child.pid, start_ticks=generation.start_ticks, executable=executable.facts,
        )
        if retain_child is not None:
            retain_child(_OwnedNativeQemuChild(NativeQemuExit(owner, generation), child, pidfd))
        yield QemuLaunchedGuest(StartedBatchPort(candidate, generation), monitor)


def _recheck_native_launch_inputs(
    executable: PinnedQemuExecutable, firmware: PinnedNativeQemuFirmware,
    boot_inputs: dict[BatchMember, _PinnedBootArtifacts], budget: Budget,
) -> None:
    budget.check()
    executable.recheck()
    firmware.recheck()
    for boot in boot_inputs.values():
        budget.check()
        boot.recheck()


@contextmanager
def _open_native_launch_inputs(
    roster: dict[BatchMember, NativeQemuGuest], policy: NativeQemuLaunchPolicy, budget: Budget,
) -> Iterator[tuple[PinnedQemuExecutable, PinnedNativeQemuFirmware, dict[BatchMember, _PinnedBootArtifacts]]]:
    if policy.firmware is None:
        raise ContainmentRejected("Native QEMU startup requires an enrolled firmware directory and digests")
    with ExitStack() as inputs:
        executable = inputs.enter_context(open_qemu_launch_executable(
            policy.executable_sha256, budget, executable_path=policy.executable_path,
        ))
        firmware = inputs.enter_context(open_native_qemu_firmware(policy.firmware, budget))
        boot_inputs = {}
        for member, guest in roster.items():
            boot = inputs.enter_context(open_qemu_boot_inputs(guest.boot_artifacts, budget))
            if guest.initrd_bytes is not None and boot.receipt.initrd.file_bytes != guest.initrd_bytes:
                raise ContainmentRejected("The measured QEMU initrd extent differs from the reviewed image")
            require_native_linux_boot_image(boot.kernel_fd, budget)
            boot_inputs[member] = boot
        _recheck_native_launch_inputs(executable, firmware, boot_inputs, budget)
        yield executable, firmware, boot_inputs


@contextmanager
def open_native_qemu_ethernet_batch(
    enrollment: NativeQemuStateEnrollment, environments: tuple[NetworkEnvironmentBindings, ...], *,
    guests: tuple[NativeQemuGuest, ...], policy: NativeQemuLaunchPolicy, namespace: PinnedNetworkNamespace,
    open_console: Callable[[BatchOwner, Budget], AbstractContextManager[int]], operator_authorized: bool,
    recover: bool = False,
) -> Iterator[NativeQemuEthernetBatch]:
    """Hold the enrolled native state lease through provider startup and cleanup.

    Console contexts supply fresh, owned serial descriptors in protected storage.
    The managed service pins all launch inputs before reserving the run and
    consumes each dispatch claim before starting that guest. A recovery scope
    opens the existing state for retirement.
    The controller process exclusively reaps its children and has no tracer.
    """
    if (
        operator_authorized is not True or type(policy) is not NativeQemuLaunchPolicy or type(recover) is not bool
        or type(enrollment) is not NativeQemuStateEnrollment or enrollment.uid != policy.uid
        or type(namespace) is not PinnedNetworkNamespace or not callable(open_console)
        or type(guests) is not tuple or not 1 <= len(guests) <= MAX_MACHINES
        or any(type(guest) is not NativeQemuGuest for guest in guests)
    ):
        raise ContainmentRejected("Native QEMU requires authorized, bounded operator enrollment")
    if not recover and policy.firmware is None:
        raise ContainmentRejected("Native QEMU startup requires an enrolled firmware directory and digests")
    roster = {BatchMember(guest.port.instance_id, guest.port.attachment.machine_id, guest.binding.domain_uuid): guest for guest in guests}
    if len(roster) != len(guests) or roster.keys() != set(enrollment.members):
        raise ContainmentRejected("Native QEMU guest enrollment does not match the durable roster")
    NetworkAttributor(environments)
    attachments = {
        (environment.instance_id, attachment.machine_id): attachment
        for environment in environments
        for attachment in environment.attachments
    }
    if attachments != {(guest.port.instance_id, guest.port.attachment.machine_id): guest.port.attachment for guest in guests}:
        raise ContainmentRejected("Native QEMU guest attachment enrollment differs from the requested environment")
    if sum(guest.vcpus for guest in guests) > policy.max_vcpus or sum(guest.memory_mib for guest in guests) > policy.max_memory_mib:
        raise ContainmentRejected("The native QEMU batch exceeds its enrolled aggregate CPU or memory limit")

    with open_native_qemu_state(enrollment, recover=recover, operator_authorized=True) as lease:
        journal = lease.journal
        children: dict[str, dict[BatchOwner, _OwnedNativeQemuChild]] = {}
        prepared: tuple[str, PinnedQemuExecutable, PinnedNativeQemuFirmware, dict[BatchMember, _PinnedBootArtifacts]] | None = None

        @contextmanager
        def prepare_inputs(budget: Budget) -> Iterator[None]:
            nonlocal prepared
            if prepared is not None:
                raise RecoveryRequired("The native QEMU scope already holds prepared launch inputs")
            with _open_native_launch_inputs(roster, policy, budget) as (executable, firmware, boot_inputs):
                namespace.recheck()
                lease.recheck()
                require_native_qemu_descriptor_capacity(namespace, guest_count=len(roster), budget=budget)
                require_qemu_executable_profile(
                    executable, expected_version=policy.qemu_version, source_uid=policy.uid, budget=budget,
                )
                require_native_transport_access(
                    namespace, budget, source_uid=policy.uid, apparmor_profile=policy.apparmor_profile,
                )
                _recheck_native_launch_inputs(executable, firmware, boot_inputs, budget)
                namespace.recheck()
                lease.recheck()
                prepared = budget.run_id, executable, firmware, boot_inputs
                try:
                    yield
                finally:
                    prepared = None

        def retain_child(owned: _OwnedNativeQemuChild) -> None:
            owner = owned.identity.owner
            members = children.setdefault(owner.run_id, {})
            if owner in members:
                raise RecoveryRequired("The native QEMU batch already holds this launch owner")
            members[owner] = owned

        @contextmanager
        def launch(intent: BatchIntent, budget: Budget) -> Iterator[QemuLaunchedGuest]:
            if recover:
                raise RecoveryRequired("The native recovery lease permits retirement only")
            if prepared is None or prepared[0] != intent.owner.run_id or prepared[0] != budget.run_id:
                raise RecoveryRequired("The native QEMU launch has no prepared inputs for this run")
            stage = QemuPausedStartStage.LAUNCH_PREPARATION

            def update_stage(next_stage: QemuPausedStartStage) -> None:
                nonlocal stage
                stage = next_stage

            with ExitStack() as handles:
                try:
                    lease.recheck()
                    member = intent.owner.member
                    _, executable, firmware, boot_inputs = prepared
                    serial_fd = handles.enter_context(open_console(intent.owner, budget))
                    child = handles.enter_context(_open_direct_qemu_guest(
                        intent, journal=journal, guest=roster[member], policy=policy, namespace=namespace, serial_fd=serial_fd,
                        budget=budget, executable=executable, boot=boot_inputs[member], firmware=firmware,
                        retain_child=retain_child, startup_stage=update_stage,
                    ))
                except Exception as exc:
                    raise QemuPausedStartFailure(stage) from exc
                yield child

        with open_qmp_ethernet_batch_provider(
            journal, namespace=namespace, launch=launch, expected_version=policy.qemu_version, operator_authorized=True,
            native_guard_required=True, defer_native_dispatch=True,
        ) as provider:
            managed = NativeQemuEthernetBatch(
                lease, provider, environments, namespace, children, policy=policy, prepare_inputs=prepare_inputs,
                recovery_only=recover,
            )
            try:
                yield managed
            finally:
                managed._active = False
