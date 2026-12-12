# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the fixed six-guest UDP isolation workload under the native batch lease."""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from time import monotonic, monotonic_ns, sleep

from .broker_isolation_capture import verify_isolation_broker_capture
from .broker_isolation_fixture import bind_isolation_fixture, isolation_fixture
from .cgroup_resources import (
    _CurrentCgroup, observe_workload_cgroup as _observe_workload_cgroup, open_current_cgroup, require_workload_options,
)
from .cgroup_workload_evidence import ISOLATION_CGROUP_WORKLOAD_SCOPE, NativeCgroupWorkload
from .config import ConfigurationError
from .console_capture import ActiveConsolePrefix
from .controller import Budget, ContainmentRejected, RecoveryRequired
from .guest_route_enrollment import ScopedGuestRoutes
from .host_link_identity import PinnedNetworkNamespace
from .isolation_probe_console import find_isolation_probe_started, verify_isolation_probe_console
from .isolation_probe_enrollment import (
    ISOLATION_INSTANCES, ISOLATION_ROLES, IsolationProbeEnrollment, IsolationProbeEnrollmentError, compile_isolation_probe,
)
from .link_topology import NetworkNamespaceIdentity
from .native_paused_enrollment import native_paused_enrollment_sha256
from .native_workload_profile import native_workload_profile
from .network_attribution import NetworkEnvironmentBindings
from .network_ethernet import EthernetPort
from .probe_profile import ISOLATION_PROBE_KERNEL_COMMAND_LINE
from .qemu_batch_journal import BatchGeneration, BatchMember, BatchOwner
from .qemu_ethernet_batch import QemuBatchStartup, _PausedParticipants
from .qemu_ethernet_service import EthernetServiceResult, require_ethernet_service_budget
from .qemu_native_launcher import (
    NativeQemuEthernetBatch, NativeQemuExit, NativeQemuGuest, NativeQemuLaunchPolicy, open_native_qemu_ethernet_batch,
)
from .qemu_native_state import NativeQemuStateEnrollment
from .qemu_udp_probe_consoles import NativeUdpProbeConsole, _HeldConsole, open_native_udp_probe_console
from .scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES
from .scoped_route_probe_receipt import ScopedIsolationProbeReceipt
from .worlds import MAX_TIMEOUT_SECONDS


_PORT_COUNT = len(ISOLATION_INSTANCES) * len(ISOLATION_ROLES)
_FRAME_LIMIT = 6  # A sender emits five frames, followed by one observation of EOF.


@dataclass(frozen=True, slots=True)
class NativeIsolationGuest:
    """One guest, its exact fixed probe image and its enrolled output console."""

    guest: NativeQemuGuest
    image: ScopedIsolationProbeReceipt
    console: NativeUdpProbeConsole
    routes: ScopedGuestRoutes = field(init=False, repr=False)
    probe: IsolationProbeEnrollment = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if (
            type(self.guest) is not NativeQemuGuest or type(self.image) is not ScopedIsolationProbeReceipt
            or type(self.console) is not NativeUdpProbeConsole
            or self.guest.kernel_cmdline != ISOLATION_PROBE_KERNEL_COMMAND_LINE
            or self.image.archive_sha256 != self.guest.boot_artifacts.initrd.sha256
            or self.guest.initrd_bytes not in (None, self.image.archive_bytes)
        ):
            raise ContainmentRejected("An isolation guest requires its reviewed image, boot pin and console")
        port = self.guest.port
        try:
            routes, probe = compile_isolation_probe(
                port.instance_id, port.attachment.machine_id, environment_sha256=self.image.environment_sha256,
                guest_mac=port.guest_mac.hex(":"), frontend_mac=port.frontend_mac.hex(":"),
            )
        except IsolationProbeEnrollmentError as exc:
            raise ContainmentRejected("An isolation guest differs from its fixed probe enrollment") from exc
        if (self.image.machine_id, self.image.routes_sha256, self.image.isolation_probe_sha256) != (
            probe.role, routes.sha256, probe.sha256,
        ):
            raise ContainmentRejected("An isolation image differs from its enrolled role and route sidecar")
        object.__setattr__(self, "routes", routes)
        object.__setattr__(self, "probe", probe)

    @property
    def member(self) -> BatchMember:
        port = self.guest.port
        return BatchMember(port.instance_id, port.attachment.machine_id, self.guest.binding.domain_uuid)


@dataclass(frozen=True, slots=True)
class NativeIsolationEnvironment:
    """One fixed isolation topology and its three private guests."""

    environment: NetworkEnvironmentBindings
    guests: tuple[NativeIsolationGuest, ...]

    def __post_init__(self) -> None:
        if (
            type(self.environment) is not NetworkEnvironmentBindings or type(self.guests) is not tuple
            or len(self.guests) != len(ISOLATION_ROLES) or any(type(entry) is not NativeIsolationGuest for entry in self.guests)
        ):
            raise ContainmentRejected("An isolation environment requires its three typed guests")
        ports = tuple(entry.guest.port for entry in self.guests)
        instance_id = self.environment.instance_id
        if (
            instance_id not in ISOLATION_INSTANCES or any(port.instance_id != instance_id for port in ports)
            or {port.attachment for port in ports} != set(self.environment.attachments)
            or {port.attachment.machine_id for port in ports} != set(ISOLATION_ROLES)
        ):
            raise ContainmentRejected("An isolation environment requires its complete enrolled port inventory")


@dataclass(frozen=True, slots=True)
class NativeIsolationListenerStartup:
    """One admitted listener's original active console prefix and host read time."""

    member: BatchMember
    monotonic_ns: int
    prefix: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class NativeIsolationStudyResult:
    """Original observations from a run returned after verified retirement."""

    run_id: str
    exits: tuple[NativeQemuExit, ...]
    resume_ack_ns: tuple[tuple[BatchMember, int], ...]
    listener_barrier_ns: int
    captures: tuple[EthernetServiceResult, ...] = field(repr=False)
    consoles: tuple[tuple[EthernetPort, bytes], ...] = field(repr=False)
    workload: NativeCgroupWorkload | None = None
    listener_startup: tuple[NativeIsolationListenerStartup, ...] | None = None


class NativeIsolationActiveRun(RecoveryRequired):
    """The original deployment requires retirement before a fresh study."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        super().__init__("Retire the existing native batch before starting another isolation study")


def _capture_groups(groups: tuple[NativeIsolationEnvironment, ...]) -> tuple[
    tuple[NetworkEnvironmentBindings, tuple[EthernetPort, ...]], ...
]:
    return tuple((group.environment, tuple(entry.guest.port for entry in group.guests)) for group in groups)


def require_native_isolation_layout(
    state: NativeQemuStateEnrollment, groups: tuple[NativeIsolationEnvironment, ...], policy: NativeQemuLaunchPolicy,
) -> tuple[NativeIsolationGuest, ...]:
    """Verify the fixed topology, exact physical roster and disjoint private files."""
    if (
        type(state) is not NativeQemuStateEnrollment or type(policy) is not NativeQemuLaunchPolicy or state.uid != policy.uid
        or type(groups) is not tuple or len(groups) != len(ISOLATION_INSTANCES)
        or any(type(group) is not NativeIsolationEnvironment for group in groups)
    ):
        raise ContainmentRejected("A native isolation study requires both fixed environments and an enrolled deployment")
    try:
        bound = bind_isolation_fixture(_capture_groups(groups))
    except ConfigurationError as exc:
        raise ContainmentRejected("The native isolation topology or attachment inventory differs from its fixed fixture") from exc

    templates = {
        (fixture.binding.instance_id, port.attachment.machine_id): (port.guest_mac, port.frontend_mac)
        for fixture in isolation_fixture() for port in fixture.ports
    }
    inventory = {entry.guest.port: entry for group in groups for entry in group.guests}
    guests = tuple(inventory[port] for fixture in bound for port in fixture.ports)
    for entry in guests:
        port = entry.guest.port
        if (port.guest_mac, port.frontend_mac) != templates[port.instance_id, port.attachment.machine_id]:
            raise ContainmentRejected("An enrolled isolation port's MACs differ from the reviewed image set")

    console_paths = {entry.console.path.as_posix() for entry in guests}
    build_inputs = {(entry.image.busybox_sha256, entry.image.runtime_manifest_sha256, entry.image.init_sha256) for entry in guests}
    if (
        len(state.members) != _PORT_COUNT or set(state.members) != {entry.member for entry in guests}
        or len({entry.guest.binding.domain_uuid for entry in guests}) != _PORT_COUNT
        or len(console_paths) != _PORT_COUNT or len({entry.console.identity for entry in guests}) != _PORT_COUNT
        or len({entry.guest.boot_artifacts.initrd.path for entry in guests}) != _PORT_COUNT
        or len({entry.image.archive_sha256 for entry in guests}) != _PORT_COUNT or len(build_inputs) != 1
    ):
        raise ContainmentRejected("The native isolation study requires six distinct domains, consoles and reviewed images")
    if (
        sum(entry.guest.vcpus for entry in guests) > policy.max_vcpus
        or sum(entry.guest.memory_mib for entry in guests) > policy.max_memory_mib
    ):
        raise ContainmentRejected("The native isolation study exceeds its enrolled aggregate CPU or memory limit")
    boot_pins = {}
    for entry in guests:
        boot = entry.guest.boot_artifacts
        for pin in (boot.kernel, boot.initrd):
            if pin.path in console_paths or boot_pins.setdefault(pin.path, pin) != pin:
                raise ContainmentRejected("The native isolation study has aliased consoles or conflicting boot inputs")
    if {entry.guest.boot_artifacts.kernel.path for entry in guests} & {entry.guest.boot_artifacts.initrd.path for entry in guests}:
        raise ContainmentRejected("An isolation initrd path aliases an enrolled kernel")
    return guests


@contextmanager
def _open_isolation_study(
    state: NativeQemuStateEnrollment, groups: tuple[NativeIsolationEnvironment, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
    reserve_output: Callable[[], None] | None = None,
    before_output: Callable[[ExitStack], None] | None = None,
) -> Iterator[tuple[NativeQemuEthernetBatch, tuple[NativeIsolationGuest, ...], dict[BatchMember, _HeldConsole]]]:
    if (
        operator_authorized is not True or type(namespace) is not PinnedNetworkNamespace
        or (reserve_output is not None and not callable(reserve_output))
    ):
        raise ContainmentRejected("A native isolation study requires an authorized enrolled namespace")
    guests = require_native_isolation_layout(state, groups, policy)
    require_ethernet_service_budget(budget, port_count=_PORT_COUNT, max_ports=_PORT_COUNT, max_frames_per_port=_FRAME_LIMIT)
    budget.check()
    images = tuple(replace(entry.guest, initrd_bytes=entry.image.archive_bytes) for entry in guests)
    sources: dict[BatchMember, _HeldConsole] = {}

    def open_console(owner: BatchOwner, launch_budget: Budget) -> AbstractContextManager[int]:
        launch_budget.check()
        source = sources.get(owner.member)
        if (
            owner.run_id != budget.run_id or launch_budget.run_id != budget.run_id
            or owner.boot_id != namespace.identity.boot_id or source is None
        ):
            raise ContainmentRejected("The native launch differs from the original isolation console enrollment")
        return nullcontext(source.writer_fd)

    with ExitStack() as consoles, open_native_qemu_ethernet_batch(
        state, tuple(group.environment for group in groups), guests=images, policy=policy, namespace=namespace,
        open_console=open_console, operator_authorized=True,
    ) as batch:
        active = batch.active_run_id()
        if active is not None:
            raise NativeIsolationActiveRun(active)
        if before_output is not None:
            before_output(consoles)
        if reserve_output is not None:
            budget.check()
            reserve_output()
        limit = min(policy.serial_limit_bytes, MAX_ROUTE_PROBE_CONSOLE_BYTES)
        for entry in guests:
            budget.check()
            sources[entry.member] = consoles.enter_context(open_native_udp_probe_console(
                entry.console, owner_uid=policy.uid, max_bytes=limit,
            ))
        yield batch, guests, sources


def check_native_isolation_study(
    state: NativeQemuStateEnrollment, groups: tuple[NativeIsolationEnvironment, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
) -> None:
    """Check all native launch prerequisites without reserving or launching a run."""
    with _open_isolation_study(
        state, groups, policy=policy, namespace=namespace, budget=budget, operator_authorized=operator_authorized,
    ) as (batch, _, _):
        batch.check_launch_ready(budget=budget)


def isolation_paused_enrollment_sha256(
    state: NativeQemuStateEnrollment, groups: tuple[NativeIsolationEnvironment, ...], policy: NativeQemuLaunchPolicy,
    namespace_identity: NetworkNamespaceIdentity,
) -> str:
    """Digest the exact reviewed isolation deployment used in durable receipts."""
    if type(namespace_identity) is not NetworkNamespaceIdentity:
        raise ContainmentRejected("A native isolation enrollment requires an enrolled namespace identity")
    require_native_isolation_layout(state, groups, policy)
    enrollments = tuple(
        (group.environment, tuple((entry.probe.role, entry.guest, entry.image, entry.console) for entry in group.guests))
        for group in groups
    )
    return native_paused_enrollment_sha256(
        "udp-isolation-study", state, policy=policy, namespace=namespace_identity, groups=enrollments,
    )


def qualify_native_isolation_study_paused(
    state: NativeQemuStateEnrollment, groups: tuple[NativeIsolationEnvironment, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool, cleanup_seconds: float,
) -> tuple[dict[str, object], str]:
    """Admit the six enrolled guests and verify retirement while all stay paused."""
    if type(cleanup_seconds) not in (int, float) or not 0 < cleanup_seconds <= MAX_TIMEOUT_SECONDS:
        raise ContainmentRejected("The native isolation study requires a bounded cleanup budget")
    with _open_isolation_study(
        state, groups, policy=policy, namespace=namespace, budget=budget, operator_authorized=operator_authorized,
    ) as (batch, _, _):
        enrollment_sha256 = isolation_paused_enrollment_sha256(state, groups, policy, namespace.identity)
        return batch.qualify_paused(
            namespace, budget=budget, cleanup_seconds=cleanup_seconds, operator_authorized=True,
            scope="udp-qualification-v1", enrollment_sha256=enrollment_sha256,
        )


def _ready_listeners(
    listeners: tuple[NativeIsolationGuest, ...], sources: dict[BatchMember, _HeldConsole], budget: Budget, limit: int,
) -> tuple[NativeIsolationListenerStartup, ...]:
    prefixes: dict[BatchMember, ActiveConsolePrefix] = {}
    ready: dict[BatchMember, NativeIsolationListenerStartup] = {}
    while len(ready) != len(listeners):
        for entry in listeners:
            member = entry.member
            if member in ready:
                continue
            budget.check()
            prefix = sources[member].read_prefix(prefixes.get(member))
            sampled_at = monotonic_ns()
            prefixes[member] = prefix
            if find_isolation_probe_started(prefix.data, routes=entry.routes, probe=entry.probe) is not None:
                ready[member] = NativeIsolationListenerStartup(member, sampled_at, prefix.data)
            elif len(prefix.data) >= limit:
                raise ContainmentRejected("An isolation listener exhausted its console limit before binding")
        budget.check()
        if len(ready) != len(listeners):
            sleep(min(0.025, max(0.0, budget.deadline - monotonic())))
    return tuple(ready[entry.member] for entry in listeners)


def run_native_isolation_study(
    state: NativeQemuStateEnrollment, groups: tuple[NativeIsolationEnvironment, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, cleanup_seconds: float, operator_authorized: bool,
    reserve_output: Callable[[], None] | None = None, measure_workload_cgroup: bool = False,
    required_leaf_memory_bytes: int | None = None,
    publish_retired: Callable[[NativeIsolationStudyResult, Callable[[str, int, int], None]], None] | None = None,
) -> NativeIsolationStudyResult:
    """Resume the listeners first and return verified original observations after retirement."""
    if type(cleanup_seconds) not in (int, float) or not 0 < cleanup_seconds <= MAX_TIMEOUT_SECONDS:
        raise ContainmentRejected("The native isolation study requires a bounded cleanup budget")
    require_workload_options(measure_workload_cgroup, required_leaf_memory_bytes)
    if publish_retired is not None and not callable(publish_retired):
        raise ContainmentRejected("The native isolation study publication callback must be callable")
    group: _CurrentCgroup | None = None
    before: dict[str, object] | None = None

    def prepare_workload(handles: ExitStack) -> None:
        nonlocal group, before
        cgroup_handles = ExitStack()
        # Close the captured cgroup without passing unrelated provider errors through it.
        handles.callback(cgroup_handles.close)
        group = cgroup_handles.enter_context(open_current_cgroup(budget=budget, workload_controls=True))
        before = _observe_workload_cgroup(
            group, namespace, budget, frozenset({group.pid}), required_leaf_memory_bytes=required_leaf_memory_bytes,
        )

    with _open_isolation_study(
        state, groups, policy=policy, namespace=namespace, budget=budget, operator_authorized=operator_authorized,
        reserve_output=reserve_output, before_output=prepare_workload if measure_workload_cgroup else None,
    ) as (batch, guests, sources):
        if measure_workload_cgroup and (group is None or before is None):
            raise ContainmentRejected("The native isolation workload lacks its before cgroup observation")
        profile = None
        if group is not None:
            profile = native_workload_profile(policy, tuple(entry.guest for entry in guests))
        listeners = tuple(entry for entry in guests if entry.probe.role != "sender")
        senders = tuple(entry for entry in guests if entry.probe.role == "sender")
        order = (*listeners, *senders)
        ports = tuple(entry.guest.port for entry in order)
        owners_by_port = {entry.guest.port: entry.member for entry in order}
        limit = min(policy.serial_limit_bytes, MAX_ROUTE_PROBE_CONSOLE_BYTES)
        resume_ack_ns: list[tuple[BatchMember, int]] = []
        listener_startup: tuple[NativeIsolationListenerStartup, ...] = ()
        generations: dict[BatchMember, BatchGeneration] = {}
        listener_barrier_ns: int | None = None
        admitted: dict[str, object] | None = None

        def before_resume(participants: _PausedParticipants, stage_budget: Budget) -> None:
            nonlocal admitted
            stage_budget.check()
            if generations or len(participants) != len(ports) or {port for port, _ in participants} != owners_by_port.keys():
                raise ContainmentRejected("The native isolation paused proof differs from its exact enrolled ports")
            generations.update({
                owners_by_port[port]: BatchGeneration(attachment.pid, attachment.start_ticks, attachment.argv_sha256)
                for port, attachment in participants
            })
            guest_pids = frozenset(generation.pid for generation in generations.values())
            if len(guest_pids) != len(ports):
                raise ContainmentRejected("The native isolation paused proof requires distinct enrolled processes")
            if group is not None:
                if group.pid in guest_pids:
                    raise ContainmentRejected("The paused isolation workload requires distinct guest and controller PIDs")
                admitted = _observe_workload_cgroup(group, namespace, stage_budget, guest_pids | {group.pid}, previous=before)

        def after_resume(port: EthernetPort, stage_budget: Budget) -> None:
            nonlocal listener_startup, listener_barrier_ns
            stage_budget.check()
            index = len(resume_ack_ns)
            if index >= len(ports) or ports[index] != port or (index >= len(listeners) and listener_barrier_ns is None):
                raise ContainmentRejected("The native isolation resume differs from the listener-first order")
            resume_ack_ns.append((owners_by_port[port], monotonic_ns()))
            if index == len(listeners) - 1:
                startup = _ready_listeners(listeners, sources, stage_budget, limit)
                barrier = monotonic_ns()
                if any(not resume_ack_ns[-1][1] <= sample.monotonic_ns <= barrier for sample in startup):
                    raise ContainmentRejected("An isolation listener sample falls outside the readiness barrier")
                listener_startup = startup
                listener_barrier_ns = barrier

        cleanup_budget: Budget | None = None
        try:
            captures = batch.serve(
                namespace, budget=budget, max_ports=_PORT_COUNT, max_frames_per_port=_FRAME_LIMIT,
                operator_authorized=True, scope="udp-qualification-v1", startup=QemuBatchStartup(ports, after_resume, before_resume),
            )
            start, end = verify_isolation_broker_capture(_capture_groups(groups), captures)
            times = tuple(stamp for _, stamp in resume_ack_ns)
            if (
                listener_barrier_ns is None or len(times) != len(order) or times != tuple(sorted(times))
                or not start <= times[0] <= times[-1] < end
                or not times[len(listeners) - 1] <= listener_barrier_ns <= times[len(listeners)]
                or any(stamp < times[-1] for capture in captures for port in capture.captures for stamp in port.completed_ns)
            ):
                raise ContainmentRejected("The native isolation broker window differs from the completed resume barriers")
            exits = batch.require_clean_exits(budget=budget)
            if (
                type(exits) is not tuple or len(exits) != len(guests) or len(generations) != len(guests)
                or {entry.owner.member: entry.generation for entry in exits} != generations
                or any(entry.owner.run_id != budget.run_id or entry.owner.boot_id != namespace.identity.boot_id for entry in exits)
            ):
                raise ContainmentRejected("Native isolation requires clean exits from the exact generations admitted paused")
            stopped = []
            prefixes = {sample.member: sample.prefix for sample in listener_startup}
            for entry in guests:
                budget.check()
                data = sources[entry.member].read_stopped()
                if entry.member in prefixes and not data.startswith(prefixes[entry.member]):
                    raise ContainmentRejected("A stopped isolation listener lost its admitted readiness prefix")
                verify_isolation_probe_console(data, routes=entry.routes, probe=entry.probe)
                stopped.append((entry.guest.port, data))
            budget.check()
            by_instance = {capture.instance_id: capture for capture in captures}
        finally:
            active = batch.active_run_id()
            if active is not None:
                if active != budget.run_id:
                    raise RecoveryRequired("Native isolation cleanup requires its original run ID")
                cleanup_budget = Budget(budget.run_id, monotonic() + cleanup_seconds)
                batch.stop(budget=cleanup_budget)
        if cleanup_budget is None or batch.active_run_id() is not None:
            raise RecoveryRequired("Native isolation observations require verified retirement of the original batch")

        workload = None
        if group is not None:
            if before is None or admitted is None:
                raise ContainmentRejected("The native isolation workload lacks its before or paused cgroup observation")
            retired = _observe_workload_cgroup(group, namespace, cleanup_budget, frozenset({group.pid}), previous=admitted)
            workload = NativeCgroupWorkload(
                run_id=budget.run_id, boot_id=group.boot_id, controller_pid=group.pid,
                guests=tuple(sorted(generations.values(), key=lambda generation: generation.pid)),
                before=before, admitted=admitted, retired=retired, scope=ISOLATION_CGROUP_WORKLOAD_SCOPE,
                launch_profile=profile,
            )
        result = NativeIsolationStudyResult(
            budget.run_id, exits, tuple(resume_ack_ns), listener_barrier_ns,
            tuple(by_instance[instance_id] for instance_id in ISOLATION_INSTANCES), tuple(stopped), workload,
            listener_startup=listener_startup,
        )
        if publish_retired is not None:
            enrollment_sha256 = isolation_paused_enrollment_sha256(state, groups, policy, namespace.identity)

            def bind_publication(manifest_sha256: str, directory_device: int, directory_inode: int) -> None:
                batch.record_isolation_packet_publication(
                    result.run_id, result.exits, enrollment_sha256=enrollment_sha256, manifest_sha256=manifest_sha256,
                    directory_device=directory_device, directory_inode=directory_inode,
                )

            publish_retired(result, bind_publication)
        return result


def recover_native_isolation_study(
    state: NativeQemuStateEnrollment, groups: tuple[NativeIsolationEnvironment, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
) -> None:
    """Retire the exact original batch using the existing native recovery lease."""
    if operator_authorized is not True or type(namespace) is not PinnedNetworkNamespace:
        raise ContainmentRejected("Native isolation recovery requires an authorized enrolled namespace")
    guests = require_native_isolation_layout(state, groups, policy)

    def refuse_console(owner: BatchOwner, launch_budget: Budget) -> AbstractContextManager[int]:
        raise RecoveryRequired("The native isolation recovery lease permits retirement only")

    budget.check()
    with open_native_qemu_ethernet_batch(
        state, tuple(group.environment for group in groups), guests=tuple(entry.guest for entry in guests),
        policy=policy, namespace=namespace, open_console=refuse_console, operator_authorized=True, recover=True,
    ) as batch:
        batch.stop(budget=budget)
