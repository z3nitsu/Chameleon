# SPDX-License-Identifier: GPL-3.0-or-later
"""Qualify tagged UDP pairs under one managed native deployment and launch barrier."""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from time import monotonic, monotonic_ns, sleep
from typing import cast

from .console_capture import ActiveConsolePrefix
from .controller import Budget, ContainmentRejected, RecoveryRequired
from .guest_route_enrollment import ScopedGuestRoutes
from .host_link_identity import PinnedNetworkNamespace
from .network_attribution import NetworkAttributor, NetworkEnvironmentBindings, _MAX_ENVIRONMENTS
from .network_ethernet import EthernetPort
from .qemu_batch_journal import BatchMember, BatchOwner
from .qemu_ethernet_batch import QemuBatchStartup
from .qemu_ethernet_service import EthernetServiceResult, require_ethernet_service_budget
from .qemu_native_launcher import NativeQemuEthernetBatch, NativeQemuLaunchPolicy, open_native_qemu_ethernet_batch
from .qemu_native_state import NativeQemuStateEnrollment
from .qemu_network_scope import require_qemu_network_scope
from .qemu_udp_peer_qualification import (
    UDP_PEER_BROKER_SCOPE, NativeUdpProbeActiveRun, NativeUdpProbeGuest, NativeUdpProbeResult, _reviewed_udp_peer_inputs,
)
from .qemu_udp_probe_consoles import _HeldConsole, open_native_udp_probe_console
from .scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES
from .udp_peer_probe_capture import project_udp_peer_probe_trace
from .udp_peer_probe_console import UdpPeerProbeStarted, find_udp_peer_receiver_started
from .udp_peer_probe_enrollment import UdpPeerProbeEnrollment
from .udp_peer_probe_evidence import verify_udp_peer_probe_evidence
from .worlds import MAX_TIMEOUT_SECONDS


@dataclass(frozen=True, slots=True)
class NativeUdpProbePair:
    """One independently enrolled environment and its two reviewed v2 images."""

    environment: NetworkEnvironmentBindings
    sender: NativeUdpProbeGuest
    receiver: NativeUdpProbeGuest
    receiver_routes: ScopedGuestRoutes = field(init=False, repr=False)
    receiver_probe: UdpPeerProbeEnrollment = field(init=False, repr=False)
    traffic_tag_sha256: str = field(init=False)

    def __post_init__(self) -> None:
        if (
            type(self.environment) is not NetworkEnvironmentBindings
            or type(self.sender) is not NativeUdpProbeGuest or type(self.receiver) is not NativeUdpProbeGuest
        ):
            raise ContainmentRejected("A native UDP batch pair requires typed environment and guest enrollments")
        environment = self.environment
        sender, receiver = self.sender.guest.port, self.receiver.guest.port
        if (
            sender == receiver or (sender.instance_id, receiver.instance_id) != (environment.instance_id,) * 2
            or set(environment.attachments) != {sender.attachment, receiver.attachment}
            or len(cast(list[object], environment.plan.settings()["machines"])) != 2
        ):
            raise ContainmentRejected("A native UDP batch pair requires both exact ports of a two-machine environment")
        require_qemu_network_scope(environment.plan, scope=UDP_PEER_BROKER_SCOPE, peer_routing=True)
        routes, probe = _reviewed_udp_peer_inputs(environment, self.sender, self.receiver)
        if probe.traffic_tag_sha256 is None:
            raise ContainmentRejected("Concurrent UDP qualification requires reviewed instance-tagged images")
        object.__setattr__(self, "receiver_routes", routes)
        object.__setattr__(self, "receiver_probe", probe)
        object.__setattr__(self, "traffic_tag_sha256", probe.traffic_tag_sha256)


@dataclass(frozen=True, slots=True)
class NativeUdpProbeBatchResult:
    """Original per-pair evidence and monotonic supervisor barrier observations."""

    run_id: str
    pairs: tuple[NativeUdpProbeResult, ...]
    resume_ack_ns: tuple[tuple[BatchMember, int], ...]
    receiver_barrier_ns: int


def _member(guest: NativeUdpProbeGuest) -> BatchMember:
    port = guest.guest.port
    return BatchMember(port.instance_id, port.attachment.machine_id, guest.guest.binding.domain_uuid)


def require_native_udp_probe_batch_layout(
    state: NativeQemuStateEnrollment, pairs: tuple[NativeUdpProbePair, ...], policy: NativeQemuLaunchPolicy,
) -> None:
    """Check the full shared roster and independent physical inputs before any launch."""
    if (
        type(state) is not NativeQemuStateEnrollment or type(policy) is not NativeQemuLaunchPolicy
        or state.uid != policy.uid or type(pairs) is not tuple or not 2 <= len(pairs) <= _MAX_ENVIRONMENTS
        or any(type(pair) is not NativeUdpProbePair for pair in pairs)
    ):
        raise ContainmentRejected("Native UDP batch requires a bounded set of pairs and one enrolled deployment")
    NetworkAttributor(tuple(pair.environment for pair in pairs))
    guests = tuple(role for pair in pairs for role in (pair.sender, pair.receiver))
    count = len(guests)
    console_paths = {role.console.path.as_posix() for role in guests}
    if (
        len(state.members) != count or set(state.members) != {_member(role) for role in guests}
        or len(console_paths) != count or len({role.console.identity for role in guests}) != count
        or len({role.image.archive_sha256 for role in guests}) != count
        or len({pair.traffic_tag_sha256 for pair in pairs}) != len(pairs)
    ):
        raise ContainmentRejected("Native UDP batch requires the exact roster and distinct console, image and traffic identities")
    if (
        sum(role.guest.vcpus for role in guests) > policy.max_vcpus
        or sum(role.guest.memory_mib for role in guests) > policy.max_memory_mib
    ):
        raise ContainmentRejected("Native UDP batch exceeds the enrolled aggregate CPU or memory limit")
    boot_pins = {}
    for role in guests:
        boot = role.guest.boot_artifacts
        for pin in (boot.kernel, boot.initrd):
            if pin.path in console_paths or boot_pins.setdefault(pin.path, pin) != pin:
                raise ContainmentRejected("Native UDP batch has aliased consoles or conflicting shared boot inputs")


@contextmanager
def _open_batch_inputs(
    state: NativeQemuStateEnrollment, pairs: tuple[NativeUdpProbePair, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool, max_frames_per_port: int,
    reserve_output: Callable[[], None] | None = None,
) -> Iterator[tuple[NativeQemuEthernetBatch, dict[BatchMember, _HeldConsole]]]:
    if (
        operator_authorized is not True or type(namespace) is not PinnedNetworkNamespace
        or (reserve_output is not None and not callable(reserve_output))
    ):
        raise ContainmentRejected("Native UDP batch requires an authorized enrolled namespace")
    require_native_udp_probe_batch_layout(state, pairs, policy)
    require_ethernet_service_budget(
        budget, port_count=len(state.members), max_ports=len(state.members), max_frames_per_port=max_frames_per_port,
    )
    budget.check()
    roles = tuple(role for pair in pairs for role in (pair.sender, pair.receiver))
    guests = tuple(replace(role.guest, initrd_bytes=role.image.archive_bytes) for role in roles)
    sources: dict[BatchMember, _HeldConsole] = {}

    def open_console(owner: BatchOwner, launch_budget: Budget) -> AbstractContextManager[int]:
        launch_budget.check()
        source = sources.get(owner.member)
        if owner.run_id != budget.run_id or source is None:
            raise ContainmentRejected("The native launch belongs to a different UDP console enrollment")
        return nullcontext(source.writer_fd)

    with ExitStack() as consoles, open_native_qemu_ethernet_batch(
        state, tuple(pair.environment for pair in pairs), guests=guests, policy=policy, namespace=namespace,
        open_console=open_console, operator_authorized=True,
    ) as batch:
        active = batch.active_run_id()
        if active is not None:
            raise NativeUdpProbeActiveRun(active)
        if any(role.guest.initrd_bytes not in (None, role.image.archive_bytes) for role in roles):
            raise ContainmentRejected("A native UDP initrd extent differs from the reviewed image receipt")
        if reserve_output is not None:
            budget.check()
            reserve_output()
        console_limit = min(policy.serial_limit_bytes, MAX_ROUTE_PROBE_CONSOLE_BYTES)
        for role in roles:
            budget.check()
            sources[_member(role)] = consoles.enter_context(open_native_udp_probe_console(
                role.console, owner_uid=policy.uid, max_bytes=console_limit,
            ))
        yield batch, sources


def check_native_udp_peer_probe_batch(
    state: NativeQemuStateEnrollment, pairs: tuple[NativeUdpProbePair, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
) -> None:
    """Check one complete concurrent enrollment without reserving a run."""
    with _open_batch_inputs(
        state, pairs, policy=policy, namespace=namespace, budget=budget, operator_authorized=operator_authorized,
        max_frames_per_port=128,
    ) as (batch, _):
        batch.check_launch_ready(budget=budget)


def qualify_native_udp_peer_probe_batch_paused(
    state: NativeQemuStateEnrollment, pairs: tuple[NativeUdpProbePair, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, cleanup_seconds: float, operator_authorized: bool,
) -> tuple[dict[str, object], str]:
    """Admit and retire the enrolled native guests without running the probes."""
    if type(cleanup_seconds) not in (int, float) or not 0 < cleanup_seconds <= MAX_TIMEOUT_SECONDS:
        raise ContainmentRejected("Native UDP batch requires a bounded cleanup budget")
    with _open_batch_inputs(
        state, pairs, policy=policy, namespace=namespace, budget=budget, operator_authorized=operator_authorized,
        max_frames_per_port=128,
    ) as (batch, _):
        return batch.qualify_paused(
            namespace, budget=budget, cleanup_seconds=cleanup_seconds, operator_authorized=True, scope=UDP_PEER_BROKER_SCOPE,
        )


def _ready_receivers(
    pairs: tuple[NativeUdpProbePair, ...], sources: dict[BatchMember, _HeldConsole], budget: Budget, console_limit: int,
) -> dict[BatchMember, tuple[ActiveConsolePrefix, UdpPeerProbeStarted]]:
    prefixes: dict[BatchMember, ActiveConsolePrefix] = {}
    ready: dict[BatchMember, tuple[ActiveConsolePrefix, UdpPeerProbeStarted]] = {}
    receivers = {_member(pair.receiver): pair for pair in pairs}
    while len(ready) != len(receivers):
        for member, pair in receivers.items():
            if member in ready:
                continue
            budget.check()
            prefix = sources[member].read_prefix(prefixes.get(member))
            prefixes[member] = prefix
            started = find_udp_peer_receiver_started(prefix.data, routes=pair.receiver_routes, probe=pair.receiver_probe)
            if started is not None:
                ready[member] = prefix, started
            elif len(prefix.data) >= console_limit:
                raise ContainmentRejected("A UDP batch receiver exhausted its console limit before binding")
        budget.check()
        if len(ready) != len(receivers):
            sleep(min(0.025, max(0.0, budget.deadline - monotonic())))
    return ready


def _require_capture_window(
    captures: tuple[EthernetServiceResult, ...], instances: set[str], resume_ack_ns: tuple[tuple[BatchMember, int], ...],
    barrier: int, count: int,
) -> dict[str, EthernetServiceResult]:
    by_instance = {capture.instance_id: capture for capture in captures}
    windows = {(capture.window_start_ns, capture.window_end_ns) for capture in captures}
    if len(captures) != count or len(windows) != 1 or set(by_instance) != instances:
        raise ContainmentRejected("The UDP batch lacks complete captures from one shared broker window")
    (start, end), = windows
    times = [stamp for _, stamp in resume_ack_ns]
    if (
        len(times) != 2 * count or times != sorted(times) or not start <= times[0] <= times[-1] < end
        or not times[count - 1] <= barrier <= times[count]
        or any(observed < times[-1] for capture in captures for port in capture.captures for observed in port.completed_ns)
    ):
        raise ContainmentRejected("UDP batch observations do not preserve the shared receiver and traffic barriers")
    return by_instance


def run_native_udp_peer_probe_batch(
    state: NativeQemuStateEnrollment, pairs: tuple[NativeUdpProbePair, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, cleanup_seconds: float, operator_authorized: bool,
    max_frames_per_port: int = 128, reserve_output: Callable[[], None] | None = None,
) -> NativeUdpProbeBatchResult:
    """Run tagged environments together, then return evidence after verified retirement."""
    if type(cleanup_seconds) not in (int, float) or not 0 < cleanup_seconds <= MAX_TIMEOUT_SECONDS:
        raise ContainmentRejected("Native UDP batch requires a bounded cleanup budget")
    with _open_batch_inputs(
        state, pairs, policy=policy, namespace=namespace, budget=budget, operator_authorized=operator_authorized,
        max_frames_per_port=max_frames_per_port, reserve_output=reserve_output,
    ) as (batch, sources):
        receivers = tuple(pair.receiver for pair in pairs)
        senders = tuple(pair.sender for pair in pairs)
        order = tuple(role.guest.port for role in (*receivers, *senders))
        owners = tuple(_member(role) for role in (*receivers, *senders))
        count = len(pairs)
        resume_ack_ns: list[tuple[BatchMember, int]] = []
        receiver_barrier_ns: int | None = None
        ready: dict[BatchMember, tuple[ActiveConsolePrefix, UdpPeerProbeStarted]] = {}
        console_limit = min(policy.serial_limit_bytes, MAX_ROUTE_PROBE_CONSOLE_BYTES)

        def after_resume(port: EthernetPort, stage_budget: Budget) -> None:
            nonlocal ready, receiver_barrier_ns
            index = len(resume_ack_ns)
            if index >= len(order) or port != order[index] or (index >= count and receiver_barrier_ns is None):
                raise ContainmentRejected("UDP batch resume differs from the enrolled receiver-first order")
            resume_ack_ns.append((owners[index], monotonic_ns()))
            if index == count - 1:
                ready = _ready_receivers(pairs, sources, stage_budget, console_limit)
                receiver_barrier_ns = monotonic_ns()

        try:
            captures = batch.serve(
                namespace, budget=budget, max_ports=len(owners), max_frames_per_port=max_frames_per_port,
                operator_authorized=True, scope=UDP_PEER_BROKER_SCOPE, startup=QemuBatchStartup(order, after_resume),
            )
            if receiver_barrier_ns is None:
                raise ContainmentRejected("The UDP batch never established its complete receiver barrier")
            acknowledgements = tuple(resume_ack_ns)
            by_instance = _require_capture_window(
                captures, {pair.environment.instance_id for pair in pairs}, acknowledgements, receiver_barrier_ns, count,
            )
            exits = batch.require_clean_exits(budget=budget)
            by_member = {entry.owner.member: entry for entry in exits}
            if (
                len(exits) != len(owners) or set(by_member) != set(owners)
                or any(entry.owner.run_id != budget.run_id or entry.owner.boot_id != namespace.identity.boot_id for entry in exits)
            ):
                raise ContainmentRejected("UDP batch exit receipts differ from its complete original roster")
            results = []
            for pair in pairs:
                budget.check()
                sender, receiver = pair.sender.guest.port, pair.receiver.guest.port
                outgoing, incoming = _member(pair.sender), _member(pair.receiver)
                prefix, started = ready[incoming]
                sender_bytes = sources[outgoing].read_stopped()
                receiver_bytes = sources[incoming].read_stopped()
                if not receiver_bytes.startswith(prefix.data):
                    raise ContainmentRejected("A stopped UDP batch receiver lost its admitted readiness prefix")
                capture = by_instance[pair.environment.instance_id]
                trace = project_udp_peer_probe_trace(capture, environment=pair.environment, sender=sender, receiver=receiver)
                evidence = verify_udp_peer_probe_evidence(
                    pair.environment, sender=sender, receiver=receiver, sender_console=sender_bytes,
                    receiver_console=receiver_bytes, broker_trace=trace, tagged=True,
                )
                results.append(NativeUdpProbeResult(
                    budget.run_id, (by_member[outgoing], by_member[incoming]), started, prefix.data,
                    receiver_bytes, sender_bytes, capture, trace, evidence,
                ))
            budget.check()
            return NativeUdpProbeBatchResult(budget.run_id, tuple(results), acknowledgements, receiver_barrier_ns)
        finally:
            active = batch.active_run_id()
            if active is not None:
                if active != budget.run_id:
                    raise RecoveryRequired("Native UDP batch cleanup requires its original run ID")
                batch.stop(budget=Budget(budget.run_id, monotonic() + cleanup_seconds))
