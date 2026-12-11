# SPDX-License-Identifier: GPL-3.0-or-later
"""Qualify distinct responses from shared DNS frontends in managed native batches."""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from time import monotonic, monotonic_ns

from .controller import Budget, ContainmentRejected, RecoveryRequired
from .dns_frontend_probe_enrollment import (
    DnsFrontendProbeEnrollment, DnsFrontendProbeEnrollmentError, compile_dns_frontend_probe, require_shared_dns_study_service,
)
from .dns_frontend_probe_evidence import DnsFrontendProbeCaptureEvidence, verify_dns_frontend_probe_capture
from .host_link_identity import PinnedNetworkNamespace
from .link_topology import NetworkNamespaceIdentity
from .native_paused_enrollment import native_paused_enrollment_sha256
from .network_attribution import NetworkAttributor, NetworkEnvironmentBindings, _MAX_ENVIRONMENTS
from .network_environment import MAX_MACHINES
from .network_ethernet import EthernetPort
from .probe_profile import SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE
from .qemu_batch_journal import BatchMember, BatchOwner
from .qemu_ethernet_batch import QemuBatchStartup
from .qemu_ethernet_service import EthernetServiceResult, require_ethernet_service_budget
from .qemu_native_launcher import NativeQemuEthernetBatch, NativeQemuExit, NativeQemuGuest, NativeQemuLaunchPolicy, open_native_qemu_ethernet_batch
from .qemu_native_state import NativeQemuStateEnrollment
from .qemu_udp_probe_consoles import NativeUdpProbeConsole, _HeldConsole, open_native_udp_probe_console
from .scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES
from .scoped_route_probe_receipt import ScopedDnsFrontendProbeReceipt
from .worlds import MAX_TIMEOUT_SECONDS


@dataclass(frozen=True, slots=True)
class NativeDnsFrontendClient:
    """One managed guest with its reviewed DNS probe image and private console."""

    guest: NativeQemuGuest
    image: ScopedDnsFrontendProbeReceipt
    console: NativeUdpProbeConsole

    def __post_init__(self) -> None:
        if (
            type(self.guest) is not NativeQemuGuest or type(self.image) is not ScopedDnsFrontendProbeReceipt
            or type(self.console) is not NativeUdpProbeConsole
            or self.guest.kernel_cmdline != SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE
            or self.image.archive_sha256 != self.guest.boot_artifacts.initrd.sha256
            or self.guest.initrd_bytes not in (None, self.image.archive_bytes)
        ):
            raise ContainmentRejected("A native DNS client requires its reviewed image, boot pin and console")

    @property
    def member(self) -> BatchMember:
        port = self.guest.port
        return BatchMember(port.instance_id, port.attachment.machine_id, self.guest.binding.domain_uuid)


@dataclass(frozen=True, slots=True)
class NativeDnsFrontendEnvironment:
    """One enrolled environment with a common DNS service and both response modes."""

    environment: NetworkEnvironmentBindings
    clients: tuple[NativeDnsFrontendClient, ...]
    probes: tuple[DnsFrontendProbeEnrollment, ...] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if (
            type(self.environment) is not NetworkEnvironmentBindings or type(self.clients) is not tuple
            or not 2 <= len(self.clients) <= MAX_MACHINES
            or any(type(client) is not NativeDnsFrontendClient for client in self.clients)
        ):
            raise ContainmentRejected("A shared DNS study requires a bounded typed environment and client inventory")
        environment = self.environment
        roster = tuple(client.guest.port for client in self.clients)
        if (
            len(roster) != len(environment.attachments)
            or any(port.instance_id != environment.instance_id for port in roster)
            or {port.attachment for port in roster} != set(environment.attachments)
        ):
            raise ContainmentRejected("A shared DNS study requires the full enrolled client inventory")
        NetworkAttributor((environment,))
        probes = []
        for port, client in zip(roster, self.clients, strict=True):
            probe = compile_dns_frontend_probe(
                environment.plan, port.attachment.machine_id, port.guest_mac.hex(":"), instance_id=environment.instance_id,
            )
            image = client.image
            if (
                (image.machine_id, image.environment_sha256, image.routes_sha256, image.dns_probe_sha256)
                != (port.attachment.machine_id, environment.plan.sha256, probe.routes_sha256, probe.sha256)
            ):
                raise ContainmentRejected("The DNS boot image differs from its exact enrolled client and route profile")
            probes.append(probe)
        enrolled = tuple(probes)
        try:
            require_shared_dns_study_service(environment.plan, enrolled)
        except DnsFrontendProbeEnrollmentError as exc:
            raise ContainmentRejected(str(exc)) from exc
        object.__setattr__(self, "probes", enrolled)


@dataclass(frozen=True, slots=True)
class NativeDnsFrontendObservation:
    """The original stopped consoles, broker capture and replay result for an environment."""

    consoles: tuple[tuple[EthernetPort, bytes], ...] = field(repr=False)
    capture: EthernetServiceResult = field(repr=False)
    evidence: DnsFrontendProbeCaptureEvidence


@dataclass(frozen=True, slots=True)
class NativeDnsFrontendStudyResult:
    """Observations from a completed run returned after verified retirement."""

    run_id: str
    environments: tuple[NativeDnsFrontendObservation, ...]
    exits: tuple[NativeQemuExit, ...]
    resume_ack_ns: tuple[tuple[BatchMember, int], ...]


class NativeDnsFrontendActiveRun(RecoveryRequired):
    """The original deployment requires retirement before a fresh study."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        super().__init__("Retire the existing native batch before starting another DNS study")


def require_native_dns_frontend_layout(
    state: NativeQemuStateEnrollment, groups: tuple[NativeDnsFrontendEnvironment, ...], policy: NativeQemuLaunchPolicy,
) -> tuple[NativeDnsFrontendClient, ...]:
    """Validate the complete deployment and disjoint resources before opening native files."""
    if (
        type(state) is not NativeQemuStateEnrollment or type(policy) is not NativeQemuLaunchPolicy or state.uid != policy.uid
        or type(groups) is not tuple or not 1 <= len(groups) <= _MAX_ENVIRONMENTS
        or any(type(group) is not NativeDnsFrontendEnvironment for group in groups)
    ):
        raise ContainmentRejected("A native DNS study requires a bounded set of environments and an enrolled deployment")
    NetworkAttributor(tuple(group.environment for group in groups))
    clients = tuple(client for group in groups for client in group.clients)
    console_paths = {client.console.path.as_posix() for client in clients}
    wire_slots = {(probe.local_address, probe.frontend_address, probe.source_port, probe.transaction_id)
                  for group in groups for probe in group.probes}
    count = len(clients)
    if (
        len(state.members) != count or set(state.members) != {client.member for client in clients}
        or len({client.guest.binding.domain_uuid for client in clients}) != count
        or len(console_paths) != count or len({client.console.identity for client in clients}) != count
        or len({client.image.archive_sha256 for client in clients}) != count or len(wire_slots) != count
    ):
        raise ContainmentRejected("A native DNS study requires distinct enrolled domains, consoles, images and wire tuples")
    if (
        sum(client.guest.vcpus for client in clients) > policy.max_vcpus
        or sum(client.guest.memory_mib for client in clients) > policy.max_memory_mib
    ):
        raise ContainmentRejected("The native DNS study exceeds its enrolled aggregate CPU or memory limit")
    boot_pins = {}
    for client in clients:
        boot = client.guest.boot_artifacts
        for pin in (boot.kernel, boot.initrd):
            if pin.path in console_paths or boot_pins.setdefault(pin.path, pin) != pin:
                raise ContainmentRejected("The native DNS study has aliased consoles or conflicting shared boot inputs")
    return clients


@contextmanager
def _open_dns_study(
    state: NativeQemuStateEnrollment, groups: tuple[NativeDnsFrontendEnvironment, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool, max_frames_per_port: int,
    reserve_output: Callable[[], None] | None = None,
) -> Iterator[tuple[NativeQemuEthernetBatch, dict[BatchMember, _HeldConsole]]]:
    if (
        operator_authorized is not True or type(namespace) is not PinnedNetworkNamespace
        or (reserve_output is not None and not callable(reserve_output))
    ):
        raise ContainmentRejected("A native DNS study requires an authorized enrolled namespace")
    clients = require_native_dns_frontend_layout(state, groups, policy)
    require_ethernet_service_budget(budget, port_count=len(clients), max_ports=len(clients), max_frames_per_port=max_frames_per_port)
    budget.check()
    guests = tuple(replace(client.guest, initrd_bytes=client.image.archive_bytes) for client in clients)
    sources: dict[BatchMember, _HeldConsole] = {}

    def open_console(owner: BatchOwner, launch_budget: Budget) -> AbstractContextManager[int]:
        launch_budget.check()
        source = sources.get(owner.member)
        if owner.run_id != budget.run_id or source is None:
            raise ContainmentRejected("The native launch belongs to a different DNS console enrollment")
        return nullcontext(source.writer_fd)

    with ExitStack() as consoles, open_native_qemu_ethernet_batch(
        state, tuple(group.environment for group in groups), guests=guests, policy=policy, namespace=namespace,
        open_console=open_console, operator_authorized=True,
    ) as batch:
        active = batch.active_run_id()
        if active is not None:
            raise NativeDnsFrontendActiveRun(active)
        if reserve_output is not None:
            budget.check()
            reserve_output()
        limit = min(policy.serial_limit_bytes, MAX_ROUTE_PROBE_CONSOLE_BYTES)
        for client in clients:
            budget.check()
            sources[client.member] = consoles.enter_context(open_native_udp_probe_console(
                client.console, owner_uid=policy.uid, max_bytes=limit,
            ))
        yield batch, sources


def check_native_dns_frontend_study(
    state: NativeQemuStateEnrollment, groups: tuple[NativeDnsFrontendEnvironment, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
) -> None:
    """Check native launch prerequisites with the original study inputs held."""
    with _open_dns_study(
        state, groups, policy=policy, namespace=namespace, budget=budget, operator_authorized=operator_authorized,
        max_frames_per_port=32,
    ) as (batch, _):
        batch.check_launch_ready(budget=budget)


def dns_paused_enrollment_sha256(
    state: NativeQemuStateEnrollment, groups: tuple[NativeDnsFrontendEnvironment, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: NetworkNamespaceIdentity,
) -> str:
    """Hash the reviewed DNS client and deployment enrollment used for paused admission."""
    enrollments = tuple(
        (group.environment, tuple(("client", client.guest, client.image, client.console) for client in group.clients))
        for group in groups
    )
    return native_paused_enrollment_sha256("dns-frontend-study", state, policy=policy, namespace=namespace, groups=enrollments)


def qualify_native_dns_frontend_study_paused(
    state: NativeQemuStateEnrollment, groups: tuple[NativeDnsFrontendEnvironment, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, cleanup_seconds: float, operator_authorized: bool,
) -> tuple[dict[str, object], str]:
    """Verify the enrolled DNS roster and retire it before any guest resumes."""
    if type(cleanup_seconds) not in (int, float) or not 0 < cleanup_seconds <= MAX_TIMEOUT_SECONDS:
        raise ContainmentRejected("The native DNS study requires a bounded cleanup budget")
    with _open_dns_study(
        state, groups, policy=policy, namespace=namespace, budget=budget, operator_authorized=operator_authorized,
        max_frames_per_port=1,
    ) as (batch, _):
        enrollment_sha256 = dns_paused_enrollment_sha256(state, groups, policy=policy, namespace=namespace.identity)
        return batch.qualify_paused(
            namespace, budget=budget, cleanup_seconds=cleanup_seconds, operator_authorized=True,
            enrollment_sha256=enrollment_sha256,
        )


def _verify_study_window(
    captures: tuple[EthernetServiceResult, ...], groups: tuple[NativeDnsFrontendEnvironment, ...],
    acknowledgements: tuple[tuple[BatchMember, int], ...], roster: tuple[BatchMember, ...],
) -> dict[str, EthernetServiceResult]:
    by_instance = {capture.instance_id: capture for capture in captures}
    windows = {(capture.window_start_ns, capture.window_end_ns) for capture in captures}
    if len(captures) != len(groups) or len(windows) != 1 or set(by_instance) != {group.environment.instance_id for group in groups}:
        raise ContainmentRejected("The native DNS study lacks one shared broker window for its enrolled environments")
    (start, end), = windows
    owners = tuple(member for member, _ in acknowledgements)
    times = tuple(stamp for _, stamp in acknowledgements)
    if (
        owners != roster or times != tuple(sorted(times)) or not start <= times[0] <= times[-1] < end
        or any(stamp < times[-1] for capture in captures for port in capture.captures for stamp in port.completed_ns)
    ):
        raise ContainmentRejected("The native DNS broker observations differ from the completed resume barrier")
    return by_instance


def run_native_dns_frontend_study(
    state: NativeQemuStateEnrollment, groups: tuple[NativeDnsFrontendEnvironment, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool, cleanup_seconds: float,
    max_frames_per_port: int = 32, reserve_output: Callable[[], None] | None = None,
    publish_retired: Callable[[NativeDnsFrontendStudyResult, Callable[[str, int, int], None]], None] | None = None,
) -> NativeDnsFrontendStudyResult:
    """Run the enrolled shared frontend workload and verify each client's original observations."""
    if type(cleanup_seconds) not in (int, float) or not 0 < cleanup_seconds <= MAX_TIMEOUT_SECONDS:
        raise ContainmentRejected("A native DNS study requires a bounded cleanup budget")
    if publish_retired is not None and not callable(publish_retired):
        raise ContainmentRejected("The native DNS study publication callback must be callable")
    with _open_dns_study(
        state, groups, policy=policy, namespace=namespace, budget=budget, operator_authorized=operator_authorized,
        max_frames_per_port=max_frames_per_port, reserve_output=reserve_output,
    ) as (batch, sources):
        clients = tuple(client for group in groups for client in group.clients)
        ports = tuple(client.guest.port for client in clients)
        roster = tuple(client.member for client in clients)
        acknowledgements: list[tuple[BatchMember, int]] = []

        def after_resume(port: EthernetPort, stage: Budget) -> None:
            stage.check()
            index = len(acknowledgements)
            if index >= len(ports) or ports[index] != port:
                raise ContainmentRejected("The native DNS study resume differs from the enrolled order")
            acknowledgements.append((roster[index], monotonic_ns()))

        try:
            captures = batch.serve(
                namespace, budget=budget, max_ports=len(ports), max_frames_per_port=max_frames_per_port,
                operator_authorized=True, startup=QemuBatchStartup(ports, after_resume),
            )
            resume_ack_ns = tuple(acknowledgements)
            by_instance = _verify_study_window(captures, groups, resume_ack_ns, roster)
            exits = batch.require_clean_exits(budget=budget)
            if (
                len(exits) != len(roster) or {entry.owner.member for entry in exits} != set(roster)
                or any(entry.owner.run_id != budget.run_id or entry.owner.boot_id != namespace.identity.boot_id for entry in exits)
            ):
                raise ContainmentRejected("The native DNS study requires clean exit receipts for its original roster")
            observations = []
            for group in groups:
                budget.check()
                consoles = tuple((client.guest.port, sources[client.member].read_stopped()) for client in group.clients)
                capture = by_instance[group.environment.instance_id]
                evidence = verify_dns_frontend_probe_capture(
                    group.environment, ports=tuple(port for port, _ in consoles), consoles=dict(consoles), capture=capture,
                )
                observations.append(NativeDnsFrontendObservation(consoles, capture, evidence))
            budget.check()
            result = NativeDnsFrontendStudyResult(budget.run_id, tuple(observations), exits, resume_ack_ns)
        finally:
            active = batch.active_run_id()
            if active is not None:
                if active != budget.run_id:
                    raise RecoveryRequired("Native DNS study cleanup requires its original run ID")
                batch.stop(budget=Budget(budget.run_id, monotonic() + cleanup_seconds))

        if publish_retired is not None:
            enrollment_sha256 = dns_paused_enrollment_sha256(state, groups, policy=policy, namespace=namespace.identity)

            def bind_publication(manifest_sha256: str, directory_device: int, directory_inode: int) -> None:
                batch.record_dns_packet_publication(
                    result.run_id, result.exits, enrollment_sha256=enrollment_sha256, manifest_sha256=manifest_sha256,
                    directory_device=directory_device, directory_inode=directory_inode,
                )

            publish_retired(result, bind_publication)
        return result


def recover_native_dns_frontend_study(
    state: NativeQemuStateEnrollment, groups: tuple[NativeDnsFrontendEnvironment, ...], *, policy: NativeQemuLaunchPolicy,
    namespace: PinnedNetworkNamespace, budget: Budget, operator_authorized: bool,
) -> None:
    """Retire the exact original study under the native recovery lease."""
    if operator_authorized is not True or type(namespace) is not PinnedNetworkNamespace:
        raise ContainmentRejected("Native DNS study recovery requires an authorized enrolled namespace")
    clients = require_native_dns_frontend_layout(state, groups, policy)

    def refuse_console(owner: BatchOwner, launch_budget: Budget) -> AbstractContextManager[int]:
        raise RecoveryRequired("The native DNS recovery lease permits retirement only")

    budget.check()
    with open_native_qemu_ethernet_batch(
        state, tuple(group.environment for group in groups), guests=tuple(client.guest for client in clients),
        policy=policy, namespace=namespace, open_console=refuse_console, operator_authorized=True, recover=True,
    ) as batch:
        batch.stop(budget=budget)
