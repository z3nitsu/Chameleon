# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the reviewed UDP peer qualification under one native deployment lease."""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext
from dataclasses import dataclass, field, replace
from time import monotonic, sleep

from .console_capture import ActiveConsolePrefix
from .controller import Budget, ContainmentRejected, RecoveryRequired
from .guest_route_enrollment import ScopedGuestRoutes, compile_scoped_guest_routes
from .host_link_identity import PinnedNetworkNamespace
from .link_topology import NetworkNamespaceIdentity
from .native_paused_enrollment import native_paused_enrollment_sha256
from .network_attribution import NetworkEnvironmentBindings
from .network_ethernet import EthernetPort
from .qemu_batch_journal import BatchMember, BatchOwner
from .qemu_ethernet_batch import QemuBatchStartup
from .qemu_ethernet_service import EthernetServiceResult, require_ethernet_service_budget
from .qemu_native_launcher import NativeQemuEthernetBatch, NativeQemuExit, NativeQemuGuest, NativeQemuLaunchPolicy, open_native_qemu_ethernet_batch
from .qemu_native_state import NativeQemuStateEnrollment
from .qemu_network_scope import QemuNetworkScope, require_qemu_network_scope
from .qemu_udp_probe_consoles import NativeUdpProbeConsole, _HeldConsole, open_native_udp_probe_console
from .scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES
from .scoped_route_probe_receipt import ScopedRouteProbeReceipt
from .udp_peer_probe_capture import project_udp_peer_probe_trace
from .udp_peer_probe_console import UdpPeerProbeStarted, find_udp_peer_receiver_started
from .udp_peer_probe_enrollment import UdpPeerProbeEnrollment, compile_udp_peer_probe, require_probe_routes
from .udp_peer_probe_evidence import UdpPeerProbeEvidence, verify_udp_peer_probe_evidence
from .worlds import MAX_TIMEOUT_SECONDS


UDP_PEER_BROKER_SCOPE: QemuNetworkScope = "udp-qualification-v1"


class NativeUdpProbeActiveRun(RecoveryRequired):
    """The enrolled deployment has an earlier run that requires retirement."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        super().__init__("Retire the existing native batch before starting another UDP qualification")


@dataclass(frozen=True, slots=True)
class NativeUdpProbeGuest:
    """One guest's native enrollment, reviewed image and private console."""

    guest: NativeQemuGuest
    image: ScopedRouteProbeReceipt
    console: NativeUdpProbeConsole

    def __post_init__(self) -> None:
        if (
            type(self.guest) is not NativeQemuGuest or type(self.image) is not ScopedRouteProbeReceipt
            or type(self.console) is not NativeUdpProbeConsole
        ):
            raise ValueError("A native UDP guest requires exact boot, image and console enrollments")


@dataclass(frozen=True, slots=True)
class NativeUdpProbeResult:
    """Original observations for a completed and retired managed probe."""

    run_id: str
    exits: tuple[NativeQemuExit, ...]
    receiver_started: UdpPeerProbeStarted
    receiver_startup_prefix: bytes = field(repr=False)
    receiver_console: bytes = field(repr=False)
    sender_console: bytes = field(repr=False)
    broker_capture: EthernetServiceResult = field(repr=False)
    broker_trace: bytes = field(repr=False)
    evidence: UdpPeerProbeEvidence


def _require_image(guest: NativeUdpProbeGuest, routes: ScopedGuestRoutes, probe: UdpPeerProbeEnrollment) -> None:
    require_probe_routes(probe, routes)
    image, enrollment = guest.image, guest.guest
    if (
        image.machine_id != routes.machine_id or image.environment_sha256 != routes.environment_sha256
        or image.routes_sha256 != routes.sha256 or image.udp_probe_sha256 != probe.sha256
        or image.archive_sha256 != enrollment.boot_artifacts.initrd.sha256
        or image.kernel_command_line != enrollment.kernel_cmdline
    ):
        raise ContainmentRejected("The reviewed UDP image differs from the enrolled guest, routes or probe")


def _reviewed_udp_peer_inputs(
    environment: NetworkEnvironmentBindings, sender: NativeUdpProbeGuest, receiver: NativeUdpProbeGuest,
) -> tuple[ScopedGuestRoutes, UdpPeerProbeEnrollment]:
    """Select the fixture version using both reviewed images, before guest execution."""
    reviewed_digests = (sender.image.udp_probe_sha256, receiver.image.udp_probe_sha256)
    sender_port, receiver_port = sender.guest.port, receiver.guest.port
    sender_id, receiver_id = sender_port.attachment.machine_id, receiver_port.attachment.machine_id
    sender_mac, receiver_mac = sender_port.guest_mac.hex(":"), receiver_port.guest_mac.hex(":")
    for instance_id in (None, environment.instance_id):
        probes = compile_udp_peer_probe(
            environment.plan, sender=sender_id, receiver=receiver_id, sender_mac=sender_mac, receiver_mac=receiver_mac,
            instance_id=instance_id,
        )
        if (probes[0].sha256, probes[1].sha256) == reviewed_digests:
            sender_routes = compile_scoped_guest_routes(environment.plan, sender_id, sender_mac)
            receiver_routes = compile_scoped_guest_routes(environment.plan, receiver_id, receiver_mac)
            _require_image(sender, sender_routes, probes[0])
            _require_image(receiver, receiver_routes, probes[1])
            return receiver_routes, probes[1]
    raise ContainmentRejected("The reviewed UDP images require one matching fixture version and environment instance")


@contextmanager
def _open_native_udp_pair(
    state: NativeQemuStateEnrollment, environment: NetworkEnvironmentBindings, *, sender: NativeUdpProbeGuest,
    receiver: NativeUdpProbeGuest, policy: NativeQemuLaunchPolicy, namespace: PinnedNetworkNamespace,
    budget: Budget, operator_authorized: bool, max_frames_per_port: int, reserve_output: Callable[[], None] | None,
) -> Iterator[tuple[NativeQemuEthernetBatch, _HeldConsole, _HeldConsole, ScopedGuestRoutes, UdpPeerProbeEnrollment]]:
    if (
        operator_authorized is not True or type(state) is not NativeQemuStateEnrollment
        or type(environment) is not NetworkEnvironmentBindings or type(policy) is not NativeQemuLaunchPolicy
        or type(namespace) is not PinnedNetworkNamespace
        or type(sender) is not NativeUdpProbeGuest or type(receiver) is not NativeUdpProbeGuest
        or (reserve_output is not None and not callable(reserve_output))
    ):
        raise ContainmentRejected("Native UDP admission requires an authorized enrolled pair")
    require_ethernet_service_budget(budget, port_count=2, max_ports=2, max_frames_per_port=max_frames_per_port)
    budget.check()
    sender_port, receiver_port = sender.guest.port, receiver.guest.port
    if (
        sender_port == receiver_port or (sender_port.instance_id, receiver_port.instance_id) != (environment.instance_id,) * 2
        or set(environment.attachments) != {sender_port.attachment, receiver_port.attachment}
        or sender.image.archive_sha256 == receiver.image.archive_sha256
        or sender.console.identity == receiver.console.identity or sender.console.path == receiver.console.path
    ):
        raise ContainmentRejected("Native UDP qualification requires distinct images, consoles and exact enrolled ports")
    sender_id, receiver_id = sender_port.attachment.machine_id, receiver_port.attachment.machine_id
    require_qemu_network_scope(environment.plan, scope=UDP_PEER_BROKER_SCOPE, peer_routing=True)
    receiver_routes, receiver_probe = _reviewed_udp_peer_inputs(environment, sender, receiver)
    roles = (sender, receiver)
    guests = tuple(replace(role.guest, initrd_bytes=role.image.archive_bytes) for role in roles)

    console_limit = min(policy.serial_limit_bytes, MAX_ROUTE_PROBE_CONSOLE_BYTES)
    sources = {}

    def open_console(owner: BatchOwner, launch_budget: Budget) -> AbstractContextManager[int]:
        launch_budget.check()
        source = sources.get(owner.member)
        if owner.run_id != budget.run_id or source is None:
            raise ContainmentRejected("The native launch belongs to a different UDP console enrollment")
        return nullcontext(source.writer_fd)

    with ExitStack() as consoles, open_native_qemu_ethernet_batch(
        state, (environment,), guests=guests, policy=policy,
        namespace=namespace, open_console=open_console, operator_authorized=True,
    ) as batch:
        active_run_id = batch.active_run_id()
        if active_run_id is not None:
            raise NativeUdpProbeActiveRun(active_run_id)
        if any(role.guest.initrd_bytes not in (None, role.image.archive_bytes) for role in roles):
            raise ContainmentRejected("The native UDP initrd extent differs from the reviewed image receipt")
        if reserve_output is not None:
            budget.check()
            reserve_output()
            budget.check()
        sender_source = consoles.enter_context(open_native_udp_probe_console(
            sender.console, owner_uid=policy.uid, max_bytes=console_limit,
        ))
        receiver_source = consoles.enter_context(open_native_udp_probe_console(
            receiver.console, owner_uid=policy.uid, max_bytes=console_limit,
        ))
        sources.update({
            BatchMember(environment.instance_id, sender_id, sender.guest.binding.domain_uuid): sender_source,
            BatchMember(environment.instance_id, receiver_id, receiver.guest.binding.domain_uuid): receiver_source,
        })
        yield batch, sender_source, receiver_source, receiver_routes, receiver_probe


def check_native_udp_peer_probe(
    state: NativeQemuStateEnrollment, environment: NetworkEnvironmentBindings, *, sender: NativeUdpProbeGuest,
    receiver: NativeUdpProbeGuest, policy: NativeQemuLaunchPolicy, namespace: PinnedNetworkNamespace,
    budget: Budget, operator_authorized: bool,
) -> None:
    """Check the enrolled pair and host prerequisites without reserving a run."""
    with _open_native_udp_pair(
        state, environment, sender=sender, receiver=receiver, policy=policy, namespace=namespace, budget=budget,
        operator_authorized=operator_authorized, max_frames_per_port=128, reserve_output=None,
    ) as (batch, _sender_console, _receiver_console, _routes, _probe):
        batch.check_launch_ready(budget=budget)


def udp_probe_publication_enrollment_sha256(
    state: NativeQemuStateEnrollment, environment: NetworkEnvironmentBindings, *, sender: NativeUdpProbeGuest,
    receiver: NativeUdpProbeGuest, policy: NativeQemuLaunchPolicy, namespace: NetworkNamespaceIdentity,
) -> str:
    """Digest the protected native deployment inputs for the original UDP pair."""
    roles = (
        ("sender", sender.guest, sender.image, sender.console),
        ("receiver", receiver.guest, receiver.image, receiver.console),
    )
    return native_paused_enrollment_sha256(
        "udp-peer-probe", state, policy=policy, namespace=namespace, groups=((environment, roles),),
    )


def run_native_udp_peer_probe(
    state: NativeQemuStateEnrollment, environment: NetworkEnvironmentBindings, *, sender: NativeUdpProbeGuest,
    receiver: NativeUdpProbeGuest, policy: NativeQemuLaunchPolicy, namespace: PinnedNetworkNamespace,
    budget: Budget, cleanup_seconds: float, operator_authorized: bool, max_frames_per_port: int = 128,
    reserve_output: Callable[[], None] | None = None,
    publish_retired: Callable[[NativeUdpProbeResult, Callable[[str, int, int], None]], None] | None = None,
) -> NativeUdpProbeResult:
    """Run a new enrolled pair and return evidence after durable retirement.

    The operator independently reviews the build receipts and supplies freshly
    enrolled console files. This function waits for the receiver while the
    sender and broker remain gated. Cleanup has its own uncancelled budget.
    A reserved run that cannot be retired remains in the deployment journal.
    The optional output callback runs under the lease while the journal is
    idle, before console admission and durable launch reservation.
    The optional publication callback runs under that lease after retirement.
    """
    if type(cleanup_seconds) not in (int, float) or not 0 < cleanup_seconds <= MAX_TIMEOUT_SECONDS:
        raise ContainmentRejected("Native UDP qualification requires a bounded cleanup budget")
    if publish_retired is not None and not callable(publish_retired):
        raise ContainmentRejected("The native UDP probe publication callback must be callable")
    with _open_native_udp_pair(
        state, environment, sender=sender, receiver=receiver, policy=policy, namespace=namespace, budget=budget,
        operator_authorized=operator_authorized, max_frames_per_port=max_frames_per_port, reserve_output=reserve_output,
    ) as (batch, sender_source, receiver_source, receiver_routes, receiver_probe):
        sender_port, receiver_port = sender.guest.port, receiver.guest.port
        console_limit = min(policy.serial_limit_bytes, MAX_ROUTE_PROBE_CONSOLE_BYTES)
        prefix: ActiveConsolePrefix | None = None
        started: UdpPeerProbeStarted | None = None

        def after_resume(port: EthernetPort, stage_budget: Budget) -> None:
            nonlocal prefix, started
            if port == sender_port and started is not None:
                return
            if port != receiver_port or started is not None:
                raise ContainmentRejected("UDP startup differs from the enrolled receiver-first order")
            while started is None:
                stage_budget.check()
                prefix = receiver_source.read_prefix(prefix)
                started = find_udp_peer_receiver_started(prefix.data, routes=receiver_routes, probe=receiver_probe)
                stage_budget.check()
                if started is None:
                    if len(prefix.data) >= console_limit:
                        raise ContainmentRejected("The UDP receiver exhausted its console limit before binding")
                    sleep(min(0.025, max(0.0, stage_budget.deadline - monotonic())))

        retired = False
        try:
            captures = batch.serve(
                namespace, budget=budget, max_ports=2, max_frames_per_port=max_frames_per_port,
                operator_authorized=True, scope=UDP_PEER_BROKER_SCOPE,
                startup=QemuBatchStartup((receiver_port, sender_port), after_resume),
            )
            if started is None or prefix is None or len(captures) != 1:
                raise ContainmentRejected("The native UDP probe lacks its receiver startup proof or complete broker batch")
            capture, = captures
            trace = project_udp_peer_probe_trace(capture, environment=environment, sender=sender_port, receiver=receiver_port)
            exits = batch.require_clean_exits(budget=budget)
            sender_bytes = sender_source.read_stopped()
            receiver_bytes = receiver_source.read_stopped()
            if not receiver_bytes.startswith(prefix.data):
                raise ContainmentRejected("The stopped UDP receiver console lost its admitted readiness prefix")
            evidence = verify_udp_peer_probe_evidence(
                environment, sender=sender_port, receiver=receiver_port, sender_console=sender_bytes,
                receiver_console=receiver_bytes, broker_trace=trace,
                tagged=receiver_probe.traffic_tag_sha256 is not None,
            )
            budget.check()
            result = NativeUdpProbeResult(budget.run_id, exits, started, prefix.data, receiver_bytes, sender_bytes,
                                          capture, trace, evidence)
        finally:
            active_run_id = batch.active_run_id()
            if active_run_id is not None:
                if active_run_id != budget.run_id:
                    raise RecoveryRequired("Native UDP probe cleanup requires its original run ID")
                batch.stop(budget=Budget(budget.run_id, monotonic() + cleanup_seconds))
                retired = batch.active_run_id() is None
        if not retired:
            raise RecoveryRequired("Native UDP probe evidence requires verified retirement of its original run")
        if publish_retired is not None:
            enrollment_sha256 = udp_probe_publication_enrollment_sha256(
                state, environment, sender=sender, receiver=receiver, policy=policy, namespace=namespace.identity,
            )

            def bind_publication(manifest_sha256: str, directory_device: int, directory_inode: int) -> None:
                batch.record_udp_probe_packet_publication(
                    result.run_id, result.exits, enrollment_sha256=enrollment_sha256, manifest_sha256=manifest_sha256,
                    directory_device=directory_device, directory_inode=directory_inode,
                )

            publish_retired(result, bind_publication)
        return result
