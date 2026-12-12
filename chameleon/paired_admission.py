# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only bracket for the enrolled paired domains held paused."""

from dataclasses import dataclass
from hashlib import sha256
from math import isfinite

from .connected_link_observation import (
    ConnectedLinkDuringCaptureFacts, ConnectedLinkPreCaptureFacts, inspect_connected_link_before_capture, require_link_channels,
)
from .controller import Budget
from .host_link_identity import pin_network_namespace
from .libvirt_control import CommandRunner, _READ_VIRSH, _run_virsh
from .link_topology import LinkTopologyError, LinkTopologyPolicy
from .link_upper_state import SysfsNetworkView
from .network_smoke_direct_logs import NetworkSmokeDirectProvider
from .network_smoke_paired_observation import (
    PairedNetworkSmokeEnrollment, PairedNetworkSmokeObserver, PausedPairedNetworkSmokeFacts,
)
from .packet_socket_observation import PacketSocketAbsence, PacketSocketExclusivity, PacketSocketIdentity, _MAX_OBSERVATION_NS
from .paired_direct_logs import PairedDirectLogFacts, PairedDirectLogPolicy, inspect_paired_direct_logs, inspect_paired_direct_provider
from .simulator_paired_observation import PairedSimulatorEnrollment, PairedSimulatorObserver, PausedPairedSimulatorFacts
from .virtualization import PreflightError, _MAX_INFO_BYTES, _MAX_XML_BYTES, _check_domain_info


class PairedAdmissionError(PreflightError):
    """Paired observations could not establish one consistent paused state."""


class PairedProviderResponseRejected(PairedAdmissionError):
    """A read-only provider result failed the byte type or size checks."""


class PairedInventoryMismatch(PairedAdmissionError):
    """The provider did not list exactly the enrolled domain UUIDs."""


class PairedHostLinkChanged(PairedAdmissionError):
    """Successive host policy observations differ or overlap."""


class PairedCaptureScopeChanged(PairedAdmissionError):
    """The required packet socket state or its observation bracket changed."""


@dataclass(frozen=True, slots=True)
class PairedPausedObservation:
    """Paired provider, host and writer observations before any guest executes."""

    run_id: str
    analysis: PausedPairedNetworkSmokeFacts[PairedDirectLogPolicy, NetworkSmokeDirectProvider]
    simulator: PausedPairedSimulatorFacts
    logs: PairedDirectLogFacts
    earlier_link: ConnectedLinkPreCaptureFacts
    paused_link: ConnectedLinkPreCaptureFacts


def _require_host_scope(
    facts: ConnectedLinkPreCaptureFacts | ConnectedLinkDuringCaptureFacts,
    policy: LinkTopologyPolicy, view: SysfsNetworkView, budget: Budget, *,
    taps_attached: bool, socket_identity: PacketSocketIdentity | None = None,
) -> None:
    expected = ConnectedLinkPreCaptureFacts if socket_identity is None else ConnectedLinkDuringCaptureFacts
    if type(facts) is not expected or facts.run_id != budget.run_id or facts.view != view or (
        facts.topology.namespace, facts.topology.link_policy_sha256, facts.topology.bridge_ifindex,
        facts.topology.analysis_ifindex, facts.topology.simulator_ifindex,
    ) != (policy.namespace, policy.link.sha256, policy.link.bridge.ifindex, policy.analysis_ifindex, policy.simulator_ifindex):
        raise PairedAdmissionError("Paired observation requires the same run and enrolled host link")
    identity = policy.namespace, policy.link.sha256
    if (facts.firewall.namespace, facts.firewall.facts.link_policy_sha256) != identity or any(
        (item.namespace, item.link_policy_sha256) != identity for item in (facts.hooks, facts.qdiscs, facts.tcx)
    ):
        raise PairedAdmissionError("The host collectors differ from the enrolled network namespace or link")
    require_capture_bracket(facts, policy, taps_attached=taps_attached, socket_identity=socket_identity)


def require_capture_bracket(
    facts: ConnectedLinkPreCaptureFacts | ConnectedLinkDuringCaptureFacts,
    policy: LinkTopologyPolicy, *, taps_attached: bool, socket_identity: PacketSocketIdentity | None = None,
) -> None:
    """Check the socket table and TAP samples in one live or retained host observation."""
    first, last = facts.packet_sockets_before, facts.packet_sockets_after
    socket_type = PacketSocketAbsence if socket_identity is None else PacketSocketExclusivity
    if type(first) is not socket_type or type(last) is not socket_type or (
        socket_identity is not None and (first.identity != socket_identity or last.identity != socket_identity)
    ):
        raise PairedCaptureScopeChanged("The observed packet socket table differs from the required collection state")
    if first.namespace != policy.namespace or last.namespace != policy.namespace or not (
        facts.topology.before_ns <= first.before_ns < first.after_ns <= last.before_ns < last.after_ns <= facts.topology.after_ns
        and first.after_ns - first.before_ns <= _MAX_OBSERVATION_NS
        and last.after_ns - last.before_ns <= _MAX_OBSERVATION_NS
    ):
        raise PairedCaptureScopeChanged("The observed packet socket table is outside the host link observation bracket")
    try:
        require_link_channels(facts, policy, attached=taps_attached)
    except LinkTopologyError as exc:
        raise PairedHostLinkChanged("The TAP channel evidence differs from the required host observation") from exc


def _require_host_continuity(
    before: ConnectedLinkPreCaptureFacts | ConnectedLinkDuringCaptureFacts,
    after: ConnectedLinkPreCaptureFacts | ConnectedLinkDuringCaptureFacts,
) -> None:
    if before.topology.after_ns >= after.tap_channels.before.analysis.observed_at_ns or (
        before.ruleset_generation, before.firewall, before.hooks, before.qdiscs, before.tcx,
        before.packet_sockets_before.namespace, before.packet_sockets_after.namespace,
    ) != (
        after.ruleset_generation, after.firewall, after.hooks, after.qdiscs, after.tcx,
        after.packet_sockets_before.namespace, after.packet_sockets_after.namespace,
    ):
        raise PairedHostLinkChanged("The host link policy or observation order changed across paused startup")


def _read_only_provider(uri: str, runner: CommandRunner) -> CommandRunner:
    def read_provider(argv: tuple[str, ...], limit: int, budget: Budget) -> bytes:
        if argv[:len(_READ_VIRSH)] != _READ_VIRSH:
            raise PairedAdmissionError("Paired admission permits only read-only libvirt queries")
        budget.check()
        raw = runner((*argv[:2], uri, *argv[3:]), limit, budget)
        budget.check()
        if type(raw) is not bytes or not 0 < len(raw) <= limit:
            raise PairedProviderResponseRejected("The enrolled provider response was empty or exceeded its bound")
        return raw

    return read_provider


def _require_visible_pair(read_provider: CommandRunner, topology: LinkTopologyPolicy, budget: Budget) -> None:
    raw = read_provider((*_READ_VIRSH, "list", "--all", "--uuid"), _MAX_INFO_BYTES, budget)
    expected = sorted(role.domain_uuid.encode("ascii") for role in (topology.link.analysis, topology.link.simulator))
    if sorted(raw.split()) != expected:
        raise PairedInventoryMismatch("The visible libvirt inventory differs from the two enrolled domains")


def observe_paused_pair(
    policy: PairedDirectLogPolicy, provider: NetworkSmokeDirectProvider, view: SysfsNetworkView,
    analysis: PairedNetworkSmokeEnrollment[PairedDirectLogPolicy, NetworkSmokeDirectProvider],
    simulator: PairedSimulatorEnrollment, before: ConnectedLinkPreCaptureFacts, budget: Budget, *,
    operator_authorized: bool, runner: CommandRunner = _run_virsh,
) -> PairedPausedObservation:
    """Join the same-run pre-start host proof with both paused provider generations.

    The caller holds the pair's lease. A lifecycle that uses these observations
    must durably bind the earlier provider and host samples before either
    paused-start intent. The dedicated provider
    has unfiltered domain visibility. Exclude concurrent changes for the whole
    run, and use an external watchdog for native kernel waits. This function
    performs read-only provider queries and supplies no resume authority.
    """
    if (
        operator_authorized is not True or type(policy) is not PairedDirectLogPolicy or type(provider) is not NetworkSmokeDirectProvider
        or type(analysis) is not PairedNetworkSmokeEnrollment or type(simulator) is not PairedSimulatorEnrollment
        or type(budget) is not Budget or not isfinite(budget.deadline) or not callable(runner)
    ):
        raise PairedAdmissionError("Paired observation requires explicit authorization and a finite enrolled run scope")
    budget.check()
    topology = analysis.topology
    if (
        type(topology) is not LinkTopologyPolicy or type(view) is not SysfsNetworkView or view.namespace != topology.namespace
        or simulator.topology != topology or analysis.run_id != budget.run_id or simulator.run_id != budget.run_id
        or analysis.log_policy != policy or simulator.log_policy != policy or analysis.log != provider or simulator.log != provider
        or (analysis.binding.domain_uuid, simulator.binding.domain_uuid) != (topology.link.analysis.domain_uuid, topology.link.simulator.domain_uuid)
        or topology.namespace.boot_id != policy.provider.logs.serial.host_boot_id
    ):
        raise PairedAdmissionError("The paused domain enrollments do not belong to this provider, run and link")
    _require_host_scope(before, topology, view, budget, taps_attached=False)

    def observe_provider(current_budget: Budget) -> NetworkSmokeDirectProvider:
        observed = inspect_paired_direct_provider(
            policy, analysis.boot_policy, simulator.boot_policy, current_budget,
            expected_network_namespace=topology.namespace, operator_authorized=True,
        )
        if observed != provider or observed.endpoint.uri != policy.provider.uri:
            raise PairedAdmissionError("The paired direct provider differs from the enrolled pre-start observation")
        return observed

    read_provider = _read_only_provider(provider.endpoint.uri, runner)

    def require_paused(paused: PausedPairedNetworkSmokeFacts | PausedPairedSimulatorFacts) -> None:
        uuid = paused.enrollment.binding.domain_uuid
        name, active_id = _check_domain_info(
            read_provider((*_READ_VIRSH, "dominfo", "--domain", uuid), _MAX_INFO_BYTES, budget), uuid, state="paused",
        )
        state = read_provider((*_READ_VIRSH, "domstate", "--domain", uuid, "--reason"), _MAX_INFO_BYTES, budget)
        xml = read_provider((*_READ_VIRSH, "dumpxml", "--domain", uuid), _MAX_XML_BYTES, budget)
        if (name, int(active_id), state.strip(), sha256(xml).hexdigest()) != (
            paused.qemu.domain_name, paused.active.active_id, b"paused (user)", paused.active.domain_xml_sha256,
        ):
            raise PairedAdmissionError("One of the paused domains changed after the final host observation")

    with pin_network_namespace(expected=topology.namespace) as pinned:
        observe_provider(budget)
        _require_visible_pair(read_provider, topology, budget)
        a = PairedNetworkSmokeObserver(read_provider, pinned=pinned, inspect_log=observe_provider, operator_authorized=True)
        s = PairedSimulatorObserver(read_provider, pinned=pinned, inspect_log=observe_provider, operator_authorized=True)
        first_analysis = a.check_paused(analysis, budget)
        first_simulator = s.check_paused(simulator, budget)
        logs = inspect_paired_direct_logs(policy, provider, first_analysis, first_simulator, budget, operator_authorized=True)
        if s.check_paused(simulator, budget) != first_simulator or a.check_paused(analysis, budget) != first_analysis:
            raise PairedAdmissionError("One of the paused domains changed during paired writer observation")
        _require_visible_pair(read_provider, topology, budget)
        after = inspect_connected_link_before_capture(
            topology, view, budget, taps_attached=True, operator_authorized=True,
        )
        _require_host_scope(after, topology, view, budget, taps_attached=True)
        _require_host_continuity(before, after)
        observe_provider(budget)
        require_paused(first_analysis)
        require_paused(first_simulator)
        pinned.recheck()
    budget.check()
    return PairedPausedObservation(budget.run_id, first_analysis, first_simulator, logs, before, after)
