# SPDX-License-Identifier: GPL-3.0-or-later
"""Explicit operator entry point for a dedicated zero-NIC network smoke deployment."""

from collections.abc import Callable
from pathlib import Path
from threading import Event

from .config import ConfigurationError
from .controller import Budget, Controller, RunRecord
from .evidence import EvidenceBundle
from .network_smoke_backend import NetworkSmokeBackend, network_smoke_replay_spec, network_smoke_run_spec
from .network_smoke_control import (
    NetworkSmokeConsoleAttribution, NetworkSmokeConsoleContext, NetworkSmokeLab, NetworkSmokeLibvirtControl,
)
from .network_smoke_direct_logs import NetworkSmokeDirectProviderPolicy
from .network_smoke_resources import zero_nic_collector_profiles
from .network_smoke_store import NetworkSmokeEvidenceStore
from .replay import ReplayLab, prepare_bundle_replay
from .smoke_cli import (
    _CONTROLLER_DB, _MUTATION_DB, _prepare_state, _private_path, _register_domain_state, _require_linux,
)
from .smoke_journal import SmokeJournal
from .worlds import WorldPlan


class NetworkSmokeSession:
    """Bind a reviewed provider and a private state root for explicit operations.

    The caller owns authorization for its dedicated VM. The virtlogd profile
    takes an independent console observer. The dedicated direct-file profile
    uses its native observation policy. Each action uses the ordinary controller
    lease and physical-domain registry.
    """

    def __init__(
        self, lab: NetworkSmokeLab, state_root: Path, *, operator_authorized: bool,
        observe_console: Callable[[NetworkSmokeConsoleContext, Budget], NetworkSmokeConsoleAttribution] | None = None,
    ) -> None:
        if type(lab) is not NetworkSmokeLab or operator_authorized is not True:
            raise ConfigurationError("Network smoke requires an authorized deployment and its qualified console observer")
        _require_linux()
        self._lab = lab
        self._state = _private_path(state_root, "network smoke state")
        if type(lab.log) is NetworkSmokeDirectProviderPolicy:
            if observe_console is not None:
                raise ConfigurationError("The direct profile requires its native console observer")
            if any(self._state.is_relative_to(log.directory) for log in (lab.log.logs.serial, lab.log.logs.diagnostics)):
                raise ConfigurationError("Network smoke state must be outside both bounded log mounts")
        elif not callable(observe_console):
            raise ConfigurationError("Network smoke requires the enrolled independent virtlogd console observer")
        self._observe_console = observe_console

    def _check_state_device(self, device: int) -> None:
        policy = self._lab.log
        if type(policy) is NetworkSmokeDirectProviderPolicy and device in (
            policy.logs.serial.directory_identity.device, policy.logs.diagnostics.directory_identity.device,
        ):
            raise ConfigurationError("Network smoke state must be outside both bounded log filesystems")

    def _register(self, *, allow_new: bool) -> None:
        identity = _prepare_state(self._state, recover=True)
        if identity is not None:
            self._check_state_device(identity.device)
            _register_domain_state(self._lab.binding, self._lab.sha256, self._state, identity, registration="existing")
            return
        if not allow_new:
            raise ConfigurationError("Network smoke requires existing registered controller and mutation journals")
        identity = _prepare_state(self._state, recover=False)
        assert identity is not None
        self._check_state_device(identity.device)
        _register_domain_state(self._lab.binding, self._lab.sha256, self._state, identity, registration="new")

    def _controller(
        self, world: WorldPlan, *, replay_of: str | None = None, replay_source_manifest_sha256: str | None = None,
        capture_resources: bool = False,
    ) -> Controller:
        lab = self._lab
        journal = SmokeJournal(self._state / _MUTATION_DB, deployment_sha256=lab.sha256)
        journal.require_settled()
        control = NetworkSmokeLibvirtControl(lab, journal, operator_authorized=True, observe_console=self._observe_console)
        evidence = NetworkSmokeEvidenceStore(self._state / "evidence", resource_identity=journal.identity)
        backend = NetworkSmokeBackend(
            control, evidence, world, replay_of=replay_of, replay_source_manifest_sha256=replay_source_manifest_sha256,
            capture_resources=capture_resources,
        )
        return Controller(self._state / _CONTROLLER_DB, lab.lab_id, backend, lab_binding_sha256=lab.sha256, publisher=evidence)

    def run(self, world: WorldPlan, *, cancellation: Event | None = None, capture_resources: bool = False) -> RunRecord:
        """Start an explicit run on the registered zero-NIC deployment."""
        if type(capture_resources) is not bool:
            raise ConfigurationError("Network smoke resource capture requires an explicit Boolean setting")
        spec = network_smoke_run_spec(world, fixture_sha256=self._lab.image.fixture_sha256)
        self._register(allow_new=True)
        return self._controller(world, capture_resources=capture_resources).run(spec, cancellation=cancellation)

    def recover(self, world: WorldPlan) -> RunRecord | None:
        """Reconcile a pending run with its original world, without resuming it."""
        spec = network_smoke_run_spec(world, fixture_sha256=self._lab.image.fixture_sha256)
        self._register(allow_new=False)
        return self._controller(world).recover(expected_spec=spec)

    def replay(
        self, source_experiment_id: str, *, cancellation: Event | None = None, manifest_sha256: str | None = None,
    ) -> RunRecord:
        """Verify a sealed source from this exact deployment before allocating a new run."""
        evidence_root = self._state / "evidence"
        if evidence_root.resolve() != evidence_root:
            raise ConfigurationError("Zero-NIC replay requires the original unlinked evidence directory")
        source = EvidenceBundle.open(evidence_root, source_experiment_id)
        plan = prepare_bundle_replay(source, manifest_sha256=manifest_sha256, require_network_smoke_analysis=True)
        binding = self._lab.binding
        lab = ReplayLab(self._lab.sha256, binding.domain_uuid, binding.snapshot_name, binding.snapshot_xml_sha256)
        spec = network_smoke_replay_spec(plan, lab, fixture_sha256=self._lab.image.fixture_sha256)
        capture_resources = zero_nic_collector_profiles(spec.fixture_sha256)[plan.collectors]
        self._register(allow_new=False)
        controller = self._controller(
            plan.world, replay_of=plan.source_experiment_id, replay_source_manifest_sha256=plan.source_manifest_sha256,
            capture_resources=capture_resources,
        )
        return controller.run(spec, cancellation=cancellation)
