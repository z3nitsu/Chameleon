# SPDX-License-Identifier: GPL-3.0-or-later
"""Explicit operator entry point for a dedicated zero-NIC network smoke deployment."""

from collections.abc import Callable
from pathlib import Path
from threading import Event

from .config import ConfigurationError
from .controller import Budget, Controller, RunRecord
from .network_smoke_backend import NetworkSmokeBackend, network_smoke_replay_spec, network_smoke_run_spec
from .network_smoke_control import (
    NetworkSmokeConsoleAttribution, NetworkSmokeConsoleContext, NetworkSmokeLab, NetworkSmokeLibvirtControl,
)
from .network_smoke_store import NetworkSmokeEvidenceStore
from .replay import ReplayLab, prepare_replay
from .smoke_cli import (
    _CONTROLLER_DB, _MUTATION_DB, _prepare_state, _private_path, _register_domain_state, _require_linux,
)
from .smoke_journal import SmokeJournal
from .worlds import WorldPlan


class NetworkSmokeSession:
    """Bind a reviewed provider and a private state root for explicit operations.

    The caller supplies an independently qualified console observer for this
    deployment and owns authorization for its dedicated VM. Construction
    performs no provider operations. Each action acquires the ordinary
    controller lease through the same physical-domain registry as Blackout.
    """

    def __init__(
        self, lab: NetworkSmokeLab, state_root: Path, *, operator_authorized: bool,
        observe_console: Callable[[NetworkSmokeConsoleContext, Budget], NetworkSmokeConsoleAttribution],
    ) -> None:
        if type(lab) is not NetworkSmokeLab or operator_authorized is not True or not callable(observe_console):
            raise ConfigurationError("Network smoke requires an authorized deployment and its qualified console observer")
        _require_linux()
        self._lab = lab
        self._state = _private_path(state_root, "network smoke state")
        self._observe_console = observe_console

    def _register(self, *, allow_new: bool) -> None:
        identity = _prepare_state(self._state, recover=True)
        if identity is not None:
            _register_domain_state(self._lab.binding, self._lab.sha256, self._state, identity, registration="existing")
            return
        if not allow_new:
            raise ConfigurationError("Network smoke requires existing registered controller and mutation journals")
        identity = _prepare_state(self._state, recover=False)
        assert identity is not None
        _register_domain_state(self._lab.binding, self._lab.sha256, self._state, identity, registration="new")

    def _controller(self, world: WorldPlan, *, replay_of: str | None = None) -> Controller:
        lab = self._lab
        journal = SmokeJournal(self._state / _MUTATION_DB, deployment_sha256=lab.sha256)
        journal.require_settled()
        control = NetworkSmokeLibvirtControl(lab, journal, operator_authorized=True, observe_console=self._observe_console)
        evidence = NetworkSmokeEvidenceStore(self._state / "evidence")
        backend = NetworkSmokeBackend(control, evidence, world, replay_of=replay_of)
        return Controller(self._state / _CONTROLLER_DB, lab.lab_id, backend, lab_binding_sha256=lab.sha256, publisher=evidence)

    def run(self, world: WorldPlan, *, cancellation: Event | None = None) -> RunRecord:
        """Start an explicit run on the registered zero-NIC deployment."""
        spec = network_smoke_run_spec(world)
        self._register(allow_new=True)
        return self._controller(world).run(spec, cancellation=cancellation)

    def recover(self, world: WorldPlan) -> RunRecord | None:
        """Reconcile a pending run with its original world, without resuming it."""
        spec = network_smoke_run_spec(world)
        self._register(allow_new=False)
        return self._controller(world).recover(expected_spec=spec)

    def replay(self, source_experiment_id: str, *, cancellation: Event | None = None) -> RunRecord:
        """Verify a sealed source from this exact deployment before allocating a new run."""
        self._register(allow_new=False)
        plan = prepare_replay(self._state / "evidence", source_experiment_id)
        binding = self._lab.binding
        spec = network_smoke_replay_spec(plan, ReplayLab(
            self._lab.sha256, binding.domain_uuid, binding.snapshot_name, binding.snapshot_xml_sha256,
        ))
        return self._controller(plan.world, replay_of=plan.source_experiment_id).run(spec, cancellation=cancellation)
