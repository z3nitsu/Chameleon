# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconstruct a Windows export handoff from outside the enrolled Linux workload."""

from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re

from .boot_artifacts import _SHA256
from .config import decode_json_object
from .connected_qemu_runtime import _require_caller_pid_namespace
from .controller import Budget, ContainmentRejected
from .evidence_manifest import canonical_json
from .host_link_identity import HostLinkIdentityError, _boot_id, _identity, _open_directory, _require_procfs
from .qemu_stream_attachment import _read_generation_argv
from .tap_descriptor import _KCMP_FILE, _native_abi
from .windows_boot_assignment import AssignmentSource
from .windows_deployment import require_operator
from .windows_export_frame import ExportBinding
from .windows_export_writer import ExportWriter, _same, _slots, _tables
from .windows_inspection_threads import InspectionThreads
from .windows_installer_files import _check_budget
from .windows_supervision import _Process
from .windows_supervisor_arguments import SupervisorCommands, TrialProviderLayout, intent_digests, trial_provider_layout
from .windows_supervisor_roles import SupervisorRoles
from .windows_supervisor_sockets import preflight_sockets
from .windows_trial_leases import TrialReservation
from .windows_trial_resources import TrialResources


_ERROR = "Cannot confirm the supervised Windows export pipe"
_CLOSED = object()


def _require(ok: bool) -> None:
    if not ok:
        raise ContainmentRejected(_ERROR)


def _sample_export_roles(
    controller: _Process, provider: _Process, tpm: _Process, *, reader: int, budget: Budget,
) -> ExportWriter:
    """Read pinned process metadata twice. Never duplicate a workload endpoint."""
    try:
        require_operator()
        _check_budget(budget)
        _require(_native_abi() and type(reader) is int and 3 <= reader < 2**31)
        _require(len({os.getpid(), controller.pid, provider.pid, tpm.pid}) == 4)
        with ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            _require_caller_pid_namespace(proc)
            observer = _open_directory(stack, str(os.getpid()), parent=proc)

            def check_processes() -> None:
                budget.check()
                controller.check(proc)
                provider.check(proc, parent=controller.pid)
                tpm.check(proc, parent=controller.pid)

            check_processes()
            groups = [
                InspectionThreads.hold(stack, process.directory, process.pid, budget)
                for process in (controller, provider, tpm)
            ]
            groups.append(InspectionThreads.hold(stack, observer, os.getpid(), budget))
            initial = [_tables(group, budget) for group in groups]
            descriptors = _open_directory(stack, "fd", parent=controller.directory)
            name = str(reader)
            target = os.readlink(name, dir_fd=descriptors)
            _require(re.fullmatch(r"pipe:\[[1-9][0-9]{0,19}\]", target) is not None)
            identity = _identity(os.stat(name, dir_fd=descriptors))
            _require(target == f"pipe:[{identity[1]}]")

            def sample() -> ExportWriter:
                owner = _slots(controller.directory, identity, budget, reader=reader)
                writers = _slots(provider.directory, identity, budget, reader=None)
                _require(set(owner) == {reader} and len(writers) == 2)
                _require(set(writers.values()) == {owner[reader]})
                _require(not _slots(tpm.directory, identity, budget, reader=None))
                _require(not _slots(observer, identity, budget, reader=None))
                left, right = sorted(writers)
                _same(provider.pid, provider.pid, _KCMP_FILE, left, right)
                _require([_tables(group, budget) for group in groups] == initial)
                check_processes()
                return ExportWriter(
                    budget.run_id, reader, identity, provider.pid, provider.ticks, (left, right), owner[reader],
                    _boot_id(proc), controller.pid, controller.ticks,
                )

            observed = sample()
            _require(sample() == observed)
            budget.check()
            return observed
    except TimeoutError:
        raise
    except (OSError, ValueError, OverflowError) as exc:
        raise ContainmentRejected(_ERROR) from exc


def _claim(
    common: dict, plan: dict, claim_sha256: str, inspection_policy_sha256: str,
    assignment: AssignmentSource | None = None,
) -> bytes:
    for pin in (claim_sha256, inspection_policy_sha256):
        _require(type(pin) is str and _SHA256.fullmatch(pin) is not None)
    record = {
        "kind": "windows-trial-claim", "schema_version": 1, **common,
        "claim_sha256": claim_sha256, "inspection_policy_sha256": inspection_policy_sha256,
        "vm_uuid": plan["lab"]["vm_uuid"], "snapshot_sha256": plan["lab"]["baseline_sha256"],
        "deployment_sha256": plan["inputs"]["deployment_sha256"],
        "provider_sha256": plan["inputs"]["provider_sha256"],
    }
    if assignment is not None:
        _require(type(assignment) is AssignmentSource)
        record.update(schema_version=2, assignment=assignment.as_record())
    return canonical_json(record)


def trial_claim_record(
    binding: ExportBinding, *, claim_sha256: str, inspection_policy_sha256: str,
    assignment: AssignmentSource | None = None,
) -> bytes:
    """Build the independent trial enrollment before observing the provider processes."""
    _require(type(binding) is ExportBinding and binding.prelaunch is None)
    common, plan, _ = binding.expected()
    if assignment is not None:
        _require(type(assignment) is AssignmentSource)
        assignment.require_binding(binding)
    return _claim(common, plan, claim_sha256, inspection_policy_sha256, assignment)


@dataclass(frozen=True, slots=True, repr=False)
class _TrialPreflight:
    resources: TrialResources
    record: bytes

    def sample(self, roles: SupervisorRoles, layout: TrialProviderLayout | None, budget: Budget) -> str:
        lease = self.resources.reservation
        _require(layout is not None and roles.trial_resources is self and lease.controller is roles.controller.process
                 and lease.enrollment == roles.scope.enrollment)
        return self.resources.observe(roles.live["qemu"].process, roles.live["swtpm"].process, layout, budget)


@contextmanager
def open_trial_resources(
    roles: SupervisorRoles, *, trials: Path, registry: Path, state_fd: int, reservation_fd: int,
    expected_inodes: tuple[int, int, int, int], binding: ExportBinding, budget: Budget, operator_authorized: bool,
    assignment: AssignmentSource | None = None,
) -> Iterator[_TrialPreflight]:
    """Pin both leases and the four initial socket slots around controller-only preflight."""
    _require(type(roles) is SupervisorRoles and roles.trial_resources is None and operator_authorized is True)
    try:
        _check_budget(budget)
        enrollment = roles.scope.enrollment
        _require(type(binding) is ExportBinding and binding.prelaunch is None)
        common, plan, _ = binding.expected()
        _require(common["experiment_id"] == enrollment.run_id == budget.run_id)
        _require(plan["inputs"]["provider_sha256"] == roles.scope.policy.provider_sha256)
        if assignment is not None:
            _require(type(assignment) is AssignmentSource)
            assignment.require_binding(binding)
        claim = _claim(common, plan, enrollment.claim_sha256, enrollment.inspection_policy_sha256, assignment)
        _require(sha256(claim).hexdigest() == enrollment.claim_record_sha256)
        with ExitStack() as stack:
            controller = roles.controller.process
            lease = TrialReservation(
                stack, controller=controller, trials=trials, registry=registry, state_fd=state_fd,
                reservation_fd=reservation_fd, enrollment=enrollment, plan=plan, budget=budget,
            )
            initial = preflight_sockets(controller.directory, budget)
            resources = TrialResources(lease, initial, expected_inodes, assignment)
            record = roles.observe("preflight", None, None, budget)
            _require(preflight_sockets(controller.directory, budget) == initial)
            lease.check(budget)
            context = _TrialPreflight(resources, canonical_json(record))
            roles.trial_resources = context
            yield context
    except BaseException:
        roles.failed = True
        raise
    finally:
        # Closing an unused context must not make the weaker records available again.
        roles.trial_resources = _CLOSED


@dataclass(frozen=True, slots=True)
class _TrialCommands:
    deployment: Path
    qemu: str
    swtpm: str

    def __post_init__(self) -> None:
        _require(isinstance(self.deployment, Path))
        _require(all(type(pin) is str and _SHA256.fullmatch(pin) for pin in (self.qemu, self.swtpm)))
        _require(self.qemu != self.swtpm)

    @property
    def arguments(self) -> dict[str, str]:
        return {"qemu": self.qemu, "swtpm": self.swtpm}

    def check(
        self, roles: SupervisorRoles, plan: dict, budget: Budget, assignment: AssignmentSource | None,
    ) -> TrialProviderLayout:
        """Compare both full process generations against the site deployment and retained guard intents."""
        budget.check()
        inputs = plan["inputs"]
        commands = SupervisorCommands(
            self.deployment, inputs["deployment_sha256"], roles.provider, roles.controller.image,
        )
        try:
            machine = commands.load(inputs["deployment_sha256"], plan["lab"]["vm_uuid"], inputs["provider_sha256"])
            qemu, tpm = roles.live["qemu"].process, roles.live["swtpm"].process
            first = _read_generation_argv(qemu.directory, qemu.pid, qemu.ticks)
            second = _read_generation_argv(tpm.directory, tpm.pid, tpm.ticks)
            layout = trial_provider_layout(machine, commands.pins, first, second, assignment=assignment)
            _require(intent_digests(first, second) == self.arguments)
        except TimeoutError:
            raise
        except (HostLinkIdentityError, OSError, ValueError) as exc:
            raise ContainmentRejected(_ERROR) from exc
        budget.check()
        return layout


def observe_trial_handoff(
    roles: SupervisorRoles, *, reader: int, qemu_pid: int, swtpm_pid: int, handoff_sha256: str,
    binding: ExportBinding, deployment: Path, qemu_arguments_sha256: str, swtpm_arguments_sha256: str,
    budget: Budget, operator_authorized: bool, resources: _TrialPreflight | None = None,
) -> dict:
    """Check trial enrollment and both commands on either side of the export pipe observation."""
    _require(type(roles) is SupervisorRoles and operator_authorized is True)
    try:
        return _observe(
            roles, reader=reader, qemu_pid=qemu_pid, swtpm_pid=swtpm_pid, handoff_sha256=handoff_sha256,
            binding=binding, budget=budget, operator_authorized=operator_authorized,
            commands=_TrialCommands(deployment, qemu_arguments_sha256, swtpm_arguments_sha256), resources=resources,
        )
    except BaseException:
        # Even a failed enrollment check must preclude fallback to a pipe-only observation.
        roles.failed = True
        raise


def observe_export_handoff(
    roles: SupervisorRoles, *, reader: int, qemu_pid: int, swtpm_pid: int, handoff_sha256: str,
    binding: ExportBinding, budget: Budget, operator_authorized: bool,
) -> dict:
    """Use both live role checks around one observation after controller-only preflight.

    The site supplies the trusted launcher digest, verifies the trial devices,
    and remains responsible for shutdown and the final retired observation.
    """
    return _observe(
        roles, reader=reader, qemu_pid=qemu_pid, swtpm_pid=swtpm_pid, handoff_sha256=handoff_sha256,
        binding=binding, budget=budget, operator_authorized=operator_authorized, commands=None, resources=None,
    )


def _observe(
    roles: SupervisorRoles, *, reader: int, qemu_pid: int, swtpm_pid: int, handoff_sha256: str,
    binding: ExportBinding, budget: Budget, operator_authorized: bool, commands: _TrialCommands | None,
    resources: _TrialPreflight | None,
) -> dict:
    _require(type(roles) is SupervisorRoles and operator_authorized is True)
    _require(resources is roles.trial_resources and (resources is None or type(resources) is _TrialPreflight))
    _require(type(handoff_sha256) is str and _SHA256.fullmatch(handoff_sha256) is not None)
    _require(type(binding) is ExportBinding and binding.prelaunch is None)
    _check_budget(budget)
    enrollment = roles.scope.enrollment
    expected = binding.expected()
    common, plan, _ = expected
    _require(budget.run_id == enrollment.run_id == common["experiment_id"])
    _require(plan["inputs"]["provider_sha256"] == roles.scope.policy.provider_sha256)
    identity: dict[str, object] = {"kind": "windows-supervised-export-handoff", "schema_version": 1}
    assignment = resources.resources.assignment if resources is not None else None
    if assignment is not None:
        _require(commands is not None and assignment.fd != reader)
        assignment.require_binding(binding)
    if commands is not None:
        record = _claim(common, plan, enrollment.claim_sha256, enrollment.inspection_policy_sha256, assignment)
        _require(sha256(record).hexdigest() == enrollment.claim_record_sha256)
        identity = {
            "kind": "windows-supervised-trial-handoff", "schema_version": 1,
            "claim_record_sha256": enrollment.claim_record_sha256,
            "arguments_sha256": commands.arguments,
        }
    before = roles.observe("before", qemu_pid, swtpm_pid, budget)
    # If the comparison fails, allow only retirement on this set of pins.
    roles.failed = True
    layout = commands.check(roles, plan, budget, assignment) if commands is not None else None
    if layout is not None:
        base = layout.profile.restored
        _require(reader not in (layout.profile.writer_fd, base.code_fd, base.vars_fd, base.disk_fd,
                                base.monitor_fd, base.tpm_fd, layout.state_fd, layout.control_fd))
    digest = None
    if resources is not None:
        digest = resources.sample(roles, layout, budget)
        identity.update(schema_version=2, preflight=decode_json_object(resources.record), resources_sha256=digest)
    if assignment is not None:
        identity.update(schema_version=3, assignment=assignment.as_record())
    sample = _sample_export_roles(
        roles.controller.process, roles.live["qemu"].process, roles.live["swtpm"].process,
        reader=reader, budget=budget,
    )
    if assignment is not None:
        _require(assignment.fd not in sample.writer_slots)
    _require(sample.boot_id == enrollment.boot_id and sample.controller_pid == enrollment.controller_pid
             and sample.controller_start_ticks == enrollment.controller_start_ticks)
    _require(sample.provider_pid == qemu_pid and sample.provider_start_ticks == roles.live["qemu"].process.ticks
             and sample.reader == reader and sample.run_id == enrollment.run_id
             and sample.handoff_sha256 == handoff_sha256)
    _require(binding.expected() == expected)
    if commands is not None:
        _require(commands.check(roles, plan, budget, assignment) == layout)
    if resources is not None:
        _require(resources.sample(roles, layout, budget) == digest)
    budget.check()
    roles.failed = False
    after = roles.observe("after", qemu_pid, swtpm_pid, budget)
    if resources is not None:
        _require(resources.sample(roles, layout, budget) == digest)
    return {
        **identity, "run_id": enrollment.run_id,
        "handoff_sha256": handoff_sha256, "claim_sha256": enrollment.claim_sha256, **common,
        "before": before, "after": after, "sender_verified": False, "execution_allowed": False,
        "live_verified": False,
    }
