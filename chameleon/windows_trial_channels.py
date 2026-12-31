# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconcile the controller's Unix peer measurements with the independent trial handoff."""

import os
import socket

from .controller import Budget, ContainmentRejected
from .qemu_monitor import open_trial_monitor
from .windows_export_frame import ExportBinding
from .windows_export_writer import ExportWriter, recheck_export_writer
from .windows_inspection_channels import InspectionChannels, OriginalChannels, inspect_windows_channels
from .windows_inspection_policy import LinuxInspectionPolicy
from .windows_inspection_storage import InspectionStorage
from .windows_installer_files import _check_budget
from .windows_supervision import _Process
from .windows_supervisor_arguments import TrialProviderLayout
from .windows_trial_receipt import verify_trial_handoff
from .windows_trial_resources import TrialResources


def _require(valid: bool) -> None:
    if not valid:
        raise ContainmentRejected("Windows trial channels do not match the supervised handoff")


def inspect_trial_channels(
    *, controller: socket.socket, resources: TrialResources, layout: TrialProviderLayout,
    qemu: _Process, swtpm: _Process, original: OriginalChannels, policy: LinuxInspectionPolicy,
    handoff: ExportWriter, observation: bytes, observed_sha256: str, binding: ExportBinding,
    qemu_arguments_sha256: str, swtpm_arguments_sha256: str, budget: Budget,
    operator_authorized: bool, previous: InspectionChannels | None = None,
) -> InspectionChannels:
    """Measure all three reciprocal pairs while both direct children remain paused.

    Supply the version 2 or assigned version 3 observation and independently retained site pins.
    Keep the controller's original descriptors and process pins through the
    final measurement. A successful check never authorizes execution.
    """
    _require(operator_authorized is True and type(resources) is TrialResources)
    _check_budget(budget)
    _require(type(policy) is LinuxInspectionPolicy and policy.controller_image is not None)
    _require(type(original) is OriginalChannels and original.profiles == (policy.qemu_profile, policy.swtpm_profile))
    _require(original.namespace.identity == policy.namespace)
    _require(type(layout) is TrialProviderLayout)
    layout.require_intents(qemu_arguments_sha256, swtpm_arguments_sha256)
    lease = resources.reservation
    enrollment = lease.enrollment
    _require(lease.state_fd == layout.state_fd and enrollment.run_id == budget.run_id)
    _require(enrollment.controller_pid == os.getpid())
    assignment = layout.profile.assignment
    _require(resources.assignment == assignment)
    if assignment is not None:
        assignment.recheck(binding)
    receipt = verify_trial_handoff(
        observation, observed_sha256=observed_sha256, enrollment=enrollment, policy=policy, assignment=assignment,
        binding=binding, qemu=qemu, swtpm=swtpm, handoff=handoff,
        qemu_arguments_sha256=qemu_arguments_sha256, swtpm_arguments_sha256=swtpm_arguments_sha256,
    )
    budget.check()
    profile = layout.profile.restored
    storage = InspectionStorage(profile.code_fd, profile.vars_fd, profile.disk_fd, layout.state_fd, assignment)
    recheck_export_writer(handoff, observed_sha256=receipt.handoff_sha256, budget=budget, operator_authorized=True)
    _require(resources.observe(qemu, swtpm, layout, budget) == receipt.resources_sha256)
    current = inspect_windows_channels(
        controller=controller, qemu_pid=qemu.pid, tpm_pid=swtpm.pid,
        monitor_fd=profile.monitor_fd, link_fd=profile.tpm_fd, control_fd=layout.control_fd,
        expected_inodes=resources.expected_inodes, namespace=original.namespace, budget=budget,
        operator_authorized=True, verify_threads=True, profiles=original.profiles, storage=storage,
    )
    _require(current.threads == receipt.threads)
    # The temporary socket samples must be closed before the controller's
    # descriptor inventory can match the outside observer again.
    resources.confirm_channels(
        qemu, swtpm, layout, budget, controller=controller, original=original,
        current=current, previous=previous, observed_sha256=receipt.resources_sha256,
    )
    recheck_export_writer(handoff, observed_sha256=receipt.handoff_sha256, budget=budget, operator_authorized=True)
    if assignment is not None:
        assignment.recheck(binding)
    budget.check()
    return current


def inspect_and_quit_trial(
    *, controller: socket.socket, resources: TrialResources, layout: TrialProviderLayout,
    qemu: _Process, swtpm: _Process, original: OriginalChannels, policy: LinuxInspectionPolicy,
    handoff: ExportWriter, observation: bytes, observed_sha256: str, binding: ExportBinding,
    qemu_arguments_sha256: str, swtpm_arguments_sha256: str, expected_version: tuple[int, int, int],
    budget: Budget, operator_authorized: bool,
) -> None:
    """Inspect an already paused trial and request quit only after the second host check.

    The caller owns emergency shutdown and must independently verify retirement.
    No resume command or monitor handle is exposed.
    """
    def measure(previous: InspectionChannels | None) -> InspectionChannels:
        return inspect_trial_channels(
            controller=controller, resources=resources, layout=layout, qemu=qemu, swtpm=swtpm,
            original=original, policy=policy, handoff=handoff, binding=binding,
            observation=observation, observed_sha256=observed_sha256,
            qemu_arguments_sha256=qemu_arguments_sha256, swtpm_arguments_sha256=swtpm_arguments_sha256,
            budget=budget, operator_authorized=operator_authorized, previous=previous,
        )

    before = measure(None)
    workers = frozenset(tid for tid, _ in before.threads[0] if tid != qemu.pid)
    # The first sample matched this exact writer digest to the independently pinned receipt.
    with open_trial_monitor(
        controller, profile=layout.profile, handoff=handoff, observed_sha256=handoff.handoff_sha256,
        qemu_task_ids=workers, expected_version=expected_version, budget=budget, operator_authorized=operator_authorized,
    ) as monitor:
        measure(before)
        _require(monitor.query_status(budget).status == "prelaunch")
        monitor.request_quit(budget)
