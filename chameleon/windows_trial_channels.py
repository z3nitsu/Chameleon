# SPDX-License-Identifier: GPL-3.0-or-later
"""Reconcile the controller's Unix peer measurements with the independent trial handoff."""

import os
import socket

from .boot_artifacts import _SHA256
from .controller import Budget, ContainmentRejected
from .windows_export_writer import ExportWriter, recheck_export_writer
from .windows_inspection_channels import InspectionChannels, OriginalChannels, inspect_windows_channels
from .windows_inspection_policy import LinuxInspectionPolicy
from .windows_inspection_storage import InspectionStorage
from .windows_installer_files import _check_budget
from .windows_supervision import _Process
from .windows_supervisor_arguments import TrialProviderLayout
from .windows_trial_hardware import TrialProfile
from .windows_trial_resources import TrialResources


def _require(valid: bool) -> None:
    if not valid:
        raise ContainmentRejected("Windows trial channels do not match the supervised handoff")


def inspect_trial_channels(
    *, controller: socket.socket, resources: TrialResources, layout: TrialProviderLayout,
    qemu: _Process, swtpm: _Process, original: OriginalChannels, policy: LinuxInspectionPolicy,
    handoff: ExportWriter, handoff_sha256: str, resources_sha256: str, budget: Budget,
    operator_authorized: bool, previous: InspectionChannels | None = None,
) -> InspectionChannels:
    """Measure all three reciprocal pairs while both direct children remain paused.

    Supply the digests from the independently verified version 2 observation.
    Keep the controller's original descriptors and process pins through the
    final measurement. A successful check never authorizes execution.
    """
    _require(operator_authorized is True and type(resources) is TrialResources)
    _check_budget(budget)
    _require(type(policy) is LinuxInspectionPolicy and policy.controller_image is not None)
    _require(type(original) is OriginalChannels and original.profiles == (policy.qemu_profile, policy.swtpm_profile))
    _require(original.namespace.identity == policy.namespace)
    _require(type(layout) is TrialProviderLayout and type(layout.profile) is TrialProfile)
    _require(type(qemu) is _Process and type(swtpm) is _Process and type(handoff) is ExportWriter)
    _require(type(resources_sha256) is str and _SHA256.fullmatch(resources_sha256) is not None)
    _require(type(handoff_sha256) is str and handoff_sha256 == handoff.handoff_sha256)
    lease = resources.reservation
    enrollment = lease.enrollment
    _require(enrollment.inspection_policy_sha256 == policy.inspection_policy_sha256)
    _require(lease.state_fd == layout.state_fd and enrollment.run_id == handoff.run_id == budget.run_id)
    _require(enrollment.boot_id == policy.namespace.boot_id == handoff.boot_id)
    _require(enrollment.controller_pid == os.getpid() == handoff.controller_pid)
    _require(enrollment.controller_start_ticks == handoff.controller_start_ticks)
    _require((qemu.pid, qemu.ticks) == (handoff.provider_pid, handoff.provider_start_ticks))
    _require(len({qemu.pid, swtpm.pid, enrollment.controller_pid}) == 3)
    profile = layout.profile.restored
    storage = InspectionStorage(profile.code_fd, profile.vars_fd, profile.disk_fd, layout.state_fd)
    recheck_export_writer(handoff, observed_sha256=handoff_sha256, budget=budget, operator_authorized=True)
    _require(resources.observe(qemu, swtpm, layout, budget) == resources_sha256)
    current = inspect_windows_channels(
        controller=controller, qemu_pid=qemu.pid, tpm_pid=swtpm.pid,
        monitor_fd=profile.monitor_fd, link_fd=profile.tpm_fd, control_fd=layout.control_fd,
        expected_inodes=resources.expected_inodes, namespace=original.namespace, budget=budget,
        operator_authorized=True, verify_threads=True, profiles=original.profiles, storage=storage,
    )
    # The temporary socket samples must be closed before the controller's
    # descriptor inventory can match the outside observer again.
    resources.confirm_channels(
        qemu, swtpm, layout, budget, controller=controller, original=original,
        current=current, previous=previous, observed_sha256=resources_sha256,
    )
    recheck_export_writer(handoff, observed_sha256=handoff_sha256, budget=budget, operator_authorized=True)
    budget.check()
    return current
