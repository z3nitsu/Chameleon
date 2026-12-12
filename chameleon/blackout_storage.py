# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe the enrolled disk and direct-boot files of an idle Blackout guest."""

from dataclasses import replace
from math import isfinite

from .boot_artifacts import _open_boot_artifacts
from .controller import Budget
from .idle_storage import observe_idle_storage
from .libvirt_control import BoundLibvirtControl, CommandRunner, _READ_VIRSH, _run_virsh
from .smoke_control import SmokeLab
from .virtualization import PreflightError


def measure_blackout_storage(
    lab: SmokeLab, budget: Budget, *, runner: CommandRunner = _run_virsh,
) -> dict[str, object]:
    """Measure one powered-off enrollment while the operator excludes other writers."""
    if type(lab) is not SmokeLab or not callable(runner):
        raise PreflightError("Storage measurement requires the enrolled Blackout lab")
    if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not isfinite(budget.deadline):
        raise PreflightError("Storage measurement requires a finite monotonic deadline")
    budget.check()
    binding = lab.binding
    domain = ("--domain", binding.domain_uuid)
    queries = {
        (*_READ_VIRSH, "dominfo", *domain),
        (*_READ_VIRSH, "dumpxml", *domain, "--inactive"),
        (*_READ_VIRSH, "snapshot-dumpxml", *domain, "--snapshotname", binding.snapshot_name),
        (*_READ_VIRSH, "snapshot-current", *domain, "--name"),
    }

    def read_provider(argv: tuple[str, ...], limit: int, stage: Budget) -> bytes:
        if argv not in queries:
            raise PreflightError("Blackout storage inspection permits only enrolled read-only queries")
        return runner(argv, limit, stage)

    control = BoundLibvirtControl(binding, lab.storage, runner=read_provider)
    with _open_boot_artifacts(lab.boot, None, check_budget=budget.check) as pins:
        disk = control.inspect_idle(budget)
        files = {"analysis": (disk, pins)}
        allocation = observe_idle_storage(files)
        latest = control.inspect_idle(budget)
        if replace(latest, checked_at_utc=disk.checked_at_utc) != disk:
            raise PreflightError("The Blackout disk changed during storage measurement")
        if observe_idle_storage(files) != allocation:
            raise PreflightError("The Blackout boot allocation changed during storage measurement")
        pins.recheck()
        budget.check()

    return {
        "scope": "idle-blackout-storage", "deployment_sha256": lab.sha256, "fixture_id": lab.fixture_id,
        "live_containment_verified": False, "storage": allocation.to_dict(),
    }
