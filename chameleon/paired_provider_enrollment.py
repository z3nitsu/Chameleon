# SPDX-License-Identifier: GPL-3.0-or-later
"""Capture the volatile identities for a reviewed paired direct-log provider."""

from math import isfinite

from .controller import Budget
from .direct_log_provider import observe_direct_log_daemon_policy
from .direct_log_storage import DirectLogStoragePolicy, observe_direct_log_storage_policy
from .network_smoke_direct_logs import (
    NetworkSmokeDirectLogPolicy, NetworkSmokeDirectProviderPolicy, _inspect_enrolled_direct_provider,
)
from .paired_direct_logs import PairedDirectLogError, PairedDirectLogPolicy
from .paired_provider_recipe import LogMountRecipe, PairedProviderRecipe
from .qemu_executable import open_libvirt_qemu_executable


def observe_paired_provider(
    recipe: PairedProviderRecipe, budget: Budget, *, operator_authorized: bool,
) -> PairedDirectLogPolicy:
    """Collect and verify provider evidence without any libvirt requests."""
    if operator_authorized is not True or type(recipe) is not PairedProviderRecipe:
        raise PairedDirectLogError("Paired provider enrollment requires an authorized, reviewed recipe")
    if (
        type(budget) is not Budget or type(budget.deadline) not in (int, float)
        or (type(budget.deadline) is float and not isfinite(budget.deadline))
    ):
        raise PairedDirectLogError("Paired provider enrollment requires a finite deadline")
    budget.check()

    def observe_mount(mount: LogMountRecipe) -> DirectLogStoragePolicy:
        return observe_direct_log_storage_policy(
            mount.directory, directory_owner_uid=mount.directory_owner_uid,
            capacity_bytes=mount.capacity_bytes, inode_capacity=mount.inode_capacity, budget=budget,
        )

    with open_libvirt_qemu_executable(recipe.qemu_sha256, budget) as executable:
        daemon_recipe = recipe.daemon
        daemon = observe_direct_log_daemon_policy(
            provider_kind=daemon_recipe.kind, pid=daemon_recipe.pid, executable_sha256=daemon_recipe.executable_sha256,
            argv_sha256=daemon_recipe.argv_sha256, daemon_config_sha256=daemon_recipe.daemon_config_sha256, budget=budget,
        )
        logs = NetworkSmokeDirectLogPolicy(
            serial=observe_mount(recipe.analysis_serial), diagnostics=observe_mount(recipe.diagnostics),
            qemu_sha256=recipe.qemu_sha256,
        )
        provider = NetworkSmokeDirectProviderPolicy(logs, daemon, recipe.driver_config_sha256)
        logging = PairedDirectLogPolicy(provider, observe_mount(recipe.simulator_serial))
        observed = _inspect_enrolled_direct_provider(provider, budget, peer_serial_storage=logging.simulator_serial)
        if observed.endpoint.peer_serial_storage is None:
            raise PairedDirectLogError("Paired provider enrollment did not verify the simulator storage cap")
        executable.recheck()
        budget.check()
    return logging
