# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only Linux scope diagnostics for a paused Windows inspection."""

import os
from threading import get_native_id
from time import monotonic

from .cgroup_counters import parse_memory_control
from .cgroup_resources import observe_workload_cgroup, open_current_cgroup
from .controller import Budget, ContainmentRejected
from .host_link_identity import PinnedNetworkNamespace, pin_network_namespace
from .qemu_descriptor_capacity import InsufficientDescriptorHeadroom
from .qemu_transport_preflight import _require_platform
from .route_netlink import LoopbackInventoryMismatch
from .windows_deployment import require_operator
from .windows_inspection_capacity import require_inspection_descriptors
from .windows_inspection_threads import require_inspection_groups
from .windows_paused_inspection import _check_network


def _network_status(namespace: PinnedNetworkNamespace, budget: Budget) -> str:
    try:
        _check_network(namespace, budget)
    except ContainmentRejected as exc:
        return "FAIL" if isinstance(exc.__cause__, LoopbackInventoryMismatch) else "BLOCKED"
    return "PASS"


def _observe(checks: dict[str, str], budget: Budget) -> dict[str, object] | None:
    checks["operator"] = "BLOCKED"
    require_operator()
    uid, _ = _require_platform()
    require_inspection_groups()
    if get_native_id() != os.getpid():
        return None
    checks["operator"] = "PASS"

    checks["loopback_only"] = "BLOCKED"
    with pin_network_namespace() as namespace:
        # Diagnose a shared leaf even when the link inventory fails policy.
        checks["loopback_only"] = _network_status(namespace, budget)
        checks["controller_only"] = "BLOCKED"
        with open_current_cgroup(budget=budget, workload_controls=True) as group:
            summary = group.observe(budget)
            if summary["process_count"] != 1 or summary["descendants"] or summary["dying_descendants"]:
                checks["controller_only"] = "FAIL"
                return None
            roster = frozenset({os.getpid()})
            first = observe_workload_cgroup(group, namespace, budget, roster)
            checks["controller_only"] = "PASS"
            checks["memory_limit"] = "BLOCKED"
            before = parse_memory_control(first["raw"])
            limit = before.limit_bytes
            if limit is None or limit == 0:
                checks["memory_limit"] = "FAIL"
                return None
            checks["memory_limit"] = "PASS"
            checks["descriptor_headroom"] = "BLOCKED"
            try:
                require_inspection_descriptors(namespace, budget)
            except InsufficientDescriptorHeadroom:
                checks["descriptor_headroom"] = "FAIL"
                return None
            checks["descriptor_headroom"] = "PASS"
            if checks["loopback_only"] != "PASS":
                return None

            checks["stable_scope"] = "BLOCKED"
            checks["loopback_only"] = "BLOCKED"
            checks["loopback_only"] = _network_status(namespace, budget)
            if checks["loopback_only"] != "PASS":
                return None
            checks["controller_only"] = checks["memory_limit"] = "BLOCKED"
            last = observe_workload_cgroup(
                group, namespace, budget, roster, previous=first, required_leaf_memory_bytes=limit,
            )
            after = parse_memory_control(last["raw"])
            checks["controller_only"] = checks["memory_limit"] = "PASS"
            if any(before.summary_through(after)["events_delta"].values()):
                checks["stable_scope"] = "FAIL"
                return None
            identity = namespace.identity
            enrollment = {
                "uid": uid, "cgroup_sha256": group.scope_sha256, "memory_limit_bytes": limit,
                "namespace": {"boot_id": identity.boot_id, "device": identity.device, "inode": identity.inode},
            }
        checks["loopback_only"] = "BLOCKED"
    # Publish only after leaving both pinned contexts, including the final namespace check.
    budget.check()
    checks["loopback_only"] = "PASS"
    checks["stable_scope"] = "PASS"
    return enrollment


def check_inspection_scope(*, include_enrollment: bool = False) -> dict[str, object]:
    """Check the calling controller's scope. Never claim a restore or authorize execution."""
    checks = dict.fromkeys(
        ("operator", "loopback_only", "controller_only", "memory_limit", "descriptor_headroom", "stable_scope"),
        "NOT EXERCISED",
    )
    try:
        enrollment = _observe(checks, Budget("inspection-scope", monotonic() + 10))
    except (OSError, ValueError, ContainmentRejected):
        # Keep paths, process details and kernel diagnostics out of the public result.
        enrollment = None
    ok = enrollment is not None and all(status == "PASS" for status in checks.values())
    result = {
        "ok": ok, "checks": checks, "execution_allowed": False, "guest_started": False,
        "live_containment_verified": False,
    }
    if ok and include_enrollment is True:
        result["enrollment"] = enrollment
    return result
