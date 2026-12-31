# SPDX-License-Identifier: GPL-3.0-or-later
"""Linux scope diagnostics and optional provider-free probes for a paused Windows inspection."""

from contextlib import nullcontext
import os
from threading import get_native_id
from time import monotonic

from .apparmor_label import _APPARMOR_NAME, observe_labels
from .cgroup_counters import parse_memory_control
from .cgroup_resources import observe_workload_cgroup, open_current_cgroup
from .config import ConfigurationError
from .controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from .host_link_identity import PinnedNetworkNamespace, pin_network_namespace
from .link_topology import NetworkNamespaceIdentity
from .qemu_descriptor_capacity import InsufficientDescriptorHeadroom
from .qemu_transport_preflight import (
    NativeTransportReadinessError, _MANAGED_DIAGNOSTICS, _require_platform, require_native_transport_access,
)
from .route_netlink import LoopbackInventoryMismatch
from .run_cancellation import cancellation_signals
from .windows_deployment import require_operator
from .windows_guard_probe import GuardStartupRejected, require_guard_startup
from .windows_inspection_capacity import require_inspection_descriptors
from .windows_inspection_threads import require_inspection_groups
from .windows_paused_inspection import _check_network


def _network_status(namespace: PinnedNetworkNamespace, budget: Budget) -> str:
    try:
        _check_network(namespace, budget)
    except ContainmentRejected as exc:
        return "FAIL" if isinstance(exc.__cause__, LoopbackInventoryMismatch) else "BLOCKED"
    return "PASS"


def _probe(
    namespace: PinnedNetworkNamespace, budget: Budget, uid: int, profile: str, details: dict[str, str],
) -> str:
    try:
        require_native_transport_access(
            namespace, budget, source_uid=uid, apparmor_profile=profile, require_shared_files=True,
        )
        budget.check()
    except NativeTransportReadinessError as exc:
        if exc.stage in _MANAGED_DIAGNOSTICS:
            details["failed_transport_stage"] = exc.stage
    except (OSError, ValueError, ContainmentRejected, RunCancelled):
        pass
    else:
        return "PASS"
    return "BLOCKED"


def _probe_guard(
    namespace: PinnedNetworkNamespace, budget: Budget, profile: str, details: dict[str, str],
) -> str:
    try:
        require_guard_startup(namespace, budget, profile=profile, operator_authorized=True)
        budget.check()
    except GuardStartupRejected as exc:
        if exc.stage in ("startup", "identity", "waiting_files", "refusal"):
            details["failed_guard_stage"] = exc.stage
    except RecoveryRequired:
        details["failed_guard_stage"] = "retirement"
    except (OSError, ValueError, ContainmentRejected, RunCancelled):
        pass
    else:
        return "PASS"
    return "BLOCKED"


def _observe(
    checks: dict[str, str], budget: Budget, profile: str | None, details: dict[str, str],
    management: NetworkNamespaceIdentity | None,
) -> dict[str, object] | None:
    checks["operator"] = "BLOCKED"
    require_operator()
    uid, _ = _require_platform()
    require_inspection_groups()
    if get_native_id() != os.getpid():
        return None
    checks["operator"] = "PASS"

    if profile is not None:
        checks["controller_apparmor"] = "BLOCKED"
        budget.check()
        thread, process, same = observe_labels(profile)
        budget.check()
        if not same or thread != "enforcing" or process != "enforcing":
            if "unreadable" in (thread, process):
                details["controller_label"] = "unreadable"
            elif "oversized" in (thread, process):
                details["controller_label"] = "oversized"
            else:
                details["controller_label"] = thread if same else "inconsistent"
                checks["controller_apparmor"] = "FAIL"
            return None
        # The native transport still rechecks the controller through pinned procfs.
        checks["controller_apparmor"] = "PASS"

    checks["separate_namespace" if management is not None else "loopback_only"] = "BLOCKED"
    with pin_network_namespace() as namespace:
        if management is not None:
            # Use the held nsfs identity throughout. A different boot or device is not proof of separation.
            current = namespace.identity
            if (current.boot_id, current.device) != (management.boot_id, management.device):
                return None
            if current.inode == management.inode:
                checks["separate_namespace"] = "FAIL"
                return None
            checks["separate_namespace"] = "PASS"
            checks["loopback_only"] = "BLOCKED"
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
            final = budget
            if profile is not None:
                if "guard_startup" in checks:
                    checks["guard_startup"] = _probe_guard(namespace, budget, profile, details)
                else:
                    checks["transport"] = _probe(namespace, budget, uid, profile, details)
                # Recheck the original leaf even if the child probe exhausted its own budget.
                final = Budget(budget.run_id, monotonic() + 5)
            checks["controller_only"] = checks["memory_limit"] = "BLOCKED"
            checks["loopback_only"] = "BLOCKED"
            checks["loopback_only"] = _network_status(namespace, final)
            last = observe_workload_cgroup(
                group, namespace, final, roster, previous=first, required_leaf_memory_bytes=limit,
            )
            after = parse_memory_control(last["raw"])
            checks["controller_only"] = checks["memory_limit"] = "PASS"
            if checks["loopback_only"] != "PASS":
                return None
            if any(before.summary_through(after)["events_delta"].values()):
                checks["stable_scope"] = "FAIL"
                return None
            identity = namespace.identity
            enrollment = {
                "uid": uid, "cgroup_sha256": group.scope_sha256, "memory_limit_bytes": limit,
                "namespace": {"boot_id": identity.boot_id, "device": identity.device, "inode": identity.inode},
            }
        checks["loopback_only"] = "BLOCKED"
        if management is not None:
            checks["separate_namespace"] = "BLOCKED"
    # Publish only after leaving both pinned contexts, including the final namespace check.
    final.check()
    if management is not None:
        checks["separate_namespace"] = "PASS"
    checks["loopback_only"] = "PASS"
    checks["stable_scope"] = "PASS"
    return enrollment


def check_inspection_scope(
    *, include_enrollment: bool = False, probe_transport: str | None = None, operator_authorized: bool = False,
    management_namespace: NetworkNamespaceIdentity | None = None, probe_guard: str | None = None,
) -> dict[str, object]:
    """Check the calling controller's scope. Never claim a restore or authorize execution."""
    if management_namespace is not None and type(management_namespace) is not NetworkNamespaceIdentity:
        raise ConfigurationError("Supply the management network namespace identity")
    if probe_guard is not None and probe_transport is not None:
        raise ConfigurationError("Select only one inspection probe")
    profile = probe_guard if probe_guard is not None else probe_transport
    stage = "guard_startup" if probe_guard is not None else "transport"
    requested = profile is not None
    if operator_authorized is not requested:
        raise ConfigurationError("Supply one probe and --operator-authorized together")
    if profile is not None and (type(profile) is not str or not _APPARMOR_NAME.fullmatch(profile)):
        raise ConfigurationError("Supply the enrolled Chameleon controller AppArmor profile")
    checks = dict.fromkeys(
        ("operator", "loopback_only", "controller_only", "memory_limit", "descriptor_headroom", "stable_scope"),
        "NOT EXERCISED",
    )
    details: dict[str, str] = {}
    if management_namespace is not None:
        checks["separate_namespace"] = "NOT EXERCISED"
    if requested:
        checks["controller_apparmor"] = "NOT EXERCISED"
        checks[stage] = "NOT EXERCISED"
    try:
        with cancellation_signals() if requested else nullcontext() as cancel:
            budget = Budget("inspection-scope", monotonic() + (60 if requested else 10), cancel)
            enrollment = _observe(checks, budget, profile, details, management_namespace)
        if cancel is not None and cancel.is_set():
            checks[stage] = "BLOCKED"
    except (OSError, ValueError, ContainmentRejected, RunCancelled):
        # Keep paths, process details and kernel diagnostics out of the public result.
        enrollment = None
    ok = enrollment is not None and all(status == "PASS" for status in checks.values())
    result = {
        "ok": ok, "checks": checks, "execution_allowed": False, "guest_started": False,
        "live_containment_verified": False, **details,
    }
    if ok and include_enrollment is True:
        result["enrollment"] = enrollment
    return result
