# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline membership and lifecycle checks for independently pinned application journals."""

from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import re
import sys

from .application_capacity import MAX_GUESTS
from .application_guest import MEMORY_MIB
from .application_packets import PACKET_COLLECTOR
from .application_quarantine import guard_storage
from .application_recovery import STAGES, lock_root, prepare_recovery, recovery_error
from .application_run import _validate_receipt, read_verified_run, verify_quarantined
from .application_services import SHARED_COLLECTOR, tls_summary, validate_group_services
from .application_storage import check_recovery_storage
from .application_trace import _validate_plan
from .application_witness import watch_root
from .config import ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .operator_files import private_path, read_operator_file

_PLAN_LIMIT = 256 * 1024
_CONTEXT = ("boot_id", "pid_namespace_device", "pid_namespace_inode", "time_namespace_device",
            "time_namespace_inode", "proc_mount_device", "proc_mount_inode")


def _reviewed_plan(path: Path, pin: str) -> dict:
    preview = decode_json_object(read_operator_file(path, limit=_PLAN_LIMIT, label="shared guest plan", private=True))
    plan = preview["plan"]
    if (preview.keys() != {"ok", "execution_allowed", "plan_sha256", "plan"}
            or preview["ok"] is not True or preview["execution_allowed"] is not False
            or preview["plan_sha256"] != pin or sha256(canonical_json(plan)).hexdigest() != pin):
        raise ConfigurationError("Shared plan does not match the reviewed digest")
    return validate_group_plan(plan)


def validate_group_plan(plan: dict) -> dict:
    """Validate every guest identity and its shared origin without opening profile paths."""
    if (type(plan) is not dict or plan.keys() != {
            "version", "environment", "enrollment_sha256", "guest_memory_mib", "machines"}
            or type(plan["version"]) is not int or plan["version"] not in (1, 2, 3, 4)
            or not re.fullmatch("[a-f0-9]{64}", plan["enrollment_sha256"])
            or type(plan["machines"]) is not dict or not 1 <= len(plan["machines"]) <= MAX_GUESTS
            or type(plan["guest_memory_mib"]) is not int
            or plan["guest_memory_mib"] != MEMORY_MIB * len(plan["machines"])):
        raise ValueError
    expected = PACKET_COLLECTOR if plan["version"] == 2 else SHARED_COLLECTOR
    services = []
    origins = set()
    for name, member in plan["machines"].items():
        if type(member) is not dict or member.keys() != {"plan", "plan_sha256"}:
            raise ValueError
        raw = canonical_json(member["plan"])
        guest = _validate_plan(raw)
        service = guest["service"]
        services.append(service)
        if (guest["collector"] != expected or service["machine"] != name
                or service["environment"] != plan["environment"] or sha256(raw).hexdigest() != member["plan_sha256"]):
            raise ValueError
        origins.add((service["certificate_sha256"], canonical_json(guest.get("scheduler"))))
    validate_group_services(plan["version"], services)
    if len(origins) != 1:
        raise ValueError
    return plan


def _summarize(receipt: dict, pin: str) -> dict:
    stages = receipt["stages"]
    services = stages.get("retired", {}).get("facts", {}).get("services", receipt.get("partial_services"))
    result = {
        "run_id": receipt["run_id"], "receipt_sha256": pin, "run_ok": receipt["ok"],
        "outcome": receipt["outcome"], "cleanup": receipt["cleanup"], "resumed": "resumed" in stages,
        "service_complete": "resumed" in stages and services is not None and services["complete"],
        "observations": None,
    }
    if services is not None:
        attempts = services["attempts"]
        result["observations"] = {
            "requests": len(attempts),
            "responses_written": sum(x["outcome"] == "written" for x in attempts),
            "responses_dropped": sum(x["outcome"] == "dropped" for x in attempts),
            **tls_summary(services),
        }
    if receipt["result"] and "packet_queue" in receipt["result"]:
        result["packet_queue"] = receipt["result"]["packet_queue"]
    return result


def _report(plan: dict, pin: str, members: list[tuple[dict, bytes, str]]) -> dict:
    if len(members) != len(plan["machines"]):
        raise ConfigurationError("Require exactly one journal for every enrolled guest")
    summaries = {}
    sessions, contexts, pids, leases, runs = set(), set(), set(), set(), set()
    admissions, resumes, retirements = [], [], []
    for receipt, manifest, digest in members:
        stages = receipt["stages"]
        if receipt["schema_version"] != 2 or "admitted" not in stages:
            raise ConfigurationError("Every member requires a recorded group admission")
        name = decode_json_object(manifest)["service"]["machine"]
        if name in summaries or name not in plan["machines"]:
            raise ConfigurationError("Duplicate or unexpected guest in shared session")
        if manifest != canonical_json(plan["machines"][name]["plan"]):
            raise ConfigurationError("Guest journal differs from the reviewed machine plan")
        admission = stages["admitted"]["facts"]
        if admission["group_sha256"] != pin:
            raise ConfigurationError("Guest was admitted under a different group plan")
        sessions.add(admission["session"])
        owner = stages["owner"]["facts"]
        contexts.add(tuple(owner[k] for k in _CONTEXT))
        pids.add(owner["pid"])
        runs.add(receipt["run_id"])
        leases.add(canonical_json(receipt["console_lease"]))
        times = [receipt["started_ns"], *(stages[s]["time_ns"] for s in STAGES if s in stages), receipt["finished_ns"]]
        if times != sorted(times):
            raise ConfigurationError("Guest journal timestamps are inconsistent")
        admissions.append(stages["admitted"]["time_ns"])
        if "resumed" in stages:
            resumes.append(stages["resumed"]["time_ns"])
        if "retired" in stages:
            retirements.append(stages["retired"]["time_ns"])
        summaries[name] = _summarize(receipt, digest)
    if len(sessions) != 1 or len(contexts) != 1 or any(len(ids) != len(members) for ids in (pids, runs, leases)):
        raise ConfigurationError("Guest journals do not identify distinct members of one session on one host boot")
    if resumes and max(admissions) > min(resumes):
        raise ConfigurationError("Guest timestamps contradict the shared admission barrier")
    # Wall-clock records describe controller acknowledgments, not vCPU scheduling.
    overlap = None
    if len(resumes) == len(retirements) == len(members):
        overlap = max(0, min(retirements) - max(resumes))
    return {
        "ok": True, "group_ok": all(x["run_ok"] for x in summaries.values()),
        "plan_sha256": pin, "session": sessions.pop(), "environment": plan["environment"],
        "recorded_lifecycle_overlap_ns": overlap, "machines": summaries,
    }


def verify_shared(plan_path: Path, pin: str, members: list[tuple[Path, str]]) -> dict:
    """Bind a full roster to one admission barrier, without opening any enrollment paths."""
    if sys.platform != "linux" or not 1 <= len(members) <= MAX_GUESTS:
        raise ConfigurationError("Require Linux and one receipt pin per enrolled guest")
    try:
        plan = _reviewed_plan(plan_path, pin)
        if len(members) != len(plan["machines"]):
            raise ConfigurationError("Require exactly one journal for every enrolled guest")
        records = []
        for directory, digest in members:
            receipt, files = read_verified_run(directory, digest)
            records.append((receipt, files["plan.json"], digest))
        return _report(plan, pin, records)
    except ConfigurationError:
        raise
    except (KeyError, ValueError, TypeError, OSError, RecursionError, OverflowError) as exc:
        raise ConfigurationError("Shared plan or guest journal is inconsistent") from exc


def recover_shared(
    plan_path: Path, pin: str, session: str, members: list[tuple[Path, str]], *,
    enrollments: dict[Path, str] | None = None,
) -> dict:
    """Reconcile one explicitly identified session, including interrupted retries."""
    if sys.platform != "linux" or not 1 <= len(members) <= MAX_GUESTS:
        raise ConfigurationError("Require Linux and one run root and ID per guest")
    try:
        plan = _reviewed_plan(plan_path, pin)
        if len(members) != len(plan["machines"]) or not re.fullmatch("[a-f0-9]{32}", session):
            raise ConfigurationError("Require a complete roster and one shared session")
        if enrollments is not None and (set(enrollments) != {root for root, _ in members}
                                        or any(not re.fullmatch("[a-f0-9]{64}", p) for p in enrollments.values())):
            raise ConfigurationError("Require one storage pin per root")
        binding = {"version": 1, "session": session, "group_sha256": pin}
        roots = []
        records = []
        pending = []
        with ExitStack() as stack:
            for path, run_id in members:
                root = private_path(path, "shared run root")
                if not re.fullmatch("[a-f0-9]{32}", run_id) or any(
                    root.is_relative_to(other) or other.is_relative_to(root) for other in roots
                ):
                    raise ConfigurationError("Require distinct run roots and exact run IDs")
                roots.append(root)
                expected = enrollments[root] if enrollments is not None else None
                ticket = stack.enter_context(watch_root(root, "recover", expected=expected))
                chain, dirs, flags = lock_root(stack, root)
                guard = stack.enter_context(guard_storage(root, chain[-1].fd, flags,
                                                          verify=verify_quarantined, witness=ticket))
                item = stack.enter_context(prepare_recovery(chain, dirs, flags, _validate_receipt, guard))
                if item is None:
                    # A crash may have committed this member before returning its pin.
                    directory = root / run_id
                    guard.identify(run_id)
                    data = read_operator_file(directory / "receipt.json", limit=32768, label="guest receipt", private=True)
                    digest = sha256(data).hexdigest()
                    receipt, files = read_verified_run(directory, digest)
                    guard.identify(run_id, digest)
                    manifest = files["plan.json"]
                else:
                    try:
                        os.stat(run_id, dir_fd=chain[-1].fd, follow_symlinks=False)
                    except FileNotFoundError:
                        pass
                    else:
                        raise ConfigurationError("Recovery destination already exists")
                    receipt, manifest, digest = item.receipt, item.plan, item.digest
                    pending.append(item)
                if receipt["run_id"] != run_id or receipt.get("service_session") != binding:
                    raise ConfigurationError("Run does not belong to the selected session")
                records.append((receipt, manifest, digest))

            # Check the full barrier and all identities before publishing any
            # member. Each rename is durable independently across filesystems.
            report = _report(plan, pin, records)
            check_recovery_storage([
                (decode_json_object(item.plan)["service"]["machine"], item.directory_fd, item.new_receipt_bytes)
                for item in pending
            ])
            # Free counters cannot predict quota enforcement or writeback errors.
            # Sync all new receipts before the first independent rename.
            publications = [stack.enter_context(item.stage()) for item in pending]
            for publish in publications:
                publish()
            for root, (receipt, _, digest) in zip(roots, records, strict=True):
                read_verified_run(root / receipt["run_id"], digest)
            return {**report, "recovered": [item.receipt["run_id"] for item in pending]}
    except ConfigurationError:
        raise
    except (KeyError, ValueError, TypeError, OSError, RecursionError, OverflowError) as exc:
        raise recovery_error(exc, "Shared recovery blocked. Preserve every run root and retry the same roster") from exc
