# SPDX-License-Identifier: GPL-3.0-or-later
"""Offline membership and lifecycle checks for independently pinned application journals."""

from hashlib import sha256
from pathlib import Path
import re
import sys

from .application_capacity import MAX_GUESTS
from .application_guest import MEMORY_MIB
from .application_packets import PACKET_COLLECTOR
from .application_recovery import STAGES
from .application_run import read_verified_run
from .application_services import SHARED_COLLECTOR, tls_summary
from .application_trace import _validate_plan
from .config import ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .operator_files import read_operator_file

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
    if (type(plan) is not dict or plan.keys() != {
            "version", "environment", "enrollment_sha256", "guest_memory_mib", "machines"}
            or type(plan["version"]) is not int or plan["version"] not in (1, 2)
            or not re.fullmatch("[a-f0-9]{64}", plan["enrollment_sha256"])
            or type(plan["machines"]) is not dict or not 1 <= len(plan["machines"]) <= MAX_GUESTS
            or type(plan["guest_memory_mib"]) is not int
            or plan["guest_memory_mib"] != MEMORY_MIB * len(plan["machines"])):
        raise ValueError
    expected = SHARED_COLLECTOR if plan["version"] == 1 else PACKET_COLLECTOR
    origins = set()
    for name, member in plan["machines"].items():
        if type(member) is not dict or member.keys() != {"plan", "plan_sha256"}:
            raise ValueError
        raw = canonical_json(member["plan"])
        guest = _validate_plan(raw)
        service = guest["service"]
        if (guest["collector"] != expected or service["machine"] != name
                or service["environment"] != plan["environment"] or sha256(raw).hexdigest() != member["plan_sha256"]):
            raise ValueError
        origins.add((service["certificate_sha256"], canonical_json(guest.get("scheduler"))))
    if len(origins) != 1:
        raise ValueError
    return plan


def _summarize(receipt: dict, pin: str) -> dict:
    stages = receipt["stages"]
    services = stages.get("retired", {}).get("facts", {}).get("services", receipt.get("partial_services"))
    result = {
        "run_id": receipt["run_id"], "receipt_sha256": pin, "run_ok": receipt["ok"],
        "outcome": receipt["outcome"], "cleanup": receipt["cleanup"], "resumed": "resumed" in stages,
        "service_complete": services is not None and services["complete"],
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


def verify_shared(plan_path: Path, pin: str, members: list[tuple[Path, str]]) -> dict:
    """Bind a full roster to one admission barrier, without opening any enrollment paths."""
    if sys.platform != "linux" or not 1 <= len(members) <= MAX_GUESTS:
        raise ConfigurationError("Require Linux and one receipt pin per enrolled guest")
    try:
        plan = _reviewed_plan(plan_path, pin)
        if len(members) != len(plan["machines"]):
            raise ConfigurationError("Require exactly one journal for every enrolled guest")
        summaries = {}
        sessions, contexts, pids, leases, runs = set(), set(), set(), set(), set()
        admissions, resumes, retirements = [], [], []
        for directory, digest in members:
            receipt, records = read_verified_run(directory, digest)
            stages = receipt["stages"]
            if receipt["schema_version"] != 2 or "admitted" not in stages:
                raise ConfigurationError("Every member requires a recorded group admission")
            name = decode_json_object(records["plan.json"])["service"]["machine"]
            if name in summaries or name not in plan["machines"]:
                raise ConfigurationError("Duplicate or unexpected guest in shared session")
            if records["plan.json"] != canonical_json(plan["machines"][name]["plan"]):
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
    except ConfigurationError:
        raise
    except (KeyError, ValueError, TypeError, OSError, RecursionError, OverflowError) as exc:
        raise ConfigurationError("Shared plan or guest journal is inconsistent") from exc
