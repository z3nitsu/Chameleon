# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the versioned result of a dedicated two-run Blackout quota trial."""

from dataclasses import asdict, dataclass
import errno
from hashlib import sha256
from pathlib import Path
import re

from chameleon.controller import Phase, RunRecord, RunSpec
from chameleon.controller_status import inspect_controller_status
from chameleon.direct_log_storage import DirectLogStoragePolicy
from chameleon.evidence_manifest import canonical_json
from chameleon.smoke_control import SmokeLab
from tools.blackout_quota_evidence import QuotaInputs
from tools.blackout_quota_pressure import verify_pressure_report
from tools.blackout_recovery_journal import BlackoutQuotaFacts, quota_journal_digest
from tools.qualify_blackout_recovery import QualificationError


SCOPE = "native-blackout-evidence-quota"
REPORT_VERSION = 3
_VERSION = re.compile(r"[0-9][0-9A-Za-z.+_~-]{0,127}")


@dataclass(frozen=True, slots=True)
class QuotaObservation:
    record: RunRecord
    journals: BlackoutQuotaFacts
    inputs: QuotaInputs
    manifest_sha256: str | None


def read_quota_record(state: Path, run_id: str, *, pending: bool, spec: RunSpec | None = None) -> RunRecord:
    snapshot = inspect_controller_status(state, run_id=run_id)
    status = "publication-pending" if pending else "finished"
    record = snapshot.record
    if (
        snapshot.status != status or snapshot.lease != "not-observed" or record is None
        or record.run_id != run_id or (spec is not None and record.spec != spec)
        or record.storage_capacity_failure is not (Phase.PUBLISH if pending else None)
    ):
        raise QualificationError("The Blackout journal lacks the required settled publication state")
    return record


def mount_policy_digest(policy: DirectLogStoragePolicy) -> str:
    return sha256(canonical_json({"schema_version": 1, "mount": asdict(policy)})).hexdigest()


def quota_report(
    state: Path, lab: SmokeLab, policy: DirectLogStoragePolicy, first: QuotaObservation, final: QuotaObservation,
    *, filesystem: object, kernel_release: object, python_version: object,
) -> dict[str, object]:
    """Bind sealed observations to the complete registered history, including publication retry."""
    if (
        not all(type(value) is str and _VERSION.fullmatch(value) for value in (kernel_release, python_version))
        or first.manifest_sha256 is None or final.manifest_sha256 is None
        or first.manifest_sha256 == final.manifest_sha256 or first.record.spec != final.record.spec
        or first.journals.host_boot_id != policy.host_boot_id or first.journals.spec != first.record.spec
        or final.journals.spec != final.record.spec
    ):
        raise QualificationError("Expected two sealed Blackout runs on one enrolled host boot")
    measured = verify_pressure_report(filesystem, policy)
    journal_pin = quota_journal_digest(state, lab, first.journals, final.journals)
    return {
        "ok": True, "schema_version": REPORT_VERSION, "scope": SCOPE,
        "kernel_release": kernel_release, "python_version": python_version,
        "deployment_sha256": lab.sha256, "mount_policy_sha256": mount_policy_digest(policy), "journal_sha256": journal_pin,
        "baseline_run_id": first.record.run_id, "baseline_manifest_sha256": first.manifest_sha256,
        "recovered_run_id": final.record.run_id, "recovered_manifest_sha256": final.manifest_sha256,
        "world_sha256": final.record.spec.world_sha256, "fixture_sha256": final.record.spec.fixture_sha256,
        "snapshot_xml_sha256": lab.binding.snapshot_xml_sha256,
        "baseline_inputs": asdict(first.inputs), "inputs": asdict(final.inputs), "filesystem": measured,
        "publication_errno": errno.ENOSPC, "publication_pending": final.record.publication_pending,
        "cleanup": final.record.cleanup.value, "outcome": final.record.outcome.value,
        "provider_mutations_during_recovery": 0,
    }
