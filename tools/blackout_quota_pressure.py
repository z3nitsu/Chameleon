# SPDX-License-Identifier: GPL-3.0-or-later
"""Account for the six tmpfs observations in a Blackout publication trial."""

from dataclasses import asdict, dataclass
import errno

from chameleon.direct_log_storage import DirectLogStoragePolicy
from chameleon.qemu_resource_capture import MAX_QEMU_RESOURCE_CAPTURE_BYTES
from chameleon.smoke_evidence import MAX_SMOKE_CONSOLE_BYTES, _MAX_CAPTURE_HEADER, _MAX_RESERVATION_BYTES
from tools.evidence_quota_volume import (
    MAX_QUALIFICATION_VOLUME_BYTES, QuotaExhaustion, QuotaSpace, _INODES_AFTER_FILL,
)
from tools.qualify_blackout_recovery import QualificationError


# An atomic resource update may briefly retain both generations.
STAGING_FILE_LIMITS = (
    _MAX_RESERVATION_BYTES, MAX_SMOKE_CONSOLE_BYTES + _MAX_CAPTURE_HEADER,
    MAX_QEMU_RESOURCE_CAPTURE_BYTES, MAX_QEMU_RESOURCE_CAPTURE_BYTES,
)
_SPOOL_INODES = 4  # One directory and the three retained inputs.
_BUNDLE_INODES = 16  # Directory, run, events, manifest and six raw/index pairs.
_FAILED_WRITE_INODES = 2  # Candidate directory and empty run.json.
REQUIRED_INODES = _SPOOL_INODES + _BUNDLE_INODES
ROOT_INODES = 2  # The mount root and its enrolled evidence child exist before registration.
_SHARED_INODES = 4  # Two claim directories, the spool root and the publication staging root.
FRESH_INODES = _SHARED_INODES + 2 * REQUIRED_INODES
# The reference smoke control uses up to 9 KiB for events and 5 KiB for
# the manifest. Each remaining file fits in a single 4 KiB page. Exclude
# the two per-run directories, which only draw from the inode budget.
_REFERENCE_FILES = (9 * 1024, 5 * 1024) + (4096,) * (REQUIRED_INODES - 4)
_STAGES = ("baseline", "staged", "filled", "full", "released", "recovered")
_COUNTERS = {
    "errno", "bytes_written", "capacity_bytes", "inode_capacity", "filler_inode_charge",
    "retained_growth_bytes", "retained_growth_inodes",
}


def supported_block_size(block: int) -> bool:
    """Require page sizes the saved pressure report can represent."""
    return 4096 <= block <= 65536 and block & (block - 1) == 0


def _rounded_files(block: int, sizes: tuple[int, ...]) -> int:
    return sum((size + block - 1) // block * block for size in sizes)


def fresh_volume_budget(block: int) -> int:
    """Size for a retained reference control and the larger of staging and recovery."""
    if not supported_block_size(block):
        raise QualificationError("Unsupported Blackout quota page size")
    retained = _rounded_files(block, _REFERENCE_FILES)
    # The filler requires a free page during staging. It closes before
    # recovery, when both complete controls must fit on the same volume.
    staging = _rounded_files(block, STAGING_FILE_LIMITS) + block
    return retained + max(staging, retained)


def require_control_space(baseline: QuotaSpace, policy: DirectLogStoragePolicy) -> None:
    """Check the retained run and second-run allowance before dispatch and during readback."""
    if (
        type(baseline) is not QuotaSpace or not supported_block_size(baseline.block_bytes)
        or policy.capacity_bytes % baseline.block_bytes or baseline.available_bytes % baseline.block_bytes
        or baseline.available_inodes < REQUIRED_INODES
        or baseline.available_bytes <= _rounded_files(baseline.block_bytes, STAGING_FILE_LIMITS)
    ):
        raise QualificationError("The baseline differs from the enrolled capacity or staging requirements")
    minimum_inodes = ROOT_INODES + _SHARED_INODES + REQUIRED_INODES
    if (
        policy.inode_capacity - baseline.available_inodes < minimum_inodes
        or baseline.available_bytes >= policy.capacity_bytes
    ):
        raise QualificationError("The retained control exceeds its measured capacity")


def verify_filled_space(staged: QuotaSpace, filled: QuotaSpace, allocation: QuotaExhaustion) -> int:
    """Measure the filler alone before publication creates its candidate."""
    charge = staged.available_inodes - filled.available_inodes
    if (
        staged.block_bytes != filled.block_bytes or staged.available_bytes != allocation.bytes_written
        or filled.available_bytes != 0 or charge <= 0
        or filled.available_inodes < _INODES_AFTER_FILL + _FAILED_WRITE_INODES
    ):
        raise QualificationError("The filler did not account for the remaining blocks and expected inode allowance")
    return charge


@dataclass(frozen=True, slots=True)
class QuotaPressure:
    """Space measurements through the release of the unnamed filler."""

    allocation: QuotaExhaustion
    baseline: QuotaSpace
    staged: QuotaSpace
    filled: QuotaSpace
    full: QuotaSpace
    released: QuotaSpace

    def verify_release(self) -> int:
        """Check that closing the filler returns its measured charge before retry."""
        charge = verify_filled_space(self.staged, self.filled, self.allocation)
        if (
            not self.baseline.block_bytes == self.staged.block_bytes == self.full.block_bytes == self.released.block_bytes
            or self.baseline.available_bytes <= self.staged.available_bytes
            or self.full.available_bytes != 0 or self.released.available_bytes != self.staged.available_bytes
            or self.baseline.available_inodes - self.staged.available_inodes < _SPOOL_INODES
            or self.filled.available_inodes - self.full.available_inodes < _FAILED_WRITE_INODES
            or self.full.available_inodes < _INODES_AFTER_FILL
            or self.released.available_inodes - self.full.available_inodes != charge
        ):
            raise QualificationError("The evidence volume did not account for the staged capture and released filler")
        return charge

    def report(self, recovered: QuotaSpace, policy: DirectLogStoragePolicy) -> dict[str, object]:
        charge = self.verify_release()
        block = self.baseline.block_bytes
        if (
            type(policy) is not DirectLogStoragePolicy or policy.directory_owner_uid == 0
            or not 0 < policy.capacity_bytes <= MAX_QUALIFICATION_VOLUME_BYTES
            or self.allocation.capacity_bytes != policy.capacity_bytes or self.allocation.errno != errno.ENOSPC
            or self.allocation.bytes_written <= 0
        ):
            raise QualificationError("The quota measurements differ from the enrolled capacity or staging requirements")
        require_control_space(self.baseline, policy)
        if any(
            not 0 <= sample.available_bytes < policy.capacity_bytes or sample.available_bytes % block
            or not 0 <= sample.available_inodes < policy.inode_capacity
            for sample in (self.staged, self.filled, self.full, self.released, recovered)
        ):
            raise QualificationError("The quota measurements differ from the enrolled capacity")
        if (
            recovered.block_bytes != self.released.block_bytes
            or recovered.available_bytes >= self.released.available_bytes
            or self.staged.available_inodes - recovered.available_inodes < _BUNDLE_INODES
            or recovered.available_inodes >= self.released.available_inodes
        ):
            raise QualificationError("The recovered evidence bundle lacks a matching storage measurement")
        samples = (self.baseline, self.staged, self.filled, self.full, self.released, recovered)
        return {
            "kind": "tmpfs", "inode_capacity": policy.inode_capacity, **asdict(self.allocation),
            "filler_inode_charge": charge,
            "samples": {stage: asdict(sample) for stage, sample in zip(_STAGES, samples, strict=True)},
            "retained_growth_bytes": self.baseline.available_bytes - recovered.available_bytes,
            "retained_growth_inodes": self.baseline.available_inodes - recovered.available_inodes,
        }


def _sample(value: object) -> QuotaSpace:
    if (
        type(value) is not dict or value.keys() != {"block_bytes", "available_bytes", "available_inodes"}
        or any(type(number) is not int for number in value.values())
    ):
        raise QualificationError("Invalid Blackout quota space sample")
    return QuotaSpace(**value)


def verify_pressure_report(value: object, policy: DirectLogStoragePolicy) -> dict[str, object]:
    """Recompute a saved pressure report without probing the original mount."""
    if (
        type(value) is not dict or value.keys() != _COUNTERS | {"kind", "samples"}
        or type(value["kind"]) is not str or value["kind"] != "tmpfs"
        or any(type(value[key]) is not int for key in _COUNTERS)
        or type(value["samples"]) is not dict or value["samples"].keys() != set(_STAGES)
    ):
        raise QualificationError("Invalid Blackout quota pressure report")
    allocation = QuotaExhaustion(value["errno"], value["bytes_written"], value["capacity_bytes"])
    baseline, staged, filled, full, released, recovered = (_sample(value["samples"][stage]) for stage in _STAGES)
    expected = QuotaPressure(allocation, baseline, staged, filled, full, released).report(recovered, policy)
    if value != expected:
        raise QualificationError("The saved quota report differs from the enrolled limits or measured growth")
    return expected
