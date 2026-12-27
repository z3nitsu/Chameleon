# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only projections of an operator-enrolled campaign, including partial runs."""

import os
from pathlib import Path
import re
import stat
import sys
from time import sleep

from .application_campaign import _ERRORS, _digest, _index, _read
from .campaign_progress import _DIGEST, checked_plan, needs_attention, policies, present, read_checkpoints, sessions_for_plan
from .evidence_manifest import canonical_json
from .research_api import ResearchAPIError, ResearchProblem, _EvidenceRoot
from .shared_campaign_records import INDEX_LIMIT, PLAN_LIMIT, campaign_index


def _awaiting_plan(output: Path) -> bool:
    # The controller syncs one private staging file before atomically naming
    # plan.json. The directory can be stable in that state for a whole poll.
    with os.scandir(output) as entries:
        first = next(entries, None)
        if first is None:
            return True
        if (not re.fullmatch(r"\.receipt-[0-9a-f]{32}\.pending", first.name)
                or next(entries, None) is not None):
            return False
        try:
            # Windows directory entries omit the link count.
            info = Path(first.path).lstat()
        except FileNotFoundError:
            return False
        return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= PLAN_LIMIT
                and (sys.platform != "linux" or (info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600)))


class CampaignReader:
    """Keep filesystem enrollment separate from path-free browser requests."""

    def __init__(self, root: Path | None, pin: str | None, evidence: _EvidenceRoot, *others: _EvidenceRoot | None):
        if root is None or type(pin) is not str or not _DIGEST.fullmatch(pin):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Provide a campaign directory and reviewed plan SHA-256.")
        self.output = _EvidenceRoot(root)
        self.evidence = evidence
        self.pin = pin
        output = self.output.path
        if Path(root).absolute() != output or any(
            other and (other._identity == self.output._identity or output in other.path.parents or other.path in output.parents)
            for other in (evidence, *others)
        ):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Use a separate campaign output directory.")
        try:
            self._check()
        except OSError:
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Campaign directories are unavailable.") from None

    def _check(self) -> None:
        for root in (self.output, self.evidence):
            root.check()
            if sys.platform == "linux":
                info = root.path.lstat()
                if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
                    raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Campaign directories must be private.")

    def read(self, digest: str | None = None) -> dict:
        if digest is not None and (type(digest) is not str or not _DIGEST.fullmatch(digest)):
            raise ResearchAPIError(ResearchProblem.INVALID_REQUEST, "Provide the campaign SHA-256.")
        try:
            self._check()
            summary = self._progress() if digest is None else self._snapshot(digest)
            self._check()
            return summary
        except (*_ERRORS, AttributeError):
            raise ResearchAPIError(ResearchProblem.UNAVAILABLE, "Campaign records are unavailable or failed verification.") from None

    def _progress(self) -> dict:
        # Protected file reads also check the parent directory. A concurrent
        # publication can invalidate a read of an otherwise unchanged record.
        for delay in (0.01, 0.03):
            before = self.output.path.lstat()
            try:
                return self._snapshot(None)
            except _ERRORS:
                self._check()
                after = self.output.path.lstat()
                if (before.st_mtime_ns, before.st_ctime_ns) == (after.st_mtime_ns, after.st_ctime_ns):
                    raise
                sleep(delay)
        return self._snapshot(None)

    def _snapshot(self, digest: str | None) -> dict:
        output, evidence = self.output.path, self.evidence.path
        header = {"configured": True, "plan_sha256": self.pin}
        path = output / "plan.json"
        if digest is None and not present(path) and _awaiting_plan(output):
            return {**header, "phase": "waiting"}
        raw = _read(path, PLAN_LIMIT)
        plan = checked_plan(raw, self.pin)
        shared = "groups" in plan
        plans, repeat = plan["groups" if shared else "guests"], plan["repeat"]
        final = output / "campaign.json"
        published = present(final)
        index, comparisons = None, []
        if digest is not None:
            frozen = _read(final, INDEX_LIMIT)
            if _digest(frozen) != digest:
                raise ValueError
            if shared:
                index = campaign_index(output, evidence, output, evidence, plan)
            else:
                index = _index(output, evidence, output, evidence, plan, published_runs=None)
            if canonical_json(index) != frozen or _read(final, INDEX_LIMIT) != frozen:
                raise ValueError
            for item in index["comparisons"]:
                candidate = item["candidate_group"] if shared else plan["worlds"].index(item["candidate"]) + 1
                comparisons.append({"machine": item.get("machine", "application"), "baseline_group": 1,
                                    "candidate_group": candidate, "report_sha256": item["report_sha256"]})
            header["campaign_sha256"] = digest
            # Send only the recreated, byte-verified, path-free index. Comparison
            # cohorts are ID-sorted and cannot prove the original repetition order.
            header["index_json"] = frozen.decode("ascii")
        records = (read_checkpoints(output, shared, len(plans) * repeat) if index is None
                   else index["sessions" if shared else "runs"])
        sessions = sessions_for_plan(plans, repeat, shared, records, verified=index is not None)
        if published and len(sessions) != len(plans) * repeat:
            raise ValueError
        phase = "published" if published else "partial"
        if any(needs_attention(session, shared) for session in sessions):
            phase = "attention"
        if _read(path, PLAN_LIMIT) != raw:
            raise ValueError
        return {**header, "phase": "verified" if index is not None else phase,
                "kind": "shared" if shared else "standalone", "repeat": repeat,
                "layer": ("packet" if plans[0]["version"] == 2 else "response") if shared else "standalone",
                "groups": policies(plans, shared), "sessions": sessions, "comparisons": comparisons}
