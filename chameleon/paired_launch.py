# SPDX-License-Identifier: GPL-3.0-or-later
"""Inputs and host identity for the paired execution prerequisite."""

from argparse import ArgumentParser, Namespace
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .host_clock import HostClockSample
    from .paired_launch_record import PairedLaunchRecord
    from .paired_run_journal import PairedBeforeStart


@dataclass(frozen=True, slots=True)
class PairedQualification:
    """Independent pins for the paused run and both maintenance transfers."""

    run_id: str
    report_sha256: str
    ruleset: Path
    link_controls: tuple[Path, str, Path, str]
    require_quiet_link: bool = False
    require_stable_framing: bool = False


@dataclass(frozen=True, slots=True)
class VerifiedPairedQualification:
    """Stable observations to match against the live provider under the lease."""

    before: "PairedBeforeStart"
    finished: "HostClockSample"
    run_ids: tuple[str, str, str]
    before_report_sha256: str
    paused_report_sha256: str
    after_report_sha256: str
    ruleset_sha256: str

    def record(self, link_started_ns: int) -> "PairedLaunchRecord":
        from .paired_launch_record import PairedLaunchRecord

        return PairedLaunchRecord(
            before_run_id=self.run_ids[0], before_report_sha256=self.before_report_sha256,
            paused_run_id=self.before.run_id, paused_report_sha256=self.paused_report_sha256,
            after_run_id=self.run_ids[2], after_report_sha256=self.after_report_sha256,
            ruleset_sha256=self.ruleset_sha256, finished=self.finished, link_started_ns=link_started_ns,
        )


def add_transfer_requirements(parser: ArgumentParser) -> None:
    parser.add_argument(
        "--require-stable-framing", action="store_true",
        help="Require identical per-TAP virtio header sizes in both --link-controls reports",
    )
    parser.add_argument(
        "--require-quiet-link", action="store_true",
        help="Require matching host clocks and unchanged bridge and TAP counters between --link-controls reports",
    )


def add_qualification_arguments(parser: ArgumentParser, *, required: bool = True) -> None:
    add_transfer_requirements(parser)
    parser.add_argument(
        "--qualification", nargs=2, required=required, metavar=("RUN_ID", "SHA256"),
        help="Prior paused qualification run and independent report digest",
    )
    parser.add_argument("--ruleset", required=required, type=Path, help="Original exclusive nftables listing")
    parser.add_argument(
        "--link-controls", nargs=4, required=required, metavar=("BEFORE", "BEFORE_SHA256", "AFTER", "AFTER_SHA256"),
        help="Two clock-bound host control reports and independent file digests",
    )


def qualification_from_args(args: Namespace) -> PairedQualification:
    if args.qualification is None or args.ruleset is None or args.link_controls is None:
        from .config import ConfigurationError

        raise ConfigurationError("Supply --qualification, --ruleset and --link-controls together")
    before, first, after, last = args.link_controls
    return PairedQualification(
        *args.qualification, args.ruleset, (Path(before), first, Path(after), last),
        require_quiet_link=args.require_quiet_link, require_stable_framing=args.require_stable_framing,
    )
