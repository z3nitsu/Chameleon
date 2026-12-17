# SPDX-License-Identifier: GPL-3.0-or-later
"""Inputs and host identity for the paired execution prerequisite."""

from argparse import ArgumentParser, Namespace
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .host_clock import HostClockSample
    from .paired_run_journal import PairedBeforeStart


@dataclass(frozen=True, slots=True)
class PairedQualification:
    """Independent pins for the paused run and both maintenance transfers."""

    run_id: str
    report_sha256: str
    ruleset: Path
    link_controls: tuple[Path, str, Path, str]


@dataclass(frozen=True, slots=True)
class VerifiedPairedQualification:
    """Stable observations to match against the live provider under the lease."""

    before: "PairedBeforeStart"
    finished: "HostClockSample"
    run_ids: tuple[str, str, str]


def add_qualification_arguments(parser: ArgumentParser) -> None:
    parser.add_argument(
        "--qualification", nargs=2, required=True, metavar=("RUN_ID", "SHA256"),
        help="Prior paused qualification run and independent report digest",
    )
    parser.add_argument("--ruleset", required=True, type=Path, help="Original exclusive nftables listing")
    parser.add_argument(
        "--link-controls", nargs=4, required=True, metavar=("BEFORE", "BEFORE_SHA256", "AFTER", "AFTER_SHA256"),
        help="Two clock-bound host control reports and independent file digests",
    )


def qualification_from_args(args: Namespace) -> PairedQualification:
    before, first, after, last = args.link_controls
    return PairedQualification(
        *args.qualification, args.ruleset, (Path(before), first, Path(after), last),
    )
