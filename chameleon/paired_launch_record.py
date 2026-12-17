# SPDX-License-Identifier: GPL-3.0-or-later
"""Portable provenance for the maintenance checks that preceded a paired run."""

from __future__ import annotations

from dataclasses import dataclass

from .host_clock import HostClockSample
from .smoke_journal import _digest, _run


@dataclass(frozen=True, slots=True, kw_only=True)
class PairedLaunchRecord:
    """Retain independent control pins and their ordering without any operator paths."""

    before_run_id: str
    before_report_sha256: str
    paused_run_id: str
    paused_report_sha256: str
    after_run_id: str
    after_report_sha256: str
    ruleset_sha256: str
    finished: HostClockSample
    link_started_ns: int

    def __post_init__(self) -> None:
        for run_id in self.run_ids:
            _run(run_id)
        if len(set(self.run_ids)) != 3:
            raise ValueError("Expected three distinct paired qualification runs")
        pins = (self.before_report_sha256, self.paused_report_sha256, self.after_report_sha256, self.ruleset_sha256)
        for pin in pins:
            _digest(pin)
        if len(set(pins)) != len(pins):
            raise ValueError("Expected independent digests for the paired reports and firewall listing")
        if (
            type(self.finished) is not HostClockSample or type(self.link_started_ns) is not int
            or not self.finished.observed_at_ns < self.link_started_ns < 2**63
        ):
            raise ValueError("Paired pre-start inspection must follow the last host control")

    @property
    def run_ids(self) -> tuple[str, str, str]:
        return self.before_run_id, self.paused_run_id, self.after_run_id

    @classmethod
    def decode(cls, value: object, boot_id: str) -> PairedLaunchRecord:
        if type(value) is not dict:
            raise ValueError("Missing paired launch qualification")
        fields = dict(value)
        fields["finished"] = HostClockSample.decode(fields.get("finished"), boot_id)
        return cls(**fields)
