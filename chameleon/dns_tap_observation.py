# SPDX-License-Identifier: GPL-3.0-or-later
"""Describe the original host timestamps for a verified DNS exchange."""

from dataclasses import dataclass

from .events import Event


@dataclass(frozen=True, slots=True)
class DnsTapPacket:
    """An attributed event and the exact timestamp of its managed PCAP record."""

    event: Event
    timestamp_ns: int

    def to_dict(self) -> dict[str, object]:
        return {
            "event_id": self.event.event_id,
            "raw_ref": self.event.raw_ref.to_dict(),
            "timestamp_ns": str(self.timestamp_ns),
        }


def describe_dns_tap(
    request: DnsTapPacket | None, response: DnsTapPacket | None, *, match_status: str, capture_gaps: bool = False,
) -> dict[str, object]:
    """Report retained TAP timestamps without inferring packet delivery or loss."""
    report: dict[str, object] = {
        "status": "unavailable", "clock": "host-realtime",
        "request": None, "response": None, "timestamp_delta_ns": None,
    }
    if match_status == "ambiguous":
        report["status"] = "ambiguous"
        return report
    if match_status not in ("matched", "no-linked-exchange") or request is None:
        return report

    report["request"] = request.to_dict()
    if match_status == "no-linked-exchange":
        report["status"] = "capture-gaps" if capture_gaps else "query-observed"
        return report
    if response is None:
        return report
    first, last = request.event.raw_ref, response.event.raw_ref
    if first.artifact_id != last.artifact_id or last.offset < first.offset + first.length:
        return report

    report["response"] = response.to_dict()
    if capture_gaps:
        report["status"] = "capture-gaps"
    elif response.timestamp_ns <= request.timestamp_ns:
        report["status"] = "timestamps-not-increasing"
    else:
        report.update(status="paired-timestamps", timestamp_delta_ns=response.timestamp_ns - request.timestamp_ns)
    return report
