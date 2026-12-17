# SPDX-License-Identifier: GPL-3.0-or-later
"""Cross-check normalized observations before exposing a sealed experiment."""

from dataclasses import dataclass

from .blackout_observation_evidence import claims_managed_blackout_observations, verify_blackout_observation_events
from .ethernet_broker_inventory import verify_ethernet_broker_observations
from .events import Event
from .evidence import EvidenceBundle, EvidenceError
from .evidence_manifest import CoverageRecord
from .network_smoke_analysis_evidence import verify_ordinary_network_smoke_analysis
from .network_smoke_store import verify_paired_http_events, verify_paired_packet_events, verify_paired_raw_collectors
from .paired_dns_measurement_evidence import claims_paired_dns_measurement, verify_dns_measurement_timeline
from .resource_qualification import ResourceQualificationError, verify_qemu_resource_events


@dataclass(frozen=True, slots=True)
class VerifiedTimeline:
    events: tuple[Event, ...]
    observed_absence: tuple[CoverageRecord, ...]


def verify_recorded_collectors(
    bundle: EvidenceBundle, events: tuple[Event, ...], *, for_replay: bool = False,
) -> tuple[CoverageRecord, ...]:
    """Rebuild claimed observations from verified files, including unavailable capture states."""
    verify_paired_raw_collectors(bundle, events, for_replay=for_replay)
    verify_paired_packet_events(bundle, verified_events=events)
    verify_paired_http_events(bundle, verified_events=events)
    if claims_managed_blackout_observations(bundle.manifest.run):
        # The Blackout verifier also checks the optional resource samples.
        return verify_blackout_observation_events(bundle, events)
    try:
        verify_qemu_resource_events(bundle, events)
    except ResourceQualificationError as exc:
        raise EvidenceError("The retained QEMU resource observations failed verification") from exc
    return ()


def read_verified_timeline(bundle: EvidenceBundle) -> VerifiedTimeline:
    """Check the full timeline before selecting a page, event or raw reference."""
    events = bundle.verify()
    verify_ethernet_broker_observations(bundle, events)
    absences = verify_recorded_collectors(bundle, events)
    if claims_paired_dns_measurement(bundle.manifest.run):
        verify_dns_measurement_timeline(bundle, events)
    else:
        verify_ordinary_network_smoke_analysis(bundle, events)
    return VerifiedTimeline(events, absences)
