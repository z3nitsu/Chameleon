# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind single-guest network fixture resource samples to paused admission."""

from dataclasses import asdict, dataclass, replace
from hashlib import sha256

from .collection import FIXTURE_STDOUT_COLLECTOR
from .config import decode_json_object
from .controller import EvidenceStatus
from .evidence import EvidenceBundle
from .evidence_manifest import EvidenceError, canonical_json
from .events import Event, EventType
from .fixture_receipts import FixtureId
from .network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_DIGESTS
from .network_smoke_evidence import (
    NETWORK_SMOKE_CONSOLE_COLLECTOR, NETWORK_SMOKE_WAIT_COLLECTOR, _CONSOLE_ID, _NetworkCaptureAssessment,
    _STDOUT_ID, _TRACE_ID, _WAIT_ID, network_smoke_collection_profile,
)
from .qemu_resource_capture import MAX_QEMU_RESOURCE_CAPTURE_BYTES, QEMU_RESOURCE_COLLECTOR
from .smoke_evidence import _StagedResources, _sample_coverage
from .smoke_journal import ProcessGeneration


ZERO_NIC_ADMISSION = "network-smoke-qemu-admission"
MAX_ZERO_NIC_ADMISSION_BYTES = 1024
_RESOURCE_ID = QEMU_RESOURCE_COLLECTOR.id
_LIMITATION = "Host QEMU resource evidence consists of discrete cumulative CPU and approximate RSS samples."


def zero_nic_collector_profiles(fixture_sha256: str) -> dict[tuple[tuple[str, str], ...], bool]:
    """Map the exact zero-NIC rosters to their optional host sampling policy."""
    if fixture_sha256 not in NETWORK_SMOKE_FIXTURE_DIGESTS:
        raise EvidenceError("Zero-NIC resource verification requires a reviewed network fixture")
    collectors = network_smoke_collection_profile(fixture_sha256).collectors
    return {
        tuple(sorted((source.id, source.version) for source in roster)): selected
        for roster, selected in ((collectors, False), (collectors + (QEMU_RESOURCE_COLLECTOR,), True))
    }


@dataclass(frozen=True, slots=True)
class ZeroNicResourceScope:
    """Expected identities from the private reservation or sealed run metadata."""

    run_id: str
    deployment_sha256: str
    vm_uuid: str

    def admission(self, process: ProcessGeneration) -> bytes:
        if type(process) is not ProcessGeneration or process.pid <= 1:
            raise EvidenceError("Zero-NIC resource admission requires the exact QEMU generation")
        return canonical_json({"schema_version": 1, **asdict(self), "process": asdict(process)}) + b"\n"

    def process(self, raw: bytes) -> ProcessGeneration:
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_ZERO_NIC_ADMISSION_BYTES:
            raise EvidenceError("Zero-NIC resource admission exceeds its format bound")
        try:
            process = ProcessGeneration(**decode_json_object(raw)["process"])
        except (KeyError, TypeError, ValueError, RecursionError) as exc:
            raise EvidenceError("Invalid zero-NIC resource admission") from exc
        if raw != self.admission(process):
            raise EvidenceError("Zero-NIC resource admission differs from its run or deployment")
        return process

    def samples(self, raw: bytes, process: ProcessGeneration) -> _StagedResources:
        return _StagedResources.decode(raw, self.run_id, expected_generation=(process.pid, process.start_ticks))


@dataclass(frozen=True, slots=True)
class ZeroNicResources:
    admission: bytes | None
    samples: _StagedResources | None

    def include(self, assessment: _NetworkCaptureAssessment) -> _NetworkCaptureAssessment:
        """Preserve resource-only observations when no guest trace could be recovered."""
        observation = assessment.observation
        artifacts = assessment.artifacts
        if self.admission is not None:
            artifacts += ((ZERO_NIC_ADMISSION, _RESOURCE_ID, self.admission),)
        elif artifacts:
            raise EvidenceError("A sampled zero-NIC run cannot retain guest output without its paused admission")
        events = ()
        status = observation.evidence
        if self.samples is not None:
            artifacts += ((_RESOURCE_ID, _RESOURCE_ID, self.samples.capture),)
            events = self.samples.events
            if status is EvidenceStatus.UNAVAILABLE:
                status = EvidenceStatus.PARTIAL
        return replace(
            assessment, artifacts=artifacts, additional_events=events,
            observation=replace(
                observation, coverage=observation.coverage + (_sample_coverage(events),),
                limitations=observation.limitations + (_LIMITATION,), evidence=status,
            ),
        )


def read_zero_nic_resource_events(
    bundle: EvidenceBundle, *, verified_events: tuple[Event, ...],
) -> tuple[Event, ...] | None:
    """Rebuild optional samples from verified files. None means the collector was not selected."""
    return read_zero_nic_resources(bundle, verified_events=verified_events)[0]


def read_zero_nic_resources(
    bundle: EvidenceBundle, *, verified_events: tuple[Event, ...],
) -> tuple[tuple[Event, ...] | None, ProcessGeneration | None]:
    """Return the reconstructed samples and the admission used to validate them."""
    manifest = bundle.manifest
    run = manifest.run
    metadata = run.to_dict()
    digest = metadata["fixture"]["sha256"]
    selected = zero_nic_collector_profiles(digest).get(run.collectors)
    profile = network_smoke_collection_profile(digest)
    if (
        run.fixture_id != FixtureId.NETWORK or metadata["world"]["name"] != "blackout" or selected is None
        or run.required_coverage != profile.required_coverage
    ):
        raise EvidenceError("Unexpected resource or collector profile in unpaired network smoke")
    owners = {
        _TRACE_ID: profile.trace.id, _CONSOLE_ID: NETWORK_SMOKE_CONSOLE_COLLECTOR.id,
        _STDOUT_ID: FIXTURE_STDOUT_COLLECTOR.id, _WAIT_ID: NETWORK_SMOKE_WAIT_COLLECTOR.id,
    }
    limits = {ZERO_NIC_ADMISSION: MAX_ZERO_NIC_ADMISSION_BYTES, _RESOURCE_ID: MAX_QEMU_RESOURCE_CAPTURE_BYTES}
    if selected:
        owners.update(dict.fromkeys(limits, _RESOURCE_ID))
    raw = {}
    for artifact in manifest.artifacts:
        name = artifact.artifact_id
        if owners.get(name) != artifact.collector_id:
            raise EvidenceError("Unexpected resource or collector profile in unpaired network smoke")
        if name in limits:
            if not 0 < artifact.size_bytes <= limits[name]:
                raise EvidenceError("A zero-NIC resource artifact exceeds its format bound")
            with bundle.open_artifact(name) as stream:
                raw[name] = stream.read(artifact.size_bytes + 1)
            if len(raw[name]) != artifact.size_bytes or sha256(raw[name]).hexdigest() != artifact.sha256:
                raise EvidenceError("A zero-NIC resource artifact changed during inspection")

    expected = ()
    process = None
    if selected:
        lab = metadata["lab"]
        scope = ZeroNicResourceScope(run.experiment_id, lab["binding_sha256"], lab["vm_uuid"])
        if ZERO_NIC_ADMISSION in raw:
            process = scope.process(raw[ZERO_NIC_ADMISSION])
            if _RESOURCE_ID in raw:
                expected = scope.samples(raw[_RESOURCE_ID], process).events
        elif manifest.artifacts:
            raise EvidenceError("The sealed zero-NIC capture lacks its paused resource admission")
    coverage = tuple(
        item for item in manifest.coverage if (item.collector_id, item.event_type) not in profile.required_coverage
    )
    events = tuple(
        item for item in verified_events if item.collector.id == _RESOURCE_ID or item.event_type is EventType.RESOURCE_SAMPLE
    )
    expected_coverage = (_sample_coverage(expected),) if selected else ()
    if coverage != expected_coverage or events != expected:
        raise EvidenceError("Zero-NIC resource events or coverage differ from the retained samples")
    return (expected if selected else None), process
