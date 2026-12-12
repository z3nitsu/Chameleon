# SPDX-License-Identifier: GPL-3.0-or-later
"""Inspect retained network smoke analysis bytes independently of fixture telemetry."""

from base64 import b64encode

from .evidence import EvidenceBundle
from .evidence_manifest import MAX_EVENT_BYTES, EvidenceError
from .events import RawReference
from .fixture_receipts import FixtureId
from .network_smoke_evidence import NETWORK_SMOKE_CONSOLE_COLLECTOR, _CONSOLE_ID, network_smoke_collection_profile
from .network_smoke_store import _retained_bytes
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES, decode_network_smoke_capture


def inspect_network_smoke_console(
    bundle: EvidenceBundle, *, manifest_sha256: str, offset: int, limit: int,
) -> dict[str, object]:
    """Return a bounded slice and framing details without inferring execution from guest messages."""
    manifest = bundle.manifest
    if type(manifest_sha256) is not str or manifest.sha256 != manifest_sha256:
        raise EvidenceError("The network smoke manifest does not match the requested SHA-256")
    if type(limit) is not int or not 1 <= limit <= MAX_EVENT_BYTES:
        raise EvidenceError(f"Console inspection requires a byte limit between 1 and {MAX_EVENT_BYTES}")

    run = manifest.run
    profile = network_smoke_collection_profile(run.to_dict()["fixture"]["sha256"])
    if (
        run.fixture_id != FixtureId.NETWORK or run.required_coverage != profile.required_coverage
        or not {(source.id, source.version) for source in profile.collectors}.issubset(run.collectors)
    ):
        raise EvidenceError("The retained bundle lacks the reviewed network smoke analysis profile")
    source = next((item for item in manifest.artifacts if item.artifact_id == _CONSOLE_ID), None)
    if source is None or source.collector_id != NETWORK_SMOKE_CONSOLE_COLLECTOR.id or source.size_bytes > MAX_SMOKE_CONSOLE_BYTES:
        raise EvidenceError("The bundle lacks a bounded analysis console from the reviewed collector")
    if type(offset) is not int or not 0 <= offset < max(1, source.size_bytes):
        raise EvidenceError("The requested offset is outside the retained console")

    bundle.verify()
    raw = _retained_bytes(bundle, _CONSOLE_ID, MAX_SMOKE_CONSOLE_BYTES)
    decoded = decode_network_smoke_capture(raw, artifact_id=_CONSOLE_ID)
    chunk = raw[offset:offset + limit]
    end = offset + len(chunk)
    return {
        "schema_version": 1, "scope": "retained-network-smoke-console",
        "experiment_id": run.experiment_id, "manifest_sha256": manifest_sha256,
        "recorded": {
            "outcome": manifest.outcome.value, "cleanup": manifest.cleanup.value,
            "exit_code": manifest.exit_code, "evidence_status": manifest.evidence_status.value,
        },
        "artifact": source.to_dict(),
        "framing": {
            "problem": decoded.problem.value if decoded.problem is not None else None,
            "frames": [
                {"stream": frame.stream.value, "omission": frame.omission, "raw_ref": frame.raw_ref.to_dict()}
                for frame in decoded.frames
            ],
        },
        "raw_ref": RawReference(_CONSOLE_ID, offset, len(chunk)).to_dict() if chunk else None,
        "raw_base64": b64encode(chunk).decode("ascii"),
        "next_offset": end if end < len(raw) else None,
    }
