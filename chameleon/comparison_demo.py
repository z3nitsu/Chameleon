# SPDX-License-Identifier: GPL-3.0-or-later
"""Build an isolated, deterministic teaching corpus for the strict comparison workflow."""

from datetime import UTC, datetime, timedelta
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from .comparison import ComparisonError, compare_bundles
from .comparison_verification import ReportVerificationError, verify_comparison_report
from .config import ConfigurationError
from .controller import SYNTHETIC_COMPARISON_FIXTURE
from .evidence import EvidenceBundle, EvidenceError, EvidenceWriter, _sync_directory, _write_new
from .evidence_manifest import SYNTHETIC_COMPARISON_NOTICE, canonical_json
from .worlds import WorldPlan, validate_world

_COLLECTOR = {"id": "synthetic-trace", "version": "1"}
_ARTIFACT = "synthetic-events"
_ORIGIN = datetime(2000, 1, 1, tzinfo=UTC)
_Row = tuple[str, str, dict[str, object]]


def _world(broken: bool) -> WorldPlan:
    return validate_world({
        "version": 1, "name": "broken-internet" if broken else "ghost-internet",
        "network": {
            "external_access": False,
            "dns": {"mode": "simulated", "response": "nxdomain" if broken else "address"},
            "http": {"enabled": True, "status_code": 503 if broken else 200},
        },
        "experiment": {"timeout_seconds": 60, "restore_snapshot": True},
    })


def _scenario(index: int, broken: bool) -> list[_Row]:
    """The HTTP request uses a fixed address so it can follow either DNS answer."""
    pid = 100 + index * 10
    query = {"name": "fixture.test", "query_type": 1}
    rows: list[_Row] = [
        ("start", "lifecycle", {"phase": "started"}),
        ("client", "process-start", {"pid": pid, "parent_pid": 0, "executable": "/demo/client"}),
        ("scratch", "file-create", {"pid": pid, "path": "/demo/request.tmp"}),
        ("query", "dns-query", query),
        ("answer", "dns-response", {**query, "response_code": 3 if broken else 0,
                                    "answers": [] if broken else ["192.0.2.2"]}),
        ("request", "http-request", {"method": "GET", "host": "192.0.2.2", "target": "/status"}),
        ("response", "http-response", {"request_event_id": "request", "status_code": 503 if broken else 200}),
    ]
    if index == 2:
        rows.append(("cache", "file-create", {"pid": pid, "path": "/demo/cache.tmp"}))
    if broken:
        rows.extend([
            ("worker", "process-start", {"pid": pid + 1, "parent_pid": pid, "executable": "/demo/retry"}),
            ("retry", "file-create", {"pid": pid + 1, "path": "/demo/retry.flag"}),
            ("worker-exit", "process-exit", {"pid": pid + 1, "exit_code": 0}),
        ])
    else:
        rows.append(("remove", "file-delete", {"pid": pid, "path": "/demo/request.tmp"}))
    rows.extend([
        ("client-exit", "process-exit", {"pid": pid, "exit_code": 0}),
        ("exit", "fixture-exit", {"fixture_id": SYNTHETIC_COMPARISON_FIXTURE, "exit_code": 0}),
        ("finish", "lifecycle", {"phase": "completed"}),
    ])
    return rows


def _bundle(root: Path, index: int, world: WorldPlan, rows: list[_Row], fixture_hash: str) -> EvidenceBundle:
    start = _ORIGIN + timedelta(minutes=index)
    run_id = uuid5(NAMESPACE_URL, f"{SYNTHETIC_COMPARISON_FIXTURE}/{fixture_hash}/{index}").hex

    def clock(ms: int) -> dict[str, str]:
        return {"basis": "utc", "clock_domain": "controller", "timestamp": (start + timedelta(milliseconds=ms)).isoformat()}

    # The v1 format requires a lab identity. Reserve a reproducible example namespace for these records.
    synthetic_lab = {
        "vm_uuid": str(uuid5(NAMESPACE_URL, SYNTHETIC_COMPARISON_FIXTURE)),
        "snapshot_name": "synthetic-no-vm",
        "baseline_sha256": sha256(b"synthetic-no-snapshot").hexdigest(),
    }
    types = sorted({kind for _, kind, _ in rows} | {"file-delete"})
    writer = EvidenceWriter(root, {
        "experiment_id": run_id, "started_at": start.isoformat(), "replay_of": None,
        "fixture": {"id": SYNTHETIC_COMPARISON_FIXTURE, "sha256": fixture_hash},
        "lab": {**synthetic_lab, "binding_sha256": sha256(canonical_json(synthetic_lab)).hexdigest()},
        "world": world.settings(), "world_sha256": world.sha256, "collectors": [_COLLECTOR],
        "required_coverage": [{"collector_id": _COLLECTOR["id"], "event_type": kind}
                              for kind in types if kind != "file-delete"],
    })
    raw = BytesIO()
    events = []
    for sequence, (event_id, kind, payload) in enumerate(rows, 1):
        offset = raw.tell()
        observation = {"event_id": event_id, "event_type": kind, "observed_at": clock(sequence * 50), "payload": payload}
        length = raw.write(canonical_json({"synthetic": True, **observation}) + b"\n")
        events.append({
            **observation, "schema_version": 1, "experiment_id": run_id, "collector": _COLLECTOR,
            "source_sequence": sequence, "raw_ref": {"artifact_id": _ARTIFACT, "offset": offset, "length": length},
        })
    raw.seek(0)
    writer.add_artifact(_ARTIFACT, _COLLECTOR["id"], raw)
    for event in events:
        writer.add_event(event)
    coverage = []
    for kind in types:
        missing = kind == "file-delete" and index == 5
        coverage.append({
            "collector_id": _COLLECTOR["id"], "event_type": kind, "status": "unavailable" if missing else "complete",
            "window_start": None if missing else clock(0), "window_end": None if missing else clock(1000),
            "artifact_id": None if missing else _ARTIFACT,
        })
    limitations = [SYNTHETIC_COMPARISON_NOTICE]
    if index == 5:
        limitations.append("File deletion telemetry is unavailable for this example.")
    writer.seal(ended_at=clock(1000)["timestamp"], outcome="completed", cleanup="verified",
                exit_code=0, coverage=coverage, limitations=limitations)
    return EvidenceBundle.open(root, run_id)


def create_comparison_demo(destination: Path) -> dict[str, object]:
    """Create a new example only. An incomplete directory is never reused."""
    try:
        destination.mkdir(mode=0o700)
    except FileExistsError as exc:
        raise ConfigurationError("The demo requires a new destination. Existing contents were left untouched.") from exc
    except OSError as exc:
        raise ConfigurationError("Could not create the demo directory under its existing parent") from exc
    try:
        root = destination / "evidence"
        root.mkdir(mode=0o700)
        scenarios = [_scenario(index, index > 3) for index in range(1, 6)]
        fixture_hash = sha256(canonical_json(scenarios)).hexdigest()
        bundles = [_bundle(root, index, _world(index > 3), rows, fixture_hash)
                   for index, rows in enumerate(scenarios, 1)]
        report = compare_bundles(bundles[:3], bundles[3:]).to_dict()
        path = destination / "comparison.json"
        _write_new(path, canonical_json(report) + b"\n")
        _sync_directory(destination)
        verified = verify_comparison_report(path, root)
    except (OSError, EvidenceError, ComparisonError, ReportVerificationError) as exc:
        raise ConfigurationError("Demo creation or verification failed. Preserve the partial directory for inspection.") from exc
    return {
        "scope": SYNTHETIC_COMPARISON_FIXTURE, "notice": SYNTHETIC_COMPARISON_NOTICE,
        "evidence": root.name, "report": path.name, **verified.to_dict(),
        "inspect": {"experiment_id": verified.candidate[0].experiment_id,
                    "manifest_sha256": verified.candidate[0].manifest_sha256, "event_id": "response"},
    }
