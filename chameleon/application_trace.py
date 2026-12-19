# SPDX-License-Identifier: GPL-3.0-or-later
"""Project a pinned diskless guest journal into independently checkable comparison evidence."""

from contextlib import ExitStack
from datetime import UTC, datetime
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

from . import boot_artifacts as boot
from .application_console import ApplicationTrace, SERIAL_LIMIT, parse_trace
from .application_guest import PLAN_SETTINGS, _PIN
from .application_recovery import STAGES, lock_root
from .application_run import _validate_receipt, read_verified_run
from .config import ConfigurationError, decode_json_object
from .events import Event
from .evidence import EvidenceBundle, EvidenceError, EvidenceWriter
from .evidence_manifest import canonical_json
from .operator_files import private_path
from .qemu_native_firmware import NATIVE_QEMU_FIRMWARE_FILES
from .qemu_stream_launch import _native_qemu_machine
from .worlds import validate_world

_COLLECTOR = {"id": "application-trace", "version": "2"}
_ARTIFACTS = {
    "application-console": "console.raw",
    **{"application-" + name: name + ".json" for name in ("plan", "start", "receipt", *STAGES)},
}
_REQUIRED = ("process-exit", "process-start", "resource-sample")
_SCOPES = ("file-create", "file-delete", "file-modify", *_REQUIRED)
_DIGESTS = {"application_sha256", "init_sha256", "kernel_sha256", "initramfs_sha256", "profile_sha256", "qemu_sha256"}


def _validate_plan(raw: bytes) -> dict:
    plan = decode_json_object(raw)
    firmware = plan["firmware_sha256"]
    if (
        plan.keys() != PLAN_SETTINGS.keys() | _DIGESTS | {"machine", "qemu_version", "firmware_sha256"}
        or canonical_json(plan) != raw
        or canonical_json({k: plan[k] for k in PLAN_SETTINGS}) != canonical_json(PLAN_SETTINGS)
        or type(plan["qemu_version"]) is not list
        or plan["machine"] != _native_qemu_machine(tuple(plan["qemu_version"]))
        or type(firmware) is not dict or firmware.keys() != set(NATIVE_QEMU_FIRMWARE_FILES)
        or any(not _PIN.fullmatch(value) for value in firmware.values())
        or any(not _PIN.fullmatch(plan[k]) for k in _DIGESTS)
        or plan["application_sha256"] == plan["init_sha256"]
    ):
        raise ValueError
    return plan


def _utc(ns: int) -> str:
    seconds, nanos = divmod(ns, 10**9)
    return datetime.fromtimestamp(seconds, UTC).replace(microsecond=nanos // 1000).isoformat()


def _clock(ns: int) -> dict:
    return {"basis": "monotonic", "clock_domain": "guest", "timestamp": ns}


def _events(run_id: str, raw: bytes, trace: ApplicationTrace) -> list[dict]:
    pid = trace.pid
    status = "exit_code" if trace.result["kind"] == "exit" else "signal"
    rows = [
        ("process-start", trace.start_ns, {"pid": pid, "parent_pid": 1, "executable": "/application"}),
        *(("file-" + action, ns, {"path": path}) for action, ns, path in trace.files),
        ("resource-sample", trace.finish_ns,
         {"pid": pid, "scope": "process", "cpu_time_ns": trace.cpu_ns, "memory_bytes": trace.peak_bytes}),
        ("process-exit", trace.finish_ns, {"pid": pid, status: trace.result["code"]}),
    ]
    lines = raw.splitlines(keepends=True)
    offset = len(lines[0])
    events = []
    for index, ((kind, ns, payload), line) in enumerate(zip(rows, lines[1:-1], strict=True), 1):
        events.append({
            "schema_version": 1, "experiment_id": run_id, "collector": _COLLECTOR,
            "source_sequence": index, "event_id": f"application-{index}", "event_type": kind,
            "observed_at": _clock(ns), "payload": payload,
            "raw_ref": {"artifact_id": "application-console", "offset": offset, "length": len(line)},
        })
        offset += len(line)
    return events


def _project(run_id: str, records: dict[str, bytes]) -> tuple[dict, list[dict], dict]:
    if set(records) != set(_ARTIFACTS.values()):
        raise ValueError
    plan = _validate_plan(records["plan.json"])
    receipt = decode_json_object(records["receipt.json"])
    _validate_receipt(run_id, receipt, records.__getitem__)
    stages = receipt["stages"]
    raw = records["console.raw"]
    trace = parse_trace(raw)
    times = [receipt["started_ns"], *(stages[name]["time_ns"] for name in STAGES), receipt["finished_ns"]]
    if (
        canonical_json(receipt) != records["receipt.json"]
        or receipt["schema_version"] != 2 or receipt["cleanup"] != "retired"
        or times != sorted(times)
        # Linux wait4 supplies timeval microseconds and maximum RSS in KiB.
        or trace.cpu_ns % 1000 or trace.peak_bytes % 1024
        or trace.result["kind"] not in ("exit", "signal") or receipt["result"] is None
    ):
        raise ValueError

    world = validate_world({
        "version": 1, "name": "blackout",
        "network": {"external_access": False, "dns": {"mode": "disabled"}, "http": {"enabled": False}},
        "experiment": {"timeout_seconds": 3, "restore_snapshot": True},
    })
    binding = sha256(canonical_json({
        "plan_sha256": receipt["plan_sha256"], "boot_id": stages["owner"]["facts"]["boot_id"],
    })).hexdigest()
    metadata = {
        "experiment_id": run_id, "started_at": _utc(receipt["started_ns"]), "replay_of": None,
        "fixture": {"id": "application-guest", "sha256": plan["application_sha256"]},
        "lab": {
            "binding_sha256": binding, "vm_uuid": str(uuid5(NAMESPACE_URL, "chameleon:diskless:" + binding)),
            "snapshot_name": "diskless-initramfs", "baseline_sha256": plan["initramfs_sha256"],
        },
        "world": world.settings(), "world_sha256": world.sha256, "collectors": [_COLLECTOR],
        "required_coverage": [{"collector_id": _COLLECTOR["id"], "event_type": kind} for kind in _REQUIRED],
    }
    limitations = [
        "The lab UUID identifies a diskless template on one host boot. Each run starts from its pinned initramfs.",
        "Guest times bound launch and collection. CPU time and peak resident bytes describe the single supervised child.",
        "Top-level /tmp notifications may coalesce and lack writer PIDs. Moves count as departures or arrivals.",
    ]
    if trace.coverage == "partial":
        limitations.append("File collection stopped early. Missing file events cannot establish absence.")
    final = {
        "ended_at": _utc(receipt["finished_ns"]), "cleanup": "verified", "limitations": limitations,
        "outcome": "completed" if receipt["ok"] else "failed",
        "exit_code": trace.result["code"] if trace.result["kind"] == "exit" else None,
        "coverage": [{
            "collector_id": _COLLECTOR["id"], "event_type": kind, "artifact_id": "application-console",
            "status": "complete" if kind in _REQUIRED else trace.coverage,
            "window_start": _clock(trace.start_ns), "window_end": _clock(trace.finish_ns + 1),
        } for kind in _SCOPES],
    }
    return metadata, _events(run_id, raw, trace), final


def verify_application_trace(bundle: EvidenceBundle, events: tuple[Event, ...]) -> None:
    """Re-derive every claim from the retained records. Manifest hashes alone do not bind semantics."""
    manifest = bundle.manifest
    try:
        if {a.artifact_id for a in manifest.artifacts} != _ARTIFACTS.keys():
            raise ValueError
        records = {}
        for artifact in manifest.artifacts:
            name = _ARTIFACTS[artifact.artifact_id]
            maximum = SERIAL_LIMIT if name == "console.raw" else 32768
            if artifact.size_bytes > maximum:
                raise ValueError
            with bundle.open_artifact(artifact.artifact_id) as stream:
                data = stream.read(maximum + 1)
            if sha256(data).hexdigest() != artifact.sha256:
                raise ValueError
            records[name] = data
        metadata, rows, final = _project(manifest.run.experiment_id, records)
        actual = manifest.to_dict()
        if (
            canonical_json(metadata) != canonical_json(actual["run"])
            or canonical_json(final) != canonical_json({key: actual[key] for key in final})
            or canonical_json(rows) != canonical_json([event.to_dict() for event in events])
        ):
            raise ValueError
    except (ValueError, TypeError, KeyError, OSError, OverflowError, RecursionError) as exc:
        raise EvidenceError("Application evidence disagrees with the retained guest journal") from exc


def export_trace(directory: Path, root: Path, receipt_sha256: str) -> dict:
    """Create one new comparison bundle from an operator-pinned, fully retired run."""
    receipt, records = read_verified_run(directory, receipt_sha256)
    root = private_path(root, "application evidence")
    runs = directory.absolute().parent
    if root.is_relative_to(runs) or runs.is_relative_to(root):
        raise ConfigurationError("Keep application runs separate from comparison evidence")
    try:
        metadata, rows, final = _project(directory.name, records)
        with ExitStack() as stack:
            chain, _, _ = lock_root(stack, root)
            writer = EvidenceWriter(root, metadata)
            for artifact, name in _ARTIFACTS.items():
                writer.add_artifact(artifact, _COLLECTOR["id"], BytesIO(records[name]))
            for event in rows:
                writer.add_event(event)
            manifest = writer.seal(**final)
            boot._check_chain(chain, exact_private=False)
    except (ValueError, TypeError, KeyError, OSError, OverflowError, RecursionError) as exc:
        raise ConfigurationError("Cannot seal this application trace. Check the retired v2 run and private destination") from exc
    return {
        "ok": True, "experiment_id": directory.name, "receipt_sha256": receipt_sha256,
        "manifest_sha256": manifest.sha256, "events": len(rows), "run_ok": receipt["ok"],
        "file_coverage": final["coverage"][0]["status"],
    }
