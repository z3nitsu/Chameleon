# SPDX-License-Identifier: GPL-3.0-or-later
"""Project a pinned diskless guest journal into independently checkable comparison evidence."""

from contextlib import ExitStack
from datetime import UTC, datetime
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
from uuid import NAMESPACE_URL, uuid5

from . import boot_artifacts as boot
from .application_console import (
    ApplicationTrace, SERIAL_LIMIT, parse_input_trace, parse_packet_trace, parse_shared_trace, parse_trace, parse_world_trace,
)
from .application_packets import PACKET_COLLECTOR, SERVICE_COLLECTORS
from .application_guest import _PIN, input_plan_pin, plan_settings, runtime_schema, scheduler_from_plan, with_world
from .application_inputs import FORK_COLLECTOR, INPUT_COLLECTORS
from .application_recovery import STAGES, lock_root
from .application_run import _validate_receipt, read_verified_run
from .application_services import ServicePolicy
from .application_worlds import SERVICE_COLLECTOR, application_world
from .config import ConfigurationError, decode_json_object
from .events import Event
from .evidence import EvidenceBundle, EvidenceError, EvidenceWriter
from .evidence_manifest import ArtifactRecord, canonical_json
from .operator_files import private_path
from .qemu_native_firmware import NATIVE_QEMU_FIRMWARE_FILES
from .qemu_stream_launch import _native_qemu_machine
from .simulation import FIXTURE_ZONE, HTTP_TARGET


_SOURCE = "application-trace"
_NETWORK = ("dns-query", "dns-response", "http-request", "http-response")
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
    inputs_sha256 = input_plan_pin(plan)
    if inputs_sha256 is not None:
        settings = plan_settings("blackout", inputs_sha256=inputs_sha256, inputs_version=plan.get("inputs_version", 1),
                                 timeout_seconds=plan.get("timeout_seconds", 3))
    elif plan["collector"] in SERVICE_COLLECTORS:
        scheduler = scheduler_from_plan(plan)
        settings = plan_settings(None, ServicePolicy(**plan["service"]), scheduler)
    else:
        settings = plan_settings(plan["world"] if plan["collector"] == SERVICE_COLLECTOR else None)
    if "runtime" in plan:
        settings.update(schema_version=runtime_schema(plan), runtime=plan["runtime"])
    if (
        plan.keys() != settings.keys() | _DIGESTS | {"machine", "qemu_version", "firmware_sha256"}
        or canonical_json(plan) != raw
        or canonical_json({k: plan[k] for k in settings}) != canonical_json(settings)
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


def _events(run_id: str, raw: bytes, trace: ApplicationTrace, collector: dict) -> list[dict]:
    lines = raw.splitlines(keepends=True)
    offsets = []
    offset = 0
    for line in lines:
        offsets.append(offset)
        offset += len(line)
    events = []

    def add(kind: str, ns: int, payload: dict, line: int) -> str:
        index = len(events) + 1
        event_id = f"application-{index}"
        events.append({
            "schema_version": 1, "experiment_id": run_id, "collector": collector,
            "source_sequence": index, "event_id": event_id, "event_type": kind,
            "observed_at": _clock(ns), "payload": payload,
            "raw_ref": {"artifact_id": "application-console", "offset": offsets[line], "length": len(lines[line])},
        })
        return event_id

    pid = trace.pid
    add("process-start", trace.start_ns, {"pid": pid, "parent_pid": 1, "executable": "/application"}, 1)
    # The supervisor buffers files and exchanges separately. Preserve original
    # byte ranges when merging the two series on the same guest clock.
    observations = [(ns, i, None) for i, (_, ns, _) in enumerate(trace.files, 2)]
    observations.extend((item.time_ns, i, item) for i, item in enumerate(trace.exchanges, len(trace.files) + 3))
    for ns, line, item in sorted(observations):
        if item is None:
            action, _, path = trace.files[line - 2]
            add("file-" + action, ns, {"path": path}, line)
        elif item.target is None:
            question = {"name": item.host, "query_type": 1}
            add("dns-query", ns, question, line)
            add("dns-response", ns, {**question, "response_code": item.status,
                                     "answers": [] if item.status else ["127.0.0.1"]}, line)
        else:
            request = add("http-request", ns, {"method": "GET", "host": item.host, "target": item.target}, line)
            add("http-response", ns, {"request_event_id": request, "status_code": item.status}, line)
    if trace.forks is None:
        add("resource-sample", trace.finish_ns, {"pid": pid, "scope": "process",
            "cpu_time_ns": trace.cpu_ns, "memory_bytes": trace.peak_bytes}, -3)
    else:
        for fork in trace.forks:
            add("process-start", fork.start_ns, {"pid": fork.pid, "parent_pid": pid, "executable": "/application"}, -7)
            field = "exit_code" if fork.kind == "exit" else "signal"
            add("process-exit", fork.finish_ns, {"pid": fork.pid, field: fork.code}, -6)
        events.sort(key=lambda row: row["observed_at"]["timestamp"])
        for index, row in enumerate(events, 1):
            row.update(source_sequence=index, event_id=f"application-{index}")
    status = "exit_code" if trace.result["kind"] == "exit" else "signal"
    add("process-exit", trace.finish_ns, {"pid": pid, status: trace.result["code"]}, -2)
    return events


def _coverage(trace: ApplicationTrace, attempts: list[dict]) -> list[dict]:
    scopes = sorted((*_SCOPES, *_NETWORK)) if trace.network else _SCOPES
    records = []
    for kind in scopes:
        record = {"collector_id": _SOURCE, "event_type": kind}
        if kind in _NETWORK and trace.network == "shared":
            if attempts:
                records.append({
                    **record, "status": "partial", "artifact_id": "application-retired",
                    "window_start": _host_clock(attempts[0]["started_ns"]),
                    "window_end": _host_clock(attempts[-1]["finished_ns"] + 1),
                })
            else:
                records.append({**record, "status": "unavailable", "artifact_id": None,
                                "window_start": None, "window_end": None})
            continue
        if ((kind in _NETWORK and trace.network == "disabled")
                or (kind == "resource-sample" and trace.forks is not None)):
            records.append({**record, "status": "unsupported", "artifact_id": None,
                            "window_start": None, "window_end": None})
            continue
        status = "complete"
        if kind.startswith("file-"):
            status = trace.coverage
        elif kind in _NETWORK and trace.network == "partial":
            status = "partial"
        records.append({**record, "status": status, "artifact_id": "application-console",
                        "window_start": _clock(trace.start_ns), "window_end": _clock(trace.finish_ns + 1)})
    return records


def _host_clock(ns: int) -> dict:
    return {"basis": "monotonic", "clock_domain": "simulator", "timestamp": ns}


def _service_events(events: list[dict], attempts: list[dict], raw: bytes) -> None:
    """Keep server observations on their own clock. Loss never synthesizes a reply."""
    for item in attempts:
        encoded = canonical_json(item)
        offset = raw.index(encoded)

        def add(kind: str, payload: dict, timestamp: int) -> str:
            sequence = len(events) + 1
            event_id = f"application-{sequence}"
            events.append({
                "schema_version": 1, "experiment_id": events[0]["experiment_id"], "collector": events[0]["collector"],
                "source_sequence": sequence, "event_id": event_id, "event_type": kind,
                "observed_at": _host_clock(timestamp), "payload": payload,
                "raw_ref": {"artifact_id": "application-retired", "offset": offset, "length": len(encoded)},
            })
            return event_id

        if item["protocol"] == "dns":
            question = {"name": item.get("host", FIXTURE_ZONE), "query_type": 1}
            add("dns-query", question, item["started_ns"])
            if item["outcome"] == "written":
                add("dns-response", {**question, "response_code": item["code"],
                                     "answers": [] if item["code"] else ["127.0.0.1"]}, item["finished_ns"])
        else:
            host = item.get("host", FIXTURE_ZONE) + (":443" if item["protocol"] == "https" else "")
            request = add("http-request", {"method": "GET", "host": host, "target": item.get("target", HTTP_TARGET)},
                          item["started_ns"])
            if item["outcome"] == "written":
                add("http-response", {"request_event_id": request, "status_code": item["code"]}, item["finished_ns"])


def shared_template(plan: dict) -> str:
    """Identity shared by a machine's validated plans when only its network policy changes."""
    service = ServicePolicy(**plan["service"])
    baseline = ServicePolicy(service.environment, service.machine, service.certificate_sha256, 0, 0, 1, False)
    return sha256(canonical_json(with_world(plan, None, baseline, scheduler_from_plan(plan)))).hexdigest()


def _project(run_id: str, records: dict[str, bytes]) -> tuple[dict, list[dict], dict]:
    if set(records) != set(_ARTIFACTS.values()):
        raise ValueError
    plan = _validate_plan(records["plan.json"])
    receipt = decode_json_object(records["receipt.json"])
    _validate_receipt(run_id, receipt, records.__getitem__)
    stages = receipt["stages"]
    raw = records["console.raw"]
    explicit = plan["collector"] == SERVICE_COLLECTOR
    service = ServicePolicy(**plan["service"]) if plan["collector"] in SERVICE_COLLECTORS else None
    packets = plan["collector"] == PACKET_COLLECTOR
    collector = {"id": _SOURCE, "version": plan["collector"][-1]}
    if plan["collector"] in INPUT_COLLECTORS:
        trace = parse_input_trace(raw, run_id, plan["inputs_sha256"], version=plan.get("inputs_version", 1),
                                  timeout_seconds=plan.get("timeout_seconds", 3))
    elif packets:
        trace = parse_packet_trace(raw, service)
    elif service:
        trace = parse_shared_trace(raw)
    else:
        trace = parse_world_trace(raw, plan["world"]) if explicit else parse_trace(raw)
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

    world = service.world() if service else application_world(plan["world"], timeout_seconds=plan.get("timeout_seconds", 3))
    # The reviewed plan pin is unique to the selected world. Derive a
    # comparison identity from exactly the same validated, non-world inputs.
    template = receipt["plan_sha256"]
    if explicit:
        template = sha256(canonical_json(with_world(plan, "blackout"))).hexdigest()
    attempts = []
    if service:
        template = shared_template(plan)
        attempts = stages["retired"]["facts"]["services"]["attempts"]
    binding = sha256(canonical_json({
        "plan_sha256": template, "boot_id": stages["owner"]["facts"]["boot_id"],
    })).hexdigest()
    metadata = {
        "experiment_id": run_id, "started_at": _utc(receipt["started_ns"]), "replay_of": None,
        "fixture": {"id": "application-guest", "sha256": plan["application_sha256"]},
        "lab": {
            "binding_sha256": binding, "vm_uuid": str(uuid5(NAMESPACE_URL, "chameleon:diskless:" + binding)),
            "snapshot_name": "diskless-initramfs", "baseline_sha256": plan["initramfs_sha256"],
        },
        "world": world.settings(), "world_sha256": world.sha256, "collectors": [collector],
        "required_coverage": [{"collector_id": _SOURCE, "event_type": kind} for kind in _REQUIRED
                              if trace.forks is None or kind != "resource-sample"],
    }
    limitations = [
        "The lab UUID identifies a diskless template on one host boot. Each run starts from its pinned initramfs.",
        ("Guest times bound launch and collection. CPU time and peak resident bytes describe the single supervised child."
         if trace.forks is None else
         "Guest lifecycle times record supervisor observations. Root wait statistics may include a reaped descendant."),
        "Top-level /tmp notifications may coalesce and lack writer PIDs. Moves count as departures or arrivals.",
    ]
    if plan["collector"] == FORK_COLLECTOR:
        limitations.append("The child inherits the application image at fork. File notifications do not identify its writer.")
    if "scratch_file_bytes" in plan:
        limitations.append(
            "Scratch file notifications establish neither the number of bytes written nor the file contents."
        )
    if trace.queue is not None:
        sent, drops, queued = trace.queue
        limitations.append(
            f"Guest {service.environment}/{service.machine} loopback netem {service.delay_ms} ms per direction, "
            f"{service.loss_percent}% loss, seed {service.seed}. Queue sample reports {sent} sent, {drops} dropped, "
            f"{queued} queued. Counters cover all loopback traffic. Simulator writes do not prove delivery."
        )
    elif service:
        dropped = sum(item["outcome"] == "dropped" for item in attempts)
        limitations.append(
            f"Simulator {service.environment}/{service.machine} applied {service.delay_ms} ms delay and "
            f"{service.loss_percent}% loss ({dropped} of {len(attempts)} replies dropped). "
            "Service writes use the simulator clock. Port 443 denotes TLS. Delivery remains unverified."
        )
    if trace.coverage == "partial":
        limitations.append("File collection stopped early. Missing file events cannot establish absence.")
    if explicit or plan["collector"] in INPUT_COLLECTORS:
        limitations.append({
            "disabled": "Blackout leaves guest loopback down. DNS and HTTP collection is unsupported.",
            "enabled": "Guest service records cover supported replies sent on loopback. Delivery is unverified.",
            "partial": "Guest service records are partial due to unsupported, unfinished or excess requests.",
        }[trace.network])
    final = {
        "ended_at": _utc(receipt["finished_ns"]), "cleanup": "verified", "limitations": limitations,
        "outcome": "completed" if receipt["ok"] else "failed",
        "exit_code": trace.result["code"] if trace.result["kind"] == "exit" else None,
        "coverage": _coverage(trace, attempts),
    }
    events = _events(run_id, raw, trace, collector)
    _service_events(events, attempts, records["retired.json"])
    return metadata, events, final


def _artifact_bytes(bundle: EvidenceBundle, artifact: ArtifactRecord) -> bytes:
    maximum = SERIAL_LIMIT if artifact.artifact_id == "application-console" else 32768
    if artifact.size_bytes > maximum:
        raise EvidenceError("Application journal exceeds its size limit")
    with bundle.open_artifact(artifact.artifact_id) as stream:
        data = stream.read(maximum + 1)
    if sha256(data).hexdigest() != artifact.sha256:
        raise EvidenceError("Application journal digest changed")
    return data


def network_measurement(bundle: EvidenceBundle) -> tuple[ServicePolicy, dict]:
    """Read the immutable plan and receipt after semantic trace verification."""
    records = {a.artifact_id: decode_json_object(_artifact_bytes(bundle, a))
               for a in bundle.manifest.artifacts if a.artifact_id in ("application-plan", "application-receipt")}
    policy = ServicePolicy(**records["application-plan"]["service"])
    receipt = records["application-receipt"]
    admission = receipt["stages"]["admitted"]["facts"]
    journal = receipt["stages"]["retired"]["facts"]["services"]
    attempts = journal["attempts"]
    return policy, {
        "experiment_id": receipt["run_id"], "session": admission["session"], "group_sha256": admission["group_sha256"],
        "delay_ms": policy.delay_ms, "loss_percent": policy.loss_percent, "seed": policy.seed,
        "requests": len(attempts), "written": sum(a["outcome"] == "written" for a in attempts),
        "dropped": sum(a["outcome"] == "dropped" for a in attempts),
        "tls_starts": len(journal.get("tls_starts", [])) if "service_session" in receipt else None,
        "packet_queue": receipt["result"].get("packet_queue"),
    }


def verify_application_trace(bundle: EvidenceBundle, events: tuple[Event, ...]) -> None:
    """Re-derive every claim from the retained records. Manifest hashes alone do not bind semantics."""
    manifest = bundle.manifest
    try:
        if {a.artifact_id for a in manifest.artifacts} != _ARTIFACTS.keys():
            raise ValueError
        records = {_ARTIFACTS[a.artifact_id]: _artifact_bytes(bundle, a) for a in manifest.artifacts}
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
    root = private_path(root, "application evidence")
    runs = directory.absolute().parent
    if root.is_relative_to(runs) or runs.is_relative_to(root):
        raise ConfigurationError("Keep application runs separate from comparison evidence")
    if sys.platform != "linux":
        raise ConfigurationError("Guest verification requires Linux")
    with ExitStack() as stack:
        try:
            chain, _, _ = lock_root(stack, root)
        except (ValueError, OSError) as exc:
            raise ConfigurationError("Cannot lock the private application evidence directory") from exc
        return _export_locked(directory, root, receipt_sha256, chain)


def _export_locked(directory: Path, root: Path, receipt_sha256: str, chain: list[boot._Directory]) -> dict:
    """Seal a trace under the caller's exclusive evidence-root lease."""
    receipt, records = read_verified_run(directory, receipt_sha256)
    try:
        metadata, rows, final = _project(directory.name, records)
        boot._check_chain(chain, exact_private=False)
        writer = EvidenceWriter(root, metadata)
        for artifact, name in _ARTIFACTS.items():
            writer.add_artifact(artifact, _SOURCE, BytesIO(records[name]))
        for event in rows:
            writer.add_event(event)
        manifest = writer.seal(**final)
        boot._check_chain(chain, exact_private=False)
    except (ValueError, TypeError, KeyError, OSError, OverflowError, RecursionError) as exc:
        raise ConfigurationError("Cannot seal this application trace. Check the retired v2 run and private destination") from exc
    return {
        "ok": True, "experiment_id": directory.name, "receipt_sha256": receipt_sha256,
        "manifest_sha256": manifest.sha256, "events": len(rows), "run_ok": receipt["ok"],
        "file_coverage": next(row["status"] for row in final["coverage"] if row["event_type"] == "file-create"),
        "world": metadata["world"]["name"],
        **({"packet_queue": receipt["result"]["packet_queue"]} if "packet_queue" in receipt["result"] else {}),
        "service_exchanges": sum(row["event_type"] in ("dns-response", "http-response") for row in rows),
    }
