# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure a managed Linux CLI invocation and check its saved report offline."""

import os
import re
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any

from .blackout_profile import BLACKOUT_FIXTURE_DIGESTS
from .config import ConfigurationError, decode_json_object
from .controller import CleanupStatus, EvidenceStatus, Outcome, _require_lab_id
from .evidence import EvidenceBundle, _read_regular
from .evidence_manifest import EvidenceManifest, canonical_json, experiment_id
from .fixture_receipts import FixtureId
from .host_clock import HostClock as ControllerClock, PidNamespace
from .link_topology import NetworkNamespaceIdentity
from .managed_evidence import observe_publications
from .network_smoke_enrollment import NETWORK_SMOKE_FIXTURE_DIGESTS, PAIRED_NETWORK_SMOKE_FIXTURE_DIGESTS
from .paired_host_admission import PairedHostAdmission
from .paired_network_smoke_evidence import (
    PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_INDEX, read_paired_host_admission, read_paired_network_smoke_provenance,
)
from .resource_qualification import qemu_sample_windows, verify_qemu_resource_events


_MAX_REPORT_BYTES = 32 * 1024
_MAX_COUNTER = (1 << 63) - 1
_SHA256 = re.compile(r"[0-9a-f]{64}")
_SCOPE = "linux-controller-process"
type CommandResult = tuple[int, dict[str, object]]


@dataclass(frozen=True, slots=True)
class Sample:
    before_ns: int
    cpu_ns: int
    max_rss_kib: int
    after_ns: int
    clock: ControllerClock | None = None
    pid_namespace: PidNamespace | None = None

    def __post_init__(self) -> None:
        if (
            any(type(v) is not int or not 0 <= v <= _MAX_COUNTER for v in (
                self.before_ns, self.after_ns, self.cpu_ns, self.max_rss_kib,
            ))
            or (self.clock is not None and type(self.clock) is not ControllerClock)
            or self.before_ns > self.after_ns or not 0 < self.max_rss_kib <= _MAX_COUNTER // 1024
        ):
            raise ValueError("Invalid controller counter sample")

        if self.pid_namespace is not None and (
            type(self.pid_namespace) is not PidNamespace or self.clock is None
            or (self.pid_namespace.device, self.pid_namespace.inode)
            == (self.clock.time_namespace_device, self.clock.time_namespace_inode)
        ):
            raise ValueError("Expected distinct controller PID and time namespaces")

    @property
    def version(self) -> int:
        if self.pid_namespace is not None:
            return 3
        return 2 if self.clock is not None else 1

    def to_dict(self) -> dict[str, object]:
        result = asdict(self)
        if self.pid_namespace is None:
            del result["pid_namespace"]
        if self.clock is None:
            del result["clock"]  # Version 1 has no clock identity.
        return result

    @classmethod
    def decode(cls, value: object) -> "Sample":
        fields = {"before_ns", "cpu_ns", "max_rss_kib", "after_ns"}
        if type(value) is not dict:
            raise ValueError("Invalid controller sample")
        if value.keys() == fields:
            return cls(**value)
        if value.keys() not in (fields | {"clock"}, fields | {"clock", "pid_namespace"}):
            raise ValueError("Invalid controller sample fields")
        decoded = {**value, "clock": ControllerClock.decode(value["clock"])}
        if "pid_namespace" in value:
            decoded["pid_namespace"] = PidNamespace.decode(value["pid_namespace"])
        return cls(**decoded)


def _sample() -> Sample:
    if sys.platform != "linux":
        raise OSError("Controller measurement requires Linux")
    import resource

    before = time.monotonic_ns()
    clock = ControllerClock.current()
    pid_namespace = PidNamespace.current()
    cpu = time.clock_gettime_ns(time.CLOCK_PROCESS_CPUTIME_ID)
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return Sample(before, cpu, peak, time.monotonic_ns(), clock, pid_namespace)


def _counters(start: Sample, end: Sample) -> dict[str, object]:
    if start.clock != end.clock:
        raise ValueError("Controller measurements use different host clocks")
    if start.pid_namespace != end.pid_namespace:
        raise ValueError("Controller measurements use different PID namespaces")
    if end.before_ns < start.after_ns or end.cpu_ns < start.cpu_ns or end.max_rss_kib < start.max_rss_kib:
        raise ValueError("Controller measurements moved backwards")
    return {
        "schema_version": start.version, "scope": _SCOPE,
        "start": start.to_dict(), "end": end.to_dict(),
        "elapsed_ns": end.before_ns - start.after_ns,
        "cpu_delta_ns": end.cpu_ns - start.cpu_ns,
        "lifetime_peak_rss_bytes": end.max_rss_kib * 1024,
    }


def _require_result(manifest: EvidenceManifest, output: dict[str, Any]) -> None:
    """Match the acknowledged CLI result, including replay lineage, to the sealed run."""
    run = manifest.run.to_dict()
    record = output.get("record")
    if type(record) is not dict or manifest.cleanup is not CleanupStatus.VERIFIED:
        raise ValueError("Controller measurement requires a settled run")
    # The local lab name is only a display label. The manifest binds the deployment digest.
    _require_lab_id(record.get("lab_id"))
    fixture = manifest.run.fixture_id
    completed = manifest.outcome is Outcome.COMPLETED
    blackout = run["world"]["name"] == "blackout"
    if fixture in BLACKOUT_FIXTURE_DIGESTS:
        if not blackout or run["fixture"]["sha256"] != BLACKOUT_FIXTURE_DIGESTS[fixture]:
            raise ValueError("Unexpected Blackout fixture or world")
        ok = completed and manifest.exit_code == 0
    elif fixture == FixtureId.NETWORK:
        supported = NETWORK_SMOKE_FIXTURE_DIGESTS if blackout else PAIRED_NETWORK_SMOKE_FIXTURE_DIGESTS
        if run["fixture"]["sha256"] not in supported:
            raise ValueError("Unrecognized network fixture")
        ok = completed and manifest.evidence_status is EvidenceStatus.COMPLETE
        if blackout:
            ok = ok and manifest.exit_code == 1
    else:
        raise ValueError("Unrecognized managed controller profile")
    expected: dict[str, object] = {
        "ok": ok, "status": "completed" if ok else "failed",
        "record": {
            "run_id": manifest.run.experiment_id, "lab_id": record["lab_id"],
            "lab_binding_sha256": run["lab"]["binding_sha256"],
            "spec": {
                "fixture_id": fixture, "fixture_sha256": run["fixture"]["sha256"],
                "world_sha256": run["world_sha256"], "timeout_seconds": run["world"]["experiment"]["timeout_seconds"],
            },
            "start_utc": manifest.run.started_at, "end_utc": manifest.ended_at,
            "outcome": manifest.outcome, "exit_code": manifest.exit_code, "evidence": manifest.evidence_status,
            "cleanup": manifest.cleanup, "pending": False, "publication_pending": False,
        },
    }
    if run["replay_of"] is not None:
        expected["replay_of"] = run["replay_of"]
        if fixture in BLACKOUT_FIXTURE_DIGESTS:
            expected["replay_source_manifest_sha256"] = manifest.run.replay_source_manifest_sha256
    if canonical_json(output) != canonical_json(expected):
        raise ValueError("Controller result differs from the sealed experiment")


def _bind(manifest: EvidenceManifest, output: dict[str, object], counters: dict[str, Any]) -> dict[str, object]:
    _require_result(manifest, output)
    # Both pollers take monotonic readings in this process during dispatch.
    # Equal endpoints are possible when successive clock reads tie.
    for first, last in qemu_sample_windows(manifest).values():
        if not counters["start"]["after_ns"] <= first <= last <= counters["end"]["before_ns"]:
            raise ConfigurationError("A QEMU sample falls outside the measured controller interval")
    return {
        **counters, "status": "recorded", "experiment_id": manifest.run.experiment_id,
        "manifest_sha256": manifest.sha256,
    }


def measure_controller(command: Callable[[], CommandResult]) -> CommandResult:
    """Observe one invocation. Never retry or overwrite its result after dispatch."""
    with observe_publications() as published:
        try:
            pid = os.getpid()
            start = _sample()
        except (ImportError, AttributeError, OSError, ValueError, OverflowError) as exc:
            raise ConfigurationError("Linux controller counters unavailable before dispatch") from exc
        code, output = command()
        try:
            end = _sample()
            if os.getpid() != pid:
                raise ValueError("Controller process changed")
            counters = _counters(start, end)
        except (ImportError, AttributeError, OSError, ValueError, OverflowError):
            return code, {**output, "controller_usage": {"schema_version": start.version, "scope": _SCOPE, "status": "unavailable"}}

    usage = {**counters, "status": "unbound"}
    if len(published) == 1:
        try:
            usage = _bind(published[0], output, counters)
        except (TypeError, ValueError, RecursionError):
            # A sealed bundle may still lack the final journal acknowledgement.
            pass
    return code, {**output, "controller_usage": usage}


@dataclass(frozen=True, slots=True, kw_only=True)
class ControllerReportPin:
    """A saved managed command output and the independent digest of its bytes."""

    path: Path
    sha256: str

    def __post_init__(self) -> None:
        if not isinstance(self.path, Path) or type(self.sha256) is not str or not _SHA256.fullmatch(self.sha256):
            raise ConfigurationError("Supply a controller report file and lowercase SHA-256 digest")


def read_controller_usage(manifest: EvidenceManifest, report: ControllerReportPin) -> dict[str, object]:
    """Check the receipt against a manifest. The caller verifies the underlying bundle."""
    try:
        with _read_regular(report.path, _MAX_REPORT_BYTES) as stream:
            raw = stream.read(_MAX_REPORT_BYTES + 1)
        if len(raw) > _MAX_REPORT_BYTES or sha256(raw).hexdigest() != report.sha256:
            raise ConfigurationError("The controller report differs from the supplied digest")
        result = decode_json_object(raw)
        usage = result.pop("controller_usage", None)
        if type(usage) is not dict or usage.get("status") != "recorded":
            raise ConfigurationError("A recorded controller measurement is required")
        if usage.get("experiment_id") != manifest.run.experiment_id or usage.get("manifest_sha256") != manifest.sha256:
            raise ConfigurationError("The controller measurement belongs to another experiment or manifest")
        counters = _counters(Sample.decode(usage.get("start")), Sample.decode(usage.get("end")))
        expected = _bind(manifest, result, counters)
        if canonical_json(usage) != canonical_json(expected):
            raise ConfigurationError("The recorded controller summary differs from its counters")
        return expected
    except ConfigurationError:
        raise
    except (OSError, RecursionError, ValueError, TypeError) as exc:
        raise ConfigurationError("Invalid controller measurement") from exc


def _host_admission(bundle: EvidenceBundle) -> PairedHostAdmission | None:
    if not any(record.artifact_id in (PAIRED_STARTUP_ARTIFACT, PAIRED_STARTUP_INDEX) for record in bundle.manifest.artifacts):
        return None
    provenance = read_paired_network_smoke_provenance(bundle)
    return read_paired_host_admission(bundle, provenance)


def admitted_host_boot(bundle: EvidenceBundle) -> str | None:
    """Read the boot identity if the sealed paired startup carries a host admission."""
    admission = _host_admission(bundle)
    return admission.before_start.host_boot_id if admission is not None else None


def verify_controller_boot(
    bundle: EvidenceBundle, usage: dict[str, Any], *, dns_scope: tuple[NetworkNamespaceIdentity, int] | None = None,
) -> None:
    """Match controller namespaces to sealed startup and independently pinned DNS evidence."""
    if usage["schema_version"] == 1:
        return
    clock = ControllerClock.decode(usage["start"]["clock"])
    pid = PidNamespace.decode(usage["start"]["pid_namespace"]) if usage["schema_version"] == 3 else None
    admission = _host_admission(bundle)
    if admission is not None and admission.before_start.host_boot_id != clock.boot_id:
        raise ConfigurationError("The controller clock differs from the admitted host boot")
    if admission is not None and (launch := admission.before_start.qualification) is not None:
        if clock != launch.finished.clock:
            raise ConfigurationError("The controller clock differs from the qualified link clock")
        if not usage["start"]["after_ns"] <= launch.link_started_ns <= usage["end"]["before_ns"]:
            raise ConfigurationError("The qualified link inspection falls outside the measured controller interval")
    for scope in (dns_scope, admission.capture_scope if admission is not None else None):
        if scope is None:
            continue
        network, _ = scope
        clock.require_link_scope(network)
        if pid is not None and (pid.device, pid.inode) == (network.device, network.inode):
            raise ConfigurationError("Expected distinct PID and network namespaces on the enrolled boot")


def verify_controller_usage(
    root: Path, run_id: str, *, manifest_sha256: str, report: Path, report_sha256: str,
) -> dict[str, object]:
    """Recompute the receipt against one independently pinned command output and bundle."""
    pin = ControllerReportPin(path=report, sha256=report_sha256)
    if type(manifest_sha256) is not str or not _SHA256.fullmatch(manifest_sha256):
        raise ConfigurationError("Supply a lowercase SHA-256 pin for the sealed manifest")
    try:
        experiment_id(run_id)
        bundle = EvidenceBundle.open(root, run_id)
        if bundle.manifest.sha256 != manifest_sha256:
            raise ConfigurationError("The experiment differs from the supplied manifest digest")
        expected = read_controller_usage(bundle.manifest, pin)
        verify_qemu_resource_events(bundle, bundle.verify())
        verify_controller_boot(bundle, expected)
    except ConfigurationError:
        raise
    except (OSError, RecursionError, ValueError, TypeError) as exc:
        raise ConfigurationError("Invalid controller measurement or sealed evidence") from exc
    return {"ok": True, "report_sha256": report_sha256, "controller_usage": expected}
