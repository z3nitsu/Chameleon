# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain independent Linux process samples and reconcile them with the deployment's observations."""

from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from .cgroup_workload_evidence import verify_supervised_sample
from .config import decode_json_object
from .connected_qemu_runtime import _MAX_THREADS
from .controller import Budget, RecoveryRequired
from .evidence_manifest import canonical_json
from .windows_inspection_journal import InspectionJournal
from .windows_inspection_policy import LinuxInspectionPolicy
from .windows_inspection_review import _Guard, _digest, _locked_records, _require
from .windows_inspection_threads import ThreadGenerations
from .windows_provider import WindowsProviderPins
from .windows_snapshot import _path
from .windows_supervision import Observer, SupervisorEnrollment, _Process, supervise_inspection
from .windows_supervisor_arguments import SupervisorCommands
from .windows_supervisor_roles import open_supervisor_roles


_LIMIT = 64 * 1024
_STAGES = ("preflight", "before", "after", "retired")


def _record(site: str, approved: bool, sample: dict | None) -> dict:
    return {
        "kind": "windows-linux-supervision", "schema_version": 1,
        "site_sha256": site, "approved": approved, "sample": sample,
    }


def supervise_linux_inspection(
    *, requests: int, replies: int, enrollment: SupervisorEnrollment, policy: LinuxInspectionPolicy,
    provider_pins: WindowsProviderPins, deployment: Path, deployment_sha256: str,
    journal: Path, controller_journal: Path, observation_journal: Path, state: str, registry: Path,
    observe_site: Observer, budget: Budget,
) -> tuple[dict[str, str], dict[str, str]]:
    """Return sent decision and retained observation digests, including refusals. Never start a guest."""
    _require(callable(observe_site))
    target = _path(str(observation_journal))
    for other in (controller_journal, journal):
        path = _path(str(other))
        _require(not path.is_relative_to(target) and not target.is_relative_to(path))
    try:
        with ExitStack() as stack:
            roles = stack.enter_context(open_supervisor_roles(enrollment, policy, provider_pins, budget))
            commands = SupervisorCommands(deployment, deployment_sha256, roles.provider, roles.controller.image)
            log = InspectionJournal.open(stack, observation_journal, state, registry)

            def observe(stage: str, qemu: int | None, tpm: int | None, phase: Budget) -> tuple[bool, str]:
                # The site checks negotiation before the first provider sample and owns emergency cleanup.
                decision = observe_site(stage, qemu, tpm, phase)
                phase.check()
                _require(type(decision) is tuple and len(decision) == 2 and type(decision[0]) is bool)
                approved, site = decision
                _digest(site)
                sample = None
                if approved or stage in ("preflight", "retired"):
                    sample = roles.observe(stage, qemu, tpm, phase)
                record = _record(site, approved, sample)
                _require(len(canonical_json(record)) <= _LIMIT)
                name = stage + ".json"
                log.publish(name, record, phase)
                return approved, log.digests[name]

            sent = supervise_inspection(
                requests=requests, replies=replies, enrollment=enrollment, journal=journal, state=state,
                registry=registry, controller_journal=controller_journal, observe=observe, budget=budget,
                commands=commands, observation_journal=log,
            )
            log.check()
            return sent, {stage: log.digests[stage + ".json"] for stage in sent}
    except RecoveryRequired:
        raise
    except Exception as exc:
        raise RecoveryRequired("Independent Windows observations require reconciliation") from exc


def _tasks(rows: list, pid: int, ticks: int, seen: set[int]) -> None:
    _require(type(rows) is list and 1 <= len(rows) <= _MAX_THREADS)
    previous = 1
    for row in rows:
        _require(type(row) is list and len(row) == 2)
        tid, start = row
        _require(type(tid) is int and previous < tid < 2**31 and tid not in seen)
        _require(type(start) is int and ticks <= start < 2**64)
        previous = tid
        seen.add(tid)
    _require([pid, ticks] in rows)


def verify_process_samples(
    samples: dict[str, dict], enrollment: SupervisorEnrollment, policy: LinuxInspectionPolicy,
    qemu: _Guard | _Process, tpm: _Guard | _Process, *, retired: bool,
) -> tuple[ThreadGenerations, ThreadGenerations]:
    """Reconcile a paused observation or a complete journal, including its retirement sample."""
    stages = _STAGES if retired else _STAGES[:-1]
    _require(samples.keys() == set(stages))
    previous = initial_events = live_threads = None
    for stage in stages:
        sample = samples[stage]
        _require(type(sample) is dict)
        threads, workload = sample["threads"], sample["workload"]
        _require(type(threads) is dict and type(workload) is dict)
        raw = canonical_json(sample)
        _require(len(raw) <= _LIMIT and raw == canonical_json({
            "kind": "windows-supervised-processes", "schema_version": 1, "stage": stage,
            "run_id": enrollment.run_id, "inspection_policy_sha256": enrollment.inspection_policy_sha256,
            "threads": threads, "workload": workload,
        }))
        live = stage in ("before", "after")
        _require(set(threads) == ({"controller", "qemu", "swtpm"} if live else {"controller"}))
        seen: set[int] = set()
        pid = enrollment.controller_pid
        _tasks(threads["controller"], pid, enrollment.controller_start_ticks, seen)
        _require(len(seen) == 1)
        if live:
            _tasks(threads["qemu"], qemu.pid, qemu.ticks, seen)
            _tasks(threads["swtpm"], tpm.pid, tpm.ticks, seen)
            _require(live_threads is None or live_threads == threads)
            live_threads = threads
        roster = frozenset({pid, qemu.pid, tpm.pid} if live else {pid})
        control = verify_supervised_sample(workload, roster, previous=previous)
        _require(workload["scope_sha256"] == policy.capacity.cgroup_sha256)
        _require(control.limit_bytes == policy.capacity.memory_limit_bytes)
        _require(initial_events is None or control.events == initial_events)
        previous, initial_events = workload, control.events
    _require(live_threads is not None)
    return tuple(map(tuple, live_threads["qemu"])), tuple(map(tuple, live_threads["swtpm"]))


@dataclass(frozen=True, slots=True)
class LinuxObservations:
    """Read-only verification inputs. The four site digests must come from independent custody."""

    journal: str
    policy: LinuxInspectionPolicy
    site: dict[str, str]

    def verify(
        self, enrollment: SupervisorEnrollment, qemu: _Guard, tpm: _Guard, digests: dict[str, str],
        provider_sha256: str,
    ) -> None:
        _require(type(self.policy) is LinuxInspectionPolicy and type(self.site) is dict)
        _require(self.policy.provider_sha256 == provider_sha256)
        _require(self.policy.inspection_policy_sha256 == enrollment.inspection_policy_sha256)
        _require(self.policy.namespace.boot_id == enrollment.boot_id)
        site = self.site.copy()
        _require(site.keys() == set(_STAGES))
        for digest in site.values():
            _digest(digest)
        names = tuple(stage + ".json" for stage in _STAGES)
        samples = {}
        with _locked_records(self.journal, names, limit=_LIMIT) as records:
            for stage in _STAGES:
                raw = records[stage + ".json"]
                _require(sha256(raw).hexdigest() == digests[stage])
                sample = decode_json_object(raw)["sample"]
                _require(raw == canonical_json(_record(site[stage], True, sample)))
                samples[stage] = sample
            verify_process_samples(samples, enrollment, self.policy, qemu, tpm, retired=True)
