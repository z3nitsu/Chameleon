# SPDX-License-Identifier: GPL-3.0-or-later
"""Serve one controller from a separately managed Windows inspection supervisor."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path
import re
import select
from uuid import UUID

from .config import decode_json_object
from .connected_qemu_runtime import _require_caller_pid_namespace
from .controller import Budget, RecoveryRequired
from .evidence_manifest import canonical_json
from .host_link_identity import _boot_id, _open_directory, _read_entry, _require_procfs
from .qemu_executable import _recheck_qemu_executable
from .qemu_runtime import _MAX_STAT, _start_ticks
from .qemu_stream_attachment import _read_generation_argv, _require_process_anchor
from .windows_inspection_journal import InspectionJournal
from .windows_installer_files import _check_budget
from .windows_restored_files import _validate_claim
from .windows_snapshot import _path
from .windows_supervisor_arguments import ProviderLayout, SupervisorCommands, intent_digests, provider_layout
from .windows_supervisor_claim import ControllerClaim
from .windows_supervisor_files import StorageSample, observe_inherited_storage
from .windows_supervisor_peers import check_pipe_peers
from .windows_supervisor_pipe import _Pipes, _decision, _digest, _require
from .windows_supervisor_sockets import LiveSockets, SocketTable, live_sockets, preflight_sockets


Observer = Callable[[str, int | None, int | None, Budget], tuple[bool, str]]
_FOLLOWING = {"preflight": "before", "before": "after", "after": "retired"}


def _pid(value: object) -> None:
    _require(type(value) is int and 1 < value < 2**31)


@dataclass(frozen=True, slots=True)
class SupervisorEnrollment:
    """Pins obtained independently of the request pipe, before admission."""

    run_id: str
    claim_sha256: str
    claim_record_sha256: str
    inspection_policy_sha256: str
    controller_pid: int
    controller_start_ticks: int
    boot_id: str

    def __post_init__(self) -> None:
        _validate_claim(self.run_id, self.claim_sha256)
        _digest(self.claim_record_sha256)
        _digest(self.inspection_policy_sha256)
        _pid(self.controller_pid)
        _require(type(self.controller_start_ticks) is int and 0 < self.controller_start_ticks < 2**64)
        _require(type(self.boot_id) is str and len(self.boot_id) == 36)
        boot = UUID(self.boot_id)
        _require(boot.int != 0 and str(boot) == self.boot_id)

    def request(self, raw: bytes, expected: str, seen: set[str]) -> dict:
        data = decode_json_object(raw)
        stage, nonce = data["stage"], data["nonce"]
        _require(stage == expected or (stage == "retired" and expected != "preflight"))
        _require(type(nonce) is str and re.fullmatch("[0-9a-f]{32}", nonce) is not None and nonce not in seen)
        qemu = tpm = None
        if stage in ("before", "after"):
            qemu, tpm = data["qemu_pid"], data["swtpm_pid"]
            _pid(qemu)
            _pid(tpm)
            _require(len({self.controller_pid, qemu, tpm}) == 3)
        _require(raw == canonical_json({
            "schema_version": 1, "kind": "windows-supervisor-request", "stage": stage, "nonce": nonce,
            "run_id": self.run_id, "claim_sha256": self.claim_sha256, "claim_record_sha256": self.claim_record_sha256,
            "inspection_policy_sha256": self.inspection_policy_sha256, "controller_pid": self.controller_pid,
            "qemu_pid": qemu, "swtpm_pid": tpm,
        }))
        seen.add(nonce)
        return data


@dataclass(frozen=True, slots=True)
class _Process:
    pid: int
    pidfd: int
    directory: int
    ticks: int

    @classmethod
    def hold(cls, stack: ExitStack, proc: int, pid: int) -> "_Process":
        directory = _open_directory(stack, str(pid), parent=proc)
        ticks = _start_ticks(_read_entry(directory, "stat", _MAX_STAT), pid)
        pidfd = os.pidfd_open(pid)
        stack.callback(os.close, pidfd)
        return cls(pid, pidfd, directory, ticks)

    def check(self, proc: int, *, parent: int | None = None, exited: bool = False) -> None:
        poll = select.poll()
        poll.register(self.pidfd, select.POLLIN)
        if exited:
            events = poll.poll(0)
            _require(len(events) == 1 and events[0][1] in (select.POLLIN, select.POLLIN | select.POLLHUP))
            return
        _require(not poll.poll(0))
        _require_process_anchor(proc, self.pid, self.directory, self.directory)
        raw = _read_entry(self.directory, "stat", _MAX_STAT)
        _require(_start_ticks(raw, self.pid) == self.ticks)
        if parent is not None:
            # Field 4 follows the parenthesized command and the process state.
            _require(raw.rpartition(b") ")[2].split()[1] == str(parent).encode("ascii"))
        _require(not poll.poll(0))


def _check_commands(
    providers: tuple[_Process, ...], expected: dict[str, str], commands: SupervisorCommands | None,
    plan: dict | None, budget: Budget,
) -> ProviderLayout | None:
    """The observer waits for negotiation before an approval can reach this check."""
    qemu, tpm = providers
    first = _read_generation_argv(qemu.directory, qemu.pid, qemu.ticks)
    second = _read_generation_argv(tpm.directory, tpm.pid, tpm.ticks)
    layout = None
    if commands is not None:
        _require(plan is not None)
        commands.provider.recheck()
        _recheck_qemu_executable(qemu.directory, commands.provider.qemu.facts, budget)
        _recheck_qemu_executable(tpm.directory, commands.provider.swtpm.facts, budget)
        layout = provider_layout(plan, commands.pins, first, second)
    _require(intent_digests(first, second) == expected)
    budget.check()
    return layout


def supervise_inspection(
    *, requests: int, replies: int, enrollment: SupervisorEnrollment, journal: Path, state: str, registry: Path,
    controller_journal: Path, observe: Observer, budget: Budget, commands: SupervisorCommands | None = None,
    observation_journal: InspectionJournal | None = None,
) -> dict[str, str]:
    """Return digests of sent decisions, including refusals. Never start or signal a process.

    The deployment owns the independent lease, evidence collector, deadline and
    cleanup path. Its observer returns a Boolean and a retained evidence digest.
    """
    _require(type(enrollment) is SupervisorEnrollment and callable(observe))
    _require(commands is None or type(commands) is SupervisorCommands)
    _require(observation_journal is None or type(observation_journal) is InspectionJournal)
    _check_budget(budget)
    _require(budget.run_id == enrollment.run_id and os.getpid() != enrollment.controller_pid)
    location, controller_log = _path(str(journal)), _path(str(controller_journal))
    slots, restore = _path(str(registry)), _path(state)
    _require(not slots.is_relative_to(restore) and not restore.is_relative_to(slots))
    for path in (location, slots, restore):
        _require(not path.is_relative_to(controller_log) and not controller_log.is_relative_to(path))
    try:
        with ExitStack() as stack:
            proc = _open_directory(stack, "/proc")
            _require_procfs(proc)
            _require_caller_pid_namespace(proc)
            _require(_boot_id(proc) == enrollment.boot_id)
            controller = _Process.hold(stack, proc, enrollment.controller_pid)
            _require(controller.ticks == enrollment.controller_start_ticks)
            controller.check(proc)
            channel = _Pipes(requests, replies, controller_pidfd=controller.pidfd)
            peer_slots = None
            log = InspectionJournal.open(stack, journal, state, registry)
            expected = "preflight"
            seen: set[str] = set()
            decisions: dict[str, str] = {}
            providers: tuple[_Process, ...] = ()
            claim = None
            plan = None
            previous = None
            initial: SocketTable | None = None
            handoff: tuple[StorageSample, LiveSockets] | None = None

            def check_handoff(stage: str) -> None:
                nonlocal initial, handoff
                if stage == "preflight":
                    if commands is not None:
                        sockets = preflight_sockets(controller.directory, budget)
                        _require(initial is None or sockets == initial)
                        initial = sockets
                    return
                layout = _check_commands(providers, claim.arguments, commands, plan, budget)
                if layout is not None:
                    _require(initial is not None)
                    storage = observe_inherited_storage(
                        controller, *providers, layout, state=restore, state_identity=claim.state_identity, budget=budget,
                    )
                    sample = storage, live_sockets(
                        controller.directory, providers[0].directory, providers[1].directory, layout, initial, budget,
                    )
                    _require(handoff is None or handoff == sample)
                    handoff = sample

            while True:
                raw = channel.receive(budget)
                request = enrollment.request(raw, expected, seen)
                stage = request["stage"]
                final = stage == "retired"
                qemu, tpm = request["qemu_pid"], request["swtpm_pid"]
                if stage == "preflight":
                    claim = ControllerClaim(stack, controller_log, slots, enrollment)
                    if commands is not None:
                        plan = commands.load(claim.deployment_sha256, claim.vm_uuid, claim.provider_sha256)
                _require(claim is not None)
                if stage == "before":
                    providers = tuple(_Process.hold(stack, proc, pid) for pid in (qemu, tpm))
                    claim.pin_intents(tuple((item.pid, item.ticks) for item in providers))
                if stage in ("before", "after"):
                    _require(tuple(item.pid for item in providers) == (qemu, tpm))
                controller.check(proc)
                if not final:
                    peer_slots = check_pipe_peers(channel, controller.directory, budget, expected=peer_slots)
                    log.check()
                    claim.check()
                    for item in providers:
                        item.check(proc, parent=controller.pid)
                budget.check()
                observation = observe(stage, qemu, tpm, budget)
                budget.check()
                _require(type(observation) is tuple and len(observation) == 2)
                approved, digest = observation
                _require(type(approved) is bool)
                _digest(digest)
                controller.check(proc)
                # Give the retirement observer a chance to check cleanup even if peer custody was lost.
                # The observer waits for negotiation before the live tables are stable enough to sample.
                live = tuple(item.directory for item in providers) if not final else ()
                check_pipe_peers(channel, controller.directory, budget, expected=peer_slots, provider_directories=live)
                if final and expected == "before":
                    claim.pin_intents(None)
                log.check()
                claim.check()
                if approved:
                    if not final:
                        check_handoff(stage)
                    for item in providers:
                        item.check(proc, parent=controller.pid, exited=final)
                name = stage + ".json"
                log.publish(name, {
                    "kind": "windows-supervisor-evidence", "schema_version": 1, "request": request,
                    "controller_start_ticks": controller.ticks, "boot_id": enrollment.boot_id,
                    "qemu_start_ticks": providers[0].ticks if qemu is not None else None,
                    "swtpm_start_ticks": providers[1].ticks if tpm is not None else None,
                    "approved": approved, "observation_sha256": digest, "previous_decision_sha256": previous,
                }, budget)
                reply = _decision(sha256(raw).hexdigest(), approved, log.digests[name])
                if approved and not final:
                    check_handoff(stage)
                    for item in providers:
                        item.check(proc, parent=controller.pid)
                claim.check()
                log.check()
                if observation_journal is not None:
                    observation_journal.check()
                    _require(observation_journal.digests.keys() == log.digests.keys())
                    _require(observation_journal.digests[name] == digest)
                if commands is not None:
                    commands.controller_image.recheck()
                    _recheck_qemu_executable(controller.directory, commands.controller_image.facts, budget)
                check_pipe_peers(channel, controller.directory, budget, expected=peer_slots, provider_directories=live)
                controller.check(proc)
                channel.send(reply, budget)
                previous = decisions[stage] = sha256(reply).hexdigest()
                if final:
                    _require(approved)
                    return decisions
                expected = _FOLLOWING[stage] if approved else "retired"
    except Exception as exc:
        raise RecoveryRequired("Windows inspection supervision requires independent reconciliation") from exc
