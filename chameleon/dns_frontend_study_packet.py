# SPDX-License-Identifier: GPL-3.0-or-later
"""Publish and replay the original evidence for a managed shared DNS study."""

from __future__ import annotations

from base64 import b64encode
from collections.abc import Callable
from contextlib import AbstractContextManager, ExitStack
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from math import inf
import os
from pathlib import Path
import stat
from threading import Event
from typing import TYPE_CHECKING

from . import boot_artifacts as boot
from .config import MAX_CONFIG_BYTES, decode_json_object
from .controller import Budget, RunCancelled
from .dns_frontend_probe_enrollment import (
    DnsFrontendProbeEnrollmentError, compile_dns_frontend_probe, require_shared_dns_study_service,
)
from .dns_frontend_probe_evidence import (
    MAX_DNS_FRONTEND_BROKER_BYTES, replay_dns_frontend_broker_trace, verify_dns_frontend_probe_capture,
)
from .events import MAX_COUNTER
from .evidence_manifest import EvidenceError, _fields, experiment_id
from .network_attribution import NetworkAttributor, NetworkEnvironmentBindings, _LOGICAL_ID, _MAX_ENVIRONMENTS
from .network_environment import MAX_MACHINES, validate_network_environment
from .network_ethernet import EthernetPort
from .qemu_batch_journal import BatchGeneration, BatchMember, BatchOwner
from .qemu_native_launcher import NativeQemuExit
from .scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES
from .udp_peer_probe_files import _read_file
from .udp_peer_probe_packet import (
    _COMPLETE, _PENDING, _SHA256, _UdpProbePacketOutput, _install_completion_marker, _json, _known_names, _read_canonical,
    open_udp_probe_packet_output,
)
from .udp_peer_probe_trace import decode_udp_probe_port, udp_probe_port_document

if TYPE_CHECKING:
    from .qemu_dns_frontend_study import NativeDnsFrontendEnvironment, NativeDnsFrontendStudyResult


DNS_FRONTEND_STUDY_SCOPE = "retained-native-dns-frontend-study"
_MAX_MARKER_BYTES = 256 * 1024
_MAX_PORT_INVENTORY_BYTES = MAX_MACHINES * 1024
_MAX_U64 = 2**64 - 1
_MARKER = {"version", "scope", "run_id", "environments", "window_start_ns", "window_end_ns", "resume_ack_ns",
           "recorded_clean_exits", "artifacts"}
_MEMBER = {"instance_id", "machine_id", "domain_uuid"}


@dataclass(frozen=True, slots=True)
class _EnvironmentFiles:
    instance_id: str
    members: tuple[BatchMember, ...]

    @property
    def topology(self) -> str:
        return f"{self.instance_id}.topology.json"

    @property
    def ports(self) -> str:
        return f"{self.instance_id}.ports.json"

    @property
    def broker(self) -> str:
        return f"{self.instance_id}.broker.bin"

    def console(self, machine_id: str) -> str:
        return f"{self.instance_id}.{machine_id}.console.raw"

    def artifact_limits(self) -> dict[str, int]:
        return {self.topology: MAX_CONFIG_BYTES, self.ports: _MAX_PORT_INVENTORY_BYTES, self.broker: MAX_DNS_FRONTEND_BROKER_BYTES,
                **{self.console(member.machine_id): MAX_ROUTE_PROBE_CONSOLE_BYTES for member in self.members}}


@dataclass(frozen=True, slots=True)
class _VerifiedStudy:
    report: dict[str, object]
    artifacts: dict[str, bytes]
    locators: dict[tuple[str, str, str], tuple[str, int, int]]

    def inspect_artifact(self, *, instance_id: str, machine_id: str, kind: str) -> dict[str, object] | None:
        locator = self.locators.get((instance_id, machine_id, kind))
        if locator is None:
            return None
        name, offset, length = locator
        raw = self.artifacts[name][offset:offset + length]
        return {
            "run_id": self.report["run_id"], "manifest_sha256": self.report["manifest_sha256"],
            "instance_id": instance_id, "machine_id": machine_id, "artifact": name,
            "offset": offset, "length": length, "encoding": "base64", "data": b64encode(raw).decode("ascii"),
        }


def _environment_files(value: object) -> tuple[_EnvironmentFiles, ...]:
    if type(value) is not list or not 1 <= len(value) <= _MAX_ENVIRONMENTS:
        raise EvidenceError("A DNS study packet requires a bounded set of environments")
    groups: list[_EnvironmentFiles] = []
    count = 0
    for entry in value:
        row = _fields(entry, "DNS study environment", {"instance_id", "members"})
        instance, members = row["instance_id"], row["members"]
        if (
            type(instance) is not str or _LOGICAL_ID.fullmatch(instance) is None
            or type(members) is not list or not 2 <= len(members) <= MAX_MACHINES - count
        ):
            raise EvidenceError("A DNS study environment requires a canonical instance and bounded client roster")
        roster = tuple(BatchMember(**_fields(member, "DNS study member", _MEMBER)) for member in members)
        if any(member.instance_id != instance for member in roster) or len({member.machine_id for member in roster}) != len(roster):
            raise EvidenceError("A DNS study environment has foreign or repeated clients")
        groups.append(_EnvironmentFiles(instance, roster))
        count += len(roster)
    if len({group.instance_id for group in groups}) != len(groups):
        raise EvidenceError("A DNS study packet requires distinct environment instances")
    if len({member.domain_uuid for group in groups for member in group.members}) != count:
        raise EvidenceError("A DNS study packet requires distinct enrolled domains")
    return tuple(groups)


def _nanoseconds(value: object) -> int:
    if type(value) is not int or not 0 <= value <= MAX_COUNTER:
        raise EvidenceError("DNS study clocks require bounded monotonic nanoseconds")
    return value


def _check_shared_claims(document: dict[str, object], groups: tuple[_EnvironmentFiles, ...]) -> tuple[int, int, int, str]:
    roster = tuple(member for group in groups for member in group.members)
    run_id = experiment_id(document["run_id"])
    start, end = _nanoseconds(document["window_start_ns"]), _nanoseconds(document["window_end_ns"])
    acknowledgements, exits = document["resume_ack_ns"], document["recorded_clean_exits"]
    if (
        start >= end or type(acknowledgements) is not list or len(acknowledgements) != len(roster)
        or type(exits) is not list or len(exits) != len(roster)
    ):
        raise EvidenceError("A DNS study packet requires one broker window and its complete lifecycle roster")
    previous = start
    boot_ids, launches, processes = set(), set(), set()
    for member, ack, receipt in zip(roster, acknowledgements, exits, strict=True):
        resume = _fields(ack, "DNS study resume acknowledgment", _MEMBER | {"monotonic_ns"})
        stamp = _nanoseconds(resume["monotonic_ns"])
        row = _fields(receipt, "DNS study exit receipt", {"owner", "generation"})
        owner = _fields(row["owner"], "DNS study exit owner", {"run_id", "boot_id", "member", "launch_id"})
        owned_member = BatchMember(**_fields(owner["member"], "DNS study exit member", _MEMBER))
        record = BatchOwner(**(owner | {"member": owned_member}))
        generation = BatchGeneration(**_fields(row["generation"], "DNS study process generation", {"pid", "start_ticks", "argv_sha256"}))
        if (
            resume != {**asdict(member), "monotonic_ns": stamp} or not previous <= stamp < end
            or (record.run_id, owned_member) != (run_id, member)
        ):
            raise EvidenceError("DNS study lifecycle receipts differ from the enrolled run or ordered resume window")
        previous = stamp
        boot_ids.add(record.boot_id)
        launches.add(record.launch_id)
        processes.add(generation.pid)
    if len(boot_ids) != 1 or len(launches) != len(roster) or len(processes) != len(roster):
        raise EvidenceError("DNS study exits require one boot and distinct launches and processes")
    return start, end, previous, next(iter(boot_ids))


def _load_enrolled_ports(
    group: _EnvironmentFiles, topology: bytes, ports_raw: bytes,
) -> tuple[NetworkEnvironmentBindings, tuple[EthernetPort, ...]]:
    plan = validate_network_environment(decode_json_object(topology))
    ports_doc = _read_canonical(ports_raw, "DNS study ports", {"version", "instance_id", "environment_sha256", "ports"})
    rows = ports_doc["ports"]
    if (
        topology != plan.canonical_json or ports_doc["instance_id"] != group.instance_id
        or ports_doc["environment_sha256"] != plan.sha256 or type(rows) is not list
        or len(rows) != len(group.members) or len(plan.settings()["machines"]) != len(group.members)
    ):
        raise EvidenceError("A DNS study packet differs from its canonical topology or port inventory")
    ports = tuple(decode_udp_probe_port(row) for row in rows)
    if any((port.instance_id, port.attachment.machine_id) != (member.instance_id, member.machine_id)
           for port, member in zip(ports, group.members, strict=True)):
        raise EvidenceError("A DNS study packet requires each exact enrolled machine port")
    return NetworkEnvironmentBindings(group.instance_id, plan, tuple(port.attachment for port in ports)), ports


def _replay_packet(
    document: dict[str, object], manifest: bytes, groups: tuple[_EnvironmentFiles, ...], payloads: dict[str, bytes],
) -> _VerifiedStudy:
    start, end, final_resume, boot_id = _check_shared_claims(document, groups)
    environments = []
    reports = []
    locators: dict[tuple[str, str, str], tuple[str, int, int]] = {}
    wire_slots: set[tuple[str, str, int, int]] = set()
    for group in groups:
        environment, ports = _load_enrolled_ports(group, payloads[group.topology], payloads[group.ports])
        environments.append(environment)
        probes = tuple(compile_dns_frontend_probe(environment.plan, port.attachment.machine_id, port.guest_mac.hex(":"),
                                                  instance_id=group.instance_id) for port in ports)
        try:
            dns_service_id = require_shared_dns_study_service(environment.plan, probes)
        except DnsFrontendProbeEnrollmentError as exc:
            raise EvidenceError(str(exc)) from exc
        probes_by_machine = {probe.machine_id: probe for probe in probes}
        for probe in probes:
            slot = probe.local_address, probe.frontend_address, probe.source_port, probe.transaction_id
            if slot in wire_slots:
                raise EvidenceError("A DNS study packet has repeated wire tuples")
            wire_slots.add(slot)
        evidence = replay_dns_frontend_broker_trace(
            environment, ports=ports, consoles={port: payloads[group.console(port.attachment.machine_id)] for port in ports},
            broker_trace=payloads[group.broker], window_start_ns=start, window_end_ns=end,
        )
        if evidence.first_completed_ns < final_resume:
            raise EvidenceError("A DNS study broker observation precedes its final resume acknowledgment")
        exchanges = []
        for exchange in evidence.exchanges:
            console, machine = exchange.console, exchange.machine_id
            filename = group.console(machine)
            locators[group.instance_id, machine, "broker"] = group.broker, exchange.offset, exchange.length
            locators[group.instance_id, machine, "console"] = filename, console.result.offset, console.result.length
            exchanges.append({
                "machine_id": machine, "network_id": exchange.port.attachment.network_id,
                "frontend_address": probes_by_machine[machine].frontend_address,
                "response": exchange.response, "completed_ns": exchange.completed_ns,
                "broker": {"artifact": group.broker, "offset": exchange.offset, "length": exchange.length,
                           "ingress_sha256": exchange.ingress_sha256, "egress_sha256": exchange.egress_sha256},
                "console": {"artifact": filename, **asdict(console.result), "sha256": console.route.console_sha256,
                            "routes": {"offset": console.route.offset, "length": console.route.length}},
            })
        reports.append({"instance_id": group.instance_id, "environment_sha256": environment.plan.sha256,
                        "dns_service_id": dns_service_id,
                        "broker_artifact": group.broker, "broker_sha256": evidence.broker_sha256, "exchanges": exchanges})
    NetworkAttributor(tuple(environments))
    report = {
        "version": 1, "scope": DNS_FRONTEND_STUDY_SCOPE, "run_id": document["run_id"],
        "manifest_sha256": sha256(manifest).hexdigest(), "boot_id": boot_id, "window_start_ns": start, "window_end_ns": end,
        "resume_ack_ns": document["resume_ack_ns"], "recorded_clean_exits": document["recorded_clean_exits"], "environments": reports,
    }
    return _VerifiedStudy(report, payloads, locators)


def _artifact_limits(groups: tuple[_EnvironmentFiles, ...]) -> dict[str, int]:
    return {name: limit for group in groups for name, limit in group.artifact_limits().items()}


def _prepare_study(
    run_id: str, groups: tuple[NativeDnsFrontendEnvironment, ...], result: NativeDnsFrontendStudyResult,
) -> tuple[dict[str, bytes], bytes, dict[str, object]]:
    from .qemu_dns_frontend_study import NativeDnsFrontendEnvironment, NativeDnsFrontendObservation, NativeDnsFrontendStudyResult

    if (
        type(groups) is not tuple or not 1 <= len(groups) <= _MAX_ENVIRONMENTS
        or any(type(group) is not NativeDnsFrontendEnvironment for group in groups)
        or type(result) is not NativeDnsFrontendStudyResult or result.run_id != run_id
        or type(result.environments) is not tuple or len(result.environments) != len(groups)
        or any(type(observed) is not NativeDnsFrontendObservation for observed in result.environments)
    ):
        raise EvidenceError("The DNS study result differs from its reserved run or enrolled environments")
    scope = [{"instance_id": group.environment.instance_id, "members": [asdict(client.member) for client in group.clients]}
             for group in groups]
    files = _environment_files(scope)
    roster = tuple(member for group in files for member in group.members)
    if (
        type(result.exits) is not tuple or len(result.exits) != len(roster)
        or any(type(exit) is not NativeQemuExit or type(exit.owner) is not BatchOwner
               or type(exit.generation) is not BatchGeneration for exit in result.exits)
        or type(result.resume_ack_ns) is not tuple or len(result.resume_ack_ns) != len(roster)
        or any(type(ack) is not tuple or len(ack) != 2 or type(ack[0]) is not BatchMember for ack in result.resume_ack_ns)
    ):
        raise EvidenceError("The original DNS study requires typed clean exits and resume acknowledgments")
    exits = {entry.owner.member: entry for entry in result.exits}
    if exits.keys() != set(roster):
        raise EvidenceError("The original DNS study exits differ from its enrolled roster")

    payloads = {}
    windows = set()
    for group, retained, names in zip(groups, result.environments, files, strict=True):
        ports = tuple(client.guest.port for client in group.clients)
        if type(retained.consoles) is not tuple or tuple(port for port, _ in retained.consoles) != ports:
            raise EvidenceError("DNS study consoles differ from the enrolled port order")
        evidence = verify_dns_frontend_probe_capture(
            group.environment, ports=ports, consoles=dict(retained.consoles), capture=retained.capture,
        )
        if evidence != retained.evidence:
            raise EvidenceError("The DNS study evidence differs from its original broker and console observations")
        windows.add((evidence.window_start_ns, evidence.window_end_ns))
        payloads[names.topology] = group.environment.plan.canonical_json
        payloads[names.ports] = _json({"version": 1, "instance_id": names.instance_id,
                                       "environment_sha256": group.environment.plan.sha256,
                                       "ports": [udp_probe_port_document(port) for port in ports]})
        payloads[names.broker] = evidence.broker_trace
        payloads.update({names.console(port.attachment.machine_id): raw for port, raw in retained.consoles})
    if len(windows) != 1 or any(not 0 < len(payloads[name]) <= limit for name, limit in _artifact_limits(files).items()):
        raise EvidenceError("The original DNS study requires one window and bounded evidence files")
    (start, end), = windows
    document = {
        "version": 1, "scope": DNS_FRONTEND_STUDY_SCOPE, "run_id": run_id, "environments": scope,
        "window_start_ns": start, "window_end_ns": end,
        "resume_ack_ns": [{**asdict(member), "monotonic_ns": _nanoseconds(stamp)} for member, stamp in result.resume_ack_ns],
        "recorded_clean_exits": [asdict(exits[member]) for member in roster],
        "artifacts": {name: {"size_bytes": len(raw), "sha256": sha256(raw).hexdigest()} for name, raw in payloads.items()},
    }
    manifest = _json(document)
    if len(manifest) > _MAX_MARKER_BYTES:
        raise EvidenceError("The DNS study completion marker exceeds its byte limit")
    return payloads, manifest, _replay_packet(document, manifest, files, payloads).report


def open_dns_frontend_study_output(root: Path, *, owner_uid: int, run_id: str) -> AbstractContextManager[_UdpProbePacketOutput]:
    """Reserve a fresh packet using the native probe's private output transaction."""
    return open_udp_probe_packet_output(root, owner_uid=owner_uid, run_id=run_id)


def publish_dns_frontend_study_packet(
    output: _UdpProbePacketOutput, groups: tuple[NativeDnsFrontendEnvironment, ...], result: NativeDnsFrontendStudyResult,
    *, bind_publication: Callable[[str, int, int], None] | None = None, budget: Budget | None = None,
) -> dict[str, object]:
    """Commit the complete native study after the controller returns from retirement."""
    if type(output) is not _UdpProbePacketOutput:
        raise EvidenceError("The DNS study requires an anchored native packet output")
    if bind_publication is not None and not callable(bind_publication):
        raise EvidenceError("The DNS study publication binding must be callable")
    run_id = output._claim_publication()
    if budget is not None:
        _require_publication_budget(budget, run_id)
        budget.check()
    payloads, manifest, report = _prepare_study(run_id, groups, result)
    if budget is not None:
        budget.check()
    if bind_publication is not None:
        device, inode = output._publication_identity()
        if budget is not None:
            budget.check()
        bind_publication(sha256(manifest).hexdigest(), device, inode)
    output._publish_prepared(payloads, manifest, check_budget=budget.check if budget is not None else None)
    return report


def _study_inventory(
    manifest: bytes, run_id: str,
) -> tuple[dict[str, object], tuple[_EnvironmentFiles, ...], dict[str, tuple[int, str]]]:
    document = _read_canonical(manifest, "DNS study completion marker", _MARKER)
    if document["scope"] != DNS_FRONTEND_STUDY_SCOPE or document["run_id"] != run_id:
        raise EvidenceError("The DNS study packet marker differs from its reserved run or scope")
    groups = _environment_files(document["environments"])
    limits = _artifact_limits(groups)
    records = _fields(document["artifacts"], "DNS study artifact inventory", set(limits))
    inventory = {}
    for name, limit in limits.items():
        record = _fields(records[name], "DNS study artifact digest", {"size_bytes", "sha256"})
        size, digest = record["size_bytes"], record["sha256"]
        if type(size) is not int or not 0 < size <= limit or type(digest) is not str or not _SHA256.fullmatch(digest):
            raise EvidenceError("A DNS study artifact has an invalid size or digest")
        inventory[name] = size, digest
    return document, groups, inventory


def _verify_dns_study_contents(
    run_id: str, manifest: bytes, *, read: Callable[[str, int], bytes], require_names: Callable[[set[str]], None],
) -> _VerifiedStudy:
    """Verify a completed packet using the caller's protected file reader and inventory check."""
    experiment_id(run_id)
    if type(manifest) is not bytes or not 0 < len(manifest) <= _MAX_MARKER_BYTES:
        raise EvidenceError("The DNS study completion marker is empty or exceeds its byte limit")
    document, groups, inventory = _study_inventory(manifest, run_id)
    require_names(set(inventory) | {_COMPLETE})
    payloads = {}
    for name, (size, digest) in inventory.items():
        raw = read(name, size)
        if type(raw) is not bytes or len(raw) != size or sha256(raw).hexdigest() != digest:
            raise EvidenceError("A DNS study artifact failed integrity verification")
        payloads[name] = raw
    return _replay_packet(document, manifest, groups, payloads)


def _resume_output(
    root: Path, owner_uid: int, run_id: str, identity: tuple[int, int], stack: ExitStack,
) -> _UdpProbePacketOutput:
    flags = boot._linux_flags()
    if os.geteuid() != owner_uid:
        raise EvidenceError("DNS study publication recovery requires the enrolled output owner")
    chain = boot._directory_chain(root.as_posix(), owner_uid, flags[0], stack)
    parent = chain[-1]
    if stat.S_IMODE(parent.initial.st_mode) != 0o700:
        raise EvidenceError("DNS study output root must have private 0700 permissions")
    initial = boot._entry_stat(run_id, parent.fd)
    if (
        not stat.S_ISDIR(initial.st_mode) or stat.S_IMODE(initial.st_mode) != 0o700 or initial.st_uid != owner_uid
        or initial.st_dev != parent.initial.st_dev or (initial.st_dev, initial.st_ino) != identity
    ):
        raise EvidenceError("The DNS study directory differs from the original private publication directory")
    directory = os.open(run_id, flags[0], dir_fd=parent.fd)
    stack.callback(os.close, directory)
    if boot._state(os.fstat(directory), exact=True) != boot._state(initial, exact=True):
        raise EvidenceError("The original DNS study publication directory changed while opening")
    chain[-1] = replace(parent, private=False)
    chain.append(boot._Directory(run_id, parent.fd, directory, initial, False))
    output = _UdpProbePacketOutput(chain, owner_uid, run_id, flags)
    output._recheck()
    return output


def _resume_marker(directory: int) -> str:
    names = []
    for name in (_PENDING, _COMPLETE):
        try:
            boot._entry_stat(name, directory)
        except FileNotFoundError:
            continue
        names.append(name)
    if len(names) != 1:
        raise EvidenceError("The original DNS study directory requires exactly one staged or complete marker")
    return names[0]


def _read_private_study_file(
    output: _UdpProbePacketOutput, name: str, limit: int, budget: Budget | None, *, sync: bool = False,
) -> tuple[bytes, os.stat_result]:
    if budget is not None:
        budget.check()
    directory = output._chain[-1]
    before = boot._entry_stat(name, directory.fd)
    if (
        not stat.S_ISREG(before.st_mode) or stat.S_IMODE(before.st_mode) != 0o600 or before.st_uid != output._uid
        or before.st_nlink != 1 or before.st_dev != directory.initial.st_dev or not 0 < before.st_size <= limit
    ):
        raise EvidenceError("A retained DNS study publication file is outside its private file policy")
    descriptor = os.open(name, output._flags[1], dir_fd=directory.fd)
    try:
        expected = boot._state(before, exact=True)
        if boot._state(os.fstat(descriptor), exact=True) != expected:
            raise EvidenceError("A retained DNS study publication file changed while opening")
        data = bytearray()
        while len(data) <= before.st_size:
            if budget is not None:
                budget.check()
            chunk = os.read(descriptor, min(64 * 1024, before.st_size + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
        if sync:
            os.fsync(descriptor)
        if (
            len(data) != before.st_size or boot._state(os.fstat(descriptor), exact=True) != expected
            or boot._state(boot._entry_stat(name, directory.fd), exact=True) != expected
        ):
            raise EvidenceError("A retained DNS study publication file changed during reading")
        return bytes(data), before
    finally:
        os.close(descriptor)


def _require_publication_files(
    output: _UdpProbePacketOutput, files: dict[str, os.stat_result], budget: Budget | None,
) -> None:
    output._recheck()
    output._require_names(set(files))
    for name, expected in files.items():
        if budget is not None:
            budget.check()
        observed = boot._entry_stat(name, output._chain[-1].fd)
        if boot._state(observed, exact=True) != boot._state(expected, exact=True):
            raise EvidenceError("A retained DNS study publication file changed during verification")


def _require_publication_budget(budget: Budget, run_id: str) -> None:
    if (
        type(budget) is not Budget or budget.run_id != run_id
        or type(budget.deadline) not in (int, float) or not -inf < budget.deadline < inf
        or (budget.cancellation is not None and type(budget.cancellation) is not Event)
    ):
        raise EvidenceError("DNS study publication requires a finite same-run budget")


def resume_dns_frontend_study_packet(
    root: Path, *, owner_uid: int, run_id: str, manifest_sha256: str,
    directory_device: int, directory_inode: int, budget: Budget,
) -> dict[str, object]:
    """Complete only the original, fully staged packet pinned by the journal.

    The caller holds the original deployment lease and excludes other writers.
    A complete marker is accepted idempotently after the same verification.
    """
    experiment_id(run_id)
    if (
        not isinstance(root, Path) or not boot._canonical_path(root.as_posix()) or not boot._valid_uid(owner_uid)
        or type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None
        or type(directory_device) is not int or not 0 <= directory_device <= _MAX_U64
        or type(directory_inode) is not int or not 0 < directory_inode <= _MAX_U64
    ):
        raise EvidenceError("DNS study publication recovery requires an exact pin")
    _require_publication_budget(budget, run_id)
    try:
        budget.check()
        with ExitStack() as stack:
            output = _resume_output(root, owner_uid, run_id, (directory_device, directory_inode), stack)
            directory = output._chain[-1].fd
            name = _resume_marker(directory)
            manifest, marker = _read_private_study_file(output, name, _MAX_MARKER_BYTES, budget, sync=True)
            if sha256(manifest).hexdigest() != manifest_sha256:
                raise EvidenceError("The DNS study publication marker differs from the journal's pinned SHA-256")
            document, groups, inventory = _study_inventory(manifest, run_id)
            output._require_names(set(inventory) | {name})
            payloads, files = {}, {name: marker}
            for artifact, (size, digest) in inventory.items():
                raw, files[artifact] = _read_private_study_file(output, artifact, size, budget)
                if len(raw) != size or sha256(raw).hexdigest() != digest:
                    raise EvidenceError("A DNS study artifact failed integrity verification")
                payloads[artifact] = raw
            budget.check()
            report = _replay_packet(document, manifest, groups, payloads).report
            if name == _PENDING:
                budget.check()
                os.fsync(directory)
            _require_publication_files(output, files, budget)
            if name == _PENDING:
                budget.check()
                _install_completion_marker(directory)
                del files[_PENDING]
            os.fsync(directory)
            verification_budget = budget if name == _COMPLETE else None
            final, installed = _read_private_study_file(output, _COMPLETE, _MAX_MARKER_BYTES, verification_budget)
            if (
                final != manifest or boot._identity(installed) != boot._identity(marker)
                or installed.st_mtime_ns != marker.st_mtime_ns
                or (name == _COMPLETE and installed.st_ctime_ns != marker.st_ctime_ns)
            ):
                raise EvidenceError("The DNS study completion marker changed during publication recovery")
            files[_COMPLETE] = installed
            _require_publication_files(output, files, verification_budget)
            return report
    except (EvidenceError, RunCancelled, TimeoutError):
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise EvidenceError("Could not recover the original DNS study packet publication") from exc


def _read_verified_study(directory: Path) -> _VerifiedStudy:
    try:
        path = directory.absolute()
        run_id = experiment_id(path.name)
        declared = path.lstat()
        if (
            path.resolve(strict=True) != path or not stat.S_ISDIR(declared.st_mode)
            or getattr(declared, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise EvidenceError("The DNS study packet must be an ordinary directory")
        marker = path / _COMPLETE
        manifest = _read_file(marker, _MAX_MARKER_BYTES, "DNS study completion marker")

        def require_names(expected: set[str]) -> None:
            with os.scandir(path) as entries:
                if _known_names(entries, expected) != expected:
                    raise EvidenceError("The DNS study packet is incomplete")

        study = _verify_dns_study_contents(
            run_id, manifest, read=lambda name, limit: _read_file(path / name, limit, name), require_names=require_names,
        )
        if (
            boot._state(path.lstat(), exact=True) != boot._state(declared, exact=True) or path.resolve(strict=True) != path
            or _read_file(marker, _MAX_MARKER_BYTES, "DNS study completion marker") != manifest
        ):
            raise EvidenceError("The DNS study packet changed during verification")
        return study
    except EvidenceError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise EvidenceError(f"Could not verify the retained DNS study packet. {exc}") from exc


def verify_dns_frontend_study_packet(directory: Path) -> dict[str, object]:
    """Reopen the complete retained study and replay all enrolled exchanges."""
    return _read_verified_study(directory).report


def inspect_dns_frontend_study_artifact(
    directory: Path, *, instance_id: str, machine_id: str, kind: str, manifest_sha256: str,
) -> dict[str, object]:
    """Return one original binary broker row or console receipt from verified bytes."""
    if (
        any(type(value) is not str or _LOGICAL_ID.fullmatch(value) is None for value in (instance_id, machine_id))
        or type(kind) is not str or kind not in ("broker", "console")
        or type(manifest_sha256) is not str or _SHA256.fullmatch(manifest_sha256) is None
    ):
        raise EvidenceError("DNS study inspection requires an enrolled identity, artifact kind and manifest digest")
    study = _read_verified_study(directory)
    if manifest_sha256 != study.report["manifest_sha256"]:
        raise EvidenceError("The DNS study packet differs from the selected manifest")
    artifact = study.inspect_artifact(instance_id=instance_id, machine_id=machine_id, kind=kind)
    if artifact is None:
        raise EvidenceError("The selected DNS study client artifact was not found")
    return artifact
