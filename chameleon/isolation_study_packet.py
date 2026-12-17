# SPDX-License-Identifier: GPL-3.0-or-later
"""Publish and replay the original observations of one managed UDP isolation study."""

from __future__ import annotations

from base64 import b64encode
from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import asdict, dataclass, fields
from hashlib import sha256
import os
from pathlib import Path
import stat
from typing import TYPE_CHECKING, cast

from . import boot_artifacts as boot
from .broker_isolation_capture import verify_isolation_broker_capture
from .broker_isolation_fixture import IsolationEnvironment, bind_isolation_fixture, isolation_fixture
from .cgroup_workload_evidence import (
    CGROUP_WORKLOAD_ARTIFACT, ISOLATION_CGROUP_WORKLOAD_SCOPE, MAX_CGROUP_WORKLOAD_BYTES,
    encode_cgroup_workload, verify_cgroup_workload,
)
from .config import decode_json_object
from .controller import Budget
from .ethernet_broker_evidence import _collect_rows
from .events import MAX_COUNTER
from .evidence_manifest import EvidenceError, _SHA256, _fields, experiment_id
from .isolation_probe_console import IsolationProbeConsoleError, find_isolation_probe_started, verify_isolation_probe_console
from .isolation_probe_enrollment import ISOLATION_INSTANCES, ISOLATION_ROLES, compile_isolation_probe, isolation_controls
from .native_packet_publication import _require_publication_budget, _resume_native_packet
from .native_workload_profile import require_native_launches
from .network_attribution import NetworkEnvironmentBindings
from .network_ethernet import EthernetPort
from .network_frames import ETHERNET_HEADER_BYTES, MAX_ETHERNET_FRAME_BYTES
from .network_peer_port import EthernetPeerRouter
from .qemu_batch_journal import BatchGeneration, BatchMember, BatchOwner
from .ethernet_broker_runtime import EthernetDelivery, EthernetExchange
from .ethernet_broker_service import EthernetPortCapture, EthernetServiceResult
from .qemu_native_launcher import NativeQemuExit
from .scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES
from .scoped_route_probe_receipt import ScopedIsolationProbeReceipt
from .udp_peer_probe_batch_packet import _read_batch_artifact, _require_workload_console_limit
from .udp_peer_probe_files import _read_file
from .udp_peer_probe_packet import _COMPLETE, _UdpProbePacketOutput, _json, _known_names, _read_canonical, open_udp_probe_packet_output
from .udp_peer_probe_trace import decode_udp_probe_port, udp_probe_port_document

if TYPE_CHECKING:
    from .qemu_isolation_study import NativeIsolationEnvironment, NativeIsolationStudyResult


ISOLATION_STUDY_SCOPE = "retained-native-udp-isolation-study"
MAX_ISOLATION_STUDY_MARKER_BYTES = 16 * 1024
_BROKER = "broker.jsonl"
_ENROLLMENT = "enrollment.json"
_MARKER_FIELDS = {"version", "scope", "run_id", "window_start_ns", "window_end_ns", "listener_barrier_ns",
                  "resume_ack_ns", "recorded_clean_exits", "artifacts"}
_BROKER_FIELDS = {"completed_ns", "port_sequence", "payload", "ingress_frame", "egress_frame"}
_MEMBER_FIELDS = {"instance_id", "machine_id", "domain_uuid"}
_STARTUP_FIELDS = _MEMBER_FIELDS | {"monotonic_ns", "length", "sha256"}
_RECEIPT_FIELDS = {field.name for field in fields(ScopedIsolationProbeReceipt)}
_CASE_NAMES = frozenset(case.name for case in isolation_controls(ISOLATION_INSTANCES[0]))
_CONSOLE_PHASES = ("routes", "started", "success", "startup-prefix")


class IsolationStudySelectionError(EvidenceError):
    """The requested artifact or manifest selection is invalid."""


class IsolationStudyManifestMismatch(EvidenceError):
    """The packet no longer matches the requested manifest."""


class IsolationStudyArtifactMissing(EvidenceError):
    """The requested artifact was not retained in the verified packet."""


@dataclass(frozen=True, slots=True)
class _IsolationArtifactSelection:
    kind: str
    manifest_sha256: str
    instance_id: str | None = None
    case: str | None = None
    role: str | None = None
    phase: str | None = None

    def __post_init__(self) -> None:
        if type(self.manifest_sha256) is not str or _SHA256.fullmatch(self.manifest_sha256) is None:
            raise IsolationStudySelectionError("Isolation packet inspection requires a lowercase manifest SHA-256.")
        if type(self.kind) is not str or self.kind not in ("broker", "console", "workload"):
            raise IsolationStudySelectionError("Invalid isolation study artifact kind.")
        if self.kind == "workload":
            if any(field is not None for field in (self.instance_id, self.case, self.role, self.phase)):
                raise IsolationStudySelectionError("Isolation workload inspection accepts only the manifest SHA-256.")
            return
        if type(self.instance_id) is not str or self.instance_id not in ISOLATION_INSTANCES:
            raise IsolationStudySelectionError("Invalid isolation study environment instance.")
        if self.kind == "broker":
            if type(self.case) is not str or self.case not in _CASE_NAMES or self.role is not None or self.phase is not None:
                raise IsolationStudySelectionError("Isolation broker inspection requires exactly one reviewed control case.")
        elif (
            self.case is not None or type(self.role) is not str or self.role not in ISOLATION_ROLES
            or type(self.phase) is not str or self.phase not in _CONSOLE_PHASES
        ):
            raise IsolationStudySelectionError("Isolation console inspection requires an enrolled role and phase.")


@dataclass(frozen=True, slots=True)
class _VerifiedIsolationStudy:
    report: dict[str, object]
    artifacts: dict[str, bytes]
    manifest: bytes

    def inspect_artifact(self, selection: _IsolationArtifactSelection) -> dict[str, object]:
        if selection.manifest_sha256 != self.report["manifest_sha256"]:
            raise IsolationStudyManifestMismatch("Isolation packet differs from its recorded manifest SHA-256.")
        selectors: dict[str, object] = {}
        if selection.kind == "workload":
            artifact = CGROUP_WORKLOAD_ARTIFACT
            if artifact not in self.artifacts:
                raise IsolationStudyArtifactMissing("Isolation workload resources were not retained.")
            offset, length = 0, len(self.artifacts[artifact])
        elif selection.kind == "broker":
            selectors = {"instance_id": selection.instance_id, "case": selection.case}
            control = next(row for row in cast(list[dict[str, object]], self.report["controls"])
                           if row["instance_id"] == selection.instance_id and row["case"] == selection.case)
            locator = cast(dict[str, object], control["broker"])
            artifact = cast(str, locator["artifact"])
            offset, length = cast(int, locator["offset"]), cast(int, locator["length"])
        else:
            assert selection.phase is not None
            selectors = {"instance_id": selection.instance_id, "role": selection.role, "phase": selection.phase}
            console = next(row for row in cast(list[dict[str, object]], self.report["consoles"])
                           if row["instance_id"] == selection.instance_id and row["role"] == selection.role)
            artifact = cast(str, console["artifact"])
            if selection.phase == "startup-prefix":
                samples = cast(list[dict[str, object]], self.report.get("listener_startup", []))
                sample = next((row for row in samples if (row["instance_id"], row["machine_id"])
                               == (selection.instance_id, selection.role)), None)
                if sample is None:
                    raise IsolationStudyArtifactMissing("An active startup prefix was not retained for this isolation console.")
                offset, length = 0, cast(int, sample["length"])
            else:
                locator = cast(dict[str, int], console[selection.phase])
                offset, length = locator["offset"], locator["length"]
        raw = self.artifacts[artifact][offset:offset + length]
        return {
            "run_id": self.report["run_id"], "manifest_sha256": selection.manifest_sha256, "kind": selection.kind,
            "artifact": artifact, "offset": offset, "length": length, "encoding": "base64",
            "data": b64encode(raw).decode("ascii"), "sha256": sha256(raw).hexdigest(), **selectors,
        }


def _port_key(port: EthernetPort) -> tuple[str, str]:
    return port.instance_id, port.attachment.machine_id


def _console_name(port: EthernetPort) -> str:
    instance, role = _port_key(port)
    return f"{instance}.{role}.console"


def _timestamp(value: object) -> int:
    if type(value) is not int or not 0 <= value <= MAX_COUNTER:
        raise EvidenceError("Isolation study requires bounded host monotonic timestamps")
    return value


def _broker_bytes(fixtures: tuple[IsolationEnvironment, ...], results: tuple[EthernetServiceResult, ...]) -> bytes:
    _, rows, _ = _collect_rows(tuple(fixture.binding for fixture in fixtures), results)
    return b"".join(_json({
        "completed_ns": row.completed_ns, "port_sequence": row.port_sequence, "payload": row.payload,
        "ingress_frame": row.ingress.hex(), "egress_frame": row.selected_egress.hex(),
    }) for row in rows)


def _frame(value: object, *, empty: bool = False) -> bytes:
    if empty and value == "":
        return b""
    if type(value) is not str or not 2 * ETHERNET_HEADER_BYTES <= len(value) <= 2 * MAX_ETHERNET_FRAME_BYTES:
        raise EvidenceError("Isolation broker artifact contains an invalid frame extent")
    raw = bytes.fromhex(value)
    if raw.hex() != value:
        raise EvidenceError("Isolation broker artifact requires canonical frame encoding")
    return raw


def _replay_broker(
    fixtures: tuple[IsolationEnvironment, ...], raw: bytes, window: tuple[int, int], final_resume: int,
) -> list[dict[str, object]]:
    ports = {_port_key(port): port for fixture in fixtures for port in fixture.ports}
    per_port = {port: [] for port in ports.values()}
    times = {port: [] for port in per_port}
    routers = {fixture.binding.instance_id: EthernetPeerRouter(fixture.binding, fixture.ports) for fixture in fixtures}
    cases = {port: tuple(case for fixture in fixtures for case in fixture.cases if case.ingress == port) for port in per_port}
    lines = raw.splitlines(keepends=True)
    if len(lines) != sum(len(fixture.cases) for fixture in fixtures):
        raise EvidenceError("Isolation broker artifact lacks the exact number of observed controls")
    controls = []
    offset = 0
    for line in lines:
        row = _fields(decode_json_object(line), "isolation broker row", _BROKER_FIELDS)
        payload = row["payload"]
        if type(payload) is not dict:
            raise EvidenceError("Isolation broker row lacks attributed metadata")
        instance, machine = payload.get("environment_id"), payload.get("ingress_machine")
        port = ports.get((instance, machine)) if type(instance) is str and type(machine) is str else None
        if port is None or len(per_port[port]) >= len(cases[port]):
            raise EvidenceError("Isolation broker row differs from its enrolled port sequence")
        completed = _timestamp(row["completed_ns"])
        if not final_resume <= completed < window[1]:
            raise EvidenceError("An isolation broker exchange falls outside the admitted traffic interval")
        ingress, egress = _frame(row["ingress_frame"]), _frame(row["egress_frame"], empty=True)
        replay = routers[port.instance_id].route(port, ingress)
        delivery = None
        if egress:
            if replay is None:
                raise EvidenceError("A denied isolation control contains a recorded broker write")
            delivery = EthernetDelivery(port, replay.egress, replay.decision, replay.kind, egress)
        case = cases[port][len(per_port[port])]
        per_port[port].append(EthernetExchange(port, ingress, delivery))
        times[port].append(completed)
        controls.append({"instance_id": instance, "case": case.name, "ingress_machine": machine,
                         "egress_machine": None if case.egress is None else case.egress.attachment.machine_id,
                         "completed_ns": completed, "broker": {"artifact": _BROKER, "offset": offset, "length": len(line)}})
        offset += len(line)
    results = tuple(EthernetServiceResult(
        fixture.binding.instance_id, "ports-closed", None,
        tuple(EthernetPortCapture(port, tuple(per_port[port]), True, tuple(times[port])) for port in fixture.ports),
        False, *window, fixture.binding.plan.sha256,
    ) for fixture in fixtures)
    groups = tuple((fixture.binding, fixture.ports) for fixture in fixtures)
    verify_isolation_broker_capture(groups, results)
    if _broker_bytes(fixtures, results) != raw:
        raise EvidenceError("Isolation broker metadata differs from the observed frames or their canonical sequence")
    return controls


def _read_enrollment(raw: bytes) -> tuple[tuple[IsolationEnvironment, ...], dict[EthernetPort, ScopedIsolationProbeReceipt]]:
    document = _read_canonical(raw, "isolation packet enrollment", {"version", "ports"})
    templates = isolation_fixture()
    entries = document["ports"]
    if type(entries) is not list or len(entries) != sum(len(template.ports) for template in templates):
        raise EvidenceError("Isolation study requires the complete enrolled port inventory")
    images = {}
    groups = []
    index = 0
    for template in templates:
        ports = []
        for expected in template.ports:
            row = _fields(entries[index], "isolation packet port enrollment", {"port", "image", "eof"})
            index += 1
            port = decode_udp_probe_port(row["port"])
            if row["eof"] is not True or (_port_key(port), port.guest_mac, port.frontend_mac) != (
                _port_key(expected), expected.guest_mac, expected.frontend_mac,
            ):
                raise EvidenceError("Isolation packet port, MACs or stream closure differ from their enrollment")
            images[port] = ScopedIsolationProbeReceipt(**_fields(row["image"], "isolation packet image", _RECEIPT_FIELDS))
            ports.append(port)
        binding = NetworkEnvironmentBindings(template.binding.instance_id, template.binding.plan,
                                             tuple(port.attachment for port in ports))
        groups.append((binding, tuple(ports)))
    if (
        len({image.archive_sha256 for image in images.values()}) != len(images)
        or len({(image.busybox_sha256, image.runtime_manifest_sha256, image.init_sha256) for image in images.values()}) != 1
    ):
        raise EvidenceError("Isolation packet requires distinct images from its common reviewed build")
    return bind_isolation_fixture(tuple(groups)), images


def _read_lifecycle(
    run_id: str, document: dict[str, object], ports: tuple[EthernetPort, ...], window: tuple[int, int],
) -> tuple[str, dict[EthernetPort, NativeQemuExit], int, int, dict[EthernetPort, dict[str, object]]]:
    entries = document["recorded_clean_exits"]
    acks = document["resume_ack_ns"]
    barrier = _timestamp(document["listener_barrier_ns"])
    if type(entries) is not list or type(acks) is not list or len(entries) != len(ports) or len(acks) != len(ports):
        raise EvidenceError("Isolation study lifecycle must cover the full original roster")
    exits = {}
    for raw, port in zip(entries, ports, strict=True):
        row = _fields(raw, "isolation exit", {"owner", "generation"})
        owner = _fields(row["owner"], "isolation exit owner", {"run_id", "boot_id", "member", "launch_id"})
        member = BatchMember(**_fields(owner["member"], "isolation exit member", _MEMBER_FIELDS))
        generation = BatchGeneration(**_fields(row["generation"], "isolation exit generation", {"pid", "start_ticks", "argv_sha256"}))
        exit = NativeQemuExit(BatchOwner(**(owner | {"member": member})), generation)
        if (member.instance_id, member.machine_id) != _port_key(port) or exit.owner.run_id != run_id:
            raise EvidenceError("An isolation exit differs from its enrolled port or run")
        exits[port] = exit
    boots = {exit.owner.boot_id for exit in exits.values()}
    if len(boots) != 1 or any(len(values) != len(ports) for values in (
        {exit.owner.member.domain_uuid for exit in exits.values()}, {exit.owner.launch_id for exit in exits.values()},
        {exit.generation.pid for exit in exits.values()},
    )):
        raise EvidenceError("Isolation study requires one boot and distinct original guests and launches")
    require_native_launches((exit.owner.member, exit.generation) for exit in exits.values())
    listeners = tuple(port for port in ports if port.attachment.machine_id != "sender")
    senders = tuple(port for port in ports if port.attachment.machine_id == "sender")
    previous = window[0]
    for port, raw in zip((*listeners, *senders), acks, strict=True):
        row = _fields(raw, "isolation resume acknowledgment", _MEMBER_FIELDS | {"monotonic_ns"})
        member = BatchMember(**{key: row[key] for key in _MEMBER_FIELDS})
        when = _timestamp(row["monotonic_ns"])
        if (
            exits[port].owner.member != member or not previous <= when < window[1]
            or (port in listeners and when > barrier) or (port in senders and when < barrier)
        ):
            raise EvidenceError("Isolation resume acknowledgment differs from the listener-first barrier")
        previous = when
    samples = {}
    if document["version"] == 3:
        startup = document["listener_startup"]
        if type(startup) is not list or len(startup) != len(listeners):
            raise EvidenceError("Isolation startup samples must cover the exact listener roster")
        last_listener_resume = _timestamp(acks[len(listeners) - 1]["monotonic_ns"])
        for port, raw in zip(listeners, startup, strict=True):
            row = _fields(raw, "isolation listener startup sample", _STARTUP_FIELDS)
            member = BatchMember(**{key: row[key] for key in _MEMBER_FIELDS})
            length, digest = row["length"], row["sha256"]
            if member != exits[port].owner.member:
                raise EvidenceError("An isolation startup sample differs from its original listener")
            if not last_listener_resume <= _timestamp(row["monotonic_ns"]) <= barrier:
                raise EvidenceError("An isolation startup sample is outside the listener barrier")
            if (
                type(length) is not int or not 0 < length <= MAX_ROUTE_PROBE_CONSOLE_BYTES
                or type(digest) is not str or _SHA256.fullmatch(digest) is None
            ):
                raise EvidenceError("An isolation startup prefix has an invalid length or digest")
            samples[port] = row
    return next(iter(boots)), exits, _timestamp(acks[0]["monotonic_ns"]), previous, samples


def _artifact_limits() -> dict[str, int]:
    return {_BROKER: 64 * 1024, _ENROLLMENT: 16 * 1024, **{
        _console_name(port): MAX_ROUTE_PROBE_CONSOLE_BYTES for template in isolation_fixture() for port in template.ports
    }}


def _verify_packet_contents(
    run_id: str, manifest: bytes, read: Callable[[str, int], bytes], require_names: Callable[[set[str]], None],
) -> _VerifiedIsolationStudy:
    experiment_id(run_id)
    if type(manifest) is not bytes or not 0 < len(manifest) <= MAX_ISOLATION_STUDY_MARKER_BYTES:
        raise EvidenceError("Isolation packet completion marker has an invalid extent")
    label = "isolation packet completion marker"
    document = decode_json_object(manifest)
    version = document.get("version")
    if type(version) is not int or version not in (1, 2, 3) or _json(document) != manifest:
        raise EvidenceError(f"Invalid {label} version or encoding")
    _fields(document, label, _MARKER_FIELDS | ({"listener_startup"} if version == 3 else set()))
    if document["scope"] != ISOLATION_STUDY_SCOPE or document["run_id"] != run_id:
        raise EvidenceError("Isolation packet differs from its reserved run or scope")
    start, end = _timestamp(document["window_start_ns"]), _timestamp(document["window_end_ns"])
    if start >= end:
        raise EvidenceError("Isolation packet has an invalid broker window")
    limits = _artifact_limits()
    inventory_data = document["artifacts"]
    measured = version == 2 or (version == 3 and type(inventory_data) is dict and CGROUP_WORKLOAD_ARTIFACT in inventory_data)
    if measured:
        limits[CGROUP_WORKLOAD_ARTIFACT] = MAX_CGROUP_WORKLOAD_BYTES
    inventory = _fields(inventory_data, "isolation packet artifact inventory", set(limits))
    require_names({*limits, _COMPLETE})
    payloads = {name: _read_batch_artifact(read, name, limit, inventory[name]) for name, limit in limits.items()}
    fixtures, images = _read_enrollment(payloads[_ENROLLMENT])
    ports = tuple(port for fixture in fixtures for port in fixture.ports)
    boot_id, exits, first_resume, final_resume, samples = _read_lifecycle(run_id, document, ports, (start, end))
    controls = _replay_broker(fixtures, payloads[_BROKER], (start, end), final_resume)
    consoles = []
    for fixture in fixtures:
        for port in fixture.ports:
            instance, role = _port_key(port)
            image = images[port]
            topology = fixture.binding.plan.sha256
            routes, probe = compile_isolation_probe(instance, role, environment_sha256=topology,
                                                   guest_mac=port.guest_mac.hex(":"), frontend_mac=port.frontend_mac.hex(":"))
            if (image.machine_id, image.environment_sha256, image.routes_sha256, image.isolation_probe_sha256) != (
                role, topology, routes.sha256, probe.sha256,
            ):
                raise EvidenceError("Isolation packet image differs from its enrolled routes or probe")
            artifact = _console_name(port)
            raw_console = payloads[artifact]
            observed = verify_isolation_probe_console(raw_console, routes=routes, probe=probe)
            if port in samples:
                sample = samples[port]
                length = cast(int, sample["length"])
                prefix = raw_console[:length]
                if len(prefix) != length or sha256(prefix).hexdigest() != sample["sha256"]:
                    raise EvidenceError("An isolation startup prefix differs from its stopped console")
                try:
                    started = find_isolation_probe_started(prefix, routes=routes, probe=probe)
                except IsolationProbeConsoleError as exc:
                    raise EvidenceError("An isolation startup prefix contains an unexpected or completed probe record") from exc
                if started is None:
                    raise EvidenceError("An isolation startup prefix lacks complete listener readiness")
            consoles.append({"instance_id": instance, "role": role, "image_sha256": image.archive_sha256,
                             "topology_sha256": topology, "artifact": artifact, "sha256": observed.route.console_sha256,
                             "routes": {"offset": observed.route.offset, "length": observed.route.length},
                             "started": asdict(observed.started), "success": asdict(observed.success)})
    report = {key: value for key, value in document.items() if key != "artifacts"}
    if measured:
        resources = verify_cgroup_workload(
            payloads[CGROUP_WORKLOAD_ARTIFACT], run_id=run_id, boot_id=boot_id,
            guests=tuple(entry.generation for entry in exits.values()),
            domain_initrds={entry.owner.member.domain_uuid: images[port].archive_sha256 for port, entry in exits.items()},
            broker_window=(start, end), first_resume_ns=first_resume, expected_scope=ISOLATION_CGROUP_WORKLOAD_SCOPE,
        )
        _require_workload_console_limit(resources, max(len(payloads[_console_name(port)]) for port in ports))
        report["workload_resources"] = resources
    report.update(manifest_sha256=sha256(manifest).hexdigest(), boot_id=boot_id, controls=controls, consoles=consoles)
    return _VerifiedIsolationStudy(report, payloads, manifest)


def _verify_packet(
    run_id: str, manifest: bytes, read: Callable[[str, int], bytes], require_names: Callable[[set[str]], None],
) -> dict[str, object]:
    return _verify_packet_contents(run_id, manifest, read, require_names).report


def _prepare_packet(
    run_id: str, groups: tuple[NativeIsolationEnvironment, ...], result: NativeIsolationStudyResult,
) -> tuple[dict[str, bytes], bytes]:
    from .qemu_isolation_study import NativeIsolationEnvironment, NativeIsolationListenerStartup, NativeIsolationStudyResult

    if type(result) is not NativeIsolationStudyResult or result.run_id != run_id or type(groups) is not tuple or any(
        type(group) is not NativeIsolationEnvironment for group in groups
    ):
        raise EvidenceError("Isolation study result differs from its enrolled run")
    bindings = tuple((group.environment, tuple(guest.guest.port for guest in group.guests)) for group in groups)
    fixtures = bind_isolation_fixture(bindings)
    start, end = verify_isolation_broker_capture(bindings, result.captures)
    guests = {guest.guest.port: guest for group in groups for guest in group.guests}
    ports = tuple(port for fixture in fixtures for port in fixture.ports)
    if (
        type(result.consoles) is not tuple or len(result.consoles) != len(ports)
        or any(type(row) is not tuple or len(row) != 2 or type(row[0]) is not EthernetPort or type(row[1]) is not bytes
               for row in result.consoles)
        or type(result.exits) is not tuple or len(result.exits) != len(ports)
        or any(type(exit) is not NativeQemuExit or type(exit.owner) is not BatchOwner or type(exit.generation) is not BatchGeneration
               for exit in result.exits)
        or type(result.resume_ack_ns) is not tuple or len(result.resume_ack_ns) != len(ports)
        or any(type(row) is not tuple or len(row) != 2 or type(row[0]) is not BatchMember for row in result.resume_ack_ns)
    ):
        raise EvidenceError("Isolation study requires typed native exit, console and resume observations")
    consoles = dict(result.consoles)
    exits = {(exit.owner.member.instance_id, exit.owner.member.machine_id): exit for exit in result.exits}
    if consoles.keys() != set(ports) or (
        set(exits) != {_port_key(port) for port in ports}
        or any(exits[_port_key(port)].owner.member != guests[port].member for port in ports)
    ):
        raise EvidenceError("Isolation study requires the original guest roster and stopped consoles")
    payloads = {
        _ENROLLMENT: _json({"version": 1, "ports": [
            {"port": udp_probe_port_document(port), "image": guests[port].image.to_dict(), "eof": True} for port in ports
        ]}),
        _BROKER: _broker_bytes(fixtures, result.captures),
        **{_console_name(port): consoles[port] for port in ports},
    }
    if result.workload is not None:
        payloads[CGROUP_WORKLOAD_ARTIFACT] = encode_cgroup_workload(result.workload)
    startup = result.listener_startup
    version = 2 if result.workload is not None else 1
    extra = {}
    if startup is not None:
        if type(startup) is not tuple or len(startup) != sum(port.attachment.machine_id != "sender" for port in ports) or any(
            type(sample) is not NativeIsolationListenerStartup or type(sample.member) is not BatchMember
            or type(sample.prefix) is not bytes or not 0 < len(sample.prefix) <= MAX_ROUTE_PROBE_CONSOLE_BYTES
            for sample in startup
        ):
            raise EvidenceError("Isolation study requires typed startup observations for all listeners")
        version = 3
        extra["listener_startup"] = [
            {**asdict(sample.member), "monotonic_ns": _timestamp(sample.monotonic_ns),
             "length": len(sample.prefix), "sha256": sha256(sample.prefix).hexdigest()} for sample in startup
        ]
    marker = _json({"version": version, "scope": ISOLATION_STUDY_SCOPE, "run_id": run_id,
                    "window_start_ns": start, "window_end_ns": end, "listener_barrier_ns": result.listener_barrier_ns,
                    "resume_ack_ns": [{**asdict(member), "monotonic_ns": when} for member, when in result.resume_ack_ns],
                    "recorded_clean_exits": [asdict(exits[_port_key(port)]) for port in ports],
                    "artifacts": {name: {"size_bytes": len(raw), "sha256": sha256(raw).hexdigest()}
                                  for name, raw in payloads.items()}, **extra})
    if len(marker) > MAX_ISOLATION_STUDY_MARKER_BYTES:
        raise EvidenceError("Isolation packet completion marker exceeds its byte limit")
    return payloads, marker


def open_isolation_study_output(root: Path, *, owner_uid: int, run_id: str) -> AbstractContextManager[_UdpProbePacketOutput]:
    """Reserve a fresh packet in the operator's protected native output root."""
    return open_udp_probe_packet_output(root, owner_uid=owner_uid, run_id=run_id)


def publish_isolation_study_packet(
    output: _UdpProbePacketOutput, groups: tuple[NativeIsolationEnvironment, ...], result: NativeIsolationStudyResult,
    *, bind_publication: Callable[[str, int, int], None] | None = None, budget: Budget | None = None,
) -> dict[str, object]:
    """Replay original observations and publish one packet after managed retirement."""
    if type(output) is not _UdpProbePacketOutput:
        raise EvidenceError("Isolation study requires an anchored native packet output")
    if bind_publication is not None and not callable(bind_publication):
        raise EvidenceError("Isolation study publication binding must be callable")
    run_id = output._claim_publication()
    if budget is not None:
        _require_publication_budget(budget, run_id, label="Isolation study")
        budget.check()
    payloads, manifest = _prepare_packet(run_id, groups, result)

    def require_inventory(names: set[str]) -> None:
        if names != {*payloads, _COMPLETE}:
            raise EvidenceError("Isolation packet publication requires its exact artifact inventory")

    report = _verify_packet(run_id, manifest, lambda name, limit: payloads[name][:limit], require_inventory)
    if budget is not None:
        budget.check()
    if bind_publication is not None:
        device, inode = output._publication_identity()
        if budget is not None:
            budget.check()
        bind_publication(sha256(manifest).hexdigest(), device, inode)
    output._publish_prepared(payloads, manifest, check_budget=budget.check if budget is not None else None)
    return report


def resume_isolation_study_packet(
    root: Path, *, owner_uid: int, run_id: str, manifest_sha256: str,
    directory_device: int, directory_inode: int, budget: Budget,
) -> dict[str, object]:
    """Recover a complete original packet in the private directory pinned by the journal.

    The caller holds the original deployment lease and excludes other writers.
    """
    def verify(manifest: bytes, read: Callable[[str, int], bytes], require_names: Callable[[set[str]], None]) -> dict[str, object]:
        return _verify_packet(run_id, manifest, read, require_names)

    return _resume_native_packet(
        root, owner_uid=owner_uid, run_id=run_id, manifest_sha256=manifest_sha256, directory_device=directory_device,
        directory_inode=directory_inode, budget=budget, label="Isolation study",
        marker_limit=MAX_ISOLATION_STUDY_MARKER_BYTES, verify=verify,
    )


def _read_verified_isolation_study(
    directory: Path, *, expected_manifest_sha256: str | None = None,
) -> _VerifiedIsolationStudy:
    try:
        if expected_manifest_sha256 is not None and (
            type(expected_manifest_sha256) is not str or _SHA256.fullmatch(expected_manifest_sha256) is None
        ):
            raise IsolationStudySelectionError("Isolation packet pin requires a lowercase manifest SHA-256")
        path = directory.absolute()
        run_id = experiment_id(path.name)
        initial = path.lstat()
        if path.resolve(strict=True) != path or not stat.S_ISDIR(initial.st_mode) or (
            getattr(initial, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise EvidenceError("Isolation packet must be an ordinary directory")

        def require_names(allowed: set[str]) -> None:
            with os.scandir(path) as entries:
                if _known_names(entries, allowed) != allowed:
                    raise EvidenceError("Isolation packet is incomplete")

        marker = path / _COMPLETE
        manifest = _read_file(marker, MAX_ISOLATION_STUDY_MARKER_BYTES, "isolation packet completion marker")
        if expected_manifest_sha256 is not None and sha256(manifest).hexdigest() != expected_manifest_sha256:
            raise IsolationStudyManifestMismatch("Isolation packet differs from its recorded manifest SHA-256.")
        verified = _verify_packet_contents(run_id, manifest, lambda name, limit: _read_file(path / name, limit, name), require_names)
        if (
            boot._state(path.lstat(), exact=True) != boot._state(initial, exact=True) or path.resolve(strict=True) != path
            or _read_file(marker, MAX_ISOLATION_STUDY_MARKER_BYTES, "isolation packet completion marker") != manifest
        ):
            raise EvidenceError("Isolation packet changed during verification")
        return verified
    except EvidenceError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise EvidenceError("Could not verify the retained isolation packet") from exc


def verify_isolation_study_packet(directory: Path, *, expected_manifest_sha256: str | None = None) -> dict[str, object]:
    """Verify the packet and return original broker and console byte locators."""
    return _read_verified_isolation_study(directory, expected_manifest_sha256=expected_manifest_sha256).report


def inspect_isolation_study_artifact(
    directory: Path, *, manifest_sha256: str, kind: str, instance_id: str | None = None,
    case: str | None = None, role: str | None = None, phase: str | None = None,
) -> dict[str, object]:
    """Return a fixed original byte range from the manifest-pinned verification pass."""
    selection = _IsolationArtifactSelection(kind, manifest_sha256, instance_id, case, role, phase)
    verified = _read_verified_isolation_study(directory, expected_manifest_sha256=manifest_sha256)
    return verified.inspect_artifact(selection)
