# SPDX-License-Identifier: GPL-3.0-or-later
"""Durable native UDP probe packets and offline verification of their retained bytes."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import os
from pathlib import Path
import re
import stat
from typing import TYPE_CHECKING

from . import boot_artifacts as boot
from .config import MAX_CONFIG_BYTES, decode_json_object
from .controller import Budget
from .ethernet_broker_evidence import _collect_rows
from .events import MAX_COUNTER
from .evidence_manifest import EvidenceError, _fields, canonical_json, experiment_id
from .guest_route_enrollment import compile_scoped_guest_routes
from .linux_file_publication import rename_noreplace
from .native_workload_profile import require_distinct_guest_arguments
from .network_attribution import NetworkEnvironmentBindings
from .network_dns_port import respond_to_dns_frame
from .network_environment import validate_network_environment
from .network_ethernet import MAX_FRAMES_PER_PORT, EthernetPort
from .network_frames import (
    ETHERNET_HEADER_BYTES, MAX_ETHERNET_FRAME_BYTES, ArpRequest, UdpFrame, decode_network_frame, decode_tcp_frame,
)
from .network_peer_port import EthernetPeerRouter
from .network_policy import NetworkPolicy
from .network_tcp_service import TcpServicePort
from .qemu_batch_journal import BatchGeneration, BatchMember, BatchOwner
from .qemu_native_launcher import NativeQemuExit
from .scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES
from .udp_peer_probe_capture import project_udp_peer_probe_trace
from .udp_peer_probe_console import UdpPeerProbeStarted, find_udp_peer_receiver_started
from .udp_peer_probe_enrollment import compile_udp_peer_probe
from .udp_peer_probe_evidence import UdpPeerProbeEvidence, verify_udp_peer_probe_evidence
from .udp_peer_probe_files import _read_file, udp_peer_probe_capture_enrollment
from .udp_peer_probe_trace import (
    MAX_UDP_PEER_TRACE_BYTES, UdpProbeTraceRecord, _decode_hex, decode_udp_probe_port, encode_udp_peer_probe_trace,
)

if TYPE_CHECKING:
    from .qemu_udp_peer_qualification import NativeUdpProbeResult


_SCOPE = "retained-native-udp-peer-probe"
_COMPLETE = "complete.json"
_PENDING = "complete.pending"
_MAX_COMPLETE_BYTES = 4096
_BROKER_VERSION = 2
_ROLES = ("sender", "receiver")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_LIMITS = {
    "topology.json": MAX_CONFIG_BYTES,
    "ports.json": 4096,
    "sender.raw": MAX_ROUTE_PROBE_CONSOLE_BYTES,
    "receiver.raw": MAX_ROUTE_PROBE_CONSOLE_BYTES,
    "receiver-startup.raw": MAX_ROUTE_PROBE_CONSOLE_BYTES,
    "broker.jsonl": MAX_UDP_PEER_TRACE_BYTES,
    "broker-observations.json": 4 * 1024 * 1024,
    "exits.json": 4096,
}


def _json(value: object) -> bytes:
    return canonical_json(value) + b"\n"


def _read_canonical(raw: bytes, label: str, fields: set[str], *, versions: tuple[int, ...] = (1,)) -> dict[str, object]:
    document = _fields(decode_json_object(raw), label, fields)
    if type(document.get("version")) is not int or document["version"] not in versions or _json(document) != raw:
        raise EvidenceError(f"Invalid {label} version or encoding")
    return document


def _broker_document(
    environment: NetworkEnvironmentBindings, ports: dict[str, EthernetPort], result: NativeUdpProbeResult,
) -> dict[str, object]:
    capture = result.broker_capture
    if project_udp_peer_probe_trace(capture, environment=environment, **ports) != result.broker_trace:
        raise EvidenceError("The UDP trace differs from the retained broker capture")
    _collect_rows((environment,), (capture,))
    roles = {port: role for role, port in ports.items()}
    captures = []
    for port_capture in capture.captures:
        rows = []
        for exchange, completed_ns in zip(port_capture.exchanges, port_capture.completed_ns, strict=True):
            if exchange.impairment is not None:
                raise EvidenceError("An unshaped UDP probe has an unexpected impairment observation")
            delivery = exchange.delivery
            rows.append({
                "completed_ns": completed_ns, "ingress_frame": exchange.ingress_frame.hex(),
                "write": None if delivery is None else {
                    "role": roles[delivery.egress], "kind": delivery.kind, "frame": delivery.frame.hex(),
                },
            })
        captures.append({"role": roles[port_capture.port], "eof": port_capture.eof, "exchanges": rows})
    return {
        "version": _BROKER_VERSION, "instance_id": capture.instance_id, "environment_sha256": capture.environment_sha256,
        "window_start_ns": capture.window_start_ns, "window_end_ns": capture.window_end_ns,
        "reason": capture.reason, "cleanup_failed": capture.cleanup_failed, "trigger_port": None, "captures": captures,
    }


def _frame(value: object) -> bytes:
    return _decode_hex(value, ETHERNET_HEADER_BYTES, MAX_ETHERNET_FRAME_BYTES)


def _trace_from_broker(raw: bytes, environment: NetworkEnvironmentBindings, ports: dict[str, EthernetPort]) -> bytes:
    data = _read_canonical(raw, "UDP broker observations", {
        "version", "instance_id", "environment_sha256", "window_start_ns", "window_end_ns", "reason",
        "cleanup_failed", "trigger_port", "captures",
    }, versions=(1, _BROKER_VERSION))
    start, end, captures = data["window_start_ns"], data["window_end_ns"], data["captures"]
    if (
        (data["instance_id"], data["environment_sha256"]) != (environment.instance_id, environment.plan.sha256)
        or data["reason"] != "ports-closed" or data["cleanup_failed"] is not False or data["trigger_port"] is not None
        or type(start) is not int or type(end) is not int or not 0 <= start < end <= MAX_COUNTER
        or type(captures) is not list or len(captures) != len(_ROLES)
    ):
        raise EvidenceError("The broker observations do not describe the completed enrolled UDP capture")

    # Version 1 used the complete broker. Its peer ARP could also follow TCP grants.
    legacy = data["version"] == 1
    router = EthernetPeerRouter(environment, tuple(ports.values()), tcp_peers=legacy)
    policy = NetworkPolicy((environment,))
    roles = {port: role for role, port in ports.items()}
    selected: dict[str, list[UdpProbeTraceRecord]] = {}
    for entry in captures:
        capture = _fields(entry, "UDP broker port", {"role", "eof", "exchanges"})
        role, exchanges = capture["role"], capture["exchanges"]
        if (
            type(role) is not str or role not in ports or role in selected or capture["eof"] is not True
            or type(exchanges) is not list or len(exchanges) > MAX_FRAMES_PER_PORT
        ):
            raise EvidenceError("The broker observations have an invalid port or extent")
        ingress_port = ports[role]
        tcp_service = TcpServicePort(policy, ingress_port) if legacy else None
        selected[role] = []
        previous = start
        for item in exchanges:
            row = _fields(item, "UDP broker exchange", {"completed_ns", "ingress_frame", "write"})
            completed = row["completed_ns"]
            if type(completed) is not int or not previous <= completed < end:
                raise EvidenceError("A broker completion time is outside its port order or capture window")
            previous = completed
            ingress = _frame(row["ingress_frame"])
            if legacy and decode_tcp_frame(ingress) is not None:
                raise EvidenceError("A legacy UDP capture includes TCP traffic without replayable flow order")
            observed = decode_network_frame(ingress)
            peer = router.route(ingress_port, ingress)
            reply = peer if peer is not None else respond_to_dns_frame(policy, ingress_port, ingress)
            if reply is None and tcp_service is not None and isinstance(observed, ArpRequest):
                reply = tcp_service.arp_reply(observed)
            egress = peer.egress if peer is not None else ingress_port
            write = None if reply is None else {"role": roles[egress], "kind": reply.kind, "frame": reply.frame.hex()}
            if row["write"] != write:
                raise EvidenceError("A recorded broker write differs from the enrolled frame policy")
            if isinstance(observed, UdpFrame):
                selected[role].append(UdpProbeTraceRecord(
                    ingress_port, ingress, egress if reply is not None else None, reply.frame if reply is not None else None,
                ))
    if len(selected["sender"]) != 1 or len(selected["receiver"]) != 2:
        raise EvidenceError("The probe requires exactly one sender UDP observation and two receiver observations")
    return encode_udp_peer_probe_trace(tuple(selected["sender"] + selected["receiver"]))


def _exit_documents(
    exits: tuple[NativeQemuExit, ...], run_id: str, ports: dict[str, EthernetPort],
) -> dict[str, object]:
    if (
        type(exits) is not tuple or len(exits) != len(_ROLES)
        or any(type(item) is not NativeQemuExit or type(item.owner) is not BatchOwner
               or type(item.generation) is not BatchGeneration for item in exits)
    ):
        raise EvidenceError("The UDP packet requires original native exit receipts for both guests")
    by_machine = {(item.owner.member.instance_id, item.owner.member.machine_id): item for item in exits}
    selected = tuple(by_machine.get((port.instance_id, port.attachment.machine_id)) for port in ports.values())
    if (
        any(item is None for item in selected) or len(by_machine) != len(_ROLES)
        or {item.owner.run_id for item in exits} != {run_id} or len({item.owner.boot_id for item in exits}) != 1
        or len({item.owner.member.domain_uuid for item in exits}) != len(_ROLES)
        or len({item.owner.launch_id for item in exits}) != len(_ROLES)
        or len({item.generation.pid for item in exits}) != len(_ROLES)
    ):
        raise EvidenceError("The native exit receipts differ from the enrolled run or guest identities")
    require_distinct_guest_arguments(item.generation for item in exits)
    return {"version": 1, "run_id": run_id, "exit_status": 0,
            "exits": [{"role": role, **asdict(item)} for role, item in zip(ports, selected, strict=True)]}


def _read_exits(raw: bytes, run_id: str, ports: dict[str, EthernetPort]) -> dict[str, object]:
    document = _read_canonical(raw, "native exits", {"version", "run_id", "exit_status", "exits"})
    entries = document["exits"]
    if type(entries) is not list or len(entries) != len(_ROLES):
        raise EvidenceError("The native receipt requires both recorded exits")
    receipts = []
    for entry in entries:
        row = _fields(entry, "native exit", {"role", "owner", "generation"})
        owner = _fields(row["owner"], "native exit owner", {"run_id", "boot_id", "member", "launch_id"})
        member = _fields(owner["member"], "native exit member", {"instance_id", "machine_id", "domain_uuid"})
        generation = _fields(row["generation"], "native exit generation", {"pid", "start_ticks", "argv_sha256"})
        receipts.append(NativeQemuExit(BatchOwner(**(owner | {"member": BatchMember(**member)})), BatchGeneration(**generation)))
    expected = _exit_documents(tuple(receipts), run_id, ports)
    if raw != _json(expected):
        raise EvidenceError("The native exit assignments or run differ from their enrollment")
    return expected


def _verify_observations(
    payloads: dict[str, bytes], run_id: str,
) -> tuple[UdpPeerProbeEvidence, UdpPeerProbeStarted, dict[str, object]]:
    plan = validate_network_environment(decode_json_object(payloads["topology.json"]))
    if plan.canonical_json != payloads["topology.json"]:
        raise EvidenceError("The UDP packet requires the canonical topology bytes")
    enrollment = _read_canonical(
        payloads["ports.json"], "UDP port enrollment", {"version", "environment_sha256", *_ROLES}, versions=(1, 2),
    )
    tagged = enrollment["version"] == 2
    ports = {role: decode_udp_probe_port(enrollment[role]) for role in _ROLES}
    sender, receiver = ports["sender"], ports["receiver"]
    environment = NetworkEnvironmentBindings(sender.instance_id, plan, (sender.attachment, receiver.attachment))
    if payloads["ports.json"] != _json(udp_peer_probe_capture_enrollment(environment, **ports, tagged=tagged)):
        raise EvidenceError("The UDP packet ports differ from the retained topology")
    trace = payloads["broker.jsonl"]
    if _trace_from_broker(payloads["broker-observations.json"], environment, ports) != trace:
        raise EvidenceError("The saved UDP trace differs from the full broker observations")
    receiver_console, prefix = payloads["receiver.raw"], payloads["receiver-startup.raw"]
    if not receiver_console.startswith(prefix):
        raise EvidenceError("The stopped receiver console differs from the startup prefix")
    sender_id, receiver_id = sender.attachment.machine_id, receiver.attachment.machine_id
    _, probe = compile_udp_peer_probe(
        plan, sender=sender_id, receiver=receiver_id, sender_mac=sender.guest_mac.hex(":"),
        receiver_mac=receiver.guest_mac.hex(":"), instance_id=environment.instance_id if tagged else None,
    )
    routes = compile_scoped_guest_routes(plan, receiver_id, receiver.guest_mac.hex(":"))
    started = find_udp_peer_receiver_started(prefix, routes=routes, probe=probe)
    if started is None:
        raise EvidenceError("The UDP packet lacks the complete receiver startup record")
    evidence = verify_udp_peer_probe_evidence(
        environment, sender=sender, receiver=receiver,
        sender_console=payloads["sender.raw"], receiver_console=receiver_console, broker_trace=trace,
        tagged=tagged,
    )
    return evidence, started, _read_exits(payloads["exits.json"], run_id, ports)


def _report(
    manifest: bytes, run_id: str, evidence: UdpPeerProbeEvidence, started: UdpPeerProbeStarted, exits: dict[str, object],
) -> dict[str, object]:
    return {"version": 1, "scope": _SCOPE, "run_id": run_id, "manifest_sha256": sha256(manifest).hexdigest(),
            **evidence.to_dict(), "receiver_started": asdict(started), "recorded_clean_exits": exits["exits"]}


def _prepare_packet(
    run_id: str, environment: NetworkEnvironmentBindings, sender: EthernetPort, receiver: EthernetPort,
    result: NativeUdpProbeResult,
) -> tuple[dict[str, bytes], bytes, dict[str, object]]:
    from .qemu_udp_peer_qualification import NativeUdpProbeResult

    if type(result) is not NativeUdpProbeResult or result.run_id != run_id:
        raise EvidenceError("The native UDP result differs from the reserved packet run")
    ports = {"sender": sender, "receiver": receiver}
    tagged = result.evidence.traffic_tag_sha256 is not None
    payloads = {
        "topology.json": environment.plan.canonical_json,
        "ports.json": _json(udp_peer_probe_capture_enrollment(environment, **ports, tagged=tagged)),
        "sender.raw": result.sender_console, "receiver.raw": result.receiver_console,
        "receiver-startup.raw": result.receiver_startup_prefix, "broker.jsonl": result.broker_trace,
        "broker-observations.json": _json(_broker_document(environment, ports, result)),
        "exits.json": _json(_exit_documents(result.exits, run_id, ports)),
    }
    if any(type(raw) is not bytes or not 0 < len(raw) <= _LIMITS[name] for name, raw in payloads.items()):
        raise EvidenceError("A UDP packet artifact is empty, invalid, or exceeds its byte limit")
    evidence, started, exits = _verify_observations(payloads, run_id)
    if evidence != result.evidence or started != result.receiver_started:
        raise EvidenceError("The retained UDP bytes differ from the original verification receipts")
    manifest = _json({"version": 1, "scope": _SCOPE, "run_id": run_id, "artifacts": {
        name: {"size_bytes": len(raw), "sha256": sha256(raw).hexdigest()} for name, raw in payloads.items()
    }})
    return payloads, manifest, _report(manifest, run_id, evidence, started, exits)


def _known_names(entries: Iterator[os.DirEntry[str]], allowed: set[str]) -> set[str]:
    actual: set[str] = set()
    for entry in entries:
        if entry.name not in allowed or entry.name in actual:
            raise EvidenceError("The UDP packet directory has unexpected entries")
        actual.add(entry.name)
    return actual


def _write_new(directory_fd: int, file_flags: int, name: str, raw: bytes, uid: int) -> os.stat_result:
    descriptor = os.open(name, (file_flags & ~os.O_ACCMODE) | os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600, dir_fd=directory_fd)
    try:
        initial = os.fstat(descriptor)
        if (
            not stat.S_ISREG(initial.st_mode) or stat.S_IMODE(initial.st_mode) != 0o600 or initial.st_uid != uid
            or initial.st_nlink != 1 or initial.st_size != 0 or initial.st_dev != os.fstat(directory_fd).st_dev
        ):
            raise EvidenceError("A new UDP packet artifact is outside the private output policy")
        pending = memoryview(raw)
        while pending:
            written = os.write(descriptor, pending)
            if not 0 < written <= len(pending):
                raise EvidenceError("A UDP packet artifact could not be written completely")
            pending = pending[written:]
        os.fsync(descriptor)
        final = os.fstat(descriptor)
        if (
            boot._identity(initial) != boot._identity(final) or final.st_nlink != 1 or final.st_size != len(raw)
            or boot._state(boot._entry_stat(name, directory_fd), exact=True) != boot._state(final, exact=True)
        ):
            raise EvidenceError("A UDP packet artifact changed during publication")
        return final
    finally:
        os.close(descriptor)


def _install_completion_marker(directory_fd: int) -> None:
    rename_noreplace(directory_fd, _PENDING, _COMPLETE)


class _UdpProbePacketOutput:
    def __init__(self, chain: list[boot._Directory], uid: int, run_id: str, flags: tuple[int, int]) -> None:
        self._chain, self._uid, self._run_id, self._flags = chain, uid, run_id, flags
        self._active = True
        self._attempted = False

    def _recheck(self) -> None:
        if not self._active or os.geteuid() != self._uid:
            raise EvidenceError("The native UDP packet output scope is no longer held by its owner")
        boot._check_chain(self._chain)

    def _require_names(self, expected: set[str]) -> None:
        directory = self._chain[-1].fd
        scan = os.open(".", self._flags[0], dir_fd=directory)
        try:
            with os.scandir(scan) as entries:
                if _known_names(entries, expected) != expected:
                    raise EvidenceError("The UDP packet directory has missing entries")
        finally:
            os.close(scan)

    def publish(
        self, environment: NetworkEnvironmentBindings, *, sender: EthernetPort, receiver: EthernetPort,
        result: NativeUdpProbeResult, bind_publication: Callable[[str, int, int], None] | None = None,
        budget: Budget | None = None,
    ) -> dict[str, object]:
        """Write the original packet once and install a canonical completion marker."""
        if bind_publication is not None and not callable(bind_publication):
            raise EvidenceError("UDP probe publication binding must be callable")
        run_id = self._claim_publication()
        if budget is not None:
            from .native_packet_publication import _require_publication_budget

            _require_publication_budget(budget, run_id, label="UDP probe")
            budget.check()
        payloads, manifest, report = _prepare_packet(run_id, environment, sender, receiver, result)
        if budget is not None:
            budget.check()
        if bind_publication is not None:
            device, inode = self._publication_identity()
            if budget is not None:
                budget.check()
            bind_publication(sha256(manifest).hexdigest(), device, inode)
        self._publish_prepared(payloads, manifest, check_budget=budget.check if budget is not None else None)
        return report

    def _claim_publication(self) -> str:
        self._recheck()
        if self._attempted:
            raise EvidenceError("The native UDP packet has already attempted publication")
        self._attempted = True
        return self._run_id

    def _publication_identity(self) -> tuple[int, int]:
        self._recheck()
        self._require_names(set())
        info = os.fstat(self._chain[-1].fd)
        return info.st_dev, info.st_ino

    def _publish_prepared(
        self, payloads: dict[str, bytes], manifest: bytes, *, check_budget: Callable[[], None] | None = None,
    ) -> None:
        self._recheck()
        if not self._attempted or any(
            name in (_COMPLETE, _PENDING) or re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)+", name) is None
            for name in payloads
        ):
            raise EvidenceError("The UDP packet requires prepared direct artifact names")
        directory = self._chain[-1].fd
        file_flags = self._flags[1]
        self._require_names(set())
        written = {}
        for name, raw in payloads.items():
            if check_budget is not None:
                check_budget()
            written[name] = _write_new(directory, file_flags, name, raw, self._uid)
        os.fsync(directory)
        if check_budget is not None:
            check_budget()
        marker = _write_new(directory, file_flags, _PENDING, manifest, self._uid)
        os.fsync(directory)
        self._recheck()
        self._require_names({*written, _PENDING})
        for name, expected in {**written, _PENDING: marker}.items():
            if boot._state(boot._entry_stat(name, directory), exact=True) != boot._state(expected, exact=True):
                raise EvidenceError("The UDP packet changed before installing its completion marker")
        if check_budget is not None:
            check_budget()
        _install_completion_marker(directory)
        os.fsync(directory)
        self._recheck()
        final = boot._entry_stat(_COMPLETE, directory)
        if (
            boot._identity(final) != boot._identity(marker) or final.st_nlink != 1
            or final.st_mtime_ns != marker.st_mtime_ns or final.st_size != len(manifest)
        ):
            raise EvidenceError("The UDP packet completion marker changed during publication")
        self._require_names({*written, _COMPLETE})


@contextmanager
def open_udp_probe_packet_output(root: Path, *, owner_uid: int, run_id: str) -> Iterator[_UdpProbePacketOutput]:
    """Reserve a fresh Linux output directory without overwriting prior packets.

    Use private operator-owned local storage with directory fsync and atomic
    no-replace rename. The operator excludes other writers to the reserved directory.
    """
    experiment_id(run_id)
    if not isinstance(root, Path) or not boot._canonical_path(root.as_posix()) or not boot._valid_uid(owner_uid):
        raise EvidenceError("Native UDP output requires a canonical absolute Linux path and exact numeric owner")
    with ExitStack() as stack:
        try:
            flags = boot._linux_flags()
            if os.geteuid() != owner_uid:
                raise EvidenceError("Native UDP output must be owned by the calling account")
            chain = boot._directory_chain(root.as_posix(), owner_uid, flags[0], stack)
            anchor = chain[-1]
            if stat.S_IMODE(anchor.initial.st_mode) != 0o700:
                raise EvidenceError("Native UDP output root must have private 0700 permissions")
            chain[-1] = replace(anchor, private=False)
            boot._check_chain(chain)
            os.mkdir(run_id, mode=0o700, dir_fd=anchor.fd)
            initial = boot._entry_stat(run_id, anchor.fd)
            descriptor = os.open(run_id, flags[0], dir_fd=anchor.fd)
            stack.callback(os.close, descriptor)
            if (
                not stat.S_ISDIR(initial.st_mode) or stat.S_IMODE(initial.st_mode) != 0o700
                or initial.st_uid != owner_uid or initial.st_dev != anchor.initial.st_dev
                or boot._identity(os.fstat(descriptor)) != boot._identity(initial)
            ):
                raise EvidenceError("The new UDP packet directory differs from its private output policy")
            chain.append(boot._Directory(run_id, anchor.fd, descriptor, initial, False))
            boot._check_chain(chain)
            os.fsync(anchor.fd)
        except boot.BootArtifactError as exc:
            raise EvidenceError("Could not anchor the protected Linux UDP packet output") from exc
        output = _UdpProbePacketOutput(chain, owner_uid, run_id, flags)
        try:
            yield output
        finally:
            output._active = False


@dataclass(frozen=True, slots=True)
class _VerifiedUdpProbePacket:
    report: dict[str, object]
    evidence: UdpPeerProbeEvidence
    broker_trace: bytes


def _verify_udp_packet_contents(
    run_id: str, manifest: bytes, *, read: Callable[[str, int], bytes],
    require_names: Callable[[set[str]], None],
) -> _VerifiedUdpProbePacket:
    experiment_id(run_id)
    if type(manifest) is not bytes or not 0 < len(manifest) <= _MAX_COMPLETE_BYTES:
        raise EvidenceError("The UDP packet complete marker has an invalid size")
    require_names({*_LIMITS, _COMPLETE})
    document = _read_canonical(manifest, "UDP packet complete marker", {"version", "scope", "run_id", "artifacts"})
    if document["scope"] != _SCOPE or document["run_id"] != run_id:
        raise EvidenceError("The UDP packet marker differs from its reserved run or scope")
    records = _fields(document["artifacts"], "UDP packet artifact inventory", set(_LIMITS))
    payloads = {}
    for name, limit in _LIMITS.items():
        record = _fields(records[name], "UDP packet artifact digest", {"size_bytes", "sha256"})
        size, digest = record["size_bytes"], record["sha256"]
        if type(size) is not int or not 0 < size <= limit or type(digest) is not str or not _SHA256.fullmatch(digest):
            raise EvidenceError("A UDP packet artifact has an invalid size or digest")
        raw = read(name, size)
        if len(raw) != size or sha256(raw).hexdigest() != digest:
            raise EvidenceError("A UDP packet artifact failed integrity verification")
        payloads[name] = raw
    evidence, started, exits = _verify_observations(payloads, run_id)
    return _VerifiedUdpProbePacket(_report(manifest, run_id, evidence, started, exits), evidence, payloads["broker.jsonl"])


def _read_verified_udp_probe_packet(directory: Path) -> _VerifiedUdpProbePacket:
    """Keep the verified report and the exact broker bytes from one read.

    Keep the packet and its ancestors under trusted reader control. The
    result covers the retained bytes and recorded receipts.
    """
    try:
        path = directory.absolute()
        run_id = experiment_id(path.name)
        declared = path.lstat()
        if (
            path.resolve(strict=True) != path or not stat.S_ISDIR(declared.st_mode)
            or getattr(declared, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise EvidenceError("The UDP packet must be an ordinary directory")
        with os.scandir(path) as entries:
            names = _known_names(entries, {*_LIMITS, _COMPLETE})
        if _COMPLETE not in names:
            raise EvidenceError("The UDP packet is incomplete")

        def require_names(allowed: set[str]) -> None:
            if names != allowed:
                raise EvidenceError("The UDP packet is incomplete")

        marker = path / _COMPLETE
        manifest = _read_file(marker, _MAX_COMPLETE_BYTES, "UDP packet complete marker")
        verified = _verify_udp_packet_contents(
            run_id, manifest, read=lambda name, limit: _read_file(path / name, limit, name), require_names=require_names,
        )
        if (
            boot._state(path.lstat(), exact=True) != boot._state(declared, exact=True)
            or path.resolve(strict=True) != path or _read_file(marker, _MAX_COMPLETE_BYTES, "UDP packet complete marker") != manifest
        ):
            raise EvidenceError("The UDP packet changed during verification")
        return verified
    except EvidenceError:
        raise
    except (OSError, ValueError, RuntimeError) as exc:
        raise EvidenceError("Could not verify the retained UDP probe packet") from exc


def verify_udp_probe_packet(directory: Path) -> dict[str, object]:
    """Verify a retained packet and replay its observed UDP evidence offline."""
    return _read_verified_udp_probe_packet(directory).report


def resume_udp_probe_packet(
    root: Path, *, owner_uid: int, run_id: str, manifest_sha256: str,
    directory_device: int, directory_inode: int, budget: Budget,
) -> dict[str, object]:
    """Recover a fully staged single probe under its original publication pin."""
    from .native_packet_publication import _resume_native_packet

    def verify(manifest: bytes, read: Callable[[str, int], bytes], require_names: Callable[[set[str]], None]) -> dict[str, object]:
        return _verify_udp_packet_contents(run_id, manifest, read=read, require_names=require_names).report

    return _resume_native_packet(
        root, owner_uid=owner_uid, run_id=run_id, manifest_sha256=manifest_sha256, directory_device=directory_device,
        directory_inode=directory_inode, budget=budget, label="UDP probe", marker_limit=_MAX_COMPLETE_BYTES, verify=verify,
    )
