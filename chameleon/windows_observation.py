# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare one sealed Sysmon timeline with the reviewed Windows observation fixture."""

from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
import re
from typing import BinaryIO, cast

from .events import ConnectionAttempt, Event, EventType, FileActivity, InboundConnection, RegistryActivity
from .evidence import EvidenceBundle
from .evidence_manifest import WINDOWS_TRACE, EvidenceError, _SHA256
from .observation_verification import read_verified_timeline
from .windows_bundle import check_sysmon_application, check_sysmon_source, retained_invocation_inputs
from .windows_sysmon import retained_attempt_fields, retained_deletion_facts, validate_selection_context


_BASE = ("process-start", "control-create-or-overwrite", "control-delete", "registry-key-create", "loopback-attempt")
_CHANGE = ("changed-create-or-overwrite", "changed-delete")
_LOOPBACK = "127.0.0.1"
_PORT = 43172
_PROBE_SHA256 = sha256(b"Chameleon\n").hexdigest()


@dataclass(frozen=True, slots=True)
class TrialArchive:
    """Independently pinned inputs for reproducing one planned process selection."""

    experiment_id: str
    context: Path
    context_sha256: str
    archive: Path
    rendered_xml_sha256: str


@dataclass(frozen=True, slots=True)
class _Trial:
    receipt: dict[str, object]
    operations: frozenset[str]
    # Keep the launch environment out of receipts and diagnostic representations.
    setting: tuple[str, str, str, str | None, str | None] = field(repr=False)
    # Sysmon requires exact spelling when reading the original archive.
    computer: str = field(repr=False)
    selection: dict | None


def launch_setting(launch: dict[str, str], condition: str) -> tuple[str, str]:
    directory = launch["CurrentDirectory"]
    image = launch["Image"]
    if (
        not re.fullmatch(r"[A-Za-z]:\\ChameleonFixture\\", directory)
        or image != directory + "windows_observation.exe"
        or launch["CommandLine"] not in (f'"{image}" --{condition}', f"{image} --{condition}")
    ):
        raise EvidenceError("The pinned invocation does not match the requested Windows observation condition")
    return directory, launch["CommandLine"].removesuffix(" --" + condition)


def study_computer(computer: str) -> str:
    # Unicode case folding can collapse distinct recorded machine names.
    return computer.lower() if computer.isascii() else computer


def _launch_label(value: str | None) -> str | None:
    return value.lower() if value is not None and value.isascii() else value


def _registry_matches(payload: RegistryActivity, sid_pin: str) -> bool:
    parts = payload.key_path.split("\\")
    if (
        len(parts) != 4 or parts[0] != "HKEY_USERS" or parts[2:] != ["Software", "ChameleonFixtureProbe"]
        or payload.view != "64-bit" or not re.fullmatch(r"S-1-5-21(?:-(?:0|[1-9][0-9]{0,9})){4}", parts[1])
        or any(int(number) >= 2**32 for number in parts[1].split("-")[4:])
    ):
        return False
    return sha256(parts[1].encode("ascii")).hexdigest() == sid_pin


def _network(event: Event, source: BinaryIO, identity: tuple[str, str]) -> tuple[str, int | None]:
    payload = event.payload
    if not isinstance(payload, (ConnectionAttempt, InboundConnection)) or (
        payload.protocol != "udp" or payload.destination_ip != _LOOPBACK or payload.destination_port != _PORT
    ):
        return "other", None
    if isinstance(payload, InboundConnection):
        if payload.source_ip == _LOOPBACK and payload.source_port not in (0, _PORT):
            return "loopback-inbound", payload.source_port
        return "other", None

    # The normalized attempt describes only the destination. Check the sender
    # on the original record without changing comparison keys for old bundles.
    source.seek(event.raw_ref.offset)
    fields = retained_attempt_fields(source.read(event.raw_ref.length), event, identity)
    if (
        any(fields.get(flag, "false") != "false" for flag in ("SourceIsIpv6", "DestinationIsIpv6"))
        or "SourceIp" in fields and fields["SourceIp"] != _LOOPBACK
    ):
        return "other", None
    port = fields.get("SourcePort")
    if port is not None and (
        not re.fullmatch(r"[1-9][0-9]{0,4}", port) or int(port) > 65535 or int(port) == _PORT
    ):
        return "other", None
    if "SourceIp" not in fields or port is None:
        return "unresolved-attempt", int(port) if port is not None else None
    return "loopback-attempt", int(port)


def _operation(event: Event, directory: str, sid_pin: str) -> str:
    kind, payload = event.event_type, event.payload
    if kind in (EventType.PROCESS_START, EventType.PROCESS_EXIT):
        return kind.value
    if isinstance(payload, FileActivity) and kind in (EventType.FILE_CREATE_OR_OVERWRITE, EventType.FILE_DELETE):
        for name in ("control", "changed"):
            if payload.path == directory + f"chameleon-{name}.tmp":
                return name + ("-delete" if kind == EventType.FILE_DELETE else "-create-or-overwrite")
    if (
        kind == EventType.REGISTRY_KEY_CREATE and isinstance(payload, RegistryActivity)
        and _registry_matches(payload, sid_pin)
    ):
        return "registry-key-create"
    return "other"


def review_observation(
    root: Path, experiment_id: str, *, manifest_sha256: str, application: Path, application_sha256: str,
    invocation: Path, invocation_sha256: str, condition: str, user_sid_sha256: str,
) -> dict[str, object]:
    """Report observations and gaps without inferring execution success or collector completeness."""
    return _review_trial(
        root, experiment_id, manifest_sha256=manifest_sha256, application=application,
        application_sha256=application_sha256, invocation=invocation, invocation_sha256=invocation_sha256,
        condition=condition, user_sid_sha256=user_sid_sha256,
    ).receipt


def _review_trial(
    root: Path, experiment_id: str, *, manifest_sha256: str, application: Path, application_sha256: str,
    invocation: Path, invocation_sha256: str, condition: str, user_sid_sha256: str,
    archive: TrialArchive | None = None,
) -> _Trial:
    if condition not in ("control", "changed") or any(
        not isinstance(pin, str) or not _SHA256.fullmatch(pin)
        for pin in (manifest_sha256, application_sha256, invocation_sha256, user_sid_sha256)
    ):
        raise EvidenceError("Invalid Windows observation condition or digest")
    bundle = EvidenceBundle.open(root, experiment_id)
    manifest = bundle.manifest
    if manifest.sha256 != manifest_sha256:
        raise EvidenceError("The Windows experiment manifest differs from the pinned digest")
    check = check_sysmon_application(manifest.run, application, application_sha256)
    if check["application"]["subsystem"] != "console":
        raise EvidenceError("The Windows observation fixture requires a console application")
    events = read_verified_timeline(bundle).events
    _, context, launch = retained_invocation_inputs(bundle, invocation, invocation_sha256, verified_start=events[0])
    identity = validate_selection_context(context)
    setting = (study_computer(identity[0]), *launch_setting(launch, condition),
               _launch_label(launch.get("User")), _launch_label(launch.get("IntegrityLevel")))
    directory = setting[1]
    required = _BASE + (_CHANGE if condition == "changed" else ()) + ("process-exit",)
    allowed = {*required, "loopback-inbound", "unresolved-attempt"}
    seen: set[str] = set()
    observations = []
    conflicts: set[str] = set()
    ports: dict[str, int] = {}
    with bundle.open_artifact(WINDOWS_TRACE) as source:
        for event in events:
            if isinstance(event.payload, (ConnectionAttempt, InboundConnection)):
                operation, port = _network(event, source, identity)
                if port is not None:
                    ports[event.event_id] = port
            else:
                operation = _operation(event, directory, user_sid_sha256)
            if operation in ("control-delete", "changed-delete"):
                # Delete-on-close can still run after a failed write. Keep the deletion in the counts.
                source.seek(event.raw_ref.offset)
                digest, executable = retained_deletion_facts(source.read(event.raw_ref.length), event, identity)
                if executable is True or (digest is not None and digest != _PROBE_SHA256):
                    conflicts.add(event.event_id)
            if operation in seen or operation not in allowed:
                conflicts.add(event.event_id)
            seen.add(operation)
            observations.append({
                "operation": operation, "event_id": event.event_id, "raw_ref": event.raw_ref.to_dict(),
            })

    missing = [operation for operation in required if operation not in seen]
    if len(set(ports.values())) > 1:
        conflicts.update(ports)
    if {"loopback-attempt", "unresolved-attempt"} <= seen:
        conflicts.update(row["event_id"] for row in observations if row["operation"] == "unresolved-attempt")
    unexpected = [event.event_id for event in events if event.event_id in conflicts]
    receipt: dict[str, object] = {
        "schema_version": 1, "mode": "offline-windows-observation", "condition": condition,
        "experiment_id": experiment_id, "manifest_sha256": manifest_sha256, "application_sha256": application_sha256,
        "invocation_sha256": invocation_sha256, "user_sid_sha256": user_sid_sha256,
        "evidence_status": manifest.evidence_status.value, "outcome": manifest.outcome.value,
        "cleanup": manifest.cleanup.value, "containment": "unverified", "execution_allowed": False,
        "profile_status": "divergent" if unexpected else "incomplete" if missing else "matching",
        "missing": missing, "unexpected": unexpected, "observations": observations,
    }
    selection = None
    if archive is not None:
        checked = check_sysmon_source(
            manifest, events, archive.context, archive.context_sha256, archive.archive,
            rendered_xml_sha256=archive.rendered_xml_sha256, sequence=None, planned_archive=True,
        )
        selection = cast(dict, checked["selection"])
    return _Trial(receipt, frozenset(seen), setting, identity[0], selection)
