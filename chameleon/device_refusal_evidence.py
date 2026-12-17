# SPDX-License-Identifier: GPL-3.0-or-later
"""Retain and replay the read-only queries in a powered-off device refusal series."""

from base64 import b64decode, b64encode
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from pathlib import Path
import re
from time import monotonic
from typing import Any

from .config import decode_json_object
from .controller import Budget, CleanupStatus, Outcome, Phase
from .device_refusal import DEVICE_SEQUENCE, REFUSAL_REASONS, DeviceControl
from .device_refusal_storage import read_device_storage
from .evidence_manifest import EvidenceError, _SHA256, _fields, _matching, _unsigned, canonical_json, experiment_id
from .libvirt_control import BoundLibvirtControl
from .saved_report import read_saved_report
from .simulator_link import LinkEndpoint
from .storage import StoragePolicy, StorageReceipt
from .virtualization import LabBinding, PreflightError, _MAX_XML_BYTES, _UUID


_MAX_RECEIPT_BYTES = 2 * 1024 * 1024
_MAX_QUERIES = 24
_SOCKET = re.compile(r"(?:0|[1-9][0-9]{0,19}):[1-9][0-9]{0,19}")
_SCOPE = "powered-off-device-control"
_FIELDS = {
    "schema_version", "scope", "observation_id", "boot_id", "socket_id", "namespaces", "start_ns", "end_ns",
    "case", "endpoint", "binding", "policy", "domain_sha256", "share_path", "blobs", "queries", "readings", "rejected",
}


@dataclass(frozen=True, slots=True)
class _Observation:
    control: DeviceControl
    disk: StorageReceipt
    boot_id: str
    socket_id: str
    namespaces: dict[str, tuple[int, int]]
    start_ns: int
    end_ns: int
    observation_id: str
    rejected_ids: tuple[str, ...]


def encode_device_control(
    control: DeviceControl, *, boot_id: str, socket_id: str, observation_id: str, start_ns: int, end_ns: int,
    namespaces: dict[str, tuple[int, int]],
    queries: list[tuple[str, str, bytes]], readings: list[StorageReceipt], rejected: list[dict[str, object]],
) -> bytes:
    """Produce a private, replayable receipt only after validating the completed observation."""
    # Deduplicate only byte-identical replies, preserving each query and its original run.
    blobs = {control.binding.domain_xml_sha256: b64encode(control.baseline_xml).decode("ascii")}
    trace = []
    for run_id, command, data in queries:
        digest = sha256(data).hexdigest()
        blobs[digest] = b64encode(data).decode("ascii")
        trace.append([run_id, command, digest])
    raw = canonical_json({
        "schema_version": 1, "scope": _SCOPE, "observation_id": observation_id,
        "boot_id": boot_id, "socket_id": socket_id, "namespaces": namespaces, "start_ns": start_ns, "end_ns": end_ns,
        "case": control.case, "endpoint": asdict(control.endpoint), "binding": asdict(control.binding),
        "policy": asdict(control.policy), "domain_sha256": control.domain_sha256, "share_path": control.share_path,
        "blobs": blobs, "queries": trace, "readings": [asdict(disk) for disk in readings], "rejected": rejected,
    }) + b"\n"
    _decode(raw)
    return raw


def _payloads(value: object) -> dict[str, bytes]:
    if type(value) is not dict or not 1 <= len(value) <= _MAX_QUERIES + 1:
        raise EvidenceError("Invalid device observation inventory")
    result = {}
    for digest, encoded in value.items():
        _matching(digest, "device response digest", _SHA256)
        if type(encoded) is not str or not 0 < len(encoded) <= 4 * ((_MAX_XML_BYTES + 2) // 3):
            raise EvidenceError("Invalid device response length")
        raw = b64decode(encoded, validate=True)
        if b64encode(raw).decode("ascii") != encoded or sha256(raw).hexdigest() != digest:
            raise EvidenceError("A retained device response differs from its digest")
        result[digest] = raw
    return result


class _Replay:
    """Supply the recorded responses to the same read-only checks, without a provider."""

    def __init__(self, control: DeviceControl, blobs: dict[str, bytes], queries: object, readings: object) -> None:
        if type(queries) is not list or len(queries) > _MAX_QUERIES:
            raise EvidenceError("Invalid device query count")
        if type(readings) is not list or len(readings) != (3 if control.case == "clean" else 2):
            raise EvidenceError("Invalid device disk observation count")
        self.control = control
        self.queries = iter(queries)
        self.blobs = blobs
        self.used = {control.binding.domain_xml_sha256}
        disks = [read_device_storage(row, control.binding, control.policy) for row in readings]
        self.disk = disks[0]
        if any(replace(disk, checked_at_utc=self.disk.checked_at_utc) != self.disk for disk in disks[1:]):
            raise EvidenceError("Offline storage changed during a device observation")
        self.disks = iter(disks)

    def read(self, argv: tuple[str, ...], limit: int, budget: Budget) -> bytes:
        row = next(self.queries, None)
        if type(row) is not list or len(row) != 3 or row[0] != budget.run_id:
            raise EvidenceError("A device query is missing or belongs to a different run")
        digest = _matching(row[2], "recorded response digest", _SHA256)
        raw = self.blobs.get(digest)
        if raw is None or self.control.require_response(argv, raw, limit) != row[1]:
            raise EvidenceError("The recorded provider query or response differs from the requested operation")
        self.used.add(digest)
        return raw

    def inspect(self, binding: LabBinding, policy: StoragePolicy) -> StorageReceipt:
        disk = next(self.disks, None)
        if binding != self.control.binding or policy != self.control.policy or disk is None:
            raise EvidenceError("Unexpected device disk inspection")
        return disk

    def refuse(self, row: object, binding: LabBinding, reason: str) -> str:
        if type(row) is not dict:
            raise EvidenceError("Missing device rejection record")
        run_id = experiment_id(row.get("run_id"))
        if row != {
            "run_id": run_id, "binding_sha256": binding.sha256, "reason": reason,
            "outcome": Outcome.REJECTED, "cleanup": CleanupStatus.FAILED, "recovery_required": True,
            "phases": [[Phase.VALIDATE, None], [Phase.VERIFY_IDLE, None], [Phase.VERIFY_IDLE, "PreflightError"],
                       [Phase.FINISH, None]],
            "retry_blocked": True,
        } or row["recovery_required"] is not True or row["retry_blocked"] is not True:
            raise EvidenceError("The recorded controller rejection or quarantine differs from the required sequence")
        policy = replace(self.control.policy, lab_binding_sha256=binding.sha256)
        adapter = BoundLibvirtControl(binding, policy, runner=self.read, storage_inspector=self.inspect)
        try:
            adapter.inspect_idle(Budget(run_id, monotonic() + 5))
        except PreflightError as exc:
            if str(exc) == reason:
                return run_id
        raise EvidenceError("The retained device did not reproduce the required admission rejection")

    def check(self, observation_id: str, rejected: object) -> tuple[str, ...]:
        budget = Budget(observation_id, monotonic() + 5)
        control = self.control
        if type(rejected) is not list or len(rejected) != (0 if control.case == "clean" else 2):
            raise EvidenceError("Unexpected number of device admission rejections")
        control.observe(self.read, self.inspect, budget)
        rejected_ids = ()
        if control.case == "clean":
            BoundLibvirtControl(
                control.binding, control.policy, runner=self.read, storage_inspector=self.inspect,
            ).inspect_idle(budget)
        else:
            reviewed = replace(control.binding, domain_xml_sha256=control.domain_sha256)
            rejected_ids = (
                self.refuse(rejected[0], control.binding, REFUSAL_REASONS[0]),
                self.refuse(rejected[1], reviewed, REFUSAL_REASONS[1]),
            )
        control.observe(self.read, self.inspect, budget)
        if any(True for _ in self.queries) or next(self.disks, None) is not None or self.used != self.blobs.keys():
            raise EvidenceError("Unexpected unused device observation")
        return rejected_ids


def _namespace_ids(value: object) -> dict[str, tuple[int, int]]:
    identities = {}
    for name, pair in _fields(value, "observer namespaces", {"time", "mnt"}).items():
        if type(pair) is not list or len(pair) != 2 or any(type(n) is not int or not 0 < n < 2**64 for n in pair):
            raise EvidenceError("Invalid observer namespace identity")
        identities[name] = (pair[0], pair[1])
    return identities


def require_device_socket_id(value: object) -> str:
    """Require the canonical decimal device and inode pair of the reviewed socket."""
    identity = _matching(value, "provider socket identity", _SOCKET)
    if any(int(n) >= 2**64 for n in identity.split(":")):
        raise EvidenceError("Invalid provider socket identity")
    return identity


def _decode(raw: bytes) -> _Observation:
    if len(raw) > _MAX_RECEIPT_BYTES:
        raise EvidenceError("Device receipt exceeds the size limit")
    try:
        row: dict[str, Any] = _fields(decode_json_object(raw), "device receipt", _FIELDS)
        if type(row["schema_version"]) is not int or row["schema_version"] != 1 or row["scope"] != _SCOPE:
            raise EvidenceError("Unsupported device receipt format")
        observation_id = experiment_id(row["observation_id"])
        boot = _matching(row["boot_id"], "device host boot", _UUID)
        socket_id = require_device_socket_id(row["socket_id"])
        if boot == "00000000-0000-0000-0000-000000000000":
            raise EvidenceError("Invalid device host boot")
        namespaces = _namespace_ids(row["namespaces"])
        start = _unsigned(row["start_ns"], "device observation start", 2**63 - 1)
        end = _unsigned(row["end_ns"], "device observation end", 2**63 - 1)
        if not start < end <= start + 60_000_000_000:
            raise EvidenceError("Invalid device observation interval")
        if any(type(row[key]) is not dict for key in ("binding", "policy", "endpoint")):
            raise EvidenceError("Invalid device enrollment")
        binding = LabBinding.from_mapping(row["binding"])
        blobs = _payloads(row["blobs"])
        control = DeviceControl(
            endpoint=LinkEndpoint(**row["endpoint"]), binding=binding, policy=StoragePolicy.from_mapping(row["policy"]),
            baseline_xml=blobs.get(binding.domain_xml_sha256, b""), case=row["case"],
            domain_sha256=row["domain_sha256"], share_path=row["share_path"],
        )
        control.require_distinct_identities(socket_id, namespaces)
        replay = _Replay(control, blobs, row["queries"], row["readings"])
        rejected_ids = replay.check(observation_id, row["rejected"])
        # The refusal trials use separate controller journals. Neither journal
        # can detect an ID collision with the other trial or the observation.
        if len({observation_id, *rejected_ids}) != 1 + len(rejected_ids):
            raise EvidenceError("A device observation or rejection ID was reused")
        return _Observation(control, replay.disk, boot, socket_id, namespaces, start, end, observation_id, rejected_ids)
    except EvidenceError:
        raise
    except (ValueError, TypeError, RecursionError, TimeoutError):
        # Provider XML, configuration keys and disk paths remain private.
        raise EvidenceError("The retained device control could not be verified") from None


def verify_device_refusals(
    receipts: tuple[tuple[Path, str], ...], *, reviewed_domains: tuple[str, str, str] | None = None,
) -> dict[str, object]:
    """Verify five independently pinned, ordered controls without touching a deployment."""
    if type(receipts) is not tuple or len(receipts) != len(DEVICE_SEQUENCE):
        raise EvidenceError("Supply five pinned device receipts in observation order")
    for pair in receipts:
        if type(pair) is not tuple or len(pair) != 2 or not isinstance(pair[0], Path):
            raise EvidenceError("Each device receipt requires a path and a digest")
        _matching(pair[1], "device receipt SHA-256", _SHA256)
    expected_domains: dict[str, str] = {}
    if reviewed_domains is not None:
        if type(reviewed_domains) is not tuple or len(reviewed_domains) != 3:
            raise EvidenceError("Supply the reviewed clean, disabled NIC and read-only share XML digests")
        for digest in reviewed_domains:
            _matching(digest, "reviewed device XML SHA-256", _SHA256)
        if len(set(reviewed_domains)) != 3:
            raise EvidenceError("The three reviewed device definitions require distinct digests")
        expected_domains = dict(zip(("clean", "disabled-nic", "read-only-share"), reviewed_domains, strict=True))
    results = []
    identities: set[str] = set()
    previous: _Observation | None = None
    for expected, (path, pin) in zip(DEVICE_SEQUENCE, receipts, strict=True):
        raw = read_saved_report(path, _MAX_RECEIPT_BYTES)
        if sha256(raw).hexdigest() != pin:
            raise EvidenceError("A device receipt differs from its independently recorded digest")
        current = _decode(raw)
        control = current.control
        if control.case != expected:
            raise EvidenceError("Expected clean, disabled-nic, clean, read-only-share and clean observations in order")
        if expected_domains and control.domain_sha256 != expected_domains[expected]:
            raise EvidenceError(f"The {expected} observation differs from the reviewed inactive XML digest")
        for identifier in (current.observation_id, *current.rejected_ids):
            if identifier in identities:
                raise EvidenceError("A device observation or rejection ID was reused")
            identities.add(identifier)
        if previous is not None:
            if current.start_ns <= previous.end_ns:
                raise EvidenceError("The device observation windows must be strictly ordered and separated")
            if (
                previous.boot_id != current.boot_id or previous.socket_id != current.socket_id
                or previous.namespaces != current.namespaces
                or previous.control.binding != control.binding or previous.control.endpoint != control.endpoint
                or previous.control.policy != control.policy
                or replace(current.disk, checked_at_utc=previous.disk.checked_at_utc) != previous.disk
            ):
                raise EvidenceError("The host, provider, enrollment or disk changed between device controls")
        previous = current
        results.append({
            "case": expected, "observation_id": current.observation_id, "receipt_sha256": pin,
            "binding_sha256": control.binding.sha256, "domain_sha256": control.domain_sha256,
            "start_ns": current.start_ns, "end_ns": current.end_ns, "rejected_run_ids": list(current.rejected_ids),
        })
    return {
        "schema_version": 1, "scope": "powered-off-device-refusals", "live_containment_verified": False,
        "reviewed_domains_verified": reviewed_domains is not None,
        "observations": results, "refusal_count": sum(len(row["rejected_run_ids"]) for row in results),
        "limitations": [
            "This verifies recorded powered-off checks. It supplies no launch authorization or live containment evidence.",
            "Protect the original receipts and digests. Independently verify provider custody, clock accuracy, "
            "share directory state and exclusive access between observations.",
        ],
    }
