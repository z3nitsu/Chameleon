# SPDX-License-Identifier: GPL-3.0-or-later
"""Check guest export framing and trial association without rendering untrusted EVTX."""

from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import BinaryIO

from .config import MAX_CONFIG_BYTES, decode_json_object
from .evidence_manifest import MAX_WINDOWS_TRACE_EVENTS, EvidenceError, _SHA256, canonical_json
from .windows_dispatch_receipt import check_dispatch
from .windows_evtx import MAX_ARCHIVE_BYTES
from .windows_export_channel import DIGEST_BYTES, HEADER, MAGIC
from .windows_guest_preflight import collector_claim, read_guest_receipt
from .windows_study_trial import StudyTrialPin
from .windows_sysmon import INITIAL_PAIR_POLICY, Prelaunch
from .windows_trace import EVTX_POLICY, EVTX_VALUE_POLICY


def _require(ok: bool) -> None:
    if not ok:
        raise EvidenceError("The Windows export frame or its trial binding is invalid")


def _receipt(line: bytes) -> dict:
    _require(type(line) is bytes and 0 < len(line) <= MAX_CONFIG_BYTES)
    try:
        receipt = decode_json_object(line)
        _require(canonical_json(receipt) + b"\n" == line)
    except (ValueError, RecursionError):
        raise EvidenceError("Invalid Windows export receipt") from None
    _require(receipt.get("ok") is True and type(receipt.get("schema_version")) is int)
    for flag in ("execution_allowed", "live_verified", "guest_started"):
        _require(receipt.get(flag) is False)
    _require(type(receipt.get("source_trace_sha256")) is str and _SHA256.fullmatch(receipt["source_trace_sha256"]))
    return receipt


def _sequences(profile: object) -> tuple[int, int]:
    _require(type(profile) is dict)
    service, config = profile.get("service_sequence"), profile.get("configuration_sequence")
    _require(all(type(value) is int and 0 < value < 2**53 for value in (service, config)))
    return service, config


def _check_before(receipt: dict, line: bytes, common: dict, plan: dict) -> None:
    _require("dispatch" not in receipt and "dispatch_sha256" not in receipt)
    _require(all(receipt.get(key) == value for key, value in common.items()))
    _require(receipt.get("schema_version") == 2 and receipt.get("action") == "compare-guest-prelaunch"
             and receipt.get("mode") == "windows-guest-prelaunch" and receipt.get("channel_matches_archive") is True
             and receipt.get("channel_enabled_at_both_checks") is True
             and receipt.get("collector_window") == plan["collector_window"])
    prefix = Prelaunch.from_mapping(receipt.get("prelaunch"))
    profile = receipt.get("profile_at_end")
    service, config = _sequences(profile)
    _require(profile.get("status") == "matching" and (
        service < config or (plan["collector_window"] == INITIAL_PAIR_POLICY and (service, config) == (2, 1))
    ))
    errors = receipt.get("collector_errors")
    _require(type(errors) is dict and type(errors.get("count")) is int
             and 0 <= errors["count"] <= prefix.source_records - 2)
    first, last = errors.get("first_sequence"), errors.get("last_sequence")
    if errors["count"]:
        _require(type(first) is int and type(last) is int and 0 < first <= last < service
                 and (first == last) == (errors["count"] == 1) and last - first + 1 >= errors["count"])
    else:
        _require(first is None and last is None)
    collector_claim(line, plan["inputs"]["collector_sha256"])


@dataclass(frozen=True, slots=True, kw_only=True, repr=False)
class ExportBinding:
    """Use the host's prepared trial and, for the second transfer, its pinned first receipt."""

    trial: StudyTrialPin
    copy_sha256: str
    prelaunch: tuple[Path, str] | None = None
    include_registry_values: bool = False

    def expected(self) -> tuple[dict, dict, dict | None]:
        _require(type(self.trial) is StudyTrialPin and type(self.include_registry_values) is bool)
        plan, assignment = self.trial.verify_inputs_for_copy(self.copy_sha256)
        _require(plan.get("require_prelaunch") is True)
        common = {
            "experiment_id": self.trial.experiment_id, "trial_sha256": self.trial.trial_sha256,
            "copy_sha256": self.copy_sha256, "plan_sha256": assignment["plan_sha256"],
            "condition": assignment["condition"],
            "archive_policy": EVTX_VALUE_POLICY if self.include_registry_values else EVTX_POLICY,
        }
        before = None
        if self.prelaunch is not None:
            _require(type(self.prelaunch) is tuple and len(self.prelaunch) == 2 and isinstance(self.prelaunch[0], Path))
            raw = read_guest_receipt(*self.prelaunch)
            before = _receipt(raw)
            _check_before(before, raw, common, plan)
        return common, plan, before

    def check(self, line: bytes, archive_sha256: str) -> None:
        receipt = _receipt(line)
        _require(receipt["source_trace_sha256"] == archive_sha256)
        common, plan, before = self.expected()
        if before is None:
            _check_before(receipt, line, common, plan)
            return
        _require(all(receipt.get(key) == value for key, value in common.items()))
        window = receipt.get("collector_window")
        if receipt["schema_version"] == 2:
            report = receipt.get("dispatch")
            _require(type(report) is dict)
            data = canonical_json(report) + b"\n"
            _require(sha256(data).hexdigest() == receipt.get("dispatch_sha256"))
            check_dispatch(data, trial=self.trial, before=before, prelaunch_sha256=self.prelaunch[1])
        else:
            _require(receipt["schema_version"] == 1 and "dispatch" not in receipt and "dispatch_sha256" not in receipt)
        _require(receipt.get("action") == "export-guest-trial"
                 and receipt.get("mode") == "windows-guest-trial-export" and receipt.get("coverage_status") == "partial"
                 and receipt.get("invocation_sha256") == plan["inputs"][common["condition"] + "_invocation_sha256"]
                 and receipt.get("prelaunch_receipt_sha256") == self.prelaunch[1]
                 and type(window) is dict and window.get("policy") == plan["collector_window"]
                 and window.get("collector_config_sha256") == plan["inputs"]["collector_config_sha256"])
        prefix = Prelaunch.from_mapping(window.get("prelaunch"))
        _require(prefix == Prelaunch.from_mapping(before["prelaunch"]))
        pair = _sequences(window)
        _require(pair == _sequences(before["profile_at_end"]))
        start, end = window.get("start_sequence"), window.get("exit_sequence")
        count, outside = receipt.get("source_records"), window.get("outside_records")
        _require(type(start) is int and max(*pair, prefix.source_records) < start < 2**53)
        _require("exit_sequence" in window and (end is None or type(end) is int and start < end < 2**53))
        _require(receipt.get("exit_recorded") is (end is not None))
        _require(type(count) is int and prefix.source_records + 1 + (end is not None) <= count <= MAX_WINDOWS_TRACE_EVENTS)
        _require(type(outside) is int and 2 + before["collector_errors"]["count"] <= outside <= prefix.source_records)
        rendered = receipt.get("rendered_xml_sha256")
        _require(type(rendered) is str and _SHA256.fullmatch(rendered) and rendered != prefix.rendered_xml_sha256
                 and archive_sha256 != before["source_trace_sha256"])


def inspect_frame(
    stream: BinaryIO, *, binding: ExportBinding, check: Callable[[], None],
) -> tuple[int, str, bytes]:
    """Check one complete seekable recording. Return archive size, digest and original receipt line."""
    _require(type(binding) is ExportBinding and stream.tell() == 0)
    check()
    header = stream.read(HEADER.size)
    _require(len(header) == HEADER.size)
    magic, size = HEADER.unpack(header)
    _require(magic == MAGIC and 0 < size <= MAX_ARCHIVE_BYTES)
    frame = sha256(header)
    content = sha256()
    remaining = size
    while remaining:
        check()
        part = stream.read(min(remaining, 64 * 1024))
        _require(0 < len(part) <= remaining)
        content.update(part)
        frame.update(part)
        remaining -= len(part)
    check()
    tail = stream.read(MAX_CONFIG_BYTES + DIGEST_BYTES + 1)
    _require(DIGEST_BYTES < len(tail) <= MAX_CONFIG_BYTES + DIGEST_BYTES and stream.read(1) == b"")
    line = tail[:-DIGEST_BYTES]
    frame.update(line)
    _require(frame.digest() == tail[-DIGEST_BYTES:])
    binding.check(line, content.hexdigest())
    check()
    return size, content.hexdigest(), line
