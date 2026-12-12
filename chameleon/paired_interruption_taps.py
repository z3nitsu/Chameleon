# SPDX-License-Identifier: GPL-3.0-or-later
"""Encode and check supplemental host TAP readings against a retained packet prefix.

The receipt carries interface indices and timing. Only the live observer checks the
network namespace, QEMU generations and kernel feature masks at collection time.
"""

from .config import ConfigurationError
from .events import MAX_COUNTER
from .link_topology import NetworkNamespaceIdentity
from .paired_dns_capture_evidence import PairedPacketPrefix
from .paired_interruption_prefix import verify_interrupted_exchange
from .paired_network_smoke_backend import PairedNetworkSmokeLab
from .paired_tap_features import TAP_FEATURE_NAMES, LiveTapSample, PairedTapFeatures, TapFeatures


_MASKS = ("active", "available", "requested", "never_changed")
_PAIR = {"analysis", "simulator"}
_SAMPLE = _PAIR | {"before_ns", "after_ns", "drained_records"}
_REPORT = {"scope", "selected_names", "clock", "idle_before", "live", "idle_after"}


def _fields(value: object, keys: set[str]) -> dict[str, object]:
    if type(value) is not dict or value.keys() != keys:
        raise ConfigurationError("Invalid TAP feature report fields")
    return value


def _device(value: object, ifindex: int) -> dict[str, object]:
    device = _fields(value, {"ifindex", *_MASKS})
    if type(device["ifindex"]) is not int or device["ifindex"] != ifindex:
        raise ConfigurationError("TAP feature report differs from the enrolled device index")
    result: dict[str, object] = {"ifindex": ifindex}
    for field in _MASKS:
        names = device[field]
        if (
            type(names) is not list or len(names) > len(TAP_FEATURE_NAMES)
            or any(type(name) is not str for name in names)
            or names != [name for name in TAP_FEATURE_NAMES if name in names]
        ):
            raise ConfigurationError("TAP feature masks require distinct names in the selected feature order")
        result[field] = names.copy()
    return result


def verify_tap_report(
    document: object, lab: PairedNetworkSmokeLab, prefix: PairedPacketPrefix,
) -> dict[str, object]:
    """Check a decoded report's closed schema, role indices and possible drain order."""
    if type(prefix) is not PairedPacketPrefix:
        raise ConfigurationError("TAP diagnostics require the original interrupted packet prefix")
    verify_interrupted_exchange(prefix, lab=lab, run_id=prefix.run_id)
    topology = lab.analysis.topology
    report = _fields(document, _REPORT)
    if (
        report["scope"] != "host-tap-features" or report["clock"] != "monotonic_ns"
        or report["selected_names"] != list(TAP_FEATURE_NAMES)
    ):
        raise ConfigurationError("Unexpected TAP feature scope, clock or selected names")

    def pair(row: dict[str, object]) -> dict[str, object]:
        return {
            "analysis": _device(row["analysis"], topology.analysis_ifindex),
            "simulator": _device(row["simulator"], topology.simulator_ifindex),
        }

    samples = report["live"]
    if type(samples) is not list or not 1 <= len(samples) <= 2:
        raise ConfigurationError("Expected a running TAP observation and at most one later traffic observation")
    live = []
    # Capture opens after the execution budget starts. Even the last poll after
    # a complete drain cannot outlive that budget measured from the opening.
    latest_end = min(MAX_COUNTER, prefix.before.before_ns + lab.run_spec.timeout_seconds * 1_000_000_000)
    previous_end = prefix.before.after_ns
    for index, value in enumerate(samples):
        row = _fields(value, _SAMPLE)
        start, end, count = row["before_ns"], row["after_ns"], row["drained_records"]
        if (
            type(start) is not int or type(end) is not int or not previous_end <= start < end <= latest_end
            or type(count) is not int or not index <= count <= prefix.packet_records
            or (index == 0 and len(samples) == 2 and count != 0)
            or (count < prefix.packet_records and end > prefix.after.before_ns)
            or (count == prefix.packet_records and start < prefix.after.after_ns)
        ):
            raise ConfigurationError("TAP sample order differs from the interrupted packet collection")
        live.append({"before_ns": start, "after_ns": end, "drained_records": count, **pair(row)})
        previous_end = end
    return {
        "scope": "host-tap-features", "selected_names": list(TAP_FEATURE_NAMES), "clock": "monotonic_ns",
        "idle_before": pair(_fields(report["idle_before"], _PAIR)), "live": live,
        "idle_after": pair(_fields(report["idle_after"], _PAIR)),
    }


def tap_report(
    lab: PairedNetworkSmokeLab, prefix: PairedPacketPrefix, before: PairedTapFeatures,
    samples: list[LiveTapSample], after: PairedTapFeatures,
) -> dict[str, object]:
    """Check live identities before projecting their observations onto the receipt."""
    def device(row: TapFeatures) -> dict[str, object]:
        if type(row) is not TapFeatures:
            raise ConfigurationError("Missing TAP feature observation")
        masks = row.active, row.available, row.requested, row.fixed
        if any(type(mask) is not tuple or len(mask) > len(TAP_FEATURE_NAMES) for mask in masks):
            raise ConfigurationError("Invalid observed TAP feature masks")
        return {"ifindex": row.ifindex, **{k: list(v) for k, v in zip(_MASKS, masks, strict=True)}}

    def pair(reading: PairedTapFeatures) -> dict[str, object]:
        if (
            type(reading) is not PairedTapFeatures or type(reading.namespace) is not NetworkNamespaceIdentity
            or reading.namespace != lab.analysis.topology.namespace
        ):
            raise ConfigurationError("TAP feature samples require the enrolled namespace")
        return {"analysis": device(reading.analysis), "simulator": device(reading.simulator)}

    if (
        type(lab) is not PairedNetworkSmokeLab or type(prefix) is not PairedPacketPrefix
        or type(samples) is not list or not 1 <= len(samples) <= 2
    ):
        raise ConfigurationError("Invalid interrupted capture or live TAP observations")
    live = []
    for row in samples:
        if type(row) is not LiveTapSample or type(row.run_id) is not str or row.run_id != prefix.run_id:
            raise ConfigurationError("TAP sample belongs to a different interruption")
        live.append({
            "before_ns": row.before_ns, "after_ns": row.after_ns, "drained_records": row.drained_records,
            **pair(row.features),
        })
    return verify_tap_report({
        "scope": "host-tap-features", "selected_names": list(TAP_FEATURE_NAMES), "clock": "monotonic_ns",
        "idle_before": pair(before), "live": live, "idle_after": pair(after),
    }, lab, prefix)
