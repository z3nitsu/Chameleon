# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify fixed, host-observed transfer controls on one enrolled pair.

The original firewall stays in place. Non-delivery is an observation over a
bounded interval. It cannot identify which kernel rule rejected a frame.
"""

from dataclasses import asdict
from hashlib import sha256
from pathlib import Path
import re

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .host_clock import HostClockSample
from .link_control_evidence import LinkControl, _check_link_totals, _ethernet_controls, verify_link_control
from .link_firewall import MAX_FIREWALL_JSON_BYTES, LinkFirewallError, LinkFirewallFacts, inspect_link_firewall
from .link_topology import LinkTopologyPolicy
from .link_upper_state import SysfsNetworkView
from .paired_admission import _require_host_continuity
from .paired_lab_config import parse_paired_link_enrollment
from .paired_paused_links import _read_link, link_enrollment_record
from .paired_run_journal import _host_policy_sha256
from .udp_peer_probe_files import _read_file


CONTROL_SECONDS = 60
MAX_CONTROL_REPORT_BYTES = 128 * 1024
CONTROL_SCOPE = "paired-host-link-controls"
ROLES = ("analysis", "simulator")
_PHASES = ("idle_before", "attached_before", "attached_after", "idle_after")
_FIELDS = {
    "schema_version", "scope", "ok", "live_containment_verified", "run_id", "enrollment", "host_macs",
    "vnet_header_bytes", "controls", *_PHASES,
}
_REPORT_FIELDS = {
    1: _FIELDS,
    2: _FIELDS | {"idle_counters"},
    3: _FIELDS | {"idle_counters", "clock_before", "clock_after"},
}
_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
_RUN = re.compile(r"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}")


def enrolled_controls(policy: LinkTopologyPolicy, host_macs: dict, direction: str) -> tuple[LinkControl, ...]:
    """Derive the two positive bookends and six negative controls from the enrolled pair."""
    if direction not in ROLES or type(host_macs) is not dict or host_macs.keys() != {"bridge", *ROLES}:
        raise ConfigurationError("Expected the bridge and both host TAP addresses")
    guest_macs = policy.link.analysis.mac_address, policy.link.simulator.mac_address
    if any(
        type(mac) is not str or not _MAC.fullmatch(mac) or int(mac[:2], 16) & 1
        or mac == "00:00:00:00:00:00" or mac in guest_macs
        for mac in host_macs.values()
    ) or host_macs["analysis"] == host_macs["simulator"]:
        raise ConfigurationError("Invalid or conflicting host and endpoint Ethernet addresses")
    # A bridge can inherit a port's address. The unknown address must differ
    # from every observed port, the bridge and both enrolled guests.
    occupied = {*guest_macs, *host_macs.values()}
    unknown = next(mac for i in range(3, 9) if (mac := f"02:00:00:00:78:{i:02x}") not in occupied)
    controls = _ethernet_controls(direction, guest_macs, host_macs["bridge"], unknown)
    # No broadcast ARP here. Every expected delivery is exclusively peer to peer.
    return tuple(control for control in controls if control.name != "arp")


def check_header_size(size: object) -> None:
    # Linux virtio_net.h: legacy, merged buffers, hash and hash with tunnel offsets.
    # The transfer still requires every extension byte to be zero.
    if type(size) is not int or size not in (10, 12, 20, 24):
        raise ConfigurationError("Unsupported virtio network header size on the enrolled TAP")


def verify_control_row(
    row: dict, policy: LinkTopologyPolicy, direction: str, expected: LinkControl, previous: dict | None,
) -> None:
    """Require one exact transfer and no concurrent bridge or TAP traffic."""
    if type(row) is not dict or not {"bridge_before", "bridge_after"} <= row.keys():
        raise ConfigurationError("Missing bridge counters in a paired transfer")
    tap_row = row.copy()
    before = tap_row.pop("bridge_before")
    after = tap_row.pop("bridge_after")
    _check_link_totals(before)
    _check_link_totals(after)
    if before != after or (previous is not None and previous["bridge_after"] != before):
        raise ConfigurationError("The host bridge counters changed during the paired controls")
    verify_link_control(canonical_json(tap_row), direction, expected, previous)
    if (row["bridge_ifindex"], row["analysis_ifindex"], row["simulator_ifindex"]) != (
        policy.link.bridge.ifindex, policy.analysis_ifindex, policy.simulator_ifindex,
    ):
        raise ConfigurationError("A paired transfer used a different interface index")


def verify_link_controls(
    report: dict, policy: LinkTopologyPolicy, view: SysfsNetworkView, *, firewall: LinkFirewallFacts,
) -> dict[str, object]:
    """Reconstruct one control series from the enrolled link and independent firewall listing."""
    if (
        type(report) is not dict or type(report.get("schema_version")) is not int
        or report.keys() != _REPORT_FIELDS.get(report["schema_version"])
        or report["scope"] != CONTROL_SCOPE or report["ok"] is not True or report["live_containment_verified"] is not False
        or type(report["run_id"]) is not str or not _RUN.fullmatch(report["run_id"])
        or type(firewall) is not LinkFirewallFacts
    ):
        raise ConfigurationError("Invalid paired host transfer control report")
    headers, rows = report["vnet_header_bytes"], report["controls"]
    if type(headers) is not dict or headers.keys() != set(ROLES) or type(rows) is not list:
        raise ConfigurationError("Expected both TAP header sizes and ordered paired controls")
    for size in headers.values():
        check_header_size(size)
    expected = [(role, control) for role in ROLES for control in enrolled_controls(policy, report["host_macs"], role)]
    if len(rows) != len(expected):
        raise ConfigurationError("Incomplete or extra paired controls")
    try:
        if canonical_json(report["enrollment"]) != canonical_json(link_enrollment_record(policy, view)):
            raise ConfigurationError("The paired controls differ from the selected link enrollment")
        first, opened, closing, last = (
            _read_link(report[key], policy, view, report["run_id"], attached=key.startswith("attached_"))
            for key in _PHASES
        )
        _require_host_continuity(first, opened)
        _require_host_continuity(opened, closing)
        _require_host_continuity(closing, last)
        if first.firewall.facts != firewall:
            raise ConfigurationError("The paired controls differ from the supplied firewall listing")
        previous = None
        for row, (role, control) in zip(rows, expected, strict=True):
            verify_control_row(row, policy, role, control, previous)
            previous = row
        if report["schema_version"] >= 2:
            expected_idle = {
                "before": {**rows[0]["before"], "bridge": rows[0]["bridge_before"]},
                "after": {**rows[-1]["after"], "bridge": rows[-1]["bridge_after"]},
            }
            if canonical_json(report["idle_counters"]) != canonical_json(expected_idle):
                raise ConfigurationError("The idle counters differ from the complete transfer series")
    except ConfigurationError:
        raise
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise ConfigurationError("Inconsistent host observations in the paired controls") from exc

    start, end = first.tap_channels.before.analysis.observed_at_ns, last.topology.after_ns
    clock = None
    if report["schema_version"] == 3:
        before = HostClockSample.decode(report["clock_before"], policy.namespace.boot_id)
        before.clock.require_link_scope(policy.namespace)
        after = HostClockSample.decode(report["clock_after"], policy.namespace.boot_id)
        if before.clock != after.clock:
            raise ConfigurationError("The paired controls used different host clocks")
        if not before.observed_at_ns <= start < end <= after.observed_at_ns:
            raise ConfigurationError("The host clock samples do not enclose the paired link observations")
        start, end = before.observed_at_ns, after.observed_at_ns
        clock = asdict(before.clock)
    if (
        end - start > CONTROL_SECONDS * 1_000_000_000
        or rows[0]["before_ns"] <= opened.topology.after_ns
        or rows[-1]["after_ns"] >= closing.tap_channels.before.analysis.observed_at_ns
    ):
        raise ConfigurationError("The paired controls fall outside their bounded attachment interval")
    delivered = sum(control.allowed for _, control in expected)
    return {
        "ok": True, "schema_version": 1, "scope": "verified-paired-host-link-controls",
        "run_id": report["run_id"], "link_policy_sha256": policy.link.sha256,
        "host_policy_sha256": _host_policy_sha256(first), "ruleset_sha256": firewall.ruleset_sha256,
        "ruleset_generation": first.ruleset_generation, "host_macs": report["host_macs"],
        "vnet_header_bytes": dict(headers),
        "started_ns": start, "finished_ns": end, "delivered": delivered, "not_delivered": len(rows) - delivered,
        "idle_counters_verified": report["schema_version"] >= 2, "live_containment_verified": False,
        **({"clock": clock} if clock is not None else {}),
    }


def read_control_report(report_path: Path, report_sha256: str) -> dict:
    if type(report_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", report_sha256):
        raise ConfigurationError("Supply the original paired control report SHA-256")
    raw = _read_file(report_path, MAX_CONTROL_REPORT_BYTES, "paired controls")
    if sha256(raw).hexdigest() != report_sha256:
        raise ConfigurationError("The paired control report differs from its retained SHA-256")
    return decode_json_object(raw)


def verify_control_files(
    enrollment: Path, *, ruleset: Path, report: Path, report_sha256: str, require_transfer_clock: bool = False,
) -> dict[str, object]:
    """Check a retained control series off-host without accessing the live link."""
    if type(require_transfer_clock) is not bool:
        raise ConfigurationError("The transfer clock requirement must be a boolean")
    document = read_control_report(report, report_sha256)
    policy, view = parse_paired_link_enrollment(decode_json_object(_read_file(enrollment, MAX_CONFIG_BYTES, "link enrollment")))
    raw = _read_file(ruleset, MAX_FIREWALL_JSON_BYTES, "paired firewall listing")
    try:
        firewall = inspect_link_firewall(policy.link, ruleset_json=raw, exclusive=True)
    except LinkFirewallError as exc:
        raise ConfigurationError("The supplied listing differs from the dedicated nftables policy") from exc
    result = verify_link_controls(document, policy, view, firewall=firewall)
    if require_transfer_clock and "clock" not in result:
        raise ConfigurationError("The paired transfer report lacks verified host clock readings")
    return {**result, "report_sha256": report_sha256}
