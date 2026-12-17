# SPDX-License-Identifier: GPL-3.0-or-later
"""Validate retained paired link observations without consulting the live host."""

from dataclasses import asdict
from hashlib import sha256
import re

from .config import ConfigurationError, decode_json_object
from .connected_link_observation import ConnectedLinkPreCaptureFacts
from .evidence_manifest import canonical_json
from .host_clock import HostClockSample
from .link_firewall import LinkFirewallFacts, render_link_firewall
from .link_firewall_observation import LinkFirewallObservation
from .link_hook_inventory import LinkHookInventoryFacts, _expected_registrations
from .link_qdisc_inventory import LinkQdiscInventoryFacts, _MAX_ROOT_HANDLE, _TC_H_MIN_MASK
from .link_topology import LinkTopologyPolicy, LinkTopologyProjection
from .link_upper_state import SysfsNetworkView
from .packet_socket_observation import PacketSocketAbsence
from .paired_admission import _require_host_continuity, require_capture_bracket
from .paired_run_journal import _facts_sha256, _host_policy_sha256
from .tap_channels import validate_channel_report
from .tcx_observation import TCXObservation, TCXSlotObservation


PAIRED_PAUSED_REPORT_VERSION = 4
LINK_REPORT_VERSIONS = (3, PAIRED_PAUSED_REPORT_VERSION)
PINNED_ROLE_VERSIONS = (2, *LINK_REPORT_VERSIONS)


def link_enrollment_record(policy: LinkTopologyPolicy, view: SysfsNetworkView) -> dict[str, object]:
    """Describe the topology and sysfs view shared by all three observations."""
    return {
        "schema_version": 1,
        "topology": asdict(policy),
        "sysfs_view": {"mount_device": view.mount_device, "mount_inode": view.mount_inode, "mount_id": view.mount_id},
    }


def _integer(value: object, *, minimum: int = 0, bits: int = 64) -> int:
    if type(value) is not int or not minimum <= value < 1 << bits:
        raise ConfigurationError("Invalid counter or timestamp in the paired link observation")
    return value


def _read_link(
    raw: dict, policy: LinkTopologyPolicy, view: SysfsNetworkView, run_id: str, *, attached: bool,
) -> ConnectedLinkPreCaptureFacts:
    """Reconstruct the exact host projection from its enrollment and variable observations."""
    ns, link = policy.namespace, policy.link
    devices = (
        (link.bridge.name, link.bridge.ifindex),
        (link.analysis.tap_name, policy.analysis_ifindex),
        (link.simulator.tap_name, policy.simulator_ifindex),
    )
    firewall = raw["firewall"]["facts"]
    version, ruleset = firewall["nftables_version"], firewall["ruleset_sha256"]
    if (
        type(version) is not str or not 0 < len(version) <= 64 or not version.isascii() or not version.isprintable()
        or type(ruleset) is not str or not re.fullmatch(r"[0-9a-f]{64}", ruleset)
    ):
        raise ConfigurationError("Invalid recorded paired firewall metadata")
    handles = raw["qdiscs"]["root_handles"]
    if type(handles) is not list or len(handles) != 3 or any(
        type(value) is not int or not 0 <= value <= _MAX_ROOT_HANDLE or value & _TC_H_MIN_MASK for value in handles
    ):
        raise ConfigurationError("Invalid recorded paired root queue handles")
    slots = raw["tcx"]["slots"]
    if type(slots) is not list or len(slots) != 6:
        raise ConfigurationError("Expected both TCX directions for each of the three enrolled interfaces")
    revisions = (_integer(slot["revision"], minimum=1) for slot in slots)
    channels = validate_channel_report(raw["tap_channels"], policy, attached=attached)
    hooks = _expected_registrations(link)

    def socket_check(key: str) -> PacketSocketAbsence:
        sample = raw[key]
        return PacketSocketAbsence(ns, _integer(sample["before_ns"]), _integer(sample["after_ns"]))

    facts = ConnectedLinkPreCaptureFacts(
        run_id=run_id, view=view,
        topology=LinkTopologyProjection(
            ns, link.sha256, link.bridge.ifindex, policy.analysis_ifindex, policy.simulator_ifindex,
            channels.before_ns, channels.after_ns,
        ),
        firewall=LinkFirewallObservation(ns, LinkFirewallFacts(
            link.sha256, sha256(render_link_firewall(link)).hexdigest(), ruleset, version, link.bridge.name,
            (link.analysis.tap_name, link.simulator.tap_name),
        )),
        ruleset_generation=_integer(raw["ruleset_generation"], minimum=1, bits=32),
        hooks=LinkHookInventoryFacts(
            namespace=ns, link_policy_sha256=link.sha256, enrolled_devices=devices,
            query_count=len(hooks), matched_registrations=sum(map(len, hooks.values())),
        ),
        qdiscs=LinkQdiscInventoryFacts(
            namespace=ns, link_policy_sha256=link.sha256, enrolled_devices=devices, root_handles=tuple(handles),
        ),
        tcx=TCXObservation(ns, link.sha256, tuple(
            TCXSlotObservation(index, name, direction, 0, next(revisions))
            for name, index in devices for direction in ("ingress", "egress")
        )),
        packet_sockets_before=socket_check("packet_sockets_before"),
        packet_sockets_after=socket_check("packet_sockets_after"),
        tap_channels=channels,
    )
    # Exact bytes also reject additional fields and boolean substitutions for integers.
    if canonical_json(raw) != canonical_json(asdict(facts)):
        raise ConfigurationError("The recorded link observation differs from the enrolled host projection")
    require_capture_bracket(facts, policy, taps_attached=attached)
    return facts


def link_record(
    facts: ConnectedLinkPreCaptureFacts, policy: LinkTopologyPolicy, view: SysfsNetworkView, run_id: str, *, attached: bool,
) -> dict[str, object]:
    """Convert tuple inventories to JSON arrays and check the saved form before publication."""
    raw = decode_json_object(canonical_json(asdict(facts)))
    _read_link(raw, policy, view, run_id, attached=attached)
    return raw


def verify_idle_link_observation(
    raw: object, policy: LinkTopologyPolicy, view: SysfsNetworkView, *, expected_sha256: str,
) -> ConnectedLinkPreCaptureFacts:
    """Bind a standalone check-link observation to its digest and idle enrollment."""
    if type(raw) is not dict or type(raw.get("run_id")) is not str or not re.fullmatch(
        r"[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}", raw["run_id"],
    ):
        raise ConfigurationError("Expected a standalone paired link check identifier")
    try:
        facts = _read_link(raw, policy, view, raw["run_id"], attached=False)
    except (KeyError, TypeError, ValueError, RecursionError) as exc:
        raise ConfigurationError("Invalid idle paired link observation") from exc
    if _facts_sha256(facts) != expected_sha256:
        raise ConfigurationError("The idle link observation differs from its recorded digest")
    return facts


def verify_paused_links(
    report: dict, policy: LinkTopologyPolicy, view: SysfsNetworkView, *, firewall: LinkFirewallFacts | None = None,
) -> str:
    """Bind each phase to its recorded digest and return the stable host policy digest."""
    try:
        cleanup = report["cleanup"]
        clocked = report["schema_version"] == PAIRED_PAUSED_REPORT_VERSION
        fields = {"link", "link_sha256"}
        if clocked:
            fields.add("clock_after")
        if type(cleanup) is not dict or cleanup.keys() != fields:
            raise ConfigurationError("Expected one post-reset link observation")
        run_id = report["run_id"]
        before = _read_link(report["before_start_link"], policy, view, run_id, attached=False)
        paused = _read_link(report["paused_link"], policy, view, run_id, attached=True)
        after = _read_link(cleanup["link"], policy, view, run_id, attached=False)
        if (_facts_sha256(before), _facts_sha256(paused), _facts_sha256(after)) != (
            report["link_sha256"], report["paused_link_sha256"], cleanup["link_sha256"],
        ):
            raise ConfigurationError("The paired link observations differ from their recorded digests")
        _require_host_continuity(before, paused)
        _require_host_continuity(paused, after)
        if clocked:
            start = HostClockSample.decode(report["clock_before"], policy.namespace.boot_id)
            start.clock.require_link_scope(policy.namespace)
            finish = HostClockSample.decode(cleanup["clock_after"], policy.namespace.boot_id)
            if (
                start.clock != finish.clock
                or start.observed_at_ns > before.tap_channels.before.analysis.observed_at_ns
                or finish.observed_at_ns < after.topology.after_ns
            ):
                raise ConfigurationError("The paused host clock does not bracket the link observations")
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigurationError("Invalid paired link observations across paused qualification") from exc
    # Continuity already requires identical firewall facts in all three observations.
    if firewall is not None and before.firewall.facts != firewall:
        raise ConfigurationError("The supplied nftables listing differs from the recorded firewall")
    return _host_policy_sha256(before)
