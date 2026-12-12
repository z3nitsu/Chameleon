# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the digest-pinned output of the guest paired link qualification."""

from base64 import b64decode, b64encode
from binascii import Error as Base64Error
from hashlib import sha256 as digest_sha256
from pathlib import Path
import re

from . import tap_channels
from .config import ConfigurationError, decode_json_object
from .evidence_manifest import _SHA256, canonical_json
from .link_firewall import LinkFirewallError, inspect_link_firewall, render_link_firewall
from .link_topology import LinkTopologyError, LinkTopologyPolicy
from .link_upper_state import SysfsNetworkView
from .paired_lab_config import parse_paired_link_enrollment
from .paired_link_controls import verify_link_controls
from .paired_paused_links import verify_idle_link_observation
from .paired_run_journal import _host_policy_sha256
from .simulator_link import LinkEndpoint
from .udp_peer_probe_files import _read_file


MAX_PAIRED_LINK_QUALIFICATION_CONSOLE_BYTES = 256 * 1024
_STEM = b"CHAMELEON_PAIRED_LINK_"
PAIRED_LINK_GUEST_VERSION = 3
PAIRED_CONTROL_GUEST_VERSION = 4
MAX_COMBINED_RECORD_BYTES = 224 * 1024
CONTROL_COMMAND_SECONDS = 70
COMBINED_GUEST_SECONDS = 135
MAX_PAIRED_LINK_RECORD_BYTES = 96 * 1024
MAX_PAIRED_LINK_LISTING_BYTES = 48 * 1024
LINK_CHECK_SECONDS = 45
_MARKERS = {
    _STEM + f"QUALIFICATION_V{version}".encode("ascii"): version
    for version in (1, 2, PAIRED_LINK_GUEST_VERSION, PAIRED_CONTROL_GUEST_VERSION)
}
_SCOPE = "guest-paired-link-qualification"
_FIELDS = {"schema_version", "scope", "kernel_release", "enrollment", "rendered_firewall_sha256", "link_check"}
_FULL_FIELDS = _FIELDS | {"ruleset_base64", "check_started_ns", "check_finished_ns"}
_CONTROL_FIELDS = _FULL_FIELDS | {"controls", "controls_started_ns", "controls_finished_ns"}
_CHECK_FIELDS = {"ok", "scope", "link_policy_sha256", "link_observation_sha256", "live_containment_verified"}
_KERNEL_RELEASE = re.compile(r"[0-9][A-Za-z0-9._+-]{0,127}")
_ANALYSIS = LinkEndpoint("11111111-1111-4111-8111-111111111111", "chana0", "02:00:00:00:77:01", 1)
_SIMULATOR = LinkEndpoint("22222222-2222-4222-8222-222222222222", "chsim0", "02:00:00:00:77:02", 1)


def _verify_observation(document: dict, policy: LinkTopologyPolicy, view: SysfsNetworkView) -> None:
    check = document["link_check"]
    facts = verify_idle_link_observation(
        check["link_observation"], policy, view, expected_sha256=check["link_observation_sha256"],
    )
    start, finish = document["check_started_ns"], document["check_finished_ns"]
    if (
        type(start) is not int or type(finish) is not int
        or not 0 <= start <= facts.tap_channels.before.analysis.observed_at_ns < facts.topology.after_ns <= finish < 2**63
        or finish - start > LINK_CHECK_SECONDS * 1_000_000_000
    ):
        raise ConfigurationError("The idle link observation falls outside its bounded guest check")
    encoded = document["ruleset_base64"]
    if type(encoded) is not str or not 0 < len(encoded) <= 4 * ((MAX_PAIRED_LINK_LISTING_BYTES + 2) // 3):
        raise ConfigurationError("Invalid paired guest ruleset size")
    try:
        listing = b64decode(encoded, validate=True)
    except (ValueError, Base64Error):
        raise ConfigurationError("Invalid paired guest ruleset encoding") from None
    if len(listing) > MAX_PAIRED_LINK_LISTING_BYTES or b64encode(listing).decode("ascii") != encoded:
        raise ConfigurationError("Expected a bounded canonical paired guest ruleset")
    try:
        firewall = inspect_link_firewall(policy.link, ruleset_json=listing, exclusive=True)
    except LinkFirewallError as exc:
        raise ConfigurationError("The paired guest listing differs from its dedicated firewall policy") from exc
    if firewall != facts.firewall.facts:
        raise ConfigurationError("The paired guest listing differs from the inspected firewall")
    if document["schema_version"] == PAIRED_CONTROL_GUEST_VERSION:
        controls = verify_link_controls(document["controls"], policy, view, firewall=firewall)
        if (
            controls["idle_counters_verified"] is not True or controls["run_id"] == facts.run_id
            or controls["host_policy_sha256"] != _host_policy_sha256(facts)
        ):
            raise ConfigurationError("The transfer series requires a distinct inspection of the same idle host policy")
        opened, closed = document["controls_started_ns"], document["controls_finished_ns"]
        if (
            type(opened) is not int or type(closed) is not int
            or not finish < opened <= controls["started_ns"] < controls["finished_ns"] <= closed < 2**63
            or closed - opened > CONTROL_COMMAND_SECONDS * 1_000_000_000
            or closed - start > COMBINED_GUEST_SECONDS * 1_000_000_000
        ):
            raise ConfigurationError("The paired transfers fall outside their guest command interval")


def verify_paired_link_record(payload: bytes, version: int) -> dict[str, object]:
    """Check one bounded canonical guest record during collection or offline readback."""
    limit = MAX_COMBINED_RECORD_BYTES if version == PAIRED_CONTROL_GUEST_VERSION else MAX_PAIRED_LINK_RECORD_BYTES
    if (
        type(version) is not int or version not in _MARKERS.values()
        or type(payload) is not bytes or not 0 < len(payload) <= limit
    ):
        raise ConfigurationError("Invalid paired link record version or size")
    try:
        document = decode_json_object(payload)
    except ConfigurationError:
        raise ConfigurationError("Invalid paired link qualification JSON") from None
    if (
        document.keys() != {1: _FIELDS, 2: _FIELDS, 3: _FULL_FIELDS, 4: _CONTROL_FIELDS}[version]
        or type(document["schema_version"]) is not int or document["schema_version"] != version
        or document["scope"] != _SCOPE or type(document["kernel_release"]) is not str
        or not _KERNEL_RELEASE.fullmatch(document["kernel_release"])
    ):
        raise ConfigurationError("The paired link qualification record has unexpected version, scope or fields")
    topology, view = parse_paired_link_enrollment(document["enrollment"])
    link = topology.link
    if (link.bridge.name, link.analysis, link.simulator) != ("chpaired0", _ANALYSIS, _SIMULATOR):
        raise ConfigurationError("The paired link qualification differs from the reviewed guest fixture")
    check = document["link_check"]
    expected_fields = _CHECK_FIELDS | {1: set(), 2: {"tap_channels"}}.get(version, {"link_observation"})
    if (
        type(check) is not dict or check.keys() != expected_fields or check["ok"] is not True
        or check["scope"] != "paired-host-link" or check["live_containment_verified"] is not False
        or check["link_policy_sha256"] != link.sha256 or type(check["link_observation_sha256"]) is not str
        or not _SHA256.fullmatch(check["link_observation_sha256"])
    ):
        raise ConfigurationError("The paired link check differs from the successful enrolled-policy observation")
    if version == 2:
        try:
            tap_channels.validate_channel_report(check["tap_channels"], topology, attached=False)
        except LinkTopologyError as exc:
            raise ConfigurationError("Invalid idle TAP channel observations in the paired link qualification") from exc
    if version >= 3:
        _verify_observation(document, topology, view)
    if document["rendered_firewall_sha256"] != digest_sha256(render_link_firewall(link)).hexdigest():
        raise ConfigurationError("The paired link qualification firewall digest differs from the rendered policy")
    if canonical_json(document) != payload:
        raise ConfigurationError("The paired link qualification record is not canonical JSON")
    return document


def verify_paired_link_qualification_console(
    path: Path, *, sha256: str, require_transfer_clock: bool = False,
) -> dict[str, object]:
    """Verify one original guest observation. Independently confirm zero NICs and retirement."""
    if type(require_transfer_clock) is not bool:
        raise ConfigurationError("The transfer clock requirement must be a boolean")
    if type(sha256) is not str or not _SHA256.fullmatch(sha256):
        raise ConfigurationError("Supply the lowercase SHA-256 of the retained paired link qualification console")
    raw = _read_file(path, MAX_PAIRED_LINK_QUALIFICATION_CONSOLE_BYTES, "paired link qualification console")
    if digest_sha256(raw).hexdigest() != sha256:
        raise ConfigurationError("The paired link qualification console differs from its recorded digest")

    lines = raw.split(b"\n")
    tail = lines.pop().removesuffix(b"\r")
    version = None
    payload = b""
    offset = 0
    cursor = 0
    length = 0
    for line in lines:
        if _STEM in line:
            marker, _, payload = line.removesuffix(b"\r").partition(b" ")
            if version is not None or marker not in _MARKERS or _STEM in payload:
                raise ConfigurationError("The paired link qualification console contains an unexpected record")
            version = _MARKERS[marker]
            offset, length = cursor, len(line) + 1
        cursor += len(line) + 1
    if version is None or not payload or (tail and (_STEM in tail or _STEM.startswith(tail))):
        raise ConfigurationError("The paired link qualification console has missing or truncated records")
    document = verify_paired_link_record(payload, version)
    # An original combined console may predate the two validated host clock samples.
    if require_transfer_clock and (
        version != PAIRED_CONTROL_GUEST_VERSION or document["controls"]["schema_version"] != 3
    ):
        raise ConfigurationError("Expected a combined paired link observation with verified transfer clock samples")
    return {**document, "console_sha256": sha256, "record": {"offset": offset, "length": length}}
