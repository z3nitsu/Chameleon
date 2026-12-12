# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the digest-pinned output of the guest paired link qualification."""

from hashlib import sha256 as digest_sha256
from pathlib import Path
import re

from . import tap_channels
from .config import ConfigurationError, decode_json_object
from .evidence_manifest import _SHA256, canonical_json
from .link_firewall import render_link_firewall
from .link_topology import LinkTopologyError
from .paired_lab_config import parse_paired_link_enrollment
from .simulator_link import LinkEndpoint
from .udp_peer_probe_files import _read_file


MAX_PAIRED_LINK_QUALIFICATION_CONSOLE_BYTES = 256 * 1024
_STEM = b"CHAMELEON_PAIRED_LINK_"
_MARKERS = {_STEM + b"QUALIFICATION_V1": 1, _STEM + b"QUALIFICATION_V2": 2}
_SCOPE = "guest-paired-link-qualification"
_FIELDS = {"schema_version", "scope", "kernel_release", "enrollment", "rendered_firewall_sha256", "link_check"}
_CHECK_FIELDS = {"ok", "scope", "link_policy_sha256", "link_observation_sha256", "live_containment_verified"}
_KERNEL_RELEASE = re.compile(r"[0-9][A-Za-z0-9._+-]{0,127}")
_ANALYSIS = LinkEndpoint("11111111-1111-4111-8111-111111111111", "chana0", "02:00:00:00:77:01", 1)
_SIMULATOR = LinkEndpoint("22222222-2222-4222-8222-222222222222", "chsim0", "02:00:00:00:77:02", 1)


def _verify_record(payload: bytes, version: int) -> dict[str, object]:
    try:
        document = decode_json_object(payload)
    except ConfigurationError:
        raise ConfigurationError("Invalid paired link qualification JSON") from None
    if (
        document.keys() != _FIELDS or type(document["schema_version"]) is not int or document["schema_version"] != version
        or document["scope"] != _SCOPE or type(document["kernel_release"]) is not str
        or not _KERNEL_RELEASE.fullmatch(document["kernel_release"])
    ):
        raise ConfigurationError("The paired link qualification record has unexpected version, scope or fields")
    topology, _ = parse_paired_link_enrollment(document["enrollment"])
    link = topology.link
    if (link.bridge.name, link.analysis, link.simulator) != ("chpaired0", _ANALYSIS, _SIMULATOR):
        raise ConfigurationError("The paired link qualification differs from the reviewed guest fixture")
    check = document["link_check"]
    expected_fields = _CHECK_FIELDS | {"tap_channels"} if version == 2 else _CHECK_FIELDS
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
    if document["rendered_firewall_sha256"] != digest_sha256(render_link_firewall(link)).hexdigest():
        raise ConfigurationError("The paired link qualification firewall digest differs from the rendered policy")
    if canonical_json(document) != payload:
        raise ConfigurationError("The paired link qualification record is not canonical JSON")
    return document


def verify_paired_link_qualification_console(path: Path, *, sha256: str) -> dict[str, object]:
    """Verify one original guest observation. Independently confirm zero NICs and retirement."""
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
    return {**_verify_record(payload, version), "console_sha256": sha256, "record": {"offset": offset, "length": length}}
