# SPDX-License-Identifier: GPL-3.0-or-later
"""Check local collector inputs for the disconnected Windows observation fixture."""

from hashlib import sha256
from pathlib import Path

from .config import MAX_CONFIG_BYTES, ConfigurationError
from .evidence_manifest import EvidenceError
from .local_input import read_local_input
from .windows_application import inspect_application
from .windows_observation_plan import read_observation_plan, study_image


_FILTERS = ("ProcessCreate", "NetworkConnect", "ProcessTerminate", "FileCreate", "RegistryEvent", "FileDeleteDetected")


def _profile(image: str) -> bytes:
    # study_image restricts the entire path to a drive letter and a fixed suffix.
    # Compare bytes without interpreting arbitrary XML, entities or external references.
    lines = [
        '<Sysmon schemaversion="4.90">',
        "  <HashAlgorithms>SHA256</HashAlgorithms>",
        "  <DnsLookup>false</DnsLookup>",
        "  <EventFiltering>",
        *(f'    <{tag} onmatch="include"><Image condition="is">{image}</Image></{tag}>' for tag in _FILTERS),
        "  </EventFiltering>",
        "</Sysmon>",
    ]
    return ("\n".join(lines) + "\n").encode("ascii")


def verify_study_collector(
    *, study_plan: tuple[Path, str], collector: Path, collector_config: Path,
    control: tuple[Path, str], changed: tuple[Path, str],
) -> dict[str, object]:
    """Check staged files only. No publisher, installed service or active policy is attested."""
    inputs = read_observation_plan(*study_plan)["inputs"]
    return {
        "ok": True, "action": "verify-study-collector", "plan_sha256": study_plan[1],
        **check_collector_files(inputs, collector, collector_config, control, changed),
        "live_verified": False, "guest_started": False, "execution_allowed": False,
    }


def check_collector_files(
    inputs: dict, collector: Path, collector_config: Path, control: tuple[Path, str], changed: tuple[Path, str],
) -> dict:
    """Bind the exact profile and both launch records to one plan's inputs."""
    if control[1] != inputs["control_invocation_sha256"] or changed[1] != inputs["changed_invocation_sha256"]:
        raise EvidenceError("Launch records differ from the Windows study plan")
    binary_pin = inputs["collector_sha256"]
    config_pin = inputs["collector_config_sha256"]
    if len({binary_pin, config_pin, inputs["application_sha256"]}) != 3:
        raise EvidenceError("Use distinct collector, configuration and application files")
    image = study_image(inputs["application_sha256"], control, changed)
    raw = read_local_input(collector_config, limit=MAX_CONFIG_BYTES, label="Windows collector configuration")
    if sha256(raw).hexdigest() != config_pin:
        raise EvidenceError("Collector configuration differs from the Windows study plan")
    profile = _profile(image)
    if raw not in (profile, profile.replace(b"\n", b"\r\n")):
        raise EvidenceError("Expected the exact Sysmon observation profile for the planned fixture image")
    try:
        descriptor = inspect_application(collector, sha256_pin=binary_pin)["application"]
    except ConfigurationError:
        raise EvidenceError("Cannot verify the pinned Windows collector executable") from None
    if descriptor["subsystem"] != "console":
        raise EvidenceError("Expected an x64 console executable for the Windows collector")
    return {
        "collector_sha256": binary_pin, "collector_config_sha256": config_pin,
        "profile": "windows-observation-sysmon-v1", "collector_bytes": descriptor["bytes"],
    }
