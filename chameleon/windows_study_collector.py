# SPDX-License-Identifier: GPL-3.0-or-later
"""Prepare and check local inputs for the disconnected Windows observation fixture."""

from hashlib import sha256
import os
from pathlib import Path
import sys

from .config import MAX_CONFIG_BYTES, ConfigurationError
from .evidence import _write_new
from .evidence_manifest import EvidenceError, canonical_json
from .local_input import local_evidence_root, read_local_input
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


def _publish_input(path: Path, data: bytes, parent: os.stat_result) -> None:
    if sys.platform == "linux":
        from .linux_file_publication import private_receipt_output

        with private_receipt_output(path, expected_parent=parent) as publish:
            publish(data)
    else:
        if not os.path.samestat(parent, path.parent.lstat()):
            raise EvidenceError("Windows observation directory changed before publication")
        _write_new(path, data)


def prepare_observation_inputs(
    destination: Path, *, application: tuple[Path, str], drive_letter: str = "C", unquoted_image: bool = False,
) -> dict[str, object]:
    """Generate a matched pair of private launch records and the corresponding Sysmon profile."""
    if type(drive_letter) is not str or len(drive_letter) != 1 or not "A" <= drive_letter <= "Z":
        raise EvidenceError("Use one uppercase ASCII drive letter")
    if type(unquoted_image) is not bool:
        raise EvidenceError("Invalid Windows image quoting option")
    path, pin = application
    if inspect_application(path, sha256_pin=pin)["application"]["subsystem"] != "console":
        raise EvidenceError("The Windows observation fixture requires a console application")
    directory = drive_letter + ":\\ChameleonFixture\\"
    image = directory + "windows_observation.exe"
    command = image if unquoted_image else f'"{image}"'
    files = {}
    for condition in ("control", "changed"):
        files[condition + ".json"] = canonical_json({
            "schema_version": 1, "application_sha256": pin, "image": image,
            "current_directory": directory, "command_line": f"{command} --{condition}",
        }) + b"\n"
    files["sysmon.xml"] = _profile(image)
    pins = {name: sha256(data).hexdigest() for name, data in files.items()}
    with local_evidence_root(destination) as folder:
        parent = folder.lstat()
        if any(folder.iterdir()):
            raise EvidenceError("Choose an empty private directory for the Windows observation inputs")
        for name, data in files.items():
            _publish_input(folder / name, data, parent)
        if not os.path.samestat(parent, folder.lstat()) or {p.name for p in folder.iterdir()} != files.keys():
            raise EvidenceError("Windows observation directory changed during publication")
        control = folder / "control.json", pins["control.json"]
        changed = folder / "changed.json", pins["changed.json"]
        checked = study_image(pin, control, changed)
        config = read_local_input(folder / "sysmon.xml", limit=MAX_CONFIG_BYTES, label="Windows collector configuration")
        if checked != image or config != files["sysmon.xml"]:
            raise EvidenceError("Windows observation inputs changed during verification")
    return {
        "ok": True, "action": "prepare-observation-inputs", "application_sha256": pin,
        "control_invocation_sha256": control[1], "changed_invocation_sha256": changed[1],
        "collector_config_sha256": pins["sysmon.xml"],
        "live_verified": False, "guest_started": False, "execution_allowed": False,
    }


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
