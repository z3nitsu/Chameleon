# SPDX-License-Identifier: GPL-3.0-or-later
"""Assemble the paired deployment's reviewed configuration from protected inputs."""

from pathlib import Path

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .paired_lab_config import _decode_paired_lab, _read_reference, _require_linux, parse_paired_link_enrollment
from .smoke_cli import _fields, _read_operator_file


_RECIPE_FIELDS = frozenset({
    "schema_version", "lab_schema_version", "lab_id", "deployment_sha256",
    "link_enrollment", "logging_enrollment", "analysis", "simulator",
})
_ROLE_FIELDS = frozenset({"lab_id", "baseline", "boot", "qemu_uid", "image_receipt"})
_BASELINE_FIELDS = frozenset({"baseline_xml", "binding", "storage"})


def _fragment(value: object, label: str) -> dict[str, object]:
    return decode_json_object(_read_reference(value, limit=MAX_CONFIG_BYTES, label=label))


def _role(value: object, role: str, fields: frozenset[str]) -> dict[str, object]:
    inputs = _fields(value, fields, f"paired {role} recipe")
    label = f"paired {role} baseline fragment"
    baseline = _fields(_fragment(inputs["baseline"], label), _BASELINE_FIELDS, label)
    return {key: item for key, item in inputs.items() if key != "baseline"} | baseline


def assemble_paired_lab(recipe_path: Path) -> dict[str, object]:
    """Return an existing lab document after reading and validating all enrollment sidecars."""
    _require_linux()
    recipe = decode_json_object(_read_operator_file(recipe_path, limit=MAX_CONFIG_BYTES, label="paired lab assembly recipe"))
    version = recipe.get("schema_version")
    if type(version) is not int or version != 1:
        raise ConfigurationError("Only paired lab assembly recipe schema version 1 is supported")
    lab_version = recipe.get("lab_schema_version")
    if type(lab_version) is not int or lab_version not in (1, 2, 3):
        raise ConfigurationError("The paired recipe requires lab_schema_version 1, 2 or 3")
    has_storage = lab_version == 2 or (lab_version == 3 and "evidence_storage" in recipe)
    fields = _RECIPE_FIELDS | {"evidence_storage"} if has_storage else _RECIPE_FIELDS
    data = _fields(recipe, fields, "paired lab assembly recipe")

    link = _fragment(data["link_enrollment"], "paired link enrollment")
    parse_paired_link_enrollment(link)
    document: dict[str, object] = {
        "schema_version": lab_version, "lab_id": data["lab_id"], "deployment_sha256": data["deployment_sha256"],
        "topology": link["topology"], "sysfs_view": link["sysfs_view"],
        "logging": _fragment(data["logging_enrollment"], "paired logging enrollment"),
        "analysis": _role(data["analysis"], "analysis", _ROLE_FIELDS),
        "simulator": _role(data["simulator"], "simulator", _ROLE_FIELDS | {"boot_enrollment"}),
    }
    if has_storage:
        document["evidence_storage"] = data["evidence_storage"]
    try:
        encoded = canonical_json(document) + b"\n"
    except (RecursionError, ValueError) as exc:
        raise ConfigurationError("The assembled paired lab could not be encoded as bounded JSON") from exc
    _decode_paired_lab(encoded)
    return document
