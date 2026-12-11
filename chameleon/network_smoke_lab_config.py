# SPDX-License-Identifier: GPL-3.0-or-later
"""Load protected operator enrollment for the zero-NIC network-smoke lab."""

from pathlib import Path
import sys

from . import paired_lab_config as enrollment
from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .network_smoke_control import NetworkSmokeLab
from .network_smoke_direct_logs import _require_boot_directory
from .network_smoke_enrollment import decode_network_smoke_image_receipt
from .smoke_cli import _fields
from .virtualization import _IDENTIFIER, _check_domain, _element, _parse_xml, _text


_LAB_FIELDS = enrollment._ROLE_FIELDS | {"schema_version", "logging"}


def _require_linux() -> None:
    if sys.platform != "linux":
        raise ConfigurationError("Network-smoke lab enrollment requires the Linux lab host")


def load_network_smoke_lab(path: Path) -> NetworkSmokeLab:
    """Load the reviewed zero-NIC image and native direct-file provider policy."""
    _require_linux()
    if not isinstance(path, Path):
        raise ConfigurationError("Network-smoke lab enrollment requires a configuration file path")
    raw = enrollment._read_operator_file(path, limit=MAX_CONFIG_BYTES, label="network-smoke operator configuration")
    stage = "operator configuration"
    try:
        data = _fields(decode_json_object(raw), _LAB_FIELDS, "network-smoke operator configuration")
        version = data["schema_version"]
        if type(version) is not int or version not in (1, 2):
            raise ConfigurationError("Only network-smoke operator configuration schema versions 1 and 2 are supported")
        stage = "direct logging"
        log = enrollment._direct_log_provider(data["logging"], monolithic=version == 2)
        stage = "domain and boot enrollment"
        inputs = enrollment._role_inputs(data, "network smoke")
        _require_boot_directory(log.logs, inputs["boot"])
        stage = "image receipt"
        image = decode_network_smoke_image_receipt(enrollment._read_reference(
            data["image_receipt"], limit=enrollment._MAX_IMAGE_RECEIPT_BYTES, label="network smoke image receipt",
        ))
        stage = "zero-NIC enrollment"
        lab = NetworkSmokeLab(**inputs, log=log, image=image)
        domain = _parse_xml(lab.baseline_xml, "blank baseline")
        name = _text(_element(domain, "name"))
        if _IDENTIFIER.fullmatch(name) is None:
            raise ConfigurationError("The blank baseline domain has an unsupported name")
        _check_domain(domain, lab.binding, name)
        return lab
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(f"The network-smoke {stage} is invalid. {exc}") from exc
