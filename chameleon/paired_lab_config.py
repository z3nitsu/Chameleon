# SPDX-License-Identifier: GPL-3.0-or-later
"""Load protected operator enrollment for the paired connected lab."""

from pathlib import Path
import sys
from typing import TypedDict, cast

from .boot_artifacts import BootArtifactsPolicy, _canonical_path
from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .console_capture import LogIdentity
from .direct_log_provider import DirectLogProviderPolicy, MonolithicDirectLogProviderPolicy
from .direct_log_storage import DirectLogStoragePolicy
from .evidence_storage import EvidenceStoragePolicy
from .link_topology import LinkTopologyPolicy, NetworkNamespaceIdentity
from .link_upper_state import SysfsNetworkView
from .network_smoke_direct_logs import NetworkSmokeDirectLogPolicy, NetworkSmokeDirectProviderPolicy
from .network_smoke_enrollment import decode_network_smoke_image_receipt, enroll_analysis_peer
from .paired_direct_logs import PairedDirectLogPolicy
from .paired_domain_control import PairedAnalysisLab, PairedSimulatorLab
from .paired_network_smoke_backend import PairedNetworkSmokeLab
from .qemu_runtime import QemuProcessPolicy
from .simulator_boot import MAX_SIMULATOR_BOOT_BYTES, SimulatorImageReceipt, decode_simulator_boot
from .simulator_link import LinkBridge, LinkEndpoint, SimulatorLinkError, SimulatorLinkPolicy, _link_name
from .simulator_peer_enrollment import enroll_simulator_peer
from .smoke_cli import _BOOT_FIELDS, _boot_pin, _fields, _read_operator_file
from .storage import StoragePolicy
from .virtualization import LabBinding, _MAX_XML_BYTES


_LAB_FIELDS = frozenset({
    "schema_version", "lab_id", "deployment_sha256", "topology", "sysfs_view", "logging", "analysis", "simulator",
})
_ROLE_FIELDS = frozenset({"lab_id", "binding", "storage", "baseline_xml", "boot", "qemu_uid", "image_receipt"})
_LINK_ENROLLMENT_FIELDS = frozenset({"schema_version", "topology", "sysfs_view"})
_LINK_RECIPE_FIELDS = frozenset({"schema_version", "bridge_name", "analysis", "simulator"})
_ENDPOINT_FIELDS = frozenset({"domain_uuid", "tap_name", "mac_address", "pci_bus"})
_LOG_MOUNT_FIELDS = frozenset({
    "directory", "directory_owner_uid", "directory_identity", "host_boot_id", "mount_namespace_identity",
    "mount_id", "capacity_bytes", "inode_capacity",
})
_SIMULATOR_IMAGE_FIELDS = frozenset({
    "busybox_sha256", "runtime_manifest_sha256", "enrollment_sha256", "init_sha256", "runtime_files", "runtime_bytes",
    "archive_sha256", "archive_bytes", "peer_enrollment_sha256",
})
_MAX_IMAGE_RECEIPT_BYTES = 8192


class _RoleInputs(TypedDict):
    lab_id: str
    binding: LabBinding
    storage: StoragePolicy
    baseline_xml: bytes
    boot: BootArtifactsPolicy
    qemu: QemuProcessPolicy


def _require_linux() -> None:
    if sys.platform != "linux":
        raise ConfigurationError("Paired lab enrollment requires the Linux lab host")


def _read_reference(value: object, *, limit: int, label: str) -> bytes:
    if not _canonical_path(value):
        raise ConfigurationError(f"The {label} path must be an absolute canonical Linux path")
    return _read_operator_file(Path(cast(str, value)), limit=limit, label=label)


def _topology(value: object) -> LinkTopologyPolicy:
    fields = frozenset({"link", "namespace", "analysis_ifindex", "simulator_ifindex"})
    data = _fields(value, fields, "paired link topology")
    link = _fields(data["link"], frozenset({"analysis", "simulator", "bridge"}), "paired link")
    namespace = _fields(data["namespace"], frozenset({"boot_id", "device", "inode"}), "network namespace")
    return LinkTopologyPolicy(
        link=SimulatorLinkPolicy(
            analysis=LinkEndpoint(**_fields(link["analysis"], _ENDPOINT_FIELDS, "analysis link endpoint")),
            simulator=LinkEndpoint(**_fields(link["simulator"], _ENDPOINT_FIELDS, "simulator link endpoint")),
            bridge=LinkBridge(**_fields(link["bridge"], frozenset({"name", "ifindex"}), "bridge")),
        ),
        namespace=NetworkNamespaceIdentity(**namespace),
        analysis_ifindex=cast(int, data["analysis_ifindex"]),
        simulator_ifindex=cast(int, data["simulator_ifindex"]),
    )


def _link_inputs(topology_value: object, view_value: object) -> tuple[LinkTopologyPolicy, SysfsNetworkView]:
    topology = _topology(topology_value)
    view = SysfsNetworkView(topology.namespace, **_fields(
        view_value, frozenset({"mount_device", "mount_inode", "mount_id"}), "sysfs view",
    ))
    return topology, view


def parse_paired_link_enrollment(value: object) -> tuple[LinkTopologyPolicy, SysfsNetworkView]:
    """Validate the closed host link record without consulting local host state."""
    data = _fields(value, _LINK_ENROLLMENT_FIELDS, "paired link enrollment")
    version = data["schema_version"]
    if type(version) is not int or version != 1:
        raise ConfigurationError("Only paired link enrollment schema version 1 is supported")
    try:
        return _link_inputs(data["topology"], data["sysfs_view"])
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(f"The paired topology and sysfs view are invalid. {exc}") from exc


def load_paired_link(path: Path) -> tuple[LinkTopologyPolicy, SysfsNetworkView]:
    """Load only the protected host link enrollment, without touching the network."""
    _require_linux()
    if not isinstance(path, Path):
        raise ConfigurationError("Paired link enrollment requires a configuration file path")
    raw = _read_operator_file(path, limit=MAX_CONFIG_BYTES, label="paired link enrollment")
    return parse_paired_link_enrollment(decode_json_object(raw))


def load_refusal_endpoint(path: Path) -> LinkEndpoint:
    """Load one disposable domain's reviewed device identity without a host link enrollment."""
    _require_linux()
    if not isinstance(path, Path):
        raise ConfigurationError("Device refusal requires an endpoint file path")
    raw = _read_operator_file(path, limit=MAX_CONFIG_BYTES, label="device refusal endpoint")
    data = _fields(decode_json_object(raw), _ENDPOINT_FIELDS, "device refusal endpoint")
    try:
        return LinkEndpoint(**data)
    except (SimulatorLinkError, TypeError) as exc:
        raise ConfigurationError(f"The device refusal endpoint is invalid. {exc}") from exc


def load_paired_link_recipe(path: Path) -> tuple[str, LinkEndpoint, LinkEndpoint]:
    """Read the operator-selected link identities without sampling the host."""
    _require_linux()
    raw = _read_operator_file(path, limit=MAX_CONFIG_BYTES, label="paired link recipe")
    data = _fields(decode_json_object(raw), _LINK_RECIPE_FIELDS, "paired link recipe")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ConfigurationError("Only paired link recipe schema version 1 is supported")
    bridge = data["bridge_name"]
    if not _link_name(bridge):
        raise ConfigurationError("The paired link recipe requires a dedicated Linux bridge name")
    try:
        analysis = LinkEndpoint(**_fields(data["analysis"], _ENDPOINT_FIELDS, "analysis link endpoint"))
        simulator = LinkEndpoint(**_fields(data["simulator"], _ENDPOINT_FIELDS, "simulator link endpoint"))
    except (SimulatorLinkError, TypeError) as exc:
        raise ConfigurationError(f"The paired link recipe endpoint is invalid. {exc}") from exc
    if analysis.domain_uuid == simulator.domain_uuid or analysis.mac_address == simulator.mac_address:
        raise ConfigurationError("The paired link recipe requires distinct domain UUIDs and guest MACs")
    if len({bridge, analysis.tap_name, simulator.tap_name}) != 3:
        raise ConfigurationError("The paired link recipe requires distinct bridge and TAP names")
    return cast(str, bridge), analysis, simulator


def _log_identity(value: object, label: str) -> LogIdentity:
    return LogIdentity(**_fields(value, frozenset({"device", "inode"}), label))


def _log_mount(value: object, label: str) -> DirectLogStoragePolicy:
    data = _fields(value, _LOG_MOUNT_FIELDS, label)
    return DirectLogStoragePolicy(**(data | {
        "directory_identity": _log_identity(data["directory_identity"], f"{label} directory identity"),
        "mount_namespace_identity": _log_identity(data["mount_namespace_identity"], f"{label} mount namespace"),
    }))


def _direct_log_provider(value: object, *, monolithic: bool = False) -> NetworkSmokeDirectProviderPolicy:
    provider = _fields(value, frozenset({"logs", "daemon", "driver_config_sha256"}), "direct log provider")
    logs = _fields(provider["logs"], frozenset({"serial", "diagnostics", "qemu_sha256"}), "direct log storage")
    daemon_fields = frozenset({"pid", "start_ticks", "executable_sha256", "argv_sha256", "socket_path", "socket_identity"})
    if monolithic:
        daemon_fields |= {"daemon_config_sha256"}
    daemon = _fields(provider["daemon"], daemon_fields, "provider daemon")
    daemon_type = MonolithicDirectLogProviderPolicy if monolithic else DirectLogProviderPolicy
    return NetworkSmokeDirectProviderPolicy(
        logs=NetworkSmokeDirectLogPolicy(
            serial=_log_mount(logs["serial"], "analysis serial mount"),
            diagnostics=_log_mount(logs["diagnostics"], "provider diagnostics mount"),
            qemu_sha256=cast(str, logs["qemu_sha256"]),
        ),
        daemon=daemon_type(**(daemon | {
            "socket_identity": _log_identity(daemon["socket_identity"], "provider socket identity"),
        })),
        driver_config_sha256=cast(str, provider["driver_config_sha256"]),
    )


def _logging(value: object, *, monolithic: bool = False) -> PairedDirectLogPolicy:
    data = _fields(value, frozenset({"provider", "simulator_serial"}), "paired direct logging")
    return PairedDirectLogPolicy(
        provider=_direct_log_provider(data["provider"], monolithic=monolithic),
        simulator_serial=_log_mount(data["simulator_serial"], "simulator serial mount"),
    )


def _role_inputs(data: dict[str, object], role: str) -> _RoleInputs:
    binding, storage = data["binding"], data["storage"]
    if not isinstance(binding, dict) or not isinstance(storage, dict):
        raise ConfigurationError(f"The {role} binding and storage policies must be JSON objects")
    boot = _fields(data["boot"], _BOOT_FIELDS, f"{role} boot policy")
    return {
        "lab_id": cast(str, data["lab_id"]),
        "binding": LabBinding.from_mapping(binding),
        "storage": StoragePolicy.from_mapping(storage),
        "baseline_xml": _read_reference(data["baseline_xml"], limit=_MAX_XML_BYTES, label=f"{role} baseline XML"),
        "boot": BootArtifactsPolicy(
            cast(str, boot["directory"]), cast(int, boot["directory_owner_uid"]),
            _boot_pin(boot["kernel"]), _boot_pin(boot["initrd"]),
        ),
        "qemu": QemuProcessPolicy(cast(int, data["qemu_uid"])),
    }


def _simulator_image(value: object) -> SimulatorImageReceipt:
    raw = _read_reference(value, limit=_MAX_IMAGE_RECEIPT_BYTES, label="simulator image receipt")
    data = decode_json_object(raw)
    optional = {
        "netem_module_sha256", "common_archive_members_v1_sha256", "dns_qdisc_analysis_peer_sha256",
        "dns_qdisc_permanent_neighbors", "analysis_neighbor_sha256",
    }
    fields = _SIMULATOR_IMAGE_FIELDS | (data.keys() & optional)
    if "common_archive_members_v1_sha256" in data and data["common_archive_members_v1_sha256"] is None:
        raise ConfigurationError("The simulator common archive member digest must be omitted when unavailable")
    if "dns_qdisc_analysis_peer_sha256" in data and data["dns_qdisc_analysis_peer_sha256"] is None:
        raise ConfigurationError("The simulator DNS qdisc analysis peer digest must be omitted when unavailable")
    if "dns_qdisc_permanent_neighbors" in data and data["dns_qdisc_permanent_neighbors"] is not True:
        raise ConfigurationError("The simulator permanent neighbor mode must be true or omitted")
    if "analysis_neighbor_sha256" in data and data["analysis_neighbor_sha256"] is None:
        raise ConfigurationError("The simulator analysis neighbor digest must be omitted when unavailable")
    return SimulatorImageReceipt(**_fields(data, fields, "simulator image receipt"))


def load_paired_lab(path: Path) -> PairedNetworkSmokeLab:
    """Load lab enrollment and its reviewed sidecars without changing the deployment."""
    _require_linux()
    if not isinstance(path, Path):
        raise ConfigurationError("Paired lab enrollment requires a configuration file path")
    return _decode_paired_lab(_read_operator_file(path, limit=MAX_CONFIG_BYTES, label="paired operator configuration"))


def _decode_paired_lab(raw: bytes) -> PairedNetworkSmokeLab:
    """Validate saved or assembled enrollment bytes with the same protected sidecar reads."""
    if not 0 < len(raw) <= MAX_CONFIG_BYTES:
        raise ConfigurationError("The paired operator configuration must fit its bounded JSON file")
    stage = "operator configuration"
    try:
        decoded = decode_json_object(raw)
        version = decoded.get("schema_version")
        if type(version) is not int or version not in (1, 2, 3):
            raise ConfigurationError("Only paired operator configuration schema versions 1, 2 and 3 are supported")
        has_storage = version == 2 or (version == 3 and "evidence_storage" in decoded)
        data = _fields(decoded, _LAB_FIELDS | {"evidence_storage"} if has_storage else _LAB_FIELDS, "paired operator configuration")
        evidence_storage = EvidenceStoragePolicy.from_mapping(data["evidence_storage"]) if has_storage else None
        stage = "topology and sysfs view"
        topology, view = _link_inputs(data["topology"], data["sysfs_view"])
        stage = "direct logging"
        log = _logging(data["logging"], monolithic=version == 3)
        stage = "role enrollment"
        analysis = _fields(data["analysis"], _ROLE_FIELDS, "analysis role")
        simulator = _fields(data["simulator"], _ROLE_FIELDS | {"boot_enrollment"}, "simulator role")
        stage = "analysis enrollment"
        a = _role_inputs(analysis, "analysis")
        analysis_image = decode_network_smoke_image_receipt(_read_reference(
            analysis["image_receipt"], limit=_MAX_IMAGE_RECEIPT_BYTES, label="analysis image receipt",
        ))
        stage = "simulator enrollment"
        s = _role_inputs(simulator, "simulator")
        simulator_boot = decode_simulator_boot(_read_reference(
            simulator["boot_enrollment"], limit=MAX_SIMULATOR_BOOT_BYTES, label="simulator boot enrollment",
        ))
        simulator_image = _simulator_image(simulator["image_receipt"])
        shared = {"topology": topology, "log": log, "deployment_sha256": cast(str, data["deployment_sha256"])}
        stage = "analysis enrollment"
        analysis_lab = PairedAnalysisLab(
            **a, **shared, peer_boot=s["boot"], image=analysis_image, peer_enrollment=enroll_analysis_peer(topology.link),
        )
        stage = "simulator enrollment"
        simulator_lab = PairedSimulatorLab(
            **s, **shared, peer_boot=a["boot"], image=simulator_image, simulator_boot=simulator_boot,
            peer_enrollment=enroll_simulator_peer(simulator_boot, topology.link),
        )
        stage = "deployment enrollment"
        lab = PairedNetworkSmokeLab(
            lab_id=cast(str, data["lab_id"]), analysis=analysis_lab, simulator=simulator_lab, view=view,
            evidence_storage=evidence_storage,
        )
        # Provenance also checks that both roles enroll distinct physical resources.
        _ = lab.provenance
        return lab
    except (TypeError, ValueError) as exc:
        raise ConfigurationError(f"The paired {stage} is invalid. {exc}") from exc
