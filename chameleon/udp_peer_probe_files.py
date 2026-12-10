# SPDX-License-Identifier: GPL-3.0-or-later
"""Read retained UDP probe evidence and its independent port enrollment."""

from os import fstat, stat_result
from pathlib import Path
from stat import FILE_ATTRIBUTE_REPARSE_POINT

from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .evidence import _read_regular
from .evidence_manifest import EvidenceError
from .network_attribution import NetworkAttributionError, NetworkEnvironmentBindings
from .network_environment import validate_network_environment
from .network_ethernet import EthernetPort
from .scoped_route_probe_console import MAX_ROUTE_PROBE_CONSOLE_BYTES
from .udp_peer_probe_evidence import UdpPeerProbeEvidenceError, verify_udp_peer_probe_evidence
from .udp_peer_probe_trace import (
    MAX_UDP_PEER_TRACE_BYTES, UdpPeerProbeTraceError, decode_udp_probe_port, udp_probe_port_document,
)


def udp_peer_probe_capture_enrollment(
    environment: NetworkEnvironmentBindings, *, sender: EthernetPort, receiver: EthernetPort, tagged: bool = False,
) -> dict[str, object]:
    """Export the adapter enrollment for retention separately from the captures."""
    if type(tagged) is not bool:
        raise ConfigurationError("UDP probe capture enrollment requires an explicit traffic tagging mode")
    return {
        "version": 2 if tagged else 1, "environment_sha256": environment.plan.sha256,
        "sender": udp_probe_port_document(sender), "receiver": udp_probe_port_document(receiver),
    }


def _file_identity(info: stat_result) -> tuple[int, int, int]:
    return info.st_dev, info.st_ino, info.st_size


def _file_state(info: stat_result) -> tuple[int, ...]:
    return (*_file_identity(info), info.st_mode, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns,
            getattr(info, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def _read_file(path: Path, limit: int, label: str) -> bytes:
    if "\0" in str(path):
        raise ConfigurationError(f"Invalid {label} path")
    try:
        declared = path.lstat()
        if getattr(declared, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT:
            raise ConfigurationError(f"The {label} must be an ordinary file")
        with _read_regular(path, limit) as stream:
            before = fstat(stream.fileno())
            if _file_identity(before) != _file_identity(declared):
                raise ConfigurationError(f"The {label} changed while opening")
            payload = stream.read(limit + 1)
            # Windows can report different timestamps on the path and its open descriptor.
            if (
                len(payload) != before.st_size
                or _file_state(fstat(stream.fileno())) != _file_state(before)
                or _file_state(path.lstat()) != _file_state(declared)
            ):
                raise ConfigurationError(f"The {label} changed during reading")
    except (EvidenceError, OSError) as exc:
        raise ConfigurationError(f"Cannot read {label}: {exc}") from exc
    return payload


def verify_udp_peer_probe_files(
    config_path: Path, *, enrollment_path: Path, sender_path: Path, receiver_path: Path, broker_path: Path,
) -> dict[str, object]:
    """Verify captured bytes against an independently retained adapter enrollment."""
    plan = validate_network_environment(decode_json_object(_read_file(config_path, MAX_CONFIG_BYTES, "topology")))
    enrollment = decode_json_object(_read_file(enrollment_path, MAX_CONFIG_BYTES, "enrollment"))
    if (
        enrollment.keys() != {"version", "environment_sha256", "sender", "receiver"}
        or type(enrollment["version"]) is not int or enrollment["version"] not in (1, 2)
    ):
        raise ConfigurationError("Unknown UDP probe capture enrollment version or fields")
    if enrollment["environment_sha256"] != plan.sha256:
        raise ConfigurationError("UDP probe capture enrollment differs from the validated topology")
    try:
        sender = decode_udp_probe_port(enrollment["sender"])
        receiver = decode_udp_probe_port(enrollment["receiver"])
        environment = NetworkEnvironmentBindings(sender.instance_id, plan, (sender.attachment, receiver.attachment))
        evidence = verify_udp_peer_probe_evidence(
            environment, sender=sender, receiver=receiver,
            sender_console=_read_file(sender_path, MAX_ROUTE_PROBE_CONSOLE_BYTES, "sender console"),
            receiver_console=_read_file(receiver_path, MAX_ROUTE_PROBE_CONSOLE_BYTES, "receiver console"),
            broker_trace=_read_file(broker_path, MAX_UDP_PEER_TRACE_BYTES, "broker trace"),
            tagged=enrollment["version"] == 2,
        )
    except (NetworkAttributionError, UdpPeerProbeTraceError, UdpPeerProbeEvidenceError) as exc:
        raise ConfigurationError(str(exc)) from exc
    return {"version": 1, "scope": "retained-udp-peer-probe", **evidence.to_dict()}
