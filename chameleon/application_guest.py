# SPDX-License-Identifier: GPL-3.0-or-later
"""Closed diskless application boot format and bounded guest result protocol."""

from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import re
import stat
import sys

from .application_console import SERIAL_LIMIT, parse_console as parse_console
from .application_inputs import (
    EXTENDED_SECONDS, FORK_COLLECTOR, INPUT_COLLECTOR, INPUT_COLLECTORS, SCRATCH_FILE_BYTES, check_inputs, encode_inputs,
)
from .application_packets import PACKET_COLLECTOR, PacketScheduler, port_policy
from .application_runtime import validate_runtime
from .application_services import SHARED_COLLECTOR, ServicePolicy, check_certificate
from .application_worlds import SERVICE_COLLECTOR, application_world
from .applications import _HEADER, _PROGRAM, _identify, _read_application
from .config import MAX_CONFIG_BYTES, ConfigurationError, decode_json_object
from .evidence_manifest import canonical_json
from .operator_files import private_path, read_operator_file
from .qemu_native_firmware import NativeQemuFirmware, parse_native_qemu_firmware
from .qemu_stream_launch import _native_qemu_machine
from .virtualization import PreflightError

MEMORY_MIB = 256
BOOT_ARGS = "console=ttyS0 quiet loglevel=0 rdinit=/init panic=-1"
_PIN = re.compile("[0-9a-f]{64}")
_FIELDS = {"schema_version", "application_sha256", "kernel", "kernel_sha256", "init", "init_sha256",
           "qemu_sha256", "qemu_version", "firmware", "runs"}
_RUNTIME_LIMITS = {"loader": 2 * 1024 * 1024, "libc": 8 * 1024 * 1024, "libm": 4 * 1024 * 1024, "libbz2": 1024 * 1024}
_RUNTIME_PATHS = {
    "loader": "lib64/ld-linux-x86-64.so.2",
    "libc": "lib/x86_64-linux-gnu/libc.so.6",
    "libm": "lib/x86_64-linux-gnu/libm.so.6",
    "libbz2": "lib/x86_64-linux-gnu/libbz2.so.1.0",
}
_RUNTIME_ROLES = {2: ("loader", "libc"), 3: ("loader", "libc", "libm"), 4: ("loader", "libc", "libbz2")}
_RUNTIME_PINS = {schema: {name + "_sha256" for name in roles} for schema, roles in _RUNTIME_ROLES.items()}
RuntimeFiles = dict[str, bytes] | tuple[bytes, bytes] | tuple[bytes, bytes, bytes]
PLAN_SETTINGS = {
    "schema_version": 1, "world": "blackout", "vcpus": 1, "memory_mib": MEMORY_MIB,
    "nics": 0, "disks": 0, "kernel_arguments": BOOT_ARGS,
    "serial_limit_bytes": SERIAL_LIMIT, "collector": "application-console-v2",
}


def _static_executable(data: bytes) -> None:
    info = _identify(data)
    header = _HEADER.unpack_from(data)
    if info["elf_type"] != "ET_EXEC" or info["has_interpreter"] or any(
        _PROGRAM.unpack_from(data, header[5] + i * _PROGRAM.size)[0] == 2 for i in range(header[10])
    ):
        raise ConfigurationError("Guest execution requires a static x86-64 ET_EXEC without a dynamic segment")


def plan_settings(world: str | None, service: ServicePolicy | None = None, scheduler: PacketScheduler | None = None,
                  *, inputs_sha256: str | None = None, inputs_version: int = 1, timeout_seconds: int = 3) -> dict:
    if type(timeout_seconds) is not int or (timeout_seconds != 3 and inputs_sha256 is None):
        raise ConfigurationError("An extended deadline requires explicit guest inputs")
    if (type(inputs_version) is not int or inputs_version not in (1, 2, 3, 4)
            or (inputs_version != 1 and inputs_sha256 is None)):
        raise ConfigurationError("Invalid input mode for guest plan")
    if inputs_sha256 is not None:
        if world != "blackout" or service is not None or scheduler is not None:
            raise ConfigurationError("Guest inputs require a standalone run with --world blackout")
        if type(inputs_sha256) is not str or not _PIN.fullmatch(inputs_sha256):
            raise ConfigurationError("Invalid guest input digest")
        policy = application_world(world, timeout_seconds=timeout_seconds)
        extended = timeout_seconds == EXTENDED_SECONDS
        command = f"{BOOT_ARGS} -- blackout inputs-v{inputs_version} {{run_id}}"
        return {
            **PLAN_SETTINGS, "world_sha256": policy.sha256,
            "collector": FORK_COLLECTOR if inputs_version == 4 else INPUT_COLLECTOR,
            "inputs_sha256": inputs_sha256, "kernel_arguments": command + (f" {timeout_seconds}" if extended else ""),
            **({"timeout_seconds": timeout_seconds} if extended else {}),
            **({"inputs_version": inputs_version} if inputs_version != 1 else {}),
            **({"scratch_file_bytes": SCRATCH_FILE_BYTES} if inputs_version >= 3 else {}),
            **({"fork_limit": 1} if inputs_version == 4 else {}),
        }
    if scheduler and not service:
        raise ConfigurationError("Packet shaping requires a shared application service")
    if service is not None:
        if world is not None:
            raise ConfigurationError("A shared port supplies its own world")
        if scheduler and service.http_outage:
            raise ConfigurationError("Packet shaping does not support HTTP outages")
        policy = service.world()
        settings = {
            **PLAN_SETTINGS, "world": policy.settings()["name"], "world_sha256": policy.sha256,
            "collector": SHARED_COLLECTOR, "kernel_arguments": f"{BOOT_ARGS} -- shared",
            "service": service.settings(),
        }
        if scheduler:
            settings.update(collector=PACKET_COLLECTOR, scheduler=scheduler.settings(),
                            kernel_arguments=f"{BOOT_ARGS} -- {scheduler.arguments(service)}")
        return settings
    if world is None:
        return PLAN_SETTINGS.copy()
    policy = application_world(world)
    return {
        **PLAN_SETTINGS, "world": world, "world_sha256": policy.sha256,
        "collector": SERVICE_COLLECTOR, "kernel_arguments": f"{BOOT_ARGS} -- {world}",
    }


def with_world(plan: dict, world: str | None, service: ServicePolicy | None = None,
               scheduler: PacketScheduler | None = None) -> dict:
    """Change the policy of a validated world-aware plan, keeping the same guest inputs."""
    if input_plan_pin(plan) is not None:
        raise ConfigurationError("Guest inputs are restricted to a single Blackout run")
    return {**plan, **plan_settings(world, service, scheduler), "schema_version": plan["schema_version"]}


def runtime_schema(plan: dict) -> int:
    """Check the runtime identity before interpreting any collector's journal."""
    schema = plan.get("schema_version", 1)
    if type(schema) is not int:
        raise ConfigurationError("Invalid guest plan version")
    if schema == 1 and "runtime" not in plan:
        return schema
    pins = plan.get("runtime")
    if (
        schema not in _RUNTIME_PINS or type(pins) is not dict or pins.keys() != _RUNTIME_PINS[schema]
        or any(type(pin) is not str or not _PIN.fullmatch(pin) for pin in pins.values())
    ):
        raise ConfigurationError("Invalid guest runtime identity")
    return schema


def input_plan_pin(plan: dict) -> str | None:
    """Reject missing acknowledgements and downgrades of the input collector."""
    if (not {"inputs_sha256", "inputs_version", "scratch_file_bytes", "timeout_seconds", "fork_limit"}.intersection(plan)
            and plan.get("collector") not in INPUT_COLLECTORS
            and not str(plan.get("kernel_arguments", "")).startswith(BOOT_ARGS + " -- blackout inputs-v")):
        return None
    pin = plan.get("inputs_sha256")
    if pin is None or "service" in plan or "scheduler" in plan:
        raise ConfigurationError("Invalid guest input plan")
    if "inputs_version" in plan and plan["inputs_version"] not in (2, 3, 4):
        raise ConfigurationError("Invalid guest input version marker")
    if "timeout_seconds" in plan and plan["timeout_seconds"] != EXTENDED_SECONDS:
        raise ConfigurationError("Invalid guest timeout marker")
    settings = plan_settings("blackout", inputs_sha256=pin, inputs_version=plan.get("inputs_version", 1),
                             timeout_seconds=plan.get("timeout_seconds", 3))
    if any((key in plan) != (key in settings) for key in ("scratch_file_bytes", "fork_limit")):
        raise ConfigurationError("Guest resource allowances disagree with input mode")
    settings["schema_version"] = runtime_schema(plan)
    if canonical_json({k: plan.get(k) for k in settings}) != canonical_json(settings):
        raise ConfigurationError("Guest inputs disagree with boot settings")
    return pin


def scheduler_from_plan(plan: dict) -> PacketScheduler | None:
    schema = runtime_schema(plan)
    if plan.get("collector") == PACKET_COLLECTOR:
        scheduler = PacketScheduler(plan["scheduler"]["module_sha256"])
    elif plan.get("collector") == SHARED_COLLECTOR and "scheduler" not in plan:
        scheduler = None
    elif "scheduler" in plan or "service" in plan or plan.get("collector") == SHARED_COLLECTOR:
        raise ConfigurationError("Service settings disagree with the guest collector")
    else:
        return None
    settings = plan_settings(None, ServicePolicy(**plan["service"]), scheduler)
    settings["schema_version"] = schema
    if canonical_json({k: plan[k] for k in settings}) != canonical_json(settings):
        raise ConfigurationError("Service enrollment disagrees with guest boot settings")
    return scheduler


def _read_runtime(spec: dict, schema: int) -> dict[str, bytes]:
    roles = _RUNTIME_ROLES[schema]
    if type(spec) is not dict or spec.keys() != set(roles) | _RUNTIME_PINS[schema]:
        raise ConfigurationError("Guest runtime files differ from the selected profile version")
    parts = {}
    for name in roles:
        path, pin = spec[name], spec[name + "_sha256"]
        if type(path) is not str or not path.startswith("/") or type(pin) is not str or not _PIN.fullmatch(pin):
            raise ConfigurationError("Invalid guest runtime path or digest")
        parts[name] = read_operator_file(Path(path), limit=_RUNTIME_LIMITS[name], label="guest runtime")
        if sha256(parts[name]).hexdigest() != pin:
            raise ConfigurationError("Guest runtime digest mismatch")
    return parts


def _runtime_entries(application: bytes, runtime: RuntimeFiles) -> tuple:
    # Preserve positional callers of the libc and math profiles. New profiles
    # use explicit roles so two three-file runtimes cannot be confused.
    if type(runtime) is tuple and len(runtime) in (2, 3):
        positional = _RUNTIME_ROLES[3] if len(runtime) == 3 else _RUNTIME_ROLES[2]
        files = dict(zip(positional, runtime, strict=True))
    elif type(runtime) is dict:
        files = runtime.copy()
    else:
        raise ConfigurationError("Expected guest runtime files")
    roles = next((names for names in _RUNTIME_ROLES.values() if files.keys() == set(names)), None)
    if roles is None or any(type(part) is not bytes for part in files.values()):
        raise ConfigurationError("Expected immutable files for a single guest runtime profile")
    for role in roles:
        if len(files[role]) > _RUNTIME_LIMITS[role]:
            raise ConfigurationError(f"Guest {role} exceeds the runtime file limit")
    validate_runtime(application, **files)
    return (
        *((name, stat.S_IFDIR | 0o755, b"", 0, 0) for name in ("lib64", "lib", "lib/x86_64-linux-gnu")),
        *((_RUNTIME_PATHS[role], stat.S_IFREG | (0o555 if role == "loader" else 0o444), files[role], 0, 0)
          for role in roles),
    )


def build_initramfs(init: bytes, application: bytes, *, resolver: bool = False, certificate: bytes = b"",
                    module: bytes = b"", runtime: RuntimeFiles | None = None, inputs: bytes | None = None) -> bytes:
    """Create a deterministic newc image. No archive names come from input files."""
    _static_executable(init)
    if inputs is not None:
        check_inputs(inputs)
        if certificate or module:
            raise ConfigurationError("Guest inputs cannot be combined with a shared service")
    runtime_files = ()
    if runtime is None:
        _static_executable(application)
    else:
        runtime_files = _runtime_entries(application, runtime)
    image = bytearray()
    resolver_files = (
        ("etc", stat.S_IFDIR | 0o755, b"", 0, 0),
        ("etc/resolv.conf", stat.S_IFREG | 0o444, b"nameserver 127.0.0.1\noptions attempts:1 timeout:1\n", 0, 0),
    ) if resolver else ()
    shared_files = (
        ("dev/ttyS1", stat.S_IFCHR | 0o600, b"", 4, 65),
        ("etc/chameleon.pem", stat.S_IFREG | 0o444, certificate, 0, 0),
    ) if certificate else ()
    entries = (
        *((name, stat.S_IFDIR | 0o755, b"", 0, 0) for name in ("dev", "proc", "sys", "tmp")),
        ("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
        ("dev/null", stat.S_IFCHR | 0o666, b"", 1, 3),
        *resolver_files,
        *runtime_files,
        *([("inputs.bin", stat.S_IFREG | 0o400, inputs, 0, 0)] if inputs is not None else []),
        *shared_files,
        *([("sch_netem.ko", stat.S_IFREG | 0o400, module, 0, 0)] if module else []),
        ("init", stat.S_IFREG | 0o700, init, 0, 0),
        ("application", stat.S_IFREG | 0o555, application, 0, 0),
        ("TRAILER!!!", 0, b"", 0, 0),
    )
    for inode, (name, mode, data, major, minor) in enumerate(entries, 1):
        fields = (inode, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name) + 1, 0)
        image.extend(b"070701" + "".join(f"{field:08x}" for field in fields).encode("ascii"))
        image.extend(name.encode("ascii") + b"\0")
        image.extend(b"\0" * (-len(image) % 4))
        image.extend(data)
        image.extend(b"\0" * (-len(image) % 4))
    return bytes(image)


@dataclass(frozen=True, slots=True)
class GuestImage:
    kernel: bytes
    initramfs: bytes
    firmware: NativeQemuFirmware
    version: tuple[int, int, int]
    qemu_sha256: str
    manifest: bytes
    runs: Path
    world: str | None = None
    service: ServicePolicy | None = None
    scheduler: PacketScheduler | None = None

    @property
    def port(self) -> ServicePolicy | None:
        return port_policy(self.service, self.scheduler is not None) if self.service else None

    @property
    def digest(self) -> str:
        return sha256(self.manifest).hexdigest()


def prepare_guest(profile: Path, store: Path, pin: str, *, world: str | None = None,
                  service: ServicePolicy | None = None, certificate: bytes = b"",
                  scheduler: PacketScheduler | None = None, module: bytes = b"") -> GuestImage:
    """Snapshot verified file contents once for a deterministic, reviewable boot plan."""
    if sys.platform != "linux":
        raise ConfigurationError("Guest provisioning requires Linux")
    if scheduler:
        scheduler.verify(module)
    elif module:
        raise ConfigurationError("Unexpected guest module")
    if service is not None:
        check_certificate(certificate, service.certificate_sha256)
    elif certificate:
        raise ConfigurationError("Unexpected guest certificate")
    raw = read_operator_file(profile, limit=MAX_CONFIG_BYTES, label="guest profile", private=True)
    try:
        cfg = decode_json_object(raw)
        schema = cfg.get("schema_version")
        if (
            type(schema) is not int or (schema != 1 and schema not in _RUNTIME_ROLES)
            or cfg.keys() - {"inputs"} != (_FIELDS if schema == 1 else _FIELDS | {"runtime"})
            or any(type(cfg[k]) is not str or not _PIN.fullmatch(cfg[k]) for k in _FIELDS if k.endswith("_sha256"))
            or cfg["application_sha256"] != pin or type(cfg["qemu_version"]) is not list
            or cfg["application_sha256"] == cfg["init_sha256"]
            or any(type(cfg[k]) is not str or not cfg[k].startswith("/") for k in ("kernel", "init", "runs"))
        ):
            raise ValueError
        firmware = parse_native_qemu_firmware(cfg["firmware"])
        runs = private_path(Path(cfg["runs"]), "application runs")
        version = tuple(cfg["qemu_version"])
        machine = _native_qemu_machine(version)
    except (PreflightError, TypeError, ValueError) as exc:
        raise ConfigurationError("Guest profile or authorized application identity is invalid") from exc
    inputs = encode_inputs(cfg["inputs"]) if "inputs" in cfg else None
    inputs_sha256 = sha256(inputs).hexdigest() if inputs is not None else None
    selected = cfg.get("inputs", {})
    settings = plan_settings(world, service, scheduler, inputs_sha256=inputs_sha256,
                             inputs_version=selected.get("version", 1), timeout_seconds=selected.get("timeout_seconds", 3))
    application, _ = _read_application(store, pin)
    init = read_operator_file(Path(cfg["init"]), limit=4 * 1024 * 1024, label="guest supervisor")
    kernel = read_operator_file(Path(cfg["kernel"]), limit=64 * 1024 * 1024, label="guest kernel")
    if sha256(init).hexdigest() != cfg["init_sha256"] or sha256(kernel).hexdigest() != cfg["kernel_sha256"]:
        raise ConfigurationError("Guest boot input digest mismatch")
    runtime = None
    if schema in _RUNTIME_ROLES:
        runtime = _read_runtime(cfg["runtime"], schema)
        settings.update(schema_version=schema, runtime={key: cfg["runtime"][key] for key in _RUNTIME_PINS[schema]})
    image = build_initramfs(init, application, resolver=world is not None or service is not None,
                            certificate=certificate, module=module, runtime=runtime, inputs=inputs)
    manifest = canonical_json({
        **settings, "profile_sha256": sha256(raw).hexdigest(),
        "application_sha256": pin, "init_sha256": cfg["init_sha256"], "kernel_sha256": cfg["kernel_sha256"],
        "initramfs_sha256": sha256(image).hexdigest(), "qemu_sha256": cfg["qemu_sha256"],
        "machine": machine, "qemu_version": list(version), "firmware_sha256": dict(firmware.files),
    })
    return GuestImage(kernel, image, firmware, version, cfg["qemu_sha256"], manifest, runs, world, service, scheduler)
