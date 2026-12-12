# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the deterministic initramfs for the zero-NIC netem calibration."""

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path, PurePosixPath
import re

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.evidence_manifest import canonical_json
from chameleon.netem_module import MAX_NETEM_MODULE_BYTES, read_kernel_module_identity

from . import build_blackout_probe as probe
from . import build_blackout_smoke as runtime


_ROOT = Path(__file__).resolve().parents[1]
_STDLIB = PurePosixPath("usr/lib/python3.14")
_NETWORK_PROGRAMS = frozenset({"usr/sbin/ip", "usr/sbin/tc"})
_DYNAMIC_PROGRAMS = _NETWORK_PROGRAMS | {"usr/bin/python3.14"}
_PROGRAMS = _DYNAMIC_PROGRAMS | {"lib64/ld-linux-x86-64.so.2"}
_REQUIRED = _PROGRAMS | {str(_STDLIB / "encodings/__init__.py")}
_KERNEL_RELEASE = re.compile(r"[0-9][A-Za-z0-9._+-]{0,127}")
_KERNEL_FILE = "etc/chameleon/netem-kernel.release"
_MODULE_DIRECTORY = "etc/chameleon/netem-modules"
_MODULE_ORDER = ("llc", "stp", "bridge", "tun", "sch_netem")
_MAX_SOURCE_BYTES = 128 * 1024
_PROJECT_MODULES = (
    "__init__.py", "config.py", "controller.py", "events.py", "evidence_manifest.py", "host_link_identity.py",
    "link_control_evidence.py", "link_drop_counters.py", "link_drop_evidence.py", "link_firewall.py",
    "link_hook_inventory.py", "link_topology.py", "link_upper_state.py", "netem_calibration.py",
    "netfilter_hook_reader.py", "network_frames.py", "nftables_generation.py", "paused_report.py", "probe_profile.py",
    "qdisc_statistics.py", "qemu_runtime.py", "qemu_stream_launch.py", "qualification_uart.py",
    "route_netlink.py", "simulation.py",
    "simulator_link.py", "simulator_netem.py", "storage_capacity.py", "tap_descriptor.py", "virtualization.py", "worlds.py",
)
_GUEST_TOOLS = ("netem_calibration_probe.py", "qualify_link_guest.py", "qualify_netem_guest.py")


class NetemCalibrationBuildError(probe.ProbeBuildError):
    """The reviewed calibration inputs could not be assembled."""


@dataclass(frozen=True, slots=True)
class ModuleInput:
    name: str
    path: Path
    sha256: str


@dataclass(frozen=True, slots=True)
class ModuleReceipt:
    name: str
    sha256: str
    dependencies: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class NetemCalibrationImageReceipt:
    busybox_sha256: str
    runtime_manifest_sha256: str
    kernel_release: str
    init_sha256: str
    project_sources_sha256: str
    modules: tuple[ModuleReceipt, ...]
    runtime_files: int
    runtime_bytes: int
    archive_sha256: str
    archive_bytes: int

    def to_dict(self) -> dict[str, object]:
        return {"schema_version": 1, "scope": "netem-calibration-image", **asdict(self)}


def _module_files(
    pins: tuple[ModuleInput, ...], kernel_release: str,
) -> tuple[dict[str, bytes], tuple[ModuleReceipt, ...]]:
    if type(pins) is not tuple or len(pins) > len(_MODULE_ORDER):
        raise NetemCalibrationBuildError("The calibration requires a bounded module roster")
    modules: dict[str, ModuleInput] = {}
    for pin in pins:
        if type(pin) is not ModuleInput or pin.name not in _MODULE_ORDER or pin.name in modules:
            raise NetemCalibrationBuildError("Unknown or duplicate calibration module")
        runtime._check_digest(pin.sha256, "Calibration module")
        modules[pin.name] = pin

    files: dict[str, bytes] = {}
    receipts = []
    for index, name in enumerate(_MODULE_ORDER):
        if name not in modules:
            continue
        pin = modules[name]
        raw = probe._read_source(pin.path, MAX_NETEM_MODULE_BYTES, "Calibration kernel module")
        if runtime._sha256(raw) != pin.sha256:
            raise NetemCalibrationBuildError(f"Calibration module SHA-256 does not match for {name}")
        identity = read_kernel_module_identity(raw)
        if identity.name != name or identity.release != kernel_release:
            raise NetemCalibrationBuildError(f"Calibration module name or kernel release differs for {name}")
        if any(dependency not in _MODULE_ORDER[:index] for dependency in identity.dependencies):
            raise NetemCalibrationBuildError(f"Calibration module dependencies are outside the fixed load order for {name}")
        files[f"{_MODULE_DIRECTORY}/{name}.ko"] = raw
        receipts.append(ModuleReceipt(name, pin.sha256, identity.dependencies))
    return files, tuple(receipts)


def _project_sources() -> dict[str, bytes]:
    return {
        str(_STDLIB / directory / name): probe._read_source(_ROOT / directory / name, _MAX_SOURCE_BYTES, "Calibration source")
        for directory, modules in (("chameleon", _PROJECT_MODULES), ("tools", _GUEST_TOOLS))
        for name in modules
    }


def build_netem_calibration_image(
    busybox: Path, busybox_sha256: str, runtime_root: Path, runtime_manifest: Path, runtime_manifest_sha256: str,
    kernel_release: str, output: Path, *, modules: tuple[ModuleInput, ...] = (),
) -> NetemCalibrationImageReceipt:
    """Assemble one exclusive boot image from the reviewed source and byte pins."""
    try:
        if type(kernel_release) is not str or _KERNEL_RELEASE.fullmatch(kernel_release) is None:
            raise NetemCalibrationBuildError("Supply the exact canonical calibration kernel release")
        runtime._check_digest(busybox_sha256, "BusyBox")
        runtime._check_digest(runtime_manifest_sha256, "Calibration runtime manifest")
        binary = probe._read_source(busybox, probe.MAX_BUSYBOX_BYTES, "BusyBox")
        if runtime._sha256(binary) != busybox_sha256:
            raise NetemCalibrationBuildError("BusyBox SHA-256 does not match")
        probe._validate_elf(binary)

        manifest = probe._read_source(runtime_manifest, runtime.MAX_MANIFEST_BYTES, "Calibration runtime manifest")
        if runtime._sha256(manifest) != runtime_manifest_sha256:
            raise NetemCalibrationBuildError("Calibration runtime manifest SHA-256 does not match")
        expected = runtime._manifest(manifest, extra_programs=_NETWORK_PROGRAMS, required=_REQUIRED)
        reserved = (str(_STDLIB / "chameleon"), str(_STDLIB / "tools"))
        if "usr/bin/strace" in expected or any(
            PurePosixPath(path.casefold()).is_relative_to(prefix) for path in expected for prefix in reserved
        ):
            raise NetemCalibrationBuildError("A staged path is outside the reviewed calibration runtime layout")
        files, directories, runtime_bytes = runtime._collect_runtime(
            runtime_root, expected, max_bytes=runtime.MAX_RUNTIME_BYTES, max_file_bytes=runtime.MAX_RUNTIME_FILE_BYTES,
            executables=_PROGRAMS, dynamic_programs=_DYNAMIC_PROGRAMS,
        )

        init = probe._read_source(_ROOT / "fixtures" / "netem_calibration_init.sh", probe.MAX_INIT_BYTES, "Calibration init")
        if not init.startswith(b"#!/bin/busybox sh\n") or not init.endswith(b"\n") or b"\r" in init or b"\0" in init:
            raise NetemCalibrationBuildError("Calibration init requires the reviewed BusyBox shebang and LF endings")
        module_files, module_receipts = _module_files(modules, kernel_release)
        sources = _project_sources()
        source_hashes = {name: runtime._sha256(data) for name, data in sources.items()}
        files.update(sources)
        files.update(module_files)
        files.update({"bin/busybox": binary, "init": init, _KERNEL_FILE: (kernel_release + "\n").encode("ascii")})
        directories.update({"dev", "proc", "sys", _MODULE_DIRECTORY})
        directories.update(str(parent) for file in files for parent in PurePosixPath(file).parents if parent.parts)
        image = runtime._archive(
            files, directories, runtime_executables=_PROGRAMS, read_only=frozenset({_KERNEL_FILE, *module_files}),
        )
        if len(image) >= MAX_BOOT_ARTIFACT_BYTES:
            raise NetemCalibrationBuildError("The calibration image exceeds the boot artifact byte limit")
        receipt = NetemCalibrationImageReceipt(
            busybox_sha256, runtime_manifest_sha256, kernel_release, runtime._sha256(init),
            runtime._sha256(canonical_json(source_hashes)), module_receipts,
            len(expected), runtime_bytes, runtime._sha256(image), len(image),
        )
        probe._write_new(output, image)
        return receipt
    except NetemCalibrationBuildError:
        raise
    except (OSError, ValueError) as exc:
        raise NetemCalibrationBuildError(str(exc)) from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--busybox", required=True, type=Path)
    parser.add_argument("--busybox-sha256", required=True)
    parser.add_argument("--runtime", required=True, type=Path, dest="runtime_root")
    parser.add_argument("--runtime-manifest", required=True, type=Path)
    parser.add_argument("--runtime-manifest-sha256", required=True)
    parser.add_argument("--kernel-release", required=True)
    parser.add_argument("--module", action="append", nargs=3, metavar=("NAME", "FILE", "SHA256"), default=[],
                        help="Stage one reviewed uncompressed kernel module")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        pins = tuple(ModuleInput(name, Path(path), digest) for name, path, digest in args.module)
        receipt = build_netem_calibration_image(
            args.busybox, args.busybox_sha256, args.runtime_root, args.runtime_manifest, args.runtime_manifest_sha256,
            args.kernel_release, args.output, modules=pins,
        )
    except NetemCalibrationBuildError as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(receipt.to_dict(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
