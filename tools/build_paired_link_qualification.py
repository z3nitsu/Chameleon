# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the offline initramfs for the zero-NIC paired-link qualification."""

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path, PurePosixPath

from chameleon.boot_artifacts import MAX_BOOT_ARTIFACT_BYTES
from chameleon.evidence_manifest import canonical_json
from chameleon.link_control_evidence import bridge_frame_policy
from chameleon.link_drop_counters import render_counted_firewall
from chameleon.netem_module import MAX_NETEM_MODULE_BYTES, read_kernel_module_identity

from . import build_blackout_probe as probe
from . import build_blackout_smoke as runtime
from .build_netem_calibration_image import ModuleInput, ModuleReceipt, _KERNEL_RELEASE
from .build_package import _read_input, _tracked_files
from .runtime_elf_dependencies import elf_dependencies


_ROOT = Path(__file__).resolve().parents[1]
_STDLIB = PurePosixPath("usr/lib/python3.14")
_NETWORK_PROGRAMS = frozenset({"usr/sbin/ip", "usr/sbin/tc", "usr/sbin/nft"})
_DYNAMIC_PROGRAMS = _NETWORK_PROGRAMS | {"usr/bin/python3.14"}
_PROGRAMS = _DYNAMIC_PROGRAMS | {runtime._LOAD_PATH}
_REQUIRED = _PROGRAMS | {str(_STDLIB / entry) for entry in (
    "encodings/__init__.py", "ipaddress.py", "ctypes/__init__.py", "ctypes/_endian.py",
    "sqlite3/__init__.py", "sqlite3/dbapi2.py", "lib-dynload/_ctypes.cpython-314-x86_64-linux-gnu.so",
    "lib-dynload/_sqlite3.cpython-314-x86_64-linux-gnu.so",
)}
_LIBRARIES = ("usr/lib/x86_64-linux-gnu", "lib/x86_64-linux-gnu")
_KERNEL_FILE = "etc/chameleon/paired-link-kernel.release"
_MODULE_DIRECTORY = "etc/chameleon/paired-link-modules"
_MODULE_ORDER = ("llc", "stp", "bridge", "tun", "nfnetlink", "libcrc32c", "nf_tables", "nft_meta_bridge", "nfnetlink_hook")
_GUEST = "fixture/qualify_paired_link_guest.py"
_FRAME_GUEST = "fixture/qualify_link_guest.py"
_CONTROL_GUEST = "fixture/qualify_paired_controls.py"
_MAX_SOURCE_FILES = 512
_MAX_SOURCE_BYTES = 128 * 1024
_MAX_ALL_SOURCE_BYTES = 8 * 1024 * 1024


class PairedLinkQualificationBuildError(probe.ProbeBuildError):
    """The exact qualification inputs could not be assembled."""


@dataclass(frozen=True, slots=True)
class PairedLinkQualificationImageReceipt:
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
    rendered_sha256: str | None = None
    paired_controls: bool = False

    def to_dict(self) -> dict[str, object]:
        fields = asdict(self)
        del fields["paired_controls"]
        if self.rendered_sha256 is not None:
            return {"schema_version": 1, "scope": "bridge-counted-frame-qualification-image", **fields}
        del fields["rendered_sha256"]
        scope = "paired-link-controls-image" if self.paired_controls else "paired-link-qualification-image"
        return {"schema_version": 1, "scope": scope, **fields}


def _module_files(
    pins: tuple[ModuleInput, ...], release: str,
) -> tuple[dict[str, bytes], tuple[ModuleReceipt, ...]]:
    if type(pins) is not tuple or len(pins) > len(_MODULE_ORDER):
        raise PairedLinkQualificationBuildError("The qualification requires a bounded module roster")
    requested = {}
    for pin in pins:
        if type(pin) is not ModuleInput or pin.name not in _MODULE_ORDER or pin.name in requested:
            raise PairedLinkQualificationBuildError("Unknown or duplicate qualification module")
        runtime._check_digest(pin.sha256, "Qualification module")
        requested[pin.name] = pin

    files = {}
    receipts = []
    for index, name in enumerate(_MODULE_ORDER):
        if name not in requested:
            continue
        pin = requested[name]
        raw = probe._read_source(pin.path, MAX_NETEM_MODULE_BYTES, "Qualification kernel module")
        if runtime._sha256(raw) != pin.sha256:
            raise PairedLinkQualificationBuildError(f"Qualification module SHA-256 does not match for {name}")
        identity = read_kernel_module_identity(raw)
        if identity.name != name or identity.release != release:
            raise PairedLinkQualificationBuildError(f"Qualification module name or kernel release differs for {name}")
        if any(dependency not in _MODULE_ORDER[:index] for dependency in identity.dependencies):
            raise PairedLinkQualificationBuildError(f"Qualification module dependencies are outside the fixed load order for {name}")
        files[f"{_MODULE_DIRECTORY}/{name}.ko"] = raw
        receipts.append(ModuleReceipt(name, pin.sha256, identity.dependencies))
    return files, tuple(receipts)


def _project_sources(guest: str) -> dict[str, bytes]:
    paths = tuple(name for name in _tracked_files(_ROOT) if name.startswith("chameleon/"))
    if len(paths) > _MAX_SOURCE_FILES or len({name.casefold() for name in paths}) != len(paths):
        raise PairedLinkQualificationBuildError("The tracked Python source inventory exceeds its bounds or repeats a path")
    controls = {"chameleon/paired_control_session.py", "chameleon/paired_link_controls.py", "chameleon/host_clock.py"}
    if guest == _CONTROL_GUEST and not controls.issubset(paths):
        raise PairedLinkQualificationBuildError("The tracked sources omit the paired control session, clock reader or verifier")
    files = {}
    total = 0
    for path in paths:
        content = _read_input(_ROOT / path, nonempty=True)
        total += len(content)
        if len(content) > _MAX_SOURCE_BYTES or total > _MAX_ALL_SOURCE_BYTES:
            raise PairedLinkQualificationBuildError("The tracked Python sources exceed their byte bounds")
        files[str(_STDLIB / path)] = content
    # The paired profiles share a runner. Its archive path fixes the permitted boot marker and commands.
    source = _GUEST if guest == _CONTROL_GUEST else guest
    files[guest] = probe._read_source(_ROOT / "tools" / PurePosixPath(source).name, _MAX_SOURCE_BYTES, "Qualification guest")
    return files


def _require_elf_closure(files: dict[str, bytes]) -> None:
    for path, data in files.items():
        if path.endswith(".py"):
            continue
        for dependency in elf_dependencies(path, data, executables=_PROGRAMS, dynamic_programs=_DYNAMIC_PROGRAMS):
            if dependency == PurePosixPath(runtime._LOAD_PATH).name:
                continue
            if sum(f"{directory}/{dependency}" in files for directory in _LIBRARIES) != 1:
                raise PairedLinkQualificationBuildError(f"Runtime dependency {dependency} for {path} must have one reviewed path")


def build_paired_link_qualification(
    busybox: Path, busybox_sha256: str, runtime_root: Path, runtime_manifest: Path, runtime_manifest_sha256: str,
    kernel_release: str, output: Path, *, modules: tuple[ModuleInput, ...] = (), frame_controls: bool = False,
    paired_controls: bool = False,
) -> PairedLinkQualificationImageReceipt:
    """Build one exclusive image with a pinned runtime and guest-kernel module roster."""
    try:
        if type(frame_controls) is not bool or type(paired_controls) is not bool:
            raise PairedLinkQualificationBuildError("Guest fixture selection requires explicit booleans")
        if frame_controls and paired_controls:
            raise PairedLinkQualificationBuildError("Choose only one qualification guest profile")
        guest = _FRAME_GUEST if frame_controls else _GUEST
        if paired_controls:
            guest = _CONTROL_GUEST
        if type(kernel_release) is not str or _KERNEL_RELEASE.fullmatch(kernel_release) is None:
            raise PairedLinkQualificationBuildError("Supply the exact canonical qualification kernel release")
        if output.resolve().is_relative_to(runtime_root.resolve(strict=True)):
            raise PairedLinkQualificationBuildError("The qualification output must be outside the reviewed runtime directory")
        runtime._check_digest(busybox_sha256, "BusyBox")
        runtime._check_digest(runtime_manifest_sha256, "Qualification runtime manifest")
        binary = probe._read_source(busybox, probe.MAX_BUSYBOX_BYTES, "BusyBox")
        if runtime._sha256(binary) != busybox_sha256:
            raise PairedLinkQualificationBuildError("BusyBox SHA-256 does not match")
        probe._validate_elf(binary)

        manifest = probe._read_source(runtime_manifest, runtime.MAX_MANIFEST_BYTES, "Qualification runtime manifest")
        if runtime._sha256(manifest) != runtime_manifest_sha256:
            raise PairedLinkQualificationBuildError("Qualification runtime manifest SHA-256 does not match")
        expected = runtime._manifest(manifest, extra_programs=_NETWORK_PROGRAMS, required=_REQUIRED)
        reserved = tuple(str(_STDLIB / package) for package in ("chameleon", "tools"))
        if "usr/bin/strace" in expected or any(
            path.casefold() == f"{prefix}.py" or PurePosixPath(path.casefold()).is_relative_to(prefix)
            for path in expected for prefix in reserved
        ):
            raise PairedLinkQualificationBuildError("A staged path is outside the reviewed qualification runtime layout")
        files, directories, runtime_bytes = runtime._collect_runtime(
            runtime_root, expected, max_bytes=runtime.MAX_RUNTIME_BYTES, max_file_bytes=runtime.MAX_RUNTIME_FILE_BYTES,
            executables=_PROGRAMS, dynamic_programs=_DYNAMIC_PROGRAMS,
        )
        _require_elf_closure(files)

        init = probe._read_source(_ROOT / "fixtures" / "paired_link_qualification_init.sh", probe.MAX_INIT_BYTES, "Qualification init")
        if not init.startswith(b"#!/bin/busybox sh\n") or not init.endswith(b"\n") or b"\r" in init or b"\0" in init:
            raise PairedLinkQualificationBuildError("Qualification init requires the reviewed BusyBox shebang and LF line endings")
        module_files, module_receipts = _module_files(modules, kernel_release)
        sources = _project_sources(guest)
        source_hashes = {name: runtime._sha256(data) for name, data in sources.items()}
        files.update(sources)
        files.update(module_files)
        files.update({"bin/busybox": binary, "init": init, _KERNEL_FILE: (kernel_release + "\n").encode("ascii")})
        directories.update({"dev", "proc", "sys", "run", _MODULE_DIRECTORY})
        directories.update(str(parent) for file in (*files, _MODULE_DIRECTORY) for parent in PurePosixPath(file).parents if parent.parts)
        archive = runtime._archive(
            files, directories, runtime_executables=_PROGRAMS, read_only=frozenset({guest, _KERNEL_FILE, *module_files}),
        )
        if len(archive) >= MAX_BOOT_ARTIFACT_BYTES:
            raise PairedLinkQualificationBuildError("The qualification image exceeds the boot artifact byte limit")
        receipt = PairedLinkQualificationImageReceipt(
            busybox_sha256, runtime_manifest_sha256, kernel_release, runtime._sha256(init),
            runtime._sha256(canonical_json(source_hashes)), module_receipts,
            len(expected), runtime_bytes, runtime._sha256(archive), len(archive),
            # Firewall rendering uses interface names. The live fixture observes its own indices.
            runtime._sha256(render_counted_firewall(bridge_frame_policy(4))) if frame_controls else None,
            paired_controls=paired_controls,
        )
        probe._write_new(output, archive)
        return receipt
    except PairedLinkQualificationBuildError:
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        raise PairedLinkQualificationBuildError(str(exc)) from exc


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
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument("--frame-controls", action="store_true", help="Build the bridge frame test with ingress drop counters")
    profile.add_argument("--paired-controls", action="store_true", help="Build the idle paired check and fixed TAP transfer controls")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        modules = tuple(ModuleInput(name, Path(path), digest) for name, path, digest in args.module)
        receipt = build_paired_link_qualification(
            args.busybox, args.busybox_sha256, args.runtime_root, args.runtime_manifest, args.runtime_manifest_sha256,
            args.kernel_release, args.output, modules=modules, frame_controls=args.frame_controls,
            paired_controls=args.paired_controls,
        )
    except PairedLinkQualificationBuildError as exc:
        parser.exit(1, f"{exc}\n")
    print(json.dumps(receipt.to_dict(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
