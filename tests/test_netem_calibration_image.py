# SPDX-License-Identifier: GPL-3.0-or-later

import ast
import gzip
import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest

from test_blackout_probe_build import archive_entries, synthetic_elf
from test_blackout_smoke_build import ENCODINGS, LOADER, PYTHON, runtime_elf, sha256
from test_netem_module import INFO, VERMAGIC, module, signed
from tools import build_netem_calibration_image as image


_ROOT = Path(__file__).resolve().parents[1]
_STDLIB = "usr/lib/python3.14/"
_RELEASE = "7.0.0-44-generic"
_MODULE_PREFIX = "etc/chameleon/netem-modules/"


def _guest_sources() -> set[str]:
    pending = ["tools.qualify_netem_guest", "chameleon.__init__"]
    found = set()
    while pending:
        module_name = pending.pop()
        source = "/".join(module_name.split(".")) + ".py"
        if source in found:
            continue
        path = _ROOT / source
        if not path.is_file():
            continue
        found.add(source)
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.Import):
                pending.extend(item.name for item in node.names if item.name.startswith(("chameleon.", "tools.")))
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.module:
                    pending.append(module_name.rpartition(".")[0] + "." + node.module)
                elif node.level:
                    pending.extend(module_name.rpartition(".")[0] + "." + alias.name for alias in node.names)
                elif node.module and node.module.startswith(("chameleon.", "tools.")):
                    pending.append(node.module)
    return found


class NetemCalibrationImageTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.runtime = self.root / "runtime"
        self.manifest = self.root / "runtime.json"
        self.output = self.root / "calibration.cpio.gz"
        self.busybox = self.root / "busybox"
        self.busybox.write_bytes(synthetic_elf())
        interpreter = b"/" + LOADER.encode("ascii") + b"\0"
        for name in (PYTHON, "usr/sbin/ip", "usr/sbin/tc"):
            self.stage(name, runtime_elf(interpreter))
        self.stage(LOADER, runtime_elf())
        self.stage(ENCODINGS, b"# Inert encoding stub.\n")

    def stage(self, name: str, content: bytes) -> None:
        path = self.runtime / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)

    def pin(self, name: str, *, payload: bytes | None = None) -> image.ModuleInput:
        path = self.root / (name + ".ko")
        raw = signed(module(INFO.replace(b"name=sch_netem", b"name=" + name.encode("ascii")))) if payload is None else payload
        path.write_bytes(raw)
        return image.ModuleInput(name, path, sha256(raw))

    def build(self, *, output=None, release=_RELEASE, modules=(), manifest_digest=None):
        manifest = json.dumps({
            "schema_version": 1, "files": {
                file.relative_to(self.runtime).as_posix(): sha256(file.read_bytes())
                for file in self.runtime.rglob("*") if file.is_file()
            },
        }).encode("ascii")
        self.manifest.write_bytes(manifest)
        return image.build_netem_calibration_image(
            self.busybox, sha256(self.busybox.read_bytes()), self.runtime, self.manifest,
            sha256(manifest) if manifest_digest is None else manifest_digest, release,
            self.output if output is None else output, modules=modules,
        )

    def test_exact_sources_and_pinned_modules_reproduce_identical_archive(self):
        netem = self.pin("sch_netem")
        llc = self.pin("llc")
        bridge = self.pin("bridge", payload=module(INFO.replace(b"name=sch_netem", b"name=bridge").replace(b"depends=", b"depends=llc,stp")))
        # stp is supplied by the independently pinned boot kernel in this profile.
        pins = (netem, bridge, llc)
        receipt = self.build(modules=pins)
        archive = self.output.read_bytes()
        entries = archive_entries(gzip.decompress(archive))
        self.assertEqual([item.name for item in receipt.modules], ["llc", "bridge", "sch_netem"])
        self.assertEqual(receipt.modules[1].dependencies, ("llc", "stp"))
        self.assertEqual((receipt.archive_sha256, receipt.archive_bytes), (sha256(archive), len(archive)))
        source_paths = {name.removeprefix(_STDLIB) for name in entries
                        if name.startswith((_STDLIB + "chameleon/", _STDLIB + "tools/")) and name.endswith(".py")}
        self.assertEqual(source_paths, _guest_sources())
        for source in source_paths:
            self.assertEqual(entries[_STDLIB + source][1], (_ROOT / source).read_bytes())
        for pin in pins:
            self.assertEqual(entries[_MODULE_PREFIX + pin.name + ".ko"][1], pin.path.read_bytes())
        kernel_file = "etc/chameleon/netem-kernel.release"
        self.assertEqual(entries[kernel_file][1], (_RELEASE + "\n").encode("ascii"))
        for name in (kernel_file, _MODULE_PREFIX + "sch_netem.ko"):
            self.assertEqual(stat.S_IMODE(entries[name][0][1]), 0o444)
        self.assertEqual(entries["init"][1], (_ROOT / "fixtures/netem_calibration_init.sh").read_bytes())
        again = self.root / "again.cpio.gz"
        self.assertEqual(self.build(output=again, modules=tuple(reversed(pins))), receipt)
        self.assertEqual(again.read_bytes(), archive)
        with self.assertRaises(image.NetemCalibrationBuildError):
            self.build(modules=pins)
        self.assertEqual(self.output.read_bytes(), archive)

    def test_rejects_bad_module_digest_release_names_and_load_order(self):
        exact = self.pin("tun")
        wrong_name = image.ModuleInput("bridge", exact.path, exact.sha256)
        wrong_digest = image.ModuleInput("tun", exact.path, "a" * 64)
        bad_order = self.pin("llc", payload=module(INFO.replace(b"name=sch_netem", b"name=llc").replace(b"depends=", b"depends=bridge")))
        for pins, release in (((wrong_digest,), _RELEASE), ((wrong_name,), _RELEASE), ((exact, exact), _RELEASE),
                              ((bad_order,), _RELEASE), ((exact,), "7.0.0-45-generic"), ((), "7.0.0\n")):
            with self.subTest(pins=pins, release=release), self.assertRaises(image.NetemCalibrationBuildError):
                self.build(modules=pins, release=release)
            self.assertFalse(self.output.exists())

    def test_runtime_cannot_supply_unpinned_or_reserved_project_code(self):
        with self.assertRaisesRegex(image.NetemCalibrationBuildError, "manifest SHA-256"):
            self.build(manifest_digest="b" * 64)
        self.stage(_STDLIB + "tools/qualify_netem_guest.py", b"# unreviewed\n")
        with self.assertRaisesRegex(image.NetemCalibrationBuildError, "runtime layout"):
            self.build()
        self.assertFalse(self.output.exists())
