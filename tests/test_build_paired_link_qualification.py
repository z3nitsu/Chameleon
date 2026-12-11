# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
import gzip
import json
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.evidence_manifest import canonical_json
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_blackout_smoke_build import LOADER, PYTHON, sha256
from test_build_package import _git_rows
from test_netem_module import INFO, module, signed
from test_runtime_elf_dependencies import dependency_elf
from tools import build_paired_link_qualification as image
from tools import build_package as package


_ROOT = Path(__file__).resolve().parents[1]
_STDLIB = "usr/lib/python3.14/"
_LIBRARY_DIR = "usr/lib/x86_64-linux-gnu/"
_SQLITE = _LIBRARY_DIR + "libsqlite3.so.0"
_LIBC = _LIBRARY_DIR + "libc.so.6"
_RELEASE = "7.0.0-44-generic"
_MODULES = ("chameleon/__init__.py", "chameleon/__main__.py", "chameleon/paired_cli.py")
_GUEST = "tools/qualify_paired_link_guest.py"
_INIT = "fixtures/paired_link_qualification_init.sh"


class BuildPairedLinkQualificationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = self.root / "source"
        for name in (*_MODULES, _GUEST, _INIT):
            member = self.source / name
            member.parent.mkdir(parents=True, exist_ok=True)
            member.write_bytes((_ROOT / name).read_bytes())
        (self.source / "chameleon/untracked.py").write_bytes(b"# Untracked input\n")
        self.enterContext(patch.object(image, "_ROOT", self.source))
        self.enterContext(patch.object(package, "_index", return_value=_git_rows((*package._METADATA, *_MODULES))))
        self.runtime = self.root / "runtime"
        self.manifest = self.root / "runtime.json"
        self.output = self.root / "qualification.cpio.gz"
        self.busybox = self.root / "busybox"
        self.busybox.write_bytes(synthetic_elf())
        for name in image._REQUIRED:
            if name in (PYTHON, "usr/sbin/ip", "usr/sbin/tc", "usr/sbin/nft"):
                self.stage(name, dependency_elf((b"libc.so.6",)))
            elif name == LOADER:
                self.stage(name, dependency_elf(interpreter=False))
            elif name.endswith(".so"):
                needed = b"libsqlite3.so.0" if "/_sqlite3." in name else b"libffi.so.8"
                self.stage(name, dependency_elf((needed,), interpreter=False))
            else:
                self.stage(name, b"# Inert standard library fixture.\n")
        for name in (_SQLITE, _LIBRARY_DIR + "libffi.so.8"):
            self.stage(name, dependency_elf((b"libc.so.6",), interpreter=False))
        self.stage(_LIBC, dependency_elf((b"ld-linux-x86-64.so.2",), interpreter=False))

    def stage(self, name, raw):
        path = self.runtime / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)

    def pin(self, name, *, dependencies=""):
        path = self.root / f"{name}.ko"
        raw = signed(module(INFO.replace(b"name=sch_netem", f"name={name}".encode("ascii")).replace(
            b"depends=\0", f"depends={dependencies}\0".encode("ascii"),
        )))
        path.write_bytes(raw)
        return image.ModuleInput(name, path, sha256(raw))

    def build(self, *, output=None, modules=(), release=_RELEASE, manifest_digest=None):
        content = canonical_json({"schema_version": 1, "files": {
            path.relative_to(self.runtime).as_posix(): sha256(path.read_bytes())
            for path in self.runtime.rglob("*") if path.is_file()
        }})
        self.manifest.write_bytes(content)
        return image.build_paired_link_qualification(
            self.busybox, sha256(self.busybox.read_bytes()), self.runtime, self.manifest,
            sha256(content) if manifest_digest is None else manifest_digest,
            release, self.output if output is None else output, modules=modules,
        )

    def test_reproducible_archive_matches_exact_tracked_runtime_and_module_bytes(self):
        netlink = self.pin("nfnetlink")
        tables = self.pin("nf_tables", dependencies="nfnetlink,libcrc32c")
        hooks = self.pin("nfnetlink_hook", dependencies="nfnetlink")
        # An omitted predecessor, libcrc32c, must be supplied by the pinned boot kernel.
        pins = (hooks, tables, netlink)
        receipt = self.build(modules=pins)
        raw = self.output.read_bytes()
        entries = archive_entries(gzip.decompress(raw))
        self.assertEqual(receipt.to_dict()["scope"], "paired-link-qualification-image")
        self.assertEqual((receipt.archive_sha256, receipt.archive_bytes), (sha256(raw), len(raw)))
        self.assertEqual(receipt.runtime_manifest_sha256, sha256(self.manifest.read_bytes()))
        self.assertEqual((receipt.runtime_files, receipt.runtime_bytes), (
            len(json.loads(self.manifest.read_bytes())["files"]),
            sum(path.stat().st_size for path in self.runtime.rglob("*") if path.is_file()),
        ))
        self.assertEqual([item.name for item in receipt.modules], ["nfnetlink", "nf_tables", "nfnetlink_hook"])
        self.assertEqual(receipt.modules[1].dependencies, ("nfnetlink", "libcrc32c"))
        for pin in pins:
            meta, data = entries[f"etc/chameleon/paired-link-modules/{pin.name}.ko"]
            self.assertEqual((stat.S_IMODE(meta[1]), data), (0o444, pin.path.read_bytes()))

        tracked = set(_MODULES)
        sources = {name.removeprefix(_STDLIB) for name in entries if name.startswith(_STDLIB + "chameleon/")
                   and name.endswith(".py")}
        self.assertEqual(sources, tracked)
        self.assertFalse(any(name.startswith(_STDLIB + "tools/") for name in entries))
        project_hashes = {}
        for name in sorted(tracked):
            path = _STDLIB + name
            self.assertEqual(entries[path][1], (self.source / name).read_bytes())
            project_hashes[path] = sha256(entries[path][1])
        guest_path = "fixture/qualify_paired_link_guest.py"
        self.assertEqual(entries[guest_path][1], (self.source / _GUEST).read_bytes())
        self.assertEqual(stat.S_IMODE(entries[guest_path][0][1]), 0o444)
        project_hashes[guest_path] = sha256(entries[guest_path][1])
        self.assertEqual(receipt.project_sources_sha256, sha256(canonical_json(project_hashes)))
        self.assertEqual(entries["init"][1], (self.source / _INIT).read_bytes())
        self.assertEqual(receipt.init_sha256, sha256(entries["init"][1]))
        self.assertEqual(entries["etc/chameleon/paired-link-kernel.release"][1], (_RELEASE + "\n").encode("ascii"))
        self.assertEqual(stat.S_IMODE(entries["run"][0][1]), 0o755)
        for name in (PYTHON, LOADER, "usr/sbin/nft", "usr/sbin/ip", "usr/sbin/tc", _SQLITE):
            self.assertEqual(entries[name][1], (self.runtime / name).read_bytes())

        again = self.root / "again.cpio.gz"
        self.assertEqual(self.build(output=again, modules=tuple(reversed(pins))), receipt)
        self.assertEqual(again.read_bytes(), raw)
        with self.assertRaises(image.PairedLinkQualificationBuildError):
            self.build(modules=pins)
        self.assertEqual(self.output.read_bytes(), raw)

    def test_refuses_invalid_module_extent_scope_release_or_dependency_order(self):
        exact = self.pin("tun")
        premature = self.pin("llc", dependencies="bridge")
        for modules, release, message in (
            ((replace(exact, sha256="f" * 64),), _RELEASE, "module SHA-256"),
            ((replace(exact, name="bridge"),), _RELEASE, "module name or kernel release"),
            ((exact,), "7.0.0-45-generic", "module name or kernel release"),
            ((exact, exact), _RELEASE, "Unknown or duplicate qualification module"),
            ((premature,), _RELEASE, "outside the fixed load order"),
            ((), _RELEASE + "\n", "canonical qualification kernel release"),
        ):
            with self.subTest(modules=modules, release=release), self.assertRaisesRegex(
                image.PairedLinkQualificationBuildError, message,
            ):
                self.build(modules=modules, release=release)
            self.assertFalse(self.output.exists())

    def test_no_output_for_unpinned_runtime_missing_elf_dependency_or_reserved_sources(self):
        with self.assertRaisesRegex(image.PairedLinkQualificationBuildError, "manifest SHA-256"):
            self.build(manifest_digest="b" * 64)

        sqlite = self.runtime / _SQLITE
        original = sqlite.read_bytes()
        sqlite.unlink()
        with self.assertRaisesRegex(image.PairedLinkQualificationBuildError, r"Runtime dependency libsqlite3\.so\.0"):
            self.build()
        self.stage(_SQLITE, original)

        self.stage(_STDLIB + "Chameleon.py", b"# Unexpected package alias.\n")
        with self.assertRaisesRegex(image.PairedLinkQualificationBuildError, "qualification runtime layout"):
            self.build()
        self.assertFalse(self.output.exists())
