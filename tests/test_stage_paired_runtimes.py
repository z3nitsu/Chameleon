# SPDX-License-Identifier: GPL-3.0-or-later

import gzip
from hashlib import sha256
import json
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.simulator_boot import enroll_simulator_boot
from chameleon.simulator_supervisor import SimulatorProviderPins
from chameleon.worlds import load_world
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_runtime_elf_dependencies import dependency_elf
from test_simulator_link import POLICY
from tools.build_blackout_smoke import build_blackout_smoke
from tools.build_network_smoke import _NETWORK_STDLIB
from tools.build_paired_images import build_paired_images


REPO = Path(__file__).resolve().parents[1]
PYTHON = "usr/bin/python3.14"
STRACE = "usr/bin/strace"
IP = "usr/sbin/ip"
TC = "usr/sbin/tc"
COREDNS = "usr/bin/coredns"
NGINX = "usr/sbin/nginx"
MULTIARCH = "usr/lib/x86_64-linux-gnu"
LOADER = "lib64/ld-linux-x86-64.so.2"
LOADER_SONAME = Path(LOADER).name
STDLIB = "usr/lib/python3.14"
CTYPES = f"{STDLIB}/lib-dynload/_ctypes.cpython-314-x86_64-linux-gnu.so"


@unittest.skipUnless(sys.platform == "linux", "Runtime staging uses Linux directory descriptors")
class StagePairedRuntimesTests(unittest.TestCase):
    def setUp(self):
        from tools.stage_paired_runtimes import PairedRuntimeStageError, stage_paired_runtimes

        self.stage = stage_paired_runtimes
        self.stage_error = PairedRuntimeStageError
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = self.root / "source"
        self.output = self.root / "stages"
        self.referenced_stdlib = dict.fromkeys(_NETWORK_STDLIB | {
            f"{STDLIB}/encodings/__init__.py", f"{STDLIB}/ipaddress.py", f"{STDLIB}/os.py",
        }, b"# inert stdlib fixture\n")
        self.common_elf = {
            PYTHON: dependency_elf((b"libcommon.so.1",)),
            IP: dependency_elf((b"libcommon.so.1",)),
            CTYPES: dependency_elf((b"libextension.so.1",), interpreter=False),
            f"{MULTIARCH}/libcommon.so.1": dependency_elf((b"libleaf.so.1",), interpreter=False),
            f"{MULTIARCH}/libleaf.so.1": dependency_elf((LOADER_SONAME.encode("ascii"),), interpreter=False),
            f"{MULTIARCH}/libextension.so.1": dependency_elf(interpreter=False),
        }
        self.loader = synthetic_elf(file_type=3)
        self.role_elf = {
            "analysis": {
                STRACE: dependency_elf((b"libtracer.so.1",)),
                f"{MULTIARCH}/libtracer.so.1": dependency_elf((b"libleaf.so.1",), interpreter=False),
            },
            "simulator": {
                TC: dependency_elf((b"libtraffic.so.1",)),
                f"{MULTIARCH}/libtraffic.so.1": dependency_elf((b"libleaf.so.1",), interpreter=False),
                COREDNS: synthetic_elf(),
                NGINX: dependency_elf((b"libhttp.so.1",)),
                f"{MULTIARCH}/libhttp.so.1": dependency_elf((b"libleaf.so.1",), interpreter=False),
            },
        }
        self.coredns = self.root / "provider-coredns"
        self.nginx = self.root / "provider-nginx"
        self.write(self.coredns, self.role_elf["simulator"][COREDNS])
        self.write(self.nginx, self.role_elf["simulator"][NGINX])
        self.boot_path = self.root / "boot.json"
        self.boot = enroll_simulator_boot(
            load_world(REPO / "examples/ghost-internet.v1.json"),
            SimulatorProviderPins(sha256(self.coredns.read_bytes()).hexdigest(), sha256(self.nginx.read_bytes()).hexdigest()),
        )
        self.boot_path.write_bytes(self.boot.canonical_json)
        self.expected = {
            role: self.referenced_stdlib | self.common_elf | specific | {LOADER: self.loader}
            for role, specific in self.role_elf.items()
        }
        sources = self.referenced_stdlib | self.common_elf | self.role_elf["analysis"] | self.role_elf["simulator"] | {
            f"{MULTIARCH}/{LOADER_SONAME}": self.loader,
            f"{STDLIB}/__pycache__/os.cpython-314.pyc": b"ignored cache",
            f"{STDLIB}/site-packages/foreign.py": b"ignored site package",
            f"{STDLIB}/dist-packages/foreign.py": b"ignored dist package",
            f"{STDLIB}/sitecustomize.py": b"ignored site customization",
            f"{MULTIARCH}/libunused.so.1": dependency_elf(interpreter=False),
        }
        for name, data in sources.items():
            if name not in (COREDNS, NGINX):
                self.write(self.source / name, data)

    def write(self, file, data):
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(data)
        file.chmod(0o755 if data.startswith(b"\x7fELF") else 0o644)

    def assemble(self, **changes):
        inputs = {"source_root": self.source, "boot_enrollment": self.boot_path, "output": self.output,
                  "coredns": self.coredns, "nginx": self.nginx}
        return self.stage(**(inputs | changes))

    def test_cli_stages_reproducible_role_specific_closures_consumed_by_builder(self):
        soname = self.source / MULTIARCH / "libcommon.so.1"
        target = soname.with_name("libcommon.so.1.2")
        soname.rename(target)
        soname.symlink_to(target.name)
        expected_receipt = self.assemble()
        second = self.root / "stages-again"
        cli = subprocess.run(
            [sys.executable, "-B", "-m", "tools.stage_paired_runtimes", "--source-root", str(self.source),
             "--boot-enrollment", str(self.boot_path), "--coredns", str(self.coredns), "--nginx", str(self.nginx),
             "--output", str(second)],
            cwd=REPO, capture_output=True, timeout=20,
        )
        self.assertEqual(cli.returncode, 0, cli.stderr)
        self.assertEqual(json.loads(cli.stdout), expected_receipt)
        report = {
            "schema_version": 1, "scope": "paired-runtime-stages", "simulator_boot_sha256": self.boot.sha256, "roles": {},
        }
        self.assertEqual(
            {path.name for path in self.output.iterdir()},
            {"analysis-runtime", "simulator-runtime", "analysis-manifest.json", "simulator-manifest.json", "complete.json"},
        )
        runtime_inputs = {}
        for role, version_key in (("analysis", "schema_version"), ("simulator", "version")):
            root = self.output / f"{role}-runtime"
            manifest = self.output / f"{role}-manifest.json"
            files = self.expected[role]
            raw = manifest.read_bytes()
            self.assertEqual(raw, (second / manifest.name).read_bytes())
            self.assertEqual(json.loads(raw), {version_key: 1, "files": {name: sha256(data).hexdigest()
                                                                       for name, data in files.items()}})
            names = {path.relative_to(root).as_posix() for path in root.rglob("*") if not path.is_dir()}
            self.assertEqual(names, files.keys())
            for name, data in files.items():
                target = root / name
                metadata = target.lstat()
                self.assertTrue(stat.S_ISREG(metadata.st_mode), name)
                self.assertEqual(metadata.st_nlink, 1, name)
                self.assertEqual(target.read_bytes(), data, name)
                self.assertEqual((second / root.name / name).read_bytes(), data, name)
            digest = sha256(raw).hexdigest()
            report["roles"][role] = {"manifest_sha256": digest, "files": len(files), "bytes": sum(map(len, files.values()))}
            runtime_inputs |= {f"{role}_runtime_root": root, f"{role}_runtime_manifest": manifest,
                               f"{role}_runtime_manifest_sha256": digest}
        marker = (self.output / "complete.json").read_bytes()
        self.assertEqual(marker, (second / "complete.json").read_bytes())
        self.assertEqual(marker, cli.stdout)
        self.assertEqual(json.loads(marker), report)
        self.assertEqual(expected_receipt, report)

        busybox = self.root / "busybox"
        self.write(busybox, synthetic_elf())
        image_set = build_paired_images(
            link=POLICY, boot_enrollment=self.boot_path, busybox=busybox,
            busybox_sha256=sha256(busybox.read_bytes()).hexdigest(), output=self.root / "images",
            fixture_version="dns-qdisc", **runtime_inputs,
        )
        self.assertEqual(image_set.simulator_boot, self.boot)
        self.assertTrue(image_set.simulator_image.dns_qdisc_permanent_neighbors)

    def test_requires_original_enabled_providers_and_refuses_extra_disabled_provider(self):
        other_nginx = self.root / "other-nginx"
        self.write(other_nginx, self.nginx.read_bytes() + b"\0")
        for index, (changes, reason) in enumerate((
            ({"coredns": None}, "Supply coredns exactly when"),
            ({"nginx": None}, "Supply nginx exactly when"),
            ({"nginx": other_nginx}, "SHA-256.*nginx differs"),
        )):
            attempted = self.root / f"invalid-provider-{index}"
            with self.subTest(changes=changes), self.assertRaisesRegex(self.stage_error, reason):
                self.assemble(output=attempted, **changes)
            self.assertFalse((attempted / "complete.json").exists())
        http_only = enroll_simulator_boot(
            load_world(REPO / "examples/custom.v1.json"), SimulatorProviderPins(http_sha256=self.boot.pins.http_sha256),
        )
        self.boot_path.write_bytes(http_only.canonical_json)
        with self.assertRaisesRegex(self.stage_error, "exactly when"):
            self.assemble()
        self.assertFalse((self.output / "complete.json").exists())
        allowed = self.root / "http-only"
        self.assertEqual(self.assemble(output=allowed, coredns=None)["simulator_boot_sha256"], http_only.sha256)
        self.assertFalse((allowed / "simulator-runtime" / COREDNS).exists())
        self.assertEqual((allowed / "simulator-runtime" / NGINX).read_bytes(), self.nginx.read_bytes())

    def test_missing_transitive_dependency_never_completes_stage(self):
        (self.source / MULTIARCH / "libleaf.so.1").unlink()
        with self.assertRaisesRegex(self.stage_error, "libleaf"):
            self.assemble()
        self.assertFalse((self.output / "complete.json").exists())

    def blackout_cli(self, output, *extra):
        return subprocess.run(
            [sys.executable, "-B", "-m", "tools.stage_paired_runtimes", "--source-root", str(self.source),
             "--blackout", "--output", str(output), *extra],
            cwd=REPO, capture_output=True, timeout=20,
        )

    def test_blackout_stages_only_the_standalone_closure_for_both_fixture_profiles(self):
        from tools.stage_paired_runtimes import stage_blackout_runtime

        # Each network program has an exclusive dependency in the source filesystem.
        for program, library in ((IP, "libip.so.1"), (COREDNS, "libdns.so.1")):
            self.write(self.source / program, dependency_elf((library.encode("ascii"),)))
            self.write(self.source / MULTIARCH / library, dependency_elf(interpreter=False))
        self.write(self.source / NGINX, self.nginx.read_bytes())
        expected = self.expected["analysis"].copy()
        del expected[IP]
        receipt = stage_blackout_runtime(source_root=self.source, output=self.output)
        self.assertEqual({path.name for path in self.output.iterdir()}, {"runtime", "manifest.json", "complete.json"})
        manifest = self.output / "manifest.json"
        raw = manifest.read_bytes()
        self.assertEqual(json.loads(raw), {
            "schema_version": 1, "files": {name: sha256(data).hexdigest() for name, data in expected.items()},
        })
        self.assertEqual(receipt, {
            "schema_version": 1, "scope": "blackout-runtime-stage", "manifest_sha256": sha256(raw).hexdigest(),
            "files": len(expected), "bytes": sum(map(len, expected.values())),
        })
        marker = (self.output / "complete.json").read_bytes()
        self.assertEqual(json.loads(marker), receipt)
        runtime = self.output / "runtime"
        self.assertEqual({path.relative_to(runtime).as_posix() for path in runtime.rglob("*") if path.is_file()},
                         expected.keys())
        for name, data in expected.items():
            self.assertEqual((runtime / name).read_bytes(), data, name)

        for program in (IP, TC, COREDNS, NGINX):
            (self.source / program).unlink()
        second = self.root / "without-network-programs"
        cli = self.blackout_cli(second)
        self.assertEqual(cli.returncode, 0, cli.stderr)
        self.assertEqual(cli.stdout, marker)
        self.assertEqual((second / "complete.json").read_bytes(), marker)
        self.assertEqual((second / "manifest.json").read_bytes(), raw)

        busybox = self.root / "busybox"
        self.write(busybox, synthetic_elf())
        for profile in ("quiet", "smoke"):
            with self.subTest(profile=profile):
                output = self.root / f"{profile}.cpio.gz"
                image = build_blackout_smoke(
                    busybox, sha256(busybox.read_bytes()).hexdigest(), runtime, manifest,
                    receipt["manifest_sha256"], output, fixture_profile=profile,
                )
                self.assertEqual(image.runtime_manifest_sha256, receipt["manifest_sha256"])
                self.assertEqual((image.runtime_files, image.runtime_bytes), (receipt["files"], receipt["bytes"]))
                entries = archive_entries(gzip.decompress(output.read_bytes()))
                self.assertEqual({name for name in entries if name.startswith("fixture/")}, {
                    f"fixture/blackout_{profile}.py", "fixture/blackout_smoke_supervisor.py",
                })
                self.assertEqual({name: entries[name][1] for name in expected}, expected)

    def test_blackout_cli_rejects_other_profiles_and_provider_inputs(self):
        for extra in (
            ("--link-qualification",), ("--boot-enrollment", str(self.boot_path)),
            ("--coredns", str(self.coredns)), ("--nginx", str(self.nginx)),
        ):
            with self.subTest(option=extra[0]):
                cli = self.blackout_cli(self.output, *extra)
                self.assertEqual(cli.returncode, 2, cli.stderr)
                self.assertEqual(cli.stdout, b"")
                self.assertFalse(self.output.exists())

    def test_blackout_requires_tracer_and_transitive_program_and_extension_dependencies(self):
        from tools.stage_paired_runtimes import stage_blackout_runtime

        for name in (STRACE, f"{MULTIARCH}/libtracer.so.1", f"{MULTIARCH}/libleaf.so.1", f"{MULTIARCH}/libextension.so.1"):
            with self.subTest(missing=name):
                (self.source / name).unlink()
                with self.assertRaises(self.stage_error) as failure:
                    stage_blackout_runtime(source_root=self.source, output=self.output)
                self.assertIn(name, str(failure.exception))
                self.assertFalse(self.output.exists())
                self.write(self.source / name, self.expected["analysis"][name])

    def test_link_qualification_stages_nftables_and_python_sqlite_without_providers(self):
        from tools.stage_paired_runtimes import stage_paired_link_runtime

        sqlite_module = f"{STDLIB}/lib-dynload/_sqlite3.cpython-314-x86_64-linux-gnu.so"
        link_files = {
            f"{STDLIB}/ctypes/__init__.py": b"# ctypes fixture\n",
            f"{STDLIB}/ctypes/_endian.py": b"# ctypes endian fixture\n",
            f"{STDLIB}/sqlite3/__init__.py": b"# sqlite fixture\n",
            f"{STDLIB}/sqlite3/dbapi2.py": b"# sqlite DB API fixture\n",
            sqlite_module: dependency_elf((b"libsqlite3.so.0",), interpreter=False),
            f"{MULTIARCH}/libsqlite3.so.0": dependency_elf(interpreter=False),
            "usr/sbin/nft": dependency_elf((b"libnftables.so.1",)),
            f"{MULTIARCH}/libnftables.so.1": dependency_elf((b"libleaf.so.1",), interpreter=False),
        }
        for name, data in link_files.items():
            self.write(self.source / name, data)
        receipt = stage_paired_link_runtime(source_root=self.source, output=self.output)
        manifest = (self.output / "manifest.json").read_bytes()
        expected = self.expected["simulator"].copy()
        for name in (NGINX, COREDNS, f"{MULTIARCH}/libhttp.so.1"):
            del expected[name]
        expected.update(link_files)
        self.assertEqual(json.loads(manifest), {
            "schema_version": 1, "files": {name: sha256(data).hexdigest() for name, data in expected.items()},
        })
        self.assertEqual(receipt, {
            "schema_version": 1, "scope": "paired-link-runtime-stage", "manifest_sha256": sha256(manifest).hexdigest(),
            "files": len(expected), "bytes": sum(map(len, expected.values())),
        })
        self.assertEqual(json.loads((self.output / "complete.json").read_bytes()), receipt)
        root = self.output / "runtime"
        self.assertEqual({path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}, expected.keys())
        for name, data in expected.items():
            self.assertEqual((root / name).read_bytes(), data, name)

        (self.source / sqlite_module).unlink()
        incomplete = self.root / "missing-sqlite"
        with self.assertRaisesRegex(self.stage_error, "required"):
            stage_paired_link_runtime(source_root=self.source, output=incomplete)
        self.assertFalse(incomplete.exists())

    def test_refuses_source_alias_escape_and_preserves_outside_bytes(self):
        ip = self.source / IP
        outside = self.root / "outside-ip"
        self.write(outside, ip.read_bytes())
        ip.unlink()
        ip.symlink_to(outside)
        with self.assertRaisesRegex(self.stage_error, "alias leaves"):
            self.assemble()
        self.assertEqual(outside.read_bytes(), self.common_elf[IP])
        self.assertFalse((self.output / "complete.json").exists())

    def test_refuses_existing_output_without_touching_its_contents(self):
        self.output.mkdir(mode=0o700)
        existing = self.output / "original"
        existing.write_bytes(b"original\n")
        with self.assertRaisesRegex(self.stage_error, "new directory"):
            self.assemble()
        self.assertEqual(set(self.output.iterdir()), {existing})
        self.assertEqual(existing.read_bytes(), b"original\n")


@unittest.skipIf(sys.platform == "linux", "This refusal applies outside Linux")
class UnsupportedStagePlatformTests(unittest.TestCase):
    def test_cli_refuses_before_creating_output(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "output"
            cli = subprocess.run(
                [sys.executable, "-B", "-m", "tools.stage_paired_runtimes", "--source-root", str(root),
                 "--boot-enrollment", str(root / "missing-boot.json"), "--output", str(output)],
                cwd=REPO, capture_output=True, timeout=10,
            )
            self.assertNotEqual(cli.returncode, 0)
            self.assertEqual(cli.stdout, b"")
            self.assertIn(b"requires Linux", cli.stderr)
            self.assertFalse(output.exists())
