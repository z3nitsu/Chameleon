# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import gzip
from io import StringIO
import json
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.evidence_manifest import canonical_json
from chameleon.link_drop_counters import render_counted_firewall
from chameleon.link_firewall import render_link_firewall
from chameleon.simulator_link import LinkBridge, LinkEndpoint, SimulatorLinkPolicy
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_blackout_smoke_build import LOADER, PYTHON, sha256
from test_build_package import _git_rows
from test_netem_module import INFO, module, signed
from test_runtime_elf_dependencies import dependency_elf
from tools import build_paired_link_qualification as image
from tools import build_package as package
from tools import qualify_paired_link_guest as paired_guest


_ROOT = Path(__file__).resolve().parents[1]
_STDLIB = "usr/lib/python3.14/"
_LIBRARY_DIR = "usr/lib/x86_64-linux-gnu/"
_SQLITE = _LIBRARY_DIR + "libsqlite3.so.0"
_LIBC = _LIBRARY_DIR + "libc.so.6"
_RELEASE = "7.0.0-44-generic"
_MODULES = (
    "chameleon/__init__.py", "chameleon/__main__.py", "chameleon/cli_arguments.py", "chameleon/paired_cli.py",
    "chameleon/link_control_evidence.py", "chameleon/link_firewall.py", "chameleon/route_netlink.py",
    "chameleon/link_drop_counters.py", "chameleon/link_drop_evidence.py", "chameleon/nftables_generation.py",
    "chameleon/paired_control_session.py", "chameleon/paired_link_controls.py", "chameleon/host_clock.py",
)
_GUEST = "tools/qualify_paired_link_guest.py"
_FRAME_GUEST = "tools/qualify_link_guest.py"
_INIT = "fixtures/paired_link_qualification_init.sh"


class PairedLinkSetupTests(unittest.TestCase):
    def test_both_persistent_taps_request_explicit_uid_zero_and_virtio_headers(self):
        with patch.object(paired_guest, "_run") as run, patch.object(paired_guest, "_set_guest_controls"):
            paired_guest._configure_link(30.0)
        requests = [call.args[0] for call in run.call_args_list if call.args[0][1] == "tuntap"]
        self.assertEqual(requests, [
            ("/usr/sbin/ip", "tuntap", "add", "dev", name, "mode", "tap", "user", "0", "vnet_hdr")
            for name in ("chana0", "chsim0")
        ])


@unittest.skipUnless(sys.platform == "linux", "Requires a POSIX shell and Linux symlink behavior")
class LinkQualificationSelectorTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.frames = self.root / "qualify_link_guest.py"
        self.paired = self.root / "qualify_paired_link_guest.py"
        self.controls = self.root / "qualify_paired_controls.py"
        source = (_ROOT / _INIT).read_text(encoding="ascii")
        # Exercise only the marker selector, with local inert files and a returning refusal path.
        block = source[source.index("\nframes=/fixture/"):source.index("\nrelease=/etc/chameleon/")]
        self.assertEqual(block.count("=/fixture/"), 3)
        block = block.replace("=/fixture/", "=")
        self.assertNotIn("/", block)
        self.assertNotIn("exec", block)
        self.selector = 'park() { exit 44; }\ncommand_line="$1"\n' + block + 'printf "%s %s" "$fixture" "$prefix"\n'

    def check_selection(self, command_line, expected=None):
        with self.subTest(command_line=command_line, expected=expected):
            result = subprocess.run(
                ("/bin/sh", "-c", self.selector, "selector", command_line), cwd=self.root,
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5, env={"LC_ALL": "C", "PATH": ""},
            )
            self.assertEqual(result.returncode, 0 if expected else 44, result.stderr)
            self.assertEqual(result.stdout, expected or "")

    def test_each_profile_requires_its_own_markers_and_only_one_fixture(self):
        frames = "chameleon.link_qualification=1"
        disable = "ipv6.disable=1"
        paired = "chameleon.paired_link_qualification=1"
        controls = "chameleon.paired_link_qualification=2"
        valid = f"{frames} {disable}"
        self.check_selection(valid)
        self.frames.touch()
        self.check_selection(f"quiet {valid}", "qualify_link_guest.py CHAMELEON_LINK_QUALIFICATION_V4")
        for invalid in (
            "", frames, disable, paired, controls, f"{valid} {frames}", f"{valid} {disable}", f"{valid} ipv6.disable=0",
            f"{valid} {paired}", f"{valid} --", f"{valid} chameleon.unknown=1",
        ):
            self.check_selection(invalid)
        self.paired.touch()
        self.check_selection(valid)
        self.check_selection(paired)
        self.frames.unlink()
        self.check_selection(paired, "qualify_paired_link_guest.py CHAMELEON_PAIRED_LINK_QUALIFICATION_V3")
        for invalid in ("", frames, valid, controls, f"{paired} {paired}", f"{paired} {disable}", f"{paired} {frames}"):
            self.check_selection(invalid)
        self.controls.touch()
        self.check_selection(paired)
        self.check_selection(controls)
        self.paired.unlink()
        self.check_selection(f"quiet {controls}", "qualify_paired_controls.py CHAMELEON_PAIRED_LINK_QUALIFICATION_V4")
        for invalid in (
            "", paired, frames, valid, f"{controls} {paired}", f"{controls} {disable}", f"{controls} {controls}",
            f"{controls} --", f"{controls} ipv6.disable=0", f"{controls} chameleon.unknown=1",
        ):
            self.check_selection(invalid)
        self.frames.touch()
        self.check_selection(valid)
        self.check_selection(controls)

    def test_refuses_a_link_for_either_the_selected_or_unselected_script(self):
        real = self.root / "inert.py"
        real.touch()
        for selected, other, marker in (
            (self.frames, self.paired, "chameleon.link_qualification=1 ipv6.disable=1"),
            (self.paired, self.frames, "chameleon.paired_link_qualification=1"),
            (self.paired, self.controls, "chameleon.paired_link_qualification=1"),
            (self.controls, self.paired, "chameleon.paired_link_qualification=2"),
        ):
            selected.symlink_to(real)
            self.check_selection(marker)
            selected.unlink()
            selected.touch()
            other.symlink_to(self.root / "absent")
            self.check_selection(marker)
            other.unlink()
            selected.unlink()


class BuildPairedLinkQualificationTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.source = self.root / "source"
        for name in (*_MODULES, _GUEST, _FRAME_GUEST, _INIT):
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

    def build(self, *, output=None, modules=(), release=_RELEASE, manifest_digest=None, **options):
        content = canonical_json({"schema_version": 1, "files": {
            path.relative_to(self.runtime).as_posix(): sha256(path.read_bytes())
            for path in self.runtime.rglob("*") if path.is_file()
        }})
        self.manifest.write_bytes(content)
        return image.build_paired_link_qualification(
            self.busybox, sha256(self.busybox.read_bytes()), self.runtime, self.manifest,
            sha256(content) if manifest_digest is None else manifest_digest,
            release, self.output if output is None else output, modules=modules, **options,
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
        self.assertNotIn("rendered_sha256", receipt.to_dict())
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
        self.assertNotIn("fixture/qualify_link_guest.py", entries)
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

    def test_frame_controls_package_only_the_selected_guest_and_pin_its_source(self):
        paired = self.build(output=self.root / "paired.cpio.gz")
        receipt = self.build(frame_controls=True)
        report = receipt.to_dict()
        self.assertEqual((report["schema_version"], report["scope"]), (1, "bridge-counted-frame-qualification-image"))
        policy = SimulatorLinkPolicy(
            LinkEndpoint("00000000-0000-4000-8000-000000000001", "chqualta0", "02:00:00:00:78:01", 1),
            LinkEndpoint("00000000-0000-4000-8000-000000000002", "chqualtb0", "02:00:00:00:78:02", 1),
            LinkBridge("chqualbr0", 4),
        )
        self.assertEqual(report["rendered_sha256"], sha256(render_counted_firewall(policy)))
        self.assertNotEqual(report["rendered_sha256"], sha256(render_link_firewall(policy)))
        self.assertNotIn("ruleset_sha256", report)
        raw = self.output.read_bytes()
        self.assertEqual((report["archive_sha256"], report["archive_bytes"]), (sha256(raw), len(raw)))
        self.assertNotEqual(receipt.archive_sha256, paired.archive_sha256)
        self.assertNotEqual(receipt.project_sources_sha256, paired.project_sources_sha256)
        entries = archive_entries(gzip.decompress(raw))
        guest = "fixture/qualify_link_guest.py"
        self.assertEqual({name for name in entries if name.startswith("fixture/")}, {guest})
        self.assertEqual(entries[guest][1], (self.source / _FRAME_GUEST).read_bytes())
        self.assertEqual(stat.S_IMODE(entries[guest][0][1]), 0o444)
        self.assertEqual(entries["init"][1], (self.source / _INIT).read_bytes())
        self.assertEqual(receipt.init_sha256, paired.init_sha256)
        self.assertEqual(entries["usr/sbin/nft"][1], (self.runtime / "usr/sbin/nft").read_bytes())
        hashes = {_STDLIB + name: sha256((self.source / name).read_bytes()) for name in _MODULES}
        hashes[guest] = sha256(entries[guest][1])
        self.assertEqual(receipt.project_sources_sha256, sha256(canonical_json(hashes)))

    def test_paired_controls_image_pins_its_only_runner_under_the_active_profile_name(self):
        idle = self.build(output=self.root / "idle.cpio.gz")
        receipt = self.build(paired_controls=True)
        report = receipt.to_dict()
        self.assertEqual((report["schema_version"], report["scope"]), (1, "paired-link-controls-image"))
        self.assertEqual(set(report), set(idle.to_dict()))
        self.assertNotEqual(receipt.archive_sha256, idle.archive_sha256)
        self.assertNotEqual(receipt.project_sources_sha256, idle.project_sources_sha256)
        entries = archive_entries(gzip.decompress(self.output.read_bytes()))
        guest = "fixture/qualify_paired_controls.py"
        self.assertEqual({name for name in entries if name.startswith("fixture/")}, {guest})
        self.assertEqual(entries[guest][1], (self.source / _GUEST).read_bytes())
        self.assertEqual(stat.S_IMODE(entries[guest][0][1]), 0o444)
        hashes = {_STDLIB + name: sha256((self.source / name).read_bytes()) for name in _MODULES}
        for name, digest in hashes.items():
            self.assertEqual(sha256(entries[name][1]), digest)
        hashes[guest] = sha256(entries[guest][1])
        self.assertEqual(receipt.project_sources_sha256, sha256(canonical_json(hashes)))

    def test_cli_reproduces_each_selection_with_the_same_reviewed_inputs(self):
        pin = self.pin("tun")
        for profile in ("idle", "frame_controls", "paired_controls"):
            with self.subTest(profile=profile):
                target = self.root / f"api-{profile}.cpio.gz"
                options = {} if profile == "idle" else {profile: True}
                expected = self.build(output=target, modules=(pin,), **options)
                output = self.root / f"cli-{profile}.cpio.gz"
                arguments = [
                    "--busybox", str(self.busybox), "--busybox-sha256", sha256(self.busybox.read_bytes()),
                    "--runtime", str(self.runtime), "--runtime-manifest", str(self.manifest),
                    "--runtime-manifest-sha256", sha256(self.manifest.read_bytes()),
                    "--kernel-release", _RELEASE, "--module", pin.name, str(pin.path), pin.sha256,
                    "--output", str(output),
                ]
                if options:
                    arguments.append("--" + profile.replace("_", "-"))
                else:
                    with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as rejected:
                        image.main([*arguments, "--frame-controls", "--paired-controls"])
                    self.assertEqual(rejected.exception.code, 2)
                    self.assertFalse(output.exists())
                with redirect_stdout(StringIO()) as stdout:
                    self.assertEqual(image.main(arguments), 0)
                self.assertEqual(json.loads(stdout.getvalue()), json.loads(json.dumps(expected.to_dict())))
                self.assertEqual(output.read_bytes(), target.read_bytes())

    def test_controls_refuse_ambiguous_selection_and_missing_guest(self):
        for option in ("frame_controls", "paired_controls"):
            for value in (None, 0, 1, "false", "true"):
                with self.subTest(option=option, value=value), self.assertRaises(image.PairedLinkQualificationBuildError):
                    self.build(**{option: value})
                self.assertFalse(self.output.exists())
        with self.assertRaises(image.PairedLinkQualificationBuildError):
            self.build(frame_controls=True, paired_controls=True)
        self.assertFalse(self.output.exists())
        (self.source / _FRAME_GUEST).unlink()
        with self.assertRaises(image.PairedLinkQualificationBuildError):
            self.build(frame_controls=True)
        self.assertFalse(self.output.exists())
        self.assertEqual(self.build().to_dict()["scope"], "paired-link-qualification-image")

    def test_paired_controls_refuse_missing_runner_or_untracked_control_modules(self):
        for omitted in ("chameleon/paired_control_session.py", "chameleon/paired_link_controls.py", "chameleon/host_clock.py"):
            modules = tuple(name for name in _MODULES if name != omitted)
            with self.subTest(omitted=omitted), patch.object(
                package, "_index", return_value=_git_rows((*package._METADATA, *modules)),
            ), self.assertRaisesRegex(image.PairedLinkQualificationBuildError, "tracked sources omit"):
                self.build(paired_controls=True)
            self.assertFalse(self.output.exists())
        (self.source / _GUEST).unlink()
        with self.assertRaises(image.PairedLinkQualificationBuildError):
            self.build(paired_controls=True)
        self.assertFalse(self.output.exists())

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
