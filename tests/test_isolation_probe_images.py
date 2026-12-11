# SPDX-License-Identifier: GPL-3.0-or-later
"""Build the fixed isolation image set and inspect its original newc archives."""

from copy import deepcopy
import gzip
import os
from pathlib import Path
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.broker_isolation_fixture import isolation_fixture
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.guest_route_enrollment import decode_scoped_guest_routes
from chameleon.isolation_probe_enrollment import ISOLATION_PROBE_FILE, decode_isolation_probe, require_isolation_probe_routes
from chameleon.isolation_probe_images import decode_isolation_probe_images
from chameleon.probe_profile import ISOLATION_PROBE_KERNEL_COMMAND_LINE
from chameleon.scoped_route_probe_receipt import ScopedIsolationProbeReceipt
from test_blackout_probe_build import archive_entries, synthetic_elf
from test_blackout_smoke_build import ENCODINGS, LIBC, LOADER, PYTHON, runtime_elf, sha256
from tools import build_isolation_probe_images as builder, build_scoped_route_probe as scoped
from tools.build_scoped_route_probe import ScopedRouteProbeBuildError, build_scoped_route_probe


_REPOSITORY = Path(__file__).resolve().parents[1]
_MARKER = "complete.json"
_ROUTE_SIDECAR = "etc/chameleon/scoped-guest-routes.v1.json"
_ISOLATION_SIDECAR = f"etc/chameleon/{ISOLATION_PROBE_FILE}"
_ROLES = ("sender", "receiver", "witness")
_INSTANCES = ("alpha", "beta")


class IsolationProbeImagesTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve(strict=True)
        self.busybox = self.root / "busybox"
        self.busybox.write_bytes(synthetic_elf())
        self.busybox_digest = sha256(self.busybox.read_bytes())
        self.runtime = self.root / "runtime"
        interpreter = b"/" + LOADER.encode("ascii") + b"\0"
        files = {
            PYTHON: runtime_elf(interpreter), "usr/sbin/ip": runtime_elf(interpreter), LOADER: runtime_elf(),
            LIBC: runtime_elf(), ENCODINGS: b"# Inert encoding fixture.\n",
        }
        for name, content in files.items():
            path = self.runtime / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        self.runtime_manifest = self.root / "runtime.json"
        manifest = canonical_json({"schema_version": 1, "files": {name: sha256(raw) for name, raw in files.items()}})
        self.runtime_manifest.write_bytes(manifest)
        self.runtime_digest = sha256(manifest)
        self.inputs = self.busybox, self.busybox_digest, self.runtime, self.runtime_manifest, self.runtime_digest

    def _cli(self, output, *options):
        return subprocess.run(
            (sys.executable, "-B", "-m", "tools.build_isolation_probe_images", "--busybox", str(self.busybox),
             "--busybox-sha256", self.busybox_digest, "--runtime-root", str(self.runtime), "--runtime-manifest",
             str(self.runtime_manifest), "--runtime-manifest-sha256", self.runtime_digest, "--output", str(output), *options),
            cwd=_REPOSITORY, capture_output=True, timeout=30, check=False,
        )

    def test_builds_exact_six_images_and_repeats_through_the_cli(self):
        first, repeated = self.root / "first", self.root / "repeated"
        manifest = builder.build_isolation_probe_images(*self.inputs, first)
        marker = (first / _MARKER).read_bytes()
        self.assertEqual(marker, canonical_json(manifest) + b"\n")
        self.assertEqual(manifest["scope"], "isolation-probe-images")
        cli = self._cli(repeated)
        self.assertEqual(cli.returncode, 0, cli.stderr)
        self.assertEqual(cli.stdout, marker)
        names = {_MARKER, *(f"topology-{instance}.json" for instance in _INSTANCES),
                 *(f"isolation-{instance}.{role}.cpio.gz" for instance in _INSTANCES for role in _ROLES)}
        for output in (first, repeated):
            self.assertEqual({path.name for path in output.iterdir()}, names)
        for name in names:
            self.assertEqual((first / name).read_bytes(), (repeated / name).read_bytes(), name)

        archived = archive_entries(gzip.decompress((first / "isolation-alpha.sender.cpio.gz").read_bytes()))
        package = self.root / "archived-modules" / "chameleon"
        package.mkdir(parents=True)
        for name, (_, content) in archived.items():
            if name.startswith("usr/lib/python3.14/chameleon/") and name.endswith(".py"):
                (package / Path(name).name).write_bytes(content)
        check_imports = subprocess.run(
            (sys.executable, "-I", "-S", "-B", "-c", "import sys; sys.path.insert(0, sys.argv[1]); "
             "import chameleon.isolation_probe, chameleon.scoped_route_probe_init", str(package.parent)),
            cwd=self.root, capture_output=True, timeout=15, check=False,
        )
        self.assertEqual(check_imports.returncode, 0, check_imports.stderr)

        decoded = decode_isolation_probe_images(marker, expected_sha256=sha256(marker))
        self.assertEqual(tuple(decoded.environments), _INSTANCES)
        init = (_REPOSITORY / "fixtures/network_smoke_init.sh").read_bytes()
        archive_digests, probe_digests = set(), set()
        for fixture in isolation_fixture():
            instance = fixture.binding.instance_id
            topology = (first / f"topology-{instance}.json").read_bytes()
            self.assertEqual(topology, fixture.binding.plan.canonical_json)
            self.assertEqual(decoded.topology_sha256[instance], sha256(topology))
            self.assertEqual(tuple(decoded.environments[instance]), _ROLES)
            for port in fixture.ports:
                role = port.attachment.machine_id
                with self.subTest(instance=instance, role=role):
                    image = decoded.environments[instance][role]
                    archive, probe = self._verify_image(first, instance, role, image, init, port)
                    archive_digests.add(archive)
                    probe_digests.add(probe)
        self.assertEqual((len(archive_digests), len(probe_digests)), (6, 6))

    def _verify_image(self, output, instance, role, entry, init, port):
        self.assertEqual((entry.guest_mac, entry.frontend_mac), (port.guest_mac, port.frontend_mac))
        path = output / entry.initrd
        archive = path.read_bytes()
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
        members = archive_entries(gzip.decompress(archive))
        routes_raw, probe_raw = (members[name][1] for name in (_ROUTE_SIDECAR, _ISOLATION_SIDECAR))
        routes = decode_scoped_guest_routes(routes_raw)
        probe = decode_isolation_probe(probe_raw)
        require_isolation_probe_routes(probe, routes)
        witness = "192.0.2.11" if instance == "alpha" else "192.0.2.12"
        address, targets = {
            "sender": ("192.0.2.10", ("192.0.2.11", "192.0.2.12", "198.51.100.10", "203.0.113.10")),
            "receiver": ("198.51.100.10", ("192.0.2.10", witness)),
            "witness": (witness, ()),
        }[role]
        self.assertEqual((routes.machine_id, routes.address, routes.destinations), (role, address, targets))
        self.assertEqual((probe.instance_id, probe.role, probe.frontend_mac), (instance, role, entry.frontend_mac.hex(":")))
        self.assertEqual(routes.guest_mac, entry.guest_mac.hex(":"))
        self.assertEqual(entry.image, ScopedIsolationProbeReceipt(
            ISOLATION_PROBE_KERNEL_COMMAND_LINE, role, routes.environment_sha256, sha256(routes_raw), self.busybox_digest,
            self.runtime_digest, sha256(init), sha256(archive), len(archive), sha256(probe_raw),
        ))
        self.assertEqual(members["init"][1], init)
        self.assertIn(b"scoped-isolation-v1", init)
        for name in (_ROUTE_SIDECAR, _ISOLATION_SIDECAR):
            self.assertEqual(members[name][0][1:4], (stat.S_IFREG | 0o444, 0, 0))
        for module in ("isolation_probe.py", "isolation_probe_enrollment.py", "udp_peer_probe.py"):
            [staged] = [name for name in members if name.endswith(f"/chameleon/{module}")]
            self.assertEqual(members[staged][1], (_REPOSITORY / "chameleon" / module).read_bytes())
        self.assertFalse(any(name.endswith("/chameleon/broker_isolation_fixture.py") for name in members))
        self.assertNotIn("etc/chameleon/udp-peer-probe.v1.json", members)
        self.assertNotIn("etc/chameleon/dns-frontend-probe.v1.json", members)
        return sha256(archive), sha256(probe_raw)

    def test_pinned_manifest_refuses_foreign_roles_and_resealed_mismatches(self):
        output = self.root / "reviewed"
        manifest = builder.build_isolation_probe_images(*self.inputs, output)
        raw = (output / _MARKER).read_bytes()
        with self.assertRaisesRegex(ConfigurationError, "recorded SHA-256"):
            decode_isolation_probe_images(raw, expected_sha256="f" * 64)
        with self.assertRaisesRegex(ConfigurationError, "canonical JSON"):
            decode_isolation_probe_images(raw[:-1], expected_sha256=sha256(raw[:-1]))

        foreign_receipt = manifest["environments"][1]["images"][0]["image"]
        for patch_fields in ({"image": foreign_receipt}, {"initrd": "../isolation-alpha.sender.cpio.gz"},
                             {"frontend_mac": "020000000099"}, {"role": "other"}):
            changed = deepcopy(manifest)
            changed["environments"][0]["images"][0].update(patch_fields)
            rewritten = canonical_json(changed) + b"\n"
            with self.subTest(fields=tuple(patch_fields)), self.assertRaises(ConfigurationError):
                decode_isolation_probe_images(rewritten, expected_sha256=sha256(rewritten))

    def test_six_images_share_one_snapshot_even_if_project_files_change_after_first_archive(self):
        baseline, output = self.root / "baseline", self.root / "snapshot"
        builder.build_isolation_probe_images(*self.inputs, baseline)

        project = self.root / "reviewed-project"
        source_paths = ("fixtures/network_smoke_init.sh", *(f"chameleon/{module}" for module in scoped._ISOLATION_PROJECT_MODULES))
        for name in source_paths:
            path = project / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((_REPOSITORY / name).read_bytes())
        changed_paths = (project / "chameleon/isolation_probe.py", project / "fixtures/network_smoke_init.sh")
        original = tuple(path.read_bytes() for path in changed_paths)
        changed = tuple(raw + b"\n# later checkout contents\n" for raw in original)

        def mutate_after_first_image(*args, **kwargs):
            image = build_scoped_route_probe(*args, **kwargs)
            if (kwargs["isolation_instance_id"], kwargs["machine_id"]) == ("alpha", "sender"):
                for path, raw in zip(changed_paths, changed, strict=True):
                    path.write_bytes(raw)
            return image

        with patch.object(scoped.network, "_ROOT", project), patch.object(
            builder, "build_scoped_route_probe", side_effect=mutate_after_first_image,
        ) as build:
            builder.build_isolation_probe_images(*self.inputs, output)

        self.assertEqual(build.call_count, 6)
        self.assertEqual(tuple(path.read_bytes() for path in changed_paths), changed)
        self.assertEqual({path.name: path.read_bytes() for path in output.iterdir()},
                         {path.name: path.read_bytes() for path in baseline.iterdir()})

    def test_builder_refuses_arbitrary_inputs_or_partial_publication(self):
        alpha, beta = isolation_fixture()
        sender = alpha.ports[0]
        output = self.root / "bad-initrd"
        fixed = {"environment": alpha.binding.plan, "machine_id": "sender", "guest_mac": sender.guest_mac.hex(":"),
                 "isolation_instance_id": "alpha"}
        for changed in ({"environment": beta.binding.plan}, {"guest_mac": "02:00:00:00:00:09"},
                        {"isolation_instance_id": "foreign"}, {"udp_role": "sender"}, {"tcp_peer_returns": True}):
            with self.subTest(changed=tuple(changed)), self.assertRaises(ScopedRouteProbeBuildError):
                build_scoped_route_probe(*self.inputs, output, **(fixed | changed))
            self.assertFalse(output.exists())
        denied_cli = self._cli(output, "--topology", str(self.root / "foreign.json"))
        self.assertEqual(denied_cli.returncode, 2)
        self.assertFalse(output.exists())

        existing = self.root / "existing"
        existing.mkdir()
        original = existing / "original"
        original.write_bytes(b"keep this directory")
        with self.assertRaisesRegex(builder.IsolationProbeImagesBuildError, "new directory"):
            builder.build_isolation_probe_images(*self.inputs, existing)
        self.assertEqual({path.name: path.read_bytes() for path in existing.iterdir()}, {"original": b"keep this directory"})

        partial = self.root / "partial"

        def interrupt(*args, **options):
            if options["machine_id"] == "receiver":
                raise OSError("scripted interrupted image build")
            return build_scoped_route_probe(*args, **options)

        with patch.object(builder, "build_scoped_route_probe", side_effect=interrupt):
            with self.assertRaisesRegex(builder.IsolationProbeImagesBuildError, "scripted interrupted image build"):
                builder.build_isolation_probe_images(*self.inputs, partial)
        self.assertTrue((partial / "isolation-alpha.sender.cpio.gz").is_file())
        self.assertFalse((partial / _MARKER).exists())


if __name__ == "__main__":
    unittest.main()
