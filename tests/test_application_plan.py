# SPDX-License-Identifier: GPL-3.0-or-later

from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.application_guest import prepare_guest
from chameleon.application_trace import _validate_plan
from chameleon.applications import import_application
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.qemu_native_firmware import NATIVE_QEMU_FIRMWARE_FILES
from test_application_runtime import runtime_images
from test_blackout_probe_build import synthetic_elf


@unittest.skipUnless(sys.platform == "linux", "Linux operator files")
class ApplicationPlanTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.store = root / "objects"
        self.store.mkdir(mode=0o700)
        source = root / "input"
        source.write_bytes(synthetic_elf())
        self.pin = sha256(source.read_bytes()).hexdigest()
        import_application(source, self.store, self.pin)
        init = root / "init"
        init.write_bytes(synthetic_elf() + b"init")
        self.profile = root / "approved.json"
        self.cfg = {
            "schema_version": 1, "application_sha256": self.pin, "kernel": str(source), "kernel_sha256": self.pin,
            "init": str(init), "init_sha256": sha256(init.read_bytes()).hexdigest(), "runs": str(root / "runs"),
            "qemu_version": [10, 2, 1], "qemu_sha256": "a" * 64,
            "firmware": {"directory": str(root / "firmware"), "owner_uid": os.geteuid(),
                         "files": dict.fromkeys(NATIVE_QEMU_FIRMWARE_FILES, "b" * 64)},
        }

    def prepare(self, **changes):
        self.profile.write_text(json.dumps(self.cfg | changes))
        self.profile.chmod(0o600)
        return prepare_guest(self.profile, self.store, self.pin)

    def test_manifest_binds_approved_inputs_without_paths(self):
        image = self.prepare()
        self.assertEqual(self.prepare().digest, image.digest)
        self.assertNotIn(bytes(self.store.parent), image.manifest)
        plan = json.loads(image.manifest)
        self.assertEqual(plan["initramfs_sha256"], sha256(image.initramfs).hexdigest())
        self.assertEqual((plan["nics"], plan["disks"], plan["world"]), (0, 0, "blackout"))
        self.assertNotEqual(self.prepare(qemu_sha256="1" * 64).digest, image.digest)
        self.assertNotEqual(self.prepare(runs="/different").digest, image.digest)

    def dynamic_profile(self):
        application, loader, libc = runtime_images()
        source = self.profile.parent / "pie"
        source.write_bytes(application)
        self.pin = self.cfg["application_sha256"] = sha256(application).hexdigest()
        import_application(source, self.store, self.pin)
        runtime = {}
        for name, data in (("loader", loader), ("libc", libc)):
            path = self.profile.parent / name
            path.write_bytes(data)
            runtime[name] = str(path)
            runtime[name + "_sha256"] = sha256(data).hexdigest()
        self.cfg.update(schema_version=2, runtime=runtime)
        return runtime

    def test_dynamic_profile_pins_both_runtime_files_and_rejects_cross_schema_evidence(self):
        runtime = self.dynamic_profile()
        image = self.prepare()
        plan = _validate_plan(image.manifest)
        self.assertEqual(plan["schema_version"], 2)
        self.assertEqual(plan["runtime"], {k: v for k, v in runtime.items() if k.endswith("_sha256")})
        self.assertNotIn(bytes(self.store.parent), image.manifest)
        for change in ({"schema_version": 1}, {"runtime": runtime}, {"runtime": {}},
                       {"runtime": plan["runtime"] | {"loader_sha256": "garbage"}}):
            with self.assertRaises(ValueError):
                _validate_plan(canonical_json(plan | change))
        path = Path(runtime["libc"])
        path.write_bytes(path.read_bytes() + b"x")
        with self.assertRaises(ConfigurationError):
            self.prepare()
        runtime["libc_sha256"] = sha256(path.read_bytes()).hexdigest()
        changed = self.prepare()
        self.assertNotEqual(image.digest, changed.digest)
        self.assertNotEqual(image.initramfs, changed.initramfs)

    def test_runtime_cannot_supply_extra_files_paths_or_linked_content(self):
        runtime = self.dynamic_profile()
        for changes in ({"schema_version": 1}, {"schema_version": 3}, {"runtime": None},
                        {"runtime": runtime | {"other": "/tmp/extra"}}, {"runtime": runtime | {"libc": "../libc"}},
                        {"runtime": runtime | {"loader_sha256": "b" * 64}}, {"runtime": {"loader": 3}}):
            with self.subTest(keys=changes.keys()), self.assertRaises(ConfigurationError):
                self.prepare(**changes)
        link = self.profile.parent / "link"
        link.symlink_to(runtime["loader"])
        with self.assertRaises(ConfigurationError):
            self.prepare(runtime=runtime | {"loader": str(link)})
        self.cfg.pop("runtime")
        with self.assertRaises(ConfigurationError):
            self.prepare()

    def test_explicit_world_plans_share_one_image_and_require_distinct_approvals(self):
        legacy = self.prepare()
        images = [prepare_guest(self.profile, self.store, self.pin, world=name)
                  for name in ("blackout", "ghost-internet", "broken-internet")]
        self.assertEqual(len({item.digest for item in [legacy, *images]}), 4)
        self.assertEqual(len({item.initramfs for item in images}), 1)
        self.assertEqual(len({json.loads(item.manifest)["profile_sha256"] for item in images}), 1)
        self.assertNotEqual(images[0].initramfs, legacy.initramfs)

    def test_versioned_machine_changes_the_plan_but_not_the_guest_image(self):
        previous = self.prepare()
        current = self.prepare(qemu_version=[11, 0, 0])
        self.assertEqual(json.loads(previous.manifest)["machine"], "pc-q35-10.2")
        self.assertEqual(json.loads(current.manifest)["machine"], "pc-q35-11.0")
        self.assertEqual(current.initramfs, previous.initramfs)
        self.assertNotEqual(current.digest, previous.digest)
        for version in ([11, 0, 1], [11, 0, False], [11, 0], [11, 0, 0, 0]):
            with self.subTest(version=version), self.assertRaises(ConfigurationError):
                self.prepare(qemu_version=version)

    def test_rejects_unapproved_boot_and_runtime_options(self):
        for changes in ({"kernel_sha256": "0" * 64}, {"init_sha256": "0" * 64}, {"kernel": "relative"},
                        {"application_sha256": "0" * 64}, {"qemu_version": [10, 2, True]},
                        {"firmware": {}}, {"extra_args": ["-nic", "user"]}, {"schema_version": True},
                        {"runs": "../other"}, {"init": self.cfg["kernel"], "init_sha256": self.pin}):
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                self.prepare(**changes)
        self.prepare()
        self.profile.chmod(0o644)
        with self.assertRaises(ConfigurationError):
            prepare_guest(self.profile, self.store, self.pin)
