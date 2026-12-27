# SPDX-License-Identifier: GPL-3.0-or-later

from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.application_guest import prepare_guest
from chameleon.application_run import run_application
from chameleon.application_trace import _validate_plan
from chameleon.applications import import_application
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.qemu_native_firmware import NATIVE_QEMU_FIRMWARE_FILES
from test_application_runtime import runtime_bzip2_images, runtime_images, runtime_math_images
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

    def test_input_profile_requires_explicit_blackout_and_fresh_approval(self):
        from chameleon.application_inputs import encode_inputs
        from chameleon.application_vm import _argv
        from test_blackout_probe_build import archive_entries

        for dynamic in (False, True):
            if dynamic:
                self.dynamic_profile(3)
            inputs = {"version": 1, "arguments": ["literal $NAME", ""], "environment": {"TZ": "UTC0"}}
            with self.assertRaises(ConfigurationError):
                self.prepare(inputs=inputs)
            args = self.profile, self.store, self.pin
            with self.assertRaises(ConfigurationError):
                prepare_guest(*args, world="ghost-internet")
            image = prepare_guest(*args, world="blackout")
            plan = _validate_plan(image.manifest)
            self.assertNotIn(b"literal", image.manifest)
            fields, payload = archive_entries(image.initramfs)["inputs.bin"]
            self.assertEqual(fields[1:4], (0o100400, 0, 0))
            self.assertEqual(payload, encode_inputs(inputs))
            self.assertEqual(plan["inputs_sha256"], sha256(payload).hexdigest())
            argv = _argv(image, "a" * 32, 4, 5, 6, 7)
            self.assertEqual(argv[argv.index("-append") + 1], plan["kernel_arguments"].replace("{run_id}", "a" * 32))
            self.assertNotIn("literal", " ".join(argv))
            self.assertEqual(argv[-2:], ("-nic", "none"))
            inputs["arguments"].reverse()
            with self.assertRaises(ConfigurationError):
                self.prepare(inputs=inputs)
            self.assertNotEqual(prepare_guest(*args, world="blackout").digest, image.digest)
            with patch("chameleon.application_run._run_prepared") as launch:
                with self.assertRaises(ConfigurationError):
                    run_application(*args, plan_sha256=image.digest, authorized=True, world="blackout")
                launch.assert_not_called()

    def test_stdin_contents_are_private_and_bound_to_the_reviewed_image(self):
        from chameleon.application_vm import _argv
        from test_blackout_probe_build import archive_entries

        spec = {"version": 2, "arguments": [], "environment": {}, "stdin": "line of input\n"}
        self.cfg.update(inputs=spec)
        self.profile.write_text(json.dumps(self.cfg))
        self.profile.chmod(0o600)
        args = self.profile, self.store, self.pin
        image = prepare_guest(*args, world="blackout")
        plan = _validate_plan(image.manifest)
        _, payload = archive_entries(image.initramfs)["inputs.bin"]
        self.assertEqual(payload, b"CHI2\0\0line of input\n")
        self.assertEqual(plan["inputs_sha256"], sha256(payload).hexdigest())
        self.assertNotIn(b"line of input", image.manifest)
        argv = _argv(image, "a" * 32, 4, 5, 6, 7)
        self.assertNotIn("line of input", " ".join(argv))
        self.assertTrue(argv[argv.index("-append") + 1].endswith(" -- blackout inputs-v2 " + "a" * 32))
        spec["stdin"] += "changed"
        self.profile.write_text(json.dumps(self.cfg))
        with patch("chameleon.application_run._run_prepared") as launch:
            with self.assertRaises(ConfigurationError):
                run_application(*args, plan_sha256=image.digest, authorized=True, world="blackout")
            launch.assert_not_called()

    def test_scratch_is_opt_in_per_plan_and_unavailable_to_network_worlds(self):
        self.cfg.update(inputs={"version": 3, "arguments": [], "environment": {}, "scratch_file_bytes": 16384})
        self.profile.write_text(json.dumps(self.cfg))
        self.profile.chmod(0o600)
        args = self.profile, self.store, self.pin
        image = prepare_guest(*args, world="blackout")
        plan = _validate_plan(image.manifest)
        self.assertEqual(plan["scratch_file_bytes"], 16384)
        self.assertTrue(plan["kernel_arguments"].endswith(" -- blackout inputs-v3 {run_id}"))
        for world in (None, "ghost-internet", "broken-internet"):
            with self.assertRaises(ConfigurationError):
                prepare_guest(*args, world=world)
        self.cfg.pop("inputs")
        self.profile.write_text(json.dumps(self.cfg))
        previous = prepare_guest(*args, world="blackout")
        self.assertNotIn("scratch_file_bytes", _validate_plan(previous.manifest))
        self.assertNotEqual(previous.digest, image.digest)
        with patch("chameleon.application_run._run_prepared") as launch:
            with self.assertRaises(ConfigurationError):
                run_application(*args, plan_sha256=image.digest, authorized=True, world="blackout")
            launch.assert_not_called()

    def dynamic_profile(self, schema=2):
        factory, names = {
            2: (runtime_images, ("loader", "libc")),
            3: (runtime_math_images, ("loader", "libc", "libm")),
            4: (runtime_bzip2_images, ("loader", "libc", "libbz2")),
        }[schema]
        application, *libraries = factory()
        source = self.profile.parent / "pie"
        source.write_bytes(application)
        self.pin = self.cfg["application_sha256"] = sha256(application).hexdigest()
        import_application(source, self.store, self.pin)
        runtime = {}
        for name, data in zip(names, libraries, strict=True):
            path = self.profile.parent / name
            path.write_bytes(data)
            runtime[name] = str(path)
            runtime[name + "_sha256"] = sha256(data).hexdigest()
        self.cfg.update(schema_version=schema, runtime=runtime)
        return runtime

    def test_bzip2_profile_rejects_swapped_schema_or_modified_library(self):
        runtime = self.dynamic_profile(4)
        guest = self.prepare()
        plan = _validate_plan(guest.manifest)
        self.assertEqual(plan["schema_version"], 4)
        self.assertEqual(plan["runtime"], {key: value for key, value in runtime.items() if key.endswith("_sha256")})
        self.assertNotIn(bytes(self.store.parent), guest.manifest)
        with self.assertRaises(ValueError):
            _validate_plan(canonical_json(dict(plan, schema_version=3)))
        with self.assertRaises(ConfigurationError):
            self.prepare(schema_version=3)
        file = Path(runtime["libbz2"])
        file.write_bytes(file.read_bytes() + b"changed")
        with patch("chameleon.application_run._run_prepared") as launch:
            with self.assertRaises(ConfigurationError):
                run_application(self.profile, self.store, self.pin, plan_sha256=guest.digest, authorized=True)
            launch.assert_not_called()

    def test_math_plan_binds_exactly_three_runtime_digests_without_paths(self):
        runtime = self.dynamic_profile(3)
        image = self.prepare()
        plan = _validate_plan(image.manifest)
        pins = {name: runtime[name] for name in ("loader_sha256", "libc_sha256", "libm_sha256")}
        self.assertEqual(plan["schema_version"], 3)
        self.assertEqual(plan["runtime"], pins)
        self.assertNotIn(bytes(self.store.parent), image.manifest)
        self.assertEqual(plan["initramfs_sha256"], sha256(image.initramfs).hexdigest())
        for changes in ({"schema_version": 1}, {"schema_version": 2}, {"runtime": runtime},
                        {"runtime": pins | {"libm_sha256": "invalid"}}, {"runtime": pins | {"extra": "a" * 64}}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                _validate_plan(canonical_json(plan | changes))
        for key in pins:
            with self.subTest(missing=key), self.assertRaises(ValueError):
                _validate_plan(canonical_json(plan | {"runtime": {k: v for k, v in pins.items() if k != key}}))

    def test_math_profile_requires_all_three_path_and_digest_pairs(self):
        runtime = self.dynamic_profile(3)
        for key in runtime:
            with self.subTest(missing=key), self.assertRaises(ConfigurationError):
                self.prepare(runtime={k: v for k, v in runtime.items() if k != key})
        for name in ("loader", "libc", "libm"):
            with self.subTest(pin=name), self.assertRaises(ConfigurationError):
                self.prepare(runtime=runtime | {name + "_sha256": "0" * 64})
        for changes in ({"schema_version": 1}, {"schema_version": 2}, {"runtime": None},
                        {"runtime": runtime | {"extra": "/tmp/other"}},
                        {"runtime": runtime | {"libm": "../libm"}},
                        {"runtime": runtime | {"libm": str(self.profile.parent / "missing")}}):
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                self.prepare(**changes)

    def test_changed_math_runtime_or_pin_cannot_launch_under_prior_review(self):
        runtime = self.dynamic_profile(3)
        image = self.prepare()
        with patch("chameleon.application_run._run_prepared") as launch:
            path = Path(runtime["libm"])
            path.write_bytes(path.read_bytes() + b"x")
            with self.assertRaises(ConfigurationError):
                self.prepare()
            with self.assertRaises(ConfigurationError):
                run_application(self.profile, self.store, self.pin, plan_sha256=image.digest, authorized=True)
            runtime["libm_sha256"] = sha256(path.read_bytes()).hexdigest()
            updated = self.prepare()
            self.assertNotEqual(updated.initramfs, image.initramfs)
            self.assertNotEqual(updated.digest, image.digest)
            with self.assertRaises(ConfigurationError):
                run_application(self.profile, self.store, self.pin, plan_sha256=image.digest, authorized=True)
            launch.assert_not_called()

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
