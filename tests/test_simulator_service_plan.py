# SPDX-License-Identifier: GPL-3.0-or-later

import os
import stat
import sys
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch

from chameleon import simulator_service_plan as service_plan
from chameleon.console_capture import LogIdentity
from chameleon.evidence_manifest import canonical_json
from chameleon.simulation import compile_simulation
from chameleon.simulator_service_plan import (
    SimulatorServicePlanError, open_simulator_workspace, stage_simulator_service_plan,
)
from chameleon.worlds import load_world, validate_world


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
GHOST = load_world(EXAMPLES / "ghost-internet.v1.json")
BROKEN = load_world(EXAMPLES / "broken-internet.v1.json")
BLACKOUT = load_world(EXAMPLES / "blackout.v1.json")
HTTP_ONLY = load_world(EXAMPLES / "custom.v1.json")


def dns_only_world():
    settings = HTTP_ONLY.settings()
    settings["network"].update(dns={"mode": "simulated", "response": "address"}, http={"enabled": False})
    return validate_world(settings)


class SimulatorServicePlanTests(unittest.TestCase):
    def test_compiles_exact_service_sets_and_readiness_digest(self):
        for world, expected, dns_enabled, http_enabled in (
            (GHOST, {"Corefile", "fixture.test.zone", "nginx.conf"}, True, True),
            (BROKEN, {"Corefile", "nginx.conf"}, True, True),
            (HTTP_ONLY, {"nginx.conf"}, False, True),
            (dns_only_world(), {"Corefile", "fixture.test.zone"}, True, False),
        ):
            with self.subTest(world=world):
                export, digest, files = service_plan._configuration(world)
                expected_files = compile_simulation(world).to_dict()["files"]
                self.assertEqual(set(files), expected)
                self.assertEqual({path: data.decode("ascii") for path, data in files.items()}, expected_files)
                self.assertEqual(digest, sha256(canonical_json(expected_files)).hexdigest())
                self.assertEqual(export.world_sha256, world.sha256)
                self.assertEqual(export.dns_response is not None, dns_enabled)
                self.assertEqual(export.http_status_code is not None, http_enabled)

    def test_blackout_refuses_before_opening_a_workspace(self):
        with patch.object(service_plan, "_held_workspace") as held:
            with self.assertRaisesRegex(SimulatorServicePlanError, "connected world"):
                stage_simulator_service_plan(BLACKOUT, Path("unused"))
        held.assert_not_called()

    def test_refuses_an_unapproved_file_or_digest_before_opening_a_workspace(self):
        export = compile_simulation(GHOST)
        files = export.to_dict()["files"]
        actual_digest = sha256(canonical_json(files)).hexdigest()
        with patch.object(service_plan, "_held_workspace") as held:
            for wrong, digest in (
                (files | {"../outside": "unexpected"}, actual_digest),
                (files | {"Corefile": "\0"}, actual_digest),
                (files | {"Corefile": "x" * (service_plan._MAX_SERVICE_CONFIG_BYTES + 1)}, actual_digest),
                (files, "0" * 64),
            ):
                with (
                    self.subTest(paths=sorted(wrong)),
                    patch.object(service_plan, "_readiness_profile", return_value=(export, digest)),
                    patch.object(type(export), "to_dict", return_value={"files": wrong}),
                    self.assertRaises(SimulatorServicePlanError),
                ):
                    stage_simulator_service_plan(GHOST, Path("unused"))
        held.assert_not_called()

    def test_workspace_rejects_relative_path_before_native_lookup(self):
        with patch.object(service_plan.boot_artifacts, "_linux_flags") as flags:
            with self.assertRaisesRegex(SimulatorServicePlanError, "canonical absolute Linux path"):
                with open_simulator_workspace(Path("relative") / "workspace"):
                    self.fail("relative workspace opened")
        flags.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" and os.scandir in os.supports_fd, "requires Linux anchored workspace I/O")
class NativeSimulatorServicePlanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.private = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.workspace = self.private / "services"
        self.workspace.mkdir(mode=0o700)

    def test_stages_exact_bytes_and_matches_retained_workspace_descriptor(self):
        with open_simulator_workspace(self.workspace) as descriptor:
            result = stage_simulator_service_plan(GHOST, self.workspace)
            work = os.fstat(descriptor)
            self.assertEqual(result.workspace_identity, LogIdentity(work.st_dev, work.st_ino))
            self.assertEqual((result.world_sha256, result.dns_enabled, result.http_enabled), (GHOST.sha256, True, True))
            compiled = compile_simulation(GHOST).to_dict()["files"]
            self.assertEqual(result.configuration_sha256, sha256(canonical_json(compiled)).hexdigest())
            self.assertEqual(set(os.listdir(descriptor)), set(compiled))
            for name, data in compiled.items():
                path = self.workspace / name
                info = path.lstat()
                self.assertTrue(stat.S_ISREG(info.st_mode))
                self.assertEqual((stat.S_IMODE(info.st_mode), info.st_uid, info.st_nlink), (0o400, os.geteuid(), 1))
                self.assertEqual(path.read_bytes(), data.encode("ascii"))
        with self.assertRaises(OSError):
            os.fstat(descriptor)

    def test_stages_only_enabled_services_and_never_overwrites_a_file(self):
        result = stage_simulator_service_plan(HTTP_ONLY, self.workspace)
        self.assertEqual((result.dns_enabled, result.http_enabled), (False, True))
        nginx = self.workspace / "nginx.conf"
        original = nginx.read_bytes(), nginx.stat().st_ino
        with self.assertRaises(SimulatorServicePlanError):
            stage_simulator_service_plan(BROKEN, self.workspace)
        self.assertEqual(list(self.workspace.iterdir()), [nginx])
        self.assertEqual((nginx.read_bytes(), nginx.stat().st_ino), original)

    def test_rejects_wrong_modes_symlinks_and_untrusted_ancestors(self):
        alias = self.private / "linked-services"
        alias.symlink_to(self.workspace, target_is_directory=True)
        ancestor_alias = self.private / "outer-link"
        ancestor_alias.symlink_to(self.private, target_is_directory=True)
        parent = self.private / "writable-parent"
        parent.mkdir(mode=0o700)
        parent.chmod(0o777)
        nested = parent / "services"
        nested.mkdir(mode=0o700)
        for path in (alias, ancestor_alias / "services", nested, self.workspace / ".." / "services"):
            with self.subTest(path=path), self.assertRaises(SimulatorServicePlanError):
                stage_simulator_service_plan(GHOST, path)
        self.workspace.chmod(0o750)
        with self.assertRaisesRegex(SimulatorServicePlanError, "mode 0700"):
            stage_simulator_service_plan(GHOST, self.workspace)
        self.assertEqual(list(self.workspace.iterdir()), [])
        self.assertEqual(list(nested.iterdir()), [])

    def test_partial_staging_preserves_owned_first_file_and_refuses_retry(self):
        stage_file = service_plan._stage_file

        def fail_on_zone(parent, flags, stack, name, data):
            if name == "fixture.test.zone":
                raise OSError("synthetic creation failure")
            return stage_file(parent, flags, stack, name, data)

        with patch.object(service_plan, "_stage_file", side_effect=fail_on_zone):
            with self.assertRaisesRegex(SimulatorServicePlanError, "safely write"):
                stage_simulator_service_plan(GHOST, self.workspace)
        self.assertEqual({path.name for path in self.workspace.iterdir()}, {"Corefile"})
        with self.assertRaisesRegex(SimulatorServicePlanError, "inventory"):
            stage_simulator_service_plan(GHOST, self.workspace)

    def test_refuses_same_content_inode_replacement_during_staging(self):
        stage_file = service_plan._stage_file

        def replace_first_file(parent, flags, stack, name, data):
            staged = stage_file(parent, flags, stack, name, data)
            if name == "Corefile":
                path = self.workspace / name
                path.rename(self.private / "original-Corefile")
                path.write_bytes(data)
                path.chmod(0o400)
            return staged

        with patch.object(service_plan, "_stage_file", side_effect=replace_first_file):
            with self.assertRaisesRegex(SimulatorServicePlanError, "changed during staging"):
                stage_simulator_service_plan(GHOST, self.workspace)

    def test_refuses_replaced_workspace_while_the_original_descriptor_stays_open(self):
        with self.assertRaisesRegex(SimulatorServicePlanError, "recheck"):
            with open_simulator_workspace(self.workspace) as descriptor:
                self.workspace.rename(self.private / "original-services")
                self.workspace.mkdir(mode=0o700)
                self.assertNotEqual(os.fstat(descriptor).st_ino, self.workspace.stat().st_ino)
