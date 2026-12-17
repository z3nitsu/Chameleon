# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the storage enrollment before the first Blackout quota boot."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import test_smoke_cli as smoke
from test_prepare_evidence_quota import POLICY
from chameleon import smoke_cli
from chameleon.console_capture import LogIdentity
from chameleon.virtualization import LabBinding
from chameleon.evidence_manifest import canonical_json
from chameleon.evidence_storage import EvidenceStorageBinding, EvidenceStoragePolicy
from tools import check_blackout_quota as quota, evidence_quota_volume as volume, qualify_evidence_quota
from tools.blackout_quota_pressure import FRESH_INODES


_STATE = Path(Path.cwd().anchor) / "private-state"
_IDENTITY = LogIdentity(3, 42)
_POLICY_PATH = Path("quota-policy.json")
_MOUNT = {"schema_version": 1, "mount": asdict(POLICY)}
_STORAGE = EvidenceStoragePolicy(
    POLICY.directory + "/evidence", LogIdentity(POLICY.directory_identity.device, 92),
    POLICY.capacity_bytes, POLICY.inode_capacity,
)
_ARGS = [
    "--lab", str(smoke.LAB_PATH), "--state", str(_STATE), "--world", str(smoke.WORLD_PATH),
    "--mount-policy", str(_POLICY_PATH),
]


class CheckBlackoutQuotaTests(unittest.TestCase):
    def setUp(self):
        self.lab = smoke.lab_data() | {"schema_version": 2, "evidence_storage": asdict(_STORAGE)}
        self.files = {
            Path(smoke.BASELINE_PATH): smoke.XML, smoke.WORLD_PATH: smoke.WORLD_BYTES,
            _POLICY_PATH: json.dumps(_MOUNT, indent=2).encode() + b"\n",
        }
        self.enterContext(patch("sys.platform", "linux"))
        self.uid = self.enterContext(patch("os.geteuid", create=True, return_value=POLICY.directory_owner_uid))
        for module in (smoke_cli, qualify_evidence_quota, quota):
            self.enterContext(patch.object(module, "_read_operator_file", side_effect=self.read))
        self.enterContext(patch.object(quota, "_private_path", side_effect=lambda path, label: path))
        self.identity = self.enterContext(patch.object(quota, "_blackout_state_identity", return_value=_IDENTITY))
        self.observe = self.enterContext(patch.object(EvidenceStorageBinding, "observe", autospec=True))
        self.enterContext(patch.object(volume, "_linux_flags", side_effect=AssertionError("Unexpected mount access")))
        for target in (
            "chameleon.evidence_storage.EvidenceStorageBinding.bind", "chameleon.smoke_cli._register_state_registry",
            "sqlite3.connect", "subprocess.Popen", "os.mkdir", "os.open", "os.write",
        ):
            self.enterContext(patch(target, side_effect=AssertionError(f"Unexpected preflight operation {target}")))

    def read(self, path, *, limit, label):
        data = canonical_json(self.lab) if path == smoke.LAB_PATH else self.files[path]
        self.assertLessEqual(len(data), limit)
        return data

    def check(self):
        return quota.check(smoke.LAB_PATH, _STATE, smoke.WORLD_PATH, mount_policy_path=_POLICY_PATH)

    def invoke(self):
        with redirect_stdout(StringIO()) as output, redirect_stderr(StringIO()) as errors:
            code = quota.main(_ARGS)
        self.assertEqual(errors.getvalue(), "")
        return code, json.loads(output.getvalue())

    def script_mount(self, policy=POLICY):
        self.registration = self.enterContext(patch.object(quota, "_check_registration"))
        held = volume._QualificationVolume(
            Path(_STORAGE.directory), _STORAGE.directory_identity, 17, policy, Mock(),
        )
        self.space = volume.QuotaSpace(4096, policy.capacity_bytes, policy.inode_capacity - 2)
        self.info = SimpleNamespace(
            f_flag=0, f_bsize=4096, f_frsize=4096, f_blocks=policy.capacity_bytes // 4096,
            f_bavail=policy.capacity_bytes // 4096, f_files=policy.inode_capacity, f_favail=self.space.available_inodes,
        )
        calls = SimpleNamespace(ST_RDONLY=1, fstatvfs=Mock(return_value=self.info))
        self.enterContext(patch.object(volume, "os", calls))
        return self.enterContext(patch.object(quota, "enrolled_qualification_volume", return_value=nullcontext(held)))

    def test_matches_the_deployment_world_and_canonical_mount_before_registration(self):
        mount = self.script_mount()
        enrolled = smoke_cli.load_smoke_lab(smoke.LAB_PATH)
        report = self.check()
        self.assertIs(report["ok"], True)
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["scope"], "blackout-quota-storage-preflight")
        self.assertEqual(report["deployment_sha256"], enrolled.sha256)
        self.assertEqual(report["world_sha256"], smoke.WORLD.sha256)
        self.assertEqual(report["mount_policy_sha256"], sha256(canonical_json(_MOUNT)).hexdigest())
        self.assertEqual(report["space"], asdict(self.space))
        self.assertIs(report["provider_checked"], False)
        mount.assert_called_once_with(POLICY, _STATE, _STORAGE, fresh_state=_IDENTITY)
        self.registration.assert_called_once_with(enrolled)
        binding = self.observe.call_args.args[0]
        self.assertEqual(binding, EvidenceStorageBinding(
            _STORAGE, _STATE, _IDENTITY, enrolled.sha256, frozenset({enrolled.storage.filesystem_device}),
        ))
        self.assertEqual(self.invoke(), (0, report))
        self.assertNotIn(POLICY.directory, json.dumps(report))
        self.assertNotIn("private-state", json.dumps(report))

    def test_an_enrollment_ceiling_is_insufficient_for_an_exact_quota_trial(self):
        original = asdict(_STORAGE)
        for changes in (
            {"capacity_bytes": POLICY.capacity_bytes * 2},
            {"inode_capacity": POLICY.inode_capacity + 1},
            {"directory": POLICY.directory + "/another"},
            {"directory_identity": asdict(POLICY.directory_identity)},
            {"directory_identity": {"device": 88, "inode": 92}},
        ):
            with self.subTest(changes=changes), self.assertRaisesRegex(quota.PreflightError, "^mount-policy$"):
                self.lab["evidence_storage"] = original | changes
                self.check()

    def test_rejects_a_shared_disk_or_state_device(self):
        device = POLICY.directory_identity.device
        with (
            patch.dict(self.lab["storage"], filesystem_device=device),
            self.assertRaisesRegex(quota.PreflightError, "^storage-binding$"),
        ):
            self.check()
        self.identity.return_value = LogIdentity(device, _IDENTITY.inode)
        with self.assertRaisesRegex(quota.PreflightError, "^storage-binding$"):
            self.check()
        self.observe.assert_not_called()

    def test_refuses_incompatible_fixture_and_world(self):
        for lab in (
            smoke.lab_data(),
            self.lab | {"schema_version": 3, "fixture_id": "blackout-quiet"},
        ):
            with (
                self.subTest(version=lab["schema_version"]), patch.object(self, "lab", lab),
                self.assertRaisesRegex(quota.PreflightError, "^enrollment$"),
            ):
                self.check()
        self.files[smoke.WORLD_PATH] = (smoke.WORLD_PATH.parent / "ghost-internet.v1.json").read_bytes()
        with self.assertRaisesRegex(quota.PreflightError, "^world$"):
            self.check()
        self.observe.assert_not_called()

    def test_requires_the_original_xml_and_exact_policy_schema(self):
        with (
            patch.dict(self.files, {Path(smoke.BASELINE_PATH): b"changed"}),
            self.assertRaisesRegex(quota.PreflightError, "^enrollment$"),
        ):
            self.check()
        for document in (
            _MOUNT | {"schema_version": True}, _MOUNT | {"extra": "field"},
            _MOUNT | {"mount": _MOUNT["mount"] | {"capacity_bytes": 0}},
        ):
            with self.subTest(document=document), self.assertRaisesRegex(quota.PreflightError, "^mount-policy$"):
                self.files[_POLICY_PATH] = canonical_json(document)
                self.check()
        self.observe.assert_not_called()

    def test_budgets_for_staging_and_for_both_sealed_controls_on_large_pages(self):
        for block, pages in ((4096, 219), (8192, 120), (16384, 71), (32768, 47), (65536, 36)):
            for available in (pages - 1, pages):
                with self.subTest(block=block, available=available):
                    policy = replace(POLICY, capacity_bytes=available * block)
                    self.lab["evidence_storage"]["capacity_bytes"] = policy.capacity_bytes
                    self.files[_POLICY_PATH] = canonical_json({"schema_version": 1, "mount": asdict(policy)})
                    self.script_mount(policy)
                    self.info.f_frsize = self.info.f_bsize = block
                    self.info.f_blocks = self.info.f_bavail = available
                    if available == pages:
                        self.assertEqual(self.check()["reference_budget_bytes"], pages * block)
                    else:
                        with self.assertRaisesRegex(quota.PreflightError, "^capacity$"):
                            self.check()

    def test_used_blocks_or_insufficient_free_inodes_fail_the_cli(self):
        self.script_mount()
        for field, value in (
            ("f_bavail", self.info.f_blocks - 1), ("f_favail", FRESH_INODES - 1),
            ("f_favail", self.info.f_files), ("f_favail", self.info.f_files - 1),
        ):
            with self.subTest(field=field), patch.object(self.info, field, value):
                code, report = self.invoke()
                self.assertEqual(code, 1)
                self.assertIs(report["ok"], False)
                self.assertEqual(report["stage"], "capacity")

    def test_rejects_a_block_size_the_archive_report_cannot_represent(self):
        self.script_mount()
        self.info.f_frsize = self.info.f_bsize = 2048
        self.info.f_blocks = self.info.f_bavail = POLICY.capacity_bytes // 2048
        with self.assertRaisesRegex(quota.PreflightError, "^capacity$"):
            self.check()

    def test_unsupported_operator_or_platform_cannot_open_state(self):
        for platform, uid in (("linux", 0), ("win32", POLICY.directory_owner_uid)):
            with (
                self.subTest(platform=platform), patch("sys.platform", platform),
                self.assertRaisesRegex(quota.PreflightError, "^operator$"),
            ):
                self.uid.return_value = uid
                self.check()
        self.identity.assert_not_called()

    def test_errors_do_not_disclose_operator_details(self):
        self.script_mount()
        for stage, operation, error in (
            ("fresh-volume", self.observe, PermissionError("private marker")),
            ("registration", self.registration, ValueError("private marker")),
        ):
            with self.subTest(stage=stage), patch.object(operation, "side_effect", error):
                code, report = self.invoke()
                self.assertEqual(code, 1)
                self.assertIs(report["ok"], False)
                self.assertEqual(report["stage"], stage)
                self.assertNotIn("private marker", json.dumps(report))
                self.assertNotIn(POLICY.directory, json.dumps(report))

    def test_each_input_is_required(self):
        for offset in range(0, len(_ARGS), 2):
            with self.subTest(flag=_ARGS[offset]), redirect_stderr(StringIO()), self.assertRaises(SystemExit) as error:
                quota.main(_ARGS[:offset] + _ARGS[offset + 2:])
            self.assertEqual(error.exception.code, 2)
        self.identity.assert_not_called()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "requires Linux directory descriptors")
class PrivateStorageTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.disk = self.root / "blank.qcow2"
        self.disk.write_bytes(b"identity only")
        self.disk.chmod(0o600)
        xml = self.root / "baseline.xml"
        xml.write_bytes(smoke.XML)
        self.lab_path = self.root / "lab.json"
        self.world = self.root / "world.json"
        self.world.write_bytes(smoke.WORLD_BYTES)
        self.policy = self.root / "mount.json"
        self.policy.write_bytes(canonical_json(_MOUNT))
        data = smoke.lab_data() | {"schema_version": 2, "baseline_xml": str(xml), "evidence_storage": asdict(_STORAGE)}
        data["binding"]["disk_path"] = str(self.disk)
        info = self.disk.stat()
        data["storage"].update(
            lab_binding_sha256=LabBinding.from_mapping(data["binding"]).sha256, filesystem_device=info.st_dev,
            inode=info.st_ino, owner_uid=info.st_uid,
        )
        self.lab_path.write_bytes(canonical_json(data))
        self.lab = smoke_cli.load_smoke_lab(self.lab_path)

    def test_checks_the_disk_identity_and_refuses_old_registrations_without_opening_sqlite(self):
        initial = set(self.root.iterdir())
        with patch("sqlite3.connect", side_effect=AssertionError("unexpected database access")):
            quota._check_registration(self.lab)
            self.assertEqual(set(self.root.iterdir()), initial)
            name = smoke_cli._domain_registry_name(self.lab.binding)
            for suffix in ("-journal", "-wal", "-shm", ""):
                registry = self.root / (name + suffix)
                registry.touch(mode=0o600)
                with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                    quota._check_registration(self.lab)
                self.assertEqual(registry.stat().st_size, 0)
                registry.unlink()
        original = self.disk.rename(self.root / "original")
        self.disk.symlink_to(original)
        with self.assertRaises(ValueError):
            quota._check_registration(self.lab)
        self.disk.unlink()
        self.disk.write_bytes(original.read_bytes())
        with self.assertRaises(ValueError):
            quota._check_registration(self.lab)

    def test_exact_policy_refusal_reads_protected_operator_files_and_leaves_no_state(self):
        self.policy.write_bytes(canonical_json(_MOUNT | {"mount": _MOUNT["mount"] | {"capacity_bytes": 2097152}}))
        initial = {path.name: path.stat() for path in self.root.iterdir()}
        with self.assertRaisesRegex(quota.PreflightError, "^mount-policy$"):
            quota.check(self.lab_path, self.state, self.world, mount_policy_path=self.policy)
        self.assertEqual(list(self.state.iterdir()), [])
        self.assertEqual(set(self.root.iterdir()), {self.root / name for name in initial})
        for name, info in initial.items():
            self.assertEqual((self.root / name).stat().st_ctime_ns, info.st_ctime_ns)
