# SPDX-License-Identifier: GPL-3.0-or-later
"""Claim synthetic, CLI-restored Windows state without starting a guest or TPM."""

from hashlib import sha256
import json
import os
from pathlib import Path
import socket
from stat import S_IMODE
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
import unittest
from unittest.mock import Mock, patch

from chameleon.config import ConfigurationError
from chameleon.controller import Budget, ContainmentRejected, RunCancelled
from chameleon.evidence_manifest import canonical_json
from chameleon.windows_installer import RestoredProfile
from test_windows_deployment import MACHINE, VM_UUID, invoke, replace
from test_windows_gpt import disk, entries
from test_windows_installer_files import CODE, MEDIA, VARS


STATE = {"disk.raw": bytes(disk()), "uefi-vars.fd": b"v" * len(VARS), "tpm2-00.permall": b"private-tpm"}
MARKER = ".chameleon-restore.json"


def write(path, data, mode=0o600):
    path.write_bytes(data)
    path.chmod(mode)
    return path


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsRestoredFileTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-restored-"))).resolve()
        self.registry = self.registry_for("default")
        for role, raw in (("media", MEDIA), ("uefi-code", CODE), ("uefi-vars", VARS)):
            write(self.root / role, raw, 0o400)
        source = self.root / "source"
        source.mkdir(mode=0o700)
        for name, raw in STATE.items():
            write(source / name, raw)
        self.prepare_copy("copy", VM_UUID, "2")
        self.fds = {
            "code_fd": self.enterContext((self.root / "uefi-code").open("rb")).fileno(),
            "monitor_fd": self.channel(), "tpm_fd": self.channel(),
        }

    def prepare_copy(self, name, uuid, vcpus):
        args = ["plan-deployment", "--vm-uuid", uuid, "--machine", MACHINE, "--vcpus", vcpus,
                "--memory-mib", "4096", "--disk-bytes", str(len(STATE["disk.raw"]))]
        for role, raw in (("media", MEDIA), ("uefi-code", CODE), ("uefi-vars", VARS)):
            args.extend(("--" + role, self.root / role, sha256(raw).hexdigest()))
        plan = invoke(*args)
        self.plan = write(self.root / f"{name}.json", canonical_json(plan))
        self.pin = plan["deployment_sha256"]
        self.binding = ["--deployment", self.plan, "--deployment-sha256", self.pin]
        self.cold = self.root / f"cold-{name}"
        self.snapshot = invoke("capture-snapshot", self.root / "source", self.cold, *self.binding)["snapshot_sha256"]
        self.state = self.restore(name)

    def restore(self, name):
        target = self.root / name
        invoke("restore-snapshot", self.cold, target, *self.binding, "--snapshot-sha256", self.snapshot)
        return target

    def channel(self):
        endpoint, peer = socket.socketpair(socket.AF_UNIX)
        self.enterContext(peer)
        return self.enterContext(endpoint).fileno()

    def claim(self, **overrides):
        from chameleon.windows_restored_files import claim_restored_files

        options = dict(self.fds, deployment_sha256=self.pin, snapshot_sha256=self.snapshot, registry=self.registry,
                       budget=Budget("restore-test", monotonic() + 30))
        return claim_restored_files(str(self.state), self.plan, **(options | overrides))

    def registry_for(self, name):
        registry = self.root / f"registry-{name}"
        registry.mkdir(mode=0o700)
        (registry / VM_UUID).mkdir(mode=0o700)
        return registry

    def isolated_fault_copy(self, name):
        # Each destructive subcase has its own lab. Preserve all prior pending claims.
        self.registry = self.registry_for(name)
        self.state = self.restore(name)

    def reject_unclaimed(self, **overrides):
        with self.assertRaises(ConfigurationError), self.claim(**overrides):
            self.fail("invalid state claimed")
        self.assertEqual({path.name for path in self.state.iterdir()}, STATE.keys())

    def verify_args(self, state=None):
        return ["verify-claimed-restore", state or self.state, *self.binding, "--snapshot-sha256", self.snapshot,
                "--run-id", "restore-test"]

    def retire_args(self, pin):
        return ["retire-claimed-restore", *self.verify_args()[1:], "--registry", self.registry,
                "--claim-sha256", pin, "--confirm-processes-retired"]

    def compare_args(self, pin):
        return ["compare-claimed-restore", *self.retire_args(pin)[1:], "--baseline", self.cold]

    def comparison_files(self):
        return {
            path: (path.stat().st_ino, path.stat().st_ctime_ns, sha256(path.read_bytes()).digest())
            for directory in (self.state, self.cold, self.registry / VM_UUID) for path in directory.iterdir()
        }

    def test_comparison_reports_exact_changes_without_releasing_the_machine(self):
        with self.claim() as claimed:
            args = self.compare_args(claimed.claim_sha256)
        write(self.state / ".lock", b"")
        current = STATE.copy()
        baseline = {key: {"bytes": len(data), "sha256": sha256(data).hexdigest()}
                    for key, data in STATE.items()}
        # A guest can invalidate the GPT and resize the TPM state. Preserve both as evidence.
        for name in (None, "disk.raw", "uefi-vars.fd", "tpm2-00.permall"):
            with self.subTest(changed=name):
                if name is not None:
                    current[name] = b"new-tpm-state" if name == "tpm2-00.permall" else bytes(len(STATE[name]))
                    write(self.state / name, current[name])
                before = self.comparison_files()
                result = invoke(*args)
                self.assertEqual(self.comparison_files(), before)
                files = {key: {"bytes": len(data), "sha256": sha256(data).hexdigest()}
                         for key, data in current.items()}
                manifest = {"schema_version": 2, "kind": "windows-cold-snapshot",
                            "deployment_sha256": self.pin, "files": files}
                self.assertEqual(result["files"], files)
                self.assertEqual(result["baseline_files"], baseline)
                self.assertEqual(result["claim_sha256"], claimed.claim_sha256)
                self.assertEqual(result["process_retirement"], "operator-confirmed")
                self.assertEqual(result["state_sha256"], sha256(canonical_json(manifest)).hexdigest())
                self.assertEqual(result["snapshot_sha256"], self.snapshot)
                self.assertEqual(result["changed_files"], sorted(key for key in STATE if current[key] != STATE[key]))
                self.assertIs(result["unchanged"], name is None)
                for field in ("reservation_retired", "execution_allowed", "reusable", "live_verified"):
                    self.assertIs(result[field], False)
        invoke(*self.verify_args(), expected=1)
        invoke(*self.retire_args(claimed.claim_sha256), expected=1)
        self.assertEqual(self.comparison_files(), before)

    def test_replacement_preserves_consumed_state_and_reservation_through_repeated_verification(self):
        with self.claim() as claimed:
            args = self.compare_args(claimed.claim_sha256)
        write(self.state / ".lock", b"")
        for name, data in STATE.items():
            write(self.state / name, b"changed-tpm-state" if name == "tpm2-00.permall" else bytes(len(data)))
        comparison = invoke(*args)
        self.assertEqual(comparison["changed_files"], sorted(STATE))
        before = self.comparison_files()
        target = self.root / "replacement"
        prepare = ["prepare-replacement", *args[1:], "--state-sha256", comparison["state_sha256"],
                   "--replacement", target]
        result = invoke(*prepare)
        pin = result["copy_sha256"]
        self.assertRegex(pin, r"^[0-9a-f]{64}$")
        self.assertEqual(result, comparison | {"action": "prepare-replacement", "schema_version": 1,
                                              "copy_sha256": pin, "replacement_verified": True})
        for field in ("reservation_retired", "reusable", "execution_allowed", "guest_started", "live_verified"):
            self.assertIs(result[field], False)
        self.assertEqual(S_IMODE(target.stat().st_mode), 0o700)
        self.assertEqual({p.name: p.read_bytes() for p in target.iterdir()}, STATE)
        verify = ["verify-replacement", *prepare[1:], "--copy-sha256", pin]
        expected = result | {"action": "verify-replacement"}
        self.assertEqual(invoke(*verify), expected)
        invoke(*prepare, expected=1)
        invoke(*replace(verify, "--copy-sha256", "0" * 64), expected=1)
        self.assertEqual(invoke(*verify), expected)
        self.assertEqual(self.comparison_files(), before)
        self.assertEqual((self.registry / VM_UUID / "active.json").read_bytes(), (self.state / MARKER).read_bytes())

    def test_replacement_rejects_byte_equal_substitution_and_stale_consumed_state(self):
        with self.claim() as claimed:
            args = self.compare_args(claimed.claim_sha256)
        tpm = write(self.state / "tpm2-00.permall", b"changed")
        target = self.root / "replacement"
        prepare = ["prepare-replacement", *args[1:], "--state-sha256", invoke(*args)["state_sha256"],
                   "--replacement", target]
        verify = ["verify-replacement", *prepare[1:], "--copy-sha256", invoke(*prepare)["copy_sha256"]]
        invoke(*verify)
        tpm.write_bytes(b"changed-again")
        before = self.comparison_files()
        invoke(*verify, expected=1)
        other = self.root / "stale"
        invoke(*replace(prepare, "--replacement", other), expected=1)
        self.assertFalse(other.exists())
        self.assertEqual(self.comparison_files(), before)
        tpm.write_bytes(b"changed")
        invoke(*verify)
        path = target / "uefi-vars.fd"
        original = path.stat()
        write(self.root / "equal-vars", path.read_bytes(), S_IMODE(original.st_mode)).replace(path)
        self.assertFalse(os.path.samestat(original, path.stat()))
        invoke(*verify, expected=1)
        self.assertEqual({p.name: p.read_bytes() for p in target.iterdir()}, STATE)

    def test_replacement_refuses_overlap_and_occupied_destination_without_writing(self):
        with self.claim() as claimed:
            args = self.compare_args(claimed.claim_sha256)
        write(self.state / "tpm2-00.permall", b"changed")
        prepare = ["prepare-replacement", *args[1:], "--state-sha256", invoke(*args)["state_sha256"]]
        before = self.comparison_files()
        for parent in (self.state, self.cold, self.registry, self.registry / VM_UUID):
            with self.subTest(parent=parent.name):
                target = parent / "replacement"
                invoke(*prepare, "--replacement", target, expected=1)
                self.assertFalse(target.exists())
        occupied = self.root / "occupied"
        occupied.mkdir(mode=0o700)
        write(occupied / "disk.raw", b"keep")
        invoke(*prepare, "--replacement", occupied, expected=1)
        self.assertEqual({p.name: p.read_bytes() for p in occupied.iterdir()}, {"disk.raw": b"keep"})
        self.assertEqual(self.comparison_files(), before)

    def test_replacement_refuses_a_changed_reservation_before_publication(self):
        from chameleon import windows_snapshot as cold

        with self.claim() as claimed:
            args = self.compare_args(claimed.claim_sha256)
        target = self.root / "candidate"
        pin = invoke(*args)["state_sha256"]
        active = self.registry / VM_UUID / "active.json"
        copy = cold._copy

        def substitute(source, fd, budget):
            copy(source, fd, budget)
            if source.info.st_size == len(STATE["disk.raw"]):
                write(self.root / "replacement-record", active.read_bytes()).replace(active)

        with patch.object(cold, "_copy", side_effect=substitute):
            invoke("prepare-replacement", *args[1:], "--state-sha256", pin, "--replacement", target, expected=1)
        self.assertFalse(target.exists())
        self.assertEqual(active.read_bytes(), (self.state / MARKER).read_bytes())
        staging, = self.root.glob(".chameleon-cold-*")
        self.assertEqual((staging / "disk.raw").read_bytes(), STATE["disk.raw"])

    def test_failed_replacement_sync_preserves_publication_and_blocks_overwrite(self):
        from chameleon.windows_restored_files import ReplacementRequest, compare_claimed_restore

        with self.claim() as claimed:
            args = self.compare_args(claimed.claim_sha256)
        target = self.root / "candidate"
        prepare = ["prepare-replacement", *args[1:], "--state-sha256", invoke(*args)["state_sha256"],
                   "--replacement", target]
        before = self.comparison_files()
        sync = os.fsync

        def fail_sync(fd):
            if os.path.samestat(self.root.stat(), os.fstat(fd)) and target.exists():
                raise OSError("private-sync")
            sync(fd)

        request = ReplacementRequest(
            action="prepare-replacement", directory=str(target), state_sha256=invoke(*args)["state_sha256"],
        )
        with patch.object(os, "fsync", side_effect=fail_sync), self.assertRaisesRegex(
            ConfigurationError, "publication unconfirmed",
        ):
            compare_claimed_restore(
                str(self.state), self.plan, self.pin, self.snapshot, "restore-test",
                registry=self.registry, claim_sha256=claimed.claim_sha256, baseline=str(self.cold),
                replacement=request, confirm_processes_retired=True,
            )
        self.assertEqual({p.name: p.read_bytes() for p in target.iterdir()}, STATE)
        invoke(*prepare, expected=1)
        self.assertEqual(self.comparison_files(), before)

    def test_final_replacement_check_rejects_same_byte_substitution_after_copy_or_review(self):
        from chameleon import windows_restored_files as restored

        with self.claim() as claimed:
            args = self.compare_args(claimed.claim_sha256)
        prepare = ["prepare-replacement", *args[1:], "--state-sha256", invoke(*args)["state_sha256"]]
        copy = restored._replacement_copy
        before = self.comparison_files()
        for action in ("prepare-replacement", "verify-replacement"):
            target = self.root / action
            command = [action, *prepare[1:], "--replacement", target]
            if action == "verify-replacement":
                command.extend(["--copy-sha256", invoke(*prepare, "--replacement", target)["copy_sha256"]])

            def substitute(*options):
                pin = copy(*options)
                path = target / "uefi-vars.fd"
                write(self.root / "same", path.read_bytes()).replace(path)
                return pin

            with self.subTest(action=action), patch.object(restored, "_replacement_copy", side_effect=substitute):
                invoke(*command, expected=1)
            self.assertEqual({p.name: p.read_bytes() for p in target.iterdir()}, STATE)
            self.assertEqual(self.comparison_files(), before)

    def test_verification_requires_the_reserved_and_fresh_copies_to_remain_locked(self):
        import fcntl

        with self.claim() as claimed:
            args = self.compare_args(claimed.claim_sha256)
        target = self.root / "candidate"
        prepare = ["prepare-replacement", *args[1:], "--state-sha256", invoke(*args)["state_sha256"],
                   "--replacement", target]
        verify = ["verify-replacement", *prepare[1:], "--copy-sha256", invoke(*prepare)["copy_sha256"]]
        for path in (self.state, target, self.cold):
            with self.subTest(root=path.name), (path / "disk.raw").open("rb") as busy:
                fcntl.flock(busy, fcntl.LOCK_EX | fcntl.LOCK_NB)
                invoke(*verify, expected=1)
        invoke(*verify)

    def test_comparison_requires_confirmation_all_external_pins_and_an_active_reservation(self):
        with self.claim() as claimed:
            args = self.compare_args(claimed.claim_sha256)
            invoke(*args, expected=1)
            claimed.recheck()
        before = self.comparison_files()
        invoke(*args[:-2], expected=2)
        invoke(*args, "--baseline", self.cold, expected=2)
        invoke(*(value for value in args if value != "--confirm-processes-retired"), expected=2)
        for flag in ("--deployment-sha256", "--snapshot-sha256", "--claim-sha256"):
            with self.subTest(flag=flag):
                invoke(*replace(args, flag, "0" * 64), expected=1)
        self.assertEqual(self.comparison_files(), before)
        invoke(*self.retire_args(claimed.claim_sha256))
        archived = self.comparison_files()
        invoke(*args, expected=1)
        self.assertEqual(self.comparison_files(), archived)

    def test_comparison_checks_baseline_and_reservation_after_reading_the_used_disk(self):
        from chameleon import windows_snapshot

        with self.claim() as claimed:
            args = self.compare_args(claimed.claim_sha256)
        digest = windows_snapshot._File.digest
        disk_info = (self.state / "disk.raw").stat()

        def replace_record(item, budget):
            result = digest(item, budget)
            if os.path.samestat(item.info, disk_info):
                write(self.root / "replacement", path.read_bytes(), S_IMODE(path.stat().st_mode)).replace(path)
            return result

        for path in (self.cold / "uefi-vars.fd", self.registry / VM_UUID / "active.json"):
            with self.subTest(entry=path.name), patch.object(windows_snapshot._File, "digest", replace_record):
                original = path.stat()
                invoke(*args, expected=1)
                self.assertFalse(os.path.samestat(original, path.stat()))
            invoke(*args)

    def test_comparison_rejects_wrong_extents_busy_tpm_and_untrusted_baseline(self):
        import fcntl

        with self.claim() as claimed:
            args = self.compare_args(claimed.claim_sha256)
        for name, extra in (("disk.raw", bytes(512)), ("uefi-vars.fd", b"x")):
            with self.subTest(name=name):
                path = write(self.state / name, STATE[name] + extra)
                invoke(*args, expected=1)
                self.assertEqual(path.read_bytes(), STATE[name] + extra)
                path.write_bytes(STATE[name])
        with write(self.state / ".lock", b"").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            invoke(*args, expected=1)
        invoke(*args)
        tpm = self.cold / "tpm2-00.permall"
        tpm.chmod(0o600)
        write(tpm, bytes(len(STATE[tpm.name])), 0o400)
        before = self.comparison_files()
        invoke(*args, expected=1)
        self.assertEqual(self.comparison_files(), before)

    def test_comparison_rejects_post_hash_mutation_of_consumed_disk(self):
        from chameleon import windows_snapshot

        with self.claim() as claimed:
            args = self.compare_args(claimed.claim_sha256)
        disk_path = self.state / "disk.raw"
        initial = disk_path.stat()
        original = windows_snapshot._File.digest

        def mutate(item, budget):
            result = original(item, budget)
            if os.path.samestat(initial, item.info):
                disk_path.write_bytes(bytes(initial.st_size))
                os.utime(disk_path, ns=(initial.st_atime_ns, initial.st_mtime_ns - 10_000_000_000))
            return result

        with patch.object(windows_snapshot._File, "digest", mutate):
            invoke(*args, expected=1)
        self.assertEqual(disk_path.read_bytes(), bytes(initial.st_size))
        self.assertEqual((self.registry / VM_UUID / "active.json").read_bytes(), (self.state / MARKER).read_bytes())

    def test_capacity_refusal_before_or_after_hashing_preserves_unclaimed_restore(self):
        from chameleon import windows_snapshot
        from chameleon.windows_inspection_capacity import InspectionResources

        resources = InspectionResources.__new__(InspectionResources)
        for previous in (0, 1):
            with self.subTest(previous=previous), patch.object(
                InspectionResources, "observe", side_effect=[None] * previous + [ContainmentRejected("limit")],
            ) as verify, patch.object(
                windows_snapshot, "_snapshot_manifest", wraps=windows_snapshot._snapshot_manifest,
            ) as digest:
                with self.assertRaisesRegex(ContainmentRejected, "limit"), self.claim(resources=resources):
                    self.fail("capacity failure exposed the restore")
                self.assertEqual(digest.call_count, previous)
                self.assertEqual(verify.call_count, previous + 1)
                self.assertEqual(verify.call_args.kwargs["admit"].memory_mib, 4096)
                self.assertEqual({p.name for p in self.state.iterdir()}, STATE.keys())
                self.assertFalse((self.registry / VM_UUID / "active.json").exists())
        with self.claim() as claimed:
            self.assertEqual(claimed.profile.vm_uuid, VM_UUID)

    def test_inherited_file_limit_refuses_small_restore_before_hashing_or_reservation(self):
        import resource
        from chameleon import windows_inspection_capacity as capacity

        policy = capacity.InspectionCapacity(os.geteuid(), 8 * 2**30, 2**28, "ab" * 32)
        group = Mock(pid=os.getpid(), scope_sha256=policy.cgroup_sha256)
        resources = capacity.InspectionResources(policy, group, Mock())
        sample = dict(host_available_bytes=8 * 2**30, cgroup_remaining_bytes=8 * 2**30,
                      cgroup_remaining_tasks=128, cpu_guest_limit=2)
        # The synthetic disk is tiny. The TPM still needs its full 16 MiB extent.
        with (
            patch.object(capacity, "observe_workload_cgroup", return_value={"memory_current_bytes": 0}),
            patch.object(capacity, "shared_capacity", return_value=sample),
            patch.object(capacity, "require_inspection_descriptors"),
            patch.object(resource, "getrlimit", return_value=(16 * 2**20 - 1, resource.RLIM_INFINITY)) as limit,
            patch("chameleon.windows_snapshot._snapshot_manifest") as digest,
        ):
            with self.assertRaises(ContainmentRejected), self.claim(resources=resources):
                self.fail("file size refusal exposed the restore")
            limit.assert_called_with(resource.RLIMIT_FSIZE)
            digest.assert_not_called()
        self.assertEqual({p.name for p in self.state.iterdir()}, STATE.keys())
        self.assertFalse((self.registry / VM_UUID / "active.json").exists())

    def test_machine_reservation_follows_uuid_across_plans_without_blocking_other_machines(self):
        other = "23456789-1234-4234-8234-123456789abc"
        (self.registry / other).mkdir(mode=0o700)
        original = self.pin
        with self.claim() as first:
            self.prepare_copy("changed", VM_UUID, "4")
            self.assertNotEqual(self.pin, original)
            self.reject_unclaimed(budget=Budget("changed", monotonic() + 30))
            self.prepare_copy("unrelated", other, "4")
            with self.claim(monitor_fd=self.channel(), tpm_fd=self.channel(),
                            budget=Budget("unrelated", monotonic() + 30)) as second:
                first.recheck()
                second.recheck()
                self.assertNotEqual(first.claim_sha256, second.claim_sha256)

    def test_machine_requires_private_preexisting_nonoverlapping_registry(self):
        missing = self.root / "missing"
        self.reject_unclaimed(registry=missing)
        self.assertFalse(missing.exists())
        missing.mkdir(mode=0o700)
        self.reject_unclaimed(registry=missing)
        self.assertFalse((missing / VM_UUID).exists())
        self.reject_unclaimed(registry=self.state)
        (self.root / VM_UUID).mkdir(mode=0o700)
        self.reject_unclaimed(registry=self.root)
        link = self.root / "link"
        link.symlink_to(self.registry)
        self.reject_unclaimed(registry=link)
        for path in (self.registry, self.registry / VM_UUID):
            path.chmod(0o750)
            self.reject_unclaimed()
            path.chmod(0o700)
        pending = write(self.registry / VM_UUID / "active.json", b"")
        self.reject_unclaimed()
        self.assertEqual(pending.read_bytes(), b"")

    def test_reservation_path_and_record_remain_pinned_through_handoff(self):
        with self.claim() as claimed:
            slot = self.registry / VM_UUID
            moved = self.registry / "moved"
            slot.rename(moved)
            for check in (claimed.recheck, claimed.recheck_files):
                with self.assertRaises(ConfigurationError):
                    check()
            moved.rename(slot)
            claimed.recheck()
            active = slot / "active.json"
            write(self.root / "other-record", active.read_bytes()).replace(active)
            for check in (claimed.recheck, claimed.recheck_files):
                with self.assertRaises(ConfigurationError):
                    check()

    def test_unsafe_retirement_keeps_reservation_and_all_evidence(self):
        from chameleon.windows_restored_files import retire_claimed_restore

        with self.claim() as claimed:
            args = self.retire_args(claimed.claim_sha256)
        active = self.registry / VM_UUID / "active.json"
        record = active.read_bytes()
        invoke(*self.verify_args())
        for value in (False, 1):
            with self.assertRaises(ConfigurationError):
                retire_claimed_restore(str(self.state), self.plan, self.pin, self.snapshot, "restore-test",
                                       registry=self.registry, claim_sha256=claimed.claim_sha256,
                                       confirm_processes_retired=value)
        invoke(*args, "--confirm-processes-retired", expected=2)
        invoke(*args, "--registry", self.registry, expected=2)
        invoke(*args, "--claim-sha256", claimed.claim_sha256, expected=2)
        tpm = self.state / "tpm2-00.permall"
        tpm.write_bytes(bytes(tpm.stat().st_size))
        invoke(*args, expected=1)
        tpm.write_bytes(STATE[tpm.name])
        collision = write(active.with_name(f"retired-{sha256(b'restore-test').hexdigest()}.json"), b"prior")
        invoke(*args, expected=1)
        self.assertEqual(collision.read_bytes(), b"prior")
        self.assertEqual(active.read_bytes(), record)
        self.assertEqual((self.state / MARKER).read_bytes(), record)

    def test_registry_sync_failure_blocks_handoff_and_next_claim(self):
        active = self.registry / VM_UUID / "active.json"
        real_sync = os.fsync

        def fail_publication(fd):
            if active.exists() and os.path.samestat(os.fstat(fd), active.parent.stat()):
                raise OSError("writeback failed")
            real_sync(fd)

        with patch("os.fsync", side_effect=fail_publication), self.assertRaises(ConfigurationError), self.claim():
            self.fail("reservation yielded without sync")
        self.assertEqual(active.read_bytes(), (self.state / MARKER).read_bytes())
        self.state = self.restore("another")
        self.reject_unclaimed(budget=Budget("another", monotonic() + 30))

    def test_unconfirmed_retirement_sync_requires_durable_view_and_preserves_archive(self):
        with self.claim() as claimed:
            args = self.retire_args(claimed.claim_sha256)
        next_copy = self.restore("next")
        record = (self.state / MARKER).read_bytes()
        with patch("os.fsync", side_effect=OSError("writeback failed")):
            invoke(*args, expected=1)
            self.state = next_copy
            self.reject_unclaimed(budget=Budget("next", monotonic() + 30))
        archive = self.registry / VM_UUID / f"retired-{sha256(b'restore-test').hexdigest()}.json"
        self.assertEqual(archive.read_bytes(), record)
        invoke(*args)
        with self.claim(budget=Budget("next", monotonic() + 30)) as current:
            current.recheck()
        invoke(*args, expected=1)
        self.assertEqual(archive.read_bytes(), record)

    def test_verification_requires_retirement_and_keeps_claim_consumed_with_or_without_lock(self):
        args = self.verify_args()
        invoke(*args, expected=1)
        self.assertEqual({path.name for path in self.state.iterdir()}, STATE.keys())
        with self.claim() as claimed:
            invoke(*args, expected=1)
            claimed.recheck()

        def contents():
            return {p.name: (p.stat().st_ino, p.stat().st_ctime_ns, p.read_bytes()) for p in self.state.iterdir()}

        marker_digest = sha256((self.state / MARKER).read_bytes()).hexdigest()
        for locked in (False, True):
            with self.subTest(locked=locked):
                if locked:
                    write(self.state / ".lock", b"")
                before = contents()
                result = invoke(*args)
                self.assertIs(result["reusable"], False)
                self.assertIs(result["unchanged"], True)
                self.assertEqual(result["run_id"], "restore-test")
                self.assertEqual(result["claim_sha256"], marker_digest)
                self.assertEqual(result["snapshot_sha256"], self.snapshot)
                self.assertEqual(contents(), before)
                with self.assertRaises(ConfigurationError), self.claim():
                    self.fail("verification made a consumed restore reusable")

    def test_consumed_copy_cannot_be_recaptured_or_presented_as_a_fresh_restore(self):
        with self.claim():
            pass
        destination = self.root / "recapture"
        invoke("capture-snapshot", self.state, destination, *self.binding, expected=1)
        self.assertFalse(destination.exists())
        invoke("verify-snapshot", self.state, "--restored", *self.binding, "--snapshot-sha256", self.snapshot, expected=1)
        invoke(*self.verify_args())

    def test_claim_replacement_after_hashing_fails_even_when_identical(self):
        from chameleon import windows_snapshot

        with self.claim():
            pass
        marker = self.state / MARKER
        duplicate = write(self.root / "duplicate", marker.read_bytes(), 0o400)
        original = windows_snapshot._snapshot_manifest

        def change(*args):
            result = original(*args)
            duplicate.replace(marker)
            return result

        with patch.object(windows_snapshot, "_snapshot_manifest", side_effect=change) as check:
            invoke(*self.verify_args(), expected=1)
        check.assert_called_once()
        self.assertFalse(duplicate.exists())

    def test_verification_requires_one_matching_run_id_and_both_external_pins(self):
        with self.claim():
            pass
        args = self.verify_args()
        invoke(*args[:-2], expected=2)
        invoke(*args, "--run-id", "restore-test", expected=2)
        for flag, wrong in (("--run-id", "different-run"), ("--deployment-sha256", "0" * 64),
                            ("--snapshot-sha256", "1" * 64)):
            with self.subTest(flag=flag):
                invoke(*replace(args, flag, wrong), expected=1)

    def test_verification_requires_exact_canonical_marker_bound_to_this_directory(self):
        with self.claim():
            pass
        marker = self.state / MARKER
        original = marker.read_bytes()
        other = self.restore("other")
        write(other / MARKER, original, 0o400)
        invoke(*self.verify_args(other), expected=1)
        for raw in (original + b"\n", canonical_json(json.loads(original) | {"snapshot_sha256": "0" * 64})):
            marker.chmod(0o600)
            write(marker, raw, 0o400)
            invoke(*self.verify_args(), expected=1)
            self.assertEqual(marker.read_bytes(), raw)

    def test_verification_rejects_same_size_drift_extra_files_and_malformed_locks(self):
        with self.claim():
            pass
        args = self.verify_args()
        for name, raw in STATE.items():
            with self.subTest(file=name):
                path = self.state / name
                changed = bytearray(raw)
                changed[len(raw) // 2] ^= 1
                path.write_bytes(changed)
                invoke(*args, expected=1)
                path.write_bytes(raw)
        for name, data, mode in (("extra", b"", 0o600), (".lock", b"x", 0o600), (".lock", b"", 0o640)):
            with self.subTest(file=name, data=data, mode=mode):
                path = write(self.state / name, data, mode)
                invoke(*args, expected=1)
                self.assertEqual(path.read_bytes(), data)
                path.unlink()
        invoke(*args)

    def test_pinned_descriptors_exclusive_claim_and_durable_single_use(self):
        original = {role: os.fstat(fd) for role, fd in self.fds.items()}
        os.lseek(self.fds["code_fd"], 17, os.SEEK_SET)
        with self.claim() as claimed:
            p = claimed.profile
            self.assertEqual(p, RestoredProfile(
                VM_UUID, MACHINE, 2, 4096, len(STATE["disk.raw"]), len(CODE), len(VARS),
                vars_fd=p.vars_fd, disk_fd=p.disk_fd, **self.fds,
            ))
            self.assertTrue(os.path.samestat(os.fstat(claimed.state_fd), self.state.stat()))
            for name, fd in (("disk.raw", p.disk_fd), ("uefi-vars.fd", p.vars_fd)):
                self.assertTrue(os.path.samestat(os.fstat(fd), (self.state / name).stat()))
                self.assertEqual(os.pread(fd, len(STATE[name]), 0), STATE[name])
            marker = (self.state / MARKER).read_bytes()
            self.assertEqual(claimed.claim_sha256, sha256(marker).hexdigest())
            record = json.loads(marker)
            self.assertEqual(record["run_id"], "restore-test")
            self.assertEqual(record["vm_uuid"], VM_UUID)
            self.assertEqual(record["snapshot_sha256"], self.snapshot)
            self.assertEqual(record["deployment_sha256"], self.pin)
            self.assertEqual((record["device"], record["inode"]), (self.state.stat().st_dev, self.state.stat().st_ino))
            claimed.recheck()
            with self.assertRaises(ConfigurationError), self.claim():
                self.fail("concurrent claim admitted")
        for fd in (claimed.state_fd, p.disk_fd, p.vars_fd):
            with self.assertRaises(OSError):
                os.fstat(fd)
        for role, fd in self.fds.items():
            self.assertTrue(os.path.samestat(original[role], os.fstat(fd)))
        self.assertEqual(os.lseek(self.fds["code_fd"], 0, os.SEEK_CUR), 17)
        retired = invoke(*self.retire_args(claimed.claim_sha256))
        self.assertIs(retired["reservation_retired"], True)
        self.assertEqual(retired["process_retirement"], "operator-confirmed")
        self.assertIs(retired["reusable"], False)
        self.assertEqual(invoke(*self.retire_args(claimed.claim_sha256)), retired)
        with self.assertRaises(ConfigurationError), self.claim(budget=Budget("next-run", monotonic() + 30)):
            self.fail("retired copy reused")
        self.assertEqual((self.state / MARKER).read_bytes(), marker)
        self.state = self.restore("fresh")
        self.reject_unclaimed()  # The retired run ID cannot be reused.
        with self.claim(budget=Budget("next-run", monotonic() + 30)) as fresh:
            fresh.recheck()

    def test_failed_pins_and_invalid_channels_do_not_consume_the_copy(self):
        self.reject_unclaimed(deployment_sha256="0" * 64)
        self.reject_unclaimed(snapshot_sha256="0" * 64)
        self.reject_unclaimed(tpm_fd=self.fds["monitor_fd"])
        other = write(self.root / "wrong-code", b"x" * len(CODE), 0o400)
        with other.open("rb") as firmware:
            self.reject_unclaimed(code_fd=firmware.fileno())
        with self.claim() as current:
            current.recheck()

    def test_each_snapshot_file_must_match_before_publication(self):
        for name, raw in STATE.items():
            with self.subTest(name=name):
                path = self.state / name
                changed = bytearray(raw)
                changed[len(raw) // 2] ^= 1  # Leave GPT metadata intact.
                path.write_bytes(changed)
                self.reject_unclaimed()
                path.write_bytes(raw)

    def test_extra_files_and_stale_tpm_lock_are_rejected_before_claim(self):
        for name in ("extra", ".lock"):
            with self.subTest(name=name):
                path = write(self.state / name, b"")
                with self.assertRaises(ConfigurationError), self.claim():
                    self.fail("unexpected file admitted")
                self.assertFalse((self.state / MARKER).exists())
                self.assertEqual(path.read_bytes(), b"")
                path.unlink()

    def test_channel_handoff_and_private_empty_tpm_lock_before_resume(self):
        endpoint, peer = socket.socketpair(socket.AF_UNIX)
        with endpoint, peer, self.claim(tpm_fd=endpoint.fileno()) as claimed:
            claimed.recheck()
            endpoint.close()
            with self.assertRaises(ConfigurationError):
                claimed.recheck()
            lock = write(self.state / ".lock", b"")
            claimed.recheck_files()
            lock.write_bytes(b"x")
            with self.assertRaises(ConfigurationError):
                claimed.recheck_files()

    def test_live_lock_allowed_but_contended_shutdown_rejected_until_release(self):
        import fcntl

        with self.claim() as claimed:
            lock = write(self.state / ".lock", b"")
            with lock.open("rb") as holder:
                fcntl.flock(holder, fcntl.LOCK_SH | fcntl.LOCK_NB)
                claimed.recheck_files()
                with self.assertRaises(ConfigurationError):
                    claimed.verify_stopped(self.plan, self.pin, self.snapshot)
            claimed.verify_stopped(self.plan, self.pin, self.snapshot)
            claimed.recheck_files()
            # Probe from an independent process as well as the controller.
            child = """
import fcntl, sys
with open(sys.argv[1], "rb") as handle:
    try:
        fcntl.lockf(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit(37)
"""
            args = [sys.executable, "-I", "-B", "-c", child, lock]
            self.assertEqual(subprocess.run(args, timeout=10).returncode, 37)
        self.assertEqual(subprocess.run(args, timeout=10).returncode, 0)
        self.assertTrue((self.registry / VM_UUID / "active.json").is_file())

    def test_disk_and_variable_locks_allow_provider_handoff_then_survive_unrelated_closes(self):
        import fcntl

        paths = [self.state / name for name in ("disk.raw", "uefi-vars.fd")]
        with self.claim() as claimed:
            for path in paths:
                with path.open("r+b") as provider:
                    fcntl.lockf(provider, fcntl.LOCK_EX | fcntl.LOCK_NB)
            claimed.verify_stopped(self.plan, self.pin, self.snapshot)
            for path in paths:
                for _ in range(2):
                    with path.open("rb") as contender, self.assertRaises(BlockingIOError):
                        fcntl.lockf(contender, fcntl.LOCK_SH | fcntl.LOCK_NB)
        for path in paths:
            with path.open("r+b") as provider:
                fcntl.lockf(provider, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_shutdown_pins_both_lock_identity_and_absence(self):
        for fault in ("added", "removed", "replaced"):
            with self.subTest(fault=fault):
                self.isolated_fault_copy(fault)
                with self.claim() as claimed:
                    lock = self.state / ".lock"
                    if fault != "added":
                        write(lock, b"")
                    claimed.verify_stopped(self.plan, self.pin, self.snapshot)
                    if fault != "added":
                        lock.rename(self.root / (fault + ".old"))
                    if fault != "removed":
                        write(lock, b"")
                    with self.assertRaises(ConfigurationError):
                        claimed.recheck_files()

    def refresh_ctime(self, path):
        # A same-mode chmod can land in the same filesystem clock tick as the restore.
        before = path.stat()
        deadline = monotonic() + 2
        while True:
            path.chmod(S_IMODE(before.st_mode))
            after = path.stat()
            if after.st_ctime_ns != before.st_ctime_ns:
                break
            self.assertLess(monotonic(), deadline, "chmod did not change ctime")
            sleep(0.005)
        self.assertTrue(os.path.samestat(before, after))
        self.assertEqual((after.st_mode, after.st_size, after.st_mtime_ns),
                         (before.st_mode, before.st_size, before.st_mtime_ns))

    def test_tpm_same_mode_chmod_requires_handoff_and_private_lock(self):
        tpm = self.state / "tpm2-00.permall"
        with self.claim() as claimed:
            claimed.recheck()
            self.refresh_ctime(tpm)
            with self.assertRaises(ConfigurationError):
                claimed.recheck()
            with self.assertRaises(ConfigurationError):
                claimed.recheck_files()
            lock = write(self.state / ".lock", b"")
            claimed.recheck_files()
            with self.assertRaises(ConfigurationError):
                claimed.recheck()
            lock.chmod(0o640)
            with self.assertRaises(ConfigurationError):
                claimed.recheck_files()

    def test_tpm_rehash_honors_claim_cancellation(self):
        cancellation = Event()
        with self.claim(budget=Budget("restore-test", monotonic() + 30, cancellation)) as claimed:
            write(self.state / ".lock", b"")
            cancellation.set()
            with self.assertRaises(RunCancelled):
                claimed.recheck_files()

    def test_expired_preflight_keeps_the_one_use_claim(self):
        deadline = monotonic() + 30
        with self.claim(budget=Budget("restore-test", deadline)) as claimed:
            write(self.state / ".lock", b"")
            with patch("chameleon.controller.monotonic", return_value=deadline):
                for check in (claimed.recheck, claimed.recheck_files):
                    with self.assertRaises(TimeoutError):
                        check()
        self.assertTrue((self.state / MARKER).is_file())

    def test_private_lock_never_permits_changed_tpm_bytes_or_permissions(self):
        for change in ("bytes", "mtime", "permissions"):
            with self.subTest(change=change):
                self.isolated_fault_copy(change)
                with self.claim() as claimed:
                    tpm = self.state / "tpm2-00.permall"
                    write(self.state / ".lock", b"")
                    self.refresh_ctime(tpm)
                    claimed.recheck_files()
                    if change == "bytes":
                        before = tpm.stat()
                        tpm.write_bytes(b"x" * before.st_size)
                        os.utime(tpm, ns=(before.st_atime_ns, before.st_mtime_ns))
                        self.assertEqual(tpm.stat().st_mtime_ns, before.st_mtime_ns)
                        self.refresh_ctime(tpm)
                    elif change == "mtime":
                        before = tpm.stat()
                        os.utime(tpm, ns=(before.st_atime_ns, before.st_mtime_ns - 10_000_000_000))
                    else:
                        tpm.chmod(0o640)
                    with self.assertRaises(ConfigurationError):
                        claimed.recheck_files()

    def test_private_lock_does_not_relax_ctime_checks_on_other_files(self):
        for index, name in enumerate(("disk.raw", "uefi-vars.fd", MARKER, "uefi-code")):
            with self.subTest(name=name):
                self.isolated_fault_copy(f"ctime-{index}")
                with self.claim() as claimed:
                    write(self.state / ".lock", b"")
                    claimed.recheck_files()
                    self.refresh_ctime((self.root if name == "uefi-code" else self.state) / name)
                    with self.assertRaises(ConfigurationError):
                        claimed.recheck_files()

    def test_substituted_channel_and_equal_content_code_descriptor_are_detected(self):
        other = write(self.root / "other-code", CODE, 0o400)
        with other.open("rb") as firmware, self.claim() as claimed:
            os.dup2(self.channel(), self.fds["monitor_fd"], inheritable=False)
            with self.assertRaises(ConfigurationError):
                claimed.recheck()
            claimed.recheck_files()
            os.dup2(firmware.fileno(), self.fds["code_fd"], inheritable=False)
            with self.assertRaises(ConfigurationError):
                claimed.recheck_files()

    def test_same_size_drift_or_extra_file_after_claim_blocks_resume(self):
        for i, name in enumerate((*STATE, "extra")):
            with self.subTest(name=name):
                self.isolated_fault_copy(f"copy-{i}")
                with self.claim() as claimed:
                    claimed.recheck_files()
                    path = self.state / name
                    write(path, b"x" * len(STATE.get(name, b"x")))
                    with self.assertRaises(ConfigurationError):
                        claimed.recheck_files()

    def test_cancelled_or_expired_verification_leaves_no_marker(self):
        cancel = Event()
        cancel.set()
        for error, budget in ((TimeoutError, Budget("early", monotonic() - 1)),
                              (RunCancelled, Budget("cancelled", monotonic() + 30, cancel))):
            with self.subTest(error=error), self.assertRaises(error), self.claim(budget=budget):
                self.fail("invalid budget admitted")
        self.assertFalse((self.state / MARKER).exists())

    def test_failed_directory_sync_preserves_claim_without_yielding(self):
        real_sync = os.fsync

        def fail_state_directory(fd):
            if os.path.samestat(os.fstat(fd), self.state.stat()):
                raise OSError("writeback failed")
            real_sync(fd)

        with patch("os.fsync", side_effect=fail_state_directory):
            with self.assertRaises(ConfigurationError), self.claim():
                self.fail("unconfirmed claim admitted")
        self.assertTrue((self.state / MARKER).exists())
        with self.assertRaises(ConfigurationError), self.claim():
            self.fail("uncertain claim reused")

    def test_parent_rename_or_removed_claim_invalidates_handoff(self):
        with self.claim() as claimed:
            moved = self.root / "moved"
            self.state.rename(moved)
            with self.assertRaises(ConfigurationError):
                claimed.recheck_files()
            moved.rename(self.state)
            (self.state / MARKER).unlink()
            with self.assertRaises(ConfigurationError):
                claimed.recheck_files()

    def test_caller_failure_propagates_and_does_not_free_the_copy_for_reuse(self):
        with self.assertRaisesRegex(OSError, "child failed"), self.claim():
            raise OSError("child failed")
        self.assertTrue((self.state / MARKER).exists())
        with self.assertRaises(ConfigurationError), self.claim():
            self.fail("aborted claim reused")

    def test_reopening_the_same_inode_cannot_displace_the_original_lease(self):
        import fcntl

        for name, role in (("disk.raw", "disk_fd"), ("uefi-vars.fd", "vars_fd"), (".", "state_fd")):
            with self.subTest(role=role):
                self.isolated_fault_copy(role)
                with self.claim() as claimed:
                    fd = claimed.state_fd if role == "state_fd" else getattr(claimed.profile, role)
                    other = os.open(self.state / name, os.O_RDONLY if role == "state_fd" else os.O_RDWR)
                    try:
                        os.dup2(other, fd, inheritable=False)
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        with self.assertRaises(ConfigurationError):
                            claimed.recheck_files()
                    finally:
                        os.close(other)

    def test_invalid_or_unbounded_deadlines_and_invalid_run_id_leave_no_marker(self):
        for value in (float("nan"), float("inf"), 10**400, monotonic() + 8000):
            with self.subTest(deadline=value):
                self.reject_unclaimed(budget=Budget("restore", value))
        self.reject_unclaimed(budget=Budget("../invalid", monotonic() + 30))

    def test_canonical_claim_cannot_authorize_a_freshly_pinned_blank_layout(self):
        source = self.root / "source"
        write(source / "disk.raw", bytes(len(STATE["disk.raw"])))
        self.cold = self.root / "cold-blank"
        self.snapshot = invoke("capture-snapshot", source, self.cold, *self.binding)["snapshot_sha256"]
        self.state = self.restore("blank")
        info = self.state.stat()
        write(self.state / MARKER, canonical_json({
            "schema_version": 1, "kind": "windows-restore-claim", "run_id": "restore-test",
            "vm_uuid": VM_UUID, "deployment_sha256": self.pin, "snapshot_sha256": self.snapshot,
            "device": info.st_dev, "inode": info.st_ino,
        }), 0o400)
        invoke(*self.verify_args(), expected=1)

    def test_matching_pin_with_missing_boot_or_data_partition_is_insufficient(self):
        for index in (0, 127):
            with self.subTest(index=index):
                table = entries()
                table[index * 128:(index + 1) * 128] = bytes(128)
                source = self.root / "source"
                write(source / "disk.raw", disk(table))
                self.cold = self.root / f"cold-{index}"
                self.snapshot = invoke("capture-snapshot", source, self.cold, *self.binding)["snapshot_sha256"]
                self.state = self.restore(f"nonbootable-{index}")
                self.reject_unclaimed()
