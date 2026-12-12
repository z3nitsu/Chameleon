# SPDX-License-Identifier: GPL-3.0-or-later
"""Measure verified native packet fixtures on an owned local filesystem."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import native_packet_allocation
from chameleon.__main__ import main
from chameleon.cgroup_workload_evidence import CGROUP_WORKLOAD_ARTIFACT, ISOLATION_CGROUP_WORKLOAD_SCOPE
from chameleon.dns_frontend_study_packet import verify_dns_frontend_study_packet
from chameleon.evidence_allocation import EvidenceAllocationError, _AllocationTarget
from chameleon.evidence_manifest import canonical_json
from chameleon.isolation_study_packet import _prepare_packet as prepare_isolation_packet, verify_isolation_study_packet
from chameleon.native_packet_allocation import measure_native_packet_allocation, observe_native_packet_allocation
from chameleon.udp_peer_probe_batch_packet import verify_udp_probe_batch_packet
from test_isolation_study_packet import measured_observations, original_observations
from test_research_dns_studies import make_dns_study_packet
import test_udp_peer_probe_batch_packet as batch_fixture
import test_udp_peer_probe_packet as single_fixture


_COMPLETE = "complete.json"
_CONSOLE = "alpha.sender.raw"


def _measure_cli(packet: Path, kind: str, digest: str):
    with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
        code = main(["network", "measure-packet-storage", str(packet), "--kind", kind, "--manifest-sha256", digest])
    return code, stdout.getvalue(), stderr.getvalue()


def _batch(test, *, measured=False):
    fixture = batch_fixture.UdpPeerProbeBatchPacketTests()
    test.addCleanup(fixture.doCleanups)
    fixture.setUp()
    result = fixture.measured_result(exact_membership=True) if measured else None
    _, report = fixture.make_packet(result=result)
    return fixture.directory, report


def _marker_for(packet: Path, artifact: str, raw: bytes) -> str:
    marker = packet / _COMPLETE
    manifest = json.loads(marker.read_bytes())
    manifest["artifacts"][artifact] = {"size_bytes": len(raw), "sha256": sha256(raw).hexdigest()}
    rebound = canonical_json(manifest) + b"\n"
    marker.write_bytes(rebound)
    return sha256(rebound).hexdigest()


def _retained_state(packet: Path):
    def observed(path):
        info = path.stat()
        return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns,
                info.st_ctime_ns, info.st_blocks)

    return observed(packet), {path.name: (path.read_bytes(), observed(path)) for path in packet.iterdir()}


@unittest.skipUnless(sys.platform == "linux", "requires Linux filesystem allocation metadata")
class NativePacketAllocationTests(unittest.TestCase):
    def assert_stat_totals(self, packet, allocation, verification):
        expected = []
        for path in sorted(packet.iterdir(), key=lambda item: item.name):
            info = path.stat()
            expected.append({"artifact": path.name, "logical_bytes": info.st_size, "allocated_bytes": info.st_blocks * 512})
        self.assertIn(_COMPLETE, {row["artifact"] for row in expected})
        self.assertEqual(allocation["files"], expected)
        self.assertEqual(allocation["schema_version"], 1)
        self.assertEqual(allocation["scope"], "native-network-packet-filesystem-allocation")
        self.assertEqual(allocation["packet_scope"], verification["scope"])
        self.assertEqual(allocation["run_id"], packet.name)
        self.assertEqual(allocation["manifest_sha256"], verification["manifest_sha256"])
        self.assertEqual(allocation["stat_block_bytes"], 512)
        self.assertEqual(datetime.fromisoformat(allocation["checked_at_utc"]).utcoffset(), timedelta())
        directory = packet.stat().st_blocks * 512
        self.assertEqual(allocation["directory_allocated_bytes"], directory)
        self.assertEqual(allocation["total_logical_bytes"], sum(row["logical_bytes"] for row in expected))
        self.assertEqual(allocation["total_allocated_bytes"], directory + sum(row["allocated_bytes"] for row in expected))

    def test_cli_counts_sparse_udp_batch_allocation_and_leaves_the_replayable_packet_unchanged(self):
        packet, original = _batch(self)
        console = packet / _CONSOLE
        prefix, gap, suffix = console.read_bytes(), 64 * 1024, b"end of retained console\n"
        with console.open("r+b") as stream:
            stream.seek(len(prefix) + gap)
            stream.write(suffix)
            stream.flush()
            os.fsync(stream.fileno())
        sparse_bytes = prefix + bytes(gap) + suffix
        self.assertEqual(console.read_bytes(), sparse_bytes)
        digest = _marker_for(packet, _CONSOLE, sparse_bytes)
        verification = verify_udp_probe_batch_packet(packet)
        self.assertEqual((verification["version"], verification["manifest_sha256"]), (1, digest))
        self.assertNotEqual(digest, original["manifest_sha256"])
        original_state = _retained_state(packet)

        code, stdout, stderr = _measure_cli(packet, "udp-batch", digest)
        self.assertEqual((code, stderr), (0, ""))
        allocation = json.loads(stdout)
        self.assertIs(allocation["ok"], True)
        self.assert_stat_totals(packet, allocation, verification)
        self.assertNotIn("recorded_workload", allocation)
        self.assertEqual(_retained_state(packet), original_state)
        self.assertEqual(verify_udp_probe_batch_packet(packet), verification)
        console_info = console.stat()
        if console_info.st_blocks * 512 >= console_info.st_size:
            self.skipTest("the test volume allocated every block in the sparse console")
        [measured] = [row for row in allocation["files"] if row["artifact"] == _CONSOLE]
        self.assertLess(measured["allocated_bytes"], measured["logical_bytes"])

    def test_measured_udp_batch_keeps_verified_workload_separate_from_current_filesystem_counts(self):
        packet, verification = _batch(self, measured=True)
        self.assertEqual(verify_udp_probe_batch_packet(packet), verification)
        before = _retained_state(packet)
        allocation = measure_native_packet_allocation(packet, kind="udp-batch", manifest_sha256=verification["manifest_sha256"])
        self.assert_stat_totals(packet, allocation, verification)
        self.assertEqual(allocation["recorded_workload"], verification["workload_resources"])
        self.assertEqual(allocation["recorded_workload"]["membership_verification"], "exact-pid-set")
        self.assertIn(CGROUP_WORKLOAD_ARTIFACT, {row["artifact"] for row in allocation["files"]})
        self.assertEqual(_retained_state(packet), before)

    def test_held_observation_reuses_the_verified_marker_and_reads_each_member_once(self):
        packet, report = _batch(self, measured=True)
        digest = report["manifest_sha256"]
        manifest = (packet / _COMPLETE).read_bytes()
        target = _AllocationTarget.select(packet.parent, packet.name)
        with patch.object(native_packet_allocation, "_observed_file", wraps=native_packet_allocation._observed_file) as read:
            with observe_native_packet_allocation(
                packet, kind="udp-batch", manifest_sha256=digest, target=target,
            ) as (verified, allocation):
                self.assertEqual(verified.manifest, manifest)
                self.assertEqual(verified.report, report)
                self.assertEqual(allocation["recorded_workload"], verified.report["workload_resources"])
                self.assert_stat_totals(packet, allocation, report)
        self.assertCountEqual([call.args[1] for call in read.call_args_list], [path.name for path in packet.iterdir()])

    def test_preselection_rejects_moved_or_replaced_directories_before_any_member_is_read(self):
        for change in ("parent", "directory", "path"):
            with self.subTest(change=change):
                packet, report = _batch(self)
                root = packet.parent
                parent = root / "packets"
                parent.mkdir()
                packet = packet.rename(parent / packet.name)
                target = _AllocationTarget.select(parent, packet.name)
                if change == "parent":
                    moved = parent.rename(root / "old")
                    parent.mkdir()
                    (moved / packet.name).rename(packet)
                elif change == "directory":
                    packet.rename(parent / "old")
                    packet.mkdir()
                else:
                    packet = packet.rename(parent / ("f" * 32))
                with patch.object(native_packet_allocation, "_observed_file") as read:
                    with self.assertRaisesRegex(EvidenceAllocationError, "before allocation measurement"):
                        with observe_native_packet_allocation(
                            packet, kind="udp-batch", manifest_sha256=report["manifest_sha256"], target=target,
                        ):
                            self.fail("a changed selection was admitted")
                    read.assert_not_called()

    def test_held_observation_rechecks_member_metadata_and_inventory_at_exit(self):
        for name in (_COMPLETE, _CONSOLE, "unexpected"):
            with self.subTest(member=name):
                packet, report = _batch(self)
                path = packet / name
                with self.assertRaises(EvidenceAllocationError):
                    with observe_native_packet_allocation(packet, kind="udp-batch", manifest_sha256=report["manifest_sha256"]):
                        if name == "unexpected":
                            path.write_bytes(b"late addition")
                        else:
                            info = path.stat()
                            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns - 2_000_000_000))

    def test_held_observation_rejects_a_replaced_parent_even_if_the_original_directory_is_intact(self):
        packet, report = _batch(self)
        parent = packet.parent / "packets"
        parent.mkdir()
        packet = packet.rename(parent / packet.name)
        moved = parent.with_name("moved")
        with self.assertRaisesRegex(EvidenceAllocationError, "directory changed"):
            with observe_native_packet_allocation(packet, kind="udp-batch", manifest_sha256=report["manifest_sha256"]):
                parent.rename(moved)
                parent.mkdir()
        self.assertEqual(verify_udp_probe_batch_packet(moved / packet.name), report)

    def test_failed_comparison_keeps_its_original_error_when_the_inventory_also_changes(self):
        packet, report = _batch(self)
        error = OSError("comparison failed")
        with self.assertRaises(OSError) as caught:
            with observe_native_packet_allocation(packet, kind="udp-batch", manifest_sha256=report["manifest_sha256"]):
                (packet / "unexpected").touch()
                raise error
        self.assertIs(caught.exception, error)

    def test_dns_study_and_single_udp_probe_report_their_verified_packet_scopes(self):
        directory = Path(self.enterContext(TemporaryDirectory())).resolve()
        dns, dns_expected = make_dns_study_packet(directory)
        self.assertEqual(verify_dns_frontend_study_packet(dns), dns_expected)
        fixture = single_fixture.UdpPeerProbePacketTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        udp, udp_expected = fixture.make_packet()
        for name, packet, verification in (("dns-study", dns, dns_expected), ("udp-probe", udp, udp_expected)):
            with self.subTest(kind=name):
                before = _retained_state(packet)
                allocation = measure_native_packet_allocation(packet, kind=name, manifest_sha256=verification["manifest_sha256"])
                self.assert_stat_totals(packet, allocation, verification)
                self.assertNotIn("recorded_workload", allocation)
                self.assertEqual(_retained_state(packet), before)

    def test_cli_counts_isolation_packet_storage_and_recovers_the_original_measured_workload(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve(strict=True)
        for measured, fixture in ((False, original_observations), (True, measured_observations)):
            with self.subTest(measured=measured):
                groups, result = fixture()
                payloads, marker = prepare_isolation_packet(result.run_id, groups, result)
                packet = root / ("measured" if measured else "unmeasured") / result.run_id
                packet.mkdir(parents=True)
                for name, raw in {**payloads, _COMPLETE: marker}.items():
                    (packet / name).write_bytes(raw)
                digest = sha256(marker).hexdigest()
                before = _retained_state(packet)
                verification = verify_isolation_study_packet(packet, expected_manifest_sha256=digest)

                code, stdout, stderr = _measure_cli(packet, "isolation-study", digest)

                self.assertEqual((code, stderr), (0, ""))
                allocation = json.loads(stdout)
                self.assertIs(allocation["ok"], True)
                self.assert_stat_totals(packet, allocation, verification)
                if measured:
                    workload = allocation["recorded_workload"]
                    self.assertEqual(workload, verification["workload_resources"])
                    self.assertEqual((workload["scope"], workload["guest_count"], workload["membership_verification"]),
                                     (ISOLATION_CGROUP_WORKLOAD_SCOPE, 6, "exact-pid-set"))
                    self.assertIn(CGROUP_WORKLOAD_ARTIFACT, {row["artifact"] for row in allocation["files"]})
                else:
                    self.assertNotIn("recorded_workload", allocation)
                self.assertEqual(_retained_state(packet), before)

    def test_stale_pin_refuses_a_replayable_reseal_and_bad_semantics_fail_even_with_the_fresh_pin(self):
        packet, original = _batch(self, measured=True)
        path = packet / _CONSOLE
        changed = path.read_bytes() + b"extra retained console line\n"
        path.write_bytes(changed)
        digest = _marker_for(packet, _CONSOLE, changed)
        verified = verify_udp_probe_batch_packet(packet)
        self.assertEqual(verified["manifest_sha256"], digest)
        observe = native_packet_allocation._observed_file

        def marker_only(directory_fd, name, maximum, device, observed):
            self.assertEqual(name, _COMPLETE, "The stale manifest pin admitted a read of an artifact")
            return observe(directory_fd, name, maximum, device, observed)

        with patch.object(native_packet_allocation, "_observed_file", side_effect=marker_only) as read:
            code, stdout, stderr = _measure_cli(packet, "udp-batch", original["manifest_sha256"])
            read.assert_called_once()
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)
        self.assert_stat_totals(packet, measure_native_packet_allocation(packet, kind="udp-batch", manifest_sha256=digest), verified)

        path = packet / CGROUP_WORKLOAD_ARTIFACT
        workload = json.loads(path.read_bytes())
        admitted = workload["admitted"]["membership"]
        guest_pid = workload["guests"][0]["pid"]
        for boundary, raw in admitted.items():
            admitted[boundary] = raw.replace(f"{guest_pid}\n", "9999\n")
        forged = canonical_json(workload) + b"\n"
        path.write_bytes(forged)
        fresh = _marker_for(packet, CGROUP_WORKLOAD_ARTIFACT, forged)
        with self.assertRaisesRegex(EvidenceAllocationError, "expected phase roster"):
            measure_native_packet_allocation(packet, kind="udp-batch", manifest_sha256=fresh)
        self.assertEqual(path.read_bytes(), forged)

    def test_refuses_raw_tampering_wrong_kind_links_and_unexpected_files(self):
        packet, report = _batch(self)
        digest = report["manifest_sha256"]
        artifact = packet / _CONSOLE
        original = artifact.read_bytes()
        artifact.write_bytes(bytes((original[0] ^ 1,)) + original[1:])
        with self.assertRaises(EvidenceAllocationError):
            measure_native_packet_allocation(packet, kind="udp-batch", manifest_sha256=digest)
        artifact.write_bytes(original)
        with self.assertRaises(EvidenceAllocationError):
            measure_native_packet_allocation(packet, kind="udp-probe", manifest_sha256=digest)

        outside = packet.parent / "alias"
        os.link(artifact, outside)
        with self.assertRaises(EvidenceAllocationError):
            measure_native_packet_allocation(packet, kind="udp-batch", manifest_sha256=digest)
        self.assertEqual((outside.read_bytes(), artifact.stat().st_nlink), (original, 2))
        outside.unlink()

        artifact.rename(outside)
        artifact.symlink_to(outside)
        with self.assertRaises(EvidenceAllocationError):
            measure_native_packet_allocation(packet, kind="udp-batch", manifest_sha256=digest)
        self.assertTrue(artifact.is_symlink())
        self.assertEqual(outside.read_bytes(), original)
        artifact.unlink()
        outside.rename(artifact)

        unexpected = packet / "complete.pending"
        unexpected.write_bytes(b"unpublished marker\n")
        with self.assertRaises(EvidenceAllocationError):
            measure_native_packet_allocation(packet, kind="udp-batch", manifest_sha256=digest)
        self.assertEqual(unexpected.read_bytes(), b"unpublished marker\n")

    def test_refuses_an_artifact_changed_after_its_bytes_and_blocks_were_observed(self):
        packet, report = _batch(self)
        artifact = packet / _CONSOLE
        observe = native_packet_allocation._observed_file
        original = artifact.read_bytes()
        before = artifact.stat()

        @contextmanager
        def observe_then_change_time(directory_fd, name, maximum, device, observed):
            with observe(directory_fd, name, maximum, device, observed) as stream:
                yield stream
            if name == artifact.name:
                os.utime(artifact, ns=(before.st_atime_ns, before.st_mtime_ns - 2_000_000_000))

        with (patch.object(native_packet_allocation, "_observed_file", side_effect=observe_then_change_time),
              self.assertRaisesRegex(EvidenceAllocationError, "changed")):
            measure_native_packet_allocation(packet, kind="udp-batch", manifest_sha256=report["manifest_sha256"])
        self.assertNotEqual(artifact.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(artifact.read_bytes(), original)
        self.assertEqual(verify_udp_probe_batch_packet(packet), report)


class NativePacketAllocationPlatformTests(unittest.TestCase):
    @unittest.skipIf(sys.platform == "linux", "Linux measures actual filesystem allocation")
    def test_cli_refuses_to_estimate_allocation_on_non_linux_hosts(self):
        packet, report = _batch(self)
        code, stdout, stderr = _measure_cli(packet, "udp-batch", report["manifest_sha256"])
        self.assertEqual((code, stdout), (1, ""))
        self.assertIs(json.loads(stderr)["ok"], False)
