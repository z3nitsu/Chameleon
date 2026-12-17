# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the retained six-guest isolation packet and its exact evidence locators."""

import base64
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
import errno
import io
import json
import os
from pathlib import Path, PurePosixPath
from shutil import copytree
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import patch

from chameleon import isolation_study_packet as packet, udp_peer_probe_packet
from chameleon.__main__ import main
from chameleon.broker_isolation_fixture import isolation_fixture
from chameleon.cgroup_workload_evidence import (
    CGROUP_WORKLOAD_ARTIFACT, ISOLATION_CGROUP_WORKLOAD_SCOPE, NativeCgroupWorkload, encode_cgroup_workload,
)
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget
from chameleon.evidence_manifest import EvidenceError
from chameleon.isolation_probe import encode_isolation_probe_record
from chameleon.isolation_probe_enrollment import compile_isolation_probe
from chameleon.probe_profile import ISOLATION_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_batch_journal import BatchGeneration, BatchOwner
from chameleon.qemu_isolation_study import (
    NativeIsolationEnvironment, NativeIsolationGuest, NativeIsolationListenerStartup, NativeIsolationStudyResult,
)
from chameleon.qemu_native_launcher import NativeQemuExit, NativeQemuGuest
from chameleon.qemu_stream_launch import NativeQemuBinding
from chameleon.qemu_udp_probe_consoles import NativeUdpProbeConsole
from chameleon.scoped_route_probe_console import expected_scoped_route_readiness
from chameleon.scoped_route_probe_receipt import ScopedIsolationProbeReceipt
from test_boot_artifacts import policy as boot_policy
from test_broker_isolation_capture import _capture
from test_cgroup_workload_evidence import snapshot
from test_qemu_batch_journal import BOOT, RUN


def original_observations():
    fixtures = isolation_fixture()
    groups = []
    exits = []
    consoles = []
    for fixture in fixtures:
        guests = []
        roles = sorted(port.attachment.machine_id for port in fixture.ports)
        ticks = {role: tick for tick, role in enumerate(roles, 50 + len(exits))}
        for port in fixture.ports:
            ordinal = len(exits) + 1
            domain = f"b13f0a5e-7e21-4a3e-9655-{ordinal:012x}"
            digest = f"{ordinal:064x}"
            boot = boot_policy(f"/private/isolation-test/{ordinal}")
            boot = replace(boot, initrd=replace(boot.initrd, sha256=digest))
            guest = NativeQemuGuest(NativeQemuBinding(domain), port, boot, ISOLATION_PROBE_KERNEL_COMMAND_LINE, 1, 256, 5)
            role = port.attachment.machine_id
            routes, probe = compile_isolation_probe(
                port.instance_id, role, environment_sha256=fixture.binding.plan.sha256,
                guest_mac=port.guest_mac.hex(":"), frontend_mac=port.frontend_mac.hex(":"),
            )
            image = ScopedIsolationProbeReceipt(guest.kernel_cmdline, role, routes.environment_sha256, routes.sha256,
                                                  "4" * 64, "5" * 64, "6" * 64, digest, 8192 + ordinal, probe.sha256)
            sink = NativeUdpProbeConsole(PurePosixPath(f"/private/isolation-test/{ordinal}/console"),
                                         LogIdentity(1, ordinal + 50), LogIdentity(1, ordinal + 90))
            member = NativeIsolationGuest(guest, image, sink)
            guests.append(member)
            exits.append(NativeQemuExit(BatchOwner(RUN, BOOT, member.member, f"{ordinal:032x}"),
                                       BatchGeneration(1000 + ordinal, ticks[role], digest)))
            consoles.append((port, expected_scoped_route_readiness(routes)
                             + encode_isolation_probe_record(probe, phase="started")
                             + encode_isolation_probe_record(probe, phase="success")))
        groups.append(NativeIsolationEnvironment(fixture.binding, tuple(guests)))
    members = tuple(entry.owner.member for entry in exits)
    resume = (*[member for member in members if member.machine_id != "sender"],
              *[member for member in members if member.machine_id == "sender"])
    result = NativeIsolationStudyResult(RUN, tuple(exits), tuple((member, 11 + index) for index, member in enumerate(resume)),
                                        14, tuple(_capture(fixture) for fixture in fixtures), tuple(consoles))
    return tuple(groups), result


def measured_observations():
    groups, result = original_observations()
    controller_pid = 993
    guests = tuple(exit.generation for exit in result.exits)
    controller = frozenset({controller_pid})
    roster = controller.union(guest.pid for guest in guests)
    workload = NativeCgroupWorkload(
        run_id=RUN, boot_id=BOOT, controller_pid=controller_pid, guests=guests,
        before=snapshot(1, 9, 1, peak=18, usage=5, pids=controller),
        admitted=snapshot(10, 11, 7, peak=28, usage=7, pids=roster),
        retired=snapshot(100, 108, 1, peak=33, usage=14, pids=controller),
        scope=ISOLATION_CGROUP_WORKLOAD_SCOPE,
    )
    return groups, replace(result, workload=workload)


def listener_observations(*, measured=False):
    groups, result = measured_observations() if measured else original_observations()
    startup = []
    stopped = {(port.instance_id, port.attachment.machine_id): (port, raw) for port, raw in result.consoles}
    for (member, _), stamp in zip(result.resume_ack_ns[:4], (17, 14, 15, 18), strict=True):
        key = member.instance_id, member.machine_id
        port, raw = stopped[key]
        *ready, success = raw.splitlines(keepends=True)
        prefix = b"boot console output\r\n" + b"".join(line.removesuffix(b"\n") + b"\r\n" for line in ready)
        prefix += b"kernel console notice\r\n"
        startup.append(NativeIsolationListenerStartup(member, stamp, prefix))
        stopped[key] = port, prefix + success
    acknowledgments = tuple((member, stamp) for (member, _), stamp in zip(
        result.resume_ack_ns, (11, 12, 13, 14, 19, 20), strict=True,
    ))
    return groups, replace(result, resume_ack_ns=acknowledgments, listener_barrier_ns=18,
                           consoles=tuple(stopped.values()), listener_startup=tuple(startup))


class IsolationStudyPacketTests(unittest.TestCase):
    def setUp(self):
        self.groups, self.result = original_observations()
        self.payloads, self.marker = packet._prepare_packet(RUN, self.groups, self.result)
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.path = self.root / RUN
        self.path.mkdir()
        self.install_packet()

    def install_packet(self, *, payloads=None, marker=None):
        for name, raw in (self.payloads if payloads is None else payloads).items():
            (self.path / name).write_bytes(raw)
        (self.path / "complete.json").write_bytes(self.marker if marker is None else marker)

    def replace_artifact(self, name, raw):
        document = json.loads(self.marker)
        document["artifacts"][name] = {"sha256": packet.sha256(raw).hexdigest(), "size_bytes": len(raw)}
        self.install_packet(payloads={**self.payloads, name: raw}, marker=packet._json(document))

    def test_verifier_replays_original_rows_and_points_to_exact_raw_bytes(self):
        self.assertEqual(packet.sha256(self.marker).hexdigest(), "8c49f30bcbff8b9b52ea29b67e3aa85dac4375f843edd6b9cb0ba6c4e64090c0")
        self.assertNotIn(CGROUP_WORKLOAD_ARTIFACT, self.payloads)
        report = packet.verify_isolation_study_packet(self.path, expected_manifest_sha256=packet.sha256(self.marker).hexdigest())
        self.assertEqual(report["version"], 1)
        self.assertNotIn("workload_resources", report)
        self.assertNotIn("listener_startup", report)
        self.assertEqual((report["run_id"], report["boot_id"], report["listener_barrier_ns"]), (RUN, BOOT, 14))
        controls = report["controls"]
        self.assertEqual(len(controls), 14)
        self.assertEqual(sum(control["egress_machine"] is None for control in controls), 6)
        for control in controls:
            loc = control["broker"]
            row = json.loads(self.payloads[loc["artifact"]][loc["offset"]:loc["offset"] + loc["length"]])
            self.assertEqual(bool(row["egress_frame"]), control["egress_machine"] is not None)
            self.assertEqual(row["payload"]["environment_id"], control["instance_id"])
        self.assertEqual(len(report["consoles"]), 6)
        for console in report["consoles"]:
            raw = self.payloads[console["artifact"]]
            for phase in ("started", "success"):
                offset, length = (console[phase][key] for key in ("offset", "length"))
                self.assertIn(f'"phase":"{phase}"'.encode("ascii"), raw[offset:offset + length])
        with self.assertRaisesRegex(EvidenceError, "recorded manifest SHA-256"):
            packet.verify_isolation_study_packet(self.path, expected_manifest_sha256="f" * 64)

    def test_verifier_refuses_resealed_broker_changes_or_mismatched_console(self):
        broker = self.payloads["broker.jsonl"]
        lines = [json.loads(raw) for raw in broker.splitlines()]
        denial = next(item for item in lines if not item["egress_frame"])
        denial["egress_frame"] = denial["ingress_frame"]
        self.replace_artifact("broker.jsonl", b"".join(packet._json(row) for row in lines))
        with self.assertRaisesRegex(EvidenceError, "denied isolation control"):
            packet.verify_isolation_study_packet(self.path)
        self.replace_artifact("alpha.witness.console", self.payloads["beta.witness.console"])
        with self.assertRaises(EvidenceError):
            packet.verify_isolation_study_packet(self.path)

    def test_launch_ticks_follow_member_order_with_ties_allowed(self):
        document = json.loads(self.marker)
        # The receiver launches before the sender even though the sender's exit is recorded first.
        sender, receiver = document["recorded_clean_exits"][:2]
        receiver["generation"]["start_ticks"] = sender["generation"]["start_ticks"]
        marker = packet._json(document)
        self.install_packet(marker=marker)
        packet.verify_isolation_study_packet(self.path, expected_manifest_sha256=packet.sha256(marker).hexdigest())

        receiver["generation"]["start_ticks"] += 1
        marker = packet._json(document)
        self.install_packet(marker=marker)
        with self.assertRaisesRegex(EvidenceError, "start ticks"):
            packet.verify_isolation_study_packet(self.path, expected_manifest_sha256=packet.sha256(marker).hexdigest())

    def test_unmeasured_study_rejects_repeated_argument_digest_across_environments(self):
        document = json.loads(self.marker)
        exits = document["recorded_clean_exits"]
        exits[-1]["generation"]["argv_sha256"] = exits[0]["generation"]["argv_sha256"]
        marker = packet._json(document)
        self.install_packet(marker=marker)
        with self.assertRaisesRegex(EvidenceError, "argument digest"):
            packet.verify_isolation_study_packet(self.path, expected_manifest_sha256=packet.sha256(marker).hexdigest())

    def test_measured_packet_keeps_original_bytes_and_matches_the_retired_roster(self):
        groups, result = measured_observations()
        measured, marker = packet._prepare_packet(RUN, groups, result)
        raw = encode_cgroup_workload(result.workload)
        self.assertEqual(measured, {**self.payloads, CGROUP_WORKLOAD_ARTIFACT: raw})
        self.install_packet(payloads=measured, marker=marker)

        report = packet.verify_isolation_study_packet(self.path, expected_manifest_sha256=packet.sha256(marker).hexdigest())

        self.assertEqual(report["version"], 2)
        self.assertNotIn("listener_startup", report)
        self.assertEqual((report["window_start_ns"], report["window_end_ns"]), (10, 100))
        self.assertEqual(report["workload_resources"], {
            "scope": ISOLATION_CGROUP_WORKLOAD_SCOPE, "scope_sha256": "d" * 64,
            "membership_verification": "exact-pid-set", "window_start_ns": 1, "window_end_ns": 108, "guest_count": 6,
            "cpu_usage_delta_usec": 9, "memory_peak_before_bytes": 18, "lifetime_memory_peak_bytes": 33,
            "peak_increased_during_observation": True, "artifact": CGROUP_WORKLOAD_ARTIFACT,
            "artifact_sha256": packet.sha256(raw).hexdigest(),
        })
        self.assertEqual((self.path / CGROUP_WORKLOAD_ARTIFACT).read_bytes(), raw)
        (self.path / CGROUP_WORKLOAD_ARTIFACT).unlink()
        with self.assertRaisesRegex(EvidenceError, "incomplete"):
            packet.verify_isolation_study_packet(self.path)

    def test_v3_retains_each_original_listener_prefix_with_or_without_workload(self):
        for measured in (False, True):
            with self.subTest(measured=measured):
                groups, result = listener_observations(measured=measured)
                payloads, marker = packet._prepare_packet(RUN, groups, result)
                self.install_packet(payloads=payloads, marker=marker)
                digest = packet.sha256(marker).hexdigest()
                report = packet.verify_isolation_study_packet(self.path, expected_manifest_sha256=digest)
                self.assertEqual(report["version"], 3)
                self.assertEqual("workload_resources" in report, measured)
                self.assertEqual(CGROUP_WORKLOAD_ARTIFACT in payloads, measured)
                expected_rows = [
                    {**asdict(row.member), "monotonic_ns": row.monotonic_ns,
                     "length": len(row.prefix), "sha256": packet.sha256(row.prefix).hexdigest()}
                    for row in result.listener_startup
                ]
                self.assertEqual(report["listener_startup"], expected_rows)
                self.assertEqual(json.loads(marker)["listener_startup"], expected_rows)
                for sample, row in zip(result.listener_startup, expected_rows, strict=True):
                    instance, role = row["instance_id"], row["machine_id"]
                    artifact = f"{instance}.{role}.console"
                    raw = packet.inspect_isolation_study_artifact(
                        self.path, manifest_sha256=digest, kind="console", instance_id=instance, role=role,
                        phase="startup-prefix",
                    )
                    self.assertEqual((raw["artifact"], raw["offset"], raw["length"], raw["sha256"]),
                                     (artifact, 0, row["length"], row["sha256"]))
                    self.assertEqual(base64.b64decode(raw["data"], validate=True), sample.prefix)
                    self.assertEqual(payloads[artifact][:row["length"]], sample.prefix)
                    self.assertIn(b"kernel console notice\r\n", sample.prefix)
                with self.assertRaises(packet.IsolationStudyArtifactMissing):
                    packet.inspect_isolation_study_artifact(
                        self.path, manifest_sha256=digest, kind="console", instance_id="alpha", role="sender",
                        phase="startup-prefix",
                    )

    def test_legacy_packet_has_no_listener_prefix_to_inspect(self):
        with self.assertRaises(packet.IsolationStudyArtifactMissing):
            packet.inspect_isolation_study_artifact(
                self.path, manifest_sha256=packet.sha256(self.marker).hexdigest(), kind="console",
                instance_id="alpha", role="witness", phase="startup-prefix",
            )

    def test_v3_refuses_resealed_listener_missing_foreign_reordered_or_outside_barrier(self):
        groups, result = listener_observations()
        payloads, marker = packet._prepare_packet(RUN, groups, result)
        sender = result.resume_ack_ns[4][0]
        for case in ("missing field", "missing row", "sender", "foreign domain", "reordered", "early", "late"):
            document = json.loads(marker)
            rows = document["listener_startup"]
            if case == "missing field":
                del document["listener_startup"]
            elif case == "missing row":
                rows.pop()
            elif case == "sender":
                rows[0].update(asdict(sender))
            elif case == "foreign domain":
                rows[0]["domain_uuid"] = sender.domain_uuid
            elif case == "reordered":
                rows[0], rows[1] = rows[1], rows[0]
            elif case == "early":
                rows[0]["monotonic_ns"] = 13
            else:
                rows[-1]["monotonic_ns"] = 19
            modified = packet._json(document)
            self.install_packet(payloads=payloads, marker=modified)
            with self.subTest(case=case), self.assertRaises(EvidenceError):
                packet.verify_isolation_study_packet(self.path, expected_manifest_sha256=packet.sha256(modified).hexdigest())

    def test_v3_refuses_wrong_prefix_digest_extent_and_rehashed_later_console(self):
        groups, result = listener_observations()
        payloads, marker = packet._prepare_packet(RUN, groups, result)
        member = result.listener_startup[0].member
        artifact = f"{member.instance_id}.{member.machine_id}.console"
        stopped = payloads[artifact]
        for case, change in (
            ("mismatched digest", {"sha256": "0" * 64}),
            ("out-of-bounds extent", {"length": len(stopped) + 1}),
            ("missing readiness", {"length": len(b"boot console output\r\n"),
                                   "sha256": packet.sha256(b"boot console output\r\n").hexdigest()}),
            ("late success", {"length": len(stopped), "sha256": packet.sha256(stopped).hexdigest()}),
        ):
            document = json.loads(marker)
            document["listener_startup"][0].update(change)
            modified = packet._json(document)
            self.install_packet(payloads=payloads, marker=modified)
            with self.subTest(case=case), self.assertRaises(EvidenceError):
                packet.verify_isolation_study_packet(self.path, expected_manifest_sha256=packet.sha256(modified).hexdigest())

        self.payloads, self.marker = payloads, marker
        self.replace_artifact(artifact, stopped.replace(b"boot console output", b"test console output", 1))
        revised_pin = packet.sha256((self.path / "complete.json").read_bytes()).hexdigest()
        with self.assertRaises(EvidenceError):
            packet.verify_isolation_study_packet(self.path, expected_manifest_sha256=revised_pin)

    def test_cli_inspects_selected_original_bytes_against_the_manifest_pin(self):
        groups, result = measured_observations()
        payloads, marker = packet._prepare_packet(RUN, groups, result)
        self.install_packet(payloads=payloads, marker=marker)
        verified = packet.verify_isolation_study_packet(self.path)
        digest = verified["manifest_sha256"]
        control = next(item for item in verified["controls"] if item["instance_id"] == "beta")
        console = next(item for item in verified["consoles"] if item["instance_id"] == "alpha" and item["role"] == "witness")
        command = ["network", "inspect-isolation-study", str(self.path), "--manifest-sha256"]
        for args, locator in (
            (["--kind", "broker", "--instance", "beta", "--case", control["case"]], control["broker"]),
            (["--kind", "console", "--instance", "alpha", "--role", "witness", "--phase", "routes"],
             {"artifact": console["artifact"], **console["routes"]}),
            (["--kind", "workload"],
             {"artifact": CGROUP_WORKLOAD_ARTIFACT, "offset": 0, "length": len(payloads[CGROUP_WORKLOAD_ARTIFACT])}),
        ):
            with self.subTest(args=args):
                output = io.StringIO()
                with redirect_stdout(output):
                    self.assertEqual(main([*command, digest, *args]), 0)
                receipt = json.loads(output.getvalue())
                start, length = locator["offset"], locator["length"]
                raw = payloads[locator["artifact"]][start:start + length]
                self.assertEqual({key: receipt[key] for key in (
                    "ok", "run_id", "manifest_sha256", "kind", "artifact", "offset", "length", "encoding", "data", "sha256",
                )}, {
                    "ok": True, "run_id": RUN, "manifest_sha256": digest, "kind": args[1], **locator,
                    "encoding": "base64", "data": base64.b64encode(raw).decode("ascii"),
                    "sha256": packet.sha256(raw).hexdigest(),
                })
        output, error = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            self.assertNotEqual(main([*command, "f" * 64, "--kind", "workload"]), 0)
        self.assertEqual(output.getvalue(), "")
        self.assertIn("manifest SHA-256", error.getvalue())

    def test_measured_packet_refuses_rehashed_foreign_membership_scope_or_timing(self):
        groups, result = measured_observations()
        self.payloads, self.marker = packet._prepare_packet(RUN, groups, result)
        original = self.payloads[CGROUP_WORKLOAD_ARTIFACT]
        for reason, change in (
            ("expected phase roster", lambda doc: doc["admitted"]["membership"].update(
                after=doc["admitted"]["membership"]["after"].replace("1001\n", "2001\n"),
            )),
            ("run, boot or scope", lambda doc: doc.update(scope="native-udp-batch-cgroup-v2")),
            ("bracket native broker", lambda doc: doc["admitted"].update(window_end_ns=12)),
        ):
            document = json.loads(original)
            change(document)
            self.replace_artifact(CGROUP_WORKLOAD_ARTIFACT, packet._json(document))
            with self.subTest(reason=reason), self.assertRaisesRegex(EvidenceError, reason):
                packet.verify_isolation_study_packet(self.path)
        downgraded = json.loads(self.marker)
        downgraded["version"] = 1
        self.install_packet(payloads=self.payloads, marker=packet._json(downgraded))
        with self.assertRaisesRegex(EvidenceError, "artifact inventory"):
            packet.verify_isolation_study_packet(self.path)

    def test_verifier_checks_original_resume_order_and_closure(self):
        document = json.loads(self.marker)
        document["listener_barrier_ns"] = 16
        self.install_packet(marker=packet._json(document))
        with self.assertRaisesRegex(EvidenceError, "listener-first barrier"):
            packet.verify_isolation_study_packet(self.path)
        enrollment = json.loads(self.payloads["enrollment.json"])
        enrollment["ports"][0]["eof"] = False
        self.replace_artifact("enrollment.json", packet._json(enrollment))
        with self.assertRaisesRegex(EvidenceError, "stream closure"):
            packet.verify_isolation_study_packet(self.path)

    @unittest.skipUnless(sys.platform == "linux", "Native publication requires Linux")
    def test_publication_on_owned_storage_has_the_same_verified_report(self):
        for version, observations in ((1, original_observations), (2, measured_observations), (3, listener_observations)):
            with self.subTest(version=version):
                groups, result = observations()
                output = self.root / f"output-{version}"
                output.mkdir(mode=0o700)
                with packet.open_isolation_study_output(output, owner_uid=os.geteuid(), run_id=RUN) as handle:
                    report = packet.publish_isolation_study_packet(handle, groups, result)
                self.assertEqual(report["version"], version)
                self.assertEqual(packet.verify_isolation_study_packet(output / RUN), report)

    def test_binds_the_exact_verified_manifest_before_writing_any_artifacts(self):
        output = udp_peer_probe_packet._UdpProbePacketOutput([], 1, RUN, (0, 0))
        with (
            patch.object(output, "_recheck"),
            patch.object(output, "_publication_identity", return_value=(7, 13)),
            patch.object(output, "_publish_prepared") as write,
        ):
            def bind(digest, device, inode):
                self.assertEqual((digest, device, inode), (packet.sha256(self.marker).hexdigest(), 7, 13))
                write.assert_not_called()
                raise EvidenceError("scripted binding refusal")

            with self.assertRaisesRegex(EvidenceError, "scripted binding refusal"):
                packet.publish_isolation_study_packet(output, self.groups, self.result, bind_publication=bind)
        write.assert_not_called()

    def test_v3_refuses_substituted_live_prefix_before_publication_binding(self):
        groups, result = listener_observations()
        sample, *remaining = result.listener_startup
        changed = replace(sample, prefix=sample.prefix.replace(b"boot console output", b"test console output", 1))
        result = replace(result, listener_startup=(changed, *remaining))
        output = udp_peer_probe_packet._UdpProbePacketOutput([], 1, RUN, (0, 0))
        with (
            patch.object(output, "_recheck"),
            patch.object(output, "_publication_identity", return_value=(7, 13)),
            patch.object(output, "_publish_prepared") as write,
            self.assertRaises(EvidenceError),
        ):
            def bind(*_):
                self.fail("Mismatched live prefix reached the publication binding")

            packet.publish_isolation_study_packet(output, groups, result, bind_publication=bind)
        write.assert_not_called()

    def _stage_publication(self, root, observations):
        groups, result = observations()
        root.mkdir(mode=0o700)
        directory = root / RUN
        pin = []

        def bind(digest, device, inode):
            self.assertEqual(tuple(directory.iterdir()), ())
            info = directory.stat()
            self.assertEqual((device, inode), (info.st_dev, info.st_ino))
            pin.append((digest, device, inode))

        with packet.open_isolation_study_output(root, owner_uid=os.geteuid(), run_id=RUN) as output, patch.object(
            udp_peer_probe_packet, "_install_completion_marker", side_effect=OSError(errno.EIO, "scripted rename failure"),
        ) as install:
            with self.assertRaisesRegex(OSError, "scripted rename failure"):
                packet.publish_isolation_study_packet(
                    output, groups, result, bind_publication=bind, budget=Budget(RUN, monotonic() + 5),
                )
            install.assert_called_once()
        self.assertEqual(len(pin), 1)
        digest, device, inode = pin[0]
        self.assertEqual(digest, packet.sha256((directory / "complete.pending").read_bytes()).hexdigest())
        self.assertFalse((directory / "complete.json").exists())
        return {"manifest_sha256": digest, "directory_device": device, "directory_inode": inode}

    def _resume_publication(self, root, pin):
        return packet.resume_isolation_study_packet(
            root, owner_uid=os.geteuid(), run_id=RUN, budget=Budget(RUN, monotonic() + 5), **pin,
        )

    @unittest.skipUnless(sys.platform == "linux", "Native publication requires Linux")
    def test_resumes_exact_staged_measured_and_unmeasured_packets_idempotently(self):
        def measured_listener_observations():
            return listener_observations(measured=True)

        for version, observations in ((1, original_observations), (2, measured_observations), (3, measured_listener_observations)):
            with self.subTest(version=version):
                root = self.root / f"recover-{version}"
                pin = self._stage_publication(root, observations)
                directory = root / RUN
                with self.assertRaises(EvidenceError):
                    packet.verify_isolation_study_packet(directory)
                staged = {path.name: path.read_bytes() for path in directory.iterdir()}
                marker = (directory / "complete.pending").stat()
                first = self._resume_publication(root, pin)
                self.assertEqual(first["version"], version)
                self.assertEqual(first, packet.verify_isolation_study_packet(directory))
                staged["complete.json"] = staged.pop("complete.pending")
                self.assertEqual({path.name: path.read_bytes() for path in directory.iterdir()}, staged)
                complete = directory / "complete.json"
                self.assertEqual(complete.stat().st_ino, marker.st_ino)
                before_retry = complete.stat()
                self.assertEqual(self._resume_publication(root, pin), first)
                self.assertEqual((complete.stat().st_ino, complete.stat().st_mtime_ns),
                                 (before_retry.st_ino, before_retry.st_mtime_ns))

    @unittest.skipUnless(sys.platform == "linux", "Native publication requires Linux")
    def test_resume_refuses_replacement_directory_partial_artifact_and_resealed_manifest(self):
        root = self.root / "original-publication"
        pin = self._stage_publication(root, measured_observations)
        directory = root / RUN
        pending = directory / "complete.pending"
        original_manifest = pending.read_bytes()
        foreign = self.root / "foreign-publication"
        foreign.mkdir(mode=0o700)
        copytree(directory, foreign / RUN)
        with self.assertRaisesRegex(EvidenceError, "original private publication directory"):
            self._resume_publication(foreign, pin)
        self.assertEqual((foreign / RUN / pending.name).read_bytes(), original_manifest)

        artifact = directory / "alpha.sender.console"
        original = artifact.read_bytes()
        artifact.write_bytes(original[:-1])
        with self.assertRaisesRegex(EvidenceError, "artifact failed integrity verification"):
            self._resume_publication(root, pin)
        self.assertEqual(artifact.read_bytes(), original[:-1])
        self.assertEqual(pending.read_bytes(), original_manifest)

        changed = original + b"\na different console line\n"
        artifact.write_bytes(changed)
        revised = json.loads(original_manifest)
        revised["artifacts"][artifact.name] = {"sha256": packet.sha256(changed).hexdigest(), "size_bytes": len(changed)}
        changed_manifest = packet._json(revised)
        pending.write_bytes(changed_manifest)
        with self.assertRaisesRegex(EvidenceError, "journal's pinned SHA-256"):
            self._resume_publication(root, pin)
        self.assertEqual(artifact.read_bytes(), changed)
        self.assertEqual(pending.read_bytes(), changed_manifest)
        self.assertFalse((directory / "complete.json").exists())


if __name__ == "__main__":
    unittest.main()
