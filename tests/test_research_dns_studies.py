# SPDX-License-Identifier: GPL-3.0-or-later
"""Read complete DNS study packets through the research API without writes."""

from base64 import b64decode
from dataclasses import replace
from hashlib import sha256
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
import unittest

from chameleon.config import decode_json_object
from chameleon.console_capture import LogIdentity
from chameleon.dns_frontend_study_packet import _prepare_study, inspect_dns_frontend_study_artifact, verify_dns_frontend_study_packet
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.probe_profile import SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_batch_journal import BatchGeneration, BatchOwner
from chameleon.qemu_dns_frontend_study import (
    NativeDnsFrontendClient, NativeDnsFrontendEnvironment, NativeDnsFrontendObservation, NativeDnsFrontendStudyResult,
)
from chameleon.qemu_native_launcher import NativeQemuExit, NativeQemuGuest
from chameleon.qemu_stream_launch import NativeQemuBinding
from chameleon.qemu_udp_probe_consoles import NativeUdpProbeConsole
from chameleon.research_api import MAX_RUN_PAGE, ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.scoped_route_probe_receipt import ScopedDnsFrontendProbeReceipt
from test_boot_artifacts import policy as boot_policy
import test_dns_frontend_probe_evidence as dns_fixture


DNS_RUN = "5" * 32
DNS_INSTANCE = "study-1"
DNS_MACHINE = "a-client"
DNS_WINDOW_START = (1 << 62) + 91
_BOOT = "00000000-0000-0000-0000-000000000100"


def make_dns_study_packet(root, *, run_id=DNS_RUN):
    """Seal bounded synthetic observations of actual request and response bytes."""
    fixture = dns_fixture.DnsFrontendProbeEvidenceTests()
    fixture.setUp()
    clients = []
    exits = []
    for index, (port, probe) in enumerate(zip(fixture.ports, fixture.probes, strict=True), 1):
        directory = f"/private/dns-study/{index}"
        digest = f"{index:064x}"
        boot = boot_policy(directory)
        boot = replace(boot, initrd=replace(boot.initrd, sha256=digest))
        binding = NativeQemuBinding(f"00000000-0000-0000-0000-{index:012x}")
        guest = NativeQemuGuest(binding, port, boot, SCOPED_DNS_PROBE_KERNEL_COMMAND_LINE, 1, 512, 5)
        image = ScopedDnsFrontendProbeReceipt(
            guest.kernel_cmdline, port.attachment.machine_id, fixture.environment.plan.sha256, probe.routes_sha256,
            "4" * 64, "5" * 64, "6" * 64, digest, 8192 + index, probe.sha256,
        )
        console = NativeUdpProbeConsole(PurePosixPath(f"{directory}/serial"), LogIdentity(7, 100 + index), LogIdentity(7, 200 + index))
        client = NativeDnsFrontendClient(guest, image, console)
        clients.append(client)
        exits.append(NativeQemuExit(BatchOwner(run_id, _BOOT, client.member, f"{index:032x}"),
                                   BatchGeneration(3500 + index, 43 + index, f"{index:064x}")))
    group = NativeDnsFrontendEnvironment(fixture.environment, tuple(clients))
    offset = 1 << 62
    captures = tuple(replace(item, completed_ns=tuple(offset + stamp for stamp in item.completed_ns))
                     for item in fixture.capture.captures)
    capture = replace(fixture.capture, window_start_ns=DNS_WINDOW_START, window_end_ns=offset + 200, captures=captures)
    observed = NativeDnsFrontendObservation(tuple(fixture.consoles.items()), capture, fixture.verify(capture=capture))
    resumes = tuple((client.member, DNS_WINDOW_START + index) for index, client in enumerate(clients, 1))
    result = NativeDnsFrontendStudyResult(run_id, (observed,), tuple(exits), resumes)
    artifacts, manifest, report = _prepare_study(run_id, (group,), result)
    packet = root / run_id
    packet.mkdir()
    for name, raw in artifacts.items():
        (packet / name).write_bytes(raw)
    (packet / "complete.json").write_bytes(manifest)
    return packet, report


class ResearchDnsStudyTests(unittest.TestCase):
    def setUp(self):
        repository = Path(__file__).resolve().parents[1]
        self.parent = Path(self.enterContext(TemporaryDirectory(dir=repository, prefix=".research-dns-")))
        self.primary, self.studies = self.parent / "runs", self.parent / "studies"
        self.primary.mkdir()
        self.studies.mkdir()
        self.packet, self.offline = make_dns_study_packet(self.studies)
        self.api = ResearchAPI(self.primary, dns_study_root=self.studies)
        self.digest = self.offline["manifest_sha256"]

    def assert_problem(self, kind, operation, *args, **kwargs):
        with self.assertRaises(ResearchAPIError) as error:
            operation(*args, **kwargs)
        self.assertIs(error.exception.problem, kind)
        self.assertNotIn(str(self.parent), str(error.exception))

    def inspect_selected(self, kind, **changes):
        fields = dict(manifest_sha256=self.digest, instance_id=DNS_INSTANCE, machine_id=DNS_MACHINE) | changes
        return self.api.inspect_dns_frontend_study_artifact(DNS_RUN, kind, **fields)

    def test_discovery_is_bounded_and_separate_from_other_roots(self):
        other = ResearchAPI(self.primary, udp_packet_root=self.studies)
        self.assert_problem(ResearchProblem.INVALID_REQUEST, ResearchAPI, self.primary,
                            udp_packet_root=self.studies, dns_study_root=self.studies)
        self.assertEqual(other.list_dns_frontend_studies(), {"configured": False, "run_ids": [], "next_after_run_id": None})
        self.assert_problem(ResearchProblem.NOT_FOUND, other.dns_frontend_study, DNS_RUN)
        self.assertEqual(self.api.list_udp_probe_packets()["configured"], False)
        invalid = self.studies / ("1" * 32)
        invalid.mkdir()
        (invalid / "complete.json").write_bytes(b"not a verified packet")
        partial = self.studies / ("2" * 32)
        partial.mkdir()
        (partial / "complete.pending").write_bytes(b"not complete")
        (self.studies / ("A" * 32)).mkdir()
        self.assertEqual(self.api.list_dns_frontend_studies(limit=1), {
            "configured": True, "run_ids": [invalid.name], "next_after_run_id": invalid.name,
        })
        self.assertEqual(self.api.list_dns_frontend_studies(after_run_id=invalid.name, limit=1), {
            "configured": True, "run_ids": [DNS_RUN], "next_after_run_id": None,
        })
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.dns_frontend_study, invalid.name)
        self.assert_problem(ResearchProblem.NOT_FOUND, self.api.dns_frontend_study, "9" * 32)
        for cursor, limit in (("../" + DNS_RUN, 1), ("A" * 32, 1), (None, True), (None, MAX_RUN_PAGE + 1)):
            self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.list_dns_frontend_studies, after_run_id=cursor, limit=limit)

    def test_detail_preserves_exact_clock_precision_and_original_artifact_bytes(self):
        before = {path.name: path.read_bytes() for path in self.packet.iterdir()}
        self.assertEqual(verify_dns_frontend_study_packet(self.packet), self.offline)
        actual = self.api.dns_frontend_study(DNS_RUN)
        for name in ("window_start_ns", "window_end_ns"):
            self.assertEqual(actual[name], str(self.offline[name]))
        self.assertEqual(actual["window_start_ns"], str(DNS_WINDOW_START))
        self.assertEqual(actual["manifest_sha256"], self.digest)
        for exported, raw in zip(actual["resume_ack_ns"], self.offline["resume_ack_ns"], strict=True):
            self.assertEqual(exported, raw | {"monotonic_ns": str(raw["monotonic_ns"])})
        for exported, raw in zip(actual["environments"][0]["exchanges"], self.offline["environments"][0]["exchanges"], strict=True):
            self.assertEqual(exported, raw | {"completed_ns": str(raw["completed_ns"])})
        for kind in ("broker", "console"):
            with self.subTest(kind=kind):
                receipt = self.inspect_selected(kind)
                self.assertEqual(receipt, inspect_dns_frontend_study_artifact(
                    self.packet, instance_id=DNS_INSTANCE, machine_id=DNS_MACHINE, kind=kind, manifest_sha256=self.digest,
                ))
                offset, length = receipt["offset"], receipt["length"]
                self.assertEqual(b64decode(receipt["data"], validate=True), before[receipt["artifact"]][offset:offset + length])
        self.assertEqual({path.name: path.read_bytes() for path in self.packet.iterdir()}, before)

    def test_refuses_invalid_missing_stale_and_tampered_artifact_selections(self):
        for selector in (dict(instance_id="../study"), dict(machine_id="UPPER"), dict(manifest_sha256="F" * 64)):
            self.assert_problem(ResearchProblem.INVALID_REQUEST, self.inspect_selected, "console", **selector)
        self.assert_problem(ResearchProblem.INVALID_REQUEST, self.inspect_selected, "../console")
        self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.dns_frontend_study, "../" + DNS_RUN)
        self.assert_problem(ResearchProblem.NOT_FOUND, self.inspect_selected, "console", machine_id="other-client")

        marker = self.packet / "complete.json"
        other_console = self.packet / f"{DNS_INSTANCE}.b-client.console.raw"
        changed = other_console.read_bytes() + b"more kernel text\n"
        other_console.write_bytes(changed)
        metadata = decode_json_object(marker.read_bytes())
        metadata["artifacts"][other_console.name] = {"size_bytes": len(changed), "sha256": sha256(changed).hexdigest()}
        marker.write_bytes(canonical_json(metadata) + b"\n")
        updated = self.api.dns_frontend_study(DNS_RUN)["manifest_sha256"]
        self.assertNotEqual(updated, self.digest)
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.inspect_selected, "console")
        self.assertEqual(self.inspect_selected("console", manifest_sha256=updated)["manifest_sha256"], updated)

        other_console.write_bytes(b"changed outside the manifest")
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.dns_frontend_study, DNS_RUN)
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.inspect_selected, "broker", manifest_sha256=updated)

    def test_refuses_reversed_start_ticks_even_with_the_updated_manifest_pin(self):
        marker = self.packet / "complete.json"
        document = decode_json_object(marker.read_bytes())
        exits = document["recorded_clean_exits"]
        exits[-1]["generation"]["start_ticks"] = exits[0]["generation"]["start_ticks"] - 1
        raw = canonical_json(document) + b"\n"
        marker.write_bytes(raw)
        with self.assertRaisesRegex(EvidenceError, "start ticks"):
            verify_dns_frontend_study_packet(self.packet)
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.inspect_selected, "broker", manifest_sha256=sha256(raw).hexdigest())

    def test_refuses_repeated_argument_digest_even_with_the_updated_manifest_pin(self):
        marker = self.packet / "complete.json"
        document = decode_json_object(marker.read_bytes())
        exits = document["recorded_clean_exits"]
        exits[-1]["generation"]["argv_sha256"] = exits[0]["generation"]["argv_sha256"]
        raw = canonical_json(document) + b"\n"
        marker.write_bytes(raw)
        with self.assertRaisesRegex(EvidenceError, "argument digest"):
            verify_dns_frontend_study_packet(self.packet)
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.inspect_selected, "broker", manifest_sha256=sha256(raw).hexdigest())

    def test_replaced_study_root_is_not_used(self):
        self.studies.rename(self.parent / "original-studies")
        self.studies.mkdir()
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.list_dns_frontend_studies)
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.dns_frontend_study, DNS_RUN)


if __name__ == "__main__":
    unittest.main()
