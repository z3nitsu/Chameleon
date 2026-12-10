# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the read-only UDP research API with retained qualification packets."""

from hashlib import sha256
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.config import decode_json_object
from chameleon.research_api import MAX_RUN_PAGE, ResearchAPI, ResearchAPIError, ResearchProblem
from chameleon.udp_peer_probe_packet import verify_udp_probe_packet
import test_udp_peer_probe_packet as packets


_RUN = packets._RUN
_FIRST = "1" * 32
_LAST = "a" * 32
_MISSING = "9" * 32
_OUTCOME = "reply-denied"


class ResearchUdpProbeTests(unittest.TestCase):
    def setUp(self):
        self.parent = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.primary = self.parent / "runs"
        self.packet_root = self.parent / "packets"
        self.primary.mkdir()
        self.packet_root.mkdir()

        self.fixture = packets.UdpPeerProbePacketTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.fixture.root = self.packet_root
        self.packet_path, self.packet_report = self.fixture.make_packet()
        self.marker = self.packet_path / "complete.json"
        self.digest = sha256(self.marker.read_bytes()).hexdigest()
        self.api = ResearchAPI(self.primary, udp_packet_root=self.packet_root)

    def assert_problem(self, expected, operation, *args, **kwargs):
        with self.assertRaises(ResearchAPIError) as caught:
            operation(*args, **kwargs)
        self.assertIs(caught.exception.problem, expected)
        self.assertNotIn(str(self.parent), str(caught.exception))

    def discovery_marker(self, identifier):
        directory = self.packet_root / identifier
        directory.mkdir()
        (directory / "complete.json").write_bytes(b"Unverified discovery fixture")

    def test_unconfigured_source_has_empty_inventory_and_no_packet_fallback(self):
        copytree(self.packet_path, self.primary / _RUN)
        api = ResearchAPI(self.primary)
        self.assertEqual(api.list_udp_probe_packets(), {
            "configured": False, "run_ids": [], "next_after_run_id": None,
        })
        self.assert_problem(ResearchProblem.NOT_FOUND, api.udp_probe_packet, _RUN)
        self.assert_problem(
            ResearchProblem.NOT_FOUND, api.inspect_udp_probe_exchange, _RUN, _OUTCOME, manifest_sha256=self.digest,
        )

    def test_inventory_pages_canonical_directories_with_ordinary_markers_before_full_verification(self):
        self.discovery_marker(_LAST)
        self.discovery_marker(_FIRST)
        self.discovery_marker("B" * 32)
        (self.packet_root / ("3" * 32)).write_bytes(b"not a directory")
        missing_marker = self.packet_root / ("4" * 32)
        missing_marker.mkdir()
        (missing_marker / "complete.pending").write_bytes(b"interrupted")
        (self.packet_root / ("5" * 32) / "complete.json").mkdir(parents=True)
        self.assertEqual(self.api.list_udp_probe_packets(limit=2), {
            "configured": True, "run_ids": [_FIRST, _RUN], "next_after_run_id": _RUN,
        })
        self.assertEqual(self.api.list_udp_probe_packets(after_run_id=_RUN, limit=2), {
            "configured": True, "run_ids": [_LAST], "next_after_run_id": None,
        })
        self.assertEqual(self.api.list_udp_probe_packets(after_run_id=_LAST, limit=1), {
            "configured": True, "run_ids": [], "next_after_run_id": None,
        })
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.udp_probe_packet, _FIRST)
        self.assert_problem(ResearchProblem.NOT_FOUND, self.api.udp_probe_packet, _MISSING)
        with patch("chameleon.research_api.MAX_INVENTORY_ENTRIES", 2):
            self.assert_problem(ResearchProblem.LIMIT_EXCEEDED, self.api.list_udp_probe_packets, after_run_id=_LAST)

    def test_packet_reports_and_exchange_text_match_original_verified_bytes(self):
        before = {item.name: (item.stat().st_mtime_ns, item.read_bytes()) for item in self.packet_path.iterdir()}
        report = self.api.udp_probe_packet(_RUN)
        self.assertEqual(report, verify_udp_probe_packet(self.packet_path))
        self.assertEqual(report, self.packet_report)
        self.assertEqual(report["manifest_sha256"], self.digest)
        raw = before["broker.jsonl"][1]
        offset = 0
        exchanges = report["exchanges"]
        self.assertEqual(len(exchanges), 3)
        for receipt, line in zip(exchanges, raw.splitlines(keepends=True), strict=True):
            with self.subTest(outcome=receipt["outcome"]):
                self.assertEqual((receipt["offset"], receipt["length"]), (offset, len(line)))
                self.assertEqual(self.api.inspect_udp_probe_exchange(
                    _RUN, receipt["outcome"], manifest_sha256=self.digest,
                ), {
                    "run_id": _RUN, "manifest_sha256": self.digest, "outcome": receipt["outcome"],
                    "artifact": "broker.jsonl", "offset": offset, "length": len(line), "text": line.decode("ascii"),
                })
            offset += len(line)
        self.assertEqual(offset, len(raw))
        self.assertEqual({item.name: (item.stat().st_mtime_ns, item.read_bytes())
                          for item in self.packet_path.iterdir()}, before)

    def test_stale_pin_and_tampered_broker_bytes_never_return_exchange_text(self):
        name = "broker-observations.json"
        observations = decode_json_object((self.packet_path / name).read_bytes())
        observations["window_end_ns"] += 1
        self.fixture.rewrite_artifact_with_new_manifest(self.packet_path, name, observations)
        current = self.api.udp_probe_packet(_RUN)
        current_digest = current["manifest_sha256"]
        self.assertNotEqual(current_digest, self.digest)
        self.assert_problem(
            ResearchProblem.UNAVAILABLE, self.api.inspect_udp_probe_exchange, _RUN, _OUTCOME, manifest_sha256=self.digest,
        )
        self.assertEqual(
            self.api.inspect_udp_probe_exchange(_RUN, _OUTCOME, manifest_sha256=current_digest)["outcome"], _OUTCOME,
        )
        trace = self.packet_path / "broker.jsonl"
        original = trace.read_bytes()
        trace.write_bytes(b"!" + original[1:])
        self.assertEqual(self.api.list_udp_probe_packets()["run_ids"], [_RUN])
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.udp_probe_packet, _RUN)
        self.assert_problem(
            ResearchProblem.UNAVAILABLE, self.api.inspect_udp_probe_exchange, _RUN, _OUTCOME, manifest_sha256=current_digest,
        )

    def test_invalid_identifiers_cursors_page_sizes_and_selectors_are_refused(self):
        for invalid in ("../" + _RUN, str(self.packet_path), _RUN.upper() + "F", "A" * 32):
            with self.subTest(identifier=invalid):
                self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.udp_probe_packet, invalid)
                self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.list_udp_probe_packets, after_run_id=invalid)
                self.assert_problem(
                    ResearchProblem.INVALID_REQUEST, self.api.inspect_udp_probe_exchange,
                    invalid, _OUTCOME, manifest_sha256=self.digest,
                )
        for limit in (True, 0, MAX_RUN_PAGE + 1):
            with self.subTest(limit=limit):
                self.assert_problem(ResearchProblem.INVALID_REQUEST, self.api.list_udp_probe_packets, limit=limit)
        for outcome, digest in (("../broker.jsonl", self.digest), (_OUTCOME, "A" * 64), (_OUTCOME, "../manifest")):
            with self.subTest(outcome=outcome, digest=digest):
                self.assert_problem(
                    ResearchProblem.INVALID_REQUEST, self.api.inspect_udp_probe_exchange, _RUN, outcome,
                    manifest_sha256=digest,
                )

    def test_linked_roots_directories_and_markers_are_never_followed(self):
        root_link = self.parent / "linked-packets"
        run_link = self.packet_root / _FIRST
        marker_only = self.packet_root / _LAST
        marker_only.mkdir()
        try:
            root_link.symlink_to(self.packet_root, target_is_directory=True)
            run_link.symlink_to(self.packet_path, target_is_directory=True)
            (marker_only / "complete.json").symlink_to(self.marker)
        except (NotImplementedError, OSError) as exc:
            self.skipTest(f"Native symlinks are unavailable ({type(exc).__name__}).")
        self.assert_problem(ResearchProblem.UNAVAILABLE, ResearchAPI, self.primary, udp_packet_root=root_link)
        self.assertEqual(self.api.list_udp_probe_packets()["run_ids"], [_RUN])
        for linked in (_FIRST, _LAST):
            with self.subTest(linked=linked):
                self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.udp_probe_packet, linked)
                self.assert_problem(
                    ResearchProblem.UNAVAILABLE, self.api.inspect_udp_probe_exchange, linked, _OUTCOME,
                    manifest_sha256=self.digest,
                )

    def test_replaced_packet_root_is_unavailable(self):
        moved = self.parent / "original-packets"
        self.packet_root.rename(moved)
        self.packet_root.mkdir()
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.list_udp_probe_packets)
        self.assert_problem(ResearchProblem.UNAVAILABLE, self.api.udp_probe_packet, _RUN)
        marker = (moved / _RUN / "complete.json").read_bytes()
        self.assertEqual(sha256(marker).hexdigest(), self.digest)
