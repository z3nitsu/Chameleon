# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify counted bridge frames against separately generated native listings."""

from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.link_control_evidence import MAX_LISTING_BYTES, bridge_frame_policy
from chameleon.link_drop_counters import render_counted_firewall
from chameleon.link_qualification_console import verify_link_qualification_console
import test_bridge_frame_listing as legacy
import test_link_control_evidence as frames
from test_link_drop_counters import counted_listing


_PREFIX = b"CHAMELEON_LINK_QUALIFICATION_V4 "
_POLICY = bridge_frame_policy(2)
_RENDERED = sha256(render_counted_firewall(_POLICY)).hexdigest()


def _fixture(pad=0):
    counts = {"analysis": (0, 0), "simulator": (0, 0)}
    listings = [counted_listing(_POLICY) + b" " * pad]
    raw = legacy._console(listings[0]).replace(legacy._PREFIX, _PREFIX)
    raw = raw.replace(_PREFIX + b"HOOKS_READY", _PREFIX + b"GENERATION 27\n" + _PREFIX + b"HOOKS_READY")
    raw = raw.replace(_PREFIX + b"PASS\n", _PREFIX + b"GENERATION_MATCHED 27\n" + _PREFIX + b"PASS\n")
    samples = []
    for row in frames._observations():
        role = row["direction"]
        if row["received"] is None:
            packets, size = counts[role]
            counts[role] = (packets + 1, size + (46 if row["control"] == "ipv6" else 55))
        listing = counted_listing(_POLICY, **counts) + b" " * pad
        listings.append(listing)
        sample = {
            "generation": 27, "direction": role, "control": row["control"],
            "ruleset_sha256": sha256(listing).hexdigest(), "counter_values": [*counts["analysis"], *counts["simulator"]],
        }
        for handle, side in enumerate(("analysis", "simulator"), 101):
            sample[side] = {"handle": handle, "packets": counts[side][0], "bytes": counts[side][1]}
        samples.append(_PREFIX + b"DROPS " + canonical_json(sample) + b"\r\n")
        frame = _PREFIX + b"FRAME " + canonical_json(row) + b"\r\n"
        raw = raw.replace(frame, frame + samples[-1])
    return raw, listings, samples


class BridgeDropConsoleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw, cls.listings, cls.samples = _fixture()

    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "bridge.raw"

    def verify(self, raw, **pins):
        self.path.write_bytes(raw)
        return verify_link_qualification_console(self.path, sha256=sha256(raw).hexdigest(), **pins)

    def refuse(self, raw):
        self.assertNotEqual(raw, self.raw)
        with self.assertRaises(ConfigurationError):
            self.verify(raw, rendered_sha256=_RENDERED)

    def test_cli_indexes_all_eighteen_drop_readings_and_checks_each_listing(self):
        self.path.write_bytes(self.raw)
        output = StringIO()
        with redirect_stdout(output):
            code = main([
                "evidence", "verify-link-qualification", str(self.path), "--sha256", sha256(self.raw).hexdigest(),
                "--rendered-sha256", _RENDERED,
            ])
        self.assertEqual(code, 0)
        report = json.loads(output.getvalue())
        self.assertIs(report["ok"], True)
        self.assertIs(report["live_containment_verified"], False)
        self.assertEqual((report["schema_version"], report["ruleset_generation"]), (4, 27))
        self.assertEqual(report["ruleset_sha256"], sha256(self.listings[0]).hexdigest())
        self.assertEqual(report["final_ruleset_sha256"], sha256(self.listings[-1]).hexdigest())
        self.assertEqual(report["rendered_sha256"], _RENDERED)
        for name in ("GENERATION", "GENERATION_MATCHED"):
            span = report["records"][name]
            record = self.raw[span["offset"]:span["offset"] + span["length"]]
            self.assertEqual(record, _PREFIX + name.encode("ascii") + b" 27\n")
        self.assertEqual(len(report["frames"]), 18)
        for frame, sample, raw in zip(report["frames"], self.samples, self.listings[1:], strict=True):
            row = frame["drop_observation"]
            self.assertEqual(self.raw[row["offset"]:row["offset"] + row["length"]], sample)
            self.assertEqual(row["ruleset_sha256"], sha256(raw).hexdigest())
            self.assertEqual(row["direction"], frame["direction"])
            self.assertEqual(row["control"], frame["control"])
        final = report["frames"][-1]["drop_observation"]
        for side in ("analysis", "simulator"):
            self.assertEqual((final[side]["packets"], final[side]["bytes"]), (6, 321))

    def test_bound_applies_to_every_reconstructed_listing(self):
        padding = MAX_LISTING_BYTES - len(self.listings[-1])
        raw, _, _ = _fixture(padding)
        self.assertLess(len(raw), 128 * 1024)
        self.assertEqual(self.verify(raw, rendered_sha256=_RENDERED)["schema_version"], 4)
        self.refuse(_fixture(padding + 1)[0])

    def test_legacy_and_counted_policy_pins_are_distinct(self):
        for pins in ({"rendered_sha256": legacy._RENDERED}, {"ruleset_sha256": sha256(self.listings[0]).hexdigest()}):
            with self.subTest(pins=pins), self.assertRaises(ConfigurationError):
                self.verify(self.raw, **pins)
        self.refuse(legacy._console(self.listings[0]))
        self.refuse(self.raw.replace(_PREFIX, legacy._PREFIX))
        self.refuse(self.raw.replace(_PREFIX + b"GENERATION 27\n", b""))
        self.refuse(self.raw.replace(_PREFIX + b"GENERATION_MATCHED 27\n", b""))

    def test_rechecks_generation_and_sample_order_even_with_fresh_pin(self):
        one, two, denied = self.samples[:3]
        for value in (b"0", b"027", b"+27", b"4294967296", b"9" * 80):
            with self.subTest(value=value):
                self.refuse(self.raw.replace(b"GENERATION 27", b"GENERATION " + value))
        self.refuse(self.raw.replace(b"GENERATION_MATCHED 27", b"GENERATION_MATCHED 28"))
        for replacement in (
            b"", denied + denied, self.samples[3], self.samples[11], denied.replace(b"V4", b"V3"),
            denied.replace(b'"generation":27', b'"generation":28'), denied.replace(b'"bytes":55', b'"bytes":54'),
            denied.replace(b'"handle":101', b'"handle":102'), denied.replace(b"DROPS ", b"DROPS  "),
        ):
            with self.subTest(replacement=replacement[:70]):
                self.refuse(self.raw.replace(denied, replacement))
        # Both positive observations have identical counters and ruleset digests.
        self.refuse(self.raw.replace(one, two))

    def test_total_interval_includes_gap_between_directions(self):
        raw = self.raw
        for row in frames._observations()[9:]:
            later = dict(row)
            for key in ("before_ns", "sent_ns", "after_ns"):
                later[key] += 3_600_000_000_000
            raw = raw.replace(canonical_json(row), canonical_json(later))
        self.refuse(raw)
