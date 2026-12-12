# SPDX-License-Identifier: GPL-3.0-or-later
"""Check per-transfer drop attribution and lossless ruleset reconstruction."""

from hashlib import sha256
import json
import unittest

from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.link_control_evidence import MAX_LISTING_BYTES, bridge_frame_policy, link_controls
from chameleon.link_drop_evidence import record_drop_sample, require_initial_listing, verify_drop_sample
from test_link_drop_counters import counted_listing


_POLICY = bridge_frame_policy(2)
_INITIAL = counted_listing(_POLICY)
_FIRST = counted_listing(_POLICY, analysis=(1, 55))
_DENIED = link_controls("analysis")[2]
_ALLOWED = link_controls("analysis")[0]


class LinkDropEvidenceTests(unittest.TestCase):
    def test_exact_readback_with_nondefault_key_order_and_whitespace(self):
        def listing(**values):
            return json.dumps(json.loads(counted_listing(_POLICY, **values)), sort_keys=True).encode() + b"\n"

        previous = listing()
        facts = require_initial_listing(_POLICY, previous)
        self.assertEqual(facts.ruleset_sha256, sha256(previous).hexdigest())
        counts = {}
        for role in ("analysis", "simulator"):
            for control in link_controls(role):
                if not control.allowed:
                    packets, size = counts.get(role, (0, 0))
                    counts[role] = (packets + 1, size + (46 if control.name == "ipv6" else 55))
                current = listing(**counts)
                sample = record_drop_sample(_POLICY, previous, current, 32, role, control)
                recovered, row = verify_drop_sample(_POLICY, previous, sample, 32, role, control)
                self.assertEqual(recovered, current)
                self.assertEqual(row["ruleset_sha256"], sha256(current).hexdigest())
                self.assertEqual(row["generation"], 32)
                for side, handle in (("analysis", 101), ("simulator", 102)):
                    packets, size = counts.get(side, (0, 0))
                    self.assertEqual(row[side], {"handle": handle, "packets": packets, "bytes": size})
                previous = current
        self.assertEqual(counts, {"analysis": (6, 321), "simulator": (6, 321)})

    def test_initial_checks_reject_used_counters_ambiguous_literals_and_oversize(self):
        for listing in (
            _FIRST, counted_listing(_POLICY, simulator=(0, 1)), counted_listing(_POLICY, analysis=(1, 0)),
            _INITIAL.replace(b'"bytes": 0', b'"bytes": -0', 1), _INITIAL.ljust(MAX_LISTING_BYTES + 1), b"",
        ):
            with self.subTest(length=len(listing)), self.assertRaises(ConfigurationError):
                require_initial_listing(_POLICY, listing)

    def test_refuses_wrong_sender_counts_or_change_to_any_other_bytes(self):
        for label, current in {
            "missing": _INITIAL,
            "wrong role": counted_listing(_POLICY, simulator=(1, 55)),
            "both roles": counted_listing(_POLICY, analysis=(1, 55), simulator=(1, 55)),
            "too many": counted_listing(_POLICY, analysis=(2, 110)),
            "full ethernet frame": counted_listing(_POLICY, analysis=(1, 69)),
            "wrong size": counted_listing(_POLICY, analysis=(1, 54)),
            "handle": _FIRST.replace(b'"handle": 101', b'"handle": 201'),
            "other handle": _FIRST.replace(b'"handle": 10}', b'"handle": 90}', 1),
            "release": _FIRST.replace(b"test fixture", b"changed"),
            "whitespace": _FIRST + b" ",
            "verdict": _FIRST.replace(b'"drop": null', b'"accept": null', 1),
        }.items():
            with self.subTest(case=label):
                self.assertNotEqual(current, _FIRST)
                with self.assertRaises(ConfigurationError):
                    record_drop_sample(_POLICY, _INITIAL, current, 1, "analysis", _DENIED)

    def test_refuses_positive_drops_reset_wrap_and_unknown_transfers(self):
        maximum = 2**64 - 1
        for previous, current, direction, control in (
            (_INITIAL, _FIRST, "analysis", _ALLOWED),
            (_FIRST, _INITIAL, "analysis", _DENIED),
            (counted_listing(_POLICY, analysis=(maximum, maximum)), counted_listing(_POLICY, analysis=(0, 54)),
             "analysis", _DENIED),
            (_INITIAL, _FIRST, "unassigned", _DENIED),
            (_INITIAL, _FIRST, "analysis", link_controls("simulator")[2]),
        ):
            with self.subTest(direction=direction, control=control.name), self.assertRaises(ConfigurationError):
                record_drop_sample(_POLICY, previous, current, 1, direction, control)
        for generation in (0, False, True, 1.0, -1, 2**32):
            with self.subTest(generation=generation), self.assertRaises(ConfigurationError):
                record_drop_sample(_POLICY, _INITIAL, _FIRST, generation, "analysis", _DENIED)

    def test_rejects_forged_summaries_and_malformed_or_stale_samples(self):
        raw = record_drop_sample(_POLICY, _INITIAL, _FIRST, 7, "analysis", _DENIED)
        row = json.loads(raw)
        changes = [
            {"direction": "simulator"}, {"control": "bridge-destination"}, {"generation": 8},
            {"ruleset_sha256": sha256(_INITIAL).hexdigest()}, {"extra": True},
            {"analysis": row["analysis"] | {"packets": True}}, {"simulator": row["analysis"]},
        ]
        for values in (None, {}, "0000", [], [1, 55, 0], [True, 55, 0, 0], [1, 55.0, 0, 0],
                       [1, 55, 0, 2**64], [1, 55, 0, -1], [0, 0, 1, 55], [0] * 4):
            changes.append({"counter_values": values})
        for sample in (
            *(canonical_json(row | change) for change in changes), raw + b" ", b"[]", b"x" * 1025,
            b'{"generation":7,' + raw[1:], b"\xff",
        ):
            with self.subTest(sample=sample[:84]), self.assertRaises(ConfigurationError):
                verify_drop_sample(_POLICY, _INITIAL, sample, 7, "analysis", _DENIED)
        for previous in (_FIRST, _INITIAL + b" ", _INITIAL.ljust(MAX_LISTING_BYTES + 1), b""):
            with self.subTest(length=len(previous)), self.assertRaises(ConfigurationError):
                verify_drop_sample(_POLICY, previous, raw, 7, "analysis", _DENIED)
