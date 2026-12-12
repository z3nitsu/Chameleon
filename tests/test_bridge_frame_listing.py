# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the saved firewall listing and frame evidence from a single bridge console."""

from base64 import b64decode, b64encode
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.link_control_evidence import bridge_frame_policy
from chameleon.link_firewall import render_link_firewall
from chameleon.link_qualification_console import verify_link_qualification_console
import test_link_control_evidence as frames
import test_link_firewall as firewall


_PREFIX = b"CHAMELEON_LINK_QUALIFICATION_V3 "
_POLICY = bridge_frame_policy(2)
_RENDERED = sha256(render_link_firewall(_POLICY)).hexdigest()
_CHUNK = 1920
_LIMIT = 48 * 1024


def _chunk(offset, part):
    return _PREFIX + b"RULESET_BYTES %d " % offset + b64encode(part) + b"\r\n"


def _console(listing):
    raw = frames._console(frames._observations()).replace(frames._PREFIX, _PREFIX)
    size = _PREFIX + b"RULESET_SIZE %d\n" % len(listing)
    chunks = b"".join(_chunk(i, listing[i:i + _CHUNK]) for i in range(0, len(listing), _CHUNK))
    matched = _PREFIX + b"RULESET_MATCHED " + sha256(listing).hexdigest().encode("ascii")
    return raw.replace(_PREFIX + frames._STATUSES[1], size + chunks + matched)


class BridgeFrameListingTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "bridge.raw"
        self.entries = firewall._saved_fixture(_POLICY)
        self.listing = firewall._encode(self.entries)
        self.raw = _console(self.listing)

    def verify(self, raw, **pins):
        self.path.write_bytes(raw)
        return verify_link_qualification_console(self.path, sha256=sha256(raw).hexdigest(), **pins)

    def refuse(self, raw):
        self.assertNotEqual(raw, self.raw)
        with self.assertRaises(ConfigurationError):
            self.verify(raw, rendered_sha256=_RENDERED)

    def test_cli_reconstructs_original_listing_from_console_ranges(self):
        first = _chunk(0, self.listing[:_CHUNK])
        raw = self.raw.replace(first, first + b"kernel message\n")
        self.path.write_bytes(raw)
        output = StringIO()
        with redirect_stdout(output):
            status = main([
                "evidence", "verify-link-qualification", str(self.path), "--sha256", sha256(raw).hexdigest(),
                "--rendered-sha256", _RENDERED,
            ])
        self.assertEqual(status, 0)
        report = json.loads(output.getvalue())
        self.assertIs(report["ok"], True)
        self.assertIs(report["live_containment_verified"], False)
        self.assertEqual((report["schema_version"], len(report["frames"])), (3, 18))
        self.assertEqual(report["rendered_sha256"], _RENDERED)
        self.assertEqual(report["ruleset_sha256"], sha256(self.listing).hexdigest())
        self.assertEqual(report["nftables_version"], "1.1.6")
        size = report["records"]["RULESET_SIZE"]
        self.assertEqual(
            raw[size["offset"]:size["offset"] + size["length"]], _PREFIX + b"RULESET_SIZE %d\n" % len(self.listing),
        )
        observed = bytearray()
        for span in report["ruleset_chunks"]:
            line = raw[span["offset"]:span["offset"] + span["length"]]
            start = len(observed)
            part = self.listing[start:start + _CHUNK]
            self.assertEqual(line, _chunk(start, part))
            self.assertEqual((span["ruleset_offset"], span["decoded_bytes"]), (start, len(part)))
            observed.extend(b64decode(line.split()[-1], validate=True))
        self.assertEqual(observed, self.listing)

    def test_pins_are_version_specific_and_cannot_replace_one_another(self):
        observed = sha256(self.listing).hexdigest()
        for pins in (
            {}, {"rendered_sha256": True}, {"rendered_sha256": _RENDERED.upper()},
            {"rendered_sha256": observed}, {"ruleset_sha256": observed},
            {"ruleset_sha256": observed, "rendered_sha256": _RENDERED},
        ):
            with self.subTest(pins=pins), self.assertRaises(ConfigurationError):
                self.verify(self.raw, **pins)
        legacy = frames._console(frames._observations())
        for pins in (
            {"rendered_sha256": frames._RULESET}, {"rendered_sha256": _RENDERED, "ruleset_sha256": frames._RULESET},
        ):
            with self.subTest(pins=pins), self.assertRaises(ConfigurationError):
                self.verify(legacy, **pins)

    def test_rechecks_rules_and_exclusive_tables_even_with_fresh_listing_and_console_digests(self):
        extra = {"table": {"family": "ip", "name": "other", "handle": 234}}
        for case, listing in {
            "verdict": self.listing.replace(b'"drop": null', b'"accept": null', 1),
            "extra table": firewall._encode([*self.entries, extra]),
            "wrong devices": firewall._encode(firewall._saved_fixture()),
            "rendered commands": render_link_firewall(_POLICY),
            "invalid json": self.listing[:-1],
        }.items():
            with self.subTest(case=case):
                self.refuse(_console(listing))

    def test_refuses_bad_size_and_enforces_budget_even_for_valid_whitespace(self):
        listing = self.listing.ljust(_LIMIT)
        report = self.verify(_console(listing), rendered_sha256=_RENDERED)
        self.assertEqual(report["ruleset_sha256"], sha256(listing).hexdigest())
        self.refuse(_console(listing + b" "))
        size = str(len(self.listing)).encode("ascii")
        for invalid in (b"", b"0", b"0" + size, b"+" + size, b" " + size, b"9" * 5000, b"12345"):
            with self.subTest(size=invalid[:10]):
                self.refuse(self.raw.replace(b"RULESET_SIZE " + size, b"RULESET_SIZE " + invalid))

    def test_refuses_missing_reordered_or_malformed_chunks_and_stale_digest(self):
        first = _chunk(0, self.listing[:_CHUNK])
        second = _chunk(_CHUNK, self.listing[_CHUNK:2 * _CHUNK])
        split = _CHUNK - 1
        for case, replacement in {
            "missing": second,
            "duplicate": first + first + second,
            "reordered": second + first,
            "resegmented": _chunk(0, self.listing[:split]) + _chunk(split, self.listing[split:2 * _CHUNK]),
            "wrong offset": first + _chunk(_CHUNK + 1, self.listing[_CHUNK:2 * _CHUNK]),
            "padded offset": first.replace(b"BYTES 0 ", b"BYTES 00 ") + second,
            "bad alphabet": first[:-3] + b"!\r\n" + second,
            "extra padding": first[:-2] + b"=\r\n" + second,
            "legacy marker": first + second.replace(_PREFIX, frames._PREFIX),
        }.items():
            with self.subTest(case=case):
                self.refuse(self.raw.replace(first + second, replacement))
        self.refuse(self.raw.replace(sha256(self.listing).hexdigest().encode("ascii"), b"a" * 64))
        self.refuse(self.raw.replace(_PREFIX, _PREFIX.replace(b"V3", b"V4")))
        self.refuse(self.raw.replace(_PREFIX + b"HOOKS_READY 11 5\n", b""))
        self.refuse(self.raw.replace(b'"control":"arp"', b'"control":"ipv6"', 1))

    def test_rejects_noncanonical_base64_even_when_decoded_bytes_are_identical(self):
        # With one trailing byte, the last four data bits before == are unused.
        listing = self.listing + b" " * ((1 - len(self.listing)) % 3)
        tail = b64encode(listing[-1:])
        alternate = tail[:1] + bytes([tail[1] + 1]) + b"=="
        self.assertEqual(b64decode(tail, validate=True), b64decode(alternate, validate=True))
        raw = _console(listing)
        changed = raw.replace(tail + b"\r\n", alternate + b"\r\n")
        self.assertNotEqual(changed, raw)
        self.refuse(changed)
