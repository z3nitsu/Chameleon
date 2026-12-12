# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify the guest's idle link check and independent host transfer series together."""

from base64 import b64decode
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.link_firewall import inspect_link_firewall
from chameleon.paired_lab_config import parse_paired_link_enrollment
from chameleon.paired_link_controls import verify_link_controls
from chameleon.paired_link_qualification_console import (
    verify_paired_link_qualification_console, verify_paired_link_record,
)
from test_paired_link_controls import _shift, control_report
from test_paired_link_observation_console import _refresh, _replace_listing, observation_receipt
from test_paired_link_qualification_console import PREFIX, PREFIX_V2, channel_receipt, receipt


_V3 = b"CHAMELEON_PAIRED_LINK_QUALIFICATION_V3 "
_V4 = b"CHAMELEON_PAIRED_LINK_QUALIFICATION_V4 "
_STAGES = ("idle_before", "attached_before", "attached_after", "idle_after")
_SECOND = 1_000_000_000


def _identify(controls, run_id):
    controls["run_id"] = run_id
    for stage in _STAGES:
        controls[stage]["run_id"] = run_id


def controls_receipt(*, version=2) -> dict:
    """Combine two independently identified child checks on the same synthetic link."""
    document = observation_receipt()
    controls, _, _, _ = control_report(version=version)
    _identify(controls, "645e4d29ec4745598f27dc94b7afba01")
    document.update(
        schema_version=4, controls=controls, controls_started_ns=_SECOND, controls_finished_ns=21 * _SECOND,
    )
    return document


def _shift_controls(document, delta):
    document["controls_started_ns"] += delta
    document["controls_finished_ns"] += delta
    controls = document["controls"]
    for stage in _STAGES:
        _shift(controls[stage], delta)
    for row in controls["controls"]:
        for key in ("before_ns", "sent_ns", "after_ns"):
            row[key] += delta


def _verify_controls(document):
    controls = document["controls"]
    topology, view = parse_paired_link_enrollment(controls["enrollment"])
    listing = b64decode(document["ruleset_base64"], validate=True)
    firewall = inspect_link_firewall(topology.link, ruleset_json=listing, exclusive=True)
    return verify_link_controls(controls, topology, view, firewall=firewall)


class TransferClockRequirementTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(TemporaryDirectory())) / "link.raw"

    def save(self, marker, document):
        raw = marker + canonical_json(document) + b"\r\n"
        self.path.write_bytes(raw)
        self.digest = sha256(raw).hexdigest()
        return {**document, "console_sha256": self.digest, "record": {"offset": 0, "length": len(raw)}}

    def invoke_strict(self):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main([
                "evidence", "verify-paired-link-qualification", str(self.path),
                "--sha256", self.digest, "--require-transfer-clock",
            ])
        return code, out.getvalue(), err.getvalue()

    def refuse_strict(self):
        with self.assertRaises(ConfigurationError):
            verify_paired_link_qualification_console(self.path, sha256=self.digest, require_transfer_clock=True)
        code, out, err = self.invoke_strict()
        self.assertEqual((code, out), (1, ""))
        self.assertIs(json.loads(err)["ok"], False)

    def test_both_modes_preserve_the_complete_clocked_record(self):
        expected = self.save(_V4, controls_receipt(version=3))
        for required in (False, True):
            result = verify_paired_link_qualification_console(
                self.path, sha256=self.digest, require_transfer_clock=required,
            )
            self.assertEqual(result, expected)
        code, out, err = self.invoke_strict()
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out), {"ok": True, **expected})
        self.path.write_bytes(self.path.read_bytes() + b"\n")
        self.refuse_strict()

    def test_idle_or_unclocked_consoles_remain_readable_only_without_the_requirement(self):
        for marker, document in (
            (PREFIX, receipt()), (PREFIX_V2, channel_receipt()), (_V3, observation_receipt()), (_V4, controls_receipt()),
        ):
            with self.subTest(marker=marker):
                expected = self.save(marker, document)
                self.assertEqual(verify_paired_link_qualification_console(self.path, sha256=self.digest), expected)
                self.refuse_strict()

    def test_new_digest_cannot_validate_missing_or_mismatched_clock_samples(self):
        for change in ("missing", "namespace", "order"):
            with self.subTest(change=change):
                document = controls_receipt(version=3)
                controls = document["controls"]
                if change == "missing":
                    del controls["clock_before"]
                elif change == "namespace":
                    controls["clock_after"]["clock"]["time_namespace_inode"] += 1
                else:
                    controls["clock_after"]["observed_at_ns"] = controls["clock_before"]["observed_at_ns"]
                self.save(_V4, document)
                self.refuse_strict()

    def test_requirement_must_be_boolean_even_for_valid_clocked_evidence(self):
        self.save(_V4, controls_receipt(version=3))
        for value in (0, 1, None, "", "false", [], {}):
            with self.subTest(value=value), self.assertRaises(ConfigurationError):
                verify_paired_link_qualification_console(self.path, sha256=self.digest, require_transfer_clock=value)


class PairedLinkGuestControlTests(unittest.TestCase):
    def verify(self, document):
        self.assertEqual(verify_paired_link_record(canonical_json(document), 4), document)

    def refuse(self, document, version=4):
        with self.assertRaises(ConfigurationError):
            verify_paired_link_record(canonical_json(document), version)

    def test_original_console_range_and_both_child_observations_survive_cli_readback(self):
        document = controls_receipt()
        controls = _verify_controls(document)
        self.assertIs(controls["idle_counters_verified"], True)
        self.assertEqual((controls["delivered"], controls["not_delivered"]), (4, 12))
        self.assertNotEqual(controls["run_id"], document["link_check"]["link_observation"]["run_id"])
        before = b"[    0.031] boot\n"
        line = _V4 + canonical_json(document) + b"\r\n"
        raw = before + line + b"[   21.125] power down\n"
        path = Path(self.enterContext(TemporaryDirectory())) / "link.raw"
        path.write_bytes(raw)
        digest = sha256(raw).hexdigest()
        expected = {**document, "console_sha256": digest, "record": {"offset": len(before), "length": len(line)}}
        self.assertEqual(verify_paired_link_qualification_console(path, sha256=digest), expected)
        output = StringIO()
        with redirect_stdout(output):
            code = main(["evidence", "verify-paired-link-qualification", str(path), "--sha256", digest])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue()), {"ok": True, **expected})
        path.write_bytes(raw + b"\n")
        with self.assertRaises(ConfigurationError):
            verify_paired_link_qualification_console(path, sha256=digest)

    def test_transfer_clock_samples_must_also_fit_within_the_guest_command(self):
        document = controls_receipt(version=3)
        controls = document["controls"]
        checked = _verify_controls(document)
        self.assertEqual(checked["clock"], controls["clock_before"]["clock"])
        document["controls_started_ns"] = checked["started_ns"]
        document["controls_finished_ns"] = checked["finished_ns"]
        self.verify(document)
        self.refuse(document | {"controls_started_ns": checked["started_ns"] + 1})
        self.refuse(document | {"controls_finished_ns": checked["finished_ns"] - 1})

    def test_refuses_marker_downgrades_mixed_records_and_partial_duplicates(self):
        v3 = canonical_json(observation_receipt()) + b"\n"
        v4 = canonical_json(controls_receipt()) + b"\n"
        path = Path(self.enterContext(TemporaryDirectory())) / "mixed.raw"
        for label, raw in (
            ("v3 marker", _V3 + v4), ("v4 marker", _V4 + v3),
            ("both", _V3 + v3 + _V4 + v4), ("duplicate", _V4 + v4 + _V4 + v4),
            ("partial duplicate", _V4 + v4 + _V3), ("unterminated", _V4 + v4[:-1]),
        ):
            with self.subTest(case=label), self.assertRaises(ConfigurationError):
                path.write_bytes(raw)
                verify_paired_link_qualification_console(path, sha256=sha256(raw).hexdigest())

    def test_requires_every_v4_field_and_preserves_the_original_v3_contract(self):
        document = controls_receipt()
        for name in ("controls", "controls_started_ns", "controls_finished_ns", "ruleset_base64", "check_started_ns"):
            with self.subTest(missing=name):
                self.refuse({key: value for key, value in document.items() if key != name})
        self.refuse(document | {"summary": {}})
        self.refuse(document | {"schema_version": 3}, version=3)
        original = observation_receipt()
        self.refuse(original | {"schema_version": 4})
        self.assertEqual(verify_paired_link_record(canonical_json(original), 3), original)

    def test_rejects_malformed_or_legacy_transfer_series_even_if_standalone_checks_pass(self):
        document = controls_receipt()
        for bad in (None, [], {}, True, _verify_controls(document)):
            with self.subTest(kind=type(bad).__name__):
                self.refuse(document | {"controls": bad})
        controls = document["controls"]
        controls["schema_version"] = 1
        self.refuse(document)
        del controls["idle_counters"]
        self.assertIs(_verify_controls(document)["idle_counters_verified"], False)
        self.refuse(document)

    def test_checks_original_frame_and_idle_counters_inside_the_combined_record(self):
        for case in ("delivery", "outside-window", "detached", "idle-drift", "stale-digest"):
            with self.subTest(case=case):
                document = controls_receipt()
                controls = document["controls"]
                if case == "delivery":
                    row = controls["controls"][3]
                    row["received"] = row["sent"]
                elif case == "outside-window":
                    controls["controls"][-1]["after_ns"] = document["controls_finished_ns"]
                elif case == "detached":
                    controls["attached_after"]["tap_channels"]["before"]["analysis"]["combined_count"] = 0
                elif case == "idle-drift":
                    controls["idle_counters"]["after"]["bridge"]["rx_packets"] += 1
                else:
                    document["link_check"]["link_observation_sha256"] = "f" * 64
                self.refuse(document)

    def test_individually_valid_children_must_have_separate_ids_and_same_host_policy(self):
        for case in ("same-id", "mount", "generation", "qdisc", "revision"):
            with self.subTest(case=case):
                document = controls_receipt()
                controls = document["controls"]
                if case == "same-id":
                    _identify(controls, document["link_check"]["link_observation"]["run_id"])
                elif case == "mount":
                    controls["enrollment"]["sysfs_view"]["mount_id"] += 1
                    for stage in _STAGES:
                        controls[stage]["view"]["mount_id"] += 1
                else:
                    for stage in _STAGES:
                        if case == "generation":
                            controls[stage]["ruleset_generation"] += 1
                        elif case == "qdisc":
                            controls[stage]["qdiscs"]["root_handles"][0] = 131072
                        else:
                            controls[stage]["tcx"]["slots"][1]["revision"] += 1
                self.assertIs(_verify_controls(document)["idle_counters_verified"], True)
                self.refuse(document)

    def test_rechecking_the_initial_observation_does_not_authorize_a_different_transfer_history(self):
        document = controls_receipt()
        document["link_check"]["link_observation"]["ruleset_generation"] += 1
        _refresh(document)
        self.refuse(document)
        document = controls_receipt()
        _replace_listing(document, b64decode(document["ruleset_base64"]) + b" ")
        self.refuse(document)

    def test_record_size_allows_a_complete_listing_but_retains_the_v4_byte_limit(self):
        document = controls_receipt()
        listing = b64decode(document["ruleset_base64"]).ljust(48 * 1024)
        _replace_listing(document, listing)
        for stage in _STAGES:
            document["controls"][stage]["firewall"]["facts"]["ruleset_sha256"] = sha256(listing).hexdigest()
        payload = canonical_json(document)
        self.assertGreater(len(payload), 96 * 1024)
        self.assertLessEqual(len(payload), 224 * 1024)
        self.verify(document)
        with self.assertRaisesRegex(ConfigurationError, "size|limit|exceed"):
            verify_paired_link_record(payload.ljust(224 * 1024 + 1), 4)
        with self.assertRaises(ConfigurationError):
            verify_paired_link_record(b" " + payload, 4)

    def test_control_command_must_follow_check_and_enclose_its_own_measurements(self):
        document = controls_receipt()
        summary = _verify_controls(document)
        start, finish = summary["started_ns"], summary["finished_ns"]
        self.verify(document | {"controls_started_ns": start, "controls_finished_ns": finish})
        self.verify(document | {"controls_started_ns": document["check_finished_ns"] + 1})
        for key, value in (
            ("controls_started_ns", document["check_finished_ns"]),
            ("controls_started_ns", start + 1), ("controls_finished_ns", finish - 1),
            ("controls_started_ns", float(start)), ("controls_finished_ns", float(finish)),
            ("controls_started_ns", False), ("controls_finished_ns", 2**63),
            ("check_finished_ns", document["controls_started_ns"] + 1),
        ):
            with self.subTest(key=key, value=value):
                self.refuse(document | {key: value})

    def test_child_and_guest_deadlines_are_independent_and_inclusive(self):
        document = controls_receipt()
        latest = document["controls_started_ns"] + 70 * _SECOND
        self.verify(document | {"controls_finished_ns": latest})
        self.refuse(document | {"controls_finished_ns": latest + 1})
        latest = document["check_started_ns"] + 135 * _SECOND
        _shift_controls(document, latest - document["controls_finished_ns"])
        document["check_finished_ns"] = document["check_started_ns"] + 45 * _SECOND
        self.verify(document)
        self.refuse(document | {"check_finished_ns": document["check_finished_ns"] + 1})
        _shift_controls(document, 1)
        self.refuse(document)

    def test_larger_guest_deadline_cannot_extend_the_inner_transfer_window(self):
        document = controls_receipt()
        summary = _verify_controls(document)
        document["controls_finished_ns"] = document["controls_started_ns"] + 70 * _SECOND
        after = document["controls"]["idle_after"]
        _shift(after, summary["started_ns"] + 60 * _SECOND - summary["finished_ns"])
        self.verify(document)
        _shift(after, 1)
        self.refuse(document)
