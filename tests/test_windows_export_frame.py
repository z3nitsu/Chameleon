# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the actual export protocol with synthetic samples and independent host pins."""

from contextlib import contextmanager
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import unittest
from unittest.mock import patch

from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.windows_export_channel import HEADER, MAGIC, MAX_ARCHIVE_BYTES, MAX_CONFIG_BYTES
from chameleon.windows_export_frame import ExportBinding, inspect_frame
from chameleon.windows_study_trial import StudyTrialPin
from test_windows_collector_profile import ARCHIVE
from test_windows_export_channel import deliver, prelaunch, prepared
from test_windows_observation_study import FIRST


@contextmanager
def transfer(*, after=False):
    with prepared(after=after) as (case, args, path, archive):
        stream = BytesIO()
        result = deliver(case, args, stream.write)
        trial = StudyTrialPin(
            study_plan=case.study, experiment_id=FIRST, trial_sha256=case.pin,
            application=case.app, control=case.control, changed=case.changed,
            collector=case.exe, collector_config=case.config,
        )
        before = None
        if after:
            with patch.object(prelaunch, "_ARCHIVE", ARCHIVE), prepared() as (first, inputs, _, _):
                inputs.append("--include-registry-values")
                receipt = first.invoke(inputs)
                saved = case.root / "before.json"
                saved.write_bytes(canonical_json(receipt) + b"\n")
                before = saved, case.receipt_pin
                case.assertEqual(sha256(saved.read_bytes()).hexdigest(), before[1])
        binding = ExportBinding(
            trial=trial, copy_sha256=case.copy, include_registry_values=after, prelaunch=before,
        )
        yield binding, stream.getvalue(), archive, result


def frame(archive, line):
    body = HEADER.pack(MAGIC, len(archive)) + archive + line
    return body + sha256(body).digest()


def inspect(data, binding):
    return inspect_frame(BytesIO(data), binding=binding, check=lambda: None)


class ExportFrameTests(unittest.TestCase):
    def test_reproduce_both_lines_without_rendering(self):
        for after in (False, True):
            with self.subTest(after=after), transfer(after=after) as (binding, data, archive, receipt):
                with patch("chameleon.windows_evtx.render_archive") as render:
                    size, digest, line = inspect(data, binding)
                    render.assert_not_called()
                self.assertEqual(data[HEADER.size:HEADER.size + size], archive)
                self.assertEqual(digest, sha256(archive).hexdigest())
                self.assertEqual(line, canonical_json(receipt) + b"\n")

    def test_legacy_or_prelaunch_frames_cannot_carry_unchecked_dispatch_claims(self):
        for after in (False, True):
            with transfer(after=after) as (binding, _, archive, receipt):
                for field, value in (("dispatch", {}), ("dispatch_sha256", "0" * 64)):
                    line = canonical_json(receipt | {field: value}) + b"\n"
                    with self.assertRaises(EvidenceError):
                        inspect(frame(archive, line), binding)

    def test_wrong_host_assignment_registry_choice_and_missing_profile(self):
        with transfer() as (binding, data, archive, receipt):
            for wrong in (
                replace(binding, copy_sha256="b" * 64), replace(binding, include_registry_values=True),
                replace(binding, trial=replace(binding.trial, trial_sha256="f" * 64)),
            ):
                with self.assertRaises(EvidenceError):
                    inspect(data, wrong)
            receipt.pop("profile_at_end")
            with self.assertRaises(EvidenceError):
                inspect(frame(archive, canonical_json(receipt) + b"\n"), binding)
            binding.trial.collector.write_bytes(b"changed")
            with self.assertRaises(EvidenceError):
                inspect(data, binding)

    def test_refuse_wrong_receipt_even_with_fresh_checksum(self):
        with transfer(after=True) as (binding, data, archive, receipt):
            window = receipt["collector_window"]
            for key, value in (
                ("source_trace_sha256", "f" * 64), ("prelaunch_receipt_sha256", "0" * 64),
                ("trial_sha256", "d" * 64), ("plan_sha256", "e" * 64), ("schema_version", True),
                ("condition", "changed"), ("execution_allowed", True), ("guest_started", 0),
                ("live_verified", True), ("archive_policy", None), ("ok", 1), ("invocation_sha256", "3" * 64),
                ("coverage_status", "complete"), ("collector_window", {}), ("experiment_id", "other"),
                ("collector_window", {**window, "service_sequence": True}),
                ("collector_window", {**window, "start_sequence": 1}),
                ("collector_window", {**window, "exit_sequence": 21}),
                ("source_records", 2), ("exit_recorded", False),
                ("rendered_xml_sha256", window["prelaunch"]["rendered_xml_sha256"]),
            ):
                with self.subTest(key=key), self.assertRaises(EvidenceError):
                    inspect(frame(archive, canonical_json({**receipt, key: value}) + b"\n"), binding)
            with self.assertRaises(EvidenceError):
                inspect(data, replace(binding, prelaunch=None))
            binding.prelaunch[0].write_bytes(b"changed")
            with self.assertRaises(EvidenceError):
                inspect(data, binding)

    def test_size_framing_encoding_and_checksum(self):
        with transfer() as (binding, data, archive, receipt):
            line = canonical_json(receipt) + b"\n"
            for raw in (
                b"", data[:8], data[:-1], data + b"\0", data + data,
                HEADER.pack(MAGIC, MAX_ARCHIVE_BYTES + 1), frame(b"", line),
                data[:15] + bytes([data[15] ^ 1]) + data[16:],
                frame(archive, line[:-1]), frame(archive, line + b"\n"),
                frame(archive, b" " * (MAX_CONFIG_BYTES + 1)), frame(archive, b"\xff\n"),
                frame(archive, b'{"private":1,"private":2}\n'),
            ):
                with self.assertRaises(EvidenceError) as failure:
                    inspect(raw, binding)
                self.assertNotIn("private", str(failure.exception))
