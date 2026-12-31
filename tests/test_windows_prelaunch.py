# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind one synthetic saved archive to its independently rendered prelaunch prefix."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence import EvidenceError
from chameleon.evidence_manifest import canonical_json
from chameleon.windows_bundle import select_saved_archive, select_windows_process
from test_windows_application import pe_image
from test_windows_bundle import digest
from test_windows_collector_profile import ARCHIVE, INITIAL, PROFILE, configuration
from test_windows_observation_study import CHANGE, FIRST, study_receipt
from test_windows_source_link import collector_event
from test_windows_sysmon import GUID, sysmon_context, sysmon_event
from test_windows_trace import line


READY = (collector_event(4, 1), configuration(2))
LAUNCH = (sysmon_event(1, 7), sysmon_event(5, 8))
OTHER = GUID.replace("0123", "2345")


def rendered(*rows):
    return b"<Events>" + b"".join(rows) + b"</Events>"


def boundary(*rows):
    return {"source_records": len(rows), "rendered_xml_sha256": digest(rendered(*rows))}


class WindowsPrelaunchCommandTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.exe, self.study = self.root / "private.exe", self.root / "private-plan.json"
        self.exe.write_bytes(pe_image(3))
        self.application = digest(self.exe.read_bytes())
        self.source = self.root / "private.evtx"
        self.source.write_bytes(ARCHIVE)
        self.render = self.enterContext(patch("chameleon.windows_evtx.render_archive"))

    def arguments(self, *, initial=False, require=True, run=FIRST):
        study = study_receipt(require_collector_profile=True, require_prelaunch=require, accept_initial_pair=initial)
        self.study.write_bytes(canonical_json(study))
        self.pin = study["plan_sha256"]
        self.config = configuration(1 if initial else 2, "SHA256=" + study["plan"]["inputs"]["collector_config_sha256"])
        return [
            "evidence", "check-windows-prelaunch", str(self.source), "--trace-sha256", digest(ARCHIVE),
            "--computer", "LAB.example", "--windows-application", str(self.exe), self.application,
            "--study-plan", str(self.study), self.pin, "--experiment-id", run,
        ]

    def invoke(self, args, expected=0):
        before = {p: p.read_bytes() for p in self.root.iterdir()}
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            if expected == 2:
                with self.assertRaises(SystemExit) as failure:
                    main(args)
                code = failure.exception.code
            else:
                code = main(args)
        self.assertEqual(code, expected, err.getvalue())
        self.assertEqual(before, {p: p.read_bytes() for p in self.root.iterdir()})
        self.assertEqual((out if code else err).getvalue(), "")
        text = (err if code else out).getvalue()
        for value in ("private", "lab.example", GUID, "fixture.exe"):
            self.assertNotIn(value.lower(), text.lower())
        if code != 2:
            result = json.loads(text)
            self.assertIs(result["ok"], not code)
            if code:
                self.assertNotIn("prelaunch", result)
            else:
                self.assertEqual(text.encode(), canonical_json(result) + b"\n")
            return result

    def test_command_derives_the_archive_policy_and_condition_from_the_plan(self):
        for initial, run, condition in ((False, FIRST, "control"), (True, CHANGE, "changed")):
            with self.subTest(initial=initial):
                args = self.arguments(initial=initial, run=run)
                rows = (self.config, collector_event(4, 2)) if initial else (READY[0], self.config)
                if initial:
                    args.append("--include-registry-values")
                self.render.return_value = rendered(*rows)
                result = self.invoke(args)
                self.render.assert_called_with(self.source, sha256_pin=digest(ARCHIVE),
                                               include_registry_values=initial, include_collector_events=True)
                self.assertEqual(result["prelaunch"], boundary(*rows))
                self.assertEqual(result["plan_sha256"], self.pin)
                self.assertEqual((result["experiment_id"], result["condition"]), (run, condition))
                self.assertEqual(result["profile_at_end"]["status"], "matching")
                self.assertEqual(result["collector_window"], "sysmon-v3" if initial else "sysmon-v2")
                self.assertEqual(result["source_trace_sha256"], digest(ARCHIVE))
                self.assertEqual(result["archive_policy"], "sysmon-saved-evtx" + ("-values" if initial else ""))
                for field in ("execution_allowed", "guest_started", "live_verified"):
                    self.assertIs(result[field], False)

    def test_invalid_plan_trial_or_command_never_opens_the_archive(self):
        self.invoke(self.arguments(require=False), 1)
        self.invoke(self.arguments(run="ef" * 16), 1)
        args = self.arguments()
        for original in (self.pin, self.application, "LAB.example"):
            self.invoke(["ba" * 32 if value == original else value for value in args], 1)
        self.invoke(args[:-2], 2)
        self.invoke(args + ["--experiment-id", "private-value"], 2)
        self.invoke(args + ["--accept-initial-collector-pair"], 2)
        self.render.assert_not_called()

    def test_unready_profile_earlier_start_or_missing_digest_produces_no_prefix(self):
        args = self.arguments()
        rows = (READY[0], self.config)
        for source in (
            READY, (READY[0],), (*rows, collector_event(255, 3)),
            (*rows, sysmon_event(1, 7, Hashes="SHA256=" + self.application)),
            (*rows, sysmon_event(1, 7, Hashes=None)),
        ):
            self.render.return_value = rendered(*source)
            self.invoke(args, 1)
        recovered = (*rows, collector_event(255, 3), collector_event(4, 4),
                     self.config.replace(b"<EventRecordID>2<", b"<EventRecordID>5<"))
        self.render.return_value = rendered(*recovered)
        result = self.invoke(args)
        self.assertEqual(result["collector_errors"], {"count": 1, "first_sequence": 3, "last_sequence": 3})


class WindowsPrelaunchTests(unittest.TestCase):
    def setUp(self):
        self.render = self.enterContext(patch("chameleon.windows_evtx.render_archive"))

    def select(self, *rows, policy=PROFILE, **options):
        self.render.return_value = rendered(*rows)
        context = line(sysmon_context(ARCHIVE, source_format="sysmon-evtx", **policy, **options))
        return select_saved_archive(context, Path("synthetic.evtx"), context_sha256=digest(context))

    def test_profile_prefix_is_counted_by_records_and_kept_out_of_the_projection(self):
        unrelated = sysmon_event(1, 5, ProcessGuid=OTHER, Hashes="SHA256=" + "b" * 64)
        for policy, prefix, tail in (
            (PROFILE, (*READY, unrelated), LAUNCH),
            (INITIAL, (configuration(1), collector_event(4, 2)), (unrelated, *LAUNCH)),
        ):
            with self.subTest(policy=policy):
                pin = boundary(*prefix)
                legacy = self.select(*prefix, *tail, policy=policy)
                selected = self.select(*prefix, *tail, policy=policy, prelaunch=pin)
                window = selected.receipt(None)["selection"]["collector_window"]
                self.assertEqual(window, legacy.collector_window | {"prelaunch": pin})
                self.assertNotIn("prelaunch", json.loads(selected.context))
                self.assertEqual((selected.context, selected.trace), (legacy.context, legacy.trace))

    def test_only_exact_profile_archive_pins_can_reach_rendering(self):
        pin = boundary(*READY)
        for invalid in (
            None, [], {}, pin | {"extra": 0}, {"source_records": 2},
            {"rendered_xml_sha256": pin["rendered_xml_sha256"]},
            *(pin | {"source_records": count} for count in (True, 0, -1, 1, 2.0, "2", 4096, 10**16)),
            *(pin | {"rendered_xml_sha256": value} for value in (None, [], "A" * 64, "g" * 64, "a" * 63)),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(EvidenceError):
                self.select(*READY, *LAUNCH, prelaunch=invalid)
        for policy in ({}, {"collector_window": "sysmon-v1"}, {"collector_window": "sysmon-v2"},
                       {"collector_window": "sysmon-v3"}):
            with self.subTest(policy=policy), self.assertRaises(EvidenceError):
                self.select(*READY, *LAUNCH, policy=policy, prelaunch=pin)
        self.render.assert_not_called()
        xml = rendered(*LAUNCH)
        context = line(sysmon_context(xml, prelaunch=pin))
        with self.assertRaises(EvidenceError):
            select_windows_process(context, xml, context_sha256=digest(context))

    def test_exact_prefix_required_even_when_the_effective_profile_matches(self):
        pin = boundary(*READY)
        for invalid in (
            boundary(READY[0].replace(b">15<", b">14<"), READY[1]),
            pin | {"source_records": 3}, pin | {"source_records": 20},
            pin | {"rendered_xml_sha256": digest(rendered(*READY, *LAUNCH))},
            boundary(READY[0]), boundary(*READY, LAUNCH[0]),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(EvidenceError):
                self.select(*READY, *LAUNCH, prelaunch=invalid)

    def test_prefix_retains_trailing_whitespace_from_the_last_native_event(self):
        padded = READY[0], READY[1] + b"\r\n"
        self.select(*padded, *LAUNCH, prelaunch=boundary(*padded))
        for original, final in ((READY, padded), (padded, READY)):
            with self.subTest(original=original[-1][-4:]), self.assertRaises(EvidenceError):
                self.select(*final, *LAUNCH, prelaunch=boundary(*original))

    def test_even_recovery_before_start_and_signals_after_exit_invalidate_the_boundary(self):
        wrong = (READY[0], configuration(2, "SHA256=" + "f" * 64))
        with self.assertRaises(EvidenceError):
            self.select(*wrong, configuration(3), *LAUNCH, prelaunch=boundary(*wrong))
        for rows in (
            (configuration(3), *LAUNCH), (collector_event(4, 3), configuration(4), *LAUNCH),
            (*LAUNCH, configuration(9)), (*LAUNCH, collector_event(4, 9)), (*LAUNCH, collector_event(255, 9)),
        ):
            with self.subTest(tail=rows[-1]):
                self.select(*READY, *rows)
                with self.assertRaises(EvidenceError):
                    self.select(*READY, *rows, prelaunch=boundary(*READY))

    def test_cumulative_exports_and_unidentifiable_starts_are_rejected_on_either_side(self):
        for hashes in ("SHA256=" + "a" * 64, None, "MD5=" + "b" * 32):
            earlier = sysmon_event(1, 4, ProcessGuid=OTHER, Hashes=hashes)
            later = sysmon_event(1, 9, ProcessGuid=OTHER, Hashes=hashes)
            for prefix, tail in (
                ((*READY, earlier, sysmon_event(5, 5, ProcessGuid=OTHER)), LAUNCH),
                (READY, (earlier, *LAUNCH)), (READY, (*LAUNCH, later)),
            ):
                with self.subTest(hashes=hashes, prefix=len(prefix), tail=tail[-1]):
                    self.select(*prefix, *tail)
                    with self.assertRaises(EvidenceError):
                        self.select(*prefix, *tail, prelaunch=boundary(*prefix))
