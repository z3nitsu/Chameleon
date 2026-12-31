# SPDX-License-Identifier: GPL-3.0-or-later
"""Bind one synthetic saved archive to its independently rendered prelaunch prefix."""

import json
from pathlib import Path
import unittest
from unittest.mock import patch

from chameleon.evidence import EvidenceError
from chameleon.windows_bundle import select_saved_archive, select_windows_process
from test_windows_bundle import digest
from test_windows_collector_profile import ARCHIVE, INITIAL, PROFILE, configuration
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
