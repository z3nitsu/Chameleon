# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise archive collector provenance with synthetic rendered records only."""

import json
from unittest.mock import patch

from chameleon.evidence import EvidenceError
from chameleon.windows_bundle import select_saved_archive, select_windows_process
from test_windows_bundle import digest
from test_windows_source_link import WindowsSourceLinkCase, collector_event
from test_windows_sysmon import sysmon_context, sysmon_event, sysmon_trace
from test_windows_trace import RUN, line


PIN = digest(b"private-config")
PROFILE = {"collector_window": "sysmon-v2", "collector_config_sha256": PIN}
INITIAL = PROFILE | {"collector_window": "sysmon-v3"}
ARCHIVE = b"synthetic archive"


def configuration(sequence, value="SHA256=" + PIN):
    return collector_event(16, sequence).replace(b">-<", b">" + value.encode("ascii") + b"<")


class WindowsCollectorProfileTests(WindowsSourceLinkCase):
    def setUp(self):
        super().setUp()
        self.render = self.enterContext(patch("chameleon.windows_evtx.render_archive"))

    def select(self, *rows, **options):
        self.render.return_value = sysmon_trace(*rows)
        context = line(sysmon_context(ARCHIVE, source_format="sysmon-evtx", **options))
        return select_saved_archive(context, self.source, context_sha256=digest(context))

    def test_profile_archives_require_a_canonical_configuration_pin(self):
        for options in (
            {"collector_window": "sysmon-v3"}, INITIAL | {"collector_config_sha256": PIN.upper()},
            {"collector_window": "sysmon-v2"}, {"collector_config_sha256": PIN},
            PROFILE | {"collector_window": "sysmon-v1"},
            *(PROFILE | {"collector_config_sha256": pin} for pin in (None, True, [], PIN.upper(), PIN[:-1], "z" * 64)),
        ):
            with self.subTest(options=options), self.assertRaises(EvidenceError):
                self.select(sysmon_event(1, 7), **options)
        self.render.assert_not_called()
        xml = sysmon_trace(collector_event(4, 1), configuration(2), sysmon_event(1, 7))
        context = line(sysmon_context(xml, **PROFILE))
        with self.assertRaises(EvidenceError):
            select_windows_process(context, xml, context_sha256=digest(context))

    def test_v1_receipt_and_process_projection_are_unchanged(self):
        rows = (collector_event(4, 1), configuration(2), sysmon_event(1, 7))
        legacy = self.select(*rows, collector_window="sysmon-v1")
        self.assertEqual(legacy.collector_window, {
            "policy": "sysmon-v1", "start_sequence": 7, "exit_sequence": None, "outside_records": 2,
        })
        current = self.select(*rows, **PROFILE)
        self.assertEqual(current.context, legacy.context)
        self.assertEqual(current.trace, legacy.trace)
        self.assertTrue(PROFILE.keys().isdisjoint(json.loads(current.context)))
        self.assertIsNone(current.collector_window["exit_sequence"])

    def test_requires_matching_latest_configuration_after_service_start(self):
        started, configured = collector_event(4, 1), configuration(2)
        invalid = ("-", PIN, "SHA256=" + "0" * 64, "SHA256=" + PIN + "0", "SHA256=" + PIN + ",MD5=private-extra")
        cases = [
            (), (started,), (configured,), (configuration(1), collector_event(4, 2)),
            *((started, configured, configuration(3, value)) for value in invalid),
        ]
        for index, rows in enumerate(cases):
            with self.subTest(case=index), self.assertRaises(EvidenceError):
                self.select(*rows, sysmon_event(1, 7), **PROFILE)

    def test_initial_configuration_pair_requires_exact_record_numbers_hash_and_time_bounds(self):
        config, started, start = configuration(1), collector_event(4, 2), sysmon_event(1, 7)
        for stamp in (b"15:00:00.125", b"14:59:59.881", b"14:59:59.125"):
            rows = (config.replace(b"15:00:00.125", stamp), started, start)
            self.assertEqual(self.select(*rows, **INITIAL).collector_window, {
                "policy": "sysmon-v3", "start_sequence": 7, "exit_sequence": None, "outside_records": 2,
                "service_sequence": 2, "configuration_sequence": 1, "collector_config_sha256": PIN,
            })
            with self.assertRaises(EvidenceError):
                self.select(*rows, **PROFILE)
        for first, second in (
            (config.replace(b"00.125", b"00.126"), started),
            (config.replace(b"15:00:00.125", b"14:59:59.124"), started),
            (configuration(2), collector_event(4, 3)), (config, collector_event(4, 3)),
            (configuration(1, "SHA256=" + "0" * 64), started), (collector_event(16, 1), started),
            (config, started.replace(b"Started", b"Stopped")),
        ):
            with self.assertRaises(EvidenceError):
                self.select(first, second, start, **INITIAL)

    def test_initial_pair_cannot_survive_a_reset_or_hide_an_interruption(self):
        pair = configuration(1), collector_event(4, 2)
        start = sysmon_event(1, 7)
        restart = collector_event(4, 3)
        for signal in (restart, restart.replace(b"Started", b"Stopped"), collector_event(255, 3),
                       configuration(3, "-")):
            with self.assertRaises(EvidenceError):
                self.select(*pair, signal, start, **INITIAL)
        recovered = self.select(*pair, restart, configuration(4), start, **INITIAL).collector_window
        self.assertEqual((recovered["service_sequence"], recovered["configuration_sequence"]), (3, 4))
        for tail in ((), (sysmon_event(5, 9),)):
            with self.assertRaisesRegex(EvidenceError, "record 8"):
                self.select(*pair, start, configuration(8), *tail, **INITIAL)

    def test_recovery_requires_both_fresh_service_and_configuration_records(self):
        restart = collector_event(4, 3)
        for signal in (restart, restart.replace(b"Started", b"Stopped"),
                       restart.replace(b"Started", b"private-unknown"), collector_event(255, 3)):
            rows = (collector_event(4, 1), configuration(2), signal)
            with self.subTest(signal=signal):
                with self.assertRaises(EvidenceError):
                    self.select(*rows, sysmon_event(1, 7), **PROFILE)
                if signal != restart:
                    with self.assertRaises(EvidenceError):
                        self.select(*rows, configuration(4), sysmon_event(1, 7), **PROFILE)
                result = self.select(*rows, collector_event(4, 4), configuration(5), sysmon_event(1, 7), **PROFILE)
                self.assertEqual(result.collector_window["service_sequence"], 4)
                self.assertEqual(result.collector_window["configuration_sequence"], 5)

    def test_interruption_with_or_without_exit_prevents_publication(self):
        self.prepare(ARCHIVE, archive=True, **PROFILE)
        for signal in (collector_event(4, 8), configuration(8), collector_event(255, 8)):
            for tail in ((), (sysmon_event(5, 9),)):
                with self.subTest(signal=signal, exit=bool(tail)):
                    self.render.return_value = sysmon_trace(collector_event(4, 1), configuration(2),
                                                            self.start, signal, *tail)
                    self.invoke("import-windows-trace", str(self.root), str(self.context), str(self.source),
                               "--context-sha256", digest(self.context.read_bytes()), "--saved-evtx", expected=1)
                    self.assertFalse((self.root / RUN).exists())

    def test_replay_pins_outside_records_and_reports_only_the_effective_profile(self):
        self.xml = sysmon_trace(
            collector_event(4, 1), configuration(2, "SHA256=" + "0" * 64), configuration(3, "SHA256=" + PIN.upper()),
            self.start, self.other, sysmon_event(3, 22), sysmon_event(5, 23), collector_event(255, 24),
            collector_event(16, 25), collector_event(4, 26),
        )
        self.render.return_value = self.xml
        link = self.prepare(ARCHIVE, archive=True, **PROFILE)
        receipt = self.seal("--saved-evtx")
        self.assertEqual(receipt["selection"]["collector_window"], {
            "policy": "sysmon-v2", "start_sequence": 7, "exit_sequence": 23, "outside_records": 6,
            "service_sequence": 1, "configuration_sequence": 3, "collector_config_sha256": PIN,
        })
        self.check_link(receipt, link, "rendered_xml_ref")
        self.assertTrue(all(call.kwargs["include_collector_events"] for call in self.render.call_args_list))
        self.render.return_value = self.xml.replace(b"private-error", b"private-changed")
        self.invoke(*self.pinned, *link, expected=1)
        self.render.return_value = self.xml.replace(PIN.upper().encode(), b"0" * 64)
        self.invoke(*self.pinned, *link[:-1], digest(self.render.return_value), expected=1)
