# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only lookup of Sysmon process lifetimes for a separately pinned PE."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon.__main__ import main
from chameleon.evidence_manifest import EvidenceError
from chameleon.windows_application import inspect_application
from chameleon.windows_sysmon import parse_sysmon, select_process
from chameleon.windows_bundle import preview_windows_import, select_saved_archive, select_windows_process
from test_windows_application import pe_image
from test_windows_bundle import digest
from test_windows_collector_profile import PIN as CONFIG_PIN, configuration
from test_windows_source_link import collector_event
from test_windows_sysmon import GUID, IMAGE, line, sysmon_context, sysmon_event, sysmon_trace


OTHER = GUID.replace("0123", "3456")
SECOND = GUID.replace("0123", "0001")
STAMP = "2026-12-08 15:00:00.125"


class WindowsProcessLookupTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-lookup-"))).resolve()
        self.exe = self.root / "private-input.exe"
        self.trace = self.root / "private-log.xml"
        self.exe.write_bytes(pe_image())
        self.pin = digest(pe_image())
        self.hashes = "SHA256=" + self.pin
        self.start = sysmon_event(1, 7, Hashes=self.hashes, CommandLine="private-command")
        self.fields = dict(Hashes=self.hashes, CommandLine="private-command", CurrentDirectory="D:\\private-dir\\")
        self.launch = {
            "schema_version": 1, "application_sha256": self.pin, "image": IMAGE,
            "command_line": self.fields["CommandLine"], "current_directory": self.fields["CurrentDirectory"],
        }
        self.path = self.root / "private-launch.json"
        self.launch_bytes = None

    def invocation(self, raw=None):
        self.launch_bytes = line(self.launch, b"\r\n") if raw is None else raw
        self.path.write_bytes(self.launch_bytes)
        return "--windows-invocation", str(self.path), digest(self.launch_bytes)

    def lookup(self, raw, *args, expected=0, trace_pin=None, app_pin=None, computer="LAB.example"):
        self.trace.write_bytes(raw)
        argv = [
            "evidence", "find-windows-processes", str(self.trace), "--trace-sha256", trace_pin or digest(raw),
            "--computer", computer, "--windows-application", str(self.exe), app_pin or self.pin, *args,
        ]
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(argv)
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, expected, err.getvalue())
        self.assertEqual((out if expected else err).getvalue(), "")
        output = (err if expected else out).getvalue()
        for secret in ("private-", OTHER, "<Event", "raw_base64", "CommandLine"):
            self.assertNotIn(secret, output)
        inputs = {self.trace, self.exe}
        if self.launch_bytes is not None:
            inputs.add(self.path)
            self.assertEqual(self.path.read_bytes(), self.launch_bytes)
        self.assertEqual(set(self.root.iterdir()), inputs)
        self.assertEqual(self.trace.read_bytes(), raw)
        if expected == 2:
            self.assertTrue(output)
            return
        result = json.loads(output)
        self.assertNotIn(IMAGE, str(result))
        self.assertIs(result["ok"], expected == 0)
        if "--report-final-profile" not in args:
            self.assertNotIn("profile_at_end", result)
        if "--report-collector-errors" not in args or expected:
            self.assertNotIn("collector_errors", result)
        if expected:
            self.assertNotIn("candidates", result)
        else:
            self.assertEqual(result["application_check"], inspect_application(self.exe, sha256_pin=self.pin))
        return result

    def test_same_pid_distinct_lifetimes_in_start_order_without_auto_selection(self):
        later = "2026-12-08 15:01:02.008"
        raw = sysmon_trace(
            self.start, sysmon_event(12, 9), sysmon_event(12, 11), sysmon_event(5, 14),
            sysmon_event(1, 16, ProcessGuid=OTHER), sysmon_event(12, 18, ProcessGuid=OTHER),
            sysmon_event(5, 19, ProcessGuid=OTHER),
            sysmon_event(1, 23, ProcessGuid=SECOND, UtcTime=later, Hashes="MD5=" + "b" * 32 + "," + self.hashes.upper()),
        )
        result = self.lookup(raw)
        self.assertEqual(result["schema_version"], 1)
        self.assertNotIn("invocation_sha256", result)
        self.assertEqual((result["source_records"], result["starts_without_sha256"]), (8, 0))
        self.assertEqual(result["candidates"], [
            {"root_process_guid": GUID, "pid": 42, "start_sequence": 7, "utc_time": STAMP,
             "exit_sequence": 14, "registry_sequences": [9, 11]},
            {"root_process_guid": SECOND, "pid": 42, "start_sequence": 23, "utc_time": later,
             "exit_sequence": None, "registry_sequences": []},
        ])

    def test_repeated_launches_preserve_all_candidates_and_exact_xml_ranges(self):
        first = sysmon_event(1, 1, **self.fields)
        second = sysmon_event(1, 5, ProcessGuid=SECOND, **self.fields)
        third = sysmon_event(1, 8, ProcessGuid=GUID.replace("0123", "9999"), Hashes=self.hashes,
                             CommandLine="private-other")
        raw = sysmon_trace(first, sysmon_event(12, 2), sysmon_event(5, 3), sysmon_event(1, 4, ProcessGuid=OTHER),
                           second, sysmon_event(5, 6, ProcessGuid=SECOND), third)
        expected = self.lookup(raw)["candidates"]
        result = self.lookup(raw, *self.invocation())
        self.assertEqual(result["schema_version"], 2)
        self.assertEqual(result["invocation_sha256"], digest(self.launch_bytes))
        self.assertNotIn("root_process_guid", result)
        self.assertEqual(len(expected), 3)
        for row, start, status in zip(expected, (first, second, third), ("matching", "matching", "different")):
            row.update(invocation_status=status, source_ref={"offset": raw.index(start), "length": len(start)})
        self.assertEqual(result["candidates"], expected)
        self.lookup(sysmon_trace(first, b"<Event>"), *self.invocation(), expected=1)

    def test_literal_differences_take_priority_over_incomplete_fields(self):
        args = self.invocation()
        for field in ("CommandLine", "CurrentDirectory"):
            for value in (None, "", "  ", "-"):
                with self.subTest(field=field, value=value):
                    fields = self.fields | {field: value}
                    for image, status in ((IMAGE, "incomplete"), (IMAGE.lower(), "different")):
                        raw = sysmon_trace(sysmon_event(1, 1, Image=image, **fields))
                        candidate, = self.lookup(raw, *args)["candidates"]
                        self.assertEqual(candidate["invocation_status"], status)
            raw = sysmon_trace(sysmon_event(1, 1, **(self.fields | {field: self.fields[field] + " "})))
            candidate, = self.lookup(raw, *args)["candidates"]
            self.assertEqual(candidate["invocation_status"], "different")
        self.lookup(sysmon_trace(sysmon_event(1, 1, Image=None, **self.fields)), *args, expected=1)

    def test_case_variants_cannot_hide_a_hash_or_an_invocation_field(self):
        for edits in ({"Hashes": None, "hashes": self.hashes}, {"commandLine": "private-other"},
                      {"currentdirectory": "private-other"}, {"parentProcessGuid": GUID}):
            self.lookup(sysmon_trace(sysmon_event(1, 1, **edits)), *self.invocation(), expected=1)

    def test_invocation_with_no_candidates_still_checks_the_pins(self):
        raw = sysmon_trace(sysmon_event(1, 1, Hashes=None), sysmon_event(1, 2, ProcessGuid=OTHER))
        args = self.invocation()
        result = self.lookup(raw, *args)
        self.assertEqual((result["candidates"], result["starts_without_sha256"]), ([], 1))
        self.assertEqual(result["invocation_sha256"], args[-1])
        self.lookup(raw, *args, trace_pin="0" * 64, expected=1)
        self.lookup(raw, *args, *args, expected=2)
        self.lookup(raw, "--windows-invocation", str(self.root / "private-absent"), args[-1], expected=1)

    def test_invocation_validation_precedes_render_and_ranges_address_rendered_xml(self):
        self.trace = self.trace.with_suffix(".evtx")
        archive = b"ElfFile\x00\xffprivate-archive"
        start = sysmon_event(1, 3, **self.fields)
        raw = sysmon_trace(sysmon_event(1, 1, ProcessGuid=OTHER), start)
        with patch("chameleon.windows_evtx.render_archive", return_value=raw) as render:
            args = self.invocation()
            self.lookup(archive, "--saved-evtx", *args[:-1], "0" * 64, expected=1)
            self.lookup(archive, "--saved-evtx", *args, app_pin="0" * 64, expected=1)
            duplicate = b'{"command_line":"private-other",' + self.launch_bytes[1:]
            for invalid in (line(self.launch | {"application_sha256": "0" * 64}), duplicate, b"private-malformed"):
                self.lookup(archive, "--saved-evtx", *self.invocation(invalid), expected=1)
            render.assert_not_called()
            result = self.lookup(archive, "--saved-evtx", *self.invocation())
            render.assert_called_once_with(self.trace, sha256_pin=digest(archive), include_registry_values=False,
                                           include_collector_events=False)
        self.assertEqual(result["source_trace_sha256"], digest(archive))
        self.assertEqual(result["rendered_xml_sha256"], digest(raw))
        candidate, = result["candidates"]
        self.assertEqual(candidate["invocation_status"], "matching")
        self.assertNotIn("source_ref", candidate)
        self.assertEqual(candidate["rendered_xml_ref"], {"offset": raw.index(start), "length": len(start)})

    def test_candidate_guid_and_record_numbers_reproduce_the_selected_xml(self):
        raw = sysmon_trace(
            sysmon_event(1, 1, ProcessGuid=OTHER), self.start, sysmon_event(12, 9),
            sysmon_event(5, 11, ProcessGuid=GUID.upper()),
        )
        result = self.lookup(raw)
        self.assertEqual(result["source_trace_sha256"], digest(raw))
        self.assertNotIn("rendered_xml_sha256", result)
        candidate, = result["candidates"]
        registry_id, = candidate["registry_sequences"]
        context = line(sysmon_context(
            raw, application_sha256=self.pin, root_process_guid=candidate["root_process_guid"],
            registry_views={str(registry_id): "64-bit"},
        ))
        selected = select_windows_process(context, raw, context_sha256=digest(context))
        preview = preview_windows_import(selected.context, selected.trace, context_sha256=digest(selected.context))
        self.assertEqual(preview["first_sequence"], candidate["start_sequence"])
        self.assertEqual(preview["last_sequence"], candidate["exit_sequence"])
        self.assertEqual(preview["coverage"]["registry-key-create"]["count"], 1)

    def test_no_start_never_guesses_identity_or_infers_exclusion_from_a_pid(self):
        result = self.lookup(sysmon_trace(sysmon_event(11, 1, TargetFilename="private-target")))
        self.assertEqual(result["candidates"], [])
        self.assertEqual(result["starts_without_sha256"], 0)
        self.lookup(sysmon_trace(sysmon_event(5, 1), self.start), expected=1)
        self.lookup(b"<Events/>", expected=1)

    def test_missing_hashes_are_counted_separately_from_valid_nonmatches(self):
        raw = sysmon_trace(
            sysmon_event(1, 1, Hashes=None), sysmon_event(1, 3, ProcessGuid=SECOND, Hashes="-"),
            sysmon_event(1, 5, ProcessGuid=OTHER, Hashes="SHA1=" + "b" * 40),
            sysmon_event(1, 7, ProcessGuid=GUID.replace("0123", "9999")),
        )
        result = self.lookup(raw)
        self.assertEqual((result["source_records"], result["starts_without_sha256"]), (4, 3))
        self.assertEqual(result["candidates"], [])

    def test_absent_hash_never_matches_a_missing_digest_in_the_strict_readers(self):
        for value in ("", "-", "SHA1=" + "b" * 40):
            raw = sysmon_trace(sysmon_event(1, 1, Hashes=value))
            for reader in (parse_sysmon, select_process):
                with self.subTest(reader=reader.__name__, value=value), self.assertRaises(EvidenceError):
                    reader(raw, sysmon_context(raw, application_sha256=None))

    def test_missing_image_or_self_parenting_never_produces_a_candidate(self):
        for fields in ({"Image": "  "}, {"Image": "-"}, {"ParentProcessGuid": GUID.upper()},
                       {"ParentProcessId": "42"}, {"ParentProcessId": None}):
            with self.subTest(fields=fields):
                self.lookup(sysmon_trace(sysmon_event(1, 1, Hashes=self.hashes, **fields)), expected=1)
        valid = sysmon_event(1, 1, Hashes=self.hashes, ParentProcessGuid=OTHER.upper())
        self.assertEqual(len(self.lookup(sysmon_trace(valid))["candidates"]), 1)

    def test_invalid_tail_or_ambiguous_identity_never_returns_partial_candidates(self):
        for tail in (
            sysmon_event(1, 8, Hashes=self.hashes), sysmon_event(5, 8, ProcessId="99"),
            sysmon_event(5, 8, Image="private-replacement"), sysmon_event(5, 7, ProcessGuid=OTHER),
            sysmon_event(1, 8, ProcessGuid=OTHER, Hashes="SHA256=private-malformed"),
            sysmon_event(1, 8, ProcessGuid=OTHER, Hashes=self.hashes + "," + self.hashes.lower()),
            sysmon_event(5, 8, ProcessGuid=OTHER, UtcTime="2026-02-30 12:00:00.000"),
            sysmon_event(5, 8, ProcessGuid=OTHER).replace(b"LAB.example", b"private-computer"),
            b"<Event>",
        ):
            with self.subTest(tail=tail):
                self.lookup(sysmon_trace(self.start, tail), expected=1)
        self.lookup(sysmon_trace(self.start, sysmon_event(5, 8), sysmon_event(12, 9)), expected=1)

    def test_exact_computer_and_independent_pins_required(self):
        raw = sysmon_trace(self.start)
        self.lookup(raw, computer="lab.example", expected=1)
        self.lookup(raw, trace_pin="0" * 64, expected=1)
        self.lookup(raw, app_pin="0" * 64, expected=1)
        self.lookup(raw, "--windows-application", "private-extra", self.pin, expected=2)
        self.lookup(raw, "--trace-sha256", "private-pin", expected=2)

    def test_extended_lookup_reports_registry_sequences_without_names_or_data(self):
        value = sysmon_event(13, 99, EventType="SetValue", TargetObject=r"HKU\private-key\Mode", Details="private-data")
        raw = sysmon_trace(sysmon_event(1, 7, **self.fields), value)
        flag = "--include-registry-values"
        self.lookup(raw, flag, expected=1)
        self.trace.rename(self.trace.with_suffix(".evtx"))
        self.trace = self.trace.with_suffix(".evtx")
        self.lookup(raw, "--saved-evtx", flag, flag, expected=2)
        archive = b"synthetic archive"
        with patch("chameleon.windows_evtx.render_archive", return_value=raw) as render:
            result = self.lookup(archive, "--saved-evtx", flag)
            render.assert_called_once_with(self.trace, sha256_pin=digest(archive), include_registry_values=True,
                                           include_collector_events=False)
            checked = self.lookup(archive, "--saved-evtx", flag, *self.invocation())
        for receipt in (result, checked):
            self.assertEqual(receipt["archive_policy"], "sysmon-saved-evtx-values")
            self.assertEqual(receipt["schema_version"], 3)
            self.assertEqual(receipt["rendered_xml_sha256"], digest(raw))
            self.assertEqual(receipt["candidates"][0]["registry_sequences"], [99])
        self.assertNotIn("invocation_sha256", result)
        self.assertEqual(checked["invocation_sha256"], digest(self.launch_bytes))
        self.assertEqual(checked["candidates"][0]["invocation_status"], "matching")

    def test_collector_interruptions_follow_each_lifetime_through_exit_or_end(self):
        flag = "--check-collector-window"
        third = GUID.replace("0123", "9999")
        raw = sysmon_trace(
            collector_event(4, 6), self.start, collector_event(16, 8),
            sysmon_event(1, 9, ProcessGuid=SECOND, ProcessId="45", Hashes=self.hashes),
            collector_event(255, 10), sysmon_event(5, 11),
            sysmon_event(5, 12, ProcessGuid=SECOND, ProcessId="45"), collector_event(4, 13),
            sysmon_event(1, 14, ProcessGuid=third, Hashes=self.hashes), collector_event(4, 15),
        )
        self.lookup(sysmon_trace(self.start), flag, expected=1)
        self.trace.rename(self.trace.with_suffix(".evtx"))
        self.trace = self.trace.with_suffix(".evtx")
        archive = b"synthetic archive"
        with patch("chameleon.windows_evtx.render_archive", return_value=raw) as render:
            self.lookup(archive, "--saved-evtx", flag, flag, expected=2)
            render.assert_not_called()
            result = self.lookup(archive, "--saved-evtx", flag)
            render.assert_called_once_with(self.trace, sha256_pin=digest(archive), include_registry_values=False,
                                           include_collector_events=True)
        self.assertEqual(result["schema_version"], 4)
        self.assertEqual(result["archive_policy"], "sysmon-saved-evtx")
        self.assertEqual(result["collector_window"], "sysmon-v1")
        self.assertEqual((result["source_records"], result["collector_records"]), (10, 5))
        self.assertEqual([(row["root_process_guid"], row["exit_sequence"], row["collector_interruptions"])
                          for row in result["candidates"]], [(GUID, 11, 2), (SECOND, 12, 1), (third, None, 1)])

    def test_profile_lookup_validates_archive_options_and_configuration_pin_before_rendering(self):
        flag = "--collector-config-sha256"
        window = "--check-collector-window"
        with patch("chameleon.windows_evtx.render_archive") as render:
            for options in ((), (window,)):
                self.lookup(sysmon_trace(self.start), *options, flag, CONFIG_PIN, expected=1)
            self.trace.rename(self.trace.with_suffix(".evtx"))
            self.trace = self.trace.with_suffix(".evtx")
            archive = b"synthetic archive"
            self.lookup(archive, "--saved-evtx", flag, CONFIG_PIN, expected=1)
            args = ("--saved-evtx", window, flag)
            for pin in ("", "private-invalid", CONFIG_PIN[:-1], CONFIG_PIN.upper(), "g" * 64):
                with self.subTest(pin=pin):
                    self.lookup(archive, *args, pin, expected=1)
            self.lookup(archive, *args, CONFIG_PIN, flag, CONFIG_PIN, expected=2)
            render.assert_not_called()

    def test_initial_collector_pair_is_opt_in_and_expires_on_restart(self):
        archive = b"synthetic archive"
        flag = "--accept-initial-collector-pair"
        args = ("--saved-evtx", "--check-collector-window", "--collector-config-sha256", CONFIG_PIN)
        raw = sysmon_trace(
            configuration(1), collector_event(4, 2), self.start, collector_event(4, 8),
            sysmon_event(1, 9, ProcessGuid=SECOND, ProcessId="45", Hashes=self.hashes),
        )
        with patch("chameleon.windows_evtx.render_archive", return_value=raw) as render:
            self.lookup(raw, *args[1:], flag, expected=1)
            self.trace.rename(self.trace.with_suffix(".evtx"))
            self.trace = self.trace.with_suffix(".evtx")
            self.lookup(archive, *args[:2], flag, expected=1)
            self.lookup(archive, "--saved-evtx", *args[2:], flag, expected=1)
            self.lookup(archive, *args, flag, flag, expected=2)
            render.assert_not_called()
            legacy = self.lookup(archive, *args)
            result = self.lookup(archive, *args, flag)
        self.assertEqual(legacy["candidates"][0]["profile_at_start"]["status"], "missing-configuration")
        self.assertEqual((result["schema_version"], result["collector_window"]), (6, "sysmon-v3"))
        self.assertEqual(result["collector_config_sha256"], CONFIG_PIN)
        first, second = result["candidates"]
        self.assertEqual(first["profile_at_start"], {
            "status": "matching", "service_sequence": 2, "configuration_sequence": 1,
        })
        self.assertEqual(second["profile_at_start"], {
            "status": "missing-configuration", "service_sequence": 8, "configuration_sequence": None,
        })
        self.assertEqual((first["collector_interruptions"], second["collector_interruptions"]), (1, 0))

    def test_collector_error_report_requires_archive_window_before_rendering(self):
        flag = "--report-collector-errors"
        window = "--check-collector-window"
        with patch("chameleon.windows_evtx.render_archive") as render:
            self.lookup(sysmon_trace(self.start), window, flag, expected=1)
            self.trace.rename(self.trace.with_suffix(".evtx"))
            self.trace = self.trace.with_suffix(".evtx")
            self.lookup(b"synthetic archive", "--saved-evtx", flag, expected=1)
            self.lookup(b"synthetic archive", "--saved-evtx", window, flag, flag, expected=2)
            render.assert_not_called()

    def test_collector_error_report_without_profile_or_launch(self):
        self.trace = self.trace.with_suffix(".evtx")
        args = ("--saved-evtx", "--check-collector-window", "--report-collector-errors")
        with patch("chameleon.windows_evtx.render_archive") as render:
            for errors, bound in (((), None), ((collector_event(255, 13),), 13)):
                with self.subTest(bound=bound):
                    render.return_value = sysmon_trace(*errors, collector_event(4, 15), configuration(17))
                    result = self.lookup(b"synthetic archive", *args)
                    self.assertEqual((result["schema_version"], result["collector_window"]), (8, "sysmon-v1"))
                    self.assertEqual(result["candidates"], [])
                    self.assertEqual(result["collector_errors"], {
                        "count": len(errors), "first_sequence": bound, "last_sequence": bound,
                    })
                    self.assertIs(render.call_args.kwargs["include_collector_events"], True)

    def test_collector_errors_span_the_whole_query_even_after_profile_recovery(self):
        self.trace = self.trace.with_suffix(".evtx")
        args = (b"synthetic archive", "--saved-evtx", "--check-collector-window",
                "--collector-config-sha256", CONFIG_PIN, "--report-final-profile")
        raw = sysmon_trace(
            collector_event(255, 2), collector_event(4, 4), configuration(5), self.start,
            collector_event(255, 9), sysmon_event(5, 10), collector_event(255, 23),
            collector_event(4, 25), configuration(27),
        )
        with patch("chameleon.windows_evtx.render_archive", return_value=raw):
            legacy = self.lookup(*args)
            result = self.lookup(*args, "--report-collector-errors")
        self.assertEqual((legacy["schema_version"], result["schema_version"]), (7, 8))
        self.assertEqual(result.keys(), legacy.keys() | {"collector_errors"})
        self.assertEqual(result["collector_errors"], {"count": 3, "first_sequence": 2, "last_sequence": 23})
        self.assertNotIn("foo", json.dumps(result))
        self.assertEqual(result["profile_at_end"], {
            "status": "matching", "service_sequence": 25, "configuration_sequence": 27,
        })
        self.assertEqual(result["candidates"], legacy["candidates"])
        self.assertEqual(result["candidates"][0]["collector_interruptions"], 1)

    def test_final_profile_requires_pinned_archive_window_before_rendering(self):
        flag = "--report-final-profile"
        window = "--check-collector-window"
        pin = ("--collector-config-sha256", CONFIG_PIN)
        with patch("chameleon.windows_evtx.render_archive") as render:
            self.lookup(sysmon_trace(self.start), window, *pin, flag, expected=1)
            self.trace.rename(self.trace.with_suffix(".evtx"))
            self.trace = self.trace.with_suffix(".evtx")
            for options in ((), (window,), pin):
                self.lookup(b"synthetic archive", "--saved-evtx", *options, flag, expected=1)
            self.lookup(b"synthetic archive", "--saved-evtx", window, *pin, flag, flag, expected=2)
            render.assert_not_called()

    def test_final_profile_without_launch_respects_the_selected_initial_pair_policy(self):
        self.trace = self.trace.with_suffix(".evtx")
        args = (b"synthetic archive", "--saved-evtx", "--check-collector-window",
                "--collector-config-sha256", CONFIG_PIN)
        pair = configuration(1), collector_event(4, 2)
        with patch("chameleon.windows_evtx.render_archive", return_value=sysmon_trace(*pair)) as render:
            for options, version, policy, status, sequence in (
                ((), 5, "sysmon-v2", "missing-configuration", None),
                (("--accept-initial-collector-pair",), 6, "sysmon-v3", "matching", 1),
            ):
                with self.subTest(policy=policy):
                    legacy = self.lookup(*args, *options)
                    self.assertEqual(legacy["schema_version"], version)
                    result = self.lookup(*args, *options, "--report-final-profile")
                    self.assertEqual((result["schema_version"], result["collector_window"]), (7, policy))
                    self.assertEqual(result["candidates"], [])
                    self.assertEqual(result["profile_at_end"], {
                        "status": status, "service_sequence": 2, "configuration_sequence": sequence,
                    })
            render.return_value = sysmon_trace(*pair, collector_event(4, 3))
            restarted = self.lookup(*args, "--accept-initial-collector-pair", "--report-final-profile")
            self.assertEqual(restarted["candidates"], [])
            self.assertEqual(restarted["profile_at_end"], {
                "status": "missing-configuration", "service_sequence": 3, "configuration_sequence": None,
            })

    def test_final_profile_tracks_restart_and_recovery_after_process_exit(self):
        self.trace = self.trace.with_suffix(".evtx")
        args = ("--saved-evtx", "--check-collector-window", "--collector-config-sha256", CONFIG_PIN,
                "--accept-initial-collector-pair", "--report-final-profile")
        rows = configuration(1), collector_event(4, 2), self.start, sysmon_event(5, 8), collector_event(4, 9)
        other = digest(b"private-other-config")
        with patch("chameleon.windows_evtx.render_archive") as render:
            for tail, status, service, config in (
                ((), "missing-configuration", 9, None),
                ((configuration(10, "SHA256=" + other),), "different-configuration", 9, 10),
                ((configuration(10),), "matching", 9, 10),
                ((configuration(10), collector_event(255, 11)), "missing-service-start", None, None),
            ):
                with self.subTest(status=status):
                    render.return_value = sysmon_trace(*rows, *tail)
                    result = self.lookup(b"synthetic archive", *args)
                    self.assertNotIn(other, json.dumps(result).lower())
                    candidate, = result["candidates"]
                    self.assertEqual(candidate["collector_interruptions"], 0)
                    self.assertEqual(candidate["profile_at_start"], {
                        "status": "matching", "service_sequence": 2, "configuration_sequence": 1,
                    })
                    self.assertEqual(result["profile_at_end"], {
                        "status": status, "service_sequence": service, "configuration_sequence": config,
                    })

    def test_profile_lookup_snapshots_each_start_independently_of_later_interruptions(self):
        self.trace = self.trace.with_suffix(".evtx")
        archive = b"synthetic archive"
        args = ("--saved-evtx", "--check-collector-window")
        other_digest = digest(b"other collector configuration")
        raw = sysmon_trace(
            collector_event(4, 1), configuration(2, "SHA256=" + CONFIG_PIN.upper()), self.start,
            configuration(8, "SHA256=" + other_digest),
            sysmon_event(1, 9, ProcessGuid=SECOND, ProcessId="45", Hashes=self.hashes),
            sysmon_event(5, 10), collector_event(255, 11), collector_event(4, 12),
        )
        with patch("chameleon.windows_evtx.render_archive", return_value=raw) as render:
            result = self.lookup(archive, *args, "--collector-config-sha256", CONFIG_PIN)
            render.assert_called_once_with(self.trace, sha256_pin=digest(archive), include_registry_values=False,
                                           include_collector_events=True)
            legacy = self.lookup(archive, *args)
        self.assertNotIn(other_digest, json.dumps(result).lower())
        self.assertNotIn("collector_config_sha256", legacy)
        self.assertTrue(all("profile_at_start" not in row for row in legacy["candidates"]))
        first, second = legacy["candidates"]
        self.assertEqual((first["collector_interruptions"], second["collector_interruptions"]), (1, 2))
        self.assertEqual(result["schema_version"], 5)
        self.assertEqual(result["collector_window"], "sysmon-v2")
        self.assertEqual(result["collector_config_sha256"], CONFIG_PIN)
        self.assertEqual(result["limitations"][:-1], legacy["limitations"])
        self.assertIn("active policy", result["limitations"][-1])
        self.assertEqual(result.keys(), legacy.keys() | {"collector_config_sha256"})
        self.assertEqual(result["candidates"], [
            first | {"profile_at_start": {"status": "matching", "service_sequence": 1,
                                          "configuration_sequence": 2}},
            second | {"profile_at_start": {"status": "different-configuration", "service_sequence": 1,
                                           "configuration_sequence": 8}},
        ])

    def test_profile_lookup_reports_missing_and_unverified_signals_without_reusing_a_match(self):
        self.trace = self.trace.with_suffix(".evtx")
        args = ("--saved-evtx", "--check-collector-window", "--collector-config-sha256", CONFIG_PIN)
        ready = (collector_event(4, 1), configuration(2))
        stopped = collector_event(4, 3).replace(b"Started", b"Stopped")
        cases = [
            ((), "missing-service-start", None, None),
            ((*ready, stopped), "missing-service-start", None, None),
            ((*ready, collector_event(255, 3)), "missing-service-start", None, None),
            ((*ready, collector_event(4, 3)), "missing-configuration", 3, None),
        ]
        for value in ("-", "SHA256=" + CONFIG_PIN[:-1], "SHA256=" + "g" * 64,
                      "SHA256=" + CONFIG_PIN + ",MD5=private-extra"):
            cases.append(((*ready, configuration(3, value)), "unverified-configuration", 1, 3))
        with patch("chameleon.windows_evtx.render_archive") as render:
            for index, (rows, status, service, config) in enumerate(cases):
                with self.subTest(case=index):
                    render.return_value = sysmon_trace(*rows, self.start)
                    candidate, = self.lookup(b"synthetic archive", *args)["candidates"]
                    self.assertEqual(candidate["collector_interruptions"], 0)
                    self.assertEqual(candidate["profile_at_start"], {
                        "status": status, "service_sequence": service, "configuration_sequence": config,
                    })

    def test_matching_profile_reproduces_selection_with_invocation_and_value_query(self):
        self.trace = self.trace.with_suffix(".evtx")
        archive = b"synthetic archive"
        raw = sysmon_trace(collector_event(4, 1), configuration(2), sysmon_event(1, 7, **self.fields),
                           sysmon_event(5, 8), collector_event(255, 9))
        with patch("chameleon.windows_evtx.render_archive", return_value=raw) as render:
            result = self.lookup(archive, "--saved-evtx", "--check-collector-window", "--include-registry-values",
                                 "--collector-config-sha256", CONFIG_PIN, *self.invocation())
            candidate, = result["candidates"]
            self.assertEqual(candidate["invocation_status"], "matching")
            self.assertEqual(candidate["collector_interruptions"], 0)
            context = line(sysmon_context(
                archive, application_sha256=self.pin, source_format="sysmon-evtx", registry_value_names={},
                root_process_guid=candidate["root_process_guid"], collector_window=result["collector_window"],
                collector_config_sha256=result["collector_config_sha256"],
            ))
            selected = select_saved_archive(context, self.trace, context_sha256=digest(context))
            self.assertEqual(selected.rendered_xml_sha256, result["rendered_xml_sha256"])
            for key in ("service_sequence", "configuration_sequence"):
                self.assertEqual(candidate["profile_at_start"][key], selected.collector_window[key])
            for call in render.call_args_list:
                self.assertIs(call.kwargs["include_registry_values"], True)
                self.assertIs(call.kwargs["include_collector_events"], True)

    def test_collector_lookup_preserves_registry_and_invocation_checks(self):
        self.trace = self.trace.with_suffix(".evtx")
        start = sysmon_event(1, 7, **self.fields)
        value = sysmon_event(13, 8, EventType="SetValue", TargetObject=r"HKU\private-key\Mode")
        raw = sysmon_trace(collector_event(16, 6), start, value, sysmon_event(5, 9), collector_event(255, 10))
        archive = b"synthetic archive"
        args = ("--saved-evtx", "--check-collector-window", "--include-registry-values", *self.invocation())
        with patch("chameleon.windows_evtx.render_archive", return_value=raw) as render:
            result = self.lookup(archive, *args)
            render.assert_called_once_with(self.trace, sha256_pin=digest(archive), include_registry_values=True,
                                           include_collector_events=True)
            render.return_value = raw.replace(collector_event(255, 10), collector_event(255, 9))
            self.lookup(archive, *args, expected=1)
        self.assertEqual(result["schema_version"], 4)
        self.assertEqual(result["archive_policy"], "sysmon-saved-evtx-values")
        self.assertEqual(result["collector_records"], 2)
        self.assertEqual(result["invocation_sha256"], digest(self.launch_bytes))
        candidate, = result["candidates"]
        self.assertEqual(candidate["collector_interruptions"], 0)
        self.assertEqual(candidate["registry_sequences"], [8])
        self.assertEqual(candidate["invocation_status"], "matching")
        self.assertEqual(candidate["rendered_xml_ref"], {"offset": raw.index(start), "length": len(start)})

    def test_lookup_and_import_agree_on_the_same_rendered_archive(self):
        self.trace = self.trace.with_suffix(".evtx")
        archive = b"synthetic archive"
        raw = sysmon_trace(
            collector_event(16, 6), self.start, collector_event(4, 8), sysmon_event(5, 9),
            sysmon_event(1, 10, ProcessGuid=SECOND, Hashes=self.hashes), sysmon_event(5, 11, ProcessGuid=SECOND),
            collector_event(255, 12),
        )
        with patch("chameleon.windows_evtx.render_archive", return_value=raw) as render:
            result = self.lookup(archive, "--saved-evtx", "--check-collector-window")
            self.assertEqual([item["collector_interruptions"] for item in result["candidates"]], [1, 0])
            for item in result["candidates"]:
                context = line(sysmon_context(
                    archive, application_sha256=self.pin, source_format="sysmon-evtx",
                    root_process_guid=item["root_process_guid"], collector_window=result["collector_window"],
                ))
                if item["collector_interruptions"]:
                    with self.assertRaisesRegex(EvidenceError, "record 8"):
                        select_saved_archive(context, self.trace, context_sha256=digest(context))
                else:
                    saved = select_saved_archive(context, self.trace, context_sha256=digest(context))
                    receipt = saved.receipt(item["start_sequence"])["selection"]
                    self.assertEqual(receipt["rendered_xml_sha256"], result["rendered_xml_sha256"])
                    self.assertEqual(receipt["collector_window"]["outside_records"], result["collector_records"])
            self.assertEqual(render.call_args_list, [render.call_args_list[0]] * 3)

    def test_saved_archive_uses_archive_pin_and_same_candidate_shape(self):
        rendered = sysmon_trace(self.start)
        expected = self.lookup(rendered)["candidates"]
        self.trace.rename(self.trace.with_suffix(".evtx"))
        self.trace = self.trace.with_suffix(".evtx")
        archive = b"ElfFile\x00\xffprivate-archive"
        with patch("chameleon.windows_evtx.render_archive", return_value=rendered) as render:
            result = self.lookup(archive, "--saved-evtx")
            render.assert_called_once_with(self.trace, sha256_pin=digest(archive), include_registry_values=False,
                                           include_collector_events=False)
        self.assertEqual(result["candidates"], expected)
        self.assertEqual(result["source_trace_sha256"], digest(archive))
        self.assertEqual(result["rendered_xml_sha256"], digest(rendered))
        with patch("chameleon.windows_evtx.render_archive") as render:
            self.lookup(archive, "--saved-evtx", app_pin="0" * 64, expected=1)
            render.assert_not_called()
