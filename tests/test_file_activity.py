# SPDX-License-Identifier: GPL-3.0-or-later
"""Test file observations and their process links across a verified event stream."""

import unittest

from chameleon.events import MAX_COUNTER, MAX_PATH_BYTES, Event
from chameleon.evidence_manifest import MAX_EVENTS
from chameleon.process_tree import MAX_PROCESS_PAGE, file_activity_page
from test_normalization import event
from test_process_tree import PIN, RUN, start, stop


def page(events, **options):
    return file_activity_page(events, **({"experiment_id": RUN, "manifest_sha256": PIN} | options))


def activity(name, sequence, pid=7, *, kind="file-create", path="/tmp/example", **source):
    payload = {"path": path}
    if pid is not None:
        payload["pid"] = pid
    return event(kind, name, sequence, payload, **source)


class FileActivityTests(unittest.TestCase):
    def test_pages_keep_original_operations_and_start_across_interleaved_events(self):
        root = start("root", 1, 7)
        created = activity("create", 2)
        child = start("child", 3, 11, 7)
        modified = activity("write", 4, 11, kind="file-modify")
        deleted = activity("remove", 6, kind="file-delete")
        events = (root, created, child, modified, stop("child-end", 5, 11), deleted, stop("end", 7, 7))
        next_cursor = 0
        expected = []
        for index, (operation, process) in enumerate(((created, root), (modified, child), (deleted, root))):
            record = {"event": operation.to_dict(), "process_start": process.to_dict(), "attribution": "linked"}
            expected.append(record)
            result = page(events, after=next_cursor, limit=1)
            self.assertEqual(result, {
                "schema_version": 1, "scope": "file-activity", "experiment_id": RUN, "manifest_sha256": PIN,
                "matching_count": 3, "start_index": index, "next_cursor": index + 1 if index < 2 else None,
                "records": [record],
            })
            next_cursor = result["next_cursor"]
        self.assertEqual(page(events)["records"], expected)

    def test_preserves_untrusted_spelling_repeated_paths_and_raw_locators_in_stored_order(self):
        paths = ("../a//b", "../a/b", "<img>\n\t\u202e", "é", "e\u0301", "é", "x" * MAX_PATH_BYTES)
        events = tuple(Event.from_mapping(activity(f"file-{index}", index, path=path).to_dict() | {
            "observed_at": {"clock_domain": "guest", "basis": "monotonic", "timestamp": 100 - index},
            "raw_ref": {"artifact_id": "trace", "offset": 11 * index, "length": 7},
        }) for index, path in enumerate(paths, 1))
        records = page(events)["records"]
        self.assertEqual([row["event"] for row in records], [item.to_dict() for item in events])
        self.assertEqual([row["event"]["payload"]["path"] for row in records], list(paths))

    def test_missing_pid_missing_start_and_pid_reuse_do_not_conflate_processes(self):
        events = (
            activity("before", 1), start("first", 2, 7), activity("unreported", 3, None),
            activity("linked", 4), stop("end", 5, 7), activity("after", 6),
            start("next", 7, 7), activity("reused", 8),
        )
        records = page(events)["records"]
        self.assertNotIn("pid", records[1]["event"]["payload"])
        self.assertEqual([row["attribution"] for row in records],
                         ["unresolved", "unreported", "linked", "unresolved", "linked"])
        self.assertEqual([row["process_start"] for row in records],
                         [None, None, events[1].to_dict(), None, events[6].to_dict()])

    def test_overlapping_starts_only_affect_subsequent_links_until_exit_or_gap(self):
        events = (
            start("original", 1, 7), activity("early", 2), start("conflict", 3, 7),
            activity("overlap", 4), stop("end", 5, 7), activity("after", 6),
            start("next", 7, 7), start("again", 8, 7), activity("gap", 10),
            start("fresh", 11, 7), activity("last", 12),
        )
        records = page(events)["records"]
        self.assertEqual([row["attribution"] for row in records],
                         ["linked", "ambiguous", "unresolved", "unresolved", "linked"])
        self.assertEqual([row["process_start"] for row in records],
                         [events[0].to_dict(), None, None, None, events[-2].to_dict()])
        self.assertEqual(page(events, after=1, limit=1)["records"], records[1:2])

    def test_sequence_breaks_on_unrelated_events_are_scoped_to_the_collector_version(self):
        events = (
            start("one", 1, 7), activity("unknown", 1, collector="other"),
            start("other-start", 2, 7, collector="other"), start("v2", 1, 7, version="2"),
            event("dns-query", "gap", 3, {"name": "example.test", "query_type": 1}),
            activity("unresolved", 4), activity("other-write", 3, collector="other"),
            activity("v2-write", 2, version="2"),
        )
        records = page(events)["records"]
        self.assertEqual([row["attribution"] for row in records], ["unresolved", "unresolved", "linked", "linked"])
        self.assertEqual([row["process_start"] for row in records],
                         [None, None, events[2].to_dict(), events[3].to_dict()])

    def test_large_consecutive_sequences_preserve_the_exact_generation(self):
        first = Event.from_mapping(start("process", 1, 7).to_dict() | {"source_sequence": MAX_COUNTER - 1})
        last = Event.from_mapping(activity("operation", 2).to_dict() | {"source_sequence": MAX_COUNTER})
        self.assertEqual(page((first, last))["records"], [
            {"event": last.to_dict(), "process_start": first.to_dict(), "attribution": "linked"},
        ])

    def test_empty_and_past_end_pages_make_no_absence_claim(self):
        for events, count in (((), 0), ((start("only", 1, 7),), 0), ((activity("write", 1),), 1)):
            result = page(events, after=MAX_EVENTS)
            self.assertEqual((result["matching_count"], result["start_index"]), (count, MAX_EVENTS))
            self.assertEqual((result["next_cursor"], result["records"]), (None, []))
            self.assertNotIn("observed_absence", result)

    def test_default_page_limit_does_not_cut_short_the_matching_count(self):
        events = tuple(activity(f"file-{i}", i) for i in range(1, MAX_PROCESS_PAGE + 2))
        result = page(events)
        self.assertEqual((result["matching_count"], result["next_cursor"], len(result["records"])),
                         (len(events), MAX_PROCESS_PAGE, MAX_PROCESS_PAGE))
        tail = page(events, after=result["next_cursor"])
        self.assertIsNone(tail["next_cursor"])
        self.assertEqual([row["event"] for row in tail["records"]], [events[-1].to_dict()])

    def test_page_cannot_hide_invalid_non_file_rows_or_malformed_streams(self):
        first = activity("file", 2)
        for events in (
            None, [], (first,) * (MAX_EVENTS + 1), (first, None), (first, first.to_dict()),
            (first, start("same", 2, 7)), (first, start("earlier", 1, 7)),
            (first, start("file", 3, 7, collector="other")), (first, stop("other-run", 3, 7, run="b" * 32)),
        ):
            with self.assertRaises(ValueError):
                page(events, limit=1)

    def test_rejects_invalid_pins_and_page_bounds_before_reading_events(self):
        for field, values in (
            ("experiment_id", (None, True, RUN[:-1], RUN + "\n")),
            ("manifest_sha256", (None, 1, PIN.upper(), PIN[:-1], PIN + "\n")),
            ("after", (True, 1.0, -1, MAX_EVENTS + 1)), ("limit", (True, 0, 1.0, MAX_PROCESS_PAGE + 1)),
        ):
            for value in values:
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    page((), **{field: value})
