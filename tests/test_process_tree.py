# SPDX-License-Identifier: GPL-3.0-or-later
"""Test complete-stream process attribution independently of page boundaries."""

import unittest

from chameleon.events import MAX_COUNTER, Event
from chameleon.evidence_manifest import MAX_EVENTS
from chameleon.process_tree import MAX_PROCESS_PAGE, process_tree_page
from test_normalization import event


RUN = "1" * 32
PIN = "ab" * 32


def page(events, **options):
    return process_tree_page(events, **({"experiment_id": RUN, "manifest_sha256": PIN} | options))


def start(name, sequence, pid, parent=None, **source):
    payload = {"pid": pid}
    if parent is not None:
        payload["parent_pid"] = parent
    return event("process-start", name, sequence, payload, **source)


def stop(name, sequence, pid, **source):
    return event("process-exit", name, sequence, {"pid": pid, "exit_code": 0}, **source)


def activity(name, sequence, **source):
    return event("file-create", name, sequence, {"path": "/tmp/observed"}, **source)


class ProcessTreeTests(unittest.TestCase):
    def test_complete_lifetimes_across_interleaved_file_events_and_page_boundaries(self):
        parent = start("root", 1, 50)
        child = event("process-start", "child", 3, {"pid": 20, "parent_pid": 50, "executable": "/opt/test"})
        end = event("process-exit", "child-end", 5, {"pid": 20, "signal": 15})
        last = stop("root-end", 6, 50)
        events = (parent, activity("a", 2), child, activity("b", 4), end, last)
        first = page(events, limit=1)
        self.assertEqual(first, {
            "schema_version": 1, "scope": "process-tree", "experiment_id": RUN, "manifest_sha256": PIN,
            "matching_count": 2, "start_index": 0, "next_cursor": 1, "nodes": [{
                "start": parent.to_dict(), "exit": last.to_dict(), "parent_event_id": None,
                "parent_status": "unreported", "lifetime_status": "exited", "depth": 0, "child_count": 1,
            }],
        })
        second = page(events, after=first["next_cursor"], limit=1)
        self.assertEqual((second["matching_count"], second["start_index"], second["next_cursor"]), (2, 1, None))
        self.assertEqual(second["nodes"], [{
            "start": child.to_dict(), "exit": end.to_dict(), "parent_event_id": "root",
            "parent_status": "linked", "lifetime_status": "exited", "depth": 1, "child_count": 0,
        }])
        self.assertEqual(page(events)["nodes"], first["nodes"] + second["nodes"])

    def test_large_consecutive_sequence_numbers_and_original_raw_ranges_are_preserved(self):
        events = (
            Event.from_mapping(start("root", 1, 10).to_dict() | {"source_sequence": MAX_COUNTER - 1}),
            Event.from_mapping(stop("end", 2, 10).to_dict() | {"source_sequence": MAX_COUNTER}),
        )
        node, = page(events)["nodes"]
        self.assertEqual((node["start"], node["exit"]), tuple(item.to_dict() for item in events))

    def test_preorder_preserves_root_and_sibling_order_without_sorting_by_time_pid_or_id(self):
        first = start("z", 1, 90, 0)
        late_clock = Event.from_mapping(first.to_dict() | {"observed_at": {
            "clock_domain": "observer", "basis": "monotonic", "timestamp": 9000,
        }})
        events = (
            late_clock, start("a", 2, 10, 0), start("y", 3, 80, 90), start("b", 4, 20, 90),
            stop("standalone", 5, 99), start("grandchild", 6, 30, 80), start("last", 7, 40, 10),
        )
        nodes = page(events)["nodes"]
        self.assertEqual([(n["start"] or n["exit"])["event_id"] for n in nodes],
                         ["z", "y", "grandchild", "b", "a", "last", "standalone"])
        self.assertEqual([n["depth"] for n in nodes], [0, 1, 2, 1, 0, 1, 0])
        self.assertEqual([n["child_count"] for n in nodes], [2, 1, 0, 0, 1, 0, 0])
        self.assertEqual(page(events, after=2, limit=3)["nodes"], nodes[2:5])

    def test_missing_and_self_parents_leave_reported_facts_visible_without_inventing_ancestors(self):
        events = (
            start("unknown", 7, 10, 777), start("child", 8, 11, 10), start("self", 9, 12, 12),
            start("zero", 10, 13, 0), start("missing", 11, 14), start("later", 12, 777),
        )
        nodes = page(events)["nodes"]
        self.assertEqual([n["parent_status"] for n in nodes],
                         ["unresolved", "linked", "self", "reported-zero", "unreported", "unreported"])
        self.assertEqual([n["parent_event_id"] for n in nodes], [None, "unknown", None, None, None, None])
        self.assertEqual([n["start"] for n in nodes], [e.to_dict() for e in events])
        self.assertTrue(all(n["lifetime_status"] == "no-exit" and n["exit"] is None for n in nodes))

    def test_exit_ends_only_the_matching_generation_and_pid_reuse_opens_a_new_one(self):
        events = (
            start("first", 1, 10), start("one", 2, 11, 10), stop("first-end", 3, 10),
            start("between", 4, 12, 10), stop("unmatched", 5, 10), start("next", 6, 10),
            start("two", 7, 13, 10), stop("next-end", 8, 10), stop("one-end", 9, 11),
        )
        nodes = page(events)["nodes"]
        self.assertEqual([n["parent_event_id"] for n in nodes], [None, "first", None, None, None, "next"])
        self.assertEqual([n["exit"] and n["exit"]["event_id"] for n in nodes],
                         ["first-end", "one-end", None, "unmatched", "next-end", None])
        self.assertEqual(nodes[2]["parent_status"], "unresolved")
        self.assertEqual(nodes[3], {
            "start": None, "exit": events[4].to_dict(), "parent_event_id": None, "parent_status": "no-start",
            "lifetime_status": "no-start", "depth": 0, "child_count": 0,
        })

    def test_overlap_preserves_prior_links_but_never_selects_a_conflicting_generation(self):
        events = (
            start("first", 1, 10), start("known", 2, 11, 10), start("second", 3, 10),
            start("unknown", 4, 12, 10), stop("unattributed", 5, 10), start("absent", 6, 13, 10),
            start("fresh", 7, 10), start("linked", 8, 14, 10), stop("fresh-end", 9, 10),
        )
        nodes = page(events)["nodes"]
        self.assertEqual([n["lifetime_status"] for n in nodes],
                         ["ambiguous", "no-exit", "ambiguous", "no-exit", "ambiguous", "no-exit", "exited", "no-exit"])
        self.assertEqual([n["parent_status"] for n in nodes], [
            "unreported", "linked", "unreported", "ambiguous", "no-start", "unresolved", "unreported", "linked",
        ])
        self.assertEqual([n["parent_event_id"] for n in nodes], [None, "first", None, None, None, None, None, "fresh"])
        self.assertIsNone(nodes[4]["start"])
        self.assertEqual([n["exit"] for n in nodes if n["exit"]], [events[4].to_dict(), events[8].to_dict()])

    def test_nonprocess_gap_invalidates_only_open_generations_from_that_collector_version(self):
        events = (
            start("root", 1, 8), start("other", 1, 8, collector="other"), start("v2", 1, 8, version="2"),
            start("closed", 2, 9, 8), stop("closed-end", 3, 9), activity("gap", 5),
            start("unresolved", 6, 10, 8), stop("orphan", 7, 8), start("child", 2, 9, 8, version="2"),
            stop("other-end", 2, 8, collector="other"), stop("v2-end", 3, 8, version="2"),
        )
        nodes = page(events)["nodes"]
        self.assertEqual([n["lifetime_status"] for n in nodes],
                         ["gap", "exited", "exited", "exited", "no-exit", "no-exit", "no-start"])
        self.assertEqual([n["parent_event_id"] for n in nodes], [None, "root", None, None, "v2", None, None])
        self.assertEqual(nodes[5]["parent_status"], "unresolved")
        self.assertEqual(nodes[6]["exit"], events[7].to_dict())

    def test_no_parent_or_exit_link_across_distinct_sources_or_versions(self):
        for other in ({"collector": "second"}, {"version": "2"}):
            with self.subTest(other=other):
                nodes = page((start("a", 1, 10), start("b", 1, 11, 10, **other), stop("c", 2, 10, **other)))["nodes"]
                self.assertEqual([n["parent_status"] for n in nodes], ["unreported", "unresolved", "no-start"])
                self.assertEqual([n["lifetime_status"] for n in nodes], ["no-exit", "no-exit", "no-start"])

    def test_empty_and_past_end_pages_make_no_absence_claim(self):
        for events, count in (((), 0), ((activity("one", 1),), 0), ((start("one", 1, 5),), 1)):
            for after in (count, MAX_EVENTS):
                result = page(events, after=after)
                self.assertEqual((result["matching_count"], result["start_index"]), (count, after))
                self.assertEqual((result["next_cursor"], result["nodes"]), (None, []))

    def test_full_event_bound_deep_chain_has_exact_global_depth_and_bounded_output(self):
        events = tuple(start(f"pid-{pid}", pid, pid, pid - 1) for pid in range(1, MAX_EVENTS + 1))
        first = page(events)
        self.assertEqual((first["matching_count"], len(first["nodes"]), first["next_cursor"]),
                         (MAX_EVENTS, MAX_PROCESS_PAGE, MAX_PROCESS_PAGE))
        last = page(events, after=MAX_EVENTS - 1)
        self.assertIsNone(last["next_cursor"])
        self.assertEqual(last["nodes"], [{
            "start": events[-1].to_dict(), "exit": None, "parent_event_id": events[-2].event_id,
            "parent_status": "linked", "lifetime_status": "no-exit", "depth": MAX_EVENTS - 1, "child_count": 0,
        }])

    def test_rejects_malformed_pins_and_cursors_even_for_empty_events(self):
        for name, values in (
            ("experiment_id", (None, True, "a" * 31, "A" * 32, RUN + "\n")),
            ("manifest_sha256", (None, 1, PIN.upper(), PIN[:-1], PIN + "\n")),
            ("after", (True, 1.0, -1, MAX_EVENTS + 1)), ("limit", (True, 0, 1.0, MAX_PROCESS_PAGE + 1)),
        ):
            for value in values:
                with self.subTest(name=name, value=value), self.assertRaises(ValueError):
                    page((), **{name: value})

    def test_entire_stream_must_be_bounded_distinct_ordered_and_from_the_selected_run(self):
        first = start("root", 2, 5)
        for events in (
            None, [], (None,), (first,) * (MAX_EVENTS + 1),
            (first, activity("root", 3, collector="other")), (first, activity("later", 3, run="b" * 32)),
            (first, activity("earlier", 1)), (first, activity("same", 2)), (first, first.to_dict()),
        ):
            with self.assertRaises(ValueError):
                page(events, limit=1)
