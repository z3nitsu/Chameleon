# SPDX-License-Identifier: GPL-3.0-or-later
"""Windows registry observations parsed and compared without registry access."""

import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from chameleon.events import MAX_PID, Event, EventValidationError
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.research_api import ResearchAPI
from test_evidence import coverage, metadata, observed, seal
from test_events import sample
from test_normalization import event, normalize


KEYS = ("registry-key-create", "registry-key-delete")
VALUES = ("registry-value-set", "registry-value-delete")
VIEWS = ("32-bit", "64-bit", "shared")
KEY = {"key_path": r"HKEY_LOCAL_MACHINE\Software\Démo", "view": "shared"}


def payload(kind):
    return dict(KEY, value_name="") if kind in VALUES else KEY.copy()


def registry_bundle(root: Path):
    """A partial synthetic recording for API and browser inspection."""
    run_id = "0a" * 16
    meta = metadata()
    meta["experiment_id"] = run_id
    meta["fixture"] = {"id": "synthetic-registry", "sha256": "9" * 64}
    meta["required_coverage"] = [{"collector_id": "test-source", "event_type": k} for k in KEYS + VALUES]
    writer = EvidenceWriter(root, meta)
    rows = [
        ("registry-key-create", KEY),
        ("registry-value-set", dict(KEY, value_name="")),
        ("registry-value-set", dict(KEY, value_name="(Default)", view="32-bit")),
        ("registry-value-delete", dict(KEY, value_name="<mark>test</mark>")),
        ("registry-key-delete", KEY),
    ]
    lines = [json.dumps({"operation": k, **v}, ensure_ascii=False).encode() + b"\n" for k, v in rows]
    writer.add_artifact("source-log", "test-source", io.BytesIO(b"".join(lines)))
    offset = 0
    for sequence, ((kind, fields), line) in enumerate(zip(rows, lines, strict=True), 1):
        writer.add_event(dict(
            observed(), experiment_id=run_id, event_id=f"operation-{sequence}", event_type=kind,
            source_sequence=sequence, payload=fields,
            raw_ref={"artifact_id": "source-log", "offset": offset, "length": len(line)},
        ))
        offset += len(line)
    seal(writer, [coverage("partial", k) for k in KEYS + VALUES], outcome="interrupted", exit_code=None)
    return EvidenceBundle.open(root, run_id)


class RegistryEventTests(unittest.TestCase):
    def test_registry_search_preserves_partial_coverage_and_original_bytes(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            bundle = registry_bundle(root)
            api = ResearchAPI(root)
            run_id = bundle.manifest.run.experiment_id
            options = dict(manifest_sha256=bundle.manifest.sha256, event_type="registry-value-set")
            result = api.events(run_id, **options, text="(default)")
            self.assertEqual(result.matching_count, 1)
            item, = result.events
            self.assertEqual(item.event_id, "operation-3")
            self.assertEqual(json.loads(bundle.inspect(item.raw_ref))["value_name"], "(Default)")
            missing = api.events(run_id, **options, text="not-recorded")
            self.assertEqual(missing.events, ())
            self.assertEqual(missing.coverage, result.coverage)
            self.assertEqual(missing.coverage[0].status.value, "partial")
            self.assertFalse(missing.observed_absence)

    def test_round_trip_roots_views_pid_limits_and_unnamed_values(self):
        for kind in KEYS + VALUES:
            for view in VIEWS:
                for fields in ({}, {"key_path": r"HKEY_USERS\S-1-5-18", "pid": 1}, {"pid": MAX_PID}):
                    with self.subTest(kind=kind, view=view, fields=fields):
                        data = sample(kind, payload(kind) | {"view": view} | fields)
                        parsed = Event.from_mapping(data)
                        self.assertEqual(parsed.to_dict(), data)
                        self.assertEqual(Event.from_mapping(json.loads(parsed.canonical_json())), parsed)

    def test_utf8_limits_are_byte_counts_including_the_hive(self):
        prefix = "HKEY_USERS\\"
        path = prefix + "x" * (4096 - len(prefix) - 2) + "é"
        name = "界" * 1365 + "x"
        for kind in KEYS + VALUES:
            for field, value in (("key_path", path), ("value_name", name)):
                if field == "value_name" and kind in KEYS:
                    continue
                with self.subTest(kind=kind, field=field):
                    data = sample(kind, payload(kind) | {field: value})
                    self.assertEqual(Event.from_mapping(data).to_dict(), data)
                    with self.assertRaises(EventValidationError):
                        Event.from_mapping(sample(kind, payload(kind) | {field: value + "x"}))

    def test_reject_noncanonical_roots_and_empty_components(self):
        for path in ("", "HKEY_LOCAL_MACHINE", "HKEY_USERS\\", r"HKLM\Software", r"HKEY_CURRENT_USER\Test",
                     r"hkey_users\Test", r"HKEY_USERS_OTHER\Test", r"\HKEY_USERS\Test", "HKEY_USERS/Test",
                     r"HKEY_USERS\\Test", r"HKEY_USERS\Test\\More", "HKEY_USERS\\Test\\",
                     "HKEY_USERS\\A\x00B", "HKEY_USERS\\\ud800", None, 12):
            with self.subTest(path=path), self.assertRaises(EventValidationError):
                Event.from_mapping(sample("registry-key-create", dict(KEY, key_path=path)))

    def test_reject_missing_unknown_and_mistyped_fields_and_value_data(self):
        for kind in KEYS + VALUES:
            valid = payload(kind)
            for missing in valid:
                with self.subTest(kind=kind, missing=missing), self.assertRaises(EventValidationError):
                    Event.from_mapping(sample(kind, {k: v for k, v in valid.items() if k != missing}))
            invalid = {
                "view": (None, 32, "32", "native", "64-BIT"),
                "pid": (None, False, True, 0, -1, MAX_PID + 1, 1.0, "1"),
                "value_name": ("", "named") if kind in KEYS else (None, 0, False, "A\x00B", "\ud800"),
                "value_data": ("text",), "data": (0,), "unknown": (None,),
            }
            for field, values in invalid.items():
                for value in values:
                    with self.subTest(kind=kind, field=field, value=value), self.assertRaises(EventValidationError):
                        Event.from_mapping(sample(kind, valid | {field: value}))

    def test_comparison_preserves_spelling_view_and_unnamed_value_identity(self):
        for kind in KEYS + VALUES:
            variants = [dict(payload(kind), view=view) for view in VIEWS]
            variants.append(dict(payload(kind), key_path=r"HKEY_LOCAL_MACHINE\software\Démo"))
            if kind in VALUES:
                variants.extend(dict(KEY, value_name=name) for name in ("(Default)", "Name", "name", " Name "))
            with self.subTest(kind=kind):
                observations = normalize(*(event(kind, f"item-{i}", i, fields)
                                           for i, fields in enumerate(variants, 1)))
                self.assertTrue(all(item.comparable for item in observations))
                self.assertEqual([json.loads(item.key) for item in observations], variants)
                self.assertEqual(len({item.key for item in observations}), len(variants))

    def test_actor_linkage_requires_an_unambiguous_lifetime_in_the_same_source(self):
        for kind in KEYS + VALUES:
            fields = dict(payload(kind), pid=7)
            first = {"pid": 7, "parent_pid": 0, "executable": r"C:\Fixture\First.exe"}
            second = dict(first, executable=r"C:\Fixture\Second.exe")
            with self.subTest(kind=kind):
                rows = normalize(
                    event("process-start", "first", 1, first),
                    event(kind, "linked", 2, fields),
                    event(kind, "foreign", 1, fields, collector="other"),
                    event("process-exit", "exit", 3, {"pid": 7}),
                    event(kind, "after-exit", 4, fields),
                    event("process-start", "second", 5, second),
                    event(kind, "reused", 6, fields),
                    event(kind, "after-gap", 8, fields),
                    event("process-start", "fresh", 9, first),
                    event(kind, "recovered", 10, fields),
                    event("process-start", "overlap", 11, second),
                    event(kind, "ambiguous", 12, fields),
                )
                for index in (2, 4, 7, 11):
                    self.assertFalse(rows[index].comparable)
                    self.assertTrue(rows[index].limitations)
                for index, actor in ((1, first), (6, second), (9, first)):
                    self.assertTrue(rows[index].comparable)
                    key = json.loads(rows[index].key)
                    self.assertEqual(key.pop("process")["lineage"], [actor["executable"]])
                    self.assertEqual(key, payload(kind))
                    self.assertEqual(rows[index].event.to_dict()["payload"], fields)
                self.assertEqual(rows[1].key, rows[9].key)
                self.assertNotEqual(rows[1].key, rows[6].key)
