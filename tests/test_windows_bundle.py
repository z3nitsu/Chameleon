# SPDX-License-Identifier: GPL-3.0-or-later
"""Storage and verification of pinned, offline Windows observations."""

from hashlib import sha256
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.evidence import EvidenceBundle, EvidenceError
from chameleon.evidence_manifest import canonical_json
from chameleon.windows_bundle import import_windows_trace
from test_evidence import metadata
from test_windows_trace import RUN, line, record


LINES = (
    line(dict(record(), timestamp="2026-12-08T15:00:01Z"), b"\r\n"),
    line(record(3, "file-delete")),
    line(dict(record(4), timestamp="2026-12-08T15:00:00Z")),
)
TRACE = b"".join(LINES)


def digest(raw):
    return sha256(raw).hexdigest()


def context_for(trace=TRACE):
    source = metadata()
    return {
        "schema_version": 1, "experiment_id": RUN, "application_sha256": "a" * 64,
        "lab": source["lab"], "world": source["world"], "trace_sha256": digest(trace),
        "started_at": "2026-12-09T12:00:00Z", "ended_at": "2026-12-09T12:00:03Z",
    }


def clock(time):
    return {"basis": "utc", "clock_domain": "windows-guest", "timestamp": f"2026-12-08T15:00:{time}+00:00"}


class WindowsBundleTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.run = self.root / RUN
        self.context = line(context_for(), b"\r\n")

    def store(self):
        return import_windows_trace(self.root, self.context, TRACE, context_sha256=digest(self.context))

    def test_exact_artifacts_and_partial_extents_use_independent_guest_time(self):
        sealed = self.store()
        bundle = EvidenceBundle.open(self.root, RUN)
        self.assertEqual(bundle.manifest, sealed)
        self.assertEqual([bundle.inspect(event.raw_ref) for event in bundle.verify()], list(LINES))
        self.assertEqual({a.artifact_id for a in sealed.artifacts}, {"windows-context", "windows-trace"})
        for name, raw in (("windows-context", self.context), ("windows-trace", TRACE)):
            with bundle.open_artifact(name) as stream:
                self.assertEqual(stream.read(), raw)
        context = context_for()
        self.assertEqual(sealed.run.to_dict(), {
            **metadata(), "experiment_id": RUN, "started_at": context["started_at"],
            "fixture": {"id": "windows-observations", "sha256": context["application_sha256"]},
            "collectors": [{"id": "windows-trace", "version": "1"}], "required_coverage": [],
        })
        self.assertEqual(sealed.ended_at, context["ended_at"])
        self.assertEqual((sealed.outcome.value, sealed.cleanup.value, sealed.exit_code), ("unverified", "unverified", None))
        self.assertEqual(sealed.evidence_status.value, "partial")
        windows = {"file-create": ("00", "01.000001"), "file-delete": ("00.125000", "00.125001")}
        absent = {"process-start", "process-exit", "file-modify", "connection-attempt", "connection-outcome",
                  "registry-key-create", "registry-key-delete", "registry-value-set", "registry-value-delete"}
        self.assertEqual({entry.event_type.value for entry in sealed.coverage}, absent | windows.keys())
        for entry in sealed.coverage:
            kind = entry.event_type.value
            self.assertEqual(entry.to_dict(), {
                "collector_id": "windows-trace", "event_type": kind,
                "status": "unavailable" if kind in absent else "partial",
                "artifact_id": None if kind in absent else "windows-trace",
                "window_start": None if kind in absent else clock(windows[kind][0]),
                "window_end": None if kind in absent else clock(windows[kind][1]),
            })

    def reject(self, context, trace=TRACE, pin=None):
        with self.assertRaises(EvidenceError):
            import_windows_trace(self.root, context, trace, context_sha256=digest(context) if pin is None else pin)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_strict_context_and_both_pins_checked_before_allocation(self):
        data = context_for()
        for field in data:
            with self.subTest(missing=field):
                self.reject(line({k: v for k, v in data.items() if k != field}))
        for field, value in (
            ("extra", 1), ("schema_version", True), ("schema_version", 2), ("experiment_id", "b" * 32),
            ("application_sha256", "A" * 64), ("trace_sha256", digest(TRACE).upper()),
            ("lab", data["lab"] | {"vm_uuid": "invalid"}), ("world", data["world"] | {"extra": True}),
            ("started_at", "2026-12-09T12:00:00"), ("ended_at", "2026-12-09T11:59:59Z"),
        ):
            with self.subTest(field=field, value=value):
                self.reject(line(data | {field: value}))
        self.reject(b'{"schema_version":1,' + self.context[1:])
        self.reject(b"\xff")
        self.reject(self.context, pin=digest(self.context).upper())
        self.reject(self.context + b" ", pin=digest(self.context))
        self.reject(self.context, TRACE.replace(b"\r\n", b"\n"))
        self.reject(line(context_for(TRACE[:-1])), TRACE[:-1])

    def test_no_overwrite(self):
        sealed = self.store()
        with self.assertRaises(EvidenceError):
            self.store()
        bundle = EvidenceBundle.open(self.root, RUN)
        self.assertEqual(bundle.manifest, sealed)
        bundle.verify()

    def test_expanded_record_and_unrepresentable_window_leave_no_pending_run(self):
        payload = {"key_path": "HKEY_USERS\\" + "\x01" * 2700, "view": "shared", "value_name": "\x01" * 2700}
        raw = canonical_json(record(1, "registry-value-set", payload)) + b"\n"
        self.assertLess(len(raw), 32768)
        self.reject(line(context_for(raw)), raw)
        last = line(dict(record(), timestamp="9999-12-31T23:59:59.999999Z"))
        self.reject(line(context_for(last)), last)
        self.store()

    @unittest.skipUnless(sys.platform == "linux", "Linux operator directory policy")
    def test_refuses_writable_ancestor_even_if_leaf_is_private(self):
        ancestor = self.root / "untrusted"
        ancestor.mkdir()
        ancestor.chmod(0o777)
        child = ancestor / "private"
        child.mkdir(mode=0o700)
        with self.assertRaises(EvidenceError):
            import_windows_trace(child, self.context, TRACE, context_sha256=digest(self.context))
        self.assertEqual(list(child.iterdir()), [])

    def test_manifest_inventory_rejects_mixed_collectors_and_replay_claims(self):
        sealed = self.store()
        for change in (
            {"collectors": [{"id": "windows-trace", "version": "2"}]},  # Incompatible file-create coverage.
            {"collectors": [{"id": "windows-trace", "version": "3"}]},
            {"collectors": [{"id": "windows-trace", "version": "1"}, {"id": "application-trace", "version": "1"}]},
            {"fixture": {"id": "application-guest", "sha256": "a" * 64}},
            {"replay_of": "c" * 32, "replay_source_manifest_sha256": "d" * 64},
        ):
            data = sealed.to_dict()
            data["run"].update(change)
            with self.subTest(change=change), self.assertRaises(EvidenceError):
                type(sealed).from_mapping(data)

    def reject_manifest(self, data):
        (self.run / "manifest.json").write_bytes(canonical_json(data) + b"\n")
        with self.assertRaises(EvidenceError):
            EvidenceBundle.open(self.root, RUN).verify()

    def test_rehashed_files_must_still_agree_with_each_other(self):
        sealed = self.store()
        for name, before, after in (
            ("events", b".txt", b".log"),
            ("windows-trace", b"\r\n", b" \n"),  # Same parsed observations and byte ranges.
            ("windows-context", b"a" * 64, b"b" * 64),
        ):
            with self.subTest(name=name):
                data = sealed.to_dict()
                artifacts = {a["artifact_id"]: a for a in data["artifacts"]}
                target = data["events"] if name == "events" else artifacts[name]
                path = self.run / ("events.jsonl" if name == "events" else f"artifact-{name}.raw")
                original = path.read_bytes()
                changed = original.replace(before, after, 1)
                self.assertNotEqual(original, changed)
                path.write_bytes(changed)
                target["sha256"] = digest(changed)
                self.reject_manifest(data)
                path.write_bytes(original)

    def test_offline_evidence_cannot_claim_verified_cleanup_or_completion_or_complete_coverage(self):
        sealed = self.store()
        self.reject_manifest(sealed.to_dict() | {"cleanup": "verified"})
        self.reject_manifest(sealed.to_dict() | {"exit_code": 0})
        data = sealed.to_dict()
        scope = next(entry for entry in data["coverage"] if entry["event_type"] == "file-create")
        original_end = scope["window_end"]
        scope["window_end"] = clock("02")
        self.reject_manifest(data)
        scope["window_end"] = original_end
        scope["status"] = "complete"
        self.reject_manifest(data)
        data["run"]["required_coverage"] = [{"collector_id": "windows-trace", "event_type": "file-create"}]
        (self.run / "run.json").write_bytes(canonical_json(data["run"]) + b"\n")
        self.reject_manifest(data | {"outcome": "completed", "cleanup": "verified", "exit_code": 0})
