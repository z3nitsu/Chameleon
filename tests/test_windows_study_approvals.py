# SPDX-License-Identifier: GPL-3.0-or-later
"""Reproduce a site's approval chain alongside synthetic Windows trial exports."""

from dataclasses import fields
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from chameleon.evidence_manifest import canonical_json
from chameleon.local_input import read_local_input
from chameleon.windows_guest_dispatch import DispatchRequest
from test_windows_bundle import digest
from test_windows_observation_study import CHANGE, FIRST, SECOND
import test_windows_study_exports as suite


_RUNS = (FIRST, SECOND, CHANGE)


class WindowsStudyApprovalTests(unittest.TestCase):
    render_xml = suite.WindowsStudyExportTests.render_xml
    review = suite.WindowsStudyExportTests.review

    def prepare(self, *, dispatched=_RUNS, handoffs=_RUNS):
        suite.WindowsStudyExportTests.prepare(self, dispatched=dispatched, handoffs=handoffs)
        self.base = [*self.sources, *self.exports.values()]
        self.approvals = {run: self.publish(run) for run in _RUNS}

    def publish(self, run, *, wrong=None):
        row = self.exports[run]
        trial = json.loads((Path(row[2]) / "trial.json").read_bytes())
        # Give legacy exports an otherwise matching site record, without adding a guest dispatch.
        source = trial.get("dispatch") or dict(
            trial, application_sha256=self.args[self.args.index("--windows-application") + 2],
            preflight_sha256=self.pins[run][2],
        )
        request = {field.name: source[field.name] for field in fields(DispatchRequest)}
        handoff = row[8] if row[8] != "none" else digest(b"unbacked")
        if wrong == "handoff":
            handoff = self.exports[FIRST][8]
        elif wrong:
            request[wrong] = digest(b"different")
        approval = canonical_json({
            "schema_version": 1, "kind": "windows-dispatch-approval", "request": request, "handoff_sha256": handoff,
        })
        consumed = canonical_json({
            "schema_version": 1, "kind": "windows-dispatch-consumed",
            "experiment_id": run, "approval_sha256": digest(approval),
        })
        folder = self.root / f"private-approval-{run}"
        folder.mkdir(mode=0o700, exist_ok=True)
        for name, raw in (("approval.json", approval), ("consumed.json", consumed)):
            path = folder / name
            path.write_bytes(raw)
            path.chmod(0o600)
        return ["--trial-approval", run, str(folder), digest(consumed)]

    def test_reversed_approvals_add_only_pins_without_upgrading_evidence(self):
        self.prepare()
        previous = self.review(*self.base, success=True)
        self.assertEqual(previous["schema_version"], 7)
        result = self.review(*self.base, *reversed(self.approvals.values()), success=True)
        self.assertEqual(result["schema_version"], 8)
        self.assertEqual(result["evidence_status"], "partial")
        self.assertIs(result["execution_allowed"], False)
        for field in ("containment", "cleanup", "outcome"):
            self.assertEqual(result[field], "unverified")
        for run, row in self.approvals.items():
            self.assertEqual(result["guest_exports"][run], previous["guest_exports"][run] | {
                "approval_sha256": digest((Path(row[2]) / "approval.json").read_bytes()),
                "consumption_sha256": row[3],
            })

    def test_rehashed_approval_must_match_handoff_and_dispatch_request(self):
        self.prepare()
        for wrong in ("handoff", "preflight_sha256", "invocation_sha256"):
            with self.subTest(wrong=wrong):
                changed = self.publish(CHANGE, wrong=wrong)
                self.review(*self.base, self.approvals[FIRST], self.approvals[SECOND], changed)

    def test_complete_unique_approvals_require_exact_files_and_independent_consumption_pin(self):
        self.prepare()
        first, second, changed = self.approvals.values()
        self.review(*self.base, first, second)
        self.review(*self.base, first, second, changed, first)
        self.review(*self.base, first, second, [*changed[:-1], first[3]])
        self.review(*self.sources, first, second, changed)
        (Path(changed[2]) / "private-extra").write_bytes(b"unexpected")
        self.review(*self.base, first, second, changed)

    def test_stale_consumption_pin_and_noncanonical_bytes_fail_even_with_matching_digests(self):
        self.prepare()
        first, second, changed = self.approvals.values()
        self.review(*self.base, first, second, [*changed[:-1], digest(b"unrelated pin")])
        consumed = Path(changed[2]) / "consumed.json"
        extended = consumed.read_bytes() + b"\n"
        consumed.write_bytes(extended)
        self.review(*self.base, first, second, [*changed[:-1], digest(extended)])

    def test_rehash_after_the_last_render_catches_same_size_edits_even_with_unchanged_metadata(self):
        self.prepare()
        later = Path(self.exports[CHANGE][2]) / "before.evtx"
        for name in ("approval.json", "consumed.json"):
            target = Path(self.approvals[FIRST][2]) / name
            rendered = changed = False

            def mark_render(path, **kwargs):
                nonlocal rendered
                rendered |= path == later
                return self.render_xml(path, **kwargs)

            def read(path, **kwargs):
                nonlocal changed
                raw = read_local_input(path, **kwargs)
                if path == target and rendered:
                    changed = True
                    return raw[:-1] + b"!"
                return raw

            self.render.side_effect = mark_render
            with self.subTest(name=name), patch("chameleon.windows_guest_preflight.read_local_input", read):
                self.review(*self.base, *self.approvals.values())
                self.assertTrue(changed)

    def test_replaced_approval_during_a_later_render_invalidates_the_entire_study(self):
        self.prepare()
        earlier = Path(self.approvals[FIRST][2]) / "approval.json"
        later = Path(self.exports[CHANGE][2]) / "before.evtx"
        initial = earlier.stat()

        def replace_approval(path, **kwargs):
            if path == later:
                substitute = earlier.with_suffix(".tmp")
                substitute.write_bytes(earlier.read_bytes())
                substitute.chmod(0o600)
                substitute.replace(earlier)
            return self.render_xml(path, **kwargs)

        self.render.side_effect = replace_approval
        self.review(*self.base, *self.approvals.values())
        self.assertNotEqual(earlier.stat().st_ino, initial.st_ino)

    def test_approvals_require_dispatch_and_handoff_for_every_export(self):
        for dispatched, handoffs in (((), _RUNS), ((CHANGE,), _RUNS), (_RUNS, ())):
            with self.subTest(dispatched=dispatched, handoffs=handoffs):
                self.prepare(dispatched=dispatched, handoffs=handoffs)
                self.review(*self.base, *self.approvals.values())
