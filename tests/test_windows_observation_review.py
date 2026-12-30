# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only CLI review of synthetic, pinned observation fixture evidence."""

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from itertools import product
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.__main__ import main
from chameleon.evidence_manifest import canonical_json
from chameleon.windows_bundle import import_windows_trace
from test_windows_application import pe_image
from test_windows_bundle import digest
from test_windows_observation import CHANGED, CONTROL, FOLDER, SID
from test_windows_sysmon import sysmon_context, sysmon_event, sysmon_trace
from test_windows_trace import RUN, line


IMAGE = FOLDER + r"\windows_observation.exe"
KEY = rf"HKU\{SID}\Software\ChameleonFixtureProbe"
UDP = dict(Protocol="udp", SourceIp="127.0.0.1", SourcePort="54321",
           DestinationIp="127.0.0.1", DestinationPort="43172")


def event(kind, number, **fields):
    return sysmon_event(kind, number, Image=IMAGE, **fields)


class WindowsObservationReviewTests(unittest.TestCase):
    def prepare(self, condition="control", *, directory=FOLDER + "\\", view="64-bit", changes=None, subsystem=3):
        self.condition = condition
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-review-"))).resolve()
        image = self.root / "private-app.exe"
        image.write_bytes(pe_image(subsystem))
        pin = digest(image.read_bytes())
        command = f'"{IMAGE}" --{condition}'
        launch = self.root / "private-launch.json"
        launch.write_bytes(line(dict(schema_version=1, application_sha256=pin, image=IMAGE,
                                     command_line=command, current_directory=directory)))
        rows = {
            1: event(1, 1, Hashes="SHA256=" + pin, CommandLine=command, CurrentDirectory=directory),
            2: event(11, 2, TargetFilename=CONTROL),
            3: event(26, 3, TargetFilename=CONTROL),
            4: event(12, 4, TargetObject=KEY),
            5: event(3, 5, **UDP),
            9: event(5, 9),
        }
        if condition == "changed":
            rows[7] = event(11, 7, TargetFilename=CHANGED)
            rows[8] = event(23, 8, TargetFilename=CHANGED)
        rows.update(changes or {})
        self.records = {n: rows[n] for n in sorted(rows) if rows[n] is not None}
        self.trace = sysmon_trace(*self.records.values())
        views = {"4": view} if 4 in self.records else {}
        context = line(sysmon_context(self.trace, application_sha256=pin, registry_views=views))
        sealed = import_windows_trace(self.root, context, self.trace, context_sha256=digest(context))
        self.args = [
            "evidence", "review-windows-observation", str(self.root), RUN, "--manifest-sha256", sealed.sha256,
            "--windows-application", str(image), pin, "--windows-invocation", str(launch), digest(launch.read_bytes()),
            "--condition", condition, "--user-sid-sha256", digest(SID.encode("ascii")),
        ]

    def snapshot(self):
        return {p: p.read_bytes() if p.is_file() else None for p in self.root.rglob("*")}

    def review(self, expected=0, *, replace=None):
        before = self.snapshot()
        args = self.args.copy()
        if replace:
            option, offset, value = replace
            args[args.index(option) + offset] = value
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(args)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(code, expected, err.getvalue())
        self.assertEqual((out if expected else err).getvalue(), "")
        raw = (err if expected else out).getvalue()
        for private in ("private-", "ChameleonFixture", SID):
            self.assertNotIn(private, raw)
        result = json.loads(raw)
        self.assertIs(result["ok"], expected == 0)
        if not expected:
            self.assertEqual(result["condition"], self.condition)
            self.assertEqual(result["evidence_status"], "partial")
            self.assertEqual((result["outcome"], result["cleanup"]), ("unverified", "unverified"))
            self.assertEqual(result["containment"], "unverified")
            self.assertIs(result["execution_allowed"], False)
        return result

    def test_matching_profiles_keep_exact_ranges_and_unverified_status(self):
        for condition in ("control", "changed"):
            with self.subTest(condition=condition):
                operations = ["process-start", "control-create-or-overwrite", "control-delete",
                              "registry-key-create", "loopback-attempt"]
                extra = {}
                if condition == "changed":
                    extra[6] = event(3, 6, Initiated="false", **UDP)
                    operations.extend(["loopback-inbound", "changed-create-or-overwrite", "changed-delete"])
                self.prepare(condition, changes=extra)
                result = self.review()
                self.assertEqual(result["profile_status"], "matching")
                self.assertEqual((result["missing"], result["unexpected"]), ([], []))
                self.assertEqual(result["observations"], [
                    {"operation": op, "event_id": f"windows-{n}", "raw_ref": {
                        "artifact_id": "windows-trace", "offset": self.trace.index(row), "length": len(row),
                    }}
                    for op, (n, row) in zip(operations + ["process-exit"], self.records.items(), strict=True)
                ])

    def test_cli_bytes_are_portable_for_both_fixture_conditions(self):
        # Each receipt commits to the sealed manifest, including its event log and artifact digests.
        pins = {
            "control": "d5a16cb19befaca603f0b1de01fc5ca95161ebe7590b90a776ad4dcec51278a1",
            "changed": "907fa412d85617c6beb79536d945ca1ccde4fb2d08fe0622cb35d7aa043c2250",
        }
        for condition, pin in pins.items():
            with self.subTest(condition=condition):
                extra = {6: event(3, 6, Initiated="false", **UDP)} if condition == "changed" else {}
                self.prepare(condition, changes=extra)
                expected = self.review()
                self.assertEqual(expected["manifest_sha256"], digest((self.root / RUN / "manifest.json").read_bytes()))
                response = subprocess.run(
                    [sys.executable, "-B", "-m", "chameleon", *self.args], cwd=Path(__file__).resolve().parents[1],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=45,
                )
                self.assertEqual((response.returncode, response.stderr), (0, b""))
                self.assertEqual(response.stdout, canonical_json(expected) + b"\n")
                self.assertEqual(digest(response.stdout), pin)

    def test_missing_observations_leave_changed_profile_incomplete(self):
        self.prepare("changed", changes={5: None, 7: None, 8: None, 9: None})
        result = self.review()
        self.assertEqual(result["profile_status"], "incomplete")
        self.assertEqual(result["unexpected"], [])
        self.assertCountEqual(result["missing"], [
            "loopback-attempt", "changed-create-or-overwrite", "changed-delete", "process-exit",
        ])

    def test_conflicts_take_precedence_over_missing_observations(self):
        self.prepare(view="32-bit", changes={
            5: event(3, 5, **(UDP | {"SourceIp": "192.0.2.1"})),
            7: event(11, 7, TargetFilename=CHANGED),
        })
        result = self.review()
        self.assertEqual(result["profile_status"], "divergent")
        self.assertCountEqual(result["unexpected"], ["windows-4", "windows-5", "windows-7"])
        self.assertCountEqual(result["missing"], ["registry-key-create", "loopback-attempt"])

    def test_duplicate_record_is_unexpected(self):
        self.prepare(changes={6: event(3, 6, **UDP)})
        result = self.review()
        self.assertEqual(result["profile_status"], "divergent")
        self.assertEqual(result["unexpected"], ["windows-6"])
        self.assertEqual(result["missing"], [])

    def test_deletion_conflicts_preserve_the_observed_operation_and_reference(self):
        conflicts = (
            {"Hashes": "SHA256=" + digest(b"")},
            {"IsExecutable": "true", "Hashes": "SHA256=" + digest(b"Chameleon\n")},
            {"IsExecutable": "true"},
        )
        deletions = ((26, 3, CONTROL), (23, 8, CHANGED))
        for (kind, number, path), fields in product(deletions, conflicts):
            with self.subTest(kind=kind, fields=fields):
                deletion = event(kind, number, TargetFilename=path, **fields)
                self.prepare("changed", changes={number: deletion})
                result = self.review()
                self.assertEqual(result["profile_status"], "divergent")
                self.assertEqual(result["unexpected"], [f"windows-{number}"])
                self.assertEqual(result["missing"], [])
                row, = (r for r in result["observations"] if r["event_id"] == f"windows-{number}")
                self.assertEqual(row["operation"], "control-delete" if number == 3 else "changed-delete")
                ref = row["raw_ref"]
                self.assertEqual(self.trace[ref["offset"]:ref["offset"] + ref["length"]], deletion)
                if "Hashes" in fields:
                    self.assertNotIn(fields["Hashes"].split("=")[1], json.dumps(result))

    def test_optional_deletion_executable_flag_must_be_boolean_text(self):
        for kind in (23, 26):
            for fields, status in (({}, 0), ({"IsExecutable": "false"}, 0), ({"IsExecutable": "private-bad"}, 1)):
                with self.subTest(kind=kind, fields=fields):
                    self.prepare(changes={3: event(kind, 3, TargetFilename=CONTROL, **fields)})
                    result = self.review(status)
                    if not status:
                        self.assertEqual(result["profile_status"], "matching")

    def test_deletion_hashes_allow_matching_sha256_or_unavailable_digest(self):
        marker = digest(b"Chameleon\n").upper()
        for hashes in ("MD5=" + "A" * 32 + ",sha256=" + marker, "SHA1=" + "A" * 40, "-", ""):
            with self.subTest(hashes=hashes):
                self.prepare(changes={3: event(23, 3, TargetFilename=CONTROL, Hashes=hashes)})
                self.assertEqual(self.review()["profile_status"], "matching")

    def test_malformed_or_duplicate_deletion_hashes_fail_review(self):
        value = "SHA256=" + digest(b"Chameleon\n")
        for hashes in ("SHA256=private-data", value + "," + value.lower(), value + ","):
            with self.subTest(hashes=hashes):
                self.prepare(changes={3: event(26, 3, TargetFilename=CONTROL, Hashes=hashes)})
                self.review(1)

    def test_inbound_or_partial_attempt_cannot_replace_the_original_outbound_endpoints(self):
        receive = event(3, 6, Initiated="false", **UDP)
        for missing in ("SourceIp", "SourcePort"):
            with self.subTest(missing=missing):
                partial = event(3, 5, **(UDP | {missing: None}))
                self.prepare(changes={5: partial, 6: receive})
                result = self.review()
                self.assertEqual(result["profile_status"], "incomplete")
                self.assertEqual(result["missing"], ["loopback-attempt"])
                self.assertEqual(result["observations"][4]["operation"], "unresolved-attempt")
        self.prepare(changes={5: None, 6: receive})
        self.assertEqual(self.review()["missing"], ["loopback-attempt"])
        self.prepare(changes={6: event(3, 6, **(UDP | {"SourcePort": None}))})
        self.assertEqual(self.review()["unexpected"], ["windows-6"])

    def test_mismatched_sender_ports_flag_both_records_even_when_the_address_is_missing(self):
        receive = event(3, 6, Initiated="false", **(UDP | {"SourcePort": "54322"}))
        for address in ("127.0.0.1", None):
            with self.subTest(address=address):
                self.prepare(changes={5: event(3, 5, **(UDP | {"SourceIp": address})), 6: receive})
                result = self.review()
                self.assertEqual(result["profile_status"], "divergent")
                self.assertEqual(result["unexpected"], ["windows-5", "windows-6"])

    def test_invalid_or_unrelated_endpoints_cannot_match(self):
        for fields in (
            {"SourcePort": "0"}, {"SourcePort": "43172"}, {"SourcePort": "65536"},
            {"DestinationPort": "43173"}, {"SourceIsIpv6": "true"}, {"Protocol": "tcp"},
            {"DestinationIp": "192.0.2.10"},
        ):
            with self.subTest(fields=fields):
                self.prepare(changes={5: event(3, 5, **(UDP | fields))})
                result = self.review()
                self.assertEqual(result["unexpected"], ["windows-5"])
                self.assertEqual(result["missing"], ["loopback-attempt"])

    def test_unrelated_paths_and_delete_operations_cannot_supply_missing_events(self):
        self.prepare(changes={
            2: event(11, 2, TargetFilename=r"D:\ChameleonFixture\chameleon-control.tmp"),
            4: event(12, 4, TargetObject=KEY, EventType="DeleteKey"),
        })
        result = self.review()
        self.assertEqual(result["unexpected"], ["windows-2", "windows-4"])
        self.assertEqual(result["missing"], ["control-create-or-overwrite", "registry-key-create"])
        self.prepare(changes={4: None})
        self.assertEqual(self.review()["missing"], ["registry-key-create"])

    def test_wrong_user_cannot_satisfy_registry_observation(self):
        self.prepare()
        result = self.review(replace=("--user-sid-sha256", 1, digest((SID + "0").encode("ascii"))))
        self.assertEqual(result["profile_status"], "divergent")
        self.assertEqual(result["unexpected"], ["windows-4"])
        self.assertEqual(result["missing"], ["registry-key-create"])

    def test_independent_pins_and_fixture_launch_are_required(self):
        self.prepare()
        for option, offset in (("--manifest-sha256", 1), ("--windows-application", 2), ("--windows-invocation", 2)):
            with self.subTest(option=option):
                self.review(expected=1, replace=(option, offset, "0" * 64))
        self.review(expected=1, replace=("--condition", 1, "changed"))
        self.review(expected=1, replace=("--user-sid-sha256", 1, "private-bad"))
        self.prepare(subsystem=2)
        self.review(expected=1)
        self.prepare(directory="C:\\private-wrong\\")
        self.review(expected=1)

    def test_tampering_with_the_tail_refuses_the_entire_review(self):
        self.prepare()
        path = self.root / RUN / "artifact-windows-trace.raw"
        path.write_bytes(self.trace.replace(b"<EventID>5<", b"<EventID>3<"))
        self.review(expected=1)

    def test_syntax_errors_omit_private_inputs(self):
        self.prepare()
        for extra in (["--condition", "control"], ["--user-sid-sha256", SID], ["--user-sid", SID]):
            err = StringIO()
            with redirect_stderr(err), self.assertRaises(SystemExit) as caught:
                main(self.args + extra)
            self.assertEqual(caught.exception.code, 2)
            self.assertNotIn(SID, err.getvalue())
            self.assertNotIn("private-", err.getvalue())
