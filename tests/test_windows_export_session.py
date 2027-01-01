# SPDX-License-Identifier: GPL-3.0-or-later
"""Receive two synthetic Windows exports over a single private Linux pipe."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from io import StringIO
from itertools import cycle
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon.__main__ import main
from chameleon.controller import Budget
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.host_link_identity import _identity, read_host_boot_id
from chameleon.qemu_runtime import _start_ticks
from chameleon.windows_dispatch_approval import hold_dispatch_approval
from chameleon.windows_export_channel import DIGEST_BYTES
from chameleon.windows_export_session import diagnose_guest_session, receive_guest_session, verify_guest_session
from chameleon.windows_export_writer import ExportWriter
from chameleon.windows_guest_account import account_receipt
from chameleon.windows_guest_dispatch import prepare_dispatch_request
from chameleon.windows_guest_preflight import preflight_receipt
from test_windows_bundle import digest
from test_windows_collector_profile import ARCHIVE
from test_windows_dispatch_receipt import digest as receipt_pin
from test_windows_export_frame import frame, transfer


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsExportSessionTests(unittest.TestCase):
    def setUp(self):
        self.second, self.trial, _, self.receipt = self.enterContext(transfer(after=True))
        self.binding = replace(self.second, prelaunch=None)
        self.line = self.second.prelaunch[0].read_bytes()
        self.before = frame(ARCHIVE, self.line)

    @contextmanager
    def channel(self, *, seconds=10):
        with TemporaryDirectory(prefix="private-session-") as target:
            self.folder = Path(target).resolve()
            self.budget = Budget(self.binding.trial.experiment_id, monotonic() + seconds)
            self.retained = Event()
            reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(reader, "rb", buffering=0), os.fdopen(writer, "wb", buffering=0) as sink:
                self.reader = reader
                yield sink
                self.assertFalse(os.get_blocking(reader))
                self.assertFalse(os.get_inheritable(reader))

    def receive(self, retain, *, after_pin=None, **changes):
        options = dict(reader=self.reader, destination=self.folder, binding=self.binding, budget=self.budget,
                       operator_authorized=True, retain=retain, prelaunch_retained=self.retained)
        if after_pin is None:
            return receive_guest_session(**(options | changes))

        def sender():
            self.assertTrue(self.retained.wait(4))
            after_pin()

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(sender)
            try:
                return receive_guest_session(**(options | changes))
            finally:
                future.result(timeout=5)

    @contextmanager
    def recorded(self, *, version=1):
        with self.channel() as sink:
            reader = self.reader
            pins = dict(destination=self.folder, binding=self.binding, budget=self.budget, handoff_sha256=None)
            if version == 2:
                # The reader and controller are real. Provider metadata is synthetic for offline review.
                pid = os.getpid()
                reader = ExportWriter(
                    run_id=self.budget.run_id, reader=self.reader, reader_identity=_identity(os.fstat(self.reader)),
                    provider_pid=pid + 1, provider_start_ticks=7, writer_slots=(4, 5), mount_id=11,
                    boot_id=read_host_boot_id(), controller_pid=pid,
                    controller_start_ticks=_start_ticks(Path("/proc/self/stat").read_bytes(), pid),
                )
                pins["handoff_sha256"] = reader.handoff_sha256

            def retain(phase, receipt_sha256, budget):
                pins[phase + "_receipt_sha256"] = receipt_sha256
                if phase == "trial":
                    sink.close()
                return True

            sink.write(self.before)
            result = self.receive(retain, reader=reader, after_pin=lambda: sink.write(self.trial))
            self.assertEqual(result["schema_version"], version)
            pins["session_sha256"] = digest(canonical_json(result))
            yield result, pins

    def inventory(self):
        return {p.name: (p.lstat().st_ino, p.lstat().st_ctime_ns, os.readlink(p) if p.is_symlink() else p.read_bytes())
                for p in self.folder.iterdir()}

    def prepared_args(self):
        trial = self.binding.trial
        return [
            "--study-plan", *trial.study_plan, "--experiment-id", trial.experiment_id,
            "--trial-sha256", trial.trial_sha256, "--copy-sha256", self.binding.copy_sha256,
            "--trial-files", trial.application, trial.control, trial.changed,
            "--collector", trial.collector, "--collector-config", trial.collector_config,
        ]

    def review_cli(self, args, status, result=None, *, action="verify-export-session"):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            try:
                code = main(["windows", action, *map(str, args)])
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, status, err.getvalue())
        self.assertNotIn("private-", out.getvalue() + err.getvalue())
        if status == 0:
            self.assertEqual(out.getvalue().encode(), canonical_json(result) + b"\n")
            self.assertEqual(err.getvalue(), "")
        else:
            self.assertEqual(out.getvalue(), "")
            self.assertTrue(err.getvalue())
            for value in args:
                if len(str(value)) == 64:
                    self.assertNotIn(str(value), err.getvalue())
            if status == 1:
                self.assertIs(json.loads(err.getvalue())["ok"], False)

    def test_review_cli_requires_matching_policy_and_version_specific_pins(self):
        for version in (1, 2):
            with self.subTest(version=version), self.recorded(version=version) as (result, pins):
                session = ["--session", self.folder, pins["session_sha256"]]
                handoff = ["--handoff-sha256", pins["handoff_sha256"]] if version == 2 else []
                args = [
                    *self.prepared_args(),
                    "--prelaunch-receipt-sha256", pins["prelaunch_receipt_sha256"],
                    "--trial-receipt-sha256", pins["trial_receipt_sha256"],
                ]
                policy = ["--include-registry-values"]
                valid = args + session + policy + handoff
                before = self.inventory()
                self.review_cli(valid, 0, result)
                with patch("chameleon.windows_export_session.verify_guest_session", side_effect=TimeoutError):
                    self.review_cli(valid, 1)
                self.review_cli(args + session + handoff, 1)
                self.review_cli(args + session + policy + ([] if handoff else ["--handoff-sha256", "0" * 64]), 1)
                self.review_cli(args[:-1] + ["0" * 64] + session + policy + handoff, 1)
                for duplicate in (session, args[-2:], policy, handoff):
                    if duplicate:
                        self.review_cli(valid + duplicate, 2)
                self.assertEqual(self.inventory(), before)

    def diagnose(self, **changes):
        options = dict(destination=self.folder, binding=self.binding, budget=self.budget,
                       prelaunch_receipt_sha256=digest(self.line))
        before = self.inventory()
        try:
            result = diagnose_guest_session(**(options | changes))
        finally:
            self.assertEqual(self.inventory(), before)
        self.assertEqual(result["schema_version"], 2 if changes.get("dispatch_approval") else 1)
        self.assertEqual(result["action"], "diagnose-export-session")
        self.assertIs(result["ok"], True)
        self.assertIs(result["requires_investigation"], True)
        for flag in ("session_verified", "execution_allowed", "sender_verified"):
            self.assertIs(result[flag], False)
        self.assertEqual(result["coverage_status"], "partial")
        self.assertEqual(result["prelaunch_receipt_sha256"], digest(self.line))
        self.assertEqual(result["trial_receipt_sha256"], changes.get("trial_receipt_sha256"))
        self.assertIs(result["trial_verified"], changes.get("trial_receipt_sha256") is not None)
        self.assertEqual(result["artifacts"], {
            name: {"bytes": len(raw), "sha256": digest(raw)} for name, (_, _, raw) in before.items()
        })
        return result

    def consume_approval(self, handoff):
        directory = Path(self.enterContext(TemporaryDirectory(prefix="private-approval-"))).resolve()
        trial = self.second.trial
        _, assignment = trial.verify_inputs_for_copy(self.second.copy_sha256)
        account = account_receipt(trial, assignment, self.second.copy_sha256,
                                  check_fixture_access=True, check_registry_access=True)
        preflight = receipt_pin(preflight_receipt(assignment, json.loads(self.line), receipt_pin(account),
                                                  digest(self.line)))
        reviewed = assignment["application_sha256"]
        request, _ = prepare_dispatch_request(self.second, preflight, reviewed)
        retain = Mock(return_value=True)
        with hold_dispatch_approval(
            directory=directory, binding=self.second, preflight_sha256=preflight,
            reviewed_application_sha256=reviewed, handoff_sha256=handoff, budget=self.budget,
            operator_authorized=True, retain=retain,
        ) as claim:
            self.assertIs(claim(request), True)
            approval = directory, retain.call_args.args[0], preflight, handoff
            with self.assertRaises(EvidenceError):
                self.diagnose(dispatch_approval=approval)
        return approval, request

    def test_diagnosis_of_partial_trial_can_confirm_consumption_without_dispatch(self):
        with self.channel() as sink:
            def interrupt():
                sink.write(self.trial[:32])
                sink.close()

            sink.write(self.before)
            with self.assertRaises(EvidenceError):
                self.receive(Mock(return_value=True), after_pin=interrupt)
            self.assertEqual((self.folder / "trial.bin").read_bytes(), self.trial[:32])
            approval, _ = self.consume_approval(digest(b"independent handoff"))
            directory, consumption, preflight, handoff = approval
            result = self.diagnose(dispatch_approval=approval)
            self.assertEqual(result["approval_sha256"], digest((directory / "approval.json").read_bytes()))
            self.assertEqual(result["consumption_sha256"], consumption)
            self.assertEqual(result["preflight_sha256"], preflight)
            self.assertEqual(result["handoff_sha256"], handoff)
            self.assertIs(result["dispatch_approval_consumed"], True)
            self.assertIs(result["dispatch_receipt_verified"], False)
            args = [*self.prepared_args(), "--include-registry-values", "--session", self.folder,
                    "--prelaunch-receipt-sha256", digest(self.line), "--dispatch-approval", *approval]
            self.review_cli(args, 0, result, action="diagnose-export-session")
            self.review_cli(args + args[-5:], 2, action="diagnose-export-session")
            for index in (1, 2, 3):
                wrong = list(approval)
                wrong[index] = "0" * 64
                with self.subTest(pin=index), self.assertRaises(EvidenceError):
                    self.diagnose(dispatch_approval=tuple(wrong))
            (directory / "consumed.json").unlink()
            self.review_cli(args, 1, action="diagnose-export-session")

    def test_diagnosis_rejects_ledger_replacement_during_final_input_check(self):
        with self.recorded(version=2) as (_, pins):
            (self.folder / "session.json").unlink()
            approval, _ = self.consume_approval(pins["handoff_sha256"])
            consumed = approval[0] / "consumed.json"
            expected = type(self.binding).expected
            checked_prelaunch = False
            replaced = False

            def substitute(binding):
                nonlocal checked_prelaunch, replaced
                result = expected(binding)
                if binding.prelaunch is not None:
                    checked_prelaunch = True
                elif checked_prelaunch and binding is self.binding:
                    replacement = consumed.with_suffix(".tmp")
                    replacement.write_bytes(consumed.read_bytes())
                    replacement.chmod(0o600)
                    replacement.replace(consumed)
                    replaced = True
                return result

            with patch.object(type(self.binding), "expected", substitute), self.assertRaises(EvidenceError):
                self.diagnose(dispatch_approval=approval)
            self.assertTrue(replaced)

    def test_approval_diagnosis_requires_pinned_dispatch_to_verify_trial(self):
        with self.recorded(version=2) as (_, pins):
            (self.folder / "session.json").unlink()
            approval, request = self.consume_approval(pins["handoff_sha256"])
            with self.assertRaises(EvidenceError):
                self.diagnose(dispatch_approval=approval, trial_receipt_sha256=pins["trial_receipt_sha256"])
            dispatch = dict(asdict(request), ok=True, schema_version=1, action="dispatch-windows-observation",
                            pid=8174, created_filetime="133485408009999999", exit_code=0,
                            live_verified=False, execution_allowed=False)
            trial = dict(self.receipt, schema_version=2, dispatch=dispatch, dispatch_sha256=receipt_pin(dispatch))
            line = canonical_json(trial) + b"\n"
            (self.folder / "trial.json").write_bytes(line)
            (self.folder / "trial.bin").write_bytes(frame((self.folder / "trial.evtx").read_bytes(), line))
            self.assertIs(self.diagnose(dispatch_approval=approval)["dispatch_receipt_verified"], False)
            result = self.diagnose(dispatch_approval=approval, trial_receipt_sha256=digest(line))
            self.assertIs(result["dispatch_receipt_verified"], True)

    def test_diagnosis_preserves_empty_or_partial_trial_frame_after_pipe_eof(self):
        for data in (b"", self.trial[:-1]):
            with self.subTest(size=len(data)), self.channel() as sink:
                def interrupt():
                    if data:
                        self.assertEqual(sink.write(data), len(data))
                    sink.close()

                sink.write(self.before)
                retain = Mock(return_value=True)
                with self.assertRaises(EvidenceError):
                    self.receive(retain, after_pin=interrupt)
                retain.assert_called_once_with("prelaunch", digest(self.line), self.budget)
                self.assertEqual((self.folder / "trial.bin").read_bytes(), data)
                result = self.diagnose()
                with self.assertRaises(EvidenceError):
                    self.diagnose(trial_receipt_sha256=digest(canonical_json(self.receipt) + b"\n"))
                before = self.inventory()
                args = [*self.prepared_args(), "--include-registry-values", "--session", self.folder,
                        "--prelaunch-receipt-sha256", digest(self.line)]
                self.review_cli(args, 0, result, action="diagnose-export-session")
                self.review_cli(args[:-1] + ["0" * 64], 1, action="diagnose-export-session")
                self.assertEqual(self.inventory(), before)

    def test_diagnosis_requires_independent_pin_for_complete_unpublished_trial(self):
        with self.channel() as sink:
            pins = {}

            def retain(phase, receipt_sha256, budget):
                pins[phase] = receipt_sha256
                return phase == "prelaunch"

            sink.write(self.before)
            with self.assertRaises(EvidenceError):
                self.receive(retain, after_pin=lambda: sink.write(self.trial))
            self.assertFalse((self.folder / "session.json").exists())
            self.diagnose()
            pinned = self.diagnose(trial_receipt_sha256=pins["trial"])
            args = [*self.prepared_args(), "--include-registry-values", "--session", self.folder,
                    "--prelaunch-receipt-sha256", pins["prelaunch"], "--trial-receipt-sha256", pins["trial"]]
            before = self.inventory()
            self.review_cli(args, 0, pinned, action="diagnose-export-session")
            self.review_cli(args + args[-2:], 2, action="diagnose-export-session")
            self.assertEqual(self.inventory(), before)
            with self.assertRaises(EvidenceError):
                self.diagnose(trial_receipt_sha256="0" * 64)
            (self.folder / "trial.evtx").write_bytes(b"changed")
            with self.assertRaises(EvidenceError):
                self.diagnose(trial_receipt_sha256=pins["trial"])

    def test_diagnosis_accepts_only_unpublished_prefixes_with_complete_prelaunch(self):
        with self.recorded():
            with self.assertRaises(EvidenceError):
                self.diagnose()
            (self.folder / "session.json").unlink()
            pending = self.folder / (".receipt-" + "1" * 32 + ".pending")
            pending.write_bytes(b"unfinished publication")
            pending.chmod(0o600)
            with self.assertRaises(EvidenceError):
                self.diagnose()
            pending.unlink()
            for name in ("trial.json", "trial.evtx", "trial.bin"):
                path = self.folder / name
                path.write_bytes(b"")
                self.diagnose()
                path.unlink()
            self.diagnose()
            with self.assertRaises(EvidenceError):
                self.diagnose(prelaunch_receipt_sha256="0" * 64)
            with self.assertRaises(TimeoutError):
                self.diagnose(budget=Budget(self.budget.run_id, monotonic() - 1))
            (self.folder / "before.evtx").write_bytes(b"changed")
            with self.assertRaises(EvidenceError):
                self.diagnose()
            (self.folder / "before.evtx").write_bytes(ARCHIVE)
            (self.folder / "before.json").unlink()
            with self.assertRaises(EvidenceError):
                self.diagnose()

    def test_diagnosis_refuses_busy_unsafe_unordered_or_unexpected_evidence(self):
        import fcntl

        with self.channel() as sink:
            sink.write(self.before)
            with self.assertRaises(EvidenceError):
                self.receive(Mock(return_value=False))
            self.diagnose()
            fd = os.open(self.folder, os.O_DIRECTORY | os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(EvidenceError):
                    self.diagnose()
            finally:
                os.close(fd)
            for name, mode in (("extra", 0o600), ("trial.evtx", 0o600), ("trial.bin", 0o644)):
                with self.subTest(name=name):
                    path = self.folder / name
                    path.write_bytes(b"partial")
                    path.chmod(mode)
                    with self.assertRaises(EvidenceError):
                        self.diagnose()
                    path.unlink()
            for name in ("trial.bin", "trial.evtx"):
                path = self.folder / name
                path.touch(mode=0o600)
            with self.assertRaises(EvidenceError):
                self.diagnose()

    def test_review_reproduces_both_sessions_only_with_the_independent_pins(self):
        for version in (1, 2):
            with self.subTest(version=version), self.recorded(version=version) as (result, pins):
                before = self.inventory()
                self.assertEqual(verify_guest_session(**pins), result)
                for name in ("session_sha256", "prelaunch_receipt_sha256", "trial_receipt_sha256", "handoff_sha256"):
                    for wrong in ("0" * 64, None):
                        if pins[name] == wrong:
                            continue
                        with self.subTest(pin=name, missing=wrong is None), self.assertRaises(EvidenceError):
                            verify_guest_session(**(pins | {name: wrong}))
                with self.assertRaises(EvidenceError):
                    verify_guest_session(**(pins | {"binding": replace(self.binding, copy_sha256="0" * 64)}))
                with self.assertRaises(TimeoutError):
                    verify_guest_session(**(pins | {"budget": Budget(self.budget.run_id, monotonic() - 1)}))
                self.assertEqual(self.inventory(), before)

    def test_review_rejects_altered_artifacts_even_if_the_session_is_rehashed(self):
        with self.recorded() as (result, pins):
            originals = {p.name: p.read_bytes() for p in self.folder.iterdir()}
            for name in result["artifacts"]:
                with self.subTest(artifact=name):
                    path = self.folder / name
                    raw = originals[name]
                    changed = bytes([raw[0] ^ 1]) + raw[1:]
                    path.write_bytes(changed)
                    artifacts = result["artifacts"] | {name: {"bytes": len(changed), "sha256": digest(changed)}}
                    record = canonical_json(result | {"artifacts": artifacts})
                    (self.folder / "session.json").write_bytes(record)
                    before = self.inventory()
                    with self.assertRaises(EvidenceError):
                        verify_guest_session(**(pins | {"session_sha256": digest(record)}))
                    self.assertEqual(self.inventory(), before)
                    path.write_bytes(raw)

    def test_review_rejects_new_claims_and_same_content_replacement_during_readback(self):
        with self.recorded(version=2) as (result, pins):
            path = self.folder / "session.json"
            original = path.read_bytes()
            for raw in (canonical_json(result | {"sender_verified": True}), original + b"\n"):
                path.write_bytes(raw)
                with self.assertRaises(EvidenceError):
                    verify_guest_session(**(pins | {"session_sha256": digest(raw)}))
            path.write_bytes(original)

            def replace_session(value):
                if value.get("kind") == "windows-export-session":
                    other = self.folder / "replacement"
                    other.write_bytes(original)
                    other.chmod(0o600)
                    other.replace(path)
                return canonical_json(value)

            previous = path.stat().st_ino
            with patch("chameleon.windows_export_session.canonical_json", side_effect=replace_session):
                with self.assertRaises(EvidenceError):
                    verify_guest_session(**pins)
            self.assertNotEqual(path.stat().st_ino, previous)
            self.assertEqual(path.read_bytes(), original)

    def test_review_preserves_incomplete_busy_or_aliased_evidence(self):
        import fcntl

        for fault in ("missing", "extra", "symlink", "hardlink", "busy"):
            with self.subTest(fault=fault), self.recorded() as (_, pins), ExitStack() as stack:
                path = self.folder / "trial.evtx"
                other = Path(stack.enter_context(TemporaryDirectory())) / "other"
                if fault == "extra":
                    (self.folder / "extra").write_bytes(b"unrecognized")
                elif fault == "hardlink":
                    os.link(path, other)
                elif fault == "busy":
                    fd = os.open(self.folder, os.O_DIRECTORY | os.O_RDONLY)
                    stack.callback(os.close, fd)
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                else:
                    path.rename(other)
                    if fault == "symlink":
                        path.symlink_to(other)
                before = self.inventory()
                with self.assertRaises(EvidenceError):
                    verify_guest_session(**pins)
                self.assertEqual(self.inventory(), before)

    def test_split_binary_frames_are_synced_and_retained_in_order_before_eof(self):
        # Neither binary region is line-delimited. This synthetic archive gives the trailer an LF too.
        archive = b"bin\nary\x00\r"
        line = canonical_json(self.receipt | {"source_trace_sha256": digest(archive)}) + b"\n"
        trial = frame(archive, line)
        self.assertIn(b"\n", trial[-DIGEST_BYTES:])
        expected = {"before.bin": self.before, "before.evtx": ARCHIVE, "before.json": self.line}
        phases = []
        synced = []
        read, fsync = os.read, os.fsync
        widths = cycle((1, 12, 3, 109, 7, 31))

        def sync(fd):
            fsync(fd)
            synced.append(os.fstat(fd).st_ino)

        def fragments(fd, count):
            if os.path.samestat(os.fstat(fd), os.fstat(self.reader)):
                count = min(count, next(widths))
            return read(fd, count)

        def write(data):
            for part in (data[:2], data[2:13], data[13:-29], data[-29:-1], data[-1:]):
                self.assertEqual(sink.write(part), len(part))

        def retain(phase, receipt_sha256, budget):
            self.assertIs(budget, self.budget)
            self.assertFalse(sink.closed)
            with self.assertRaises(BlockingIOError):
                read(self.reader, 1)
            self.assertEqual(phase, ("prelaunch", "trial")[len(phases)])
            phases.append(phase)
            if phase == "trial":
                expected.update({"trial.bin": trial, "trial.evtx": archive, "trial.json": line})
            self.assertEqual(receipt_sha256, digest(self.line if phase == "prelaunch" else line))
            self.assertEqual({p.name: p.read_bytes() for p in self.folder.iterdir()}, expected)
            self.assertEqual(synced[-1], self.folder.stat().st_ino)
            for path in self.folder.iterdir():
                self.assertIn(path.stat().st_ino, synced[:-1])
            self.assertEqual(self.retained.is_set(), phase == "trial")
            if phase == "trial":
                sink.close()
            return True

        with self.channel() as sink:
            write(self.before)
            with patch.object(os, "read", side_effect=fragments), patch.object(os, "fsync", side_effect=sync):
                result = self.receive(retain, after_pin=lambda: write(trial))
            self.assertEqual(read(self.reader, 1), b"")
            self.assertEqual(phases, ["prelaunch", "trial"])
            self.assertIs(result["ok"], True)
            self.assertEqual(result["kind"], "windows-export-session")
            self.assertEqual(result["schema_version"], 1)
            self.assertNotIn("handoff_sha256", result)
            self.assertEqual(result["coverage_status"], "partial")
            self.assertEqual(result["prelaunch_receipt_sha256"], digest(self.line))
            self.assertEqual(result["trial_receipt_sha256"], digest(line))
            self.assertEqual(result["artifacts"], {
                name: {"bytes": len(raw), "sha256": digest(raw)} for name, raw in expected.items()
            })
            for key in ("live_verified", "execution_allowed", "guest_started", "archive_rendered", "sender_verified"):
                self.assertIs(result[key], False)
            expected["session.json"] = canonical_json(result)
            self.assertEqual({p.name: p.read_bytes() for p in self.folder.iterdir()}, expected)
            self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in self.folder.iterdir()))

    def test_authorization_binding_and_retainer_checked_before_consumption(self):
        stale = Event()
        stale.set()
        for changes in ({"operator_authorized": 1}, {"binding": self.second}, {"retain": None},
                        {"prelaunch_retained": stale}):
            with self.subTest(fields=list(changes)), self.channel() as sink:
                sink.write(self.before)
                callback = Mock()
                with self.assertRaises(EvidenceError):
                    self.receive(**({"retain": callback} | changes))
                callback.assert_not_called()
                self.assertEqual(os.read(self.reader, len(self.before)), self.before)
                self.assertEqual(list(self.folder.iterdir()), [])

    def test_premature_eof_or_coalesced_trial_prevents_first_retention(self):
        for data in (self.before[:-1], self.before, self.before + self.trial):
            with self.subTest(size=len(data)), self.channel() as sink:
                self.assertEqual(sink.write(data), len(data))
                if len(data) <= len(self.before):
                    sink.close()
                callback = Mock(return_value=True)
                with self.assertRaises(EvidenceError):
                    self.receive(callback)
                callback.assert_not_called()
                self.assertFalse((self.folder / "session.json").exists())

    def test_trial_bytes_or_eof_during_retention_cannot_signal_a_ready_prelaunch(self):
        for close in (True, False):
            with self.subTest(close=close), self.channel() as sink:
                sink.write(self.before)

                def retain(phase, receipt_sha256, budget):
                    self.assertEqual(phase, "prelaunch")
                    if close:
                        sink.close()
                    else:
                        sink.write(self.trial)
                    return True

                with self.assertRaises(EvidenceError):
                    self.receive(retain)
                self.assertFalse(self.retained.is_set())
                self.assertFalse((self.folder / "session.json").exists())

    def test_each_retention_requires_exact_true_and_unchanged_receipts(self):
        for target in ("prelaunch", "trial"):
            for fault in ("refuse", "truthy", "tamper"):
                with self.subTest(phase=target, fault=fault), self.channel() as sink:
                    sink.write(self.before)
                    phases = []

                    def retain(phase, receipt_sha256, budget):
                        phases.append(phase)
                        if phase == target and fault != "tamper":
                            return False if fault == "refuse" else 1
                        if phase == target:
                            path = self.folder / ("before.json" if phase == "prelaunch" else "trial.json")
                            path.write_bytes(b"!" + path.read_bytes()[1:])
                        if phase == "trial":
                            sink.close()
                        return True

                    with self.assertRaises(EvidenceError):
                        self.receive(retain, after_pin=(lambda: sink.write(self.trial)) if target == "trial" else None)
                    self.assertEqual(phases, ["prelaunch"] if target == "prelaunch" else ["prelaunch", "trial"])
                    self.assertFalse((self.folder / "session.json").exists())
                    self.assertEqual((self.folder / "before.bin").read_bytes(), self.before)

    def test_no_publication_when_eof_is_missing_or_extra_bytes_follow_retention(self):
        for trailing in (False, True):
            with self.subTest(trailing=trailing), self.channel(seconds=10 if trailing else 1) as sink:
                sink.write(self.before)
                phases = []

                def retain(phase, receipt_sha256, budget):
                    phases.append(phase)
                    if phase == "trial" and trailing:
                        sink.write(b"x")
                        sink.close()
                    return True

                with self.assertRaises(EvidenceError if trailing else TimeoutError):
                    self.receive(retain, after_pin=lambda: sink.write(self.trial))
                self.assertEqual(phases, ["prelaunch", "trial"])
                self.assertEqual((self.folder / "trial.bin").read_bytes(), self.trial)
                self.assertFalse((self.folder / "session.json").exists())
