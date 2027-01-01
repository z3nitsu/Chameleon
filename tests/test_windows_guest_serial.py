# SPDX-License-Identifier: GPL-3.0-or-later
"""Round-trip Win32 serial structures and binary output using only a simulated kernel32."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes
from dataclasses import replace
import sys
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon import windows_guest_serial as serial
from chameleon.evidence_manifest import EvidenceError, canonical_json
from chameleon.windows_export_frame import ExportBinding
from chameleon.windows_guest_account import account_receipt
from chameleon.windows_guest_preflight import preflight_receipt
from chameleon.windows_serial_export import _wire_seconds, open_com1_export
from chameleon.windows_study_trial import StudyTrialPin
from test_windows_bundle import digest
from test_windows_collector_profile import ARCHIVE
from test_windows_export_channel import prelaunch, prepared
from test_windows_export_frame import inspect
from test_windows_observation_study import FIRST


@unittest.skipUnless(sys.platform == "win32" and ctypes.sizeof(ctypes.c_void_p) == 8, "Windows DLL binding only")
class WindowsSerialBindings(unittest.TestCase):
    def test_bind_kernel_without_querying_or_opening_a_device(self):
        kernel = serial._kernel32()
        self.assertEqual(kernel.WriteFile.argtypes[3], ctypes.POINTER(ctypes.c_uint32))
        self.assertEqual(kernel.CreateFileW.restype, ctypes.c_void_p)
        self.assertEqual(kernel.SetCommState.argtypes[1], ctypes.POINTER(serial._DCB))


class WindowsGuestSerialTests(unittest.TestCase):
    def setUp(self):
        self.api = Mock(spec_set=(
            "QueryDosDeviceW", "CreateFileW", "GetFileType", "GetHandleInformation",
            "GetCommState", "SetCommState", "GetCommTimeouts", "SetCommTimeouts",
            "ClearCommError", "WriteFile", "CloseHandle",
        ))
        self.enterContext(patch.object(serial, "_kernel32", return_value=self.api))
        self.mapping = r"\Device\Serial0" + "\0\0"
        self.api.QueryDosDeviceW.side_effect = self.query
        self.api.CreateFileW.return_value = 101
        self.api.GetFileType.return_value = 2
        self.api.GetHandleInformation.side_effect = self.handle_info
        self.api.GetCommState.side_effect = self.get
        self.api.SetCommState.side_effect = self.put
        self.api.GetCommTimeouts.side_effect = self.get
        self.api.SetCommTimeouts.side_effect = self.put
        self.api.ClearCommError.side_effect = self.status
        self.api.WriteFile.side_effect = self.write
        self.api.CloseHandle.return_value = 1
        self.handle_flags = self.errors = 0
        self.settings = {
            serial._DCB: serial._DCB(DCBlength=28, BaudRate=9600, ByteSize=7, Parity=2, StopBits=2),
            serial._Timeouts: serial._Timeouts(), serial._Status: serial._Status(),
        }
        self.writes = []
        self.count = None

    def query(self, name, buffer, size):
        self.assertEqual(name, "COM1")
        self.assertLessEqual(len(self.mapping), size)
        for index, char in enumerate(self.mapping):
            buffer[index] = char
        return len(self.mapping)

    def handle_info(self, handle, flags):
        self.assertEqual(handle, 101)
        self.assertEqual(ctypes.sizeof(flags._obj), 4)
        flags._obj.value = self.handle_flags
        return 1

    def get(self, handle, output):
        self.assertEqual(handle, 101)
        value = self.settings[type(output._obj)]
        ctypes.memmove(output, ctypes.byref(value), ctypes.sizeof(value))
        return 1

    def put(self, handle, source):
        self.assertEqual(handle, 101)
        kind = type(source._obj)
        self.settings[kind] = kind.from_buffer_copy(source._obj)
        return 1

    def status(self, handle, errors, output):
        self.assertEqual(ctypes.sizeof(errors._obj), 4)
        errors._obj.value = self.errors
        return self.get(handle, output)

    def write(self, handle, data, size, written, overlapped):
        self.assertEqual((handle, overlapped), (101, None))
        self.assertTrue(0 < size <= 4096)
        self.assertEqual(ctypes.sizeof(written._obj), 4)
        timeout = self.settings[serial._Timeouts]
        self.assertEqual(timeout.WriteTotalTimeoutMultiplier, 0)
        self.assertTrue(1 <= timeout.WriteTotalTimeoutConstant <= 1000)
        self.writes.append(ctypes.string_at(data, size))
        written._obj.value = size if self.count is None else self.count
        return 1

    @contextmanager
    def inputs(self, archive=ARCHIVE):
        with patch.object(prelaunch, "_ARCHIVE", archive), prepared() as (case, _, path, _):
            trial = StudyTrialPin(
                study_plan=case.study, experiment_id=FIRST, trial_sha256=case.pin,
                application=case.app, control=case.control, changed=case.changed,
                collector=case.exe, collector_config=case.config,
            )
            yield path, dict(
                trial=trial, copy_sha256=case.copy, computer="LAB.example",
                running_collector=("Sysmon", case.exe), include_registry_values=True, operator_authorized=True,
            )

    def test_both_export_frames_use_one_mocked_port_and_match_independent_pins(self):
        stream = bytearray()

        def partial(handle, data, size, written, overlapped):
            self.count = min(9, size)
            self.write(handle, data, size, written, overlapped)
            stream.extend(self.writes[-1][:self.count])
            return 1

        self.api.WriteFile.side_effect = partial
        with self.inputs() as (source, inputs):
            first = ExportBinding(trial=inputs["trial"], copy_sha256=inputs["copy_sha256"], include_registry_values=True)
            with open_com1_export(**inputs) as sender:
                self.api.CreateFileW.assert_not_called()
                before = sender.prelaunch(source.parent)
                boundary = len(stream)
                line = canonical_json(before) + b"\n"
                self.assertEqual(inspect(bytes(stream), first), (len(ARCHIVE), digest(ARCHIVE), line))
                self.api.CloseHandle.assert_not_called()
                with prepared(after=True) as (case, _, target, archive):
                    case.export = source
                    after = sender.after_trial(target.parent)
                    self.assertEqual(target.read_bytes(), archive)
                receipt = source.parent.parent / "line.json"
                receipt.write_bytes(line)
                second = replace(first, prelaunch=(receipt, digest(line)))
                self.assertEqual(inspect(bytes(stream[boundary:]), second),
                                 (len(archive), digest(archive), canonical_json(after) + b"\n"))
                self.assertIs(after["execution_allowed"], False)
                self.assertIs(after["live_verified"], False)
                with self.assertRaises(EvidenceError):
                    sender.after_trial(source.parent)
            self.api.CreateFileW.assert_called_once()
            self.api.CloseHandle.assert_called_once_with(101)
            with self.assertRaises(EvidenceError):
                sender.prelaunch(source.parent)

    def test_second_frame_preserves_the_exact_dispatch_and_refuses_an_unrelated_pid(self):
        for pid, pinned in ((42, False), (43, False), (42, True), (43, True)):
            self.writes.clear()
            with self.inputs() as (source, options), open_com1_export(**options) as sender:
                before = sender.prelaunch(source.parent)
                first = canonical_json(before) + b"\n"
                trial, copy = options["trial"], options["copy_sha256"]
                _, assignment = trial.verify_inputs_for_copy(copy)
                account = account_receipt(
                    trial, assignment, copy, check_fixture_access=True, check_registry_access=True,
                )
                review = preflight_receipt(assignment, before, digest(canonical_json(account) + b"\n"), digest(first))
                dispatch = canonical_json({
                    "ok": True, "schema_version": 1, "action": "dispatch-windows-observation",
                    "experiment_id": FIRST, "condition": "control", "pid": pid, "exit_code": 0,
                    "created_filetime": "134412156001259999", "plan_sha256": trial.study_plan[1],
                    "trial_sha256": trial.trial_sha256, "copy_sha256": copy,
                    "preflight_sha256": digest(canonical_json(review) + b"\n"),
                    "prelaunch_receipt_sha256": digest(first), "invocation_sha256": assignment["invocation_sha256"],
                    "application_sha256": assignment["application_sha256"],
                    "live_verified": False, "execution_allowed": False,
                }) + b"\n"
                receipt = source.parent.parent / "dispatch.json"
                receipt.write_bytes(dispatch)
                report = {"dispatch_receipt": (receipt, digest(dispatch))} if pinned else {"dispatch": dispatch}
                writes = len(self.writes)
                with prepared(after=True) as (case, _, target, archive):
                    case.export = source
                    if pid == 43:
                        with self.assertRaises(EvidenceError):
                            sender.after_trial(target.parent, **report)
                        self.assertEqual(len(self.writes), writes)
                        self.assertEqual(target.read_bytes(), archive)
                        continue
                    result = sender.after_trial(target.parent, **report)
                    self.assertEqual(result["schema_version"], 2)
                    self.assertEqual(result["dispatch_sha256"], digest(dispatch))
                    self.assertEqual(canonical_json(result["dispatch"]) + b"\n", dispatch)
                    path = source.parent.parent / "first.json"
                    path.write_bytes(first)
                    binding = ExportBinding(trial=trial, copy_sha256=copy, prelaunch=(path, digest(first)),
                                            include_registry_values=True)
                    self.assertEqual(inspect(b"".join(self.writes[writes:]), binding),
                                     (len(archive), digest(archive), canonical_json(result) + b"\n"))

    def test_ambiguous_or_unpinned_dispatch_file_spends_the_second_export_without_writing(self):
        for mode in ("both", "wrong-digest", "missing", "invalid-pair"):
            with self.subTest(mode=mode), self.inputs() as (source, inputs), open_com1_export(**inputs) as sender:
                sender.prelaunch(source.parent)
                writes = len(self.writes)
                data = b'{}\n'
                path = source.parent.parent / "dispatch.json"
                if mode != "missing":
                    path.write_bytes(data)
                pin = "0" * 64 if mode == "wrong-digest" else digest(data)
                options = {"dispatch_receipt": (path,) if mode == "invalid-pair" else (path, pin)}
                if mode == "both":
                    options["dispatch"] = data
                with patch("chameleon.windows_serial_export.compare_guest_prelaunch") as sample:
                    with self.assertRaises(EvidenceError):
                        sender.after_trial(source.parent, **options)
                    with self.assertRaises(EvidenceError):
                        sender.after_trial(source.parent)
                    sample.assert_not_called()
                self.assertEqual(len(self.writes), writes)

    def test_reading_the_dispatch_file_counts_toward_the_second_export_deadline(self):
        with self.inputs() as (source, inputs), open_com1_export(**inputs) as sender:
            sender.prelaunch(source.parent)
            receipt = source.parent.parent / "dispatch.json"
            receipt.write_bytes(b"{}\n")
            writes = len(self.writes)
            with patch("chameleon.windows_serial_export.monotonic", side_effect=(10, 100)), patch(
                "chameleon.windows_serial_export.compare_guest_prelaunch",
            ) as sample:
                with self.assertRaises(EvidenceError):
                    sender.after_trial(source.parent, dispatch_receipt=(receipt, digest(receipt.read_bytes())))
                sample.assert_not_called()
            self.assertEqual(len(self.writes), writes)

    def test_wrong_order_authorization_or_trial_does_not_open_a_port(self):
        with self.inputs() as (source, inputs):
            with self.assertRaises(EvidenceError), open_com1_export(**(inputs | {"operator_authorized": 1})):
                self.fail("Invalid authorization admitted")
            with open_com1_export(**inputs) as sender:
                with self.assertRaises(EvidenceError):
                    sender.after_trial(source.parent)
                with self.assertRaises(EvidenceError):
                    sender.prelaunch(source.parent)
            with open_com1_export(**(inputs | {"copy_sha256": "0" * 64})) as sender:
                with self.assertRaises(EvidenceError):
                    sender.prelaunch(source.parent)
            self.assertFalse(source.exists())
        self.api.CreateFileW.assert_not_called()

    def test_oversized_frame_retains_the_archive_without_writing(self):
        self.assertLess(_wire_seconds(959699), 90)
        self.assertEqual(_wire_seconds(959700), 90)
        large = bytes(range(256)) * 4096
        with self.inputs(large) as (source, inputs), open_com1_export(**inputs) as sender:
            with self.assertRaises(EvidenceError):
                sender.prelaunch(source.parent)
            self.assertEqual(source.read_bytes(), large)
        self.api.CreateFileW.assert_not_called()

    def test_serial_failure_retains_the_archive_and_disallows_retries(self):
        with self.inputs() as (source, inputs):
            self.api.WriteFile.side_effect = [0]
            with self.assertRaises(EvidenceError), open_com1_export(**inputs) as sender:
                with self.assertRaises(EvidenceError):
                    sender.prelaunch(source.parent)
                with self.assertRaises(EvidenceError):
                    sender.prelaunch(source.parent)
                with self.assertRaises(EvidenceError):
                    sender.after_trial(source.parent)
            self.assertEqual(source.read_bytes(), ARCHIVE)
        self.api.WriteFile.assert_called_once()
        self.api.CloseHandle.assert_called_once_with(101)

    def test_competing_call_during_prelaunch_permanently_invalidates_the_sender(self):
        with self.inputs() as (source, inputs), ThreadPoolExecutor(max_workers=1) as pool:
            def compete(*args):
                with self.assertRaises(EvidenceError):
                    pool.submit(sender.after_trial, source.parent).result(timeout=5)
                return self.write(*args)

            self.api.WriteFile.side_effect = compete
            with open_com1_export(**inputs) as sender:
                with self.assertRaises(EvidenceError):
                    sender.prelaunch(source.parent)
                with self.assertRaises(EvidenceError):
                    sender.after_trial(source.parent)
            self.api.WriteFile.assert_called_once()

    def test_close_failure_after_a_complete_frame_remains_a_failure(self):
        self.api.CloseHandle.return_value = 0
        with self.inputs() as (source, inputs):
            with self.assertRaisesRegex(EvidenceError, "closure"), open_com1_export(**inputs) as sender:
                result = sender.prelaunch(source.parent)
                self.assertIn(canonical_json(result) + b"\n", self.writes)
                self.assertEqual(len(self.writes[-1]), 32)
            self.assertEqual(source.read_bytes(), ARCHIVE)
        self.api.CloseHandle.assert_called_once_with(101)

    def test_exclusive_write_only_port_round_trips_binary_chunks_and_short_counts(self):
        self.assertEqual([ctypes.sizeof(t) for t in (serial._DCB, serial._Timeouts, serial._Status)], [28, 20, 12])
        raw = bytes(range(256)) * 19
        with serial._open_port() as port:
            port.check()
            self.api.CreateFileW.assert_called_once_with(
                r"\\?\GLOBALROOT\Device\Serial0", 0x40000000, 0, None, 3, 0, None,
            )
            state = self.settings[serial._DCB]
            self.assertEqual((state.DCBlength, state.BaudRate, state.flags), (28, 115200, 1))
            self.assertEqual((state.ByteSize, state.Parity, state.StopBits), (8, 0, 0))
            self.assertEqual((state.XonChar, state.XoffChar), (b"\x11", b"\x13"))
            self.count = 37
            self.assertEqual(port.write(raw, monotonic() + 5), 37)
            self.count = None
            self.assertEqual(port.write(raw[37:131], monotonic() + 5), 94)
            self.assertEqual(self.writes, [raw[:4096], raw[37:131]])
            self.api.CloseHandle.assert_not_called()
        self.api.CloseHandle.assert_called_once_with(101)
        with self.assertRaises(EvidenceError):
            port.check()
        with self.assertRaises(EvidenceError):
            port.write(raw, monotonic() + 5)
        self.assertEqual(self.api.WriteFile.call_count, 2)

    def test_wrong_ambiguous_or_missing_mapping_never_opens_a_handle(self):
        for mapping in ("", r"\Device\Serial1" + "\0\0", r"\Device\Serial0" + "\0other\0\0"):
            self.mapping = mapping
            with self.subTest(mapping=mapping), self.assertRaises(EvidenceError), serial._open_port():
                self.fail("Unexpected device mapping admitted")
        self.api.CreateFileW.assert_not_called()
        self.api.CloseHandle.assert_not_called()

    def test_invalid_handle_and_failed_configuration_do_not_leak(self):
        self.api.CreateFileW.return_value = ctypes.c_void_p(-1).value
        with self.assertRaises(EvidenceError), serial._open_port():
            self.fail("Invalid handle admitted")
        self.api.CloseHandle.assert_not_called()
        self.api.CreateFileW.return_value = 101
        for method in ("GetFileType", "GetHandleInformation", "GetCommState", "SetCommState",
                       "SetCommTimeouts", "GetCommTimeouts", "ClearCommError", "CloseHandle"):
            self.api.reset_mock()
            with self.subTest(method=method), patch.object(self.api, method, return_value=0):
                with self.assertRaises(EvidenceError), serial._open_port() as port:
                    port.check()
                self.api.CloseHandle.assert_called_once_with(101)
                self.api.WriteFile.assert_not_called()

    def test_lost_configuration_and_line_errors_are_not_ignored(self):
        for fault in ("inheritable", "baud", "flow", "timeout", "errors", "flags", "input", "output", "remap"):
            self.api.reset_mock()
            self.handle_flags = self.errors = 0
            self.settings[serial._Status] = serial._Status()
            with self.subTest(fault=fault), self.assertRaises(EvidenceError), serial._open_port() as port:
                if fault == "inheritable":
                    self.handle_flags = 1
                elif fault == "baud":
                    self.settings[serial._DCB].BaudRate = 9600
                elif fault == "flow":
                    self.settings[serial._DCB].flags |= 4
                elif fault == "timeout":
                    self.settings[serial._Timeouts].WriteTotalTimeoutConstant = 0
                elif fault == "errors":
                    self.errors = 1
                elif fault == "flags":
                    self.settings[serial._Status].flags = 1
                elif fault == "input":
                    self.settings[serial._Status].cbInQue = 1
                elif fault == "output":
                    self.settings[serial._Status].cbOutQue = 1
                else:
                    self.mapping = r"\Device\Serial1" + "\0\0"
                with self.assertRaises(EvidenceError):
                    port.check()
                self.api.GetFileType.reset_mock()
                with self.assertRaises(EvidenceError):
                    port.check()
                self.api.GetFileType.assert_not_called()
            self.api.CloseHandle.assert_called_once_with(101)

    def test_write_must_have_time_for_the_driver_and_finish_before_the_deadline(self):
        for deadline, writes in ((10.5, 0), (12, 1)):
            self.api.reset_mock()
            with self.subTest(deadline=deadline), self.assertRaises(EvidenceError), serial._open_port() as port:
                with patch.object(serial, "monotonic", side_effect=(10, 12)):
                    port.write(b"abc", deadline)
            self.assertEqual(self.api.WriteFile.call_count, writes)
            self.api.CloseHandle.assert_called_once_with(101)

    def test_expiry_native_errors_and_invalid_counts_poison_the_port(self):
        for fault in ("expired", "denied", "exception", "empty", "oversized"):
            self.api.reset_mock()
            self.api.WriteFile.side_effect = self.write
            self.count = None
            with self.subTest(fault=fault), self.assertRaises(EvidenceError), serial._open_port() as port:
                if fault == "denied":
                    self.api.WriteFile.side_effect = lambda *args: 0
                elif fault == "exception":
                    self.api.WriteFile.side_effect = OSError("private error")
                elif fault in ("empty", "oversized"):
                    self.count = 0 if fault == "empty" else 4
                with self.assertRaises(EvidenceError) as caught:
                    port.write(b"abc", monotonic() + (-1 if fault == "expired" else 5))
                self.assertNotIn("private error", str(caught.exception))
                self.api.WriteFile.side_effect = self.write
                self.count = None
                with self.assertRaises(EvidenceError):
                    port.write(b"abc", monotonic() + 5)
                self.assertEqual(self.api.WriteFile.call_count, int(fault != "expired"))
            self.api.CloseHandle.assert_called_once_with(101)
