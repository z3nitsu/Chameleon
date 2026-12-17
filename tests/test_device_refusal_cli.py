# SPDX-License-Identifier: GPL-3.0-or-later
"""Check the installed device control command without contacting libvirt."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, call, patch

from chameleon import device_refusal_capture
from chameleon.__main__ import main
from chameleon.console_capture import LogIdentity
from chameleon.virtualization import PreflightError


PIN = "ab" * 32
SOCKET = "12:345"
SHARE = "/srv/private-device-share"


class DeviceRefusalCliTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.baseline = "/operator/private-baseline.json"
        self.endpoint = "/operator/private-endpoint.json"
        self.receipt = "/operator/private-receipt.json"
        self.options = {
            "--baseline": self.baseline, "--refusal-endpoint": self.endpoint,
            "--socket-id": SOCKET, "--case": "clean", "--domain-sha256": PIN, "--receipt": self.receipt,
        }
        for target in ("chameleon.libvirt_control._run_virsh", "subprocess.Popen", "sqlite3.connect"):
            guard = self.enterContext(patch(target, side_effect=AssertionError(f"Unexpected call to {target}")))
            self.addCleanup(guard.assert_not_called)

    def invoke(self, *args):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = main(["paired", "check-device-refusal", *args])
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(list(self.root.iterdir()), [])
        for private in (self.root.name, "private-", PIN, SOCKET):
            self.assertNotIn(private, out.getvalue() + err.getvalue())
        return code, out.getvalue(), err.getvalue()

    def arguments(self, overrides=None, *, omit=None):
        fields = self.options | (overrides or {})
        return [arg for key, value in fields.items() if key != omit for arg in (key, value)]

    def test_help_and_required_options_do_not_dispatch(self):
        with patch.object(device_refusal_capture, "check_device_refusal") as capture:
            code, help_text, err = self.invoke("--help")
            self.assertEqual((code, err), (0, ""))
            for option in (*self.options, "--share", "--operator-authorized"):
                self.assertIn(option, help_text)
            for option in self.options:
                with self.subTest(missing=option):
                    code, out, err = self.invoke(*self.arguments(omit=option), "--operator-authorized")
                    self.assertEqual((code, out), (2, ""))
                    self.assertIn(option, err)
            for flags in (("--operator-auth",), ("--operator-authorized", "--case", "other")):
                with self.subTest(flags=flags):
                    code, out, _ = self.invoke(*self.arguments(), *flags)
                    self.assertEqual((code, out), (2, ""))
            capture.assert_not_called()

    def test_parser_errors_omit_private_arguments_at_every_level(self):
        render = [
            "paired", "render-device-refusal", "--baseline", self.baseline, "--refusal-endpoint", self.endpoint,
        ]
        for args in (
            [*render, "--case", "clean", "--shrae", SHARE],
            [*render, "--case", self.baseline],
            [*render, "--case", "clean", "--operator-authorized", "--receipt", self.receipt],
            ["paired", "check-device-refusal", *self.arguments(), "--shrae=" + SHARE],
            ["paired", "check-device-refusal", *self.arguments({"--case": SOCKET})],
            ["evidence", "verify-device-refusals", "--receipt", self.receipt, PIN, self.baseline],
            ["paired", "prepare-baseline", "--owner-uid", self.endpoint],
            ["paired", "render-baseline", "--memory-mib", PIN],
        ):
            with (
                self.subTest(command=args[:2]), redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err,
                self.assertRaises(SystemExit) as error,
            ):
                main(args)
            self.assertEqual((error.exception.code, out.getvalue()), (2, ""))
            self.assertIn("usage:", err.getvalue())
            for private in ("private-", SOCKET, PIN):
                self.assertNotIn(private, err.getvalue())

    def test_dispatches_one_exact_case_and_only_prints_the_summary(self):
        for case in ("clean", "disabled-nic", "read-only-share"):
            share = SHARE if case == "read-only-share" else None
            args = self.arguments({"--case": case})
            if share:
                args.extend(("--share", share))
            summary = {"ok": True, "case": case, "receipt_sha256": "f" * 64, "live_containment_verified": False}
            with self.subTest(case=case), patch.object(
                device_refusal_capture, "check_device_refusal", return_value=summary,
            ) as capture:
                code, out, err = self.invoke(*args, "--operator-authorized")
                self.assertEqual((code, err), (0, ""))
                self.assertEqual(json.loads(out), summary)
                capture.assert_called_once_with(
                    baseline_path=self.baseline, endpoint_path=self.endpoint, socket_id=SOCKET,
                    case=case, domain_sha256=PIN, share_path=share, receipt_path=self.receipt, operator_authorized=True,
                    reviewed_provider=None,
                )

    def refuse_before_io(self, overrides=None, *, authorize=True, platform="linux"):
        args = self.arguments(overrides)
        if authorize:
            args.append("--operator-authorized")
        with patch.object(sys, "platform", platform), patch("os.open", side_effect=AssertionError("Unexpected open")) as opened:
            code, out, err = self.invoke(*args)
        opened.assert_not_called()
        self.assertEqual((code, out), (1, ""))
        failure = json.loads(err)
        self.assertIs(failure["ok"], False)
        self.assertTrue(failure["error"])

    def test_reviewed_provider_arguments_reach_capture_once_and_reject_ambiguous_pins(self):
        flags = ["--reviewed-provider", "411", "567", PIN, "c" * 64]
        args = [*self.arguments(), "--operator-authorized"]
        with patch.object(device_refusal_capture, "check_device_refusal", return_value={"ok": True}) as capture:
            code, _, err = self.invoke(*args, *flags)
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(capture.call_args.kwargs["reviewed_provider"], (411, 567, PIN, "c" * 64))
            for bad in (flags * 2, [flags[0], "0411", *flags[2:]], [*flags[:2], "+567", *flags[3:]]):
                code, out, _ = self.invoke(*args, *bad)
                self.assertEqual((code, out), (1, ""))
            capture.assert_called_once()
        with patch.object(sys, "platform", "linux"), patch.object(device_refusal_capture, "_load_baseline") as read:
            for pid, ticks, digest in (("1", "567", PIN), ("411", str(2**64), PIN), ("411", "567", PIN.upper())):
                code, out, _ = self.invoke(*args, flags[0], pid, ticks, digest, PIN)
                self.assertEqual((code, out), (1, ""))
            read.assert_not_called()

    def test_requires_authorization_and_linux_before_io(self):
        self.refuse_before_io(authorize=False)
        self.refuse_before_io(platform="darwin")

    def test_requires_a_canonical_share_only_for_the_share_control(self):
        for options in (
            {"--share": SHARE}, {"--case": "disabled-nic", "--share": SHARE},
            {"--case": "read-only-share"}, {"--case": "read-only-share", "--share": "private-relative"},
            {"--case": "read-only-share", "--share": SHARE + "/../changed"},
        ):
            with self.subTest(options=options):
                self.refuse_before_io(options)

    def test_input_and_output_paths_are_checked_before_normalization(self):
        for option in ("--baseline", "--refusal-endpoint", "--receipt"):
            for path in ("relative", "/operator/./file", "/operator//file", "/operator/../file", "/file/"):
                with self.subTest(option=option, path=path):
                    self.refuse_before_io({option: path})

    def test_socket_requires_the_pinned_root_directory_and_original_inode(self):
        stack = self.enterContext(ExitStack())
        module = "chameleon.device_refusal_capture"
        flags = stack.enter_context(patch(module + ".boot_artifacts._linux_flags", return_value=(123, 456)))
        chain = [Mock(fd=78)]
        directory = stack.enter_context(patch(module + ".boot_artifacts._directory_chain", return_value=chain))
        verify = stack.enter_context(patch(module + ".boot_artifacts._check_chain"))
        socket = stack.enter_context(patch(module + "._private_monolithic_socket", side_effect=[
            LogIdentity(11, 345), LogIdentity(12, 345), LogIdentity(12, 346),
        ]))
        with self.assertRaises(PreflightError):
            device_refusal_capture._pin_provider(stack, SOCKET)
        recheck = device_refusal_capture._pin_provider(stack, SOCKET)
        with self.assertRaises(PreflightError):
            recheck()
        self.assertEqual(flags.call_count, 2)
        self.assertEqual(directory.call_args_list, [call("/run/libvirt", 0, 123, stack)] * 2)
        self.assertEqual(verify.call_args_list, [call(chain)] * 3)
        self.assertEqual(socket.call_args_list, [call(78, "libvirt-sock-ro")] * 3)

    def test_invalid_digest_or_socket_identity_precedes_any_reads(self):
        for digest in (PIN.upper(), PIN[:-1], PIN + "\n", "private-invalid-pin"):
            with self.subTest(digest=digest):
                self.refuse_before_io({"--domain-sha256": digest})
        for socket_id in ("private-socket", "1:0", "01:2", "1:02", "1:2:3", f"1:{2**64}", f"{2**64}:1"):
            with self.subTest(socket_id=socket_id):
                self.refuse_before_io({"--socket-id": socket_id})
