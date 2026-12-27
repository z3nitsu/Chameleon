# SPDX-License-Identifier: GPL-3.0-or-later
"""Read-only verification of synthetic installation inputs."""

from contextlib import redirect_stderr, redirect_stdout
from hashlib import file_digest, sha256
from io import StringIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chameleon import windows_inputs
from chameleon.__main__ import main
from chameleon.config import ConfigurationError


MIB = 1024 * 1024
DATA = {"media": b"private-media", "uefi_code": b"private-code", "uefi_vars": b"private-vars"}


def arguments(inputs):
    return [arg for name, pair in inputs.items() for arg in ("--" + name.replace("_", "-"), *pair)]


def invoke(args):
    out, err = StringIO(), StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(["windows", "verify-inputs", *args])
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class WindowsInputCommandTests(unittest.TestCase):
    def setUp(self):
        self.args = arguments({name: ("/private-input/" + name, sha256(raw).hexdigest()) for name, raw in DATA.items()})

    def assert_private_failure(self, args, expected):
        code, out, err = invoke(args)
        self.assertEqual((code, out), (expected, ""))
        self.assertTrue(err)
        self.assertNotIn("private-", err)
        for arg in args:
            if len(arg) == 64:
                self.assertNotIn(arg, err)
        if code == 1:
            self.assertIs(json.loads(err)["ok"], False)

    def test_missing_duplicate_abbreviated_and_unexpected_arguments_are_private(self):
        args = self.args
        for i in range(0, len(args), 3):
            with self.subTest(option=args[i]):
                self.assert_private_failure(args[:i] + args[i + 3:], 2)
                self.assert_private_failure(args + args[i:i + 3], 2)
                self.assert_private_failure(args[:i] + [args[i][:-1]] + args[i + 1:], 2)
        self.assert_private_failure(args[:-1], 2)
        self.assert_private_failure(args + ["--private-extra"], 2)
        self.assert_private_failure(["--iso", *args[1:]], 2)

    def test_misplaced_options_do_not_expose_a_path_as_the_command(self):
        for i in range(0, len(self.args), 3):
            option, path, pin = self.args[i:i + 3]
            for prefix in ([option, path, pin], [f"{option}={path}", pin]):
                err = StringIO()
                with self.subTest(option=option), redirect_stderr(err), self.assertRaises(SystemExit) as raised:
                    main([*prefix, "windows", "verify-inputs"])
                self.assertEqual(raised.exception.code, 2)
                self.assertNotIn(path, err.getvalue())
                self.assertNotIn(pin, err.getvalue())

    def test_unsupported_platform_is_private(self):
        with patch.object(sys, "platform", "win32"):
            self.assert_private_failure(self.args, 1)


@unittest.skipUnless(sys.platform == "linux", "Linux input ownership and file modes")
class WindowsInputFileTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-input-"))).resolve()
        self.inputs = {}
        for name, raw in DATA.items():
            path = self.root / name
            path.write_bytes(raw)
            path.chmod(0o444 if name == "uefi_code" else 0o400)
            self.inputs[name] = (str(path), sha256(raw).hexdigest())

    def reject(self, **changes):
        inputs = self.inputs | changes
        with self.assertRaises(ConfigurationError) as raised:
            windows_inputs.verify_windows_inputs(**inputs)
        self.assertNotIn("private-", str(raised.exception))
        for _, pin in inputs.values():
            self.assertNotIn(pin, str(raised.exception))

    def test_success_is_read_only_and_never_authorizes_execution(self):
        def snapshot():
            return {p.name: (p.read_bytes(), p.stat().st_mode, p.stat().st_ctime_ns) for p in self.root.iterdir()}

        before = snapshot()
        expected = {
            "ok": True, "execution_allowed": False, "guest_started": False,
            "inputs": {name: {"sha256": sha256(raw).hexdigest(), "bytes": len(raw)} for name, raw in DATA.items()},
        }
        self.assertEqual(windows_inputs.verify_windows_inputs(**self.inputs), expected)
        code, out, err = invoke(arguments(self.inputs))
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(json.loads(out), expected)
        self.assertEqual(snapshot(), before)

    def test_independent_pins_and_distinct_contents(self):
        for name, (path, pin) in self.inputs.items():
            with self.subTest(name=name):
                self.reject(**{name: (path, "0" * 64)})
                self.reject(**{name: (path, pin.upper())})
        code, out, err = invoke(arguments(self.inputs | {"media": (self.inputs["media"][0], "0" * 64)}))
        self.assertEqual((code, out), (1, ""))
        self.assertIs(json.loads(err)["ok"], False)
        self.assertNotIn("private-", err)
        self.assertNotIn("0" * 64, err)
        self.assertNotIn(self.inputs["media"][1], err)
        self.reject(uefi_vars=self.inputs["uefi_code"])
        copy = self.root / "copy"
        copy.write_bytes(DATA["uefi_code"])
        copy.chmod(0o400)
        self.reject(uefi_vars=(str(copy), self.inputs["uefi_code"][1]))

    def test_unsafe_paths_links_and_modes(self):
        path, pin = self.inputs["media"]
        with patch.object(os, "geteuid", return_value=os.geteuid() + 1):
            self.reject()
        link = self.root / "link"
        link.symlink_to(path)
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        for unsafe in ("media", f"{self.root}/./media", f"{self.root}//media", str(link), str(alias / "media"),
                       str(self.root), str(self.root / "missing")):
            with self.subTest(path=unsafe):
                self.reject(media=(unsafe, pin))
        for mode in (0o440, 0o600, 0o644, 0o500):
            with self.subTest(mode=mode):
                Path(path).chmod(mode)
                self.reject()
        Path(path).chmod(0o400)
        self.root.chmod(0o770)
        self.reject()
        self.root.chmod(0o700)
        (self.root / "linked").hardlink_to(path)
        self.reject()

    def test_read_timeout_and_replacement_release_all_descriptors(self):
        original = windows_inputs._hash_file
        for failure in ("timeout", "replace"):
            descriptors = []

            def inspect(fd, size, *, check_budget):
                descriptors.append(fd)
                if len(descriptors) == 3:
                    if failure == "timeout":
                        raise TimeoutError("private-device")
                    replacement = self.root / "replacement"
                    replacement.write_bytes(DATA["media"])
                    replacement.chmod(0o400)
                    replacement.replace(self.root / "media")
                return original(fd, size, check_budget=check_budget)

            with self.subTest(failure=failure), patch.object(windows_inputs, "_hash_file", inspect):
                self.reject()
                self.assertEqual(len(descriptors), 3)
                for fd in descriptors:
                    with self.assertRaises(OSError):
                        os.fstat(fd)

    def test_recheck_earlier_input_after_hashing_last(self):
        original = windows_inputs._hash_file
        seen = []

        def mutate(fd, size, *, check_budget):
            seen.append(os.fstat(fd).st_ino)
            if len(seen) == 3:
                first = next(p for p in self.root.iterdir() if p.stat().st_ino == seen[0])
                first.chmod(0o600)
                first.write_bytes(b"x" * first.stat().st_size)
                first.chmod(0o400)
            return original(fd, size, check_budget=check_budget)

        with patch.object(windows_inputs, "_hash_file", mutate):
            self.reject()
        self.assertEqual(len(set(seen)), 3)

    def sparse(self, name, size):
        path = self.root / name
        path.chmod(0o600)
        with path.open("wb") as stream:
            stream.truncate(size)
        path.chmod(0o400)

    def test_real_hash_above_64_mib_and_at_firmware_limit(self):
        for name, size in (("media", 64 * MIB + 1), ("uefi_code", 16 * MIB)):
            self.sparse(name, size)
            with (self.root / name).open("rb") as stream:
                self.inputs[name] = (str(self.root / name), file_digest(stream, "sha256").hexdigest())
        with patch.object(os, "read", wraps=os.read) as read:
            result = windows_inputs.verify_windows_inputs(**self.inputs)
        self.assertLess(max(call.args[1] for call in read.call_args_list), 64 * MIB)
        self.assertEqual(result["inputs"]["media"]["bytes"], 64 * MIB + 1)
        self.assertEqual(result["inputs"]["uefi_code"]["bytes"], 16 * MIB)

    def test_size_limits_independent_of_pin_matching(self):
        pins = {(self.root / name).stat().st_ino: pin for name, (_, pin) in self.inputs.items()}

        def matching(fd, size, *, check_budget):
            return pins[os.fstat(fd).st_ino]

        with patch.object(windows_inputs, "_hash_file", matching):
            self.sparse("media", 16 * 1024 * MIB)
            self.assertTrue(windows_inputs.verify_windows_inputs(**self.inputs)["ok"])
            for name, limit in (("media", 16 * 1024 * MIB), ("uefi_code", 16 * MIB), ("uefi_vars", 16 * MIB)):
                for size in (0, limit + 1):
                    with self.subTest(name=name, size=size):
                        self.sparse(name, size)
                        self.reject()
                self.sparse(name, len(DATA[name]))
