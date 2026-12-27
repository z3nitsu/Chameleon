# SPDX-License-Identifier: GPL-3.0-or-later

import stat
import unittest

from chameleon.application_guest import build_initramfs, parse_console
from chameleon.config import ConfigurationError
from test_application_runtime import runtime_bzip2_images, runtime_images, runtime_math_images
from test_blackout_probe_build import archive_entries, synthetic_elf


def console(result: bytes) -> bytes:
    return b"CHAMELEON READY 1\nCHAMELEON RESULT " + result + b"\nCHAMELEON END 1\n"


class ApplicationGuestTests(unittest.TestCase):
    def test_deterministic_diskless_image_has_only_the_reviewed_files_and_devices(self):
        init = synthetic_elf()
        application = init.replace(b"synthetic", b"alternate")
        image = build_initramfs(init, application)
        self.assertEqual(image, build_initramfs(init, application))
        entries = archive_entries(image)
        entries.pop("TRAILER!!!")
        files = {name for name, (fields, _) in entries.items() if not stat.S_ISDIR(fields[1])}
        self.assertEqual(files, {"init", "application", "dev/console", "dev/null"})
        for name, mode, content in (("init", 0o700, init), ("application", 0o555, application)):
            fields, data = entries[name]
            self.assertEqual(fields[1:4], (stat.S_IFREG | mode, 0, 0))
            self.assertEqual(data, content)
        for name, device in (("dev/console", (5, 1)), ("dev/null", (1, 3))):
            fields, data = entries[name]
            self.assertTrue(stat.S_ISCHR(fields[1]))
            self.assertEqual(fields[9:11], device)
            self.assertEqual(data, b"")
        self.assertEqual(stat.S_IMODE(entries["dev/console"][0][1]), 0o600)

    def test_dynamic_application_uses_only_fixed_guest_paths_with_a_static_supervisor(self):
        application, loader, libc = runtime_images()
        runtime = (loader, libc)
        init = synthetic_elf()
        image = build_initramfs(init, application, runtime=runtime)
        entries = archive_entries(image)
        self.assertEqual(image, build_initramfs(init, application, runtime=runtime))
        self.assertEqual(set(entries) - set(archive_entries(build_initramfs(init, init))), {
            "lib64", "lib", "lib/x86_64-linux-gnu", "lib64/ld-linux-x86-64.so.2", "lib/x86_64-linux-gnu/libc.so.6",
        })
        for name, mode, raw in (("lib64/ld-linux-x86-64.so.2", 0o555, loader),
                                ("lib/x86_64-linux-gnu/libc.so.6", 0o444, libc)):
            fields, content = entries[name]
            self.assertEqual((fields[1:4], content), ((stat.S_IFREG | mode, 0, 0), raw))
        with self.assertRaises(ConfigurationError):
            build_initramfs(application, application, runtime=runtime)
        with self.assertRaises(ConfigurationError):
            build_initramfs(init, application)
        with self.assertRaises(ConfigurationError):
            build_initramfs(init, init, runtime=runtime)

    def test_math_runtime_adds_only_read_only_libm_at_the_fixed_guest_path(self):
        application, loader, libc, libm = runtime_math_images()
        init = synthetic_elf()
        runtime = loader, libc, libm
        image = build_initramfs(init, application, runtime=runtime)
        self.assertEqual(image, build_initramfs(init, application, runtime=runtime))
        entries = archive_entries(image)
        baseline = build_initramfs(init, runtime_images()[0], runtime=(loader, libc))
        path = "lib/x86_64-linux-gnu/libm.so.6"
        self.assertEqual(set(entries), set(archive_entries(baseline)) | {path})
        fields, content = entries[path]
        self.assertEqual(fields[1:4], (stat.S_IFREG | 0o444, 0, 0))
        self.assertEqual(content, libm)
        with self.assertRaises(ConfigurationError):
            build_initramfs(init, application, runtime=(loader, libc))
        with self.assertRaises(ConfigurationError):
            build_initramfs(init, runtime_images()[0], runtime=runtime)

    def test_direct_image_builder_enforces_each_runtime_size_limit(self):
        application, *files = runtime_math_images()
        for index, mib in enumerate((2, 8, 4)):
            oversized = files.copy()
            oversized[index] = files[index].ljust(mib * 1024 * 1024 + 1, b"\0")
            with self.subTest(index=index), self.assertRaisesRegex(ConfigurationError, "runtime file limit"):
                build_initramfs(synthetic_elf(), application, runtime=tuple(oversized))

    def test_explicit_roles_preserve_legacy_images_and_install_only_the_selected_library(self):
        init = synthetic_elf()
        for images in (runtime_images(), runtime_math_images()):
            app, *runtime = images
            roles = ("loader", "libc", "libm")[:len(runtime)]
            named = dict(reversed(list(zip(roles, runtime, strict=True))))
            self.assertEqual(build_initramfs(init, app, runtime=named),
                             build_initramfs(init, app, runtime=tuple(runtime)))
        app, loader, libc, library = runtime_bzip2_images()
        files = {"libbz2": library, "loader": loader, "libc": libc}
        entries = archive_entries(build_initramfs(init, app, runtime=files))
        self.assertNotIn("lib/x86_64-linux-gnu/libm.so.6", entries)
        fields, data = entries["lib/x86_64-linux-gnu/libbz2.so.1.0"]
        self.assertEqual((fields[1:4], data), ((stat.S_IFREG | 0o444, 0, 0), library))
        for bad in ((loader, libc, library), dict(files, libm=library), dict(files, libbz2=bytearray(library)),
                    dict(files, libbz2=library.ljust(1024 * 1024 + 1, b"\0")), dict(files, extra=b"x")):
            with self.assertRaises(ConfigurationError):
                build_initramfs(init, app, runtime=bad)

    def test_both_programs_must_be_static_executables_without_runtime(self):
        valid = synthetic_elf()
        for invalid in (b"", synthetic_elf(file_type=3), synthetic_elf(interp=True), synthetic_elf(dynamic_tag=0)):
            for pair in ((invalid, valid), (valid, invalid)):
                with self.subTest(invalid=invalid, init=pair[0] is invalid), self.assertRaises(ConfigurationError):
                    build_initramfs(*pair)

    def test_console_accepts_status_boundaries_and_uniform_line_endings(self):
        for kind, codes in (("exit", (0, 255)), ("signal", (1, 64)), ("timeout", (0,)), ("error", (1, 4095))):
            for code in codes:
                raw = console(f"{kind} {code} -".encode("ascii"))
                for framed in (raw, raw.replace(b"\n", b"\r\n")):
                    self.assertEqual(parse_console(framed), {"kind": kind, "code": code, "output_hex": ""})
        payload = b"00ff" * 2048
        self.assertEqual(parse_console(console(b"exit 0 " + payload))["output_hex"], payload.decode("ascii"))

    def test_console_rejects_noncanonical_results_and_oversized_output(self):
        for result in (
            b"exit 256 -", b"exit -1 -", b"exit +1 -", b"exit 01 -", b"signal 0 -", b"signal 65 -",
            b"timeout 1 -", b"error 0 -", b"error 4096 -", b"other 0 -", b"exit  0 -", b"exit 0 ",
            b"exit 0 f", b"exit 0 FF", b"exit 0 gg", b"exit 0 \xff", b"exit 0 " + b"00" * 4097,
        ):
            with self.subTest(result=result[:32]), self.assertRaises(ConfigurationError):
                parse_console(console(result))

    def test_console_requires_one_complete_frame(self):
        raw = console(b"exit 0 -")
        for invalid in (
            b"", raw[:-1], raw + raw, b"noise\n" + raw, raw + b"\n", raw.replace(b"\n", b"\r\n", 1),
            raw.replace(b"READY 1", b"READY 2"), raw.replace(b"END 1", b"END 2"),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ConfigurationError):
                parse_console(invalid)
