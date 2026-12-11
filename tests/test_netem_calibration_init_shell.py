# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the calibration init's checks against owned files and shell stand-ins."""

import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


INIT = Path(__file__).resolve().parents[1] / "fixtures" / "netem_calibration_init.sh"
SHELL = shutil.which("sh")
MARKERS = b"console=ttyS0 chameleon.netem_qualification=1 ipv6.disable=1"
MODULE_STUB = """fail() { printf '%s\\n' "$1" >&2; exit 44; }
busybox() {
    case "$1:$2:$3" in
        stat:-c:%u:%g:%a)
            if [ -d "$4" ]; then printf '0:0:755\\n'; else printf '0:0:444\\n'; fi ;;
        insmod:*)
            printf '%s\\n' "${2##*/}"
            [ "${2##*/}" != "$failed_module" ] ;;
        *) exit 98 ;;
    esac
}
failed_module=$1
"""


class NetemCalibrationInitArchiveTests(unittest.TestCase):
    def test_user_space_entrypoint_uses_fixed_busybox_shebang_and_lf(self):
        raw = INIT.read_bytes()
        self.assertTrue(raw.startswith(b"#!/bin/busybox sh\n"))
        self.assertNotIn(b"\r", raw)
        self.assertTrue(raw.endswith(b" -I -B -m tools.qualify_netem_guest >&3 2>&1 3>&-\n"))


@unittest.skipUnless(sys.platform == "linux" and SHELL is not None, "Calibration init projection requires Linux sh")
class NetemCalibrationInitShellTests(unittest.TestCase):
    def setUp(self):
        self.source = INIT.read_text(encoding="ascii")
        owned = TemporaryDirectory(prefix="chameleon-netem-init-")
        self.addCleanup(owned.cleanup)
        self.root = Path(owned.name)

    def test_init_shell_syntax(self):
        result = subprocess.run((SHELL, "-n"), input=INIT.read_bytes(), capture_output=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stderr)

    def check_markers(self, command_line: bytes) -> int:
        start = self.source.index("{\n    IFS= read -r command_line")
        stop = self.source.index("\nrelease=/etc/", start)
        fragment = self.source[start:stop].replace("</proc/cmdline", "<./cmdline")
        self.assertNotIn("/", fragment.replace("./cmdline", ""))
        (self.root / "cmdline").write_bytes(command_line)
        return self.run_fragment("park() { exit 44; }\nIFS=$(printf ' \\t')\n" + fragment).returncode

    def test_requires_exact_unquoted_boot_markers_on_one_line(self):
        self.assertEqual(self.check_markers(MARKERS + b"\n"), 0)
        for line in (
            MARKERS + b" ipv6.disable=1\n",
            MARKERS + b" chameleon.netem_qualification=1\n",
            MARKERS + b" chameleon.simulator=paired-v1\n",
            MARKERS + b"\nextra\n",
            MARKERS + b"\nextra",
            MARKERS.replace(b"console=ttyS0", b"-- console=ttyS0") + b"\n",
            MARKERS.replace(b"ipv6.disable=1", b"ipv6.disable=0") + b"\n",
            MARKERS.replace(b"ipv6.disable=1", b"ipv6.disable") + b"\n",
            MARKERS.replace(b"ipv6.disable=1", b"'ipv6.disable=1'") + b"\n",
            MARKERS.replace(b"ipv6.disable=1", b'"ipv6.disable=1"') + b"\n",
            MARKERS.replace(b"ipv6.disable=1", b"ipv6.disable=\\1") + b"\n",
            MARKERS.replace(b"ipv6.disable=1", b"") + b"\n",
            MARKERS,
        ):
            with self.subTest(line=line):
                self.assertEqual(self.check_markers(line), 44)

    def run_fragment(self, program: str, argument: str = "") -> subprocess.CompletedProcess:
        return subprocess.run(
            (SHELL, "-s", "--", argument), cwd=self.root, input=program.encode("ascii"),
            capture_output=True, timeout=8,
        )

    def check_modules(self, *, failed: str = "") -> subprocess.CompletedProcess:
        start = self.source.index("modules=/etc/chameleon/netem-modules\n")
        stop = self.source.index("\ncd / || fail RUNTIME", start)
        fragment = self.source[start:stop].replace("/etc/chameleon/netem-modules", "./modules")
        fragment = fragment.replace("/bin/busybox ", "busybox ").replace(" 0<&- 1>&- 2>&- 3>&-", "")
        self.assertNotIn("/bin/", fragment)
        return self.run_fragment(MODULE_STUB + fragment, failed)

    def test_optional_modules_load_only_present_files_in_dependency_order(self):
        self.assertEqual(self.check_modules().returncode, 0)
        modules = self.root / "modules"
        modules.mkdir()
        for name in ("sch_netem.ko", "tun.ko", "bridge.ko", "stp.ko", "llc.ko"):
            (modules / name).write_bytes(b"synthetic module")
        result = self.check_modules()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [b"llc.ko", b"stp.ko", b"bridge.ko", b"tun.ko", b"sch_netem.ko"])
        result = self.check_modules(failed="bridge.ko")
        self.assertEqual((result.returncode, result.stderr.strip()), (44, b"MODULE_LOAD"))
        self.assertEqual(result.stdout.splitlines(), [b"llc.ko", b"stp.ko", b"bridge.ko"])

    def test_validate_whole_module_layout_before_first_load(self):
        modules = self.root / "modules"
        modules.mkdir()
        (modules / "llc.ko").write_bytes(b"synthetic module")
        for filename, payload in ((".extra", b"not admitted"), ("sch_netem.ko", b"")):
            with self.subTest(filename=filename):
                invalid = modules / filename
                invalid.write_bytes(payload)
                result = self.check_modules()
                self.assertEqual((result.returncode, result.stdout, result.stderr.strip()), (44, b"", b"MODULE_LAYOUT"))
                invalid.unlink()


if __name__ == "__main__":
    unittest.main()
