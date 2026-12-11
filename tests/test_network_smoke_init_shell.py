# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise guest network-control setup against an owned mock proc and sysfs."""

import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


INIT = Path(__file__).resolve().parents[1] / "fixtures" / "network_smoke_init.sh"
SHELL = shutil.which("sh")


def network_setup_script() -> str:
    source = INIT.read_text(encoding="ascii")
    start = source.index("\ninterfaces=lo\n")
    stop = source.index("\n/bin/busybox mount -t proc -o remount,ro,nosuid,nodev,noexec proc /proc || fail", start)
    setup = source[start:stop]
    mount = '/bin/busybox mount -t proc -o remount,rw,nosuid,nodev,noexec proc /proc || fail'
    if setup.count("/bin/busybox") != 1 or setup.count(mount) != 1:
        raise ValueError("Guest network setup differs from the mock-only projection")
    setup = setup.replace(mount, ":").replace("/proc/", "./proc/").replace("/sys/class/", "./sys/class/")
    if "/bin/busybox" in setup or ">/proc" in setup or '>"/proc' in setup:
        raise ValueError("The mock network setup contains a native operation")
    return 'fail() { exit 44; }\nprofile="$1"\n' + setup


@unittest.skipUnless(sys.platform == "linux" and SHELL is not None, "Mock init setup requires a POSIX shell")
class NetworkSmokeInitShellTests(unittest.TestCase):
    def run_profile(self, profile: str, *, connected: bool) -> None:
        with TemporaryDirectory(prefix="chameleon-network-init-") as directory:
            root = Path(directory)
            for name in ("lo", "eth0") if connected else ("lo",):
                (root / "sys/class/net" / name).mkdir(parents=True)
            for name in ("lo", "eth0", "all", "default"):
                ipv4 = root / "proc/sys/net/ipv4/conf" / name
                ipv6 = root / "proc/sys/net/ipv6/conf" / name
                ipv4.mkdir(parents=True)
                ipv6.mkdir(parents=True)
                for control in ("forwarding", "proxy_arp", "proxy_arp_pvlan"):
                    (ipv4 / control).write_bytes(b"1\n")
                (ipv6 / "disable_ipv6").write_bytes(b"0\n")
            script = root / "network-controls.sh"
            script.write_text(network_setup_script(), encoding="ascii", newline="\n")
            result = subprocess.run(
                (SHELL, script.as_posix(), profile), cwd=root, capture_output=True, timeout=8,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            for interface, configured in (("lo", True), ("eth0", connected)):
                for control in ("forwarding", "proxy_arp", "proxy_arp_pvlan"):
                    self.assertEqual(
                        (root / "proc/sys/net/ipv4/conf" / interface / control).read_bytes(),
                        b"0\n" if configured else b"1\n",
                    )
                self.assertEqual(
                    (root / "proc/sys/net/ipv6/conf" / interface / "disable_ipv6").read_bytes(),
                    b"1\n" if configured else b"0\n",
                )

    def test_every_connected_profile_applies_eth0_controls_and_zero_nic_only_applies_loopback(self):
        for profile in ("paired-v1", "scoped-routes-v1", "scoped-udp-v1", "scoped-dns-v1", "scoped-isolation-v1", "zero-nic-v1"):
            with self.subTest(profile=profile):
                self.run_profile(profile, connected=profile != "zero-nic-v1")


if __name__ == "__main__":
    unittest.main()
