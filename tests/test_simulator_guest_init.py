# SPDX-License-Identifier: GPL-3.0-or-later

import os
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


INIT = Path(__file__).resolve().parents[1] / "fixtures" / "simulator_guest_init.sh"
SHELL = shutil.which("sh")
MARKER = "chameleon.simulator=probe-v1"
PAIRED_MARKER = "chameleon.simulator=paired-v1"
IPV6_CONTROL = "proc/sys/net/ipv6/conf/lo/disable_ipv6"
PORT_FLOOR = "proc/sys/net/ipv4/ip_unprivileged_port_start"
GUEST_PATHS = {
    "proc": "/proc",
    "sys": "/sys",
    "dev": "/dev",
    "run": "/run",
    "state": "/run/chameleon",
    "workspace": "/run/chameleon/simulator",
    "python": "/usr/bin/python3.14",
    "peer": "/etc/chameleon/simulator-peer.v1.json",
}


MOCK_APPLETS = """\
mock_busybox() {
    printf '%s\\n' "$*" >>"$CHAMELEON_TEST_TRACE"
    case "$1" in
        stat)
            case "$3" in
                '%u:%g') printf '%s\\n' 0:0 ;;
                '%u:%g:%a') printf '%s\\n' 10000:10000:700 ;;
                *) return 127 ;;
            esac
            ;;
        id) printf '%s\\n' 0 ;;
        cat)
            [ "$#" -eq 2 ] || return 127
            if [ "$2" = "${CHAMELEON_TEST_SYSCTL_PATH:-}" ]; then
                printf '%s\\n' "$CHAMELEON_TEST_SYSCTL_VALUE"
                return "$CHAMELEON_TEST_SYSCTL_STATUS"
            fi
            /bin/cat -- "$2"
            ;;
        ip)
            [ "${CHAMELEON_TEST_FAIL_IP:-0}" != 1 ]
            ;;
        mount|chmod|mkdir|chown|ln|env) return 0 ;;
        poweroff) return 1 ;;
        sleep) return 44 ;;
        *) return 127 ;;
    esac
}

mock_exec() {
    mock_busybox "$@"
    result=$?
    exit "$result"
}
"""


def mock_script() -> str:
    shebang, body = INIT.read_text(encoding="ascii").split("\n", 1)
    if shebang != "#!/bin/busybox sh" or body.count('exec /bin/busybox ') != 2:
        raise ValueError("The simulator init launcher no longer matches its mock-only projection")
    for name, path in GUEST_PATHS.items():
        assignment = f"\n{name}={path}\n"
        if body.count(assignment) != 1:
            raise ValueError("A fixed guest path changed outside the mock projection")
        body = body.replace(assignment, f'\n{name}="$CHAMELEON_TEST_ROOT{path}"\n')
    body = body.replace('[ "$$" -eq 1 ]', '[ "$CHAMELEON_TEST_PID" -eq 1 ]')
    body = body.replace('exec /bin/busybox ', 'mock_exec ').replace('/bin/busybox ', 'mock_busybox ')
    body = body.replace('[ -c "$dev/', '[ -f "$dev/').replace('[ -x "$python" ]', '[ -f "$python" ]')
    if "/bin/busybox" in body or '[ "$$" -eq 1 ]' in body:
        raise ValueError("A native command or PID guard was left in the mock init")
    return MOCK_APPLETS + body


class SimulatorGuestInitOfflineTests(unittest.TestCase):
    def test_source_has_fixed_applet_and_module_layout(self) -> None:
        raw = INIT.read_bytes()
        self.assertTrue(raw.startswith(b"#!/bin/busybox sh\n"))
        self.assertNotIn(b"\r", raw)
        self.assertTrue(raw.endswith(b'exec /bin/busybox env -i "$python" -I -S -B -m chameleon.simulator_init\n'))
        self.assertNotIn("/bin/busybox", mock_script())

    def test_network_setup_follows_both_boot_and_loopback_gates(self) -> None:
        source = INIT.read_text(encoding="ascii")
        required = (
            '[ "$$" -eq 1 ] && [ "$#" -eq 0 ] || exit 1', '[ "$seen" -eq 1 ] || exit 1',
            '\ncheck_guest_interfaces || fail', 'ip link set dev lo up || fail', 'ip -4 addr add 192.0.2.2/32 dev lo || fail',
            'exec /bin/busybox env -i ',
        )
        offsets = [source.index(fragment) for fragment in required]
        self.assertEqual(offsets, sorted(offsets))

    def test_integer_sysctl_readback_uses_busybox_cat(self) -> None:
        source = INIT.read_text(encoding="ascii")
        for path in (IPV6_CONTROL.replace("/lo/", "/$interface/"), PORT_FLOOR):
            with self.subTest(path=path):
                self.assertIn(f'/bin/busybox cat "${path}"', source)


@unittest.skipUnless(sys.platform == "linux" and SHELL is not None, "mock init commands require a Linux POSIX shell")
class SimulatorGuestInitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="chameleon-simulator-init-test-")))
        self.trace = self.root / "mock-trace.log"
        self.script = self.root / "mock-init.sh"
        self.script.write_text(mock_script(), encoding="ascii", newline="\n")
        for directory in (
            "dev", "proc/net", "proc/sys/net/ipv6/conf/lo", "proc/sys/net/ipv4", "run/chameleon",
            "sys/class/net/lo", "usr/bin",
        ):
            (self.root / directory).mkdir(parents=True)
        for path, data in (
            ("dev/null", b""), ("dev/ttyS0", b""), ("sys/class/net/lo/type", b"772\n"),
            (IPV6_CONTROL, b"0\n"),
            (PORT_FLOOR, b"1024\n"),
            ("usr/bin/python3.14", b"mock only\n"),
        ):
            (self.root / path).write_bytes(data)
        for table in ("tcp", "tcp6", "udp", "udp6"):
            (self.root / "proc/net" / table).write_bytes(b"")

    def run_mock(
        self, command_line: str, *, pid: int = 1, fail_ip: bool = False, extra: tuple[str, ...] = (),
        sysctl_read: tuple[str, str, int] | None = None,
    ) -> tuple[subprocess.CompletedProcess, list[str]]:
        (self.root / "proc/cmdline").write_bytes((command_line + "\n").encode("ascii"))
        self.trace.write_bytes(b"")
        sysctl_environment = {}
        if sysctl_read is not None:
            path, value, status = sysctl_read
            sysctl_environment = {
                "CHAMELEON_TEST_SYSCTL_PATH": (self.root / path).as_posix(),
                "CHAMELEON_TEST_SYSCTL_VALUE": value, "CHAMELEON_TEST_SYSCTL_STATUS": str(status),
            }
        result = subprocess.run(
            (SHELL, self.script.as_posix(), *extra), cwd=self.root, stdin=subprocess.DEVNULL,
            capture_output=True, check=False, timeout=8, env={
                "CHAMELEON_TEST_ROOT": self.root.as_posix(), "CHAMELEON_TEST_TRACE": self.trace.as_posix(),
                "CHAMELEON_TEST_PID": str(pid), "CHAMELEON_TEST_FAIL_IP": str(int(fail_ip)),
                **({"SystemRoot": os.environ["SystemRoot"]} if "SystemRoot" in os.environ else {}),
                **sysctl_environment,
            },
        )
        return result, self.trace.read_text(encoding="ascii").splitlines()

    def test_syntax_of_unchanged_init(self) -> None:
        checked = subprocess.run((SHELL, "-n", INIT.as_posix()), capture_output=True, check=False, timeout=8)
        self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_outside_pid_one_or_with_arguments_refuses_before_any_applet(self) -> None:
        for pid, extra in ((2, ()), (1, ("unexpected",))):
            with self.subTest(pid=pid, extra=extra):
                result, trace = self.run_mock(MARKER, pid=pid, extra=extra)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(trace, [])

    def test_exact_marker_is_required_before_guest_only_actions(self) -> None:
        for command_line in (
            "quiet", f"-- {MARKER}", f"prefix-{MARKER}", f"{MARKER}-extra", f"{MARKER} {MARKER}",
            f"{MARKER} chameleon.simulator=paired-v1", f'chameleon.other="text {MARKER} text"',
            f"'{MARKER}'", f"\\{MARKER}",
        ):
            with self.subTest(command_line=command_line):
                result, trace = self.run_mock(command_line)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(trace, [])

    def test_sole_loopback_rejects_alternate_interfaces_before_configuring_it(self) -> None:
        for name in ("eth0", ".unexpected"):
            with self.subTest(name=name):
                alternate = self.root / "sys/class/net" / name
                alternate.mkdir()
                try:
                    result, trace = self.run_mock(MARKER)
                    self.assertEqual(result.returncode, 44, result.stderr)
                    self.assertFalse(any(line.startswith(("ip ", "env ")) for line in trace))
                    self.assertEqual(trace[-2:], ["poweroff -f", "sleep 2147483647"])
                finally:
                    alternate.rmdir()
        (self.root / "sys/class/net/lo/type").write_bytes(b"1\n")
        result, trace = self.run_mock(MARKER)
        self.assertEqual(result.returncode, 44, result.stderr)
        self.assertFalse(any(line.startswith("ip ") for line in trace))

    def test_missing_ipv6_observability_refuses_before_starting_providers(self) -> None:
        (self.root / "proc/net/udp6").unlink()
        result, trace = self.run_mock(MARKER)
        self.assertEqual(result.returncode, 44, result.stderr)
        self.assertTrue(any("remount,ro,nosuid,nodev,noexec" in line for line in trace))
        self.assertFalse(any(line.startswith(("ip ", "env ")) for line in trace))

    def test_approved_setup_uses_only_loopback_and_the_fixed_isolated_python_entry(self) -> None:
        result, trace = self.run_mock(f"console=ttyS0,115200\tquiet {MARKER} rdinit=/init")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([line for line in trace if line.startswith("ip ")], [
            "ip link set dev lo up", "ip -4 addr add 192.0.2.2/32 dev lo",
        ])
        self.assertEqual((self.root / IPV6_CONTROL).read_bytes(), b"1\n")
        self.assertEqual((self.root / PORT_FLOOR).read_bytes(), b"53\n")
        self.assertEqual([line for line in trace if line.startswith("cat ")], [
            f"cat {(self.root / IPV6_CONTROL).as_posix()}", f"cat {(self.root / PORT_FLOOR).as_posix()}",
        ])
        self.assertTrue(any("size=20m,nr_inodes=256,mode=0755,nosuid,nodev,noexec" in line for line in trace))
        self.assertIn(f"mkdir -m 0700 {self.root.as_posix()}/run/chameleon/simulator", trace)
        self.assertIn(f"chown 10000:10000 {self.root.as_posix()}/run/chameleon/simulator", trace)
        self.assertIn(f"ln -s /proc/self/fd/1 {self.root.as_posix()}/dev/stdout", trace)
        self.assertEqual(trace[-1], (
            f"env -i {self.root.as_posix()}/usr/bin/python3.14 -I -S -B -m chameleon.simulator_init"
        ))
        self.assertFalse(any(line.startswith("poweroff ") for line in trace))

    def test_invalid_or_unsuccessful_sysctl_reads_prevent_python_handoff(self) -> None:
        for path, expected, invalid in ((IPV6_CONTROL, "1", "1\n0"), (PORT_FLOOR, "53", "5")):
            for value, status in ((invalid, 0), (expected, 1)):
                with self.subTest(path=path, value=value, status=status):
                    result, trace = self.run_mock(MARKER, sysctl_read=(path, value, status))
                    self.assertEqual(result.returncode, 44, result.stderr)
                    self.assertEqual(trace[-3:], [
                        f"cat {(self.root / path).as_posix()}", "poweroff -f", "sleep 2147483647",
                    ])
                    self.assertFalse(any(line.startswith(("ip ", "env ")) for line in trace))

    def test_ip_failure_cannot_fall_back_to_a_provider_or_other_workload(self) -> None:
        result, trace = self.run_mock(MARKER, fail_ip=True)
        self.assertEqual(result.returncode, 44, result.stderr)
        self.assertEqual(trace[-3:], ["ip link set dev lo up", "poweroff -f", "sleep 2147483647"])

    def test_shell_requires_the_sidecar_only_for_the_paired_profile(self) -> None:
        result, trace = self.run_mock(PAIRED_MARKER)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(trace, [])
        path = self.root / "etc/chameleon/simulator-peer.v1.json"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"mock peer record")
        result, trace = self.run_mock(MARKER)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(trace, [])

    def test_paired_shell_checks_both_links_and_leaves_address_setup_to_python(self) -> None:
        path = self.root / "etc/chameleon/simulator-peer.v1.json"
        path.parent.mkdir(parents=True)
        path.write_bytes(b"mock peer record")
        device = self.root / "sys/class/net/eth0"
        device.mkdir()
        (device / "type").write_bytes(b"1\n")
        settings = self.root / "proc/sys/net"
        directories = ("core", "ipv6/conf/eth0", *(f"ipv4/conf/{scope}" for scope in ("all", "default", "lo", "eth0")))
        for directory in directories:
            (settings / directory).mkdir(parents=True, exist_ok=True)
        result, trace = self.run_mock(PAIRED_MARKER)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((settings / "core/default_qdisc").read_bytes(), b"pfifo_fast\n")
        self.assertEqual((settings / "ipv4/ip_forward").read_bytes(), b"0\n")
        self.assertEqual((settings / "ipv6/conf/eth0/disable_ipv6").read_bytes(), b"1\n")
        self.assertEqual([line for line in trace if line.startswith("cat ")], [
            f"cat {(self.root / path).as_posix()}"
            for path in (IPV6_CONTROL, IPV6_CONTROL.replace("/lo/", "/eth0/"), PORT_FLOOR)
        ])
        self.assertFalse(any(line.startswith("ip ") for line in trace))
        self.assertTrue(trace[-1].endswith("-m chameleon.simulator_init"))
