# SPDX-License-Identifier: GPL-3.0-or-later

import os
import socket
import subprocess
import sys
import unittest
from contextlib import ExitStack, nullcontext
from types import SimpleNamespace
from unittest.mock import call, patch

from chameleon import simulator_listeners as listeners
from chameleon.host_link_identity import HostLinkIdentityError, PinnedNetworkNamespace
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.simulator_listeners import (
    SimulatorListenerError, SimulatorListenersPending, require_clean_simulator_listeners, require_simulator_listeners,
)


_DNS_PID, _HTTP_PID = 401, 402
_DNS_TCP, _DNS_UDP, _HTTP_TCP = 30260, 30261, 30262
_TABLES = ("tcp", "tcp6", "udp", "udp6")
_NATIVE_ADDRESS = f"{int.from_bytes(bytes((192, 0, 2, 2)), sys.byteorder):08X}"


def _table(name: str, *rows: bytes) -> bytes:
    remote = b"remote_address" if name.endswith("6") else b"rem_address"
    header = b"  sl local_address  " + remote + b"   st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode"
    if name.startswith("udp"):
        header += b" ref pointer drops"
    return b"\n".join((header, *rows, b""))


def _row(name: str, port: int, inode: int, *, address=None, state=None, remote=None, remote_port=0, short=False) -> bytes:
    ipv6 = name.endswith("6")
    udp = name.startswith("udp")
    if address is None:
        address = "0" * 32 if ipv6 else _NATIVE_ADDRESS
    if state is None:
        state = "07" if udp else "0A"
    if remote is None:
        remote = "0" * len(address)
    tail = "0" if udp else "100 0 0 10 0"
    if short:
        tail = ""
    return (
        f"   2: {address}:{port:04X} {remote}:{remote_port:04X} {state} 00000000:00000000 "
        f"00:00000000 00000000 104 0 {inode} 1 0000000000000000 {tail}   "
    ).encode("ascii")


class SimulatorListenerTests(unittest.TestCase):
    def setUp(self):
        namespace = NetworkNamespaceIdentity(boot_id="8370f89c-857d-4dcc-9eee-9727a831bb15", device=1, inode=91)
        self.pin = PinnedNetworkNamespace(10, 11, namespace)
        self.empty = {name: _table(name) for name in _TABLES}
        self.dns_tcp = _row("tcp", 53, _DNS_TCP)
        self.dns_udp = _row("udp", 53, _DNS_UDP)
        self.http_tcp = _row("tcp", 8080, _HTTP_TCP)
        self.active = self.empty | {"tcp": _table("tcp", self.dns_tcp, self.http_tcp), "udp": _table("udp", self.dns_udp)}
        self.owned = {501: frozenset((_DNS_TCP, _DNS_UDP)), 502: frozenset((_HTTP_TCP,))}

    def _observe(self, before, after=None, *, clean=False, dns_pid=_DNS_PID, http_pid=_HTTP_PID, fd_samples=None,
                 pin_error=None, generation=None):
        after = before if after is None else after
        payloads = [sample[name] for sample in (before, after) for name in _TABLES]
        directory = {(12, "fdinfo"): 13, (12, "net"): 14, (10, str(_DNS_PID)): 21, (10, str(_HTTP_PID)): 22,
                     (21, "ns"): 31, (22, "ns"): 32, (21, "fd"): 501, (22, "fd"): 502}
        if fd_samples is None:
            fd_samples = lambda fd: self.owned[fd]
        if generation is None:
            generation = lambda _process, _namespace, pid, _pin: pid + 10
        with (
            patch.object(listeners.sys, "platform", "linux"),
            patch.object(PinnedNetworkNamespace, "recheck", side_effect=pin_error) as recheck,
            patch.object(listeners, "_descend", return_value=12) as descend,
            patch.object(listeners, "_open_directory", side_effect=lambda _, name, parent: directory[parent, name]),
            patch.object(listeners.os, "fstat", return_value=SimpleNamespace(st_ino=50)),
            patch.object(listeners, "_mount_id", return_value=51),
            patch.object(listeners, "_read_table", side_effect=payloads) as read,
            patch.object(listeners, "_child_start", side_effect=generation),
            patch.object(listeners, "_socket_inodes", side_effect=fd_samples),
        ):
            if clean:
                require_clean_simulator_listeners(self.pin)
            else:
                require_simulator_listeners(self.pin, dns_pid=dns_pid, http_pid=http_pid)
            self.assertEqual(recheck.call_count, 2)
            self.assertEqual(read.call_args_list, [call(14, 13, 51, name) for name in _TABLES * 2])
            self.assertEqual(descend.call_args.args[1], 10)
            self.assertEqual(descend.call_args.args[3], "task")

    def test_clean_and_exact_enabled_profiles(self):
        self._observe(self.empty, clean=True)
        self._observe(self.active)
        http_only = self.empty | {"tcp": _table("tcp", self.http_tcp)}
        self._observe(http_only, dns_pid=None)
        dns_only = self.empty | {"tcp": _table("tcp", self.dns_tcp), "udp": _table("udp", self.dns_udp)}
        self._observe(dns_only, http_pid=None)

    def test_excludes_established_tcp_syn_and_time_wait_from_port_inventory(self):
        first = self.empty | {"tcp": _table("tcp", _row("tcp", 8080, 100, state="01", remote_port=52112))}
        second = self.empty | {
            "tcp": _table("tcp", _row("tcp", 8080, 0, state="06", remote_port=52112, short=True)),
            "tcp6": _table("tcp6", _row("tcp6", 53, 0, state="03", remote_port=52113, short=True)),
        }
        self._observe(first, second, clean=True)

    def test_rejects_occupied_clean_ports_and_alternative_active_bindings(self):
        for name, row in (
            ("tcp", _row("tcp", 8080, 70, address="00000000")),
            ("tcp6", _row("tcp6", 8080, 70)),
            ("udp6", _row("udp6", 53, 70)),
            ("udp", _row("udp", 8080, 70)),
        ):
            one = self.empty | {name: _table(name, row)}
            with self.subTest(name=name):
                for clean in (True, False):
                    with self.assertRaisesRegex(SimulatorListenerError, "unexpected"):
                        self._observe(one, clean=clean)
        with self.assertRaisesRegex(SimulatorListenerError, "unexpected"):
            self._observe(self.active, dns_pid=None)

    def test_rejects_duplicate_address_or_inode_and_non_listening_dns_udp(self):
        overrides = (
            {"tcp": _table("tcp", self.http_tcp, self.dns_tcp, _row("tcp", 53, 70))},
            {"tcp": _table("tcp", self.http_tcp, _row("tcp", 53, _HTTP_TCP))},
            {"udp": _table("udp", _row("udp", 53, _DNS_UDP, state="01", remote_port=12345))},
        )
        for override in overrides:
            with self.subTest(override=override), self.assertRaisesRegex(SimulatorListenerError, "unexpected"):
                self._observe(self.active | override)

    def test_pending_when_only_expected_sockets_are_missing_or_appear(self):
        partial = self.active | {"udp": _table("udp")}
        for before, after in ((self.empty, self.empty), (partial, partial), (partial, self.active)):
            with self.subTest(before=before, after=after), self.assertRaises(SimulatorListenersPending):
                self._observe(before, after)
        with self.assertRaisesRegex(SimulatorListenerError, "changed"):
            self._observe(self.active, partial)
        replacement = self.active | {"udp": _table("udp", _row("udp", 53, 99))}
        self.owned[501] |= {99}
        with self.assertRaisesRegex(SimulatorListenerError, "changed"):
            self._observe(self.active, replacement)

    def test_rejects_wrong_missing_ambiguous_or_changed_fd_holders(self):
        for fd_samples in (
            [frozenset(), frozenset((_DNS_TCP, _DNS_UDP, _HTTP_TCP))],
            [self.owned[501], self.owned[502] | {_DNS_TCP}],
            [self.owned[501], self.owned[502], frozenset((_DNS_TCP,)), self.owned[502]],
        ):
            with self.subTest(fd_samples=fd_samples), self.assertRaisesRegex(SimulatorListenerError, "enrolled provider"):
                self._observe(self.active, fd_samples=fd_samples)
        partial = self.active | {"udp": _table("udp")}
        with self.assertRaisesRegex(SimulatorListenerError, "enrolled provider"):
            self._observe(partial, fd_samples=[frozenset(), self.owned[502]])

    def test_unavailable_or_malformed_proc_data_is_hard_failure(self):
        cases = (
            b"\n", b"", _table("tcp")[:-1], _table("tcp6"), _table("tcp", b"bad row"),
            _table("tcp", _row("tcp", 53, 0)), _table("tcp", _row("tcp", 53, _DNS_TCP, short=True)),
            _table("tcp", _row("tcp", 53, _DNS_TCP, state="FF")),
            b"x" * (256 * 1024) + b"\n", PermissionError("denied"), FileNotFoundError("absent"),
        )
        for raw in cases:
            with self.subTest(case=type(raw)), self.assertRaises(SimulatorListenerError) as error:
                self._observe(self.empty | {"tcp": raw})
            self.assertNotIsInstance(error.exception, SimulatorListenersPending)

    def test_refuses_namespace_and_child_generation_changes(self):
        for error in ([HostLinkIdentityError("namespace changed")], [None, HostLinkIdentityError("changed")]):
            with self.assertRaisesRegex(SimulatorListenerError, "could not be read"):
                self._observe(self.active, pin_error=error)
        with self.assertRaisesRegex(SimulatorListenerError, "generation"):
            self._observe(self.active, generation=[1, 2, 3, 2])
        for invalid in ((True, _HTTP_PID), (0, _HTTP_PID), (_DNS_PID, _DNS_PID), (1 << 31, _HTTP_PID)):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(SimulatorListenerError, "distinct"):
                require_simulator_listeners(self.pin, dns_pid=invalid[0], http_pid=invalid[1])

    def test_child_generation_parses_kernel_stat_and_matches_direct_parent_and_namespace(self):
        def kernel_stat(parent: int, state: bytes = b"S") -> bytes:
            tail = b" ".join((state, str(parent).encode(), *([b"0"] * 17), b"49102", b"0"))
            return b"401 (name ) tricky) " + tail + b"\n"

        with patch.object(listeners, "_read_entry", return_value=kernel_stat(os.getpid())), \
             patch.object(listeners.os, "readlink", return_value="net:[91]"):
            self.assertEqual(listeners._child_start(21, 31, _DNS_PID, self.pin), 49102)
        for raw, namespace in ((kernel_stat(os.getpid() + 1), "net:[91]"), (kernel_stat(os.getpid(), b"Z"), "net:[91]"),
                               (kernel_stat(os.getpid()), "net:[92]")):
            with (
                patch.object(listeners, "_read_entry", return_value=raw),
                patch.object(listeners.os, "readlink", return_value=namespace),
                self.assertRaises(SimulatorListenerError),
            ):
                listeners._child_start(21, 31, _DNS_PID, self.pin)

    def test_socket_fd_reader_ignores_non_sockets_and_bounds_the_scan(self):
        def inspect(names, targets):
            with (
                patch.object(listeners, "_open_directory", return_value=786),
                patch.object(listeners.os, "scandir", return_value=nullcontext(SimpleNamespace(name=name) for name in names)),
                patch.object(listeners.os, "readlink", side_effect=targets),
            ):
                return listeners._socket_inodes(501)

        self.assertEqual(inspect(["0", "1", "2", "3"], ["/dev/null", "pipe:[11]", "socket:[53]", FileNotFoundError()]), {53})
        with self.assertRaisesRegex(SimulatorListenerError, "inspection profile"):
            inspect(map(str, range(257)), ["/dev/null"] * 256)
        with self.assertRaisesRegex(SimulatorListenerError, "malformed"):
            inspect(["3"], ["socket:[0]"])

    @unittest.skipUnless(sys.platform == "linux", "requires Linux child proc entries")
    def test_native_owned_child_proc_with_anonymous_unix_socket(self):
        script = (
            "import socket, sys\n"
            "with socket.socket(fileno=int(sys.argv[1])) as control:\n"
            "    control.sendall(b'R')\n"
            "    control.recv(1)\n"
        )
        parent_socket, child_socket = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        with parent_socket, child_socket:
            parent_socket.settimeout(3)
            inherited = child_socket.fileno()
            socket_inode = os.fstat(inherited).st_ino
            child = subprocess.Popen(
                (sys.executable, "-I", "-B", "-c", script, str(inherited)),
                pass_fds=(inherited,), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            try:
                child_socket.close()
                self.assertEqual(parent_socket.recv(1), b"R")
                with ExitStack() as stack:
                    process = listeners._open_directory(stack, f"/proc/{child.pid}")
                    namespace = listeners._open_directory(stack, "ns", parent=process)
                    fd = listeners._open_directory(stack, "fd", parent=process)
                    network = os.open("net", os.O_RDONLY | os.O_CLOEXEC, dir_fd=namespace)
                    stack.callback(os.close, network)
                    metadata = os.fstat(network)
                    identity = NetworkNamespaceIdentity(
                        boot_id=self.pin.identity.boot_id, device=metadata.st_dev, inode=metadata.st_ino,
                    )
                    # The helpers use the child namespace identity only. This
                    # test does not acquire a calling-thread namespace pin.
                    view = SimpleNamespace(identity=identity)
                    start = listeners._child_start(process, namespace, child.pid, view)
                    self.assertGreater(start, 0)
                    self.assertIn(socket_inode, listeners._socket_inodes(fd))
                    self.assertEqual(listeners._child_start(process, namespace, child.pid, view), start)
            finally:
                parent_socket.close()
                try:
                    child.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=3)
            self.assertEqual(child.returncode, 0)
