# SPDX-License-Identifier: GPL-3.0-or-later
"""Closed Q35 launch profile for the private framed stream backend."""

import json
import unittest
from dataclasses import replace
from hashlib import sha256

from chameleon.qemu_stream_launch import QemuStreamLaunchError, inspect_qemu_stream_launch
from chameleon.probe_profile import PROBE_KERNEL_COMMAND_LINE
from test_qemu_runtime import BINDING, CMDLINE, DOMAIN, INITRD, KERNEL, UUID, argv_bytes


BACKEND_FD = 34
MONITOR_FD = 30
PCI_SLOT = 5
GUEST_MAC = bytes.fromhex("525400123456")
ACTIVE_ID = 2
BACKEND = {
    "type": "stream", "id": "hostnet0", "addr": {"type": "fd", "str": "34"},
    "server": False, "reconnect-ms": 0,
}
DISABLED_OFFLOADS = (
    "csum", "guest_csum", "gso", "guest_tso4", "guest_tso6", "guest_ecn", "guest_ufo", "host_tso4",
    "host_tso6", "host_ecn", "host_ufo", "mrg_rxbuf", "ctrl_guest_offloads", "mq", "rss", "hash",
    "guest_rsc_ext", "guest_uso4", "guest_uso6", "host_uso", "host_tunnel", "host_tunnel_csum", "guest_tunnel",
    "guest_tunnel_csum",
)
NIC = {
    "driver": "virtio-net-pci", "id": "net0", "netdev": "hostnet0", "mac": "52:54:00:12:34:56", "bus": "pcie.0",
    "addr": "0x5", "host_mtu": 1500, **dict.fromkeys(DISABLED_OFFLOADS, False),
}


def option(value):
    return value if isinstance(value, str) else json.dumps(value, separators=(",", ":"))


def stream_argv(*, baseline=CMDLINE, backend=BACKEND, nic=NIC, extra=()):
    args = tuple(baseline)
    for name, value in (("-netdev", backend), ("-device", nic)):
        if value is not None:
            args += (name, option(value))
    return argv_bytes((*args, *extra))


def replace_value(args, name, value):
    index = args.index(name) + 1
    return (*args[:index], value, *args[index + 1:])


class QemuStreamLaunchTests(unittest.TestCase):
    def inspect(self, raw=None, **overrides):
        inputs = {
            "argv": stream_argv() if raw is None else raw, "binding": BINDING, "domain_name": DOMAIN,
            "active_id": ACTIVE_ID, "kernel_path": KERNEL, "initrd_path": INITRD,
            "kernel_cmdline": PROBE_KERNEL_COMMAND_LINE, "expected_mac": GUEST_MAC,
            "expected_backend_fd": BACKEND_FD, "pci_slot": PCI_SLOT,
        }
        return inspect_qemu_stream_launch(**(inputs | overrides))

    def test_closed_launch_records_original_bytes_and_exact_descriptor_and_slot(self):
        raw = stream_argv()
        result = self.inspect(raw)
        self.assertEqual((result.domain_uuid, result.active_id, result.argv_sha256),
                         (UUID, ACTIVE_ID, sha256(raw).hexdigest()))
        self.assertEqual((result.backend_fd, result.guest_mac, result.pci_slot), (BACKEND_FD, GUEST_MAC, PCI_SLOT))
        self.assertIsNone(result.monitor_fd)

    def test_explicit_native_version_is_only_for_diskless_provider_mode(self):
        self.assertEqual(self.inspect().active_id, ACTIVE_ID)
        with self.assertRaisesRegex(QemuStreamLaunchError, "requires a diskless launch"):
            self.inspect(native_qemu_version=(10, 2, 1))

    def test_active_libvirt_requires_legacy_argv0_and_refuses_native_path_enrollment(self):
        executable = "/opt/chameleon/qemu/bin/qemu-system-x86_64"
        raw = stream_argv(baseline=(executable, *CMDLINE[1:]))
        with self.assertRaisesRegex(QemuStreamLaunchError, "unapproved argv0"):
            self.inspect(raw)
        for argv, expected in ((raw, executable), (stream_argv(), CMDLINE[0])):
            with self.subTest(expected=expected), self.assertRaisesRegex(QemuStreamLaunchError, "diskless launch"):
                self.inspect(argv, native_executable_path=expected)

    def test_requires_explicit_enrolled_connected_monitor_and_preserves_distinct_slots(self):
        server = "socket,id=charmonitor,fd=30,server=on,wait=off"
        index = CMDLINE.index(server)
        raw = stream_argv(baseline=(*CMDLINE[:index], "socket,id=charmonitor,fd=30,server=off", *CMDLINE[index + 1:]))
        observed = self.inspect(raw, expected_monitor_fd=MONITOR_FD)
        self.assertEqual((observed.monitor_fd, observed.backend_fd), (MONITOR_FD, BACKEND_FD))
        self.assertEqual(observed.argv_sha256, sha256(raw).hexdigest())
        for command, descriptor in ((raw, None), (stream_argv(), MONITOR_FD), (raw, 31), (raw, True)):
            with self.subTest(descriptor=descriptor), self.assertRaises(QemuStreamLaunchError):
                self.inspect(command, expected_monitor_fd=descriptor)

    def test_refuses_connected_monitor_over_other_backends_or_fd_aliases(self):
        server = "socket,id=charmonitor,fd=30,server=on,wait=off"
        index = CMDLINE.index(server)
        cases = (
            ("socket,id=charmonitor,path=/private/monitor.sock,server=off", MONITOR_FD),
            ("socket,id=charmonitor,host=127.0.0.1,port=4001,server=off", MONITOR_FD),
            ("socket,id=charmonitor,fd=30,server=off,wait=off", MONITOR_FD),
            ("socket,id=charmonitor,fd=30,server=off,reconnect-ms=1", MONITOR_FD),
            ("socket,id=charmonitor,fd=33,server=off", 33),
            ("socket,id=charmonitor,fd=34,server=off", BACKEND_FD),
        )
        for option, descriptor in cases:
            raw = stream_argv(baseline=(*CMDLINE[:index], option, *CMDLINE[index + 1:]))
            with self.subTest(option=option), self.assertRaises(QemuStreamLaunchError):
                self.inspect(raw, expected_monitor_fd=descriptor)
        mon_index = CMDLINE.index("-mon")
        without_monitor = tuple(value for position, value in enumerate(CMDLINE)
                                if position not in (index - 1, index, mon_index, mon_index + 1))
        self.assertIsNone(self.inspect(stream_argv(baseline=without_monitor)).monitor_fd)
        with self.assertRaises(QemuStreamLaunchError):
            self.inspect(stream_argv(baseline=without_monitor), expected_monitor_fd=MONITOR_FD)

    def test_refuses_address_backend_alias_reconnect_and_noncanonical_descriptor(self):
        cases = (
            None, "stream,id=hostnet0,addr.type=fd,addr.str=34,server=off,reconnect-ms=0",
            {key: value for key, value in BACKEND.items() if key != "server"},
            {key: value for key, value in BACKEND.items() if key != "reconnect-ms"},
            BACKEND | {"type": "user"}, BACKEND | {"id": "foreign"}, BACKEND | {"server": True},
            BACKEND | {"server": 0}, BACKEND | {"reconnect-ms": 1}, BACKEND | {"reconnect-ms": False},
            BACKEND | {"addr": {"type": "unix", "path": "/unused/simulator.sock"}},
            BACKEND | {"addr": {"type": "fd", "str": 34}}, BACKEND | {"addr": {"type": "fd", "str": "034"}},
            BACKEND | {"addr": {"type": "fd", "str": "35"}}, BACKEND | {"addr": {"type": "fd", "str": "34", "fd": 34}},
            BACKEND | {"vhost": False}, option(BACKEND).replace('"type":"stream"', '"type":"user","type":"stream"'),
        )
        for backend in cases:
            with self.subTest(backend=backend), self.assertRaises(QemuStreamLaunchError):
                self.inspect(stream_argv(backend=backend))

    def test_requires_explicit_boolean_disable_for_all_reviewed_offloads(self):
        for offload in DISABLED_OFFLOADS:
            missing = {key: value for key, value in NIC.items() if key != offload}
            for nic in (missing, NIC | {offload: True}, NIC | {offload: 0}):
                with self.subTest(offload=offload, value=nic.get(offload)), self.assertRaises(QemuStreamLaunchError):
                    self.inspect(stream_argv(nic=nic))

    def test_refuses_wrong_nic_profile_duplicate_net_backends_and_aliases(self):
        for delta in ({"bus": "pci.1"}, {"addr": "0x6"}, {"id": "console0"}, {"driver": "e1000"},
                      {"netdev": "unused"}, {"mac": "52:54:00:12:34:57"}, {"host_mtu": 9000}, {"vhost": False}):
            with self.subTest(delta=delta), self.assertRaises(QemuStreamLaunchError):
                self.inspect(stream_argv(nic=NIC | delta))
        for extra in (
            ("-nic", "none"), ("-netdev", option(BACKEND)), ("-device", option(NIC)),
            ("-chardev", "stdio,id=foreign"), ("-device", '{"driver":"virtio-blk-pci","id":"net0"}'),
            ("-device", '{"driver":"virtio-blk-pci","id":"reviewed-no-alias","bus":"pcie.0","addr":"0x5"}'),
            ("-device", '{"driver":"pcie-root-port","id":"reviewed-occupied","bus":"pcie.0","addr":"0x5.0"}'),
        ):
            with self.subTest(extra=extra), self.assertRaises(QemuStreamLaunchError):
                self.inspect(stream_argv(extra=extra))

    def test_refuses_serial_and_monitor_descriptor_collisions_and_drift_of_boot_profile(self):
        for descriptor in (30, 33):
            backend = BACKEND | {"addr": {"type": "fd", "str": str(descriptor)}}
            with self.subTest(descriptor=descriptor), self.assertRaises(QemuStreamLaunchError):
                self.inspect(stream_argv(backend=backend), expected_backend_fd=descriptor)

        for flag in ("-S", "-nodefaults", "-no-user-config"):
            with self.subTest(flag=flag), self.assertRaises(QemuStreamLaunchError):
                self.inspect(stream_argv(baseline=tuple(value for value in CMDLINE if value != flag)))
        for name, value in (("-uuid", UUID.upper()), ("-kernel", KERNEL + ".other"), ("-initrd", INITRD + ".other"),
                            ("-append", PROBE_KERNEL_COMMAND_LINE + " unapproved=1"),
                            ("-sandbox", "off"), ("-machine", "pc-i440fx-10.2")):
            with self.subTest(name=name), self.assertRaises(QemuStreamLaunchError):
                self.inspect(stream_argv(baseline=replace_value(CMDLINE, name, value)))

    def test_refuses_stale_enrollment_and_unbounded_or_malformed_proc_argv(self):
        for changes in (
            {"active_id": 3}, {"active_id": True}, {"domain_name": "foreign"}, {"expected_backend_fd": 0},
            {"pci_slot": 31}, {"pci_slot": True}, {"expected_mac": b"\xff" * 6},
            {"binding": replace(BINDING, domain_uuid="12345678-1234-4234-8234-123456789abd")},
        ):
            with self.subTest(changes=changes), self.assertRaises(QemuStreamLaunchError):
                self.inspect(**changes)
        raw = stream_argv()
        for case in (raw[:-1], raw + b"\x00", raw + b"x" * (64 * 1024), raw.replace(b"virtio-net-pci", b"\xff")):
            with self.subTest(length=len(case)), self.assertRaises(QemuStreamLaunchError):
                self.inspect(case)


if __name__ == "__main__":
    unittest.main()
