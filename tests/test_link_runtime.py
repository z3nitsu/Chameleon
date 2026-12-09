# SPDX-License-Identifier: GPL-3.0-or-later

import json
import unittest
from dataclasses import replace
from hashlib import sha256

from chameleon.link_runtime import (
    LinkRuntimeError, inspect_link_argv, inspect_link_runtime, inspect_network_smoke_paired_link_argv,
    inspect_network_smoke_paired_link_runtime, inspect_paired_simulator_link_argv, inspect_paired_simulator_link_runtime,
)
from chameleon.probe_profile import (
    NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE, NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE, PROBE_KERNEL_COMMAND_LINE,
    SIMULATOR_PAIRED_KERNEL_COMMAND_LINE, SIMULATOR_PROBE_KERNEL_COMMAND_LINE,
)
from chameleon.simulator_link import LinkRole, LinkView, inspect_simulator_link
from test_qemu_runtime import BINDING, CMDLINE, DISK, DOMAIN, INITRD, KERNEL, UUID, argv_bytes
from test_simulator_link import ANALYSIS, POLICY, SIMULATOR, domain_xml, edit


_SIMULATOR_DISK = DISK.replace("analysis.qcow2", "simulator.qcow2")
_SIMULATOR_BINDING = replace(BINDING, domain_uuid=SIMULATOR.domain_uuid, disk_path=_SIMULATOR_DISK)
_SIMULATOR_NAME = "chameleon-simulator"
_TAP_FD = 41
_ACTIVE_IDS = {"analysis_active_id": 7, "simulator_active_id": 8}
_FDINFO = b"pos:\t0\nflags:\t02104002\nmnt_id:\t42\nino:\t281\niff:\tchana0\n"
_TAP = {"type": "tap", "id": "hostnet0", "fd": str(_TAP_FD)}
_NIC = {"driver": "virtio-net-pci", "id": "net0", "netdev": "hostnet0", "mac": ANALYSIS.mac_address,
        "bus": "pci.2", "addr": "0x0"}
_PORT = {"driver": "pcie-root-port", "id": "pci.2", "bus": "pcie.0", "addr": "0x3", "port": 24, "chassis": 2,
         "hotplug": False}


def _endpoint_pair(**overrides):
    inputs = {
        "analysis_xml": domain_xml(LinkRole.ANALYSIS, view=LinkView.ACTIVE),
        "simulator_xml": domain_xml(LinkRole.SIMULATOR, view=LinkView.ACTIVE).replace(DISK.encode(), _SIMULATOR_DISK.encode()),
        "view": LinkView.ACTIVE,
        **_ACTIVE_IDS,
    }
    return inspect_simulator_link(POLICY, **(inputs | overrides))


def _argv(*, netdev=_TAP, device=_NIC, port=_PORT, role=LinkRole.ANALYSIS, extra=()):
    if role is LinkRole.ANALYSIS:
        command = tuple(value.replace(f"domain-2-{DOMAIN}/", f"domain-7-{DOMAIN}/") for value in CMDLINE)
    else:
        command = tuple(
            value.replace(f"domain-2-{DOMAIN}/", f"domain-8-{_SIMULATOR_NAME}/")
            .replace(f"guest={DOMAIN},", f"guest={_SIMULATOR_NAME},")
            .replace(UUID, SIMULATOR.domain_uuid).replace(DISK, _SIMULATOR_DISK)
            for value in CMDLINE
        )
    for option, item in (("-device", port), ("-netdev", netdev), ("-device", device)):
        if item is not None:
            value = item if isinstance(item, str) else json.dumps(item, separators=(",", ":"))
            command = (*command, option, value)
    return argv_bytes((*command, *extra))


def _simulator_argv(command_line=SIMULATOR_PAIRED_KERNEL_COMMAND_LINE):
    return _argv(role=LinkRole.SIMULATOR, device=_NIC | {"mac": SIMULATOR.mac_address}).replace(
        PROBE_KERNEL_COMMAND_LINE.encode("ascii") + b"\0", command_line.encode("ascii") + b"\0", 1,
    )


def _network_smoke_argv(command_line=NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE):
    return _argv().replace(PROBE_KERNEL_COMMAND_LINE.encode("ascii") + b"\0", command_line.encode("ascii") + b"\0", 1)


class LinkRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.pair = _endpoint_pair()
        self.inputs = {"domain_name": DOMAIN, "kernel_path": KERNEL, "initrd_path": INITRD}

    def inspect(self, raw=None, **opts):
        return inspect_link_argv(self.pair.analysis, BINDING, argv=_argv() if raw is None else raw, **(self.inputs | opts))

    def test_native_tap_args_and_fdinfo_bind_to_the_checked_role(self):
        raw = _argv()
        arguments = self.inspect(raw)
        self.assertEqual((arguments.nic_alias, arguments.netdev_alias, arguments.tap_fd), ("net0", "hostnet0", _TAP_FD))
        self.assertEqual((arguments.pci_address, arguments.mac_address), ((0, 2, 0, 0), ANALYSIS.mac_address))
        self.assertEqual((arguments.domain_uuid, arguments.active_id, arguments.tap_name), (UUID, 7, ANALYSIS.tap_name))
        self.assertEqual(arguments.domain_xml_sha256, self.pair.analysis.domain_xml_sha256)
        self.assertEqual(arguments.argv_sha256, sha256(raw).hexdigest())
        facts = inspect_link_runtime(self.pair.analysis, BINDING, argv=raw, fdinfo_fd=_TAP_FD, fdinfo=_FDINFO, **self.inputs)
        self.assertEqual(facts.arguments, arguments)
        self.assertEqual(facts.fdinfo_sha256, sha256(_FDINFO).hexdigest())
        self.assertFalse(facts.live_containment_verified)

    def test_simulator_uses_its_own_projection_and_tap_identity(self):
        raw = _argv(role=LinkRole.SIMULATOR, device=_NIC | {"mac": SIMULATOR.mac_address})
        facts = inspect_link_runtime(
            self.pair.simulator, _SIMULATOR_BINDING, argv=raw, fdinfo_fd=_TAP_FD,
            fdinfo=_FDINFO.replace(b"chana0", b"chans0"), **(self.inputs | {"domain_name": _SIMULATOR_NAME}),
        )
        self.assertEqual((facts.arguments.domain_uuid, facts.arguments.active_id, facts.arguments.tap_name),
                         (SIMULATOR.domain_uuid, 8, SIMULATOR.tap_name))
        with self.assertRaises(LinkRuntimeError):
            self.inspect(raw)

    def test_paired_simulator_argv_and_fdinfo_require_the_enrolled_role_and_descriptor(self):
        argv = _simulator_argv()
        fdinfo = _FDINFO.replace(ANALYSIS.tap_name.encode(), SIMULATOR.tap_name.encode())
        inputs = self.inputs | {"domain_name": _SIMULATOR_NAME}
        arguments = inspect_paired_simulator_link_argv(self.pair.simulator, _SIMULATOR_BINDING, argv=argv, **inputs)
        facts = inspect_paired_simulator_link_runtime(
            self.pair.simulator, _SIMULATOR_BINDING, argv=argv, fdinfo_fd=_TAP_FD, fdinfo=fdinfo, **inputs,
        )
        self.assertEqual((arguments.domain_uuid, arguments.tap_name, arguments.tap_fd),
                         (SIMULATOR.domain_uuid, SIMULATOR.tap_name, _TAP_FD))
        self.assertEqual(arguments.argv_sha256, sha256(argv).hexdigest())
        self.assertEqual(facts.arguments, arguments)
        self.assertEqual(facts.fdinfo_sha256, sha256(fdinfo).hexdigest())
        for fd, saved in ((_TAP_FD + 1, fdinfo), (_TAP_FD, _FDINFO), (_TAP_FD, fdinfo.replace(b"02104002", b"02104000"))):
            with self.subTest(fd=fd, saved=saved), self.assertRaises(LinkRuntimeError):
                inspect_paired_simulator_link_runtime(
                    self.pair.simulator, _SIMULATOR_BINDING, argv=argv, fdinfo_fd=fd, fdinfo=saved, **inputs,
                )

    def test_saved_argv_and_fdinfo_inspectors_refuse_opposite_or_altered_boot_lines(self):
        inputs = self.inputs | {"domain_name": _SIMULATOR_NAME}
        fdinfo = _FDINFO.replace(ANALYSIS.tap_name.encode(), SIMULATOR.tap_name.encode())
        cases = (
            (inspect_paired_simulator_link_argv, inspect_paired_simulator_link_runtime, PROBE_KERNEL_COMMAND_LINE),
            (inspect_paired_simulator_link_argv, inspect_paired_simulator_link_runtime, SIMULATOR_PROBE_KERNEL_COMMAND_LINE),
            (inspect_paired_simulator_link_argv, inspect_paired_simulator_link_runtime, SIMULATOR_PAIRED_KERNEL_COMMAND_LINE + " "),
            (inspect_link_argv, inspect_link_runtime, SIMULATOR_PAIRED_KERNEL_COMMAND_LINE),
        )
        for inspect_argv, inspect_fdinfo, line in cases:
            argv = _simulator_argv(line)
            with self.subTest(line=line):
                with self.assertRaisesRegex(LinkRuntimeError, "direct boot artifacts"):
                    inspect_argv(self.pair.simulator, _SIMULATOR_BINDING, argv=argv, **inputs)
                with self.assertRaisesRegex(LinkRuntimeError, "direct boot artifacts"):
                    inspect_fdinfo(self.pair.simulator, _SIMULATOR_BINDING, argv=argv, fdinfo_fd=_TAP_FD, fdinfo=fdinfo, **inputs)

    def test_network_smoke_link_binds_exact_paired_argv_and_analysis_fdinfo(self):
        argv = _network_smoke_argv()
        arguments = inspect_network_smoke_paired_link_argv(self.pair.analysis, BINDING, argv=argv, **self.inputs)
        facts = inspect_network_smoke_paired_link_runtime(
            self.pair.analysis, BINDING, argv=argv, fdinfo_fd=_TAP_FD, fdinfo=_FDINFO, **self.inputs,
        )
        self.assertEqual((arguments.tap_name, arguments.tap_fd, arguments.argv_sha256),
                         (ANALYSIS.tap_name, _TAP_FD, sha256(argv).hexdigest()))
        self.assertEqual(facts.arguments, arguments)
        self.assertEqual(facts.fdinfo_sha256, sha256(_FDINFO).hexdigest())
        self.assertFalse(facts.live_containment_verified)
        with self.assertRaises(LinkRuntimeError):
            inspect_network_smoke_paired_link_runtime(
                self.pair.analysis, BINDING, argv=argv, fdinfo_fd=_TAP_FD + 1, fdinfo=_FDINFO, **self.inputs,
            )

    def test_network_smoke_link_wrappers_keep_boot_profiles_disjoint(self):
        cases = (
            (inspect_link_argv, inspect_link_runtime, NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE),
            (inspect_paired_simulator_link_argv, inspect_paired_simulator_link_runtime, NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE),
            *((inspect_network_smoke_paired_link_argv, inspect_network_smoke_paired_link_runtime, line) for line in (
                PROBE_KERNEL_COMMAND_LINE, SIMULATOR_PROBE_KERNEL_COMMAND_LINE, SIMULATOR_PAIRED_KERNEL_COMMAND_LINE,
                NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE, NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE + " ",
            )),
        )
        for inspect_argv, inspect_fdinfo, line in cases:
            with self.subTest(inspector=inspect_argv.__name__, line=line):
                argv = _network_smoke_argv(line)
                with self.assertRaisesRegex(LinkRuntimeError, "direct boot artifacts"):
                    inspect_argv(self.pair.analysis, BINDING, argv=argv, **self.inputs)
                with self.assertRaisesRegex(LinkRuntimeError, "direct boot artifacts"):
                    inspect_fdinfo(self.pair.analysis, BINDING, argv=argv, fdinfo_fd=_TAP_FD, fdinfo=_FDINFO, **self.inputs)

    def test_requires_one_json_tap_with_only_an_inherited_decimal_fd(self):
        native = _TAP.copy()
        del native["fd"]
        for netdev in (
            None, "tap,fd=41,id=hostnet0", '{"type":"tap","type":"tap","id":"hostnet0","fd":"41"}', native,
            _TAP | {"type": "user"}, _TAP | {"type": "stream"}, _TAP | {"id": "foreign"},
            *(_TAP | {"fd": fd} for fd in (True, 41, "041", "0x29", "2", "tap0", "41:42", "2147483648")),
            *(_TAP | {key: value} for key, value in (
                ("fds", "41:42"), ("ifname", "chana0"), ("script", "no"), ("downscript", "no"),
                ("helper", "/fixture/helper"), ("vhost", True), ("vhost", False), ("vhostfd", "42"), ("sndbuf", 4096),
            )),
        ):
            with self.subTest(netdev=netdev), self.assertRaises(LinkRuntimeError):
                self.inspect(_argv(netdev=netdev))
        with self.assertRaises(LinkRuntimeError):
            self.inspect(_argv(extra=("-netdev", json.dumps(_TAP))))

    def test_requires_exact_nic_alias_mac_slot_and_matching_root_port(self):
        for device in (
            None, _NIC | {"driver": "virtio-net-pci-non-transitional"}, _NIC | {"id": "net1"},
            _NIC | {"netdev": "hostnet1"}, _NIC | {"mac": SIMULATOR.mac_address}, _NIC | {"bus": "pci.1"},
            _NIC | {"addr": "0x0.0x0"}, _NIC | {"addr": "0x1"}, _NIC | {"romfile": "/fixture/rom"},
            _NIC | {"mq": True},
        ):
            with self.subTest(device=device), self.assertRaises(LinkRuntimeError):
                self.inspect(_argv(device=device))
        no_hotplug = _PORT.copy()
        del no_hotplug["hotplug"]
        for port in (
            None, no_hotplug, _PORT | {"hotplug": True}, _PORT | {"hotplug": 0}, _PORT | {"id": "pci.3"},
            _PORT | {"bus": "pci.1"}, _PORT | {"addr": "0x4"}, _PORT | {"port": 16}, _PORT | {"chassis": 2.0},
        ):
            with self.subTest(port=port), self.assertRaises(LinkRuntimeError):
                self.inspect(_argv(port=port))
        for device in (_NIC, _PORT, {"driver": "virtio-blk-pci", "bus": "pci.2", "id": "another"}):
            with self.assertRaises(LinkRuntimeError):
                self.inspect(_argv(extra=("-device", json.dumps(device))))

    def test_root_port_projection_requires_explicitly_disabled_hotplug(self):
        active = domain_xml(LinkRole.ANALYSIS, view=LinkView.ACTIVE)
        selector = "devices/controller[@index='2']/target"
        no_hotplug = _PORT.copy()
        del no_hotplug["hotplug"]
        for observed in (
            edit(active, selector, lambda target: target.attrib.pop("hotplug")),
            edit(active, selector, lambda target: target.set("hotplug", "on")),
        ):
            endpoint = _endpoint_pair(analysis_xml=observed).analysis
            with self.assertRaisesRegex(LinkRuntimeError, "explicitly disable hotplug"):
                inspect_link_argv(endpoint, BINDING, argv=_argv(port=no_hotplug), **self.inputs)

    def test_refuses_a_different_projected_pci_controller_alias_or_device_model(self):
        active = domain_xml(LinkRole.ANALYSIS, view=LinkView.ACTIVE)
        selector = "devices/controller[@type='pci'][@index='2']"
        wrong_alias = edit(active, selector, lambda node: node.append(node.makeelement("alias", {"name": "pci.3"})))
        wrong_model = edit(active, f"{selector}/model", lambda node: node.set("name", "ioh3420"))
        for altered in (wrong_alias, wrong_model):
            endpoint = _endpoint_pair(analysis_xml=altered).analysis
            with self.assertRaisesRegex(LinkRuntimeError, "unsupported QEMU"):
                inspect_link_argv(endpoint, BINDING, argv=_argv(), **self.inputs)

    def test_does_not_bypass_baseline_guards_or_share_serial_or_monitor_fds(self):
        for option in (
            ("-net", "none"), ("-nic", "none"), ("-readconfig", "/fixture/alternate"),
            ("-blockdev", '{"driver":"nbd","node-name":"libvirt-1-storage"}'),
            ("-device", '{"driver":"e1000","netdev":"hostnet0"}'),
            ("-chardev", "socket,id=alternate,host=127.0.0.1,port=1234"),
            ("-object", '{"qom-type":"rng-egd","id":"external"}'),
        ):
            with self.subTest(option=option), self.assertRaises(LinkRuntimeError):
                self.inspect(_argv(extra=option))
        for fd in ("30", "33"):
            with self.assertRaisesRegex(LinkRuntimeError, "conflicts"):
                self.inspect(_argv(netdev=_TAP | {"fd": fd}))
        for previous, changed in ((b"-nodefaults\0", b""), (KERNEL.encode(), b"/fixture/other-kernel"),
                                  (b"domain-7-chameleon-analysis", b"domain-2-chameleon-analysis")):
            with self.assertRaises(LinkRuntimeError):
                self.inspect(_argv().replace(previous, changed, 1))

    def test_requires_the_explicit_reviewed_sandbox_option(self):
        raw = _argv()
        sandbox = b"-sandbox\0on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny\0"
        self.assertIn(sandbox, raw)
        with self.assertRaisesRegex(LinkRuntimeError, "explicit sandbox"):
            self.inspect(raw.replace(sandbox, b"", 1))
        for label, altered in (
            ("disabled", raw.replace(sandbox, b"-sandbox\0off\0", 1)),
            ("partial", raw.replace(sandbox, b"-sandbox\0on\0", 1)),
            ("duplicate", raw + sandbox),
        ):
            with self.subTest(label=label), self.assertRaises(LinkRuntimeError):
                self.inspect(altered)

    def test_fdinfo_must_have_the_exact_enrolled_name_and_descriptor_label(self):
        for data in (
            b"", b" " * 513, _FDINFO[:-1], _FDINFO.replace(b"chana0", b"chans0"), _FDINFO.replace(b"iff:", b"other:"),
            _FDINFO.replace(b"pos:\t0\n", b""), _FDINFO + b"iff:\tchana0\n",
            _FDINFO.replace(b"iff:\tchana0", b"iff:\tchana0\x00"), _FDINFO.replace(b"02104002", b"02104008"),
        ):
            with self.subTest(data=data[-100:]), self.assertRaises(LinkRuntimeError):
                inspect_link_runtime(self.pair.analysis, BINDING, argv=_argv(), fdinfo_fd=_TAP_FD, fdinfo=data, **self.inputs)
        for label in (_TAP_FD + 1, str(_TAP_FD), True):
            with self.assertRaisesRegex(LinkRuntimeError, "descriptor differs"):
                inspect_link_runtime(self.pair.analysis, BINDING, argv=_argv(), fdinfo_fd=label, fdinfo=_FDINFO, **self.inputs)

    def test_fdinfo_requires_read_write_access(self):
        for flags in (b"02104000", b"02104001", b"02104003"):
            fdinfo = _FDINFO.replace(b"02104002", flags)
            with self.subTest(flags=flags), self.assertRaisesRegex(LinkRuntimeError, "read-write"):
                inspect_link_runtime(
                    self.pair.analysis, BINDING, argv=_argv(), fdinfo_fd=_TAP_FD, fdinfo=fdinfo, **self.inputs,
                )
        fdinfo = _FDINFO.replace(b"02104002", b"02")
        inspect_link_runtime(self.pair.analysis, BINDING, argv=_argv(), fdinfo_fd=_TAP_FD, fdinfo=fdinfo, **self.inputs)

    def test_requires_bounded_nul_bytes_and_an_active_projection(self):
        for raw in (b"", b"x" * 65537, _argv()[:-1], _argv() + b"\0", b"\xff" + _argv(),
                    _argv().replace(b"/usr/bin/qemu-system-x86_64", b"/fixture/qemu")):
            with self.assertRaises(LinkRuntimeError):
                self.inspect(raw)
        for endpoint in (
            replace(self.pair.analysis, active_id=None), replace(self.pair.analysis, alias=None),
            replace(self.pair.analysis, pci_address=(0, 0, 0, 0)), replace(self.pair.analysis, active_id=9),
        ):
            with self.assertRaises(LinkRuntimeError):
                inspect_link_argv(endpoint, BINDING, argv=_argv(), **self.inputs)


if __name__ == "__main__":
    unittest.main()
