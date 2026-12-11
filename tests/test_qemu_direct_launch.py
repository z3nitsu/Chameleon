# SPDX-License-Identifier: GPL-3.0-or-later

from dataclasses import replace
from hashlib import sha256
import json
import unittest

from chameleon.probe_profile import (
    ISOLATION_PROBE_KERNEL_COMMAND_LINE, SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE, UDP_PEER_PROBE_KERNEL_COMMAND_LINE,
)
from chameleon.qemu_batch_journal import BatchMember, BatchOwner
from chameleon.qemu_direct_launch import build_direct_qemu_argv
from chameleon.qemu_stream_launch import NativeQemuBinding, QemuStreamLaunchError, QemuStreamLaunchProfile
from test_qemu_runtime import BINDING, INITRD, KERNEL, UUID, argv_bytes
from test_qemu_stream_launch import BACKEND, BACKEND_FD, GUEST_MAC, MONITOR_FD, NIC, PCI_SLOT, replace_value


_OWNER = BatchOwner("a" * 32, "b0835684-ecdd-43fc-9ef3-d8a65dca06d7", BatchMember("lab", "guest", UUID), "b" * 32)
_SERIAL = 33
_FIRMWARE_DIRECTORY = "/var/lib/chameleon/firmware"
_PROFILE = QemuStreamLaunchProfile(
    BINDING, "chameleon-" + _OWNER.launch_id, None, KERNEL, INITRD, UDP_PEER_PROBE_KERNEL_COMMAND_LINE,
    GUEST_MAC, BACKEND_FD, PCI_SLOT, MONITOR_FD, firmware_directory=_FIRMWARE_DIRECTORY,
)


class DirectQemuLaunchTests(unittest.TestCase):
    def _build(self, owner=_OWNER, profile=_PROFILE, *, serial_fd=_SERIAL, vcpus=1, memory_mib=512):
        return build_direct_qemu_argv(owner, profile, serial_fd=serial_fd, vcpus=vcpus, memory_mib=memory_mib)

    def test_exact_kvm_diskless_argv_round_trips_via_live_launch_profile(self):
        options = self._build(vcpus=2, memory_mib=1024)
        self.assertIs(type(options), tuple)
        self.assertEqual(options[:4], ("/usr/bin/qemu-system-x86_64", "-S", "-nodefaults", "-no-user-config"))
        self.assertEqual(options[4::2], (
            "-display", "-name", "-uuid", "-machine", "-accel", "-cpu", "-m", "-smp", "-sandbox", "-L", "-bios", "-kernel",
            "-initrd", "-append", "-add-fd", "-chardev", "-device", "-chardev", "-mon", "-netdev", "-device",
        ))
        self.assertEqual(options[5:33:2], (
            "none", "guest=chameleon-" + _OWNER.launch_id, _OWNER.member.domain_uuid,
            "pc-q35-11.0,usb=off,vmport=off,dump-guest-core=off,acpi=on", "kvm", "host", "size=1024M",
            "2,sockets=1,cores=2,threads=1", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
            _FIRMWARE_DIRECTORY, "bios-256k.bin", KERNEL, INITRD, UDP_PEER_PROBE_KERNEL_COMMAND_LINE,
        ))
        self.assertEqual(options[33:42:2], (
            f"set=0,fd={_SERIAL},opaque=serial0-source", "file,id=charserial0,path=/dev/fdset/0,append=on",
            '{"driver":"isa-serial","id":"serial0","chardev":"charserial0"}',
            f"socket,id=charmonitor,fd={MONITOR_FD},server=off", "chardev=charmonitor,id=monitor,mode=control",
        ))
        self.assertEqual((json.loads(options[-3]), json.loads(options[-1])), (BACKEND, NIC | {"romfile": ""}))
        raw = argv_bytes(options)
        launch = _PROFILE.inspect(raw)
        self.assertEqual((launch.domain_uuid, launch.argv_sha256, launch.backend_fd, launch.monitor_fd),
                         (UUID, sha256(raw).hexdigest(), BACKEND_FD, MONITOR_FD))
        self.assertIsNone(launch.active_id)
        self.assertNotIn(_PROFILE.binding.disk_path, options)

    def test_explicit_native_executable_changes_only_argv0_and_requires_exact_enrollment(self):
        executable = "/opt/chameleon/qemu-11/bin/qemu-system-x86_64"
        profile = replace(_PROFILE, binding=NativeQemuBinding(UUID), native_executable_path=executable)
        original = self._build()
        argv = self._build(profile=profile)
        raw = argv_bytes(argv)
        self.assertEqual((profile.executable_path, _PROFILE.executable_path), (executable, original[0]))
        self.assertEqual(argv, (executable, *original[1:]))
        self.assertEqual(profile.inspect(raw).argv_sha256, sha256(raw).hexdigest())
        for enrollment, inspected in ((profile, argv_bytes(original)), (_PROFILE, raw)):
            with self.subTest(executable=enrollment.executable_path), self.assertRaisesRegex(QemuStreamLaunchError, "argv0"):
                enrollment.inspect(inspected)

    def test_native_executable_must_be_a_canonical_absolute_linux_path(self):
        class PathAlias(str):
            pass

        for executable in (
            "", "qemu-system-x86_64", "/", "/usr//bin/qemu", "/usr/./qemu", "/usr/bin/../qemu", "/usr/bin/qemu/",
            "/usr/bin/qemu\0other", "/usr/bin/qemu-é", "/usr/" + "q" * 256, b"/usr/bin/qemu", True,
            PathAlias("/usr/bin/qemu"),
        ):
            with self.subTest(executable=executable), self.assertRaises(QemuStreamLaunchError):
                self._build(profile=replace(_PROFILE, native_executable_path=executable))

    def test_refuses_changed_or_implicit_native_firmware(self):
        argv = self._build()
        data = argv.index("-L")
        for changed in (
            (*argv[:data], *argv[data + 2:]),
            replace_value(argv, "-L", "/usr/share/qemu"),
            replace_value(argv, "-bios", "bios.bin"),
            (*argv, "-bios", "bios-256k.bin"),
            (*argv[:-1], json.dumps(NIC)),
            (*argv[:-1], json.dumps(NIC | {"romfile": "efi-virtio.rom"})),
        ):
            with self.subTest(argv=changed), self.assertRaises(QemuStreamLaunchError):
                _PROFILE.inspect(argv_bytes(changed))
        unpinned = replace(_PROFILE, firmware_directory=None)
        with self.assertRaisesRegex(QemuStreamLaunchError, "enrolled firmware directory"):
            self._build(profile=unpinned)
        with self.assertRaisesRegex(QemuStreamLaunchError, "firmware arguments differ"):
            unpinned.inspect(argv_bytes(argv))

    def test_isolation_profile_uses_the_same_diskless_transport_and_exact_marker(self):
        profile = replace(_PROFILE, kernel_cmdline=ISOLATION_PROBE_KERNEL_COMMAND_LINE)
        argv = self._build(profile=profile)
        self.assertEqual(argv, replace_value(self._build(), "-append", ISOLATION_PROBE_KERNEL_COMMAND_LINE))
        data = argv_bytes(argv)
        self.assertEqual(profile.inspect(data).argv_sha256, sha256(data).hexdigest())
        with self.assertRaises(QemuStreamLaunchError):
            _PROFILE.inspect(data)
        with self.assertRaises(QemuStreamLaunchError):
            self._build(profile=replace(profile, kernel_cmdline=ISOLATION_PROBE_KERNEL_COMMAND_LINE + " extra=1"))

    def test_diskless_direct_profile_rejects_implicit_acceleration_and_extra_devices(self):
        argv = self._build()
        acceleration = argv.index("-accel")
        for changed in (
            (*argv[:acceleration], *argv[acceleration + 2:]),
            (*argv, "-pidfile", f"/run/libvirt/qemu/{_PROFILE.domain_name}.pid"),
            (*argv, "-device", '{"driver":"virtio-blk-pci","id":"extra-device"}'),
            (*argv, "-blockdev", json.dumps({"driver": "file", "filename": BINDING.disk_path, "node-name": "libvirt-1-storage"})),
        ):
            with self.subTest(argv=changed), self.assertRaises(QemuStreamLaunchError):
                _PROFILE.inspect(argv_bytes(changed))

    def test_exact_10_2_1_profile_changes_only_machine_and_checks_both_machine_pairs(self):
        prior = replace(_PROFILE, native_qemu_version=(10, 2, 1))
        default_argv = self._build()
        prior_argv = self._build(profile=prior)
        self.assertEqual(prior_argv, replace_value(
            default_argv, "-machine", "pc-q35-10.2,usb=off,vmport=off,dump-guest-core=off,acpi=on",
        ))
        raw = argv_bytes(prior_argv)
        self.assertEqual(prior.inspect(raw).argv_sha256, sha256(raw).hexdigest())
        for profile, wrong in (
            (prior, default_argv), (_PROFILE, prior_argv),
            (prior, replace_value(prior_argv, "-machine", "pc-q35-10.2.1")),
            (prior, replace_value(prior_argv, "-machine", "pc-q35-10.1")),
        ):
            with self.subTest(profile=profile, machine=wrong[wrong.index("-machine") + 1]), self.assertRaisesRegex(
                QemuStreamLaunchError, "differs from the enrolled native emulator version",
            ):
                profile.inspect(argv_bytes(wrong))
        with self.assertRaises(QemuStreamLaunchError):
            prior.inspect(argv_bytes(replace_value(prior_argv, "-accel", "tcg")))

    def test_uuid_only_native_binding_compiles_exactly_the_same_diskless_command(self):
        profile = replace(_PROFILE, binding=NativeQemuBinding(UUID))
        argv = self._build(profile=profile)
        self.assertEqual(argv, self._build())
        self.assertEqual(profile.inspect(argv_bytes(argv)).domain_uuid, UUID)
        with self.assertRaises(QemuStreamLaunchError):
            replace(profile, active_id=2).inspect(argv_bytes(argv))
        other_uuid = "f1134749-1e37-450e-ba51-cf785d8e437f"
        with self.assertRaises(QemuStreamLaunchError):
            replace(profile, binding=NativeQemuBinding(other_uuid)).inspect(argv_bytes(argv))
        cmdline = "console=ttyS0"
        arbitrary_boot = argv_bytes(replace_value(argv, "-append", cmdline))
        with self.assertRaisesRegex(QemuStreamLaunchError, "reviewed diskless boot profile"):
            replace(profile, kernel_cmdline=cmdline).inspect(arbitrary_boot)

    def test_native_binding_rejects_noncanonical_or_nil_domain_uuid(self):
        identifier = "f1134749-1e37-450e-ba51-cf785d8e437f"
        for value in (None, b"0" * 36, identifier.upper(), "{" + identifier + "}", "00000000-0000-0000-0000-000000000000"):
            with self.subTest(value=value), self.assertRaises(QemuStreamLaunchError):
                NativeQemuBinding(value)

    def test_rejects_unreviewed_or_noncanonical_version_inputs(self):
        raw = argv_bytes(self._build())
        for version in ((10, 2, 0), (11, 0, 3), (11, 0, False), (11.0, 0, 0), [11, 0, 0], (11, 0)):
            profile = replace(_PROFILE, native_qemu_version=version)
            with self.subTest(version=version):
                with self.assertRaisesRegex(QemuStreamLaunchError, "reviewed exact native emulator version"):
                    self._build(profile=profile)
                with self.assertRaisesRegex(QemuStreamLaunchError, "reviewed exact native emulator version"):
                    profile.inspect(raw)

    def test_accepts_both_enrolled_boot_modes_and_resource_boundaries(self):
        for cmdline, memory, cpus in (
            (SCOPED_ROUTE_PROBE_KERNEL_COMMAND_LINE, 128, 1), (UDP_PEER_PROBE_KERNEL_COMMAND_LINE, 3072, 2),
        ):
            with self.subTest(cmdline=cmdline):
                profile = replace(_PROFILE, kernel_cmdline=cmdline)
                argv = self._build(profile=profile, memory_mib=memory, vcpus=cpus)
                self.assertEqual(argv[argv.index("-append") + 1], cmdline)
                self.assertEqual(argv[argv.index("-m") + 1], f"size={memory}M")
                self.assertEqual(argv[argv.index("-smp") + 1], f"{cpus},sockets=1,cores={cpus},threads=1")
                self.assertEqual(profile.inspect(argv_bytes(argv)).guest_mac, GUEST_MAC)

    def test_rejects_reused_or_unenrolled_descriptor_numbers(self):
        for serial_fd, backend_fd, monitor_fd in (
            (MONITOR_FD, BACKEND_FD, MONITOR_FD), (BACKEND_FD, BACKEND_FD, MONITOR_FD),
            (_SERIAL, BACKEND_FD, BACKEND_FD), (_SERIAL, BACKEND_FD, None),
            (True, BACKEND_FD, MONITOR_FD), (_SERIAL, 2, MONITOR_FD), (_SERIAL, BACKEND_FD, 2**31),
            (_SERIAL, str(BACKEND_FD), MONITOR_FD),
        ):
            with self.subTest(descriptors=(serial_fd, backend_fd, monitor_fd)), self.assertRaises(QemuStreamLaunchError):
                profile = replace(_PROFILE, expected_backend_fd=backend_fd, expected_monitor_fd=monitor_fd)
                self._build(profile=profile, serial_fd=serial_fd)

    def test_rejects_wrong_launch_name_domain_or_resource_request(self):
        different_owner = replace(_OWNER, member=replace(_OWNER.member, domain_uuid="17aa2b1e-146a-4b6c-8874-0ef25760e051"))
        for owner, profile in ((different_owner, _PROFILE), (replace(_OWNER, launch_id="c" * 32), _PROFILE),
                               (_OWNER, replace(_PROFILE, domain_name="another-guest"))):
            with self.subTest(owner=owner, profile=profile), self.assertRaises(QemuStreamLaunchError):
                self._build(owner=owner, profile=profile)
        for resources in ({"vcpus": 0}, {"vcpus": 3}, {"vcpus": True}, {"vcpus": 1.0},
                          {"memory_mib": 127}, {"memory_mib": 3073}, {"memory_mib": False}, {"memory_mib": "512"}):
            with self.subTest(resources=resources), self.assertRaises(QemuStreamLaunchError):
                self._build(**resources)

    def test_rejects_invalid_boot_source_and_device_profile(self):
        for changes in (
            {"kernel_path": "relative/kernel"}, {"kernel_path": "/private/../kernel"},
            {"initrd_path": KERNEL}, {"initrd_path": "/private/initrd\0-extra"}, {"initrd_path": "/private/café"},
            {"kernel_path": _PROFILE.binding.disk_path}, {"kernel_path": None},
            {"kernel_cmdline": "console=ttyS0 rdinit=/bin/sh"},
            {"kernel_cmdline": UDP_PEER_PROBE_KERNEL_COMMAND_LINE + " init=/bin/sh"},
            {"expected_mac": b"\xff" * 6}, {"pci_slot": 0}, {"pci_slot": 31}, {"active_id": 0}, {"active_id": 2},
        ):
            with self.subTest(changes=changes), self.assertRaises(QemuStreamLaunchError):
                self._build(profile=replace(_PROFILE, **changes))


if __name__ == "__main__":
    unittest.main()
