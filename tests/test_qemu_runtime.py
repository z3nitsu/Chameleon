# SPDX-License-Identifier: GPL-3.0-or-later

from collections import Counter
from contextlib import ExitStack
from hashlib import sha256
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from chameleon import qemu_runtime as runtime
from chameleon.probe_profile import (
    NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE, NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE, PROBE_KERNEL_COMMAND_LINE,
    SIMULATOR_PAIRED_KERNEL_COMMAND_LINE, SIMULATOR_PROBE_KERNEL_COMMAND_LINE,
)
from chameleon.virtualization import LabBinding


DOMAIN = "chameleon-analysis"
UUID = "12345678-1234-4234-8234-123456789abc"
DISK = "/var/lib/chameleon/lab/analysis.qcow2"
KERNEL = "/var/lib/chameleon/lab/vmlinuz"
INITRD = "/var/lib/chameleon/lab/smoke.img"
PID = 872
UID = 107
BINDING = LabBinding(UUID, "blackout-clean-v1", DISK, "a" * 64, "b" * 64)
POLICY = runtime.QemuProcessPolicy(UID)
LABEL = f"libvirt-{UUID} (enforce)".encode()
CMDLINE = (
    "/usr/bin/qemu-system-x86_64", "-name", f"guest={DOMAIN},debug-threads=on", "-S",
    "-object", f'{{"qom-type":"secret","id":"masterKey0","format":"raw","file":"/var/lib/libvirt/qemu/domain-2-{DOMAIN}/master-key.aes"}}',
    "-machine", "pc-q35-10.2,usb=off,dump-guest-core=off,memory-backend=pc.ram,acpi=on", "-accel", "kvm",
    "-cpu", "qemu64,x2apic=on,hypervisor=on,lahf-lm=on", "-m", "size=262144k",
    "-object", '{"qom-type":"memory-backend-ram","id":"pc.ram","size":268435456}',
    "-overcommit", "mem-lock=off", "-smp", "1,sockets=1,cores=1,threads=1", "-uuid", UUID,
    "-display", "none", "-no-user-config", "-nodefaults", "-chardev", "socket,id=charmonitor,fd=30,server=on,wait=off",
    "-mon", "chardev=charmonitor,id=monitor,mode=control", "-rtc", "base=utc", "-no-shutdown",
    "-boot", "strict=on", "-kernel", KERNEL, "-initrd", INITRD, "-append", PROBE_KERNEL_COMMAND_LINE,
    "-device", '{"driver":"pcie-root-port","port":16,"chassis":1,"id":"pci.1","bus":"pcie.0","addr":"0x2"}',
    "-blockdev", f'{{"driver":"file","filename":"{DISK}","node-name":"libvirt-1-storage","auto-read-only":true,"discard":"unmap"}}',
    "-blockdev", '{"driver":"qcow2","node-name":"libvirt-1-format","file":"libvirt-1-storage","backing":null}',
    "-device", '{"driver":"virtio-blk-pci","id":"virtio-disk0","drive":"libvirt-1-format","bootindex":1}',
    "-add-fd", "set=0,fd=33,opaque=serial0-source", "-chardev", "file,id=charserial0,path=/dev/fdset/0,append=on",
    "-device", '{"driver":"isa-serial","chardev":"charserial0","id":"serial0","index":0}',
    "-audiodev", '{"id":"audio1","driver":"none"}', "-global", "ICH9-LPC.noreboot=off", "-watchdog-action", "poweroff",
    "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny", "-msg", "timestamp=on",
)
SIMULATOR_CMDLINE = tuple(
    SIMULATOR_PROBE_KERNEL_COMMAND_LINE if part == PROBE_KERNEL_COMMAND_LINE else part for part in CMDLINE
)


def argv_bytes(values: tuple[str, ...]) -> bytes:
    return "\0".join((*values, "")).encode("ascii")


def proc_status() -> bytes:
    return (
        f"Name:\tqemu-system-x86\nPid:\t{PID}\nTgid:\t{PID}\nUid:\t{UID}\t{UID}\t{UID}\t{UID}\n"
        "CapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n"
    ).encode()


def proc_stat(start: int = 8413) -> bytes:
    return f"{PID} (name with ) chars) S {'0 ' * 18}{start} 0 0 0\n".encode()


class QemuRuntimeTests(unittest.TestCase):
    def check_argv(self, raw: bytes) -> tuple[int, int]:
        return runtime._check_argv(raw, BINDING, DOMAIN, 2, KERNEL, INITRD, PROBE_KERNEL_COMMAND_LINE)

    def test_reviewed_option_shapes_and_network_none(self):
        self.assertEqual(self.check_argv(argv_bytes(CMDLINE)), (0, 33))
        self.assertEqual(self.check_argv(argv_bytes((*CMDLINE, "-nic", "none"))), (0, 33))

    def test_accepts_explicitly_disabled_hotplug_on_both_libvirt_root_ports(self):
        args = tuple(
            part.removesuffix("}") + ',"hotplug":false}' if part.startswith('{"driver":"pcie-root-port",') else part
            for part in CMDLINE
        )
        second_port = '{"driver":"pcie-root-port","port":17,"chassis":2,"id":"pci.2","bus":"pcie.0","addr":"0x3","hotplug":false}'
        self.assertEqual(self.check_argv(argv_bytes((*args, "-device", second_port))), (0, 33))

    def test_rejects_enabled_or_non_boolean_root_port_hotplug(self):
        for hotplug in ("true", "0", '"false"', "null"):
            with self.subTest(hotplug=hotplug), self.assertRaisesRegex(runtime.QemuRuntimeError, "hotplug must be disabled"):
                args = (*CMDLINE, "-device", '{"driver":"pcie-root-port","hotplug":' + hotplug + '}')
                self.check_argv(argv_bytes(args))
        with self.assertRaisesRegex(runtime.QemuRuntimeError, "unsupported guest device or device property"):
            args = (*CMDLINE, "-device", '{"driver":"virtio-blk-pci","hotplug":false}')
            self.check_argv(argv_bytes(args))

    def test_master_key_path_uses_only_the_bound_active_id_and_libvirt_short_name(self):
        name = DOMAIN + "-with-a-long-provider-identifier"
        args = tuple(part.replace(f"guest={DOMAIN},", f"guest={name},").replace(
            f"domain-2-{DOMAIN}/", f"domain-2-{name[:20]}/"
        ) for part in CMDLINE)
        raw = argv_bytes(args)
        self.assertEqual(runtime._check_argv(raw, BINDING, name, 2, KERNEL, INITRD, PROBE_KERNEL_COMMAND_LINE), (0, 33))
        with self.assertRaisesRegex(runtime.QemuRuntimeError, "unsupported object"):
            runtime._check_argv(raw, BINDING, name, 3, KERNEL, INITRD, PROBE_KERNEL_COMMAND_LINE)

    def test_rejects_extra_channels_ambiguous_options_and_boot_drift(self):
        cases = (
            (*CMDLINE, "-net", "none"),
            (*CMDLINE, "-netdev", "user,id=outside"),
            (*CMDLINE, "-nic", "none,model=e1000"),
            (*CMDLINE, "--nic=none"),
            (*CMDLINE, "-device", '{"driver":"e1000"}'),
            (*CMDLINE, "-device", '{"driver":"e1000","driver":"pcie-root-port"}'),
            (*CMDLINE, "-device", '{"driver":"virtio-blk-pci","netdev":"another"}'),
            (*CMDLINE, "-blockdev", '{"driver":"nbd","node-name":"libvirt-1-storage"}'),
            (*CMDLINE, "-readconfig", "/outside.args"),
            (*CMDLINE, "-uuid", UUID),
            (*CMDLINE, "-chardev", "stdio,id=other"),
            (*CMDLINE, "-chardev", "file,id=charserial0,path=/dev/fdset/0,append=on"),
            (*CMDLINE, "-add-fd", "set=1,fd=34,opaque=serial0-source"),
            tuple(KERNEL + ".other" if part == KERNEL else part for part in CMDLINE),
            tuple(UUID.upper() if part == UUID else part for part in CMDLINE),
            tuple(part for part in CMDLINE if part != "-nodefaults"),
            tuple(part for part in CMDLINE if part != "-no-user-config"),
            tuple(part.replace("append=on", "append=on,input=/dev/null") for part in CMDLINE),
            tuple(part.replace("/dev/fdset/0", "/dev/fdset/4") for part in CMDLINE),
            tuple(part.replace("fd=33", "fd=2") for part in CMDLINE),
            tuple(part.replace("fd=30", "fd=33") for part in CMDLINE),
            tuple(part.replace("usb=off", "usb=on") for part in CMDLINE),
            ("/opt/qemu-system-x86_64", *CMDLINE[1:]),
        )
        for number, case in enumerate(cases):
            with self.subTest(number=number), self.assertRaises(runtime.QemuRuntimeError):
                self.check_argv(argv_bytes(case))
        for raw in (argv_bytes(CMDLINE)[:-1], argv_bytes(CMDLINE) + b"\0", bytes(runtime._MAX_ARGV + 1)):
            with self.assertRaises(runtime.QemuRuntimeError):
                self.check_argv(raw)

    def test_requires_exact_status_identity_privileges_and_enforcing_label(self):
        valid = proc_status()
        runtime._check_status(valid, PID, POLICY)
        self.assertEqual(runtime._check_apparmor(LABEL + b"\n", BINDING), LABEL.decode())
        for old, new in (
            (b"107\t107\t107\t107", b"107\t107\t0\t107"), (b"CapEff:\t0000000000000000", b"CapEff:\t0000000000000001"),
            (b"NoNewPrivs:\t1", b"NoNewPrivs:\t0"), (b"Seccomp:\t2", b"Seccomp:\t1"),
            (b"Tgid:\t872", b"Tgid:\t873"), (b"Seccomp:\t2", b"Seccomp:\t2\nSeccomp:\t2"),
        ):
            with self.subTest(field=old), self.assertRaises(runtime.QemuRuntimeError):
                runtime._check_status(valid.replace(old, new), PID, POLICY)
        for unsuitable in (b"unconfined", LABEL.replace(b"enforce", b"complain"), LABEL + b"\n\n", b"stack//" + LABEL):
            with self.assertRaises(runtime.QemuRuntimeError):
                runtime._check_apparmor(unsuitable, BINDING)
        for bad_uid in (0, True, -1, 2**32 - 1, "107"):
            with self.assertRaises(runtime.QemuRuntimeError):
                runtime.QemuProcessPolicy(bad_uid)

    def test_pins_live_pid_start_ticks(self):
        self.assertEqual(runtime._start_ticks(proc_stat(), PID), 8413)
        for data, pid in ((proc_stat(), PID + 1), (proc_stat().replace(b") S ", b") Z "), PID), (b"872 (bad", PID)):
            with self.assertRaises(runtime.QemuRuntimeError):
                runtime._start_ticks(data, pid)

    def inspect(
        self, *, inspector=runtime.inspect_qemu_runtime, argv=CMDLINE,
        end_pid=PID, end_start=8413, end_metadata=(1,), **overrides,
    ):
        paths = []
        stats = Counter()

        def directory(_stack, name, parent=None, *, trusted_owners=None):
            paths.append((name, parent, trusted_owners))
            return name

        def read(parent, name, _limit):
            paths.append((parent, name))
            stats[name] += 1
            data = {
                "stat": proc_stat(8413 if stats[name] == 1 else end_start), "cmdline": argv_bytes(argv),
                "status": proc_status(), "current": LABEL,
            }
            return data[name], None

        with ExitStack() as stack:
            stack.enter_context(patch.object(runtime.sys, "platform", "linux"))
            stack.enter_context(patch.object(runtime, "_directory", side_effect=directory))
            stack.enter_context(patch.object(runtime, "_read_entry", side_effect=read))
            pid_files = [(PID, (1,)), (end_pid, end_metadata)]
            pid_reader = stack.enter_context(patch.object(runtime, "_read_pid", side_effect=pid_files))
            kwargs = dict(domain_name=DOMAIN, active_id=2, kernel_path=KERNEL, initrd_path=INITRD, policy=POLICY) | overrides
            facts = inspector(BINDING, **kwargs)
            self.assertEqual([call.args for call in pid_reader.call_args_list], [("qemu", DOMAIN), ("qemu", DOMAIN)])
            return facts, paths

    def test_inspection_brackets_the_same_anchored_pid_without_executable_claim(self):
        facts, paths = self.inspect()
        self.assertEqual((facts.active_id, facts.pid, facts.start_ticks, facts.uid), (2, PID, 8413, UID))
        self.assertEqual(facts.argv_sha256, sha256(argv_bytes(CMDLINE)).hexdigest())
        self.assertEqual((facts.serial_fdset, facts.serial_fd), (0, 33))
        self.assertFalse(facts.executable_identity_verified)
        self.assertFalse(facts.live_containment_verified)
        self.assertEqual(paths, [
            ("/", None, (0,)), ("run", "/", (0,)), ("libvirt", "run", (0,)), ("qemu", "libvirt", (0, UID)),
            ("proc", "/", (0,)), (str(PID), "proc", None), ("attr", str(PID), None),
            (str(PID), "stat"), (str(PID), "cmdline"), (str(PID), "status"), ("attr", "current"), (str(PID), "stat"),
        ])

    def test_refuses_process_drift_or_invalid_enrollment(self):
        for overrides in ({"end_pid": PID + 1}, {"end_start": 1}, {"end_metadata": (2,)}):
            with self.subTest(overrides=overrides), self.assertRaisesRegex(runtime.QemuRuntimeError, "changed"):
                self.inspect(**overrides)
        for overrides in ({"domain_name": "../foreign"}, {"kernel_path": "/var/../foreign"}, {"initrd_path": KERNEL},
                          {"kernel_cmdline": "quiet"}, {"active_id": True}):
            with self.subTest(overrides=overrides), self.assertRaises(runtime.QemuRuntimeError):
                self.inspect(**overrides)

    def test_fixed_simulator_probe_reuses_the_pinned_process_observation(self):
        args = (*SIMULATOR_CMDLINE, "-nic", "none")
        facts, paths = self.inspect(inspector=runtime.inspect_simulator_probe_runtime, argv=args)
        self.assertEqual((facts.active_id, facts.pid, facts.start_ticks, facts.uid), (2, PID, 8413, UID))
        self.assertEqual(facts.argv_sha256, sha256(argv_bytes(args)).hexdigest())
        self.assertEqual((facts.serial_fdset, facts.serial_fd), (0, 33))
        self.assertFalse(facts.executable_identity_verified)
        self.assertFalse(facts.live_containment_verified)
        self.assertEqual(paths, self.inspect()[1])
        with self.assertRaisesRegex(runtime.QemuRuntimeError, "changed"):
            self.inspect(inspector=runtime.inspect_simulator_probe_runtime, argv=args, end_start=1)

    def test_simulator_probe_rejects_blackout_or_changed_command_line(self):
        for line in (PROBE_KERNEL_COMMAND_LINE, SIMULATOR_PROBE_KERNEL_COMMAND_LINE + " quiet",
                     SIMULATOR_PROBE_KERNEL_COMMAND_LINE + " "):
            args = tuple(line if part == PROBE_KERNEL_COMMAND_LINE else part for part in CMDLINE)
            with self.subTest(line=line), self.assertRaisesRegex(runtime.QemuRuntimeError, "direct boot artifacts"):
                self.inspect(inspector=runtime.inspect_simulator_probe_runtime, argv=args)
        with self.assertRaises(TypeError):
            self.inspect(inspector=runtime.inspect_simulator_probe_runtime, argv=SIMULATOR_CMDLINE,
                         kernel_cmdline=SIMULATOR_PROBE_KERNEL_COMMAND_LINE)

    def test_blackout_inspector_does_not_accept_the_simulator_profile(self):
        with self.assertRaisesRegex(runtime.QemuRuntimeError, "direct boot artifacts"):
            self.inspect(argv=SIMULATOR_CMDLINE)
        with self.assertRaisesRegex(runtime.QemuRuntimeError, "direct boot paths and command line"):
            self.inspect(argv=SIMULATOR_CMDLINE, kernel_cmdline=SIMULATOR_PROBE_KERNEL_COMMAND_LINE)

    def test_network_smoke_zero_nic_runtime_observes_the_exact_analysis_boot(self):
        inspector = runtime.inspect_network_smoke_zero_nic_runtime
        argv = tuple(NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE if part == PROBE_KERNEL_COMMAND_LINE else part for part in CMDLINE)
        facts, paths = self.inspect(inspector=inspector, argv=(*argv, "-nic", "none"))
        self.assertEqual((facts.pid, facts.start_ticks, facts.serial_fdset, facts.serial_fd), (PID, 8413, 0, 33))
        self.assertEqual(facts.argv_sha256, sha256(argv_bytes((*argv, "-nic", "none"))).hexdigest())
        self.assertEqual(paths, self.inspect()[1])
        self.assertFalse(facts.live_containment_verified)
        for inspect_other in (runtime.inspect_qemu_runtime, runtime.inspect_simulator_probe_runtime):
            with self.subTest(inspector=inspect_other.__name__), self.assertRaisesRegex(runtime.QemuRuntimeError, "direct boot artifacts"):
                self.inspect(inspector=inspect_other, argv=argv)
        with self.assertRaises(runtime.QemuRuntimeError):
            self.inspect(inspector=inspector, argv=(*argv, "-nic", "user"))

    def test_network_smoke_zero_nic_refuses_other_boot_markers(self):
        for line in (
            PROBE_KERNEL_COMMAND_LINE, SIMULATOR_PROBE_KERNEL_COMMAND_LINE, SIMULATOR_PAIRED_KERNEL_COMMAND_LINE,
            NETWORK_SMOKE_PAIRED_KERNEL_COMMAND_LINE, NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE + " ",
        ):
            argv = tuple(line if part == PROBE_KERNEL_COMMAND_LINE else part for part in CMDLINE)
            with self.subTest(line=line), self.assertRaisesRegex(runtime.QemuRuntimeError, "direct boot artifacts"):
                self.inspect(inspector=runtime.inspect_network_smoke_zero_nic_runtime, argv=argv)

    def test_network_smoke_retains_the_labelled_fdset_and_output_only_serial_profile(self):
        argv = tuple(NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE if part == PROBE_KERNEL_COMMAND_LINE else part for part in CMDLINE)
        add_fd = argv.index("-add-fd")
        unchanged_fdset = tuple(arg.replace("/dev/fdset/0", "/var/lib/chameleon/network-attempt.log") for arg in argv)
        for candidate in (
            unchanged_fdset, unchanged_fdset[:add_fd] + unchanged_fdset[add_fd + 2:],
            tuple(arg.replace("opaque=serial0-source", "opaque=foreign-source") for arg in argv),
            tuple(arg.replace("append=on", "append=on,input-path=/dev/null") for arg in argv),
        ):
            with self.subTest(serial=candidate[add_fd:add_fd + 4]), self.assertRaises(runtime.QemuRuntimeError):
                self.inspect(inspector=runtime.inspect_network_smoke_zero_nic_runtime, argv=candidate)

    def test_simulator_probe_rejects_network_devices_and_serial_input(self):
        cases = (
            (*SIMULATOR_CMDLINE, "-nic", "user"),
            (*SIMULATOR_CMDLINE, "-netdev", "tap,id=extra"),
            (*SIMULATOR_CMDLINE, "-device", '{"driver":"virtio-net-pci"}'),
            tuple(part.replace("append=on", "append=on,input=/dev/null") for part in SIMULATOR_CMDLINE),
        )
        for args in cases:
            with self.subTest(args=args[-2:]), self.assertRaises(runtime.QemuRuntimeError):
                self.inspect(inspector=runtime.inspect_simulator_probe_runtime, argv=args)

    @unittest.skipUnless(sys.platform == "linux", "native no-follow and openat checks require Linux")
    def test_native_entry_opens_refuse_links_nonregular_files_and_oversized_data(self):
        with tempfile.TemporaryDirectory() as scratch, ExitStack() as stack:
            directory = Path(scratch)
            (directory / "target").write_bytes(b"0123456789")
            (directory / "link").symlink_to("target")
            (directory / "dir-link").symlink_to(".", target_is_directory=True)
            os.mkfifo(directory / "fifo")
            parent = runtime._directory(stack, scratch)
            self.assertEqual(runtime._read_entry(parent, "target", 10)[0], b"0123456789")
            for operation in (
                lambda: runtime._directory(stack, "dir-link", parent),
                lambda: runtime._read_entry(parent, "link", 10),
                lambda: runtime._read_entry(parent, "fifo", 10),
                lambda: runtime._read_entry(parent, "target", 9),
            ):
                with self.assertRaises((OSError, runtime.QemuRuntimeError)):
                    operation()


if __name__ == "__main__":
    unittest.main()
