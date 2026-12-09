# SPDX-License-Identifier: GPL-3.0-or-later

from collections import deque
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import connected_qemu_runtime as runtime, qemu_runtime
from chameleon.host_link_identity import HostLinkIdentityError
from test_link_runtime import _FDINFO, _TAP, _TAP_FD, _argv, _endpoint_pair
from test_qemu_runtime import BINDING, DOMAIN, INITRD, KERNEL, LABEL, PID, POLICY, UID, proc_stat, proc_status


_PID_DIR = str(PID)
_PID_ENTRY = f"{DOMAIN}.pid"
_FD_NAME = str(_TAP_FD)


class ConnectedQemuRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.endpoint = _endpoint_pair().analysis
        self.calls = []
        self.argv = _argv()
        self.defaults = {
            (_PID_DIR, "stat"): proc_stat(),
            (_PID_DIR, "cmdline"): self.argv,
            (_PID_DIR, "status"): proc_status(),
            ("attr", "current"): LABEL,
            ("fdinfo", _FD_NAME): _FDINFO,
        }

    def inspect(self, *, reads=None, pids=None, procfs_error=None, **overrides):
        self.calls.clear()
        supplied = {path: deque(values) for path, values in (reads or {}).items()}
        pid_records = deque(pids or ((PID, 100), (PID, 100)))

        def directory(_stack, name, parent=None, *, trusted_owners=None):
            self.calls.append(("trusted-directory", name, parent, trusted_owners))
            return name

        def proc_directory(_stack, name, *, parent=None):
            self.calls.append(("proc-directory", name, parent))
            return name

        def require_procfs(proc):
            self.calls.append(("procfs", proc))
            if procfs_error is not None:
                raise procfs_error

        def read_pid_file(parent, name, limit, *, pid_file=False):
            self.calls.append(("pid-record", parent, name, limit, pid_file))
            pid, inode = pid_records.popleft()
            return f"{pid}\n".encode(), SimpleNamespace(
                st_dev=31, st_ino=inode, st_uid=0, st_mode=0o100644, st_size=4, st_ctime_ns=9, st_mtime_ns=8,
            )

        def read_proc(parent, name, limit):
            self.calls.append(("proc-read", parent, name, limit))
            path = parent, name
            value = supplied[path].popleft() if path in supplied else self.defaults[path]
            if isinstance(value, OSError):
                raise value
            return value

        inputs = {
            "endpoint": self.endpoint, "binding": BINDING, "domain_name": DOMAIN,
            "kernel_path": KERNEL, "initrd_path": INITRD, "policy": POLICY,
        } | overrides
        with ExitStack() as stack:
            stack.enter_context(patch.object(runtime.sys, "platform", "linux"))
            stack.enter_context(patch.object(runtime, "_directory", side_effect=directory))
            stack.enter_context(patch.object(runtime, "_proc_directory", side_effect=proc_directory))
            stack.enter_context(patch.object(runtime, "_require_procfs", side_effect=require_procfs))
            stack.enter_context(patch.object(qemu_runtime, "_read_entry", side_effect=read_pid_file))
            stack.enter_context(patch.object(runtime, "_read_proc", side_effect=read_proc))
            return runtime.inspect_connected_qemu_runtime(**inputs)

    def fd_reads(self):
        return [call for call in self.calls if call[:2] == ("proc-read", "fdinfo")]

    def test_observes_the_same_process_generation_and_only_the_enrolled_argv_descriptor(self):
        facts = self.inspect()
        self.assertEqual((facts.domain_name, facts.pid, facts.start_ticks, facts.leader_uid), (DOMAIN, PID, 8413, UID))
        self.assertEqual(facts.leader_apparmor_label, LABEL.decode())
        self.assertEqual(
            (facts.leader_effective_capabilities, facts.leader_no_new_privs, facts.leader_seccomp_mode), (0, True, 2),
        )
        self.assertEqual(facts.link.arguments.domain_uuid, BINDING.domain_uuid)
        self.assertEqual(facts.link.arguments.domain_xml_sha256, self.endpoint.domain_xml_sha256)
        self.assertEqual(facts.link.arguments.active_id, self.endpoint.active_id)
        self.assertEqual(facts.link.arguments.tap_name, self.endpoint.tap_name)
        self.assertEqual(facts.link.arguments.tap_fd, _TAP_FD)
        self.assertEqual(facts.link.arguments.argv_sha256, sha256(self.argv).hexdigest())
        self.assertEqual(facts.link.fdinfo_sha256, sha256(_FDINFO).hexdigest())
        self.assertFalse(facts.executable_identity_verified)
        self.assertFalse(facts.live_containment_verified)
        self.assertFalse(facts.link.live_containment_verified)
        self.assertEqual(self.calls, [
            ("trusted-directory", "/", None, (0,)),
            ("trusted-directory", "run", "/", (0,)),
            ("trusted-directory", "libvirt", "run", (0,)),
            ("trusted-directory", "qemu", "libvirt", (0, UID)),
            ("trusted-directory", "proc", "/", (0,)),
            ("procfs", "proc"),
            ("pid-record", "qemu", _PID_ENTRY, 32, True),
            ("proc-directory", _PID_DIR, "proc"),
            ("proc-directory", "attr", _PID_DIR),
            ("proc-read", _PID_DIR, "stat", 4096),
            ("proc-read", _PID_DIR, "cmdline", 65536),
            ("proc-read", _PID_DIR, "status", 16384),
            ("proc-read", "attr", "current", 256),
            ("proc-directory", "fdinfo", _PID_DIR),
            ("proc-read", "fdinfo", _FD_NAME, 512),
            ("proc-read", _PID_DIR, "status", 16384),
            ("proc-read", "attr", "current", 256),
            ("proc-read", "fdinfo", _FD_NAME, 512),
            ("proc-read", _PID_DIR, "cmdline", 65536),
            ("pid-record", "qemu", _PID_ENTRY, 32, True),
            ("proc-read", _PID_DIR, "stat", 4096),
        ])

    def test_refuses_a_different_domain_without_opening_any_host_paths(self):
        for overrides in (
            {"domain_name": "other-domain"}, {"domain_name": "../foreign"},
            {"endpoint": replace(self.endpoint, active_id=None)},
            {"endpoint": replace(self.endpoint, domain_without_interface=b"<!DOCTYPE domain><domain/>")},
        ):
            with self.subTest(overrides=overrides.keys()), self.assertRaises(runtime.ConnectedQemuRuntimeError):
                self.inspect(**overrides)
            self.assertEqual(self.calls, [])

    def test_refuses_untrusted_procfs_before_consulting_a_process(self):
        error = HostLinkIdentityError("The fixed /proc directory must be a Linux proc filesystem")
        with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "must be a Linux proc"):
            self.inspect(procfs_error=error)
        self.assertEqual(self.calls[-1], ("procfs", "proc"))

    def test_refuses_denied_fdinfo_without_disclosing_os_detail(self):
        with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "could not be read safely") as caught:
            self.inspect(reads={("fdinfo", _FD_NAME): [PermissionError("private kernel detail")]})
        self.assertNotIn("private kernel detail", str(caught.exception))
        self.assertEqual(self.fd_reads(), [("proc-read", "fdinfo", _FD_NAME, 512)])

    def test_refuses_alternate_descriptor_path_even_when_enrolled_fd_is_present(self):
        alternate = str(_TAP_FD + 1)
        raw = _argv(netdev=_TAP | {"fd": alternate})
        with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "could not be read safely"):
            self.inspect(reads={(_PID_DIR, "cmdline"): [raw], ("fdinfo", alternate): [FileNotFoundError()]})
        self.assertEqual(self.fd_reads(), [("proc-read", "fdinfo", alternate, 512)])

    def test_refuses_conflicting_descriptor_and_argv_before_fdinfo_access(self):
        with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "conflicts"):
            self.inspect(reads={(_PID_DIR, "cmdline"): [_argv(netdev=_TAP | {"fd": "33"})]})
        self.assertEqual(self.fd_reads(), [])
        self.assertNotIn(("proc-directory", "fdinfo", _PID_DIR), self.calls)

    def test_refuses_a_different_interface_on_the_exact_descriptor(self):
        wrong_interface = _FDINFO.replace(self.endpoint.tap_name.encode(), b"other0")
        with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "enrolled interface"):
            self.inspect(reads={("fdinfo", _FD_NAME): [wrong_interface]})

    def test_refuses_argv_and_fdinfo_drift(self):
        for path, changed in (
            ((_PID_DIR, "cmdline"), _argv(netdev=_TAP | {"fd": str(_TAP_FD + 1)})),
            (("fdinfo", _FD_NAME), _FDINFO.replace(b"ino:\t281", b"ino:\t280")),
        ):
            with self.subTest(path=path), self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "changed"):
                self.inspect(reads={path: [self.defaults[path], changed]})

    def test_refuses_generation_and_pid_record_drift(self):
        for changed in (
            {"reads": {(_PID_DIR, "stat"): [proc_stat(), proc_stat(8488)]}},
            {"pids": [(PID, 100), (PID, 101)]},
            {"pids": [(PID, 100), (PID + 1, 100)]},
        ):
            with self.subTest(changed=changed), self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "changed"):
                self.inspect(**changed)

    def test_refuses_confinement_changes_during_observation(self):
        for path, changed, expected in (
            ((_PID_DIR, "status"), proc_status().replace(b"Seccomp:\t2", b"Seccomp:\t0"), "confinement policy"),
            (("attr", "current"), LABEL.replace(b"(enforce)", b"(complain)"), "enforcing AppArmor"),
        ):
            with self.subTest(path=path), self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, expected):
                self.inspect(reads={path: [self.defaults[path], changed]})

    def test_refuses_non_linux_before_opening_paths(self):
        with patch.object(runtime.sys, "platform", "win32"), patch.object(runtime, "_directory") as directory:
            with self.assertRaisesRegex(runtime.ConnectedQemuRuntimeError, "requires the supported Linux"):
                runtime.inspect_connected_qemu_runtime(
                    self.endpoint, BINDING, domain_name=DOMAIN, kernel_path=KERNEL, initrd_path=INITRD, policy=POLICY,
                )
        directory.assert_not_called()


if __name__ == "__main__":
    unittest.main()
