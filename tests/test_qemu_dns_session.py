# SPDX-License-Identifier: GPL-3.0-or-later
"""Join the QEMU stream receipt to its allocated DNS port before reading frames."""

import socket
import unittest
from contextlib import ExitStack
from dataclasses import replace
from time import monotonic
from unittest.mock import Mock, patch

from chameleon.controller import Budget
from chameleon.host_link_identity import PinnedNetworkNamespace
from chameleon.link_topology import NetworkNamespaceIdentity
from chameleon.probe_profile import UDP_PEER_PROBE_KERNEL_COMMAND_LINE
from chameleon.qemu_dns_session import QemuDnsPortEnrollment, open_enrolled_qemu_dns_session
from chameleon.qemu_executable import QemuExecutableFacts
from chameleon.qemu_stream_attachment import QemuStreamAttachment, QemuStreamAttachmentError
from chameleon.qemu_stream_launch import NativeQemuBinding, QemuStreamLaunchProfile
from chameleon.qemu_stream_network import QemuFrameStreamError
from chameleon.unix_stream_diag import UnixSocketIdentity
from chameleon.unix_stream_peer import UnixStreamPair, _ObservedUnixStream
from test_network_dns_port import OTHER_MAC, frame_with_length, register_port, udp_query
from test_network_policy import BROKEN, SLOW, machine_settings, policy_fixture
from test_qemu_dns_environment import UDP_SCOPE
from test_qemu_runtime import BINDING, CMDLINE, DOMAIN, INITRD, KERNEL, PROBE_KERNEL_COMMAND_LINE, UUID
from test_qemu_stream_launch import BACKEND_FD, GUEST_MAC, PCI_SLOT, stream_argv


OTHER_DOMAIN = "f1134749-1e37-450e-ba51-cf785d8e437f"


class QemuDnsSessionTests(unittest.TestCase):
    def setUp(self):
        self.policy, self.primary, self.separate = policy_fixture()
        self.enrollment = QemuDnsPortEnrollment(UUID, register_port(self.primary, guest_mac=GUEST_MAC))
        self.profile = QemuStreamLaunchProfile(
            BINDING, DOMAIN, 2, KERNEL, INITRD, PROBE_KERNEL_COMMAND_LINE, GUEST_MAC, BACKEND_FD, PCI_SLOT,
        )
        self.launch = self.profile.inspect(stream_argv())
        self.identity = NetworkNamespaceIdentity(boot_id="12345678-1234-1234-1234-123456789abc", device=4, inode=5)
        self.namespace = PinnedNetworkNamespace(99, 100, self.identity)
        self.executable = QemuExecutableFacts("/usr/bin/qemu-system-x86_64", "b" * 64, 1, 2, 3, 0, 0, 0o100755, 4, 5)
        self.budget = Budget("dns-test", monotonic() + 5)
        self.frame = udp_query(source_mac=GUEST_MAC)
        stack = self.enterContext(ExitStack())
        stack.enter_context(patch.object(socket, "AF_UNIX", getattr(socket, "AF_UNIX", 1), create=True))
        stack.enter_context(patch.object(self.namespace, "recheck"))
        self.inspect = stack.enter_context(patch("chameleon.qemu_dns_session.inspect_pinned_qemu_stream"))
        self.observe = stack.enter_context(patch("chameleon.qemu_dns_session._observe_stream"))

    def channel(self, inode, *, launch=None, pid=20, start_ticks=40):
        launch = self.launch if launch is None else launch
        channel = Mock(spec=socket.socket)
        channel.family = socket.AF_UNIX
        channel.getsockopt.return_value = socket.SOCK_STREAM
        channel.getsockname.return_value = ""
        channel.getpeername.return_value = ""
        channel.recv.side_effect = (frame_with_length(self.frame)[:4], self.frame)
        identity = UnixSocketIdentity(inode, inode + 100)
        receipt = QemuStreamAttachment(
            pid, start_ticks, launch.argv_sha256, launch.backend_fd,
            UnixStreamPair(self.identity, 7, identity, UnixSocketIdentity(inode + 1, inode + 101)),
        )
        return channel, receipt, _ObservedUnixStream(identity, 6, 7)

    def open_port(self, channel, *, scope=UDP_SCOPE, **changes):
        scope_option = {} if scope is None else {"scope": scope}
        return open_enrolled_qemu_dns_session(channel, **{
            "policy": self.policy, "enrollment": self.enrollment, "process_dir": 25, "profile": self.profile,
            "pid": 20, "start_ticks": 40, "executable": self.executable, "namespace": self.namespace,
            "budget": self.budget, "operator_authorized": True, **scope_option, **changes,
        })

    def test_two_environments_use_separate_enrolled_streams_with_equal_guest_addresses(self):
        self.assertGreater(machine_settings(self.primary, SLOW)["world"]["network"]["latency_ms"], 0)
        a_channel, a_receipt, a_observed = self.channel(11)
        other_name = "chameleon-peer"
        other_binding = replace(BINDING, domain_uuid=OTHER_DOMAIN, disk_path="/var/lib/chameleon/lab/peer.qcow2")
        other_profile = replace(self.profile, binding=other_binding, domain_name=other_name, active_id=3)
        other_baseline = tuple(
            part.replace(f"domain-2-{DOMAIN}/", f"domain-3-{other_name}/")
            .replace(f"guest={DOMAIN},", f"guest={other_name},")
            .replace(UUID, OTHER_DOMAIN).replace(BINDING.disk_path, other_binding.disk_path)
            for part in CMDLINE
        )
        other_launch = other_profile.inspect(stream_argv(baseline=other_baseline))
        self.assertNotEqual(other_launch.argv_sha256, self.launch.argv_sha256)
        b_channel, b_receipt, b_observed = self.channel(13, launch=other_launch, pid=21, start_ticks=41)
        self.inspect.side_effect = (a_receipt, b_receipt)
        self.observe.side_effect = (a_observed, b_observed)
        with self.open_port(a_channel) as (a, admitted_a), self.open_port(
            b_channel, enrollment=QemuDnsPortEnrollment(OTHER_DOMAIN, register_port(self.separate, guest_mac=GUEST_MAC)),
            profile=other_profile, process_dir=26, pid=21, start_ticks=41,
        ) as (b, admitted_b):
            self.assertIs(admitted_a, a_receipt)
            self.assertIs(admitted_b, b_receipt)
            a_channel.recv.assert_not_called()
            b_channel.recv.assert_not_called()
            reply_a = a.serve_frame(deadline=self.budget.deadline)
            b_channel.recv.assert_not_called()
            b_channel.sendall.assert_not_called()
            reply_b = b.serve_frame(deadline=self.budget.deadline)
            self.assertEqual(reply_a.decision.source.instance_id, self.primary.instance_id)
            self.assertEqual(reply_b.decision.source.instance_id, self.separate.instance_id)
            a_channel.sendall.assert_called_once_with(frame_with_length(reply_a.frame))
            b_channel.sendall.assert_called_once_with(frame_with_length(reply_b.frame))
        self.assertEqual([call.kwargs["profile"] for call in self.inspect.call_args_list], [self.profile, other_profile])
        self.assertEqual([call.kwargs["pid"] for call in self.inspect.call_args_list], [20, 21])
        for channel in (a_channel, b_channel):
            channel.shutdown.assert_called_once_with(socket.SHUT_RDWR)
            channel.close.assert_called_once_with()

    def test_launch_and_port_mismatch_refuse_before_inspection(self):
        channel, _, _ = self.channel(11)
        for changes in (
            {"enrollment": QemuDnsPortEnrollment(OTHER_DOMAIN, register_port(self.separate, guest_mac=GUEST_MAC))},
            {"profile": replace(self.profile, expected_mac=OTHER_MAC)},
            {"enrollment": replace(self.enrollment, port=replace(self.enrollment.port, instance_id="separate"))},
            {"enrollment": self.changed_attachment(generation="stale")},
            {"enrollment": self.changed_attachment(machine_id=BROKEN)},
        ):
            with self.subTest(changes=changes), self.assertRaises(QemuFrameStreamError):
                with self.open_port(channel, **changes):
                    self.fail("Unexpectedly opened a DNS session")
        self.inspect.assert_not_called()
        self.assertEqual(channel.mock_calls, [])

    def test_uuid_only_binding_reaches_dns_inspection_only_in_diskless_mode(self):
        channel, receipt, observed = self.channel(11)
        native = replace(
            self.profile, binding=NativeQemuBinding(UUID), active_id=None, expected_monitor_fd=30,
            kernel_cmdline=UDP_PEER_PROBE_KERNEL_COMMAND_LINE,
        )
        with self.assertRaises(QemuFrameStreamError), self.open_port(channel, profile=replace(native, active_id=2)):
            self.fail("A UUID-only binding reached admission as a libvirt domain")
        self.inspect.assert_not_called()
        with self.assertRaises(QemuFrameStreamError), self.open_port(channel, profile=replace(native, binding=NativeQemuBinding(OTHER_DOMAIN))):
            self.fail("A foreign UUID-only binding reached admission")
        self.inspect.assert_not_called()
        self.inspect.return_value = receipt
        self.observe.return_value = observed
        with self.open_port(channel, profile=native) as (_, incoming):
            self.assertIs(incoming, receipt)
        self.assertIs(self.inspect.call_args.kwargs["profile"], native)

    def changed_attachment(self, **changes):
        port = self.enrollment.port
        return replace(self.enrollment, port=replace(port, attachment=replace(port.attachment, **changes)))

    def test_default_invalid_and_shaped_source_scopes_refuse_before_inspection(self):
        channel, _, _ = self.channel(11)
        shaped = replace(self.enrollment, port=register_port(self.primary, SLOW, guest_mac=GUEST_MAC))
        for options in ({"scope": None}, {"scope": "udp"}, {"scope": True}, {"enrollment": shaped}):
            with self.subTest(options=options), self.assertRaises(QemuFrameStreamError), self.open_port(channel, **options):
                self.fail("Unsupported DNS source exposed a session")
        self.inspect.assert_not_called()
        self.observe.assert_not_called()
        self.assertEqual(channel.mock_calls, [])

    def test_inspection_failure_leaves_broker_with_caller(self):
        channel, _, _ = self.channel(11)
        self.inspect.side_effect = QemuStreamAttachmentError("peer was replaced")
        with self.assertRaises(QemuStreamAttachmentError), self.open_port(channel):
            self.fail("Unexpectedly opened a DNS session")
        self.observe.assert_not_called()
        self.assertEqual(channel.mock_calls, [])

    def test_broker_replacement_refuses_without_reading_or_retiring_caller_socket(self):
        channel, receipt, observed = self.channel(11)
        self.inspect.return_value = receipt
        for changed in (
            replace(observed, identity=UnixSocketIdentity(13, 113)),
            replace(observed, namespace_cookie=8),
        ):
            self.observe.return_value = changed
            with self.subTest(changed=changed), self.assertRaises(QemuFrameStreamError), self.open_port(channel):
                self.fail("Unexpectedly opened a DNS session")
        self.assertEqual(channel.mock_calls, [])

    def test_failure_after_admission_retires_broker(self):
        channel, self.inspect.return_value, self.observe.return_value = self.channel(11)
        with self.assertRaisesRegex(RuntimeError, "body failure"), self.open_port(channel):
            raise RuntimeError("body failure")
        channel.recv.assert_not_called()
        channel.shutdown.assert_called_once_with(socket.SHUT_RDWR)
        channel.close.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
