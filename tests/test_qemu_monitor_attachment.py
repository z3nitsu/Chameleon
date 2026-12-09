# SPDX-License-Identifier: GPL-3.0-or-later
"""Monitor-slot attribution against scripted proc and socket observations."""

from dataclasses import replace
from hashlib import sha256
import unittest
from unittest.mock import call

from chameleon.qemu_stream_attachment import (
    QemuMonitorAttachment, QemuStreamAttachmentError, inspect_pinned_qemu_monitor,
)
import test_qemu_stream_attachment as fixture
from test_qemu_stream_launch import MONITOR_FD


_DATA_INODE = fixture.SOCKET_INODE + 1
_MONITOR_LINK = f"socket:[{fixture.SOCKET_INODE}]"
_DATA_LINK = f"socket:[{_DATA_INODE}]"
_CONNECTED_ARGV = fixture.ARGV.replace(
    b"socket,id=charmonitor,fd=30,server=on,wait=off\0", b"socket,id=charmonitor,fd=30,server=off\0",
)


class QemuMonitorAttachmentTests(unittest.TestCase):
    def setUp(self):
        self.native = fixture.QemuStreamAttachmentTests()
        self.addCleanup(self.native.doCleanups)
        self.native.setUp()
        self.native.observed_argv = _CONNECTED_ARGV
        self.native.readlink.side_effect = self._readlink
        self.profile = replace(fixture.PROFILE, expected_monitor_fd=MONITOR_FD)

    def _readlink(self, slot, *, dir_fd):
        self.assertEqual(dir_fd, fixture.PROC_FDS)
        return {str(MONITOR_FD): _MONITOR_LINK, str(fixture.BACKEND_FD): _DATA_LINK}[slot]

    def _inspect(self, *, profile=None):
        return inspect_pinned_qemu_monitor(
            monitor=self.native.broker, process_dir=fixture.PROCESS_DIR, profile=self.profile if profile is None else profile,
            pid=fixture.PID, start_ticks=fixture.START_TICKS, executable=fixture.EXECUTABLE,
            namespace=self.native.namespace, budget=self.native.budget, operator_authorized=True,
        )

    def test_observes_exact_connected_monitor_without_transferring_caller_socket(self):
        observed = self._inspect()
        self.assertEqual(observed, QemuMonitorAttachment(
            fixture.PID, fixture.START_TICKS, sha256(_CONNECTED_ARGV).hexdigest(), MONITOR_FD, fixture.PAIR,
        ))
        kcmp = (312, fixture.PID, fixture.LOCAL_TID, 0, MONITOR_FD, fixture.DUPLICATE)
        self.assertEqual(self.native.syscall_args(), [(438, fixture.PIDFD, MONITOR_FD, 0), kcmp, kcmp])
        self.assertEqual(self.native.readlink.call_args_list, [
            call(str(slot), dir_fd=fixture.PROC_FDS) for slot in (MONITOR_FD, fixture.BACKEND_FD) * 2
        ])
        self.native.pair.assert_called_once_with(
            self.native.broker, self.native.peer, namespace=self.native.namespace, budget=self.native.budget,
            operator_authorized=True,
        )
        self.native.assert_released_duplicate()

    def test_unselected_or_aliased_monitor_slot_is_refused_before_native_probe(self):
        for slot in (None, True, 2, fixture.BACKEND_FD):
            with self.subTest(slot=slot), self.assertRaisesRegex(QemuStreamAttachmentError, "enrolled monitor slot"):
                self._inspect(profile=replace(self.profile, expected_monitor_fd=slot))
        self.native.native.assert_not_called()
        self.native.require_procfs.assert_not_called()
        self.native.pidfd.assert_not_called()

    def test_legacy_monitor_listener_does_not_authorize_a_connected_monitor(self):
        self.native.observed_argv = fixture.ARGV
        with self.assertRaises(QemuStreamAttachmentError):
            self._inspect()
        self.native.pidfd.assert_not_called()
        self.native.pair.assert_not_called()

    def test_numeric_slots_cannot_share_the_same_live_socket_inode(self):
        self.native.readlink.side_effect = lambda *_args, **_kwargs: _MONITOR_LINK
        with self.assertRaisesRegex(QemuStreamAttachmentError, "shares the enrolled Ethernet backend"):
            self._inspect()
        self.native.syscall.assert_not_called()
        self.native.pair.assert_not_called()
        self.native.close.assert_called_once_with(fixture.PIDFD)

    def test_ethernet_slot_drift_refuses_monitor_receipt(self):
        self.native.readlink.side_effect = [_MONITOR_LINK, _DATA_LINK, _MONITOR_LINK, _MONITOR_LINK]
        with self.assertRaisesRegex(QemuStreamAttachmentError, "slot changed"):
            self._inspect()
        self.native.assert_released_duplicate()

    def test_reciprocal_proof_for_ethernet_socket_does_not_qualify_monitor(self):
        self.native.pair.return_value = replace(fixture.PAIR, peer=replace(fixture.PAIR.peer, inode=_DATA_INODE))
        with self.assertRaisesRegex(QemuStreamAttachmentError, "Unix pair differs"):
            self._inspect()
        self.native.assert_released_duplicate()


if __name__ == "__main__":
    unittest.main()
