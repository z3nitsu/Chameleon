# SPDX-License-Identifier: GPL-3.0-or-later

import stat
import unittest
from hashlib import sha256
from threading import Event
from time import monotonic
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from chameleon import direct_log_config as config
from chameleon.console_capture import LogIdentity
from chameleon.controller import Budget, RunCancelled


_RAW = b'# reviewed dedicated driver\n\n\tstdio_handler\t = "file" \n'
_BOOT_ID = "756ba9c9-07e6-4b3f-a29a-cd85c332ff36"
_PROC = 11
_PROCESS = 12
_PARENT = 13
_FILE = 14
_PID = 123
_TICKS = 4567
_BOOT_SECONDS = 12345
_EARLIEST_START = 12_390_000_000_000


def _file_stat(**changes):
    fields = {
        "st_dev": 101, "st_ino": 102, "st_uid": 0, "st_gid": 0, "st_mode": stat.S_IFREG | 0o640,
        "st_nlink": 1, "st_size": len(_RAW), "st_mtime_ns": _EARLIEST_START - 2, "st_ctime_ns": _EARLIEST_START - 1,
    }
    return SimpleNamespace(**(fields | changes))


class DirectLogConfigSyntaxTests(unittest.TestCase):
    def test_only_one_active_exact_assignment_is_permitted(self):
        for raw in (_RAW, b'stdio_handler="file"', b'  #stdio_handler = "logd"\n stdio_handler = "file"\n'):
            with self.subTest(raw=raw):
                config._require_direct_file(raw)
        for raw in (
            b'', b'# stdio_handler = "file"\n', b'stdio_handler = "logd"\n', b"stdio_handler = 'file'\n",
            _RAW + b'stdio_handler = "file"\n', _RAW + b'qemu_user = "root"\n',
            b'stdio_handler = "file" # trailing syntax\n', b'stdio_handler = "file";\n',
            b'stdio_handler\n= "file"\n', _RAW + b'# invalid\x00comment\n', _RAW.replace(b'\n', b'\r\n'),
        ):
            with self.subTest(raw=raw), self.assertRaises(config.DirectLogConfigError):
                config._require_direct_file(raw)


class DirectLogConfigObservationTests(unittest.TestCase):
    def setUp(self):
        self.cancelled = Event()
        self.budget = Budget("0" * 32, monotonic() + 60, self.cancelled)
        self.initial = _file_stat()
        self.ancestor = SimpleNamespace(fd=_PARENT, initial=SimpleNamespace(st_mode=stat.S_IFDIR | 0o755))
        self.local_os = SimpleNamespace(
            open=Mock(return_value=_FILE), close=Mock(), fstat=Mock(return_value=self.initial),
            read=Mock(side_effect=[_RAW, b""]),
        )
        self.pinned_proc = Mock(side_effect=[_PROC, _PROCESS])
        self.procfs = Mock()
        self.pid_namespace = Mock()
        self.proc_reads = Mock(side_effect=self._proc_read)
        self.boot = Mock(return_value=_BOOT_ID)
        self.start = Mock(return_value=_EARLIEST_START)
        self.parent = Mock(return_value=[self.ancestor])
        self.entry = Mock(return_value=self.initial)
        self.check_chain = Mock()
        self.flags = Mock(return_value=(17, 18))
        for name, value in (
            ("os", self.local_os), ("_open_directory", self.pinned_proc), ("_require_procfs", self.procfs),
            ("_require_caller_pid_namespace", self.pid_namespace), ("_read_entry", self.proc_reads), ("_boot_id", self.boot),
            ("_earliest_start", self.start), ("_directory_chain", self.parent), ("_entry_stat", self.entry),
            ("_check_chain", self.check_chain), ("_linux_flags", self.flags),
        ):
            self.enterContext(patch.object(config, name, value))
        self.proc_stat = f"intr 0\nbtime {_BOOT_SECONDS}\nprocesses 10\n".encode("ascii")
        self.process_stat = f"{_PID} (virtqemud) S {'0 ' * 18}{_TICKS} 0\n".encode("ascii")
        self.process_status = f"Pid:\t{_PID}\nTgid:\t{_PID}\nUid:\t0 0 0 0\n".encode("ascii")

    def _proc_read(self, folder, name, limit):
        if folder == _PROC and name == "stat":
            self.assertEqual(limit, 1024 * 1024)
            return self.proc_stat
        self.assertEqual(folder, _PROCESS)
        self.assertEqual(limit, 16 * 1024)
        return {"stat": self.process_stat, "status": self.process_status}[name]

    def observe(self, **changes):
        return config.inspect_direct_log_config(**({
            "pid": _PID, "start_ticks": _TICKS, "host_boot_id": _BOOT_ID,
            "config_sha256": sha256(_RAW).hexdigest(), "budget": self.budget, "operator_authorized": True,
        } | changes))

    def test_pins_file_bytes_metadata_and_process_clock(self):
        self.assertEqual(self.observe(), config.DirectLogConfigFacts(
            _PID, _TICKS, _BOOT_ID, sha256(_RAW).hexdigest(), LogIdentity(101, 102), len(_RAW), 0o640,
            _EARLIEST_START - 2, _EARLIEST_START - 1,
        ))
        self.pinned_proc.assert_has_calls([call(unittest.mock.ANY, "/proc"), call(unittest.mock.ANY, str(_PID), parent=_PROC)])
        self.procfs.assert_called_once_with(_PROC)
        self.pid_namespace.assert_called_once_with(_PROC)
        self.parent.assert_called_once_with("/etc/libvirt", 0, 17, unittest.mock.ANY)
        self.start.assert_has_calls([call(_BOOT_SECONDS, _TICKS), call(_BOOT_SECONDS, _TICKS)])
        self.boot.assert_has_calls([call(_PROC), call(_PROC)])
        self.local_os.open.assert_called_once_with("qemu.conf", 18, dir_fd=_PARENT)
        self.local_os.close.assert_called_once_with(_FILE)

    def test_refuses_unsafe_file_before_opening(self):
        for fields in ({"st_nlink": 2}, {"st_uid": 1000}, {"st_gid": 1000}, {"st_mode": stat.S_IFREG | 0o666},
                       {"st_mode": stat.S_IFLNK | 0o777}, {"st_size": 65537}):
            with self.subTest(fields=fields), self.assertRaisesRegex(config.DirectLogConfigError, "protected single-link"):
                self.pinned_proc.side_effect = [_PROC, _PROCESS]
                self.entry.return_value = _file_stat(**fields)
                self.observe()
        self.local_os.open.assert_not_called()

    def test_refuses_setting_digest_mismatch_and_closes_file(self):
        with self.assertRaisesRegex(config.DirectLogConfigError, "bytes differ"):
            self.observe(config_sha256="1" * 64)
        self.local_os.close.assert_called_once_with(_FILE)

    def test_both_content_and_inode_change_times_must_strictly_predate_start(self):
        for field in ("st_mtime_ns", "st_ctime_ns"):
            with self.subTest(field=field), self.assertRaisesRegex(config.DirectLogConfigError, "must predate"):
                self.pinned_proc.side_effect = [_PROC, _PROCESS]
                self.local_os.read.side_effect = [_RAW, b""]
                current = _file_stat(**{field: _EARLIEST_START})
                self.entry.return_value = self.local_os.fstat.return_value = current
                self.observe()

    def test_checks_last_path_metadata_against_still_pinned_descriptor(self):
        self.entry.side_effect = [self.initial, _file_stat(st_ino=103)]
        with self.assertRaisesRegex(config.DirectLogConfigError, "metadata changed"):
            self.observe()
        self.local_os.close.assert_called_once_with(_FILE)

    def test_rejects_live_generation_change_after_file_read(self):
        def changed_process(fd, name, limit):
            raw = self._proc_read(fd, name, limit)
            if fd == _PROCESS and name == "stat" and self.local_os.read.called:
                return raw.replace(str(_TICKS).encode("ascii"), b"4568")
            return raw

        self.proc_reads.side_effect = changed_process
        with self.assertRaisesRegex(config.DirectLogConfigError, "provider generation changed"):
            self.observe()

    def test_rejects_wall_clock_disagreement_across_reads(self):
        self.start.side_effect = [_EARLIEST_START, _EARLIEST_START - 1]
        with self.assertRaisesRegex(config.DirectLogConfigError, "boot clock changed"):
            self.observe()

    def test_refuses_changed_host_boot_after_file_read(self):
        self.boot.side_effect = [_BOOT_ID, "933384b8-dcea-4677-96c5-006a0c0f4bd6"]
        with self.assertRaisesRegex(config.DirectLogConfigError, "current Linux boot differs"):
            self.observe()

    def test_checks_operator_authorization_and_exact_identity_before_io(self):
        for changes in ({"operator_authorized": 1}, {"pid": True}, {"start_ticks": False}, {"host_boot_id": "0" * 36},
                        {"config_sha256": "X" * 64}, {"budget": Budget("0" * 32, float("nan"))}):
            with self.subTest(changes=changes), self.assertRaises(config.DirectLogConfigError):
                self.observe(**changes)
        self.flags.assert_not_called()
        self.pinned_proc.assert_not_called()

    def test_cancelling_an_open_read_releases_the_file(self):
        def cancel_read(*_args):
            self.cancelled.set()
            return _RAW

        self.local_os.read.side_effect = cancel_read
        with self.assertRaises(RunCancelled):
            self.observe()
        self.local_os.close.assert_called_once_with(_FILE)


if __name__ == "__main__":
    unittest.main()
