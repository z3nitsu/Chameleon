# SPDX-License-Identifier: GPL-3.0-or-later

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from chameleon import virtlogd
from chameleon.virtlogd import VirtlogdError, VirtlogdPolicy, inspect_virtlogd


PID = 4321
UNIT = b"MainPID=4321\nLoadState=loaded\nActiveState=active\nSubState=running\n"
BINARY = b"synthetic distribution binary"
CONFIG = b"# synthetic default configuration\n\t# no settings\n\n"
START_NS = 90_000_000_000


def process_stat(ticks: int = 1500, pid: int = PID) -> bytes:
    return f"{pid} (log (daemon)) S".encode("ascii") + b" 0" * 18 + f" {ticks} 0\n".encode("ascii")


def process_status(uid: int = 0, pid: int = PID) -> bytes:
    return f"Name:\tvirtlogd\nTgid:\t{pid}\nPid:\t{pid}\nUid:\t0\t{uid}\t0\t0\n".encode("ascii")


def metadata(mode: int, inode: int, *, size: int = 0, changed: int = 10, links: int = 1) -> SimpleNamespace:
    return SimpleNamespace(
        st_mode=mode, st_ino=inode, st_dev=7, st_uid=0, st_gid=0, st_nlink=links,
        st_size=size, st_ctime_ns=changed, st_mtime_ns=10,
    )


class VirtlogdParserTests(unittest.TestCase):
    def test_policy_requires_a_reviewed_binary_digest(self) -> None:
        for invalid in ("bad", "A" * 64, 0):
            with self.subTest(pin=invalid), self.assertRaises(VirtlogdError):
                VirtlogdPolicy(invalid)

    def test_systemd_properties_are_exact_and_duplicates_fail(self) -> None:
        self.assertEqual(virtlogd._unit_pid(UNIT), PID)
        self.assertEqual(virtlogd._unit_pid(b"\n".join(reversed(UNIT.splitlines()))), PID)
        invalid = (
            UNIT + b"MainPID=4321\n",
            UNIT + b"Description=unexpected\n",
            UNIT.replace(b"4321", b"1"),
            UNIT.replace(b"4321", b"0"),
            UNIT.replace(b"running", b"dead"),
            UNIT.replace(b"active", b"inactive"),
            UNIT.replace(b"loaded", b"not-found"),
            UNIT.replace(b"SubState=running\n", b""),
        )
        for raw in invalid:
            with self.subTest(raw=raw), self.assertRaises(VirtlogdError):
                virtlogd._unit_pid(raw)

    def test_proc_stat_handles_comm_parentheses_and_rejects_stale_or_dead_tasks(self) -> None:
        self.assertEqual(virtlogd._start_ticks(process_stat(), PID), 1500)
        for raw in (
            process_stat(pid=9999), process_stat(ticks=0), process_stat().replace(b" S", b" Z"),
            b"4321 (virtlogd) S 0\n",
        ):
            with self.subTest(raw=raw), self.assertRaises(VirtlogdError):
                virtlogd._start_ticks(raw, PID)

    def test_all_process_uids_are_root_and_leader_identity_matches(self) -> None:
        virtlogd._check_root_status(process_status(), PID)
        for raw in (process_status(uid=1), process_status(pid=PID + 1), process_status() + b"Uid:\t0\t0\t0\t0\n"):
            with self.subTest(raw=raw), self.assertRaises(VirtlogdError):
                virtlogd._check_root_status(raw, PID)

    def test_btime_and_ticks_yield_a_conservative_bound(self) -> None:
        raw = b"cpu 0 1 2 3\nbtime 1000\nprocesses 999\n"
        self.assertEqual(virtlogd._boot_seconds(raw), 1000)
        with self.assertRaises(VirtlogdError):
            virtlogd._boot_seconds(raw + b"btime 1000\n")
        with (
            patch.object(os, "sysconf", return_value=100, create=True),
            patch.object(virtlogd.time, "CLOCK_BOOTTIME", 7, create=True),
            patch.object(virtlogd.time, "clock_gettime_ns", return_value=90_000_000_000, create=True),
            patch.object(virtlogd.time, "time_ns", return_value=1_090_250_000_000),
        ):
            self.assertEqual(virtlogd._earliest_start(1000, 110), 1_000_090_000_000)
            with self.assertRaisesRegex(VirtlogdError, "outside the current boot"):
                virtlogd._earliest_start(1000, 100_000)
            with self.assertRaisesRegex(VirtlogdError, "wall clock and kernel boot time disagree"):
                virtlogd._earliest_start(2000, 110)

    def test_only_actual_comment_and_blank_lines_are_accepted(self) -> None:
        virtlogd._require_default_config(CONFIG)
        virtlogd._require_default_config(b"")
        for raw in (b"max_size = 0\n", b"# heading\n max_backups = 12\n", b"# rogue\rmax_size = 0\n", b"# hi\0\n"):
            with self.subTest(raw=raw), self.assertRaises(VirtlogdError):
                virtlogd._require_default_config(raw)

    def test_fixed_systemd_query_is_noninteractive_and_limits_output(self) -> None:
        process = Mock()
        process.wait.return_value = 0
        process.poll.return_value = 0
        selector_factory = Mock()
        selector_factory.return_value.__enter__ = Mock(return_value=Mock())
        selector_factory.return_value.__exit__ = Mock(return_value=False)
        with (
            patch.object(virtlogd.selectors, "DefaultSelector", selector_factory),
            patch.object(virtlogd.subprocess, "Popen", return_value=process) as popen,
            patch.object(virtlogd.os, "read", side_effect=[UNIT, b""]) as read,
        ):
            self.assertEqual(virtlogd._show_unit(), UNIT)
        argv = popen.call_args.args[0]
        self.assertEqual(argv[:6], ("/usr/bin/systemctl", "--system", "--no-pager", "--no-ask-password", "show",
                                    "virtlogd.service"))
        self.assertEqual(argv[6], "--property=MainPID,LoadState,ActiveState,SubState")
        self.assertEqual(popen.call_args.kwargs["stdin"], subprocess.DEVNULL)
        self.assertEqual(popen.call_args.kwargs["env"], {"LC_ALL": "C", "PATH": "/usr/bin:/bin"})
        self.assertEqual([call.args[1] for call in read.call_args_list], [1025, 1025 - len(UNIT)])


class VirtlogdInspectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = CONFIG
        self.cmdline = b"/usr/sbin/virtlogd\0"
        self.root_status = process_status()
        self.binary_info = metadata(stat.S_IFREG | 0o755, 70, size=len(BINARY))
        self.config_info = metadata(stat.S_IFREG | 0o644, 71, size=len(CONFIG))
        self.final_config = self.config_info
        self.socket = metadata(stat.S_IFSOCK | 0o600, 72)
        self.final_socket = self.socket
        self.units = (UNIT, UNIT)
        self.ticks = iter((1500, 1500))
        self.policy = VirtlogdPolicy(sha256(BINARY).hexdigest())

    def _inspect(self):
        directories = {
            (None, "/"): 1, (1, "proc"): 2, (2, str(PID)): 3,
            (1, "usr"): 4, (4, "sbin"): 5, (1, "etc"): 6, (6, "libvirt"): 7,
            (1, "run"): 8, (8, "libvirt"): 9,
        }

        def read(parent: int, name: str, _limit: int, **_options: object):
            if (parent, name) == (3, "stat"):
                return process_stat(next(self.ticks)), None
            return {
                (2, "stat"): (b"btime 80\n", None), (3, "status"): (self.root_status, None),
                (3, "cmdline"): (self.cmdline, None), (5, "virtlogd"): (BINARY, self.binary_info),
                (7, "virtlogd.conf"): (self.config, self.config_info),
            }[(parent, name)]

        def entry(parent: int, name: str):
            return {(5, "virtlogd"): self.binary_info, (7, "virtlogd.conf"): self.final_config}[(parent, name)]

        with (
            patch.object(virtlogd.sys, "platform", "linux"),
            patch.object(virtlogd, "_show_unit", side_effect=self.units) as show,
            patch.object(virtlogd, "_directory", side_effect=lambda _, parent, name, __: directories[(parent, name)]),
            patch.object(virtlogd, "_read", side_effect=read),
            patch.object(virtlogd, "_entry", side_effect=entry),
            patch.object(virtlogd, "_socket_metadata", side_effect=[self.socket, self.final_socket]),
            patch.object(virtlogd, "_earliest_start", return_value=START_NS),
        ):
            result = inspect_virtlogd(self.policy)
            self.assertEqual(show.call_count, 2)
            return result

    def test_reports_reviewed_defaults_with_no_active_executable_claim(self) -> None:
        facts = self._inspect()
        self.assertEqual((facts.pid, facts.start_ticks, facts.socket_device, facts.socket_inode), (PID, 1500, 7, 72))
        self.assertEqual(
            (facts.binary_sha256, facts.config_sha256), (self.policy.binary_sha256, sha256(CONFIG).hexdigest())
        )
        self.assertEqual(facts.retained_limit_bytes, 8 * 1024 * 1024)
        self.assertFalse(facts.to_dict()["executable_identity_verified"])

    def test_different_systemd_pid_invalidates_old_proc_identity(self) -> None:
        self.units = (UNIT, UNIT.replace(b"4321", b"4322"))
        with self.assertRaisesRegex(VirtlogdError, "changed during inspection"):
            self._inspect()

    def test_same_pid_with_different_start_ticks_is_rejected(self) -> None:
        self.ticks = iter((1500, 1501))
        with self.assertRaisesRegex(VirtlogdError, "changed during inspection"):
            self._inspect()

    def test_config_changed_after_initial_read_is_rejected(self) -> None:
        self.final_config = metadata(stat.S_IFREG | 0o644, 71, size=len(CONFIG), changed=11)
        with self.assertRaisesRegex(VirtlogdError, "changed during inspection"):
            self._inspect()

    def test_configuration_ctime_must_predate_daemon_even_with_old_mtime(self) -> None:
        self.config_info.st_ctime_ns = START_NS
        with self.assertRaisesRegex(VirtlogdError, "must predate"):
            self._inspect()

    def test_socket_replacement_is_rejected(self) -> None:
        self.final_socket = metadata(stat.S_IFSOCK | 0o600, 81)
        with self.assertRaisesRegex(VirtlogdError, "changed during inspection"):
            self._inspect()

    def test_explicit_config_argument_is_rejected(self) -> None:
        self.cmdline = b"/usr/sbin/virtlogd\0--config\0/etc/libvirt/something.conf\0"
        with self.assertRaisesRegex(VirtlogdError, "single-argument command line"):
            self._inspect()

    def test_wrong_binary_pin_is_rejected(self) -> None:
        self.policy = VirtlogdPolicy("f" * 64)
        with self.assertRaisesRegex(VirtlogdError, "does not match its reviewed digest"):
            self._inspect()


@unittest.skipUnless(sys.platform == "linux", "Native no-follow file check requires Linux")
class VirtlogdNativeFileTests(unittest.TestCase):
    def test_bounded_regular_reads_reject_links_and_oversized_content(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "file").write_bytes(b"example")
            (path / "link").symlink_to("file")
            parent = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                self.assertEqual(virtlogd._read(parent, "file", 7)[0], b"example")
                with self.assertRaisesRegex(VirtlogdError, "exceeds its byte limit"):
                    virtlogd._read(parent, "file", 6)
                with self.assertRaisesRegex(VirtlogdError, "single-link regular"):
                    virtlogd._read(parent, "link", 7)
                os.link(path / "file", path / "hard")
                with self.assertRaisesRegex(VirtlogdError, "single-link regular"):
                    virtlogd._read(parent, "file", 7)
            finally:
                os.close(parent)
