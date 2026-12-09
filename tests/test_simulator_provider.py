# SPDX-License-Identifier: GPL-3.0-or-later

import io
import json
import os
import stat
import subprocess
import sys
import unittest
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

from chameleon import boot_artifacts, simulator_provider
from chameleon.simulator_provider import (
    SimulatorProvider, SimulatorProviderError, launch_simulator_provider, open_simulator_provider,
)


ELF = b"\x7fELF\x02\x01\x01" + bytes(9) + pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, 0, 0, 64, 0, 0, 0, 0, 0) + b"fixture"
SHA256 = sha256(ELF).hexdigest()


def metadata(inode: int, mode: int, **overrides: int) -> SimpleNamespace:
    fields = dict(st_dev=19, st_ino=inode, st_uid=0, st_gid=0, st_mode=mode,
                  st_nlink=1, st_size=len(ELF), st_mtime_ns=101, st_ctime_ns=102)
    fields.update(overrides)
    return SimpleNamespace(**fields)


class OpenSimulatorProviderTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = stat.S_IFDIR | 0o755
        self.infos = {3: metadata(1, directory), 4: metadata(2, directory), 5: metadata(3, directory),
                      6: metadata(4, stat.S_IFREG | 0o755)}
        self.lookup = {(None, "/"): 3, (3, "usr"): 4, (4, "bin"): 5, (5, "coredns"): 6}
        self.raw = ELF
        self.stream = io.BytesIO(self.raw)
        fs = SimpleNamespace(
            O_RDONLY=0, O_NOFOLLOW=1, O_CLOEXEC=2, O_DIRECTORY=4, O_NONBLOCK=8, O_NOCTTY=16,
            open=Mock(side_effect=lambda name, flags, *, dir_fd: self.lookup[dir_fd, name]), close=Mock(),
            fstat=Mock(side_effect=lambda fd: self.infos[fd]),
            stat=Mock(side_effect=lambda name, *, dir_fd, follow_symlinks: self.infos[self.lookup[dir_fd, name]]),
            pread=Mock(side_effect=lambda fd, size, offset: self.raw[offset:offset + size]),
            read=Mock(side_effect=lambda fd, size: self.stream.read(size)),
        )
        fs.supports_dir_fd = {fs.open, fs.stat}
        fs.supports_follow_symlinks = {fs.stat}
        self.fs = fs
        for patcher in (
            patch.object(simulator_provider, "os", fs), patch.object(boot_artifacts, "os", fs),
            patch.object(boot_artifacts, "sys", SimpleNamespace(platform="linux")),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_pins_coredns_through_exact_anchored_path_and_closes_reverse_order(self) -> None:
        with open_simulator_provider(SimulatorProvider.DNS, SHA256) as descriptor:
            self.assertEqual(descriptor, 6)
            self.fs.close.assert_not_called()
        self.assertEqual(self.fs.open.call_args_list, [
            call("/", 7, dir_fd=None), call("usr", 7, dir_fd=3), call("bin", 7, dir_fd=4),
            call("coredns", 27, dir_fd=5),
        ])
        self.fs.stat.assert_has_calls([call("coredns", dir_fd=5, follow_symlinks=False)] * 2)
        self.fs.fstat.assert_has_calls([call(6), call(6)])
        self.assertEqual(self.fs.close.call_args_list, [call(6), call(5), call(4), call(3)])

    def test_pins_nginx_at_sbin_and_accepts_read_only_mode(self) -> None:
        self.lookup = {(None, "/"): 3, (3, "usr"): 4, (4, "sbin"): 5, (5, "nginx"): 6}
        self.infos[6].st_mode = stat.S_IFREG | 0o555
        with open_simulator_provider(SimulatorProvider.HTTP, SHA256) as descriptor:
            self.assertEqual(descriptor, 6)
        self.fs.open.assert_any_call("sbin", 7, dir_fd=4)
        self.fs.open.assert_any_call("nginx", 27, dir_fd=5)

    def test_requires_a_canonical_digest_with_a_bounded_full_file_match(self) -> None:
        for digest in ("A" * 64, "0" * 65, "z" * 64):
            with self.subTest(digest=digest), self.assertRaises(SimulatorProviderError):
                with open_simulator_provider(SimulatorProvider.DNS, digest):
                    self.fail("malformed digest passed")
        self.fs.open.assert_not_called()
        with self.assertRaisesRegex(SimulatorProviderError, "digest differs"):
            with open_simulator_provider(SimulatorProvider.DNS, "0" * 64):
                self.fail("wrong digest passed")
        self.assertEqual(self.fs.close.call_args_list, [call(6), call(5), call(4), call(3)])

    def test_declines_symlink_hardlink_nonroot_setid_or_writable_provider(self) -> None:
        for fields in (
            {"st_uid": 1000}, {"st_nlink": 2}, {"st_mode": stat.S_IFLNK | 0o777},
            {"st_mode": stat.S_IFREG | 0o775}, {"st_mode": stat.S_IFREG | 0o757},
            {"st_mode": stat.S_IFREG | 0o4755}, {"st_mode": stat.S_IFREG | 0o2755},
            {"st_mode": stat.S_IFREG | 0o644}, {"st_size": 129 * 1024 * 1024}, {"st_dev": 29},
        ):
            with self.subTest(fields=fields), self.assertRaises(SimulatorProviderError):
                self.infos[6] = metadata(4, **({"mode": stat.S_IFREG | 0o755} | fields))
                with open_simulator_provider(SimulatorProvider.DNS, SHA256):
                    self.fail("unsafe executable properties passed")
        self.assertNotIn(call("coredns", 27, dir_fd=5), self.fs.open.call_args_list)

    def test_declines_symlink_or_writable_ancestor(self) -> None:
        for mode in (stat.S_IFLNK | 0o777, stat.S_IFDIR | 0o1777):
            with self.subTest(mode=mode), self.assertRaises(SimulatorProviderError):
                self.infos[4].st_mode = mode
                with open_simulator_provider(SimulatorProvider.DNS, SHA256):
                    self.fail("untrusted ancestor passed")
        self.assertNotIn(call("coredns", 27, dir_fd=5), self.fs.open.call_args_list)

    def test_declines_non_native_magic_or_unsupported_elf_object_even_with_matching_digest(self) -> None:
        for raw in (
            b"#!" + ELF[2:], ELF[:4] + b"\xff" + ELF[5:], ELF[:16] + b"\x01\0" + ELF[18:],
            ELF[:18] + pack("<H", 183) + ELF[20:], ELF[:52] + b"\x00\x00" + ELF[54:],
        ):
            with self.subTest(header=raw[:18]), self.assertRaisesRegex(SimulatorProviderError, "ELF"):
                self.raw = raw
                self.stream = io.BytesIO(raw)
                with open_simulator_provider(SimulatorProvider.DNS, sha256(raw).hexdigest()):
                    self.fail("unsupported image passed")

    def test_declines_changed_file_descriptor_or_path_generation(self) -> None:
        original_fstat = self.fs.fstat.side_effect

        def drift(fd: int) -> SimpleNamespace:
            if fd == 6 and self.fs.fstat.call_args_list.count(call(6)) > 1:
                return metadata(4, stat.S_IFREG | 0o755, st_ctime_ns=104)
            return original_fstat(fd)

        self.fs.fstat.side_effect = drift
        with self.assertRaisesRegex(SimulatorProviderError, "changed during digest verification"):
            with open_simulator_provider(SimulatorProvider.DNS, SHA256):
                self.fail("changed executable passed")
        self.fs.fstat.side_effect = original_fstat
        self.stream = io.BytesIO(ELF)
        self.lookup[5, "coredns"] = 6
        original_stat = self.fs.stat.side_effect
        self.fs.stat.reset_mock()

        def replaced(name: str, *, dir_fd: int | None, follow_symlinks: bool) -> SimpleNamespace:
            request = call("coredns", dir_fd=5, follow_symlinks=False)
            if name == "coredns" and self.fs.stat.call_args_list.count(request) > 1:
                return metadata(9, stat.S_IFREG | 0o755)
            return original_stat(name, dir_fd=dir_fd, follow_symlinks=follow_symlinks)

        self.fs.stat.side_effect = replaced
        with self.assertRaisesRegex(SimulatorProviderError, "changed during digest verification"):
            with open_simulator_provider(SimulatorProvider.DNS, SHA256):
                self.fail("replaced path passed")


class LaunchSimulatorProviderTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stdout, self.stderr = Mock(), Mock()
        self.stdout.fileno.return_value, self.stderr.fileno.return_value = 7, 8
        self.info = {5: metadata(2, stat.S_IFDIR | 0o700, st_uid=1000),
                     7: metadata(7, stat.S_IFIFO), 8: metadata(8, stat.S_IFREG)}
        self.fs = SimpleNamespace(execve=Mock(), geteuid=Mock(return_value=1000), fstat=Mock(side_effect=self.info.get))
        self.fs.supports_fd = {self.fs.execve}
        self.sys = SimpleNamespace(platform="linux", version_info=(3, 14, 1), executable="/usr/bin/python3.14")
        self.popen = Mock()
        for patcher in (
            patch.object(simulator_provider, "os", self.fs), patch.object(simulator_provider, "sys", self.sys),
            patch.object(simulator_provider.subprocess, "Popen", self.popen),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def launch(self, provider: SimulatorProvider = SimulatorProvider.DNS, descriptor: int = 4, workspace_fd: int = 5):
        return launch_simulator_provider(provider, descriptor, workspace_fd, stdout=self.stdout, stderr=self.stderr)

    def test_launches_only_the_two_exact_isolated_provider_commands(self) -> None:
        for provider, command in (
            (SimulatorProvider.DNS, ("/usr/bin/coredns", "-conf", "Corefile")),
            (SimulatorProvider.HTTP, (
                "/usr/sbin/nginx", "-e", "stderr", "-p", "./", "-c", "nginx.conf", "-g", "master_process off;",
            )),
        ):
            with self.subTest(provider=provider):
                self.assertIs(self.launch(provider), self.popen.return_value)
                self.popen.assert_called_once_with(
                    ("/usr/bin/python3.14", "-I", "-S", "-B", "-c", simulator_provider._EXEC_SHIM, "4", "5", *command),
                    cwd="/", stdin=simulator_provider.subprocess.DEVNULL, stdout=self.stdout, stderr=self.stderr,
                    close_fds=True, pass_fds=(4, 5), env={"LC_ALL": "C", "TZ": "UTC"},
                )
                self.popen.reset_mock()

    def test_refuses_nonlinux_wrong_version_elevation_or_unknown_provider(self) -> None:
        for args in (("win32", (3, 14), 1000), ("linux", (3, 12), 1000), ("linux", (3, 14), 0)):
            with self.subTest(runtime=args), self.assertRaises(SimulatorProviderError):
                self.sys.platform, self.sys.version_info, self.fs.geteuid.return_value = args
                self.launch()
        with self.assertRaises(SimulatorProviderError):
            self.launch("dns")
        self.popen.assert_not_called()

    def test_refuses_descriptor_alias_private_mode_or_stream_collisions(self) -> None:
        for descriptor, workspace_fd in ((2, 5), (4, 0), (5, 5), (7, 5)):
            with (
                self.subTest(descriptor=descriptor, workspace_fd=workspace_fd),
                self.assertRaises(SimulatorProviderError),
            ):
                self.launch(descriptor=descriptor, workspace_fd=workspace_fd)
        for mode, owner in ((stat.S_IFDIR | 0o755, 1000), (stat.S_IFDIR | 0o700, 0), (stat.S_IFREG | 0o700, 1000)):
            with self.subTest(mode=mode, owner=owner), self.assertRaises(SimulatorProviderError):
                self.info[5] = metadata(2, mode, st_uid=owner)
                self.launch()
        self.info[5] = metadata(2, stat.S_IFDIR | 0o700, st_uid=1000)
        self.info[8] = self.info[7]
        with self.assertRaisesRegex(SimulatorProviderError, "same underlying file"):
            self.launch()
        self.popen.assert_not_called()


class NativeShimContractTests(unittest.TestCase):
    def run_shim(self, *, launch_error: bool, soft_file_limit: int = -1) -> tuple[Mock, SimpleNamespace, int]:
        resource = SimpleNamespace(
            RLIMIT_CORE=4, RLIMIT_FSIZE=1, RLIM_INFINITY=-1,
            getrlimit=Mock(side_effect=[(-1, -1), (soft_file_limit, -1)]),
            setrlimit=Mock(),
        )
        os = SimpleNamespace(
            fchdir=Mock(), close=Mock(), set_inheritable=Mock(),
            execve=Mock(side_effect=OSError("private lookup details") if launch_error else SystemExit(0)),
            write=Mock(), _exit=Mock(side_effect=SystemExit(126)), environ={"LC_ALL": "C", "TZ": "UTC"},
        )
        actions = Mock()
        for source, name in ((os, "fchdir"), (os, "close"), (os, "set_inheritable"),
                             (resource, "setrlimit"), (os, "execve")):
            actions.attach_mock(getattr(source, name), name)
        argv = SimpleNamespace(argv=["-c", "4", "5", "/usr/bin/coredns", "-conf", "Corefile"])
        with (
            patch.dict(sys.modules, {"os": os, "resource": resource, "sys": argv}),
            self.assertRaises(SystemExit) as error,
        ):
            exec(compile(simulator_provider._EXEC_SHIM, "<simulator-shim>", "exec"), {})
        return actions, os, error.exception.code

    def test_fchdir_closes_workspace_and_sets_limits_before_descriptor_exec(self) -> None:
        actions, os, status = self.run_shim(launch_error=False)
        self.assertEqual(status, 0)
        cap = 4 * 1024 * 1024
        self.assertEqual(actions.mock_calls, [
            call.fchdir(5), call.close(5), call.set_inheritable(4, False),
            call.setrlimit(4, (0, 0)), call.setrlimit(1, (cap, cap)),
            call.execve(4, ["/usr/bin/coredns", "-conf", "Corefile"], {"LC_ALL": "C", "TZ": "UTC"}),
        ])
        os.write.assert_not_called()

    def test_file_limit_never_raises_a_lower_inherited_soft_limit(self) -> None:
        actions, _, status = self.run_shim(launch_error=False, soft_file_limit=2048)
        self.assertEqual(status, 0)
        self.assertEqual(actions.setrlimit.call_args_list[-1], call(1, (2048, 2048)))

    def test_failure_reports_only_the_fixed_status_and_message(self) -> None:
        _, os, status = self.run_shim(launch_error=True)
        self.assertEqual(status, 126)
        os.write.assert_called_once_with(2, b"Chameleon simulator provider setup failed.\n")


@unittest.skipUnless(sys.platform == "linux", "Native descriptor execution requires Linux")
class NativeProviderShimTests(unittest.TestCase):
    def test_shim_executes_a_pinned_python_fd_inside_the_private_directory_with_limits(self) -> None:
        import resource

        proof = """\
import json
import os
import resource

print(json.dumps({
    "cwd": os.getcwd(),
    "core": resource.getrlimit(resource.RLIMIT_CORE),
    "file_size": resource.getrlimit(resource.RLIMIT_FSIZE),
}))
"""
        executable = Path(sys.executable).resolve(strict=True)
        self.assertIn(os.execve, os.supports_fd)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
        with TemporaryDirectory() as temporary, ExitStack() as held:
            workspace = Path(temporary).resolve(strict=True)
            executable_fd = os.open(executable, flags)
            held.callback(os.close, executable_fd)
            workspace_fd = os.open(workspace, flags | os.O_DIRECTORY)
            held.callback(os.close, workspace_fd)
            workspace_info = os.fstat(workspace_fd)
            self.assertEqual(workspace_info.st_uid, os.geteuid())
            self.assertEqual(stat.S_IMODE(workspace_info.st_mode), 0o700)

            argv = (str(executable), "-I", "-S", "-B", "-c")
            result = subprocess.run(
                (*argv, simulator_provider._EXEC_SHIM, str(executable_fd), str(workspace_fd), *argv, proof),
                cwd="/", stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=8,
                close_fds=True, pass_fds=(executable_fd, workspace_fd), env={"LC_ALL": "C", "TZ": "UTC"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, b"")
            inherited = resource.getrlimit(resource.RLIMIT_FSIZE)
            bound = min(limit for limit in (4 * 1024 * 1024, *inherited) if limit != resource.RLIM_INFINITY)
            self.assertEqual(json.loads(result.stdout), {
                "cwd": str(workspace), "core": [0, 0], "file_size": [bound, bound],
            })
