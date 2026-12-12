# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the original CLI outputs from scripted powered-off deployments."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
from dataclasses import replace
from datetime import datetime, timedelta
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from chameleon import idle_storage
from chameleon.__main__ import main
import test_blackout_storage as blackout
from test_libvirt_control import STORAGE
import test_network_smoke_idle_preflight as zero_nic
import test_paired_idle_preflight as paired


@contextmanager
def _scripted(case):
    try:
        case.setUp()
        yield case
    finally:
        case.doCleanups()


def _disk(original, after, change=4096):
    if not after:
        return original
    later = datetime.fromisoformat(original.checked_at_utc) + timedelta(minutes=1)
    return replace(original, checked_at_utc=later.isoformat(), allocated_bytes=original.allocated_bytes + change)


def _boot_stat(file):
    # The preflight fixtures supply verified boot receipts in place of Linux descriptors.
    return SimpleNamespace(
        st_dev=file.filesystem_device, st_ino=file.inode, st_uid=file.owner_uid, st_gid=file.group_gid,
        st_mode=stat.S_IFREG | file.mode, st_nlink=1, st_size=file.file_bytes, st_blocks=8,
        st_mtime_ns=file.modified_ns, st_ctime_ns=file.changed_ns,
    )


class IdleStorageComparisonCliTests(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.before, self.after = root / "private-before.json", root / "private-after.json"
        for target in ("sqlite3.connect", "subprocess.Popen", "socket.socket"):
            self.enterContext(patch(target, side_effect=AssertionError(f"Unexpected access to {target}")))

    def capture(self, args):
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main(args)
        self.assertEqual((code, stderr.getvalue()), (0, ""))
        return stdout.getvalue().encode("ascii")

    def blackout_report(self, after):
        def measure(lab, budget):
            self.assertIs(lab, case.lab)
            case.budget = budget
            return case.measure()

        with (
            _scripted(blackout.BlackoutStorageTests()) as case,
            patch("chameleon.smoke_cli.load_smoke_lab", return_value=case.lab),
            patch("chameleon.blackout_storage.measure_blackout_storage", measure),
        ):
            case.disk.return_value = _disk(STORAGE, after)
            return self.capture(["blackout", "measure-storage", "--lab", "lab.json"])

    def network_report(self, after, *, connected):
        @contextmanager
        def boot_files(*args, **kwargs):
            with case.open_boot(*args, **kwargs) as pins:
                pins.kernel_fd, pins.initrd_fd = pins.receipt.kernel, pins.receipt.initrd
                yield pins

        def inspect(lab, budget, *, operator_authorized, include_storage):
            self.assertIs(lab, case.lab)
            case.budget = budget
            if connected:
                case.link.return_value = replace(case.link.return_value, run_id=budget.run_id)
            return case.inspect(authorized=operator_authorized, include_storage=include_storage)

        provider = paired.PairedIdlePreflightTests() if connected else zero_nic.NetworkSmokeIdlePreflightTests()
        name = "paired" if connected else "network_smoke"
        cli = f"chameleon.{name}_cli"
        with (
            _scripted(provider) as case,
            patch.object(idle_storage, "os", SimpleNamespace(fstat=_boot_stat)),
            patch(f"{cli}.load_{name}_lab", return_value=case.lab),
            patch(f"{cli}.inspect_idle_{name}_lab", inspect),
        ):
            if connected:
                case.files.side_effect = boot_files
                for role, change in ((case.lab.analysis, 4096), (case.lab.simulator, -8192)):
                    case.storage[role.binding] = _disk(case.storage[role.binding], after, change)
                command = ["paired", "preflight"]
            else:
                case.read_boot.side_effect = boot_files
                case.read_disk.return_value = _disk(STORAGE, after)
                command = ["network-smoke", "preflight", "--operator-authorized"]
            return self.capture([*command, "--include-storage", "--lab", "lab.json"])

    def command(self):
        return [
            "evidence", "compare-idle-storage",
            "--before", str(self.before), "--before-sha256", sha256(self.before.read_bytes()).hexdigest(),
            "--after", str(self.after), "--after-sha256", sha256(self.after.read_bytes()).hexdigest(),
        ]

    def refuse(self, command):
        with redirect_stdout(StringIO()) as stdout, redirect_stderr(StringIO()) as stderr:
            code = main(command)
        self.assertEqual((code, stdout.getvalue()), (1, ""))
        failure = json.loads(stderr.getvalue())
        self.assertEqual(set(failure), {"ok", "error"})
        self.assertIs(failure["ok"], False)
        self.assertNotIn("private-", failure["error"])
        self.assertNotIn(str(self.before.parent), failure["error"])

    def test_all_three_producers_round_trip_without_their_providers(self):
        for producer, options, delta in (
            (self.blackout_report, {}, 4096),
            (self.network_report, {"connected": False}, 4096),
            (self.network_report, {"connected": True}, -4096),
        ):
            with self.subTest(producer=producer.__name__, options=options):
                first, last = (producer(after, **options) for after in (False, True))
                self.before.write_bytes(first)
                self.after.write_bytes(last)
                result = json.loads(self.capture(self.command()))
                before, after = json.loads(first), json.loads(last)
                self.assertIs(result["ok"], True)
                self.assertIs(result["live_containment_verified"], False)
                self.assertEqual(result["scope"], "idle-guest-storage-comparison")
                self.assertEqual(result["deployment_sha256"], before["deployment_sha256"])
                self.assertEqual(result["before_sha256"], sha256(first).hexdigest())
                self.assertEqual(result["after_sha256"], sha256(last).hexdigest())
                roles = {"analysis", "simulator"} if options.get("connected") else {"analysis"}
                self.assertEqual(set(result["roles"]), roles)
                total = before["storage"]["total_allocated_bytes"]
                self.assertEqual(result["total_allocated_bytes"], {
                    "before": total, "after": total + delta, "delta": delta,
                })
                for name, role in result["roles"].items():
                    change = 4096 if name == "analysis" else -8192
                    initial = before["storage"]["roles"][name]
                    self.assertEqual(role["lab_binding_sha256"], initial["lab_binding_sha256"])
                    self.assertEqual(role["disk_virtual_bytes"], initial["disk_virtual_bytes"])
                    self.assertEqual(role["disk_checked_at_utc"], {
                        "before": initial["disk_checked_at_utc"],
                        "after": after["storage"]["roles"][name]["disk_checked_at_utc"],
                    })
                    self.assertEqual(role["total_allocated_bytes"]["delta"], change)
                    self.assertEqual(role["disk"]["allocated_bytes"]["delta"], change)
                    self.assertEqual(role["disk"]["logical_bytes"]["delta"], 0)
                    for file in ("kernel", "initrd"):
                        self.assertEqual(role[file]["allocated_bytes"]["delta"], 0)
                self.assertEqual((self.before.read_bytes(), self.after.read_bytes()), (first, last))
                self.assertNotIn("private-", json.dumps(result))

    def test_both_pins_are_required_and_cover_exact_bytes(self):
        self.before.write_bytes(self.blackout_report(False))
        self.after.write_bytes(self.blackout_report(True))
        command = self.command()
        for path, flag in ((self.before, "--before-sha256"), (self.after, "--after-sha256")):
            with self.subTest(flag=flag):
                index = command.index(flag)
                with redirect_stderr(StringIO()), self.assertRaises(SystemExit) as invalid:
                    main(command[:index] + command[index + 2:])
                self.assertEqual(invalid.exception.code, 2)
                payload = path.read_bytes()
                path.write_bytes(payload + b"\n")
                self.refuse(command)
                path.write_bytes(payload)

    def test_refuses_unsafe_or_malformed_inputs_without_echoing_paths_or_contents(self):
        self.before.write_bytes(self.blackout_report(False))
        original = self.blackout_report(True)
        self.after.write_bytes(original)
        command = self.command()
        alias = self.after.with_suffix(".alias")
        alias.hardlink_to(self.after)
        self.refuse(command)
        alias.unlink()
        if sys.platform == "linux":
            alias.symlink_to(self.after)
            self.refuse([str(alias) if arg == str(self.after) else arg for arg in command])
        self.after.unlink()
        self.refuse(command)
        for payload in (b'{"private-content":1,"private-content":2}', original + b" " * (1 << 20)):
            self.after.write_bytes(payload)
            self.refuse(self.command())


if __name__ == "__main__":
    unittest.main()
