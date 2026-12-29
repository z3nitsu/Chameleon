# SPDX-License-Identifier: GPL-3.0-or-later
"""A controller crash must leave a paused restore consumed and its machine reserved."""

import ctypes
from hashlib import sha256
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from time import monotonic, sleep
import traceback
import unittest

import test_windows_paused_inspection as paused


def _controller(case):
    signal.alarm(12)
    check = case.host.verify_live

    def crash_after_inventory(plan, qemu_pid, tpm_pid, budget):
        case.assertIs(check(plan, qemu_pid, tpm_pid, budget), True)
        if case.host.checks[-1] == "after":
            for role, pid in (("qemu", qemu_pid), ("swtpm", tpm_pid)):
                intent = json.loads((case.journal / f"{role}.json").read_bytes())
                case.assertEqual((intent["role"], intent["pid"]), (role, pid))
            os.kill(os.getpid(), signal.SIGKILL)
        return True

    case.host.verify_live = crash_after_inventory
    case.inspect()
    case.fail("Inspection returned without the second live check")


def _wait_for_family():
    # This dedicated subreaper owns only the controller and its two scripted peers.
    # Their independent alarms also bound cleanup if a socket remains open.
    deadline = monotonic() + 26
    exits = {}
    while monotonic() < deadline:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return exits
        if pid:
            exits[pid] = os.waitstatus_to_exitcode(status)
        else:
            sleep(0.01)
    raise AssertionError("Controller or scripted peer failed to exit before the cleanup deadline")


def _run_isolated():
    prctl = ctypes.CDLL(None, use_errno=True).prctl
    prctl.argtypes = (ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong)
    if prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        raise OSError(ctypes.get_errno(), "Could not adopt scripted peers")
    case = paused.WindowsPausedInspectionTests()
    try:
        case.prepare()
        controller = os.fork()
        if controller == 0:
            try:
                _controller(case)
            except BaseException:
                traceback.print_exc()
            finally:
                os._exit(1)

        exits = _wait_for_family()
        case.assertEqual(exits.pop(controller), -signal.SIGKILL)
        case.assertEqual(case.host.commands(), [
            "qmp_capabilities", "query-status", *paused.inventory(), "query-status", "query-status",
        ])
        case.assertEqual({p.name for p in case.journal.iterdir()}, {"claim.json", "qemu.json", "swtpm.json"})
        f = case.fixture
        marker = f.state / paused.restored.MARKER
        record = marker.read_bytes()
        pin = sha256(record).hexdigest()
        case.assertEqual(case.active.read_bytes(), record)
        case.assertEqual(json.loads((case.journal / "claim.json").read_bytes())["claim_sha256"], pin)
        # The QMP script exits 25 only on EOF without quit. Its TPM peer exits 0 on EOF.
        for role, expected in (("qemu", 25), ("swtpm", 0)):
            intent = json.loads((case.journal / f"{role}.json").read_bytes())
            case.assertEqual(intent["claim_sha256"], pin)
            case.assertEqual(exits.pop(intent["pid"]), expected)
        case.assertEqual(exits, {})
        f.state = f.restore("second-copy")
        f.reject_unclaimed()
        case.assertEqual(case.active.read_bytes(), record)
        case.assertEqual(marker.read_bytes(), record)
    finally:
        case.doCleanups()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsPausedCrashTests(unittest.TestCase):
    def test_controller_death_after_second_live_check_leaves_no_result_and_blocks_reuse(self):
        tests = str(Path(__file__).resolve().parent)
        paths = os.pathsep.join(filter(None, (tests, os.environ.get("PYTHONPATH"))))
        result = subprocess.run(
            [sys.executable, "-B", "-c", "import test_windows_paused_crash as crash; crash._run_isolated()"],
            env={**os.environ, "PYTHONPATH": paths}, stdin=subprocess.DEVNULL, capture_output=True, timeout=45,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
