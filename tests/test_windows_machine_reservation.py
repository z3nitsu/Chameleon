# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise Windows machine ownership across independent Linux controllers."""

from hashlib import sha256
import os
import select
import signal
import subprocess
import sys
from time import monotonic
import unittest

from chameleon.controller import Budget
import test_windows_restored_files as restored


_HOLDER = """
from pathlib import Path
import select
import socket
import sys
from time import monotonic

from chameleon.controller import Budget
from chameleon.windows_restored_files import claim_restored_files

state, deployment, pin, snapshot, registry, firmware = sys.argv[1:]
monitor, monitor_peer = socket.socketpair()
tpm, tpm_peer = socket.socketpair()
with open(firmware, "rb") as code, claim_restored_files(
    state, Path(deployment), pin, snapshot, registry=Path(registry),
    code_fd=code.fileno(), monitor_fd=monitor.fileno(), tpm_fd=tpm.fileno(),
    budget=Budget("restore-test", monotonic() + 30),
) as claimed:
    claimed.recheck()
    print("ready", flush=True)
    select.select([sys.stdin], [], [], 30)
"""


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsMachineReservationTests(unittest.TestCase):
    def test_copied_plan_and_separate_restore_blocked_until_explicit_retirement_after_crash(self):
        fixture = restored.WindowsRestoredFileTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        other = fixture.restore("another")
        plan = restored.write(fixture.root / "another.json", fixture.plan.read_bytes())
        active = fixture.registry / restored.VM_UUID / "active.json"
        marker = other / restored.MARKER
        command = [sys.executable, "-B", "-c", _HOLDER, other, plan, fixture.pin,
                   fixture.snapshot, fixture.registry, fixture.root / "uefi-code"]

        def inventory():
            return {p: (p.stat().st_ino, p.stat().st_ctime_ns, p.read_bytes())
                    for p in (*fixture.state.iterdir(), marker, active)}

        def next_run():
            return Budget("next-restore", monotonic() + 30)

        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, close_fds=True) as owner:
            try:
                self.assertTrue(select.select([owner.stdout], [], [], 10)[0], "Controller did not claim in time")
                self.assertEqual(owner.stdout.readline(), b"ready\n")
                before = inventory()
                original = marker.read_bytes()
                pin = sha256(original).hexdigest()
                args = ["retire-claimed-restore", *fixture.verify_args(other)[1:],
                        "--registry", fixture.registry, "--claim-sha256"]
                confirm = "--confirm-processes-retired"
                fixture.reject_unclaimed(budget=next_run())
                restored.invoke(*args, pin, confirm, expected=1)
                self.assertEqual(inventory(), before)
            finally:
                owner.kill()
                owner.wait(timeout=5)
            self.assertEqual(owner.returncode, -signal.SIGKILL)

        fixture.reject_unclaimed(budget=next_run())
        restored.invoke(*args, pin, expected=2)
        restored.invoke(*args, "0" * 64, confirm, expected=1)
        self.assertEqual(inventory(), before)
        restored.invoke(*args, pin, confirm)
        self.assertFalse(active.exists())
        retired = active.with_name(f"retired-{sha256(b'restore-test').hexdigest()}.json")
        self.assertEqual(retired.read_bytes(), before[active][2])
        self.assertEqual(marker.read_bytes(), original)
        with fixture.claim(budget=next_run()) as fresh:
            fresh.recheck()
