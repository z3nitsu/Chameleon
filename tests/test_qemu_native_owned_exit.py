# SPDX-License-Identifier: GPL-3.0-or-later
"""Observe the actual Linux exit status of a disposable owned child."""

import os
import subprocess
import sys
from time import monotonic
import unittest

from chameleon.controller import Budget, RecoveryRequired
from chameleon.qemu_batch_journal import BatchGeneration, BatchMember, BatchOwner
from chameleon.qemu_native_launcher import NativeQemuExit, _OwnedNativeQemuChild, _wait_owned_clean_exit


@unittest.skipUnless(
    sys.platform == "linux" and hasattr(os, "pidfd_open") and hasattr(os, "P_PIDFD"),
    "Requires native Linux pidfds and waitid",
)
class NativeOwnedExitTests(unittest.TestCase):
    def test_only_a_zero_kernel_exit_is_accepted_before_reaping(self):
        run = "2" * 32
        owner = BatchOwner(
            run, "c734159f-8fc3-483a-91df-ee487cb21eec",
            BatchMember("local-test", "child", "9571feb3-b676-482d-bd47-90c1861ccbac"), "3" * 32,
        )
        for code in (0, 3):
            with self.subTest(exit_status=code), subprocess.Popen(
                [sys.executable, "-I", "-B", "-c", "import sys; sys.stdin.buffer.read(1); sys.exit(int(sys.argv[1]))", str(code)],
                stdin=subprocess.PIPE,
            ) as child:
                pidfd = os.pidfd_open(child.pid, 0)
                try:
                    proof = NativeQemuExit(owner, BatchGeneration(child.pid, 1, "4" * 64))
                    handle = _OwnedNativeQemuChild(proof, child, pidfd)
                    child.stdin.close()
                    budget = Budget(run, monotonic() + 5)
                    if code == 0:
                        _wait_owned_clean_exit(handle, budget)
                        self.assertEqual(child.returncode, 0)
                    else:
                        with self.assertRaisesRegex(RecoveryRequired, "status zero"):
                            _wait_owned_clean_exit(handle, budget)
                        self.assertEqual(child.wait(timeout=5), code)
                finally:
                    os.close(pidfd)
