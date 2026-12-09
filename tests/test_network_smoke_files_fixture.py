# SPDX-License-Identifier: GPL-3.0-or-later

from contextlib import nullcontext
from importlib import util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import chameleon


SOURCE = Path(__file__).resolve().parents[1] / "fixtures" / "network_smoke_files.py"
DIRECTORY = "/tmp/chameleon-network-12345678"
FILE = f"{DIRECTORY}/activity.txt"


class NetworkFilesFixtureTests(unittest.TestCase):
    def setUp(self):
        spec = util.spec_from_file_location("network_smoke_files", SOURCE)
        self.fixture = util.module_from_spec(spec)
        self.probes = Mock(return_value=1)
        with patch.object(chameleon, "network_smoke_protocol", SimpleNamespace(main=self.probes), create=True):
            spec.loader.exec_module(self.fixture)
        self.effects = Mock()
        self.effects.attach_mock(self.probes, "probes")
        self.effects.open.return_value = 17
        self.effects.write.side_effect = (7, 19)
        self.fixture.os = SimpleNamespace(
            O_WRONLY=1, O_CREAT=2, O_EXCL=4, O_NOFOLLOW=8,
            open=self.effects.open, write=self.effects.write, close=self.effects.close, unlink=self.effects.unlink,
        )
        self.fixture.TemporaryDirectory = Mock(return_value=nullcontext(DIRECTORY))

    def test_short_write_completes_before_unlink_and_the_original_probes(self):
        self.assertEqual(self.fixture.main([]), 1)
        self.fixture.TemporaryDirectory.assert_called_once_with(prefix="chameleon-network-", dir="/tmp")
        content = b"chameleon network fixture\n"
        self.assertEqual(self.effects.mock_calls, [
            call.open(FILE, 15, 0o600), call.write(17, content), call.write(17, content[7:]),
            call.close(17), call.unlink(FILE), call.probes([]),
        ])

    def test_failed_write_does_not_launch_probes_or_claim_explicit_unlink(self):
        self.effects.write.side_effect = OSError("scripted write failure")
        with self.assertRaisesRegex(OSError, "write failure"):
            self.fixture.main([])
        self.effects.close.assert_called_once_with(17)
        self.effects.unlink.assert_not_called()
        self.probes.assert_not_called()

    def test_invalid_arguments_use_original_receipt_path_without_file_activity(self):
        self.probes.return_value = 2
        self.assertEqual(self.fixture.main(["unexpected"]), 2)
        self.fixture.TemporaryDirectory.assert_not_called()
        self.assertEqual(self.effects.mock_calls, [call.probes(["unexpected"])])
