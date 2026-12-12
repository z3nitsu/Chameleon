# SPDX-License-Identifier: GPL-3.0-or-later
"""Qualification guests must report an unavailable serial boundary explicitly."""

import os
import sys
import unittest
from unittest.mock import patch

from chameleon.qualification_uart import QualificationUartError, configure_output_console, drain_output_console


class QualificationUartTests(unittest.TestCase):
    def test_invalid_descriptors_and_unavailable_terminal_support_fail_closed(self):
        with patch.object(sys, "platform", "linux"):
            for operation in (configure_output_console, drain_output_console):
                for fd in (None, False, True, -1, 2**31):
                    with self.subTest(operation=operation, fd=fd), self.assertRaises(QualificationUartError):
                        operation(fd)
                with patch.dict(sys.modules, {"termios": None}), self.assertRaises(QualificationUartError):
                    operation(1)

    @unittest.skipUnless(sys.platform == "linux", "Linux ttyS0 configuration")
    def test_unavailable_descriptor_and_nonterminal_drain_have_controlled_errors(self):
        with patch.object(os, "fstat", side_effect=OSError("unavailable")), self.assertRaises(QualificationUartError):
            configure_output_console(1)
        with open(os.devnull, "wb") as sink:
            for operation in (configure_output_console, drain_output_console):
                with self.subTest(operation=operation), self.assertRaises(QualificationUartError):
                    operation(sink.fileno())

    @unittest.skipUnless(sys.platform == "linux", "Linux ttyS0 configuration")
    def test_rejects_unconfirmed_baud_rate_and_failed_terminal_operations(self):
        import termios

        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        with open(os.ttyname(slave), "wb") as output, patch.object(os, "major", return_value=4), patch.object(
            os, "minor", return_value=64,
        ):
            fd = output.fileno()
            attrs = termios.tcgetattr(fd)
            attrs[5] = termios.B9600
            with patch.object(termios, "tcgetattr", side_effect=[attrs.copy(), attrs]), self.assertRaisesRegex(
                QualificationUartError, "115200",
            ):
                configure_output_console(fd)
            for error in (termios.error, OSError):
                for operation, system_call in (
                    (configure_output_console, "tcsetattr"), (drain_output_console, "tcdrain"),
                ):
                    with (
                        self.subTest(error=error, call=system_call),
                        patch.object(termios, system_call, side_effect=error("unavailable")),
                        self.assertRaises(QualificationUartError),
                    ):
                        operation(fd)
