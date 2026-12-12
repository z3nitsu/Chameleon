# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the idle guest's channel receipt with scripted command output."""

from base64 import b64decode
from contextlib import nullcontext
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import pack
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from chameleon.evidence_manifest import canonical_json
from chameleon.link_firewall import render_link_firewall
from chameleon.config import ConfigurationError
from chameleon.paired_lab_config import parse_paired_link_enrollment
from chameleon.paired_link_qualification_console import (
    MAX_PAIRED_LINK_RECORD_BYTES, verify_paired_link_qualification_console,
)
from test_paired_link_observation_console import observation_receipt
from test_paired_link_qualification_console import TOPOLOGY
from tools import qualify_paired_link_guest as guest


class GuestLinkChannelsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        work = self.root / "work"
        for attr, path in (
            ("_WORK_DIR", work), ("_RECIPE_PATH", work / "recipe.json"),
            ("_ENROLLMENT_PATH", work / "enrollment.json"), ("_FIREWALL_PATH", work / "firewall.json"),
        ):
            self.enterContext(patch.object(guest, attr, path))
        if sys.platform != "linux":
            self.enterContext(patch.object(guest, "_write_new", lambda path, raw: path.write_bytes(raw)))
        self.record = observation_receipt()
        self.listing = b64decode(self.record["ruleset_base64"], validate=True)
        self.check = self.record["link_check"]
        self.enrolled = parse_paired_link_enrollment(self.record["enrollment"])
        self.load = self.enterContext(patch.object(guest, "load_paired_link", return_value=self.enrolled))
        self.run = self.enterContext(patch.object(guest, "_run", side_effect=self.command))
        self.enterContext(patch.object(guest, "monotonic_ns", side_effect=lambda: 230 if self.checked else 190))
        self.checked = False

    def command(self, argv, *, deadline, **kwargs):
        if argv[0] == guest._NFT:
            if "list" in argv:
                self.assertEqual(argv, (guest._NFT, "--json", "--handle", "list", "ruleset"))
                self.assertEqual(kwargs, {"limit": 48 * 1024})
                self.assertTrue(self.checked)
                return self.listing
            return b""
        if "prepare-link" in argv:
            return canonical_json(self.record["enrollment"])
        if "render-link" in argv:
            if argv[-1] == "image-policy":
                return canonical_json(asdict(TOPOLOGY.link))
            return render_link_firewall(TOPOLOGY.link)
        self.assertEqual(argv, (
            *guest._CLI, "check-link", "--enrollment", str(guest._ENROLLMENT_PATH),
            "--operator-authorized", "--include-observation",
        ))
        self.assertEqual(kwargs, {"limit": guest.MAX_CONFIG_BYTES, "seconds": guest._CHECK_SECONDS})
        self.checked = True
        return canonical_json(self.check)

    def boot(self, *, setup_error=None, drain_error=None):
        console = BytesIO()
        pin = SimpleNamespace(identity=TOPOLOGY.namespace, recheck=Mock())
        stream = SimpleNamespace(buffer=console, fileno=lambda: 1)
        observed = []

        def drain(fd):
            self.assertEqual(fd, 1)
            observed.append(console.getvalue())
            if drain_error:
                raise drain_error

        with (
            patch.object(guest, "sys", SimpleNamespace(platform="linux", stdout=stream)),
            patch.object(guest.os, "getpid", return_value=1),
            patch.object(guest, "_guest_kernel", return_value=self.record["kernel_release"]),
            patch.object(guest, "configure_output_console", side_effect=setup_error) as configure,
            patch.object(guest, "drain_output_console", side_effect=drain),
            patch.object(guest, "pin_network_namespace", return_value=nullcontext(pin)),
            patch.object(guest, "require_loopback_only"), patch.object(guest, "_configure_link"),
            patch.object(guest, "_park", side_effect=SystemExit) as park,
            patch.object(guest, "_poweroff", side_effect=SystemExit) as poweroff,
            self.assertRaises(SystemExit),
        ):
            guest.main()
        configure.assert_called_once_with(1)
        if setup_error or drain_error:
            poweroff.assert_not_called()
            park.assert_called_once_with()
        else:
            poweroff.assert_called_once_with()
            park.assert_not_called()
            self.assertEqual(observed, [console.getvalue()])
        return console.getvalue()

    def test_complete_success_is_a_bounded_verifiable_version_three_record(self):
        raw = self.boot()
        self.assertTrue(self.checked)
        self.assertEqual(raw, b"CHAMELEON_PAIRED_LINK_QUALIFICATION_V3 " + canonical_json(self.record) + b"\n")
        self.assertLessEqual(len(raw), MAX_PAIRED_LINK_RECORD_BYTES)
        console = self.root / "console.raw"
        console.write_bytes(raw)
        result = verify_paired_link_qualification_console(console, sha256=sha256(raw).hexdigest())
        self.assertEqual(result["link_check"], self.check)
        self.assertEqual(result["record"], {"offset": 0, "length": len(raw)})

    def test_refuses_unverified_terminal_before_inspection(self):
        raw = self.boot(setup_error=guest.QualificationUartError("wrong terminal"))
        self.assertEqual(raw, b"")
        self.run.assert_not_called()

    def test_unconfirmed_console_drain_invalidates_the_record_and_prevents_shutdown(self):
        raw = self.boot(drain_error=guest.QualificationUartError("drain failed"))
        self.assertTrue(raw.endswith(guest._PREFIX + b"FAIL CONSOLE_DRAIN\n"))
        path = self.root / "failed.raw"
        path.write_bytes(raw)
        with self.assertRaises(ConfigurationError):
            verify_paired_link_qualification_console(path, sha256=sha256(raw).hexdigest())

    def test_refuses_a_different_listing_before_reporting_success(self):
        self.listing += b" "
        self.assertEqual(self.boot(), guest._PREFIX + b"FAIL CHECK_LINK\n")

    def test_mismatched_reading_emits_only_a_failed_check(self):
        self.check["link_observation"]["tap_channels"]["after"]["simulator"]["combined_count"] = 1
        self.assertEqual(self.boot(), b"CHAMELEON_PAIRED_LINK_QUALIFICATION_V3 FAIL CHECK_LINK\n")

    def test_refuses_other_namespace_before_rendering(self):
        self.record["enrollment"]["topology"]["namespace"]["inode"] += 1
        self.load.return_value = parse_paired_link_enrollment(self.record["enrollment"])
        self.assertEqual(self.boot(), b"CHAMELEON_PAIRED_LINK_QUALIFICATION_V3 FAIL PREPARE_RENDER\n")
        self.assertEqual(self.run.call_count, 1)

    def test_refuses_missing_extra_stale_or_misattributed_readings(self):
        prepared = guest._stage_inputs(30.0, TOPOLOGY.namespace)
        original = self.check
        for case in ("missing", "extra", "policy", "prior", "future", "ifindex", "reply", "missing-role"):
            self.checked = False
            self.check = deepcopy(original)
            samples = self.check["link_observation"]["tap_channels"]
            if case == "missing":
                del self.check["link_observation"]["tap_channels"]
            elif case == "extra":
                self.check["extra"] = True
            elif case == "policy":
                self.check["link_policy_sha256"] = "f" * 64
            elif case == "prior":
                samples["before"]["analysis"]["observed_at_ns"] = 189
            elif case == "future":
                samples["after_ns"] = 231
            elif case == "ifindex":
                samples["before"]["analysis"]["ifindex"] = TOPOLOGY.simulator_ifindex
            elif case == "reply":
                samples["after"]["simulator"]["reply_hex"] = pack("<I12xI12xI", 0x3C, 1, 1).hex()
            else:
                del samples["after"]["simulator"]
            with self.subTest(case=case), self.assertRaises(ConfigurationError):
                guest._inspect_link(prepared, 30.0, self.record["kernel_release"])

    def test_rejects_a_byte_identical_enrollment_replacement_after_check(self):
        prepared = guest._stage_inputs(30.0, TOPOLOGY.namespace)

        def replace_after_read(*args, **kwargs):
            raw = self.command(*args, **kwargs)
            if self.checked:
                path = guest._ENROLLMENT_PATH
                prior = path.rename(path.with_suffix(".old"))
                path.write_bytes(prior.read_bytes())
            return raw

        self.run.side_effect = replace_after_read
        with self.assertRaisesRegex(guest.QualificationError, "enrollment changed"):
            guest._inspect_link(prepared, 30.0, self.record["kernel_release"])

    def test_checks_original_tap_identities_and_sysfs_view_before_firewall(self):
        prepared = guest._stage_inputs(30.0, TOPOLOGY.namespace)
        self.run.reset_mock()
        topology, view = self.enrolled
        for changed in ((replace(topology, analysis_ifindex=77), view), (topology, replace(view, mount_id=50))):
            self.load.return_value = changed
            with self.subTest(enrollment=changed), self.assertRaisesRegex(guest.QualificationError, "enrollment changed"):
                guest._inspect_link(prepared, 30.0, self.record["kernel_release"])
            self.run.assert_not_called()
