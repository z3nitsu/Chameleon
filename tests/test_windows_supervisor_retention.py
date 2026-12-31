# SPDX-License-Identifier: GPL-3.0-or-later
"""Real journals and pipes with an inert controller and scripted Linux role samples."""

from contextlib import nullcontext
from hashlib import sha256
import json
import os
import sys
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon.config import ConfigurationError
from chameleon.controller import Budget, RecoveryRequired
from chameleon.windows_inspection_journal import InspectionJournal
from chameleon.windows_supervisor_arguments import SupervisorCommands
from chameleon.windows_supervisor_evidence import supervise_linux_inspection
from chameleon.windows_supervisor_pipe import _Pipes
import test_windows_supervision as peer


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class SupervisedRetentionTests(unittest.TestCase):
    def setUp(self):
        self.case = case = peer.SupervisorFailureTests()
        self.addCleanup(case.doCleanups)
        case.setUp()
        self.observations = case.root / "samples"
        self.observations.mkdir(mode=0o700)
        self.roles = Mock()
        self.image = self.enterContext(patch("chameleon.windows_supervision._recheck_qemu_executable"))
        self.sockets = self.enterContext(patch("chameleon.windows_supervision.preflight_sockets", return_value=(1,)))
        self.roles.observe.side_effect = lambda stage, *_: {"stage": stage, "fixture": "x" * 5000}
        self.enterContext(patch("chameleon.windows_supervisor_evidence.open_supervisor_roles",
                                return_value=nullcontext(self.roles)))
        self.load = self.enterContext(patch.object(SupervisorCommands, "load", return_value={}))
        self.args = dict(
            requests=case.requests, replies=case.replies, enrollment=case.enrollment, journal=case.journal,
            controller_journal=case.root / "controller", state=str(case.root / "state"), registry=case.root / "registry",
            observation_journal=self.observations, observe_site=case.observe, budget=Budget("check", monotonic() + 8),
            policy=Mock(), provider_pins=Mock(), deployment=case.root / "deployment", deployment_sha256="d" * 64,
        )
        os.write(case.send, case.request() + b"\n")

    def no_reply(self):
        with self.assertRaises(BlockingIOError):
            os.read(self.case.read, 4096)

    def test_refusal_and_retirement_each_retain_a_separate_digest_before_the_reply(self):
        self.case.observe.side_effect = [(False, "1" * 64), (True, "2" * 64)]
        os.write(self.case.send, self.case.request("retired", nonce="b" * 32) + b"\n")
        sent, recorded = supervise_linux_inspection(**self.args)
        self.assertEqual(self.image.call_count, 2)
        self.assertEqual(self.roles.controller.image.recheck.call_count, 2)
        self.load.assert_called_once_with("d" * 64, peer.VM_UUID, "c" * 64)
        self.assertEqual(list(sent), ["preflight", "retired"])
        replies = os.read(self.case.read, 4096).splitlines()
        for stage, approved, site, reply in zip(sent, (False, True), ("1", "2"), replies, strict=True):
            raw = (self.observations / (stage + ".json")).read_bytes()
            decision = (self.case.journal / (stage + ".json")).read_bytes()
            self.assertEqual(sha256(raw).hexdigest(), recorded[stage])
            self.assertEqual(json.loads(raw)["site_sha256"], site * 64)
            self.assertEqual(json.loads(raw)["sample"]["stage"], stage)
            self.assertEqual(json.loads(decision)["observation_sha256"], recorded[stage])
            self.assertEqual(json.loads(reply)["evidence_sha256"], sha256(decision).hexdigest())
            self.assertIs(json.loads(reply)["approved"], approved)
            self.assertEqual(sha256(reply).hexdigest(), sent[stage])

    def test_controller_exec_after_decision_sync_withholds_reply(self):
        self.image.side_effect = PermissionError()
        with self.assertRaises(RecoveryRequired):
            supervise_linux_inspection(**self.args)
        self.assertTrue((self.case.journal / "preflight.json").is_file())
        self.assertIs(self.image.call_args.args[1], self.roles.controller.image.facts)
        self.no_reply()

    def test_preflight_socket_change_after_sync_prevents_the_first_reply(self):
        self.sockets.side_effect = [(1,), (2,)]
        with self.assertRaises(RecoveryRequired):
            supervise_linux_inspection(**self.args)
        self.assertEqual(self.sockets.call_count, 2)
        self.assertTrue((self.case.journal / "preflight.json").is_file())
        self.no_reply()

    def test_missing_prior_decision_allows_cleanup_but_blocks_confirmation(self):
        original = _Pipes.send

        def send(channel, reply, budget):
            original(channel, reply, budget)
            (self.case.journal / "preflight.json").rename(self.case.root / "moved")
            os.write(self.case.send, self.case.request("retired", nonce="b" * 32) + b"\n")

        with patch.object(_Pipes, "send", send), self.assertRaises(RecoveryRequired):
            supervise_linux_inspection(**self.args)
        self.assertEqual([c.args[0] for c in self.case.observe.call_args_list], ["preflight", "retired"])
        self.assertFalse((self.case.journal / "retired.json").exists())
        self.assertEqual(len(os.read(self.case.read, 4096).splitlines()), 1)

    def test_replacement_after_decision_sync_withholds_reply(self):
        original = InspectionJournal.publish

        def replace_sample(log, name, receipt, budget):
            original(log, name, receipt, budget)
            if log.path == self.case.journal:
                target = self.observations / name
                replacement = self.case.root / "replacement"
                replacement.write_bytes(target.read_bytes())
                replacement.chmod(0o600)
                replacement.replace(target)

        with patch.object(InspectionJournal, "publish", replace_sample), self.assertRaises(RecoveryRequired):
            supervise_linux_inspection(**self.args)
        self.assertTrue((self.case.journal / "preflight.json").is_file())
        self.no_reply()

    def test_missing_site_evidence_or_oversized_sample_cannot_be_published(self):
        for site, sample in (((True, ""), {}), ((1, "f" * 64), {}), ((True, "a" * 64), {"raw": "x" * 65536})):
            self.case.observe.reset_mock()
            self.case.observe.return_value = site
            self.roles.observe.side_effect = None
            self.roles.observe.return_value = sample
            with self.subTest(site=site), self.assertRaises(RecoveryRequired):
                supervise_linux_inspection(**self.args)
            self.no_reply()
            self.case.observe.assert_called_once()
            self.assertEqual(list(self.case.journal.iterdir()), [])
            self.assertEqual(list(self.observations.iterdir()), [])
            os.write(self.case.send, self.case.request() + b"\n")

    def test_observation_directory_must_be_separate_from_both_existing_journals(self):
        for field in ("journal", "controller_journal"):
            for path in (self.args[field], self.args[field] / "nested", self.case.root):
                with self.subTest(path=path), self.assertRaises(ConfigurationError):
                    supervise_linux_inspection(**(self.args | {"observation_journal": path}))
        self.case.observe.assert_not_called()
        self.no_reply()
