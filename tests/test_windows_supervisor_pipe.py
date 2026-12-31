# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the independent inspection protocol over real pipes without launching providers."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
import json
import os
import select
import sys
from time import monotonic
import unittest

from chameleon.controller import Budget, ContainmentRejected
from chameleon.evidence_manifest import canonical_json
from chameleon.windows_supervisor_pipe import SupervisorChecks
from test_windows_exec_guard import plan_for


def decision(request, **changes):
    return canonical_json({
        "schema_version": 1, "kind": "windows-supervisor-decision",
        "request_sha256": sha256(request).hexdigest(), "approved": True, "evidence_sha256": "a" * 64,
        **changes,
    }) + b"\n"


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Unprivileged Linux anonymous pipes")
class SupervisorPipeTests(unittest.TestCase):
    def setUp(self):
        self.plan = replace(plan_for(range(30, 39)), inspection_policy_sha256="b" * 64)
        self.reader, self.requests = self.pipe()
        self.replies, self.writer = self.pipe()
        self.checks = SupervisorChecks(requests=self.requests, replies=self.replies)
        self.worker = self.enterContext(ThreadPoolExecutor(max_workers=1))
        self.budget = Budget(self.plan.run_id, monotonic() + 5)
        self.pids = (os.getpid() + 1, os.getpid() + 2)
        self.nonces = set()

    def pipe(self):
        ends = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        for fd in ends:
            self.addCleanup(os.close, fd)
        return ends

    def receive(self, stage):
        self.assertTrue(select.select([self.reader], [], [], 3)[0])
        frame = os.read(self.reader, 2049)
        self.assertLessEqual(len(frame), 2048)
        nonce = json.loads(frame)["nonce"]
        self.assertRegex(nonce, r"^[0-9a-f]{32}\Z")
        self.assertNotIn(nonce, self.nonces)
        self.nonces.add(nonce)
        qemu, tpm = self.pids if stage in ("before", "after") else (None, None)
        expected = canonical_json({
            "schema_version": 1, "kind": "windows-supervisor-request", "nonce": nonce, "stage": stage,
            "claim_record_sha256": self.plan.claim_record_sha256, "claim_sha256": self.plan.claim_sha256,
            "inspection_policy_sha256": self.plan.inspection_policy_sha256, "run_id": self.plan.run_id,
            "controller_pid": os.getpid(), "qemu_pid": qemu, "swtpm_pid": tpm,
        })
        self.assertEqual(frame, expected + b"\n")
        return expected

    def exchange(self, stage, callback, *, prefix=b"", **changes):
        def respond():
            reply = decision(self.receive(stage), **changes)
            data = prefix + reply
            self.assertEqual(os.write(self.writer, data), len(data))
            return sha256(reply[:-1]).hexdigest()

        future = self.worker.submit(respond)
        try:
            result = callback(self.plan, self.budget)
        finally:
            digest = future.result(timeout=4)
        self.assertIs(result, changes.get("approved", True))
        if result:
            self.assertEqual(self.checks.decisions[stage], digest)

    def live(self, plan, budget):
        return self.checks.verify_live(plan, *self.pids, budget)

    def test_four_bound_decisions_and_no_reuse(self):
        self.exchange("preflight", self.checks.preflight)
        self.exchange("before", self.live)
        self.exchange("after", self.live)
        self.exchange("retired", self.checks.verify_retired)
        self.assertEqual(set(self.checks.decisions), {"preflight", "before", "after", "retired"})
        with self.assertRaises(ContainmentRejected):
            self.checks.verify_retired(self.plan, self.budget)
        for fd in (self.requests, self.replies):
            self.assertFalse(os.get_blocking(fd))
            self.assertFalse(os.get_inheritable(fd))

    def test_refusal_still_allows_retirement(self):
        self.exchange("preflight", self.checks.preflight, approved=False)
        with self.assertRaises(ContainmentRejected):
            self.live(self.plan, self.budget)
        self.exchange("retired", self.checks.verify_retired)

    def test_timeout_then_coalesced_late_and_retirement_decisions(self):
        with self.assertRaises(TimeoutError):
            self.checks.preflight(self.plan, Budget(self.plan.run_id, monotonic() + 0.15))
        late = decision(self.receive("preflight"))
        self.exchange("retired", self.checks.verify_retired, prefix=late)

    def test_wrong_request_digest_cannot_authorize(self):
        with self.assertRaises(ContainmentRejected):
            self.exchange("preflight", self.checks.preflight, request_sha256="0" * 64)

    def test_integer_approval_cannot_authorize(self):
        with self.assertRaises(ContainmentRejected):
            self.exchange("preflight", self.checks.preflight, approved=1)

    def test_oversize_response_without_delimiter_cannot_authorize(self):
        self.assertEqual(os.write(self.writer, b"x" * 2048), 2048)
        with self.assertRaises(ContainmentRejected):
            self.checks.preflight(self.plan, self.budget)
        self.assertFalse(self.checks.decisions)

    def test_pipe_closure_prevents_admission(self):
        reader, requests = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        self.addCleanup(os.close, requests)
        checks = SupervisorChecks(requests=requests, replies=self.replies)
        os.close(reader)
        with self.assertRaises(ContainmentRejected):
            checks.preflight(self.plan, self.budget)

    def test_full_request_pipe_respects_the_deadline(self):
        with self.assertRaises(BlockingIOError):
            while True:
                os.write(self.requests, b"x" * 4096)
        with self.assertRaises(TimeoutError):
            self.checks.preflight(self.plan, Budget(self.plan.run_id, monotonic() + 0.1))
        self.assertFalse(self.checks.decisions)

    def test_changed_claim_rejected_before_send(self):
        self.exchange("preflight", self.checks.preflight)
        with self.assertRaises(ContainmentRejected):
            self.live(replace(self.plan, claim_record_sha256="d" * 64), self.budget)
        with self.assertRaises(BlockingIOError):
            os.read(self.reader, 1)

    def test_swapped_children_rejected_before_second_live_request(self):
        self.exchange("preflight", self.checks.preflight)
        self.exchange("before", self.live)
        with self.assertRaises(ContainmentRejected):
            self.checks.verify_live(self.plan, *reversed(self.pids), self.budget)
        with self.assertRaises(BlockingIOError):
            os.read(self.reader, 1)

    def test_requires_distinct_nonblocking_private_pipe_directions(self):
        for outgoing, incoming in ((self.reader, self.replies), (self.requests, self.writer),
                                   (self.requests, self.reader)):
            with self.subTest(outgoing=outgoing, incoming=incoming), self.assertRaises(ContainmentRejected):
                SupervisorChecks(requests=outgoing, replies=incoming)
        os.set_blocking(self.requests, True)
        with self.assertRaises(ContainmentRejected):
            SupervisorChecks(requests=self.requests, replies=self.replies)
        os.set_blocking(self.requests, False)
        os.set_inheritable(self.replies, True)
        with self.assertRaises(ContainmentRejected):
            SupervisorChecks(requests=self.requests, replies=self.replies)

    def test_descriptor_replacement_rejected_before_send(self):
        _, other = self.pipe()
        os.dup2(other, self.requests, inheritable=False)
        with self.assertRaises(ContainmentRejected):
            self.checks.preflight(self.plan, self.budget)
