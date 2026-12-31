# SPDX-License-Identifier: GPL-3.0-or-later
"""Exchange synthetic supervision decisions with an inert controller and two Python children."""

from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
import select
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic
import unittest
from unittest.mock import Mock, patch

from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired
from chameleon.evidence_manifest import canonical_json
from chameleon.host_link_identity import read_host_boot_id
from chameleon.qemu_runtime import _start_ticks
from chameleon.qemu_stream_attachment import _read_generation_argv
from chameleon.windows_supervision import SupervisorEnrollment, supervise_inspection
from chameleon.windows_supervisor_arguments import SupervisorCommands
from chameleon.windows_supervisor_peers import check_pipe_peers
from test_windows_deployment import VM_UUID


def _write(path, record):
    raw = canonical_json(record)
    path.write_bytes(raw)
    path.chmod(0o600)
    return sha256(raw).hexdigest()


def _claims(root, run_id):
    for path in ("state", "controller", "registry", f"registry/{VM_UUID}"):
        (root / path).mkdir(mode=0o700)
    state = (root / "state").stat()
    pins = dict(run_id=run_id, vm_uuid=VM_UUID, deployment_sha256="d" * 64, snapshot_sha256="f" * 64)
    claim = _write(root / "registry" / VM_UUID / "active.json", {
        **pins, "kind": "windows-restore-claim", "schema_version": 1, "device": state.st_dev, "inode": state.st_ino,
    })
    record = _write(root / "controller" / "claim.json", {
        **pins, "kind": "windows-paused-claim", "schema_version": 4, "claim_sha256": claim,
        "provider_kind": "supervised", "qemu_version": [10, 2, 0], "provider_sha256": "c" * 64,
        "inspection_policy_sha256": "b" * 64,
    })
    return claim, record


def _child_arguments(role):
    return ["-I", "-S", "-c", "import os, select; os.write(1, b'R'); select.select([0], [], [], 15)", role]


def _intent(root, plan, role, pid, *, mismatch=False, different_args=False):
    ticks = _start_ticks(Path(f"/proc/{pid}/stat").read_bytes(), pid)
    arguments = b"".join(word.encode("ascii") + b"\0" for word in _child_arguments(role))
    if different_args:
        arguments += b"unexpected\0"
    _write(root / "controller" / f"{role}.json", {
        "schema_version": 1, "kind": "windows-guard-intent", "role": role, "run_id": plan.run_id,
        "claim_sha256": plan.claim_sha256, "boot_id": read_host_boot_id(), "pid": pid,
        "start_ticks": ticks + int(mismatch), "arguments_sha256": sha256(arguments).hexdigest(),
    })


def _controller():
    import fcntl
    from chameleon.windows_supervisor_pipe import SupervisorChecks
    from test_windows_exec_guard import plan_for

    requests, replies = map(int, sys.argv[1:3])
    for fd in (requests, replies):
        os.set_inheritable(fd, False)
    mode, root, claim, record = sys.argv[4], Path(sys.argv[5]), sys.argv[6], sys.argv[7]
    checks = SupervisorChecks(requests=requests, replies=replies)
    plan = replace(plan_for(range(30, 39)), inspection_policy_sha256="b" * 64,
                   claim_sha256=claim, claim_record_sha256=record)
    budget = Budget(plan.run_id, monotonic() + 10)
    with ExitStack() as locks:
        for path in (root / "controller", root / "registry" / VM_UUID):
            fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
            locks.callback(os.close, fd)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if checks.preflight(plan, budget):
            with ExitStack() as stack:
                pids = {}
                for role in ("swtpm", "qemu"):
                    leaked = (requests if role == "qemu" else replies,) if mode == "leak-" + role else ()
                    child = subprocess.Popen(
                        [sys.executable, *_child_arguments(role)],
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, pass_fds=leaked,
                    )
                    stack.callback(child.wait, timeout=10)
                    stack.callback(child.stdin.close)
                    # Do not sample the interpreter's transient import descriptors.
                    with child.stdout:
                        if not select.select([child.stdout], [], [], 4)[0] or child.stdout.read(1) != b"R":
                            raise RuntimeError("Provider did not report readiness")
                    pids[role] = child.pid
                    _intent(root, plan, role, child.pid, mismatch=mode == "wrong" and role == "qemu",
                            different_args=mode == "argv-" + role)
                    if mode == "partial":
                        break
                try:
                    if mode != "partial":
                        for _ in range(2):
                            if not checks.verify_live(plan, pids["qemu"], pids["swtpm"], budget):
                                raise RuntimeError("live observation refused")
                    if mode == "early":
                        checks.verify_retired(plan, budget)
                        sys.exit(24)
                except ContainmentRejected:
                    print(json.dumps(checks.decisions))
                    sys.exit(23)
        if mode == "retirement-alias":
            os.dup(requests)
        try:
            if not checks.verify_retired(plan, budget):
                raise RuntimeError("retirement refused")
        except ContainmentRejected:
            print(json.dumps(checks.decisions))
            sys.exit(23)
        print(json.dumps(checks.decisions))


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsSupervisionTests(unittest.TestCase):
    def exercise(self, admit, *, mode="normal"):
        root = Path(self.enterContext(TemporaryDirectory(prefix="private-supervision-"))).resolve()
        journal = root / "supervisor"
        journal.mkdir(mode=0o700)
        claim, record = _claims(root, "guard-test")
        with ExitStack() as inherited:
            requests, outgoing = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            self.addCleanup(os.close, requests)
            inherited.callback(os.close, outgoing)
            incoming, replies = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            response = self.enterContext(os.fdopen(replies, "wb", buffering=0))
            inherited.callback(os.close, incoming)
            controller = subprocess.Popen(
                [sys.executable, "-B", "-c", "import sys; sys.path.insert(0, sys.argv[3]); "
                 "from test_windows_supervision import _controller; _controller()", str(outgoing), str(incoming),
                 str(Path(__file__).resolve().parent), mode, str(root), claim, record],
                pass_fds=(outgoing, incoming),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            )
        self.addCleanup(controller.stdout.close)
        self.addCleanup(controller.wait, timeout=3)
        self.addCleanup(controller.kill)
        pid = controller.pid
        ticks = _start_ticks(Path(f"/proc/{pid}/stat").read_bytes(), pid)
        enrollment = SupervisorEnrollment("guard-test", claim, record, "b" * 64, pid, ticks, read_host_boot_id())
        observations = {}

        def observe(stage, qemu_pid, swtpm_pid, budget):
            budget.check()
            self.assertEqual(budget.run_id, enrollment.run_id)
            self.assertNotIn(stage, observations)
            children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
            if stage in ("before", "after"):
                self.assertEqual(children, [str(swtpm_pid), str(qemu_pid)])
            elif mode == "early" and stage == "retired":
                self.assertEqual(len(children), 2)
            else:
                self.assertEqual((qemu_pid, swtpm_pid, children), (None, None, []))
            digest = sha256(stage.encode("ascii")).hexdigest()
            starts = tuple(_start_ticks(Path(f"/proc/{p}/stat").read_bytes(), p) if p is not None else None
                           for p in (qemu_pid, swtpm_pid))
            observations[stage] = (qemu_pid, swtpm_pid, digest, starts)
            return admit or stage == "retired", digest

        arguments = dict(
            requests=requests, replies=replies, enrollment=enrollment, journal=journal,
            state=str(root / "state"), registry=root / "registry", controller_journal=root / "controller",
            observe=observe, budget=Budget(enrollment.run_id, monotonic() + 12),
        )
        if mode in ("storage-drift", "socket-drift"):
            arguments["commands"] = SupervisorCommands(root / "deployment", "d" * 64, Mock(), Mock())
        interrupted = mode in ("after-sync", "journal-change", "alias", "storage-drift", "socket-drift")
        if mode in ("early", "wrong", "retirement-alias") or mode.startswith(("argv-", "leak-")) or interrupted:
            def read_arguments(*args):
                raw = _read_generation_argv(*args)
                decision = journal / "after.json"
                if interrupted and decision.is_file():
                    if mode == "after-sync":
                        return raw + b"unexpected\0"
                    if mode == "alias":
                        self.addCleanup(os.close, os.dup(requests))
                        return raw
                    replacement = root / "replacement"
                    replacement.write_bytes(decision.read_bytes())
                    replacement.chmod(0o600)
                    replacement.replace(decision)
                return raw

            self.enterContext(patch("chameleon.windows_supervision._read_generation_argv", read_arguments))
            with self.assertRaises(RecoveryRequired) as caught:
                supervise_inspection(**arguments)
            expected = ["preflight"]
            if mode != "journal-change":
                self.assertIsInstance(caught.exception.__cause__, ContainmentRejected)
            retirement = mode in ("early", "retirement-alias")
            if retirement or interrupted:
                expected.extend(["before", "after"])
            extra = ["before"] if mode.startswith(("argv-", "leak-")) else ["retired"] if retirement else []
            self.assertEqual(list(observations), expected + extra)
            self.assertEqual({p.name for p in journal.iterdir()}, {f"{s}.json" for s in expected})
            # Close the response end so the controller unwinds both children.
            response.close()
            output, _ = controller.communicate(timeout=6)
            self.assertEqual(controller.returncode, 23)
            self.assertEqual(list(json.loads(output)), expected[:-1] if interrupted else expected)
            return
        decisions = supervise_inspection(**arguments)
        output, _ = controller.communicate(timeout=10)
        self.assertEqual(controller.returncode, 0)
        self.assertEqual(json.loads(output), decisions)
        live = ["before", "after"] if admit and mode != "partial" else []
        stages = ["preflight", *live, "retired"]
        if mode == "partial":
            self.assertEqual({p.name for p in (root / "controller").iterdir()}, {"claim.json", "swtpm.json"})
        self.assertEqual(list(observations), stages)
        self.assertEqual(set(decisions), set(stages))
        self.assertEqual({p.name for p in journal.iterdir()}, {f"{s}.json" for s in stages})
        previous = None
        for stage in stages:
            raw = (journal / f"{stage}.json").read_bytes()
            record = json.loads(raw)
            self.assertEqual(raw, canonical_json(record))
            request = record["request"]
            qemu, tpm, digest, starts = observations[stage]
            self.assertEqual((request["stage"], request["controller_pid"]), (stage, pid))
            self.assertEqual((request["qemu_pid"], request["swtpm_pid"]), (qemu, tpm))
            self.assertEqual(raw, canonical_json({
                "schema_version": 1, "kind": "windows-supervisor-evidence", "request": request,
                "approved": admit or stage == "retired", "previous_decision_sha256": previous,
                "observation_sha256": digest, "boot_id": enrollment.boot_id, "controller_start_ticks": ticks,
                "qemu_start_ticks": starts[0], "swtpm_start_ticks": starts[1],
            }))
            reply = canonical_json({
                "schema_version": 1, "kind": "windows-supervisor-decision", "approved": record["approved"],
                "request_sha256": sha256(canonical_json(request)).hexdigest(),
                "evidence_sha256": sha256(raw).hexdigest(),
            })
            previous = sha256(reply).hexdigest()
            self.assertEqual(decisions[stage], previous)

    def test_persists_both_live_observations_and_links_decisions(self):
        self.exercise(True)

    def test_refusal_skips_children_but_preserves_retirement(self):
        self.exercise(False)

    def test_observer_cannot_confirm_retirement_with_live_providers(self):
        self.exercise(True, mode="early")

    def test_partial_startup_retires_with_only_swtpm_intent(self):
        self.exercise(True, mode="partial")

    def test_wrong_guard_generation_blocks_the_first_live_observation(self):
        self.exercise(True, mode="wrong")

    def test_either_mismatched_argument_digest_prevents_the_first_live_approval(self):
        for role in ("qemu", "swtpm"):
            with self.subTest(role=role):
                self.exercise(True, mode="argv-" + role)

    def test_either_provider_holding_a_control_pipe_blocks_the_first_live_approval(self):
        for role in ("qemu", "swtpm"):
            with self.subTest(role=role):
                self.exercise(True, mode="leak-" + role)

    def test_changed_arguments_after_the_second_live_record_block_the_reply(self):
        self.exercise(True, mode="after-sync")

    def test_replaced_decision_during_final_argument_check_blocks_the_reply(self):
        self.exercise(True, mode="journal-change")

    def test_reply_withheld_if_supervisor_acquires_a_pipe_alias_after_sync(self):
        self.exercise(True, mode="alias")

    def test_handoff_drift_after_the_last_live_record_prevents_acknowledgement(self):
        stable, drift = [(1,)] * 4, [(1,)] * 3 + [(2,)]
        for mode in ("storage-drift", "socket-drift"):
            with (
                self.subTest(mode=mode),
                patch.object(SupervisorCommands, "load", return_value={}),
                patch("chameleon.windows_supervision._recheck_qemu_executable"),
                patch("chameleon.windows_supervision._check_commands", return_value=object()),
                patch("chameleon.windows_supervision.preflight_sockets", return_value=(3,)) as initial,
                patch("chameleon.windows_supervision.live_sockets",
                      side_effect=drift if mode == "socket-drift" else stable) as sockets,
                patch("chameleon.windows_supervision.observe_inherited_storage",
                      side_effect=drift if mode == "storage-drift" else stable) as sample,
            ):
                self.exercise(True, mode=mode)
                self.assertEqual((initial.call_count, sample.call_count, sockets.call_count), (2, 4, 4))
                for call in sample.call_args_list:
                    info = Path(call.kwargs["state"]).stat()
                    self.assertEqual(call.kwargs["state_identity"], (info.st_dev, info.st_ino))
                for call in sockets.call_args_list:
                    self.assertEqual(call.args[-2], (3,))

    def test_controller_pipe_alias_allows_cleanup_but_blocks_retirement_publication(self):
        self.exercise(True, mode="retirement-alias")


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class SupervisorFailureTests(unittest.TestCase):
    """An inert live PID stays pinned while the test supplies untrusted requests."""

    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory())).resolve()
        self.journal = self.root / "observations"
        self.journal.mkdir(mode=0o700)
        self.controller = subprocess.Popen(
            [sys.executable, "-I", "-S", "-B", "-c", "import select; select.select([0], [], [], 15)"],
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
        )
        self.addCleanup(self.controller.wait, timeout=4)
        self.addCleanup(self.controller.stdin.close)
        pid = self.controller.pid
        ticks = _start_ticks(Path(f"/proc/{pid}/stat").read_bytes(), pid)
        claim, record = _claims(self.root, "check")
        self.enrollment = SupervisorEnrollment("check", claim, record, "b" * 64, pid, ticks, read_host_boot_id())
        self.observe = Mock(return_value=(True, "f" * 64))
        self.requests, self.send = self.pipe()
        self.read, self.replies = self.pipe()
        # These fault injections supply both ends in the test process, outside the inert PID.
        self.peer_check = self.enterContext(patch("chameleon.windows_supervision.check_pipe_peers",
                                                  return_value=(self.send, self.read)))

    def pipe(self):
        ends = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        for fd in ends:
            self.addCleanup(os.close, fd)
        return ends

    def request(self, stage="preflight", **changes):
        e = self.enrollment
        return canonical_json({
            "schema_version": 1, "kind": "windows-supervisor-request",
            "run_id": e.run_id, "stage": stage, "nonce": "a" * 32,
            "claim_sha256": e.claim_sha256, "claim_record_sha256": e.claim_record_sha256,
            "inspection_policy_sha256": e.inspection_policy_sha256,
            "controller_pid": e.controller_pid, "qemu_pid": None, "swtpm_pid": None, **changes,
        })

    def serve(self):
        return supervise_inspection(
            requests=self.requests, replies=self.replies, enrollment=self.enrollment, journal=self.journal,
            registry=self.root / "registry", state=str(self.root / "state"), controller_journal=self.root / "controller",
            budget=Budget("check", monotonic() + 4), observe=self.observe,
        )

    def test_request_is_matched_against_independent_pins_and_sequence(self):
        for changed in (
            {"stage": "retired"}, {"stage": "before"}, {"schema_version": True}, {"nonce": "X" * 32},
            {"claim_sha256": "e" * 64}, {"claim_record_sha256": "e" * 64}, {"run_id": "other"},
            {"inspection_policy_sha256": "0" * 64}, {"controller_pid": os.getpid()}, {"qemu_pid": 3},
            {"injected": True},
        ):
            with self.subTest(changed=tuple(changed)), self.assertRaises(ContainmentRejected):
                self.enrollment.request(self.request(**changed), "preflight", set())
        with self.assertRaises(ContainmentRejected):
            self.enrollment.request(self.request("retired"), "before", {"a" * 32})

    def test_wrong_generation_prevents_observation(self):
        self.enrollment = replace(self.enrollment, controller_start_ticks=self.enrollment.controller_start_ticks + 1)
        os.write(self.send, self.request() + b"\n")
        with self.assertRaises(RecoveryRequired):
            self.serve()
        self.observe.assert_not_called()
        self.assertEqual(list(self.journal.iterdir()), [])

    def test_supervisor_holding_both_ends_cannot_authorize_the_controller(self):
        self.peer_check.side_effect = check_pipe_peers
        os.write(self.send, self.request() + b"\n")
        with self.assertRaises(RecoveryRequired) as caught:
            self.serve()
        self.assertIsInstance(caught.exception.__cause__, ContainmentRejected)
        self.observe.assert_not_called()
        self.assertEqual(list(self.journal.iterdir()), [])
        with self.assertRaises(BlockingIOError):
            os.read(self.read, 1)

    def test_failed_sync_never_acknowledges_an_observation(self):
        os.write(self.send, self.request() + b"\n")
        with patch("os.fsync", side_effect=OSError("writeback")), self.assertRaises(RecoveryRequired):
            self.serve()
        self.observe.assert_called_once()
        with self.assertRaises(BlockingIOError):
            os.read(self.read, 1)
        self.assertFalse((self.journal / "preflight.json").exists())

    def test_byte_identical_claim_replacement_during_observation_blocks_reply(self):
        original = self.root / "controller" / "claim.json"
        copy = self.root / "replacement"
        copy.write_bytes(original.read_bytes())
        copy.chmod(0o600)

        def replace_claim(*args):
            copy.replace(original)
            return True, "a" * 64

        self.observe.side_effect = replace_claim
        os.write(self.send, self.request() + b"\n")
        with self.assertRaises(RecoveryRequired):
            self.serve()
        self.observe.assert_called_once()
        with self.assertRaises(BlockingIOError):
            os.read(self.read, 1)
        self.assertEqual(list(self.journal.iterdir()), [])

    def test_controller_exit_during_observation_blocks_acknowledgment(self):
        def lose_controller(*args):
            self.controller.stdin.close()
            self.controller.wait(timeout=3)
            return True, "a" * 64

        self.observe.side_effect = lose_controller
        os.write(self.send, self.request() + b"\n")
        with self.assertRaises(RecoveryRequired):
            self.serve()
        self.observe.assert_called_once()
        with self.assertRaises(BlockingIOError):
            os.read(self.read, 1)

    def test_unrelated_live_pid_cannot_be_a_provider(self):
        from concurrent.futures import ThreadPoolExecutor

        pids = {}
        for role in ("swtpm", "qemu"):
            sibling = subprocess.Popen([sys.executable, *_child_arguments(role)],
                                       stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
            self.addCleanup(sibling.wait, timeout=4)
            self.addCleanup(sibling.stdin.close)
            pids[role] = sibling.pid
        os.write(self.send, self.request() + b"\n")
        with ThreadPoolExecutor(max_workers=1) as pool:
            serving = pool.submit(self.serve)
            self.assertTrue(select.select([self.read], [], [], 3)[0])
            self.assertIs(json.loads(os.read(self.read, 2048))["approved"], True)
            for role, pid in pids.items():
                _intent(self.root, self.enrollment, role, pid)
            live = self.request("before", nonce="b" * 32, qemu_pid=pids["qemu"], swtpm_pid=pids["swtpm"])
            os.write(self.send, live + b"\n")
            with self.assertRaises(RecoveryRequired) as caught:
                serving.result(timeout=5)
            self.assertIsInstance(caught.exception.__cause__, ContainmentRejected)
        self.observe.assert_called_once()
        self.assertEqual([f.name for f in self.journal.iterdir()], ["preflight.json"])

    def test_missing_evidence_or_non_boolean_decision_cannot_authorize(self):
        for decision in (True, (1, "a" * 64), (True, ""), (True, "A" * 64)):
            self.observe.return_value = decision
            os.write(self.send, self.request() + b"\n")
            with self.subTest(decision=decision), self.assertRaises(RecoveryRequired):
                self.serve()
            with self.assertRaises(BlockingIOError):
                os.read(self.read, 1)
        self.assertEqual(list(self.journal.iterdir()), [])
