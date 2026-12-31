# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise paused restore lifecycles with direct Python children and local socket pairs."""

from contextlib import ExitStack
from hashlib import sha256
import json
import os
import signal
import socket
import subprocess
import sys
from threading import Event
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from chameleon.config import ConfigurationError
from chameleon.controller import Budget, ContainmentRejected, RecoveryRequired, RunCancelled
from chameleon.windows_installer import RestoredProfile
from test_qemu_monitor import VERSION
from test_windows_installer import VM_UUID, inventory
import test_windows_restored_files as restored


def replies_for(profile):
    replies = inventory()
    blocks = replies["query-block"]
    nodes = replies["query-named-block-nodes"]
    blocks.pop()
    del nodes[-2:]
    for i, role in enumerate(("code", "vars", "disk")):
        filename = f"/proc/self/fd/{getattr(profile, role + '_fd')}"
        for node in (blocks[i]["inserted"], *nodes[2 * i:2 * i + 2]):
            node["file"] = filename
            node["image"].update({"filename": filename, "virtual-size": getattr(profile, role + "_bytes")})
    return replies


# Independent of the controller's QMP codec. The test-owned child has a hard
# lifetime bound even if the caller leaves a gate or peer open after a failure.
CHILD = r"""
import json, os, signal, socket, sys, time
signal.alarm(12)
role, gate, fd, path, version, replies, fault, link_fd, executable, role_fd = sys.argv[1:]

def reopen_slot():
    slot = int(role_fd)
    if role == "swtpm":
        extra = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=slot)
    else:
        extra = os.open(f"/proc/self/fd/{slot}", os.O_RDONLY)
    if not os.path.samestat(os.fstat(slot), os.fstat(extra)):
        sys.exit(29)
    os.dup2(extra, slot)
    os.close(extra)

def reopen_live():
    reopen_slot()
    with open(path + ".ready", "xb"):
        pass

if executable:
    if fault != "missing-executable":
        os.set_inheritable(int(executable), False)
    # Change only this child's table. The controller retains the original slots.
    fault_role, _, change = fault.partition(":")
    if fault_role == role and change not in ("live-reopened", "late-reopened"):
        if change in ("file", "stderr"):
            extra = os.open(path + ".extra", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
            if change == "stderr":
                os.dup2(extra, 2)
                os.close(extra)
            else:
                os.set_inheritable(extra, True)
        elif change == "directory":
            extra = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
            os.set_inheritable(extra, True)
        elif change == "pipe":
            extra, writer = os.pipe()
            os.close(writer)
            os.set_inheritable(extra, True)
        elif change == "reopened":
            reopen_slot()
        elif change == "inheritable-image":
            os.set_inheritable(int(executable), True)
        else:
            sys.exit(30)
        with open(path + ".fault", "x", encoding="ascii") as marker:
            marker.write(fault)
    os.write(1, b"RR" if fault == "bad-ready" else b"R")
    if fault != "held-ready":
        os.dup2(0, 1)
if fault == "missing-gate" or (role == "swtpm" and fault in ("writer-in-reader-slot", "preloaded")):
    signal.pause()
try:
    if os.read(int(gate), 1) != b"1":
        sys.exit(21)
finally:
    os.close(int(gate))
if fault == f"{role}:live-reopened":
    while not os.path.exists(path + ".swap"):
        time.sleep(0.005)
    reopen_live()
with socket.socket(fileno=int(fd)) as channel:
    if fault in ("native-pairs", "late-alias"):
        if role == "swtpm":
            token, fds, flags, _ = socket.recv_fds(channel, 1, 1)
            if token != b"T" or len(fds) != 1 or flags & socket.MSG_CTRUNC:
                sys.exit(26)
            data = socket.socket(fileno=fds[0])
            data.sendall(b"R")
        else:
            link = socket.socket(fileno=int(link_fd))
            data, remote = socket.socketpair(socket.AF_UNIX)
            if socket.send_fds(link, [b"T"], [remote.fileno()]) != 1:
                sys.exit(27)
            remote.close()
            if data.recv(1) != b"R":
                sys.exit(28)
            with open(path + ".ready", "xb"):
                pass
    if role == "swtpm":
        sys.exit(0 if channel.recv(1) == b"" else 22)

    def send(message):
        channel.sendall(json.dumps(message, separators=(",", ":")).encode() + b"\r\n")

    version = dict(zip(("major", "minor", "micro"), json.loads(version)))
    replies = json.loads(replies)
    replies.update({"qmp_capabilities": {}, "query-status": {"running": False, "status": "prelaunch"}, "quit": {}})
    send({"QMP": {"version": {"qemu": version, "package": "scripted"}, "capabilities": []}})
    with channel.makefile("rb") as reader, open(path, "a", encoding="ascii") as log:
        while raw := reader.readline(16385):
            request = json.loads(raw)
            name = request["execute"]
            print(name, file=log, flush=True)
            if request != {"execute": name, "id": request["id"]} or name not in replies:
                sys.exit(23)
            if name == "query-named-block-nodes" and fault == "late-alias":
                extra = data.dup()
            if name == "query-named-block-nodes" and fault == "qemu:late-reopened":
                reopen_live()
            send({"id": request["id"], "return": replies[name]})
            if name == "quit":
                if fault == "no-exit":
                    signal.pause()
                sys.exit(24 if fault == "exit" else 0)
sys.exit(25)
"""


class ScriptedHost:
    kind = "scripted"

    def __init__(self, test, fixture, journal, fault):
        self.test, self.fixture, self.journal, self.fault = test, fixture, journal, fault
        self.log = fixture.root / "commands"
        self.children = {}
        self.starts = []
        self.checks = []

    def commands(self):
        return self.log.read_text(encoding="ascii").splitlines() if self.log.exists() else []

    def preflight(self, plan, budget):
        self.plan = plan
        self.stage = budget
        profile = plan.profile
        self.test.assertIsInstance(profile, RestoredProfile)
        self.test.assertEqual((plan.qemu.role, plan.tpm.role), ("qemu", "swtpm"))
        self.test.assertEqual(plan.qemu.arguments, profile.qemu_arguments())
        self.test.assertEqual(plan.qemu.pass_fds, (
            profile.monitor_fd, profile.tpm_fd, profile.code_fd, profile.vars_fd, profile.disk_fd,
        ))
        self.test.assertIsInstance(plan.tpm.arguments, tuple)
        control, state = plan.tpm.pass_fds
        self.test.assertNotEqual(control, profile.tpm_fd)
        self.test.assertTrue(os.path.samestat(os.fstat(state), self.fixture.state.stat()))
        self.checks.append("preflight")
        if self.fault == "preflight-error":
            raise OSError("deployment preflight failed")
        if self.fault == "approval-cancel":
            budget.cancellation.set()
        if self.fault in ("refused", "refused-retirement"):
            return False
        return 1 if self.fault == "truthy" else True

    def start_guarded(self, child, release_fd, budget):
        self.test.assertIn(child, (self.plan.qemu, self.plan.tpm))
        self.test.assertNotIn(release_fd, child.pass_fds)
        claim = json.loads((self.journal / "claim.json").read_bytes())
        marker = (self.fixture.state / restored.MARKER).read_bytes()
        self.test.assertEqual(claim["claim_sha256"], sha256(marker).hexdigest())
        self.starts.append(child.role)
        if self.fault == "second-start" and len(self.starts) == 2:
            raise OSError("scripted second child start failure")
        replies = replies_for(self.plan.profile)
        if self.fault == "inventory":
            replies["query-rx-filter"].append({"name": "unexpected"})
        fds = child.pass_fds
        if child.executable is not None and self.fault != "missing-executable":
            fds = (*fds, child.executable.fd)
        if self.fault == "missing-disk" and child.role == "qemu":
            fds = fds[:-1]
        with ExitStack() as temporary:
            saved_reader = None
            if self.fault == f"{child.role}-socket-alias":
                extra = os.dup(child.pass_fds[0])
                temporary.callback(os.close, extra)
                fds = (*fds, extra)
            if self.fault == f"{child.role}-extra-socket":
                endpoint, peer = socket.socketpair()
                temporary.enter_context(endpoint)
                temporary.enter_context(peer)
                fds = (*fds, endpoint.fileno())
            if child.role == "swtpm" and self.fault in ("extra-writer", "writer-in-reader-slot", "preloaded"):
                writer = os.open(f"/proc/self/fd/{release_fd}", os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC)
                temporary.callback(os.close, writer)
                if self.fault == "preloaded":
                    self.test.assertEqual(os.write(writer, b"x"), 1)
                elif self.fault == "extra-writer":
                    fds = (*fds, writer)
                else:
                    saved_reader = os.dup(release_fd)
                    temporary.callback(os.close, saved_reader)
                    os.dup2(writer, release_fd, inheritable=False)
            elif self.fault == f"{child.role}-extra-reader":
                duplicate = os.dup(release_fd)
                temporary.callback(os.close, duplicate)
                fds = (*fds, duplicate)
            try:
                process = subprocess.Popen(
                    [sys.executable, "-I", "-B", "-S", "-c", CHILD, child.role, str(release_fd), str(child.pass_fds[0]),
                     str(self.log), json.dumps(VERSION), json.dumps(replies), self.fault, str(self.plan.profile.tpm_fd),
                     str(child.executable.fd) if child.executable is not None else "",
                     str(child.pass_fds[1] if child.role == "swtpm" else self.plan.profile.code_fd)],
                    pass_fds=fds if self.fault == "missing-gate" else (*fds, release_fd), stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE if child.executable is not None else subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
            finally:
                if saved_reader is not None:
                    os.dup2(saved_reader, release_fd, inheritable=False)
        self.children[child.role] = process
        self.test.addCleanup(self.stop, process)
        if self.fault == "handoff":
            self.stop(process)
            raise OSError("guard initialization failed before handoff")
        if self.fault == "start-cancel":
            budget.cancellation.set()
        return process

    @staticmethod
    def stop(process):
        if process.poll() is None:
            process.kill()
            process.wait(timeout=3)

    def verify_waiting(self, child, pid, budget):
        self.test.assertEqual(self.children[child.role].pid, pid)
        return True

    def verify_live(self, plan, qemu_pid, tpm_pid, budget):
        self.test.assertEqual(plan, self.plan)
        self.test.assertEqual((qemu_pid, tpm_pid), (self.children["qemu"].pid, self.children["swtpm"].pid))
        self.test.assertTrue(all(p.poll() is None for p in self.children.values()))
        stage = "before" if "before" not in self.checks else "after"
        self.checks.append(stage)
        if stage == "before":
            swap = self.fault in ("swtpm:live-reopened", "qemu:live-reopened")
            if swap:
                self.log.with_suffix(".swap").touch(exist_ok=False)
            if swap or self.fault in ("native-pairs", "late-alias"):
                while not self.log.with_suffix(".ready").exists():
                    budget.check()
                    sleep(0.005)
            self.test.assertEqual(self.commands(), [])
        else:
            self.test.assertIn("query-named-block-nodes", self.commands())
        if self.fault == "cancel":
            budget.cancellation.set()
        return self.fault != stage

    def verify_retired(self, plan, budget):
        self.test.assertEqual(plan, self.plan)
        self.checks.append("retired")
        self.test.assertTrue(all(child.returncode is not None for child in self.children.values()))
        self.test.assertIsNot(budget, self.stage)
        self.test.assertEqual(budget.run_id, plan.run_id)
        self.test.assertIsNone(budget.cancellation)
        budget.check()
        if self.fault == "state":
            (self.fixture.state / "disk.raw").write_bytes(bytes(plan.profile.disk_bytes))
        # The synthetic provider never issues a successful supervised receipt.
        return self.fault not in ("retirement", "refused-retirement", "native-pairs")


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class WindowsPausedInspectionTests(unittest.TestCase):
    def prepare(self, fault=""):
        self.fixture = f = restored.WindowsRestoredFileTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.journal = f.root / "journal"
        self.journal.mkdir(mode=0o700)
        self.active = f.registry / VM_UUID / "active.json"
        self.host = ScriptedHost(self, f, self.journal, fault)

    def inspect(self, authorized=True, seconds=8, **options):
        from chameleon.windows_paused_inspection import inspect_paused_restore

        f = self.fixture
        return inspect_paused_restore(
            str(f.state), f.plan, f.pin, f.snapshot, registry=f.registry, journal=self.journal,
            code_fd=f.fds["code_fd"], expected_version=VERSION, budget=Budget("paused-test", monotonic() + seconds, Event()),
            host=self.host, operator_authorized=authorized, **options,
        )

    def assert_stopped_and_reserved(self):
        for process in self.host.children.values():
            self.assertIsNotNone(process.returncode)
        self.assertTrue(self.active.is_file())
        self.assertTrue((self.fixture.state / restored.MARKER).is_file())
        self.assertNotIn("cont", self.host.commands())

    def test_inventory_then_quit_preserves_claim_and_publishes_receipt(self):
        self.prepare()
        receipt = self.inspect()
        self.assert_stopped_and_reserved()
        self.assertEqual(self.host.checks, ["preflight", "before", "after", "retired"])
        self.assertEqual(self.host.commands(), [
            "qmp_capabilities", "query-status", *inventory(), "query-status", "query-status", "quit",
        ])
        self.assertEqual({name: p.returncode for name, p in self.host.children.items()}, {"qemu": 0, "swtpm": 0})
        raw = (self.journal / "result.json").read_bytes()
        self.assertNotIn("ok", json.loads(raw))
        self.assertEqual(receipt, {**json.loads(raw), "ok": True, "result_sha256": sha256(raw).hexdigest()})
        self.assertEqual(receipt["records_sha256"], {
            name: sha256((self.journal / name).read_bytes()).hexdigest()
            for name in ("claim.json", "qemu.json", "swtpm.json")
        })
        self.assertEqual(self.host.plan.claim_record_sha256, receipt["records_sha256"]["claim.json"])
        self.assertNotEqual(self.host.plan.claim_record_sha256, receipt["claim_sha256"])
        for key, expected in (("ok", True), ("resumed", False), ("reservation_retired", False), ("unchanged", True)):
            self.assertIs(receipt[key], expected)
        self.assertEqual(receipt["provider_kind"], "scripted")
        self.assertIs(receipt["execution_allowed"], False)
        for role, child in self.host.children.items():
            record = json.loads((self.journal / f"{role}.json").read_bytes())
            self.assertEqual(record["pid"], child.pid)
            self.assertEqual(record["claim_sha256"], receipt["claim_sha256"])
            self.assertGreater(record["start_ticks"], 0)
        for name, raw in restored.STATE.items():
            self.assertEqual((self.fixture.state / name).read_bytes(), raw)

    def test_without_explicit_authorization_neither_claims_nor_starts(self):
        self.prepare()
        for value in (False, None, 1):
            with self.assertRaises(ContainmentRejected):
                self.inspect(authorized=value)
        self.assertEqual(self.host.starts, [])
        self.assertFalse(self.active.exists())
        self.assertFalse((self.fixture.state / restored.MARKER).exists())

    def prepare_tpm_lock(self, *, busy):
        import fcntl

        self.prepare()
        lock = self.fixture.state / ".lock"
        retired = self.host.verify_retired

        def leave_lock(plan, budget):
            approved = retired(plan, budget)
            self.assertEqual({role: p.returncode for role, p in self.host.children.items()}, {"qemu": 0, "swtpm": 0})
            restored.write(lock, b"")
            if busy:
                holder = self.enterContext(lock.open("r+b"))
                fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return approved

        self.host.verify_retired = leave_lock
        return lock

    def test_busy_tpm_lock_after_clean_exits_prevents_result_publication(self):
        lock = self.prepare_tpm_lock(busy=True)
        with self.assertRaises(ConfigurationError):
            self.inspect()
        self.assertTrue(lock.is_file())
        self.assertEqual(self.host.commands()[-1], "quit")
        self.assert_stopped_and_reserved()
        self.assertFalse((self.journal / "result.json").exists())

    def test_stopped_tpm_lock_is_held_through_result_publication(self):
        import fcntl
        from chameleon.windows_inspection_journal import InspectionJournal

        lock = self.prepare_tpm_lock(busy=False)
        publish = InspectionJournal.publish
        check = InspectionJournal.check
        observed = []

        def check_lock():
            with lock.open("r+b") as contender, self.assertRaises(BlockingIOError):
                fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # Closing a separate descriptor must not release the range lock.
            with lock.open("rb") as contender, self.assertRaises(BlockingIOError):
                fcntl.lockf(contender, fcntl.LOCK_SH | fcntl.LOCK_NB)
            observed.append((self.journal / "result.json").exists())

        def checked_publish(journal, name, receipt, budget):
            if name == "result.json":
                check_lock()
            publish(journal, name, receipt, budget)
            if name == "result.json":
                check_lock()

        def checked_journal(journal):
            check(journal)
            if "result.json" in journal.digests:
                check_lock()

        with patch.object(InspectionJournal, "publish", checked_publish), \
                patch.object(InspectionJournal, "check", checked_journal):
            receipt = self.inspect()
        self.assertEqual(observed, [False, True, True])
        self.assertIs(receipt["ok"], True)
        self.assertIs(receipt["resumed"], False)
        self.assert_stopped_and_reserved()
        with lock.open("r+b") as contender:
            fcntl.flock(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.lockf(contender, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_failures_reap_children_without_releasing_machine(self):
        for fault, error in (
            ("second-start", OSError), ("before", ContainmentRejected), ("after", ContainmentRejected),
            ("cancel", RunCancelled), ("inventory", OSError), ("exit", RecoveryRequired),
            ("missing-disk", (OSError, ContainmentRejected)), ("retirement", RecoveryRequired), ("state", ValueError),
            ("qemu-extra-reader", ContainmentRejected),
        ):
            with self.subTest(fault=fault):
                self.prepare(fault)
                with self.assertRaises(error):
                    self.inspect()
                self.assertEqual(len(self.host.starts), 2)
                self.assert_stopped_and_reserved()
                self.assertEqual(self.host.checks[-1], "retired")
                self.assertEqual(len(self.host.children), 1 if fault == "second-start" else 2)
                if fault in ("before", "after"):
                    self.assertIn(fault, self.host.checks)
                elif fault == "cancel":
                    self.assertIn("before", self.host.checks)
                elif fault == "inventory":
                    self.assertIn("query-named-block-nodes", self.host.commands())
                elif fault == "exit":
                    self.assertEqual(self.host.children["qemu"].returncode, 24)
                elif fault == "qemu-extra-reader":
                    self.assertTrue((self.journal / "swtpm.json").exists())
                    self.assertFalse((self.journal / "qemu.json").exists())
                elif fault in ("state", "retirement"):
                    self.assertIn("retired", self.host.checks)
                self.assertFalse((self.journal / "result.json").exists())

    def test_waiting_guard_cannot_inherit_an_extra_socket_or_an_alias(self):
        for role in ("swtpm", "qemu"):
            for fault in ("socket-alias", "extra-socket"):
                with self.subTest(role=role, fault=fault), ExitStack() as stack:
                    case = WindowsPausedInspectionTests()
                    stack.callback(case.doCleanups)
                    case.prepare(f"{role}-{fault}")
                    with patch("os.write", wraps=os.write) as writes, self.assertRaises(ContainmentRejected):
                        case.inspect()
                    self.assertEqual([c.args[1] for c in writes.call_args_list if c.args[1] == b"1"],
                                     [b"1"] if role == "qemu" else [])
                    self.assertEqual(case.host.starts[-1], role)
                    case.assert_stopped_and_reserved()
                    self.assertFalse((case.journal / f"{role}.json").exists())

    def test_claim_publication_failure_before_preflight_has_no_host_to_retire(self):
        self.prepare()
        with patch("chameleon.windows_inspection_journal.InspectionJournal.publish",
                   side_effect=OSError("claim publication failed")), self.assertRaises(OSError):
            self.inspect()
        self.assertEqual(self.host.checks, [])
        self.assertEqual(self.host.starts, [])
        self.assert_stopped_and_reserved()
        self.assertEqual(list(self.journal.iterdir()), [])

    def test_preflight_entry_requires_retirement_even_without_a_child(self):
        for fault, error in (
            ("refused", ContainmentRejected), ("truthy", ContainmentRejected),
            ("preflight-error", OSError), ("approval-cancel", RunCancelled),
            ("refused-retirement", RecoveryRequired),
        ):
            with self.subTest(fault=fault):
                self.prepare(fault)
                with self.assertRaises(error):
                    self.inspect()
                self.assertEqual(self.host.checks, ["preflight", "retired"])
                self.assertEqual(self.host.starts, [])
                self.assert_stopped_and_reserved()
                self.assertEqual([p.name for p in self.journal.iterdir()], ["claim.json"])

    def test_first_guard_failures_check_the_scope_and_preserve_the_claim(self):
        for fault, error in (("missing-gate", (OSError, ContainmentRejected)),
                             ("extra-writer", ContainmentRejected), ("writer-in-reader-slot", ContainmentRejected),
                             ("swtpm-extra-reader", ContainmentRejected), ("preloaded", ContainmentRejected),
                             ("start-cancel", RunCancelled), ("handoff", OSError)):
            with self.subTest(fault=fault):
                self.prepare(fault)
                with self.assertRaises(error):
                    self.inspect()
                self.assertEqual(self.host.starts, ["swtpm"])
                self.assertEqual(self.host.checks, ["preflight", "retired"])
                self.assert_stopped_and_reserved()
                self.assertEqual([p.name for p in self.journal.iterdir()], ["claim.json"])

    def test_result_sync_failure_does_not_publish_confirmed_success(self):
        self.prepare()
        target = self.journal / "result.json"
        original = os.fsync

        def fail_after_rename(fd):
            if target.exists() and os.path.samestat(os.fstat(fd), self.journal.stat()):
                raise OSError("failed directory sync")
            original(fd)

        with patch("os.fsync", side_effect=fail_after_rename), self.assertRaises(OSError):
            self.inspect()
        self.assert_stopped_and_reserved()
        self.assertNotIn("ok", json.loads(target.read_bytes()))
        self.assertEqual({p.name for p in self.journal.iterdir()},
                         {"swtpm.json", "qemu.json", "claim.json", "result.json"})

    def test_quit_ack_is_insufficient_without_exit_and_cleanup_outlasts_stage_timeout(self):
        self.prepare("no-exit")
        with self.assertRaises(TimeoutError):
            self.inspect(seconds=2)
        self.assertEqual(self.host.commands()[-1], "quit")
        self.assertEqual(self.host.children["qemu"].returncode, -signal.SIGKILL)
        self.assert_stopped_and_reserved()
        self.assertFalse((self.journal / "result.json").exists())

    def test_pidfd_failure_closes_guard_gate_and_reaps_without_authorizing_exec(self):
        self.prepare()
        with patch("os.pidfd_open", side_effect=OSError("unavailable")), self.assertRaises(RecoveryRequired):
            self.inspect()
        self.assertEqual(self.host.starts, ["swtpm"])
        self.assertEqual(self.host.children["swtpm"].returncode, 21)
        self.assert_stopped_and_reserved()
        self.assertEqual([p.name for p in self.journal.iterdir()], ["claim.json"])

    def test_nonempty_misplaced_and_unprotected_journals_refused_before_claim(self):
        self.prepare()
        previous = self.journal / "claim.json"
        previous.write_bytes(b"prior")
        shared = self.fixture.root / "public"
        shared.mkdir()
        shared.chmod(0o755)
        link = self.fixture.root / "linked"
        link.symlink_to(self.journal)
        for directory in (self.journal, shared, link, self.fixture.registry, self.fixture.state):
            self.journal = directory
            with self.subTest(name=directory.name), self.assertRaises(ValueError):
                self.inspect()
        self.assertEqual(previous.read_bytes(), b"prior")
        self.assertFalse(self.active.exists())
        self.assertFalse((self.fixture.state / restored.MARKER).exists())
        self.assertEqual(self.host.starts, [])

    def test_extra_record_at_handoff_or_retirement_prevents_success(self):
        for stage in ("preflight", "verify_retired"):
            with self.subTest(stage=stage):
                self.prepare()
                original = getattr(self.host, stage)
                unexpected = self.journal / "unexpected"

                def introduce_file(plan, budget):
                    self.assertIs(original(plan, budget), True)
                    unexpected.write_bytes(b"preserve")
                    return True

                setattr(self.host, stage, introduce_file)
                with self.assertRaisesRegex(ConfigurationError, "private journal"):
                    self.inspect()
                self.assertEqual(unexpected.read_bytes(), b"preserve")
                self.assertEqual(self.host.starts, [] if stage == "preflight" else ["swtpm", "qemu"])
                self.assertEqual(self.host.checks[-1], "retired")
                self.assertFalse((self.journal / "result.json").exists())
                self.assert_stopped_and_reserved()

    def test_reopening_the_same_journal_directory_cannot_replace_its_lease(self):
        from chameleon.windows_inspection_journal import InspectionJournal

        self.prepare()
        with ExitStack() as stack:
            journal = InspectionJournal.open(stack, self.journal, str(self.fixture.state), self.fixture.registry)
            slot = journal.chain[-1].fd
            other = os.open(".", os.O_DIRECTORY | os.O_RDONLY, dir_fd=slot)
            stack.callback(os.close, other)
            os.dup2(other, slot, inheritable=False)
            with self.assertRaises(BlockingIOError):
                journal.check()

    def test_failed_intent_sync_or_replaced_claim_keeps_reserved_copy(self):
        for fault in ("sync", "replace"):
            with self.subTest(fault=fault), ExitStack() as patches:
                self.prepare()
                original = self.host.preflight

                def preflight(plan, budget):
                    self.assertIs(original(plan, budget), True)
                    if fault == "replace":
                        record = self.journal / "claim.json"
                        restored.write(self.fixture.root / "other", record.read_bytes()).replace(record)
                    else:
                        patches.enter_context(patch("os.fsync", side_effect=OSError("writeback")))
                    return True

                self.host.preflight = preflight
                with self.assertRaises((OSError, ValueError)):
                    self.inspect()
                self.assert_stopped_and_reserved()
                self.assertEqual(self.host.starts, [] if fault == "replace" else ["swtpm"])
                self.assertEqual(self.host.checks, ["preflight", "retired"])
                self.assertFalse((self.journal / "result.json").exists())
