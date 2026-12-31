# SPDX-License-Identifier: GPL-3.0-or-later
"""Correlate synthetic controller and supervisor records without live processes."""

from hashlib import sha256
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from chameleon.config import ConfigurationError
from chameleon.evidence_manifest import canonical_json
from chameleon.windows_supervision import SupervisorEnrollment
from chameleon.windows_supervisor_review import verify_supervised_inspection
from test_windows_deployment import VM_UUID, invoke, plan_args


BOOT = "af132b04-066e-418b-8cf4-f7bac652248a"
STAGES = ("preflight", "before", "after", "retired")


def write(path, record):
    raw = canonical_json(record)
    path.write_bytes(raw)
    path.chmod(0o600)
    return sha256(raw).hexdigest()


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() != 0, "Requires unprivileged Linux")
class SupervisorReviewTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="private-review-"))).resolve()
        self.controller, self.supervisor = self.root / "controller", self.root / "supervisor"
        for directory in (self.controller, self.supervisor):
            directory.mkdir(mode=0o700)
        plan = invoke(*plan_args(self.root))
        self.deployment = self.root / "plan.json"
        write(self.deployment, plan)
        self.binding = {
            "schema_version": 4, "run_id": "review-test", "vm_uuid": VM_UUID, "claim_sha256": "a" * 64,
            "deployment_sha256": plan["deployment_sha256"], "snapshot_sha256": "b" * 64,
            "qemu_version": [10, 2, 0], "provider_kind": "supervised", "provider_sha256": "c" * 64,
            "inspection_policy_sha256": "d" * 64,
        }

    def inputs(self, *, trial=None, controller_ticks=100, guard_boot=BOOT, pinned_claim=None, qemu_pid=82103,
               change=None, observed=None):
        binding = self.binding.copy()
        if trial is not None:
            binding["trial_sha256"] = trial
        claim = write(self.controller / "claim.json", dict(binding, kind="windows-paused-claim"))
        records = {"claim.json": claim}
        for role, pid, ticks in (("swtpm", 82102, 100), ("qemu", 82103, 101)):
            records[role + ".json"] = write(self.controller / (role + ".json"), {
                "schema_version": 1, "kind": "windows-guard-intent", "role": role, "run_id": binding["run_id"],
                "claim_sha256": binding["claim_sha256"], "boot_id": guard_boot, "pid": pid, "start_ticks": ticks,
                "arguments_sha256": sha256(role.encode()).hexdigest(),
            })
        result = write(self.controller / "result.json", {
            **binding, "kind": "windows-paused-inspection", "status": "prelaunch", "records_sha256": records,
            "resumed": False, "quit_acknowledged": True, "qemu_exit": 0, "swtpm_exit": 0, "unchanged": True,
            "reservation_retired": False, "reusable": False, "execution_allowed": False,
        })
        pins = {key: binding[key] for key in ("run_id", "claim_sha256", "inspection_policy_sha256")}
        pins.update(controller_pid=82101, claim_record_sha256=pinned_claim or claim)
        enrollment = SupervisorEnrollment(**pins, controller_start_ticks=controller_ticks, boot_id=BOOT)
        decisions, observations = {}, {}
        previous = None
        for index, stage in enumerate(STAGES):
            live = stage in ("before", "after")
            request = {
                **pins, "schema_version": 1, "kind": "windows-supervisor-request", "stage": stage,
                "nonce": f"{index + 1:032x}", "qemu_pid": qemu_pid if live else None,
                "swtpm_pid": 82102 if live else None,
            }
            observations[stage] = sha256(stage.encode()).hexdigest() if observed is None else observed[stage]
            record = {
                "schema_version": 1, "kind": "windows-supervisor-evidence", "request": request,
                "controller_start_ticks": controller_ticks, "boot_id": BOOT, "approved": True,
                "qemu_start_ticks": 101 if live else None, "swtpm_start_ticks": 100 if live else None,
                "observation_sha256": observations[stage], "previous_decision_sha256": previous,
            }
            # Recompute both independent maps and every downstream link after a contradiction.
            if change is not None and change[0] == stage:
                request.update(change[1])
                record.update(change[2])
            receipt = write(self.supervisor / (stage + ".json"), record)
            reply = canonical_json({
                "schema_version": 1, "kind": "windows-supervisor-decision", "approved": record["approved"],
                "request_sha256": sha256(canonical_json(request)).hexdigest(), "evidence_sha256": receipt,
            })
            decisions[stage] = previous = sha256(reply).hexdigest()
        return dict(journal=str(self.controller), supervisor_journal=str(self.supervisor), deployment=self.deployment,
                    deployment_sha256=binding["deployment_sha256"], snapshot_sha256=binding["snapshot_sha256"],
                    provider_sha256=binding["provider_sha256"], result_sha256=result, enrollment=enrollment,
                    sent=decisions.copy(), received=decisions.copy(), observations=observations, trial_sha256=trial)

    def snapshot(self):
        return {p: (p.stat().st_ino, p.stat().st_mode, p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
                for p in self.root.rglob("*")}

    def test_historical_consistency_only_with_or_without_trial(self):
        for trial in (None, "f" * 64):
            args = self.inputs(trial=trial)
            before = self.snapshot()
            result = verify_supervised_inspection(**args)
            self.assertEqual(result["terminal_decision_sha256"], args["received"]["retired"])
            for name in ("ok", "records_verified", "decisions_verified"):
                self.assertIs(result[name], True)
            for name in ("containment_verified", "retirement_verified", "reusable", "execution_allowed", "guest_started"):
                self.assertIs(result[name], False)
            public = canonical_json(result)
            for private in (b"pid", b"private-review-", b":82101", b":82102", b":82103"):
                self.assertNotIn(private, public)
            with self.assertRaises(ConfigurationError):
                verify_supervised_inspection(**(args | {"trial_sha256": None if trial else "f" * 64}))
            self.assertEqual(before, self.snapshot())

    def test_required_external_pins_and_exact_decision_maps(self):
        args = self.inputs()
        before = self.snapshot()
        for name in ("deployment_sha256", "snapshot_sha256", "provider_sha256", "result_sha256"):
            for value in (None, "invalid", "0" * 64):
                with self.subTest(name=name, value=value), self.assertRaises(ConfigurationError):
                    verify_supervised_inspection(**(args | {name: value}))
        for name in ("sent", "received", "observations"):
            good = args[name]
            for bad in (None, {"preflight": good["preflight"]}, good | {"extra": "0" * 64},
                        good | {"before": "malformed"}, good | {"after": "0" * 64}):
                with self.subTest(name=name, bad=bad), self.assertRaises(ConfigurationError):
                    verify_supervised_inspection(**(args | {name: bad}))
        wrong = args["sent"] | {"retired": "0" * 64}
        with self.assertRaises(ConfigurationError):
            verify_supervised_inspection(**(args | {"sent": wrong, "received": wrong.copy()}))
        self.assertEqual(before, self.snapshot())

    def test_rehashed_contradictions_cannot_pass(self):
        for change in (
            ("before", {"stage": "retired", "qemu_pid": None, "swtpm_pid": None},
             {"qemu_start_ticks": None, "swtpm_start_ticks": None}),
            ("before", {"nonce": f"{1:032x}"}, {}),
            ("after", {"qemu_pid": 82104}, {}),
            ("before", {}, {"swtpm_start_ticks": 99}),
            ("after", {}, {"controller_start_ticks": 98}),
            ("after", {}, {"previous_decision_sha256": "0" * 64}),
            ("retired", {}, {"approved": False}),
            ("preflight", {}, {"approved": 1}),
        ):
            args = self.inputs(change=change)
            with self.subTest(change=change), self.assertRaises(ConfigurationError):
                verify_supervised_inspection(**args)

    def test_enrollment_must_match_controller_claim_boot_and_start_order(self):
        for changes in ({"controller_ticks": 101}, {"guard_boot": VM_UUID},
                        {"pinned_claim": "0" * 64}, {"qemu_pid": 82104}):
            args = self.inputs(**changes)
            with self.subTest(changes=changes), self.assertRaises(ConfigurationError):
                verify_supervised_inspection(**args)

    def test_both_journals_must_be_complete_and_idle(self):
        import fcntl

        args = self.inputs()
        for directory in (self.controller, self.supervisor):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(ConfigurationError):
                    verify_supervised_inspection(**args)
            finally:
                os.close(fd)
        verify_supervised_inspection(**args)
        (self.supervisor / "retired.json").rename(self.root / "missing.json")
        with self.assertRaises(ConfigurationError):
            verify_supervised_inspection(**args)
