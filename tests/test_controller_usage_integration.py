# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify controller measurements through journal acknowledgement with scripted providers."""

from contextlib import closing, redirect_stderr, redirect_stdout
from dataclasses import replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID

from chameleon import controller, controller_usage, network_smoke_cli, paired_cli, smoke_cli, smoke_control
from chameleon.__main__ import main
from chameleon.config import ConfigurationError
from chameleon.console_capture import LogIdentity
from chameleon.evidence import EvidenceBundle
from chameleon.events import EventType
import test_network_smoke_session as network_fixture
from test_paired_controller_cli import QUALIFICATION_FLAGS
import test_paired_network_smoke_backend as paired_fixture
import test_smoke_backend as blackout_fixture


class ControllerUsageIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.reports = Path(self.enterContext(TemporaryDirectory()))

    def _fixture(self, scenario):
        self.addCleanup(scenario.doCleanups)
        scenario.setUp()
        return scenario

    def _zero_nic(self, *, sample=False):
        scenario = self._fixture(network_fixture.NetworkSmokeSessionTests())
        scenario.use_dedicated_provider()
        if sample:
            scenario.sample_one_poll()
        scenario.prepare.side_effect = (None, scenario.identity, scenario.identity)
        self.enterContext(patch.object(network_smoke_cli, "load_network_smoke_lab", return_value=scenario.lab))
        world = blackout_fixture.WORLD.read_bytes()
        self.enterContext(patch.object(network_smoke_cli, "_read_operator_file", return_value=world))
        return scenario.root

    @staticmethod
    def _cli(*args):
        with redirect_stdout(StringIO()) as out, redirect_stderr(StringIO()) as err:
            code = main(list(args))
        return code, out.getvalue(), err.getvalue()

    @staticmethod
    def _settled_ids(root):
        journal = root.parent / "controller.sqlite3"
        if not journal.exists():
            return set()
        with closing(sqlite3.connect(journal.as_uri() + "?mode=ro", uri=True)) as db:
            settled = db.execute("SELECT run_id FROM runs WHERE pending = 0 AND publication_pending = 0")
            return {run_id for run_id, in settled if (root / run_id / "manifest.json").is_file()}

    def _measured(self, root, *args, real_counters=False, source=None, rejected=False):
        state = root.parent
        command = (*args, "--lab", str(state / "lab.json"), "--state", str(state), "--measure-controller")
        if real_counters:
            code, out, err = self._cli(*command)
        else:
            samples = iter((
                controller_usage.Sample(1_000_000, 110_000, 20_000, 1_000_100),
                controller_usage.Sample(3_000_100, 180_000, 21_000, 3_000_500),
            ))
            published = []

            def sample():
                published.append(self._settled_ids(root))
                return next(samples)

            with patch.object(controller_usage, "_sample", side_effect=sample):
                code, out, err = self._cli(*command)

        self.assertEqual((code, err), (1 if rejected else 0, ""), out)
        result = json.loads(out)
        self.assertEqual((result["ok"], result["status"]), (False, "failed") if rejected else (True, "completed"))
        record = result["record"]
        self.assertFalse(record["pending"] or record["publication_pending"])
        run_id = record["run_id"]
        bundle = EvidenceBundle.open(root, run_id)
        manifest = bundle.manifest
        self.assertEqual(len(bundle.verify()), manifest.event_count)
        self.assertEqual(manifest.outcome, controller.Outcome.REJECTED if rejected else controller.Outcome.COMPLETED)
        usage = result["controller_usage"]
        self.assertEqual(usage["status"], "recorded")
        self.assertEqual(usage["experiment_id"], run_id)
        self.assertEqual(usage["manifest_sha256"], manifest.sha256)
        if source is not None:
            self.assertNotEqual(run_id, source.run.experiment_id)
            self.assertEqual(manifest.run.to_dict()["replay_of"], source.run.experiment_id)
            self.assertEqual(manifest.run.replay_source_manifest_sha256, source.sha256)
        if real_counters:
            for field in ("cpu_delta_ns", "elapsed_ns", "lifetime_peak_rss_bytes"):
                self.assertGreater(usage[field], 0)
        else:
            prior = set() if source is None else {source.run.experiment_id}
            self.assertEqual(published, [prior, prior | {run_id}])
            self.assertEqual(usage["cpu_delta_ns"], 70_000)
            self.assertEqual(usage["elapsed_ns"], 2_000_000)
            self.assertEqual(usage["lifetime_peak_rss_bytes"], 21_000 * 1024)

        self._verify_saved(root, manifest, out, source)
        return manifest

    def _verify_saved(self, root, manifest, out, source):
        run_id = manifest.run.experiment_id
        report = self.reports / f"{run_id}.json"
        report.write_bytes(out.encode("utf-8"))
        digest = sha256(report.read_bytes()).hexdigest()
        verify = (
            "evidence", "verify-controller-usage", str(root), run_id,
            "--report", str(report), "--report-sha256", digest, "--manifest-sha256",
        )
        code, checked, err = self._cli(*verify, manifest.sha256)
        self.assertEqual((code, err), (0, ""))
        verified = json.loads(checked)
        self.assertIs(verified["ok"], True)
        self.assertEqual(verified["controller_usage"], json.loads(out)["controller_usage"])
        self.assertEqual(verified["report_sha256"], digest)
        if source is not None:
            code, checked, err = self._cli(*verify, source.sha256)
            self.assertEqual((code, checked), (1, ""))
            self.assertIs(json.loads(err)["ok"], False)

    def test_zero_nic_run_and_pinned_replay_measure_distinct_publications(self):
        root = self._zero_nic()
        source = self._measured(
            root, "network-smoke", "run", "--world", str(blackout_fixture.WORLD), "--operator-authorized",
        )
        self.assertEqual(source.exit_code, 1)
        self._measured(
            root, "network-smoke", "replay", source.run.experiment_id, "--manifest-sha256", source.sha256,
            "--operator-authorized", source=source,
        )

    def test_qualified_startup_requires_a_matching_controller_clock_and_interval(self):
        scenario = self._fixture(paired_fixture.PairedNetworkSmokeBackendTests())
        root = scenario.evidence
        with patch.object(paired_cli, "load_paired_lab", return_value=scenario.lab):
            manifest = self._measured(root, "paired", "run", *QUALIFICATION_FLAGS)
        path = self.reports / f"{scenario.run_id}.json"
        original = json.loads(path.read_bytes())
        instant = scenario.fixture.before.tap_channels.before.analysis.observed_at_ns

        def check(first, last, clock, pid):
            counters = controller_usage._counters(
                controller_usage.Sample(first - 1, 10, 20, first, clock, pid),
                controller_usage.Sample(last, 20, 30, last + 1, clock, pid),
            )
            report = original | {"controller_usage": original["controller_usage"] | counters}
            raw = json.dumps(report).encode()
            path.write_bytes(raw)
            return self._cli(
                "evidence", "verify-controller-usage", str(root), scenario.run_id,
                "--manifest-sha256", manifest.sha256, "--report", str(path), "--report-sha256", sha256(raw).hexdigest(),
            )

        clock = scenario.clock
        for pid in (None, controller_usage.PidNamespace(4, 99999)):
            with self.subTest(pid=pid):
                code, _, err = check(instant, instant, clock, pid)
                self.assertEqual((code, err), (0, ""))
                for first, last, identity in (
                    (instant - 2, instant - 1, clock), (instant + 1, instant + 2, clock),
                    (instant - 1, instant + 1, replace(clock, time_namespace_inode=12346)),
                ):
                    code, out, err = check(first, last, identity, pid)
                    self.assertEqual(code, 1)
                    self.assertFalse(out)
                    self.assertIn("qualified", json.loads(err)["error"])

    def test_paired_replay_retains_measurements_for_a_sealed_rejection(self):
        scenario = self._fixture(paired_fixture.PairedNetworkSmokeBackendTests())
        with patch.object(paired_cli, "load_paired_lab", return_value=scenario.lab):
            source = self._measured(scenario.evidence, "paired", "run", *QUALIFICATION_FLAGS)
            # The replay has its own idle link observations and fails before either role boots.
            scenario.run_id = "e" * 32
            scenario.fixture.before = replace(scenario.fixture.before, run_id=scenario.run_id)
            scenario.reset_link = replace(scenario.reset_link, run_id=scenario.run_id)
            with (
                patch.object(controller, "uuid4", return_value=UUID(scenario.run_id)),
                patch.object(paired_fixture._ScriptedRole, "prepare_start",
                             side_effect=controller.ContainmentRejected("scripted refusal")) as start,
            ):
                self._measured(
                    scenario.evidence, "paired", "replay", source.run.experiment_id,
                    "--manifest-sha256", source.sha256, *QUALIFICATION_FLAGS, source=source, rejected=True,
                )
            start.assert_called_once()

    def test_blackout_run_and_replay_execute_measure_distinct_publications(self):
        scenario = self._fixture(blackout_fixture.SmokeBackendTests())
        with (
            patch.object(smoke_cli, "_require_linux"),
            patch.object(smoke_cli, "load_smoke_lab", return_value=scenario.control.lab),
            patch.object(smoke_cli, "_private_path", return_value=scenario.journal.parent),
            patch.object(smoke_cli, "_prepare_state", return_value=LogIdentity(1, 2)),
            patch.object(smoke_cli, "_register_state"),
            patch.object(smoke_cli, "_read_operator_file", return_value=blackout_fixture.WORLD.read_bytes()),
            patch.object(smoke_control, "SmokeLibvirtControl", return_value=scenario.control),
        ):
            source = self._measured(scenario.evidence_root, "blackout", "run", "--world", str(blackout_fixture.WORLD))
            self._measured(
                scenario.evidence_root, "replay", "execute", source.run.experiment_id,
                "--manifest-sha256", source.sha256, source=source,
            )

    def test_out_of_window_sample_leaves_one_settled_experiment_and_an_unbound_receipt(self):
        root = self._zero_nic(sample=True)
        state = root.parent
        samples = (
            controller_usage.Sample(80, 12, 1024, 100),
            controller_usage.Sample(300, 17, 1024, 330),
        )
        with (
            patch.object(controller_usage, "_sample", side_effect=samples),
            patch("chameleon.smoke_resource_sampling.monotonic_ns", side_effect=(280, 301)),
        ):
            code, out, err = self._cli(
                "network-smoke", "run", "--lab", str(state / "lab.json"), "--state", str(state),
                "--world", str(blackout_fixture.WORLD), "--operator-authorized", "--measure-controller",
                "--capture-resources",
            )
        self.assertEqual((code, err), (0, ""))
        result = json.loads(out)
        self.assertEqual((result["ok"], result["status"]), (True, "completed"))
        run_id = result["record"]["run_id"]
        self.assertEqual(self._settled_ids(root), {run_id})
        usage = result["controller_usage"]
        self.assertEqual((usage["status"], usage["elapsed_ns"]), ("unbound", 200))
        self.assertNotIn("manifest_sha256", usage)
        events = EvidenceBundle.open(root, run_id).verify()
        self.assertEqual([e.observed_at.timestamp for e in events if e.event_type is EventType.RESOURCE_SAMPLE], [301])

    @unittest.skipUnless(sys.platform == "linux", "requires Linux process counters")
    def test_missing_time_namespace_never_causes_a_retry_or_a_legacy_record(self):
        calls = []

        def dispatch():
            calls.append(True)
            return 1, {"ok": False, "status": "failed"}

        with patch("chameleon.host_clock._open_proc_namespace", side_effect=OSError):
            with self.assertRaisesRegex(ConfigurationError, "unavailable before dispatch"):
                controller_usage.measure_controller(dispatch)
        self.assertFalse(calls)
        with patch.object(controller_usage.PidNamespace, "current", side_effect=OSError):
            with self.assertRaisesRegex(ConfigurationError, "unavailable before dispatch"):
                controller_usage.measure_controller(dispatch)
        self.assertFalse(calls)
        clock = controller_usage.ControllerClock.current()
        with patch.object(controller_usage.ControllerClock, "current", side_effect=[clock, OSError]):
            code, result = controller_usage.measure_controller(dispatch)
        self.assertEqual(calls, [True])
        self.assertEqual(result.pop("controller_usage"), {
            "schema_version": 3, "scope": "linux-controller-process", "status": "unavailable",
        })
        self.assertEqual((code, result), (1, {"ok": False, "status": "failed"}))

    @unittest.skipUnless(sys.platform == "linux", "requires Linux process counters")
    def test_zero_nic_publication_with_real_controller_counters(self):
        root = self._zero_nic(sample=True)
        manifest = self._measured(
            root, "network-smoke", "run", "--world", str(blackout_fixture.WORLD),
            "--operator-authorized", "--capture-resources", real_counters=True,
        )
        events = EvidenceBundle.open(root, manifest.run.experiment_id).verify()
        observed, = [event.observed_at.timestamp for event in events if event.event_type is EventType.RESOURCE_SAMPLE]
        report = json.loads((self.reports / f"{manifest.run.experiment_id}.json").read_bytes())
        counters = report["controller_usage"]
        self.assertEqual(counters["schema_version"], 3)
        pid = Path("/proc/thread-self/ns/pid").stat()
        namespace = Path("/proc/thread-self/ns/time").stat()
        observed_clock = {
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text("ascii").strip(),
            "time_namespace_device": namespace.st_dev,
            "time_namespace_inode": namespace.st_ino,
        }
        for side in ("start", "end"):
            self.assertEqual(counters[side]["clock"], observed_clock)
            self.assertEqual(counters[side]["pid_namespace"], {"device": pid.st_dev, "inode": pid.st_ino})
        self.assertLessEqual(counters["start"]["after_ns"], observed)
        self.assertLessEqual(observed, counters["end"]["before_ns"])
