# SPDX-License-Identifier: GPL-3.0-or-later
"""Paired session with scripted provider effects and durable local state."""

from base64 import b64decode
from contextlib import closing, nullcontext
from dataclasses import asdict, replace
from functools import partial
from hashlib import sha256
from pathlib import Path
from shutil import copytree
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from chameleon import controller, paired_network_smoke_backend as backend, paired_network_smoke_session as session
from chameleon import paired_startup_journals as startup_journals
from chameleon.config import ConfigurationError, decode_json_object
from chameleon.console_capture import ActiveConsolePrefix, CaptureEnd, ConsoleCaptureResult
from chameleon.controller import Budget, CleanupStatus, ContainmentRejected, EvidenceStatus, Outcome
from chameleon.evidence import EvidenceBundle
from chameleon.evidence_manifest import CoverageStatus, canonical_json
from chameleon.events import EventType, RawReference
from chameleon.host_clock import HostClock, HostClockSample
from chameleon.link_topology import LinkTopologyError
from chameleon.network_smoke_console_inspection import inspect_network_smoke_console
from chameleon.network_smoke_enrollment import NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256
from chameleon.network_smoke_store import NetworkSmokeEvidenceStore
from chameleon.paired_admission import PairedAdmissionError, PairedPausedObservation
from chameleon.paired_direct_logs import PairedDirectLogFacts
from chameleon.paired_domain_control import PairedAnalysisLab, PairedResumeAuthorization, PairedResumeRequest, PairedSimulatorLab
from chameleon.paired_host_admission import PairedHostAdmission
from chameleon.paired_launch import VerifiedPairedQualification
from chameleon.paired_network_smoke_evidence import (
    PAIRED_STARTUP_ARTIFACT, read_paired_host_admission, read_paired_network_smoke_provenance,
)
from chameleon.paired_resource_evidence import PAIRED_RESOURCE_COLLECTORS
from chameleon.paired_run_journal import PairedRunJournal
from chameleon.paired_startup import PairedStartupObservation
from chameleon.paired_startup_journals import verify_paired_startup_journals
from chameleon.replay import ReplayError
from chameleon.simulator_console import MAX_SIMULATOR_STARTUP_BYTES
from chameleon.simulator_link import LinkRole
from chameleon.simulator_paired_console import find_paired_simulator_readiness
from chameleon.simulator_paired_observation import PairedSimulatorStartupPoll
from chameleon.smoke_capture import Stream, decode_network_smoke_capture
from chameleon.smoke_journal import Mutation, ProcessGeneration, SmokeJournal
from chameleon.virtualization import PreflightError
from chameleon.worlds import load_world
from test_libvirt_control import POLICY as DISK_POLICY
from test_network_smoke_evidence import transcript
import test_paired_admission as fixture
from test_simulator_paired_console import link_frame, ready_frame


ANALYSIS = LinkRole.ANALYSIS
SIMULATOR = LinkRole.SIMULATOR


class _ScriptedRole:
    def __init__(self, scenario, lab, journal, require_mutation):
        self.scenario, self.lab, self.journal = scenario, lab, journal
        self.require_mutation = require_mutation
        self.admitted = None
        self.executable = None

    @property
    def role(self):
        return self.lab.role

    @property
    def state(self):
        return self.scenario.states[self.role]

    def _mutate(self, budget, operation, state):
        budget.check()
        self.require_mutation(self.role, budget.run_id, operation)
        intent = self.journal.begin(budget.run_id, operation)
        step = (self.role, operation)
        self.scenario.mutations.append(step)
        self.scenario.states[self.role] = state
        if step == self.scenario.lost:
            raise TimeoutError("scripted loss of the provider acknowledgement")
        self.journal.acknowledge(intent)

    def verify_idle(self, budget):
        budget.check()
        return self.state == "blank"

    def restore(self, budget):
        self.scenario.assertEqual(self.state, "blank")
        self.journal.bind_host_boot(budget.run_id, self.lab.topology.namespace.boot_id)
        self._mutate(budget, Mutation.RESTORE, "blank")

    def prepare_start(self, budget, *, provider):
        scenario = self.scenario
        scenario.assertEqual((self.state, provider), ("blank", scenario.fixture.provider))
        paused = scenario.paused[self.role]
        enrolled = paused.enrollment
        definition = Mutation.DEFINE_NETWORK_SMOKE if self.role is ANALYSIS else Mutation.DEFINE_SIMULATOR_PROBE
        self.journal.enroll(budget.run_id, output=enrolled.output_identity, directory=paused.directory_identity)
        self._mutate(budget, definition, "defined")
        self.journal.pin_definition(budget.run_id, enrolled.inactive_sha256)
        self._mutate(budget, Mutation.START_PAUSED, "paused")
        self.journal.pin_process(budget.run_id, ProcessGeneration(paused.active.active_id, paused.qemu.pid, paused.qemu.start_ticks))
        self.executable = scenario.writers[self.role][0].executable
        return paused

    def _require_started_qemu(self, executable):
        self.scenario.executable_checks.append(self.role)
        if self.executable is None or executable != self.executable:
            raise ContainmentRejected("The scripted mapped QEMU executable differs from the verified file")

    def resume(self, budget, paused, *, authorize):
        scenario = self.scenario
        scenario.assertEqual((self.state, paused), ("paused", scenario.paused[self.role]))
        serial, diagnostics = scenario.writers[self.role]
        request = PairedResumeRequest(budget.run_id, self.role, self.lab.deployment_sha256, paused, serial, diagnostics)
        scenario.assertEqual(authorize(request, budget), PairedResumeAuthorization(request))
        if self.role is ANALYSIS and scenario.cancel_analysis_before_intent:
            budget.cancellation.set()
        self._mutate(budget, Mutation.RESUME, "running")
        self.admitted = paused
        if self.role is ANALYSIS and scenario.cancel_analysis_after_ack:
            budget.cancellation.set()
        budget.check()

    def wait_for_shutdown(self, budget, paused):
        budget.check()
        self.scenario.assertEqual((self.role, self.state, self.admitted), (ANALYSIS, "running", paused))
        self.scenario.states[self.role] = "off"
        return True

    def has_admitted_resume(self, run_id, paused):
        self.scenario.capture_checks.append((self.role, run_id))
        return self.admitted == paused and self.journal.acknowledged(run_id, Mutation.RESUME)

    def capture_admitted(self, budget, paused):
        budget.check()
        self.scenario.assertEqual((self.role, self.state, self.admitted), (ANALYSIS, "off", paused))
        self.scenario.captures.append(budget.run_id)
        raw, _, _ = transcript(0)
        return ConsoleCaptureResult(raw, CaptureEnd.EOF, len(raw), paused.enrollment.output_identity)

    def stop(self, budget):
        self.journal.require_settled()
        if self.state in ("paused", "running"):
            self._mutate(budget, Mutation.STOP, "off")

    def reset(self, budget):
        self.journal.require_settled()
        self.scenario.assertIn(self.state, ("off", "blank", "defined"))
        if self.state != "blank":
            self._mutate(budget, Mutation.DEFINE_BLANK, "blank")
        if not self.journal.acknowledged(budget.run_id, Mutation.RESET):
            self._mutate(budget, Mutation.RESET, "blank")


class PairedNetworkSmokeBackendTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixture.PairedAdmissionTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        pair = self.fixture
        self.paused = {ANALYSIS: pair.a_paused, SIMULATOR: pair.s_paused}
        self.writers = {ANALYSIS: (pair.a_console, pair.diag(pair.a_paused.qemu, pair.a_console.executable,
                        directory=pair.provider.endpoint.diagnostics_storage.directory_identity, mount_id=33)),
                        SIMULATOR: (pair.s_console, pair.diag(pair.s_paused.qemu, pair.s_console.executable,
                        directory=pair.provider.endpoint.diagnostics_storage.directory_identity, mount_id=33))}
        self.logs = PairedDirectLogFacts(pair.provider, self.writers[ANALYSIS][0], self.writers[SIMULATOR][0],
                                         self.writers[ANALYSIS][1], self.writers[SIMULATOR][1])
        self.run_id = pair.analysis.run_id
        a, s = pair.analysis, pair.simulator
        settings = dict(topology=a.topology, log=pair.policy, deployment_sha256="e" * 64)
        analysis = PairedAnalysisLab(
            **settings, lab_id="analysis", binding=a.binding, storage=self.disk(a.binding, 14), baseline_xml=a.baseline_xml,
            boot=a.boot_policy, qemu=a.qemu_policy, peer_boot=s.boot_policy, image=a.image, peer_enrollment=a.peer_enrollment,
        )
        simulator = PairedSimulatorLab(
            **settings, lab_id="simulator", binding=s.binding, storage=self.disk(s.binding, 15), baseline_xml=s.baseline_xml,
            boot=s.boot_policy, qemu=s.qemu_policy, peer_boot=a.boot_policy, image=s.image, peer_enrollment=s.peer_enrollment,
            simulator_boot=s.simulator_boot,
        )
        self.lab = backend.PairedNetworkSmokeLab(lab_id="paired-smoke", analysis=analysis, simulator=simulator, view=fixture._VIEW)
        self.states = {ANALYSIS: "blank", SIMULATOR: "blank"}
        self.roles, self.mutations, self.captures, self.capture_checks, self.startup_checks = {}, [], [], [], []
        self.executable_checks = []
        self.lost = None
        self.cancel_analysis_before_intent = False
        self.cancel_analysis_after_ack = False
        boot, peer = s.simulator_boot, s.peer_enrollment
        self.prefix = b"isolated fixture boot\n" + link_frame(boot=boot, peer=peer) + ready_frame(boot=boot)
        self.ready = find_paired_simulator_readiness(self.prefix, boot=boot, peer=peer)
        self.assertIsNotNone(self.ready)
        # A short base also keeps the nested evidence publication paths within
        # the legacy Windows path limit in the portable suite.
        windows_base = Path(__file__).resolve().parents[1] if sys.platform == "win32" else None
        self.root = Path(self.enterContext(TemporaryDirectory(prefix=".paired-test-", dir=windows_base))).resolve()
        self.evidence = self.root / "evidence"
        # Exercise real Windows- or Linux-local SQLite and evidence. Only the
        # Linux-specific path anchors and provider boundary are scripted here.
        self.enterContext(patch.object(controller, "uuid4", return_value=UUID(self.run_id)))
        self.enterContext(patch.object(session, "_require_linux"))
        self.enterContext(patch.object(session, "_private_path", side_effect=lambda path, _: path))
        self.registration = self.enterContext(patch.object(session, "register_paired_state"))
        self.enterContext(patch.object(session, "_state_bootstrap_lock", return_value=nullcontext(31)))
        self.bootstrap_phase = None
        self.bootstrap = self.enterContext(patch.object(session, "paired_lifecycle_bootstrap", side_effect=self.lifecycle_bootstrap))
        self.enterContext(patch.object(session, "_entry_if_present", side_effect=self.state_entry))
        self.serial_directories = self.enterContext(patch.object(backend, "inspect_smoke_console_directory"))
        self.enterContext(patch.object(session, "os", SimpleNamespace(
            geteuid=lambda: 1000, mkdir=self.mkdir_evidence, fsync=lambda fd: self.assertEqual(fd, 31),
        )))
        original_lstat = type(self.root).lstat
        self.enterContext(patch.object(type(self.root), "lstat", new=lambda path, *args, **kw: (
            self.private_stat(original_lstat(path, *args, **kw)) if path == self.root else original_lstat(path, *args, **kw)
        )))
        check_evidence_directory = session._require_local_evidence_directory

        def check_scripted_owner(info, identity, account):
            observed = self.private_stat(info)
            if sys.platform != "win32":
                observed.st_mode = info.st_mode
            observed.st_file_attributes = getattr(info, "st_file_attributes", 0)
            check_evidence_directory(observed, identity, account)

        # Keep the scripted operator UID out of real evidence publication stats.
        self.enterContext(patch.object(session, "_require_local_evidence_directory", side_effect=check_scripted_owner))
        self.enterContext(patch.object(session, "PairedDomainControl", side_effect=self.role_control))
        self.enterContext(patch.object(session, "PairedNetworkSmokeBackend", new=partial(
            backend.PairedNetworkSmokeBackend, runner=self.read_provider,
        )))
        self.enterContext(patch.object(backend, "inspect_paired_direct_provider", return_value=pair.provider))
        self.reset_link = fixture.host_facts(240, 265, attached=False)
        self.clock = HostClock(self.lab.analysis.topology.namespace.boot_id, 4, 12345)
        self.historical_start = None
        read_start = PairedRunJournal.before_start

        def lookup(journal, run_id):
            if self.historical_start is not None and run_id == self.historical_start.run_id:
                return self.historical_start
            return read_start(journal, run_id)

        self.enterContext(patch.object(PairedRunJournal, "before_start", lookup))
        self.qualification = self.enterContext(patch.object(
            session, "verify_launch_qualification", side_effect=self.scripted_qualification,
        ))
        self.clock_read = self.enterContext(patch.object(HostClockSample, "current", side_effect=self.sample_clock))
        self.enterContext(patch.object(backend, "inspect_connected_link_before_capture", side_effect=self.idle_link))
        self.enterContext(patch.object(backend, "observe_paused_pair", side_effect=self.observe_pair))
        self.enterContext(patch.object(backend, "observe_paired_startup", side_effect=self.observe_startup))

    @staticmethod
    def disk(binding, inode):
        return replace(DISK_POLICY, lab_binding_sha256=binding.sha256, filesystem_device=14, inode=inode)

    @staticmethod
    def private_stat(info):
        permissions = 0o700 if stat.S_ISDIR(info.st_mode) else 0o600
        return SimpleNamespace(st_mode=stat.S_IFMT(info.st_mode) | permissions, st_dev=info.st_dev, st_ino=info.st_ino,
                               st_uid=1000, st_nlink=info.st_nlink)

    def state_entry(self, name, fd):
        self.assertEqual(fd, 31)
        try:
            return self.private_stat((self.root / name).lstat())
        except FileNotFoundError:
            return None

    def lifecycle_bootstrap(self, enrollment, state, identity, fd, *, phase=None):
        self.assertEqual((enrollment, state, identity.inode, fd), (self.lab.enrollment, self.root, self.root.stat().st_ino, 31))
        if phase is not None:
            self.bootstrap_phase = phase
        return self.bootstrap_phase

    def mkdir_evidence(self, name, *, mode, dir_fd):
        self.assertEqual((name, mode, dir_fd), ("evidence", 0o700, 31))
        (self.root / name).mkdir(mode=mode)

    def role_control(self, lab, journal, *, operator_authorized, require_mutation):
        self.assertIs(operator_authorized, True)
        role = _ScriptedRole(self, lab, journal, require_mutation)
        self.roles[lab.role] = role
        return role

    def read_provider(self, argv, _limit, budget):
        self.assertEqual(argv, ("/usr/bin/virsh", "--connect", self.lab.analysis.log.provider.uri, "--readonly",
                                "--no-pkttyagent", "--quiet", "list", "--all", "--uuid"))
        self.assertEqual(budget.run_id, self.run_id)
        return self.fixture.inventory

    def scripted_qualification(self, lab, state, _inputs):
        # This provider fixture models the historical interval separately from
        # the current controller run. The journal suite checks the original files.
        ids = tuple(f"{i:032x}" for i in (101, 102, 103))
        before = backend.PairedBeforeStart.from_observations(
            ids[1], deployment_sha256=lab.sha256, provider=self.fixture.provider,
            link=replace(self.fixture.before, run_id=ids[1]),
            boot=lab.simulator.simulator_boot, peer=lab.simulator.peer_enrollment,
        )
        self.historical_start = before
        return VerifiedPairedQualification(
            before, HostClockSample(self.clock, 1), ids,
            before_report_sha256="1" * 64, paused_report_sha256="2" * 64,
            after_report_sha256="3" * 64, ruleset_sha256="4" * 64,
        )

    def sample_clock(self, boot_id):
        self.assertEqual(boot_id, self.clock.boot_id)
        if self.qualification.called:
            return HostClockSample(self.clock, 100_000_000_000)
        if self.clock_read.call_count == 1:
            return HostClockSample(self.clock, self.fixture.before.tap_channels.before.analysis.observed_at_ns - 1)
        return HostClockSample(self.clock, self.reset_link.topology.after_ns + 1)

    def idle_link(self, policy, view, budget, *, taps_attached, operator_authorized):
        self.assertIs(taps_attached, False)
        self.assertIs(operator_authorized, True)
        if self.roles[SIMULATOR].journal.acknowledged(budget.run_id, Mutation.RESET):
            return self.reset_link
        return self.fixture.before

    def observe_pair(self, policy, provider, view, analysis, simulator, before, budget, **_options):
        self.assertEqual((policy, provider, view, analysis, simulator, before, budget.run_id), (
            self.fixture.policy, self.fixture.provider, self.lab.view, self.fixture.analysis, self.fixture.simulator,
            self.fixture.before, self.run_id,
        ))
        self.assertEqual(self.states, {ANALYSIS: "paused", SIMULATOR: "paused"})
        return PairedPausedObservation(self.run_id, self.fixture.a_paused, self.fixture.s_paused, self.logs, before, self.fixture.after)

    def observe_startup(self, _policy, paused, _view, budget, *, first=None, **_options):
        self.assertEqual((self.states, budget.run_id), ({ANALYSIS: "paused", SIMULATOR: "running"}, self.run_id))
        self.assertTrue(self.roles[SIMULATOR].journal.acknowledged(self.run_id, Mutation.RESUME))
        self.assertFalse(self.roles[ANALYSIS].journal.acknowledged(self.run_id, Mutation.RESUME))
        prefix = ActiveConsolePrefix(paused.simulator.enrollment.output_identity, len(self.prefix), self.prefix)
        poll = PairedSimulatorStartupPoll(paused.simulator, prefix, self.ready)
        observed = PairedStartupObservation(paused, poll, *self.writers[SIMULATOR], fixture.host_facts(190, 210))
        if first is not None:
            self.assertEqual(first, observed)
        self.startup_checks.append(first is not None)
        return observed

    def session(self):
        return session.PairedNetworkSmokeSession(self.lab, self.root, operator_authorized=True)

    def next_run(self, *, run_id="2" * 32, reused_definitions=None, reused_generation=None, start_offset=100):
        # Rebind the scripted provider's console paths and domain definitions. Both
        # sessions use the original state, enrollment, controller and role journals.
        scenario = self
        pair = scenario.fixture
        previous = scenario.run_id
        scenario.run_id = run_id
        self.enterContext(patch.object(controller, "uuid4", return_value=UUID(run_id)))
        self.enterContext(patch.object(fixture, "_RUN", run_id))
        pair.before, pair.after = fixture.host_facts(100, 120, attached=False), fixture.host_facts(140, 170)
        scenario.reset_link = fixture.host_facts(240, 265, attached=False)

        def rebind(xml):
            return xml.replace(previous.encode(), run_id.encode())

        for role, inactive, active in (
            (ANALYSIS, fixture.a._INACTIVE, fixture.a._ACTIVE),
            (SIMULATOR, fixture.s.INACTIVE, fixture.s.ACTIVE),
        ):
            paused = scenario.paused[role]
            output = paused.enrollment.output_identity
            definition = (reused_definitions or {}).get(role, rebind(inactive))
            enrolled = replace(
                paused.enrollment, run_id=run_id, inactive_sha256=sha256(definition).hexdigest(),
                output_path=paused.enrollment.output_path.replace(previous, run_id),
                output_identity=replace(output, inode=output.inode + 100),
            )
            projection = replace(
                paused.active, domain_xml_sha256=sha256(rebind(active)).hexdigest(),
                domain_without_interface=rebind(paused.active.domain_without_interface),
            )
            process = paused.qemu
            arguments = replace(process.link.arguments, domain_xml_sha256=projection.domain_xml_sha256)
            # A reused simulator still requires an earlier or simultaneous analysis start.
            simultaneous = reused_generation is SIMULATOR and role is ANALYSIS
            tick_delta = start_offset if role is ANALYSIS else 100
            if role is reused_generation or simultaneous:
                tick_delta = 0
            pid_delta = 1000 if tick_delta == 0 and role is not reused_generation else 0
            runtime = replace(
                process, pid=process.pid + pid_delta, start_ticks=process.start_ticks + tick_delta,
                link=replace(process.link, arguments=arguments),
                threads=tuple(replace(thread, tid=thread.tid + pid_delta, start_ticks=thread.start_ticks + tick_delta)
                              for thread in process.threads),
            )
            serial, diagnostics = scenario.writers[role]
            serial = replace(serial, run_id=run_id, runtime=runtime, output=enrolled.output_identity)
            diagnostics = replace(diagnostics, run_id=run_id, runtime=runtime)
            paused = replace(paused, enrollment=enrolled, active=projection)
            if role is ANALYSIS:
                serial = replace(serial, active_xml_sha256=projection.domain_xml_sha256)
                paused = replace(paused, attachment=replace(paused.attachment, run_id=run_id, runtime=runtime))
                pair.analysis, pair.a_paused = enrolled, paused
            else:
                paused = replace(paused, qemu=runtime)
                pair.simulator, pair.s_paused = enrolled, paused
            scenario.writers[role] = serial, diagnostics
            scenario.paused[role] = paused
        analysis, simulator = scenario.writers[ANALYSIS], scenario.writers[SIMULATOR]
        scenario.logs = PairedDirectLogFacts(pair.provider, analysis[0], simulator[0], analysis[1], simulator[1])

    def repin_hotplug_baseline(self, role):
        selected = getattr(self.lab, role.value)
        xml = selected.baseline_xml.replace(b"hotplug='off'", b"hotplug='on'", 1)
        self.assertNotEqual(xml, selected.baseline_xml)
        snapshot = fixture.a._ARGUMENTS["snapshot_xml"] if role is ANALYSIS else fixture.s.SNAPSHOT
        self.assertIn(selected.baseline_xml, snapshot)
        snapshot = snapshot.replace(selected.baseline_xml, xml, 1)
        binding = replace(selected.binding, domain_xml_sha256=sha256(xml).hexdigest(),
                          snapshot_xml_sha256=sha256(snapshot).hexdigest())
        storage = replace(selected.storage, lab_binding_sha256=binding.sha256)
        return replace(self.lab, **{role.value: replace(selected, binding=binding, storage=storage, baseline_xml=xml)})

    def measurement_lab(self):
        analysis = self.lab.analysis
        image = replace(analysis.image, fixture_sha256=NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256)
        return replace(self.lab, analysis=replace(analysis, image=image))

    def bundle(self):
        bundle = EvidenceBundle.open(self.evidence, self.run_id)
        self.assertEqual(read_paired_network_smoke_provenance(bundle), self.lab.provenance)
        artifact = next(item for item in bundle.manifest.artifacts if item.artifact_id == PAIRED_STARTUP_ARTIFACT)
        self.assertEqual(bundle.inspect(RawReference(artifact.artifact_id, 0, artifact.size_bytes)), self.prefix)
        return bundle

    def assert_retained_host_admission(self, bundle, *, capture_scope=None):
        journal = PairedRunJournal(
            self.root / session._PAIRED_RUN_DB, deployment_sha256=self.lab.sha256,
            analysis=self.roles[ANALYSIS].journal, simulator=self.roles[SIMULATOR].journal,
            provider_generation=(self.lab.analysis.log.provider.daemon.pid, self.lab.analysis.log.provider.daemon.start_ticks),
        )
        before = journal.before_start(self.run_id)
        ready = journal.simulator_readiness(self.run_id, boot=self.lab.simulator.simulator_boot,
                                           peer=self.lab.simulator.peer_enrollment)
        self.assertIsNotNone(before)
        self.assertIsNotNone(ready)
        observed = read_paired_host_admission(bundle, self.lab.provenance)
        resources = any(item.id in dict(bundle.manifest.run.collectors) for item in PAIRED_RESOURCE_COLLECTORS)
        self.assertEqual(observed, PairedHostAdmission.from_journal(
            before, ready, capture_scope=capture_scope, retain_role_identities=resources,
        ))
        self.assertEqual(observed.before_start, before)
        self.assertEqual(before.provider_sha256, sha256(canonical_json(asdict(self.fixture.provider))).hexdigest())
        self.assertEqual(before.link_sha256, sha256(canonical_json(asdict(self.fixture.before))).hexdigest())
        wire = observed.to_dict()
        self.assertEqual(wire["readiness_sha256"], ready.sha256)
        for name, role in (("analysis", ANALYSIS), ("simulator", SIMULATOR)):
            identity = self.roles[role].journal.identity(self.run_id)
            self.assertEqual(wire[name + "_identity_sha256"], sha256(canonical_json(asdict(identity))).hexdigest())

    def prepare_paused_qualification(self):
        a, s = self.lab.analysis, self.lab.simulator
        analysis = SmokeJournal(self.root / "qualify-analysis.sqlite3", deployment_sha256=a.sha256)
        simulator = SmokeJournal(self.root / "qualify-simulator.sqlite3", deployment_sha256=s.sha256)
        journal = PairedRunJournal(
            self.root / "qualify-pair.sqlite3", deployment_sha256=self.lab.sha256, analysis=analysis, simulator=simulator,
            provider_generation=(a.log.provider.daemon.pid, a.log.provider.daemon.start_ticks),
        )
        evidence = Mock(spec=NetworkSmokeEvidenceStore)
        controller_backend = backend.PairedNetworkSmokeBackend(
            self.lab, self.role_control(a, analysis, operator_authorized=True, require_mutation=journal.require_mutation),
            self.role_control(s, simulator, operator_authorized=True, require_mutation=journal.require_mutation),
            journal, evidence, operator_authorized=True, runner=self.read_provider,
        )
        budget = Budget(self.run_id, monotonic() + 10)
        controller_backend.restore(self.lab.run_spec, budget)
        return controller_backend, journal, evidence, budget

    def assert_still_paused_without_capture(self, evidence):
        self.assertEqual(self.states, {ANALYSIS: "paused", SIMULATOR: "paused"})
        self.assertEqual(self.mutations, [
            (ANALYSIS, Mutation.RESTORE), (SIMULATOR, Mutation.RESTORE),
            (ANALYSIS, Mutation.DEFINE_NETWORK_SMOKE), (ANALYSIS, Mutation.START_PAUSED),
            (SIMULATOR, Mutation.DEFINE_SIMULATOR_PROBE), (SIMULATOR, Mutation.START_PAUSED),
        ])
        self.assertEqual((self.startup_checks, self.captures, self.capture_checks, evidence.mock_calls), ([], [], [], []))

    def test_measurement_run_spec_requires_simulated_dns(self):
        world = load_world(Path(__file__).resolve().parents[1] / "examples" / "custom.v1.json")
        self.assertEqual(backend.paired_network_smoke_run_spec(world).world_sha256, world.sha256)
        with self.assertRaisesRegex(ConfigurationError, "requires an enabled DNS simulator"):
            backend.paired_network_smoke_run_spec(world, fixture_sha256=NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256)
        self.assertEqual(self.measurement_lab().run_spec.fixture_sha256, NETWORK_SMOKE_MEASUREMENT_FIXTURE_SHA256)

    def test_measurement_execution_rejects_missing_or_combined_capture_before_state_access(self):
        lab = self.measurement_lab()
        with (
            patch.object(session.PairedNetworkSmokeSession, "_state_identity") as state,
            patch.object(EvidenceBundle, "open") as bundle,
        ):
            for capture_dns, capture_tcp in ((False, False), (True, True)):
                with self.subTest(capture_dns=capture_dns, capture_tcp=capture_tcp):
                    operation = session.PairedNetworkSmokeSession(lab, self.root, operator_authorized=True,
                                                                  capture_dns=capture_dns, capture_tcp=capture_tcp)
                    with self.assertRaisesRegex(ConfigurationError, "--capture-dns without --capture-tcp"):
                        operation.run()
                    with self.assertRaisesRegex(ConfigurationError, "--capture-dns without --capture-tcp"):
                        operation.replay(self.run_id)
        state.assert_not_called()
        bundle.assert_not_called()
        self.registration.assert_not_called()
        self.bootstrap.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.mutations, [])

    def test_measurement_pause_and_recovery_keep_the_no_collector_session(self):
        lab = self.measurement_lab()
        maintenance = session.PairedNetworkSmokeSession(lab, self.root, operator_authorized=True)
        with patch.object(session.PairedNetworkSmokeSession, "_controller") as controller_factory:
            controller_backend = controller_factory.return_value
            self.assertIs(maintenance.qualify_paused(), controller_backend.qualify_paused.return_value)
            controller_factory.assert_called_once_with(allow_new=True, paused_only=True)
            controller_backend.qualify_paused.assert_called_once_with(lab.run_spec, cancellation=None)
            controller_factory.reset_mock()
            self.assertIs(maintenance.recover(), controller_backend.recover.return_value)
            controller_factory.assert_called_once_with(allow_new=False)
            controller_backend.recover.assert_called_once_with(expected_spec=lab.run_spec)

    def test_measurement_backend_passes_only_the_enrolled_dns_scope_for_packet_capture(self):
        lab = self.measurement_lab()
        analysis = SimpleNamespace(lab=lab.analysis)
        simulator = SimpleNamespace(lab=lab.simulator)
        evidence = Mock(spec=NetworkSmokeEvidenceStore)
        budget = Budget(self.run_id, monotonic() + 10)
        for capture_dns, capture_tcp in ((False, False), (True, True), (True, False)):
            with self.subTest(capture_dns=capture_dns, capture_tcp=capture_tcp):
                controller_backend = backend.PairedNetworkSmokeBackend(
                    lab, analysis, simulator, Mock(), evidence, operator_authorized=True, capture_dns=capture_dns,
                    capture_tcp=capture_tcp, capture_resources=True,
                )
                if not capture_dns or capture_tcp:
                    with self.assertRaises(ConfigurationError):
                        controller_backend.prepare_collection(lab.run_spec, budget)
                    evidence.reserve.assert_not_called()
                else:
                    controller_backend.prepare_collection(lab.run_spec, budget)
        evidence.reserve.assert_called_once()
        selected = evidence.reserve.call_args.kwargs
        self.assertEqual(selected["dns_scope"], (lab.analysis.topology.namespace, lab.analysis.topology.analysis_ifindex))
        self.assertIs(selected["include_tcp"], False)
        self.assertIs(selected["capture_resources"], True)

    def test_qualified_host_requires_original_journal_clock_order_and_fresh_run(self):
        launch = self.scripted_qualification(self.lab, self.root, None)
        probe, _, _, budget = self.prepare_paused_qualification()
        provider, link = self.fixture.provider, self.fixture.before
        probe._launch = launch
        self.clock_read.side_effect = None
        self.clock_read.return_value = HostClockSample(self.clock, link.topology.after_ns)
        probe._require_qualified_host(provider, link, budget)
        for changed in (
            replace(launch, run_ids=(self.run_id, *launch.run_ids[1:])),
            replace(launch, finished=HostClockSample(self.clock, link.tap_channels.before.analysis.observed_at_ns)),
            replace(launch, finished=HostClockSample(replace(self.clock, time_namespace_inode=23456), 1)),
            replace(launch, before=replace(launch.before, provider_sha256="0" * 64)),
            None,
        ):
            probe._launch = changed
            with self.subTest(launch=changed), self.assertRaises(ContainmentRejected):
                probe._require_qualified_host(provider, link, budget)
        probe._launch = launch
        self.clock_read.return_value = HostClockSample(self.clock, link.topology.after_ns - 1)
        with self.assertRaisesRegex(ContainmentRejected, "same host clock"):
            probe._require_qualified_host(provider, link, budget)
        self.clock_read.side_effect = ConfigurationError("clock unavailable")
        with self.assertRaisesRegex(ContainmentRejected, "Cannot verify"):
            probe._require_qualified_host(provider, link, budget)

    def test_host_policy_changed_just_before_start_refuses_both_guests_and_resets(self):
        original = self.fixture.before
        changed = replace(original, ruleset_generation=original.ruleset_generation + 1)
        with patch.object(backend, "inspect_connected_link_before_capture", side_effect=[
            original, original, changed, self.reset_link,
        ]):
            record = self.session().run()
        self.assertEqual((record.outcome, record.cleanup), (Outcome.REJECTED, CleanupStatus.VERIFIED))
        self.assertFalse(any(op in (Mutation.START_PAUSED, Mutation.RESUME) for _, op in self.mutations))
        self.assertEqual([role for role, op in self.mutations if op == Mutation.RESET], [ANALYSIS, SIMULATOR])

    def test_qualification_returns_path_free_host_facts_without_resuming_or_collecting(self):
        controller_backend, journal, evidence, budget = self.prepare_paused_qualification()
        report = controller_backend.qualify_paused(self.lab.run_spec, budget)
        before = journal.before_start(self.run_id)
        identity_digests = {
            role: sha256(canonical_json(asdict(self.roles[role].journal.identity(self.run_id)))).hexdigest()
            for role in (ANALYSIS, SIMULATOR)
        }
        self.assertEqual(report, {
            "schema_version": 4, "scope": "paired-paused-qualification", "run_id": self.run_id,
            "clock_before": asdict(HostClockSample(self.clock, self.fixture.before.tap_channels.before.analysis.observed_at_ns - 1)),
            "link_enrollment": {
                "schema_version": 1, "topology": asdict(self.lab.analysis.topology),
                "sysfs_view": {key: value for key, value in asdict(self.lab.view).items() if key != "namespace"},
            },
            "before_start_link": decode_json_object(canonical_json(asdict(self.fixture.before))),
            "paused_link": decode_json_object(canonical_json(asdict(self.fixture.after))),
            "deployment_sha256": self.lab.sha256, "world_sha256": self.lab.world.sha256,
            "before_start_sha256": before.sha256,
            "provider_sha256": sha256(canonical_json(asdict(self.fixture.provider))).hexdigest(),
            "link_sha256": sha256(canonical_json(asdict(self.fixture.before))).hexdigest(),
            "paused_link_sha256": sha256(canonical_json(asdict(self.fixture.after))).hexdigest(),
            "roles": {
                role.value: {"domain_uuid": paused.enrollment.binding.domain_uuid, "state": "paused", "tap_verified": True,
                             "serial_writer_verified": True, "diagnostic_writer_verified": True,
                             "identity_sha256": identity_digests[role]}
                for role, paused in self.paused.items()
            },
        })
        self.assert_still_paused_without_capture(evidence)
        self.assertEqual(self.executable_checks, [ANALYSIS, SIMULATOR])

    def test_cleanup_report_uses_only_the_final_verified_link_for_the_same_run(self):
        observer, _, _, budget = self.prepare_paused_qualification()
        spec = self.lab.run_spec
        observer.qualify_paused(spec, budget)
        with self.assertRaises(ContainmentRejected):
            observer.paused_cleanup_report(spec, budget)
        observer.stop(spec, budget)
        observer.reset(spec, budget)
        with self.assertRaises(ContainmentRejected):
            observer.paused_cleanup_report(spec, budget)
        self.assertTrue(observer.verify_idle(budget))
        with self.assertRaises(ContainmentRejected):
            observer.paused_cleanup_report(spec, replace(budget, run_id="f" * 32))
        with patch.object(backend, "inspect_connected_link_before_capture", side_effect=AssertionError("unexpected read")):
            observed = observer.paused_cleanup_report(spec, budget)
        self.assertEqual(observed["clock_after"], asdict(HostClockSample(self.clock, self.reset_link.topology.after_ns + 1)))
        self.assertEqual(observed["link"], decode_json_object(canonical_json(asdict(self.reset_link))))
        self.assertEqual(observed["link_sha256"], sha256(canonical_json(asdict(self.reset_link))).hexdigest())
        with patch.object(backend, "inspect_connected_link_before_capture", side_effect=LinkTopologyError):
            with self.assertRaises(LinkTopologyError):
                observer.verify_idle(budget)
        with self.assertRaises(ContainmentRejected):
            observer.paused_cleanup_report(spec, budget)

    def test_time_namespace_collision_prevents_both_paused_starts(self):
        net = self.lab.analysis.topology.namespace
        self.clock = replace(self.clock, time_namespace_device=net.device, time_namespace_inode=net.inode)
        record, report = self.session().qualify_paused()
        self.assertIsNone(report)
        self.assertEqual((record.outcome, record.cleanup, record.pending), (Outcome.REJECTED, CleanupStatus.VERIFIED, False))
        self.assertFalse(any(operation in (Mutation.START_PAUSED, Mutation.RESUME) for _, operation in self.mutations))
        self.assertEqual(self.states, {ANALYSIS: "blank", SIMULATOR: "blank"})

    def test_link_before_the_initial_clock_reading_refuses_both_paused_starts(self):
        stale = self.fixture.before.tap_channels.before.analysis.observed_at_ns
        self.clock_read.side_effect = [HostClockSample(self.clock, stale + 1)]
        record, report = self.session().qualify_paused()
        self.assertIsNone(report)
        self.assertEqual((record.outcome, record.cleanup, record.pending), (Outcome.REJECTED, CleanupStatus.VERIFIED, False))
        self.assertFalse(any(operation in (Mutation.START_PAUSED, Mutation.RESUME) for _, operation in self.mutations))
        self.assertEqual(self.states, {ANALYSIS: "blank", SIMULATOR: "blank"})

    def test_changed_clock_after_reset_withholds_the_receipt_without_repeating_cleanup(self):
        changed = replace(self.clock, time_namespace_inode=self.clock.time_namespace_inode + 1)
        self.clock_read.side_effect = [
            HostClockSample(self.clock, self.fixture.before.tap_channels.before.analysis.observed_at_ns),
            HostClockSample(changed, self.reset_link.topology.after_ns),
        ]
        record, report = self.session().qualify_paused()
        self.assertIsNone(report)
        self.assertEqual((record.outcome, record.cleanup, record.pending), (Outcome.REJECTED, CleanupStatus.VERIFIED, False))
        self.assertEqual(self.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        for role in (ANALYSIS, SIMULATOR):
            self.assertEqual(self.mutations.count((role, Mutation.RESET)), 1)
        with closing(sqlite3.connect(self.root / session._CONTROLLER_DB)) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM paused_reports WHERE run_id = ?", (self.run_id,)).fetchone())

    def test_pre_start_sample_reused_after_reset_quarantines_without_publishing_a_report(self):
        self.reset_link = self.fixture.before
        record, report = self.session().qualify_paused()
        self.assertIsNone(report)
        self.assertEqual((record.outcome, record.cleanup, record.pending), (Outcome.FAILED, CleanupStatus.FAILED, True))
        self.assertFalse(any(operation is Mutation.RESUME for _, operation in self.mutations))
        self.assertEqual(self.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        self.reset_link = fixture.host_facts(290, 310, attached=False)
        recovered = self.session().recover()
        self.assertEqual((recovered.run_id, recovered.cleanup, recovered.pending), (self.run_id, CleanupStatus.VERIFIED, False))
        with closing(sqlite3.connect(self.root / session._CONTROLLER_DB)) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM paused_reports WHERE run_id = ?", (self.run_id,)).fetchone())

    def test_qualification_refuses_a_changed_paused_generation_without_resuming(self):
        controller_backend, _, evidence, budget = self.prepare_paused_qualification()

        def changed_analysis(*args, **kwargs):
            observed = self.observe_pair(*args, **kwargs)
            runtime = replace(observed.analysis.qemu, start_ticks=observed.analysis.qemu.start_ticks + 1)
            attachment = replace(observed.analysis.attachment, runtime=runtime)
            return replace(observed, analysis=replace(observed.analysis, attachment=attachment))

        with patch.object(backend, "observe_paused_pair", side_effect=changed_analysis):
            with self.assertRaisesRegex(ContainmentRejected, "changed after its role-specific paused start"):
                controller_backend.qualify_paused(self.lab.run_spec, budget)
        self.assert_still_paused_without_capture(evidence)

    def test_qualification_does_not_publish_when_durable_generation_differs_from_paused_facts(self):
        def change_durable_simulator(*args, **kwargs):
            observed = self.observe_pair(*args, **kwargs)
            ticks = str(observed.simulator.qemu.start_ticks + 1)
            with closing(sqlite3.connect(self.root / session._SIMULATOR_DB)) as db, db:
                changed = db.execute("UPDATE enrollments SET start_ticks = ? WHERE run_id = ?", (ticks, self.run_id))
                self.assertEqual(changed.rowcount, 1)
            return observed

        with patch.object(backend, "observe_paused_pair", side_effect=change_durable_simulator) as observe:
            record, report = self.session().qualify_paused()
        observe.assert_called_once()
        self.assertEqual((record.outcome, record.cleanup, record.evidence),
                         (Outcome.REJECTED, CleanupStatus.VERIFIED, EvidenceStatus.UNAVAILABLE))
        self.assertIsNone(report)
        self.assertFalse(record.pending)
        self.assertEqual(self.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        self.assertFalse(any(operation is Mutation.RESUME for _, operation in self.mutations))
        self.assertEqual((self.captures, self.capture_checks, self.startup_checks, list(self.evidence.iterdir())),
                         ([], [], [], []))
        with closing(sqlite3.connect(self.root / session._CONTROLLER_DB)) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM paused_reports WHERE run_id = ?", (self.run_id,)).fetchone())
            self.assertEqual(db.execute(
                "SELECT phase, error FROM events WHERE run_id = ? AND error IS NOT NULL", (self.run_id,),
            ).fetchall(), [("verify-paused", "ContainmentRejected")])

    def test_qualification_refuses_same_digest_on_a_different_simulator_inode_and_still_resets_both_roles(self):
        controller_backend, _, evidence, budget = self.prepare_paused_qualification()
        simulator = self.logs.simulator_serial
        copied = replace(simulator.executable, inode=simulator.executable.inode + 1)
        self.logs = replace(self.logs, simulator_serial=replace(simulator, executable=copied))
        spec = self.lab.run_spec
        with self.assertRaisesRegex(ContainmentRejected, "mapped QEMU executable"):
            controller_backend.qualify_paused(spec, budget)
        self.assert_still_paused_without_capture(evidence)
        self.assertEqual(self.executable_checks, [ANALYSIS, SIMULATOR])

        cleanup = Budget(budget.run_id, monotonic() + 10)
        controller_backend.stop(spec, cleanup)
        controller_backend.reset(spec, cleanup)
        self.assertTrue(controller_backend.verify_idle(cleanup))
        self.assertEqual(self.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        self.assertEqual(self.executable_checks, [ANALYSIS, SIMULATOR])

    def test_simulator_resume_refuses_a_journaled_blank_definition_and_still_resets(self):
        self._refuse_simulator_identity("definition_sha256", self.lab.analysis.binding.domain_xml_sha256)

    def test_simulator_resume_refuses_provider_pid_in_role_journal_and_still_resets(self):
        self._refuse_simulator_identity("pid", self.lab.analysis.log.provider.daemon.pid)

    def test_simulator_resume_refuses_a_reversed_start_in_the_journal_and_still_resets(self):
        self._refuse_simulator_identity("start_ticks", str(self.logs.analysis_serial.runtime.start_ticks - 1))

    def _refuse_simulator_identity(self, column, value):
        def change_identity(*args, **kwargs):
            observed = self.observe_pair(*args, **kwargs)
            with closing(sqlite3.connect(self.root / session._SIMULATOR_DB)) as db, db:
                changed = db.execute(
                    f"UPDATE enrollments SET {column} = ? WHERE run_id = ?", (value, self.run_id),
                )
                self.assertEqual(changed.rowcount, 1)
            return observed

        with patch.object(backend, "observe_paused_pair", side_effect=change_identity) as observe:
            record = self.session().run()
        observe.assert_called_once()
        self.assertFalse(any(operation is Mutation.RESUME for _, operation in self.mutations))
        self.assertEqual(record.cleanup, CleanupStatus.VERIFIED)
        self.assertEqual(self.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        self.assertEqual(self.startup_checks, [])

    def test_normal_run_refuses_changed_analysis_executable_before_simulator_resume(self):
        analysis = self.logs.analysis_serial
        copied = replace(analysis.executable, inode=analysis.executable.inode + 1)
        self.logs = replace(self.logs, analysis_serial=replace(analysis, executable=copied))
        record = self.session().run()
        self.assertEqual((record.outcome, record.cleanup, record.pending), (Outcome.REJECTED, CleanupStatus.VERIFIED, False))
        self.assertFalse(any(operation is Mutation.RESUME for _, operation in self.mutations))
        self.assertEqual(self.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        self.assertEqual(self.executable_checks, [ANALYSIS])
        self.assertEqual((self.startup_checks, self.captures), ([], []))

    def test_attached_queue_after_reset_keeps_cleanup_pending_until_idle_recheck(self):
        def idle_link(*args, taps_attached, **kwargs):
            self.assertIs(taps_attached, False)
            if (SIMULATOR, Mutation.RESET) in self.mutations:
                raise LinkTopologyError("A TAP queue remains attached")
            return self.fixture.before

        with patch.object(backend, "inspect_connected_link_before_capture", side_effect=idle_link) as observer:
            record = self.session().run()
        self.assertIs(observer.call_args.kwargs["taps_attached"], False)
        self.assertIn((SIMULATOR, Mutation.RESET), self.mutations)
        self.assertEqual((record.cleanup, record.pending), (CleanupStatus.FAILED, True))
        self.assertEqual(self.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        previous = self.mutations.copy()
        recovered = self.session().recover()
        self.assertEqual((recovered.run_id, recovered.cleanup, recovered.pending), (self.run_id, CleanupStatus.VERIFIED, False))
        self.assertEqual(self.mutations, previous)

    def test_success_resumes_simulator_then_analysis_and_resets_both_roles(self):
        result = self.session().run()
        self.assertEqual((result.outcome, result.cleanup, result.evidence, result.exit_code, result.pending),
                         (Outcome.COMPLETED, CleanupStatus.VERIFIED, EvidenceStatus.COMPLETE, 0, False))
        self.assertEqual(self.mutations, [
            (ANALYSIS, Mutation.RESTORE), (SIMULATOR, Mutation.RESTORE),
            (ANALYSIS, Mutation.DEFINE_NETWORK_SMOKE), (ANALYSIS, Mutation.START_PAUSED),
            (SIMULATOR, Mutation.DEFINE_SIMULATOR_PROBE), (SIMULATOR, Mutation.START_PAUSED),
            (SIMULATOR, Mutation.RESUME), (ANALYSIS, Mutation.RESUME), (SIMULATOR, Mutation.STOP),
            (ANALYSIS, Mutation.DEFINE_BLANK), (ANALYSIS, Mutation.RESET),
            (SIMULATOR, Mutation.DEFINE_BLANK), (SIMULATOR, Mutation.RESET),
        ])
        self.assertEqual(self.startup_checks, [False, True])
        self.assertEqual(self.captures, [self.run_id])
        bundle = self.bundle()
        self.assert_retained_host_admission(bundle)
        self.assertEqual([event.event_type for event in bundle.verify()],
                         [EventType.PROCESS_START, EventType.PROCESS_EXIT, EventType.FIXTURE_EXIT])

    def test_replay_checks_the_same_sealed_bundle_before_dispatch(self):
        original = self.session().run()
        digest = self.bundle().manifest.sha256
        cancel = Event()
        with (
            patch.object(EvidenceBundle, "open", wraps=EvidenceBundle.open) as opened,
            patch.object(session, "verify_paired_network_smoke_readiness", wraps=session.verify_paired_network_smoke_readiness) as verify,
            patch.object(controller.Controller, "run", autospec=True, return_value=original) as dispatch,
        ):
            self.assertIs(self.session().replay(self.run_id, cancellation=cancel, manifest_sha256=digest), original)
        opened.assert_called_once_with(self.evidence, self.run_id)
        verify.assert_called_once()
        verified_bundle, provenance = verify.call_args.args
        self.assertEqual(verified_bundle.manifest.run.experiment_id, self.run_id)
        self.assertEqual(provenance, self.lab.provenance)
        dispatch.assert_called_once()
        self.assertEqual(dispatch.call_args.args[1:], (original.spec,))
        self.assertEqual(dispatch.call_args.kwargs, {"cancellation": cancel})
        self.assertTrue(self.registration.call_args.kwargs["existing_only"])

    def test_replay_refuses_replaced_local_evidence_directory_after_source_verification(self):
        active = self.session()
        original = active.run()
        verify = session.verify_paired_network_smoke_readiness

        def replace_directory(bundle, provenance):
            result = verify(bundle, provenance)
            self.evidence.rename(self.root / "earlier")
            self.evidence.mkdir(mode=0o700)
            return result

        with (
            patch.object(session, "verify_paired_network_smoke_readiness", side_effect=replace_directory),
            patch.object(active, "_controller") as dispatch,
            self.assertRaisesRegex(ConfigurationError, "directory changed"),
        ):
            active.replay(original.run_id, manifest_sha256=self.bundle().manifest.sha256)
        dispatch.assert_not_called()

    def test_fresh_run_and_paused_qualification_require_console_owner_before_bootstrap(self):
        operator = self.session()
        with patch.object(session.os, "geteuid", return_value=self.lab.analysis.boot.directory_owner_uid + 1):
            for start in (operator.run, operator.qualify_paused):
                with self.subTest(start=start.__name__), self.assertRaisesRegex(
                    PreflightError, "controller must own both enrolled serial output directories",
                ):
                    start()
        self.registration.assert_not_called()
        self.bootstrap.assert_not_called()
        self.serial_directories.assert_not_called()
        self.assertEqual(self.mutations, [])

    def test_fresh_run_and_paused_qualification_refuse_repinned_hotplug_before_state_access(self):
        with patch.object(session.PairedNetworkSmokeSession, "_state_identity") as state:
            for role in (ANALYSIS, SIMULATOR):
                lab = self.repin_hotplug_baseline(role)
                operator = session.PairedNetworkSmokeSession(lab, self.root, operator_authorized=True)
                for start in (operator.run, operator.qualify_paused):
                    with self.subTest(role=role, start=start.__name__), self.assertRaisesRegex(
                        PreflightError, rf"paired {role.value} baseline.*PCIe root port must explicitly disable hotplug",
                    ):
                        start()
        state.assert_not_called()
        self.registration.assert_not_called()
        self.bootstrap.assert_not_called()
        self.serial_directories.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual((self.roles, self.mutations), ({}, []))

    def test_valid_legacy_replay_source_cannot_bypass_pci_launch_gate_and_recovery_stays_readable(self):
        self.lab = self.repin_hotplug_baseline(SIMULATOR)
        with patch.object(session, "require_paired_baseline_domain"):
            source = self.session().run()
        self.assertEqual((source.outcome, source.cleanup), (Outcome.COMPLETED, CleanupStatus.VERIFIED))
        digest = self.bundle().manifest.sha256
        prior_mutations = tuple(self.mutations)
        previous = {path.name: path.read_bytes() for path in self.root.iterdir() if path.is_file()}
        self.registration.reset_mock()
        self.bootstrap.reset_mock()
        self.serial_directories.reset_mock()

        with self.assertRaisesRegex(PreflightError, r"paired simulator baseline.*PCIe root port must explicitly disable hotplug"):
            self.session().replay(self.run_id, manifest_sha256=digest)
        self.registration.assert_not_called()
        self.bootstrap.assert_not_called()
        self.serial_directories.assert_not_called()
        self.assertEqual(tuple(self.mutations), prior_mutations)
        self.assertEqual({path.name: path.read_bytes() for path in self.root.iterdir() if path.is_file()}, previous)

        self.assertIsNone(self.session().recover())
        self.registration.assert_called_once()
        self.assertTrue(self.registration.call_args.kwargs["existing_only"])
        self.serial_directories.assert_not_called()
        self.assertEqual(tuple(self.mutations), prior_mutations)
        self.assertEqual(self.bundle().manifest.sha256, digest)

    def test_replay_checks_console_parent_before_state_bootstrap_and_recovery_can_skip_the_launch_gate(self):
        self.session().run()
        digest = self.bundle().manifest.sha256
        self.registration.reset_mock()
        self.bootstrap.reset_mock()
        self.serial_directories.reset_mock()
        self.serial_directories.side_effect = PreflightError("scripted unsuitable serial directory")
        prior_mutations = tuple(self.mutations)

        with self.assertRaisesRegex(PreflightError, "unsuitable serial directory"):
            self.session().replay(self.run_id, manifest_sha256=digest)
        self.registration.assert_not_called()
        self.bootstrap.assert_not_called()
        self.serial_directories.assert_called_once()
        self.serial_directories.reset_mock()

        self.assertIsNone(self.session().recover())
        self.serial_directories.assert_not_called()
        self.assertEqual(tuple(self.mutations), prior_mutations)

    def test_pinned_replay_refuses_a_valid_same_id_reseal_before_controller_construction(self):
        self.session().run()
        original = self.bundle().manifest.sha256
        path = self.evidence / self.run_id / "manifest.json"
        replacement = decode_json_object(path.read_bytes())
        replacement["limitations"].append("Synthetic replacement evidence under the same experiment ID")
        path.write_bytes(canonical_json(replacement) + b"\n")
        self.assertNotEqual(self.bundle().manifest.sha256, original)

        operator = self.session()
        self.registration.reset_mock()
        prior_mutations = tuple(self.mutations)
        with patch.object(operator, "_controller") as start, self.assertRaisesRegex(ReplayError, "source manifest"):
            operator.replay(self.run_id, manifest_sha256=original)
        start.assert_not_called()
        self.registration.assert_not_called()
        self.assertEqual(tuple(self.mutations), prior_mutations)

    def test_replay_refuses_a_resealed_wait_record_that_differs_from_original_console(self):
        self.session().run()
        original = self.bundle()
        events = original.verify()
        original_digest = original.manifest.sha256
        analysis = transcript(0, wait_exit=1)[0]
        framed = decode_network_smoke_capture(analysis, artifact_id="network-smoke-console")
        altered_wait = next(frame.data for frame in framed.frames if frame.stream is Stream.WAIT)
        run_directory = self.evidence / self.run_id
        raw = run_directory / "artifact-network-smoke-wait.raw"
        self.assertNotEqual(raw.read_bytes(), altered_wait)
        raw.write_bytes(altered_wait)
        path = run_directory / "manifest.json"
        manifest = decode_json_object(path.read_bytes())
        record = next(item for item in manifest["artifacts"] if item["artifact_id"] == "network-smoke-wait")
        record.update(sha256=sha256(altered_wait).hexdigest(), size_bytes=len(altered_wait))
        path.write_bytes(canonical_json(manifest) + b"\n")
        replacement = self.bundle()
        self.assertNotEqual(replacement.manifest.sha256, original_digest)
        self.assertEqual(replacement.verify(), events)

        operator = self.session()
        self.registration.reset_mock()
        prior_mutations = tuple(self.mutations)
        with patch.object(operator, "_controller") as start, self.assertRaisesRegex(ReplayError, "paired analysis") as error:
            operator.replay(self.run_id, manifest_sha256=replacement.manifest.sha256)
        self.assertRegex(str(error.exception.__cause__), "streams.*original console")
        start.assert_not_called()
        self.registration.assert_not_called()
        self.assertEqual(tuple(self.mutations), prior_mutations)

    def test_replays_legacy_v1_startup_without_fabricating_host_admission(self):
        stage = NetworkSmokeEvidenceStore.stage_simulator_readiness

        def stage_legacy(store, run_id, prefix, *, host_admission=None):
            self.assertIsInstance(host_admission, PairedHostAdmission)
            return stage(store, run_id, prefix)

        with patch.object(NetworkSmokeEvidenceStore, "stage_simulator_readiness", new=stage_legacy):
            original = self.session().run()
        self.assertIs(original.outcome, Outcome.COMPLETED)
        legacy = self.bundle()
        self.assertIsNone(read_paired_host_admission(legacy, self.lab.provenance))
        with patch.object(controller.Controller, "run", autospec=True, return_value=original) as dispatch:
            self.assertIs(self.session().replay(self.run_id), original)
        self.assertEqual(dispatch.call_args.args[1:], (original.spec,))
        unchanged = self.bundle()
        self.assertEqual(unchanged.manifest, legacy.manifest)
        self.assertIsNone(read_paired_host_admission(unchanged, self.lab.provenance))

    def test_lost_simulator_start_acknowledgement_quarantines_both_before_resume(self):
        self.lost = (SIMULATOR, Mutation.START_PAUSED)
        result = self.session().run()
        self.assertEqual((result.outcome, result.cleanup, result.evidence, result.pending),
                         (Outcome.TIMED_OUT, CleanupStatus.FAILED, EvidenceStatus.UNAVAILABLE, True))
        self.assertIs(self.roles[SIMULATOR].journal.pending().operation, Mutation.START_PAUSED)
        self.assertFalse(any(operation in (Mutation.RESUME, Mutation.STOP, Mutation.RESET) for _, operation in self.mutations))
        self.assertEqual(self.startup_checks, [])
        mutations = list(self.mutations)
        recovered = self.session().recover()
        self.assertTrue(recovered.pending)
        self.assertEqual(self.mutations, mutations)
        self.assertFalse((self.evidence / self.run_id).exists())

    def test_settled_analysis_stop_readback_failure_still_stops_the_owned_simulator(self):
        self.cancel_analysis_after_ack = True
        original_stop = _ScriptedRole.stop
        stop_events = []
        analysis_budget = []

        def inspect_provider(*_args, **_kwargs):
            stop_events.append("provider")
            return self.fixture.provider

        def stop(role, budget):
            if role.role is SIMULATOR:
                self.assertEqual(stop_events[-2:], ["analysis readback failed", "provider"])
                self.assertIs(budget, analysis_budget[0])
                self.assertTrue(self.roles[ANALYSIS].journal.acknowledged(budget.run_id, Mutation.STOP))
                self.assertTrue(all(item.journal.pending() is None for item in self.roles.values()))
                stop_events.append("simulator stop")
            original_stop(role, budget)
            if role.role is ANALYSIS:
                analysis_budget.append(budget)
                stop_events.append("analysis readback failed")
                raise PreflightError("scripted analysis storage readback failure after acknowledged stop")

        with (
            patch.object(_ScriptedRole, "stop", new=stop),
            patch.object(backend, "inspect_paired_direct_provider", side_effect=inspect_provider),
        ):
            record = self.session().run(cancellation=Event())

        self.assertEqual((record.cleanup, record.pending), (CleanupStatus.FAILED, True))
        self.assertEqual(self.states, {ANALYSIS: "off", SIMULATOR: "off"})
        self.assertEqual(self.mutations[-2:], [(ANALYSIS, Mutation.STOP), (SIMULATOR, Mutation.STOP)])
        self.assertEqual(self.captures, [])
        self.assertFalse((self.evidence / self.run_id).exists())

        prior_stops = [item for item in self.mutations if item[1] is Mutation.STOP]
        recovered = self.session().recover()
        self.assertEqual((recovered.run_id, recovered.cleanup, recovered.pending), (self.run_id, CleanupStatus.VERIFIED, False))
        self.assertEqual([item for item in self.mutations if item[1] is Mutation.STOP], prior_stops)
        self.assertEqual(self.states, {ANALYSIS: "blank", SIMULATOR: "blank"})

    def test_changed_provider_after_acknowledged_analysis_stop_prevents_simulator_stop(self):
        self.cancel_analysis_after_ack = True
        original_stop = _ScriptedRole.stop

        def stop(role, budget):
            original_stop(role, budget)
            if role.role is ANALYSIS:
                raise PreflightError("scripted analysis storage readback failure after acknowledged stop")

        provider = self.fixture.provider
        changed = replace(provider, config=replace(provider.config, config_sha256="9" * 64))
        observed_after_stop = []

        def inspect_provider(*_args, **_kwargs):
            if (ANALYSIS, Mutation.STOP) not in self.mutations:
                return provider
            observed_after_stop.append(changed)
            return changed

        with (
            patch.object(_ScriptedRole, "stop", new=stop),
            patch.object(backend, "inspect_paired_direct_provider", side_effect=inspect_provider),
        ):
            record = self.session().run(cancellation=Event())

        self.assertEqual((record.cleanup, record.pending), (CleanupStatus.FAILED, True))
        self.assertEqual(self.mutations[-1], (ANALYSIS, Mutation.STOP))
        self.assertTrue(all(item.journal.pending() is None for item in self.roles.values()))
        self.assertEqual(self.states, {ANALYSIS: "off", SIMULATOR: "running"})
        self.assertEqual(observed_after_stop, [changed])

    def test_analysis_stop_without_acknowledgment_prevents_simulator_stop_and_recovery(self):
        self.cancel_analysis_after_ack = True
        self.lost = (ANALYSIS, Mutation.STOP)
        original_stop = _ScriptedRole.stop

        def stop(role, budget):
            try:
                original_stop(role, budget)
            except TimeoutError as exc:
                raise PreflightError("scripted provider failure with unresolved stop") from exc

        with patch.object(_ScriptedRole, "stop", new=stop):
            record = self.session().run(cancellation=Event())
        self.assertEqual((record.cleanup, record.pending), (CleanupStatus.FAILED, True))
        self.assertIs(self.roles[ANALYSIS].journal.pending().operation, Mutation.STOP)
        self.assertNotIn((SIMULATOR, Mutation.STOP), self.mutations)
        self.assertEqual(self.states, {ANALYSIS: "off", SIMULATOR: "running"})

        prior = list(self.mutations)
        self.assertTrue(self.session().recover().pending)
        self.assertEqual(self.mutations, prior)
        self.assertFalse((self.evidence / self.run_id).exists())

    def test_cancellation_after_acknowledged_analysis_resume_captures_partial_under_cleanup(self):
        self.cancel_analysis_after_ack = True
        record = self.session().run(cancellation=Event())
        self.assertEqual((record.outcome, record.cleanup, record.evidence, record.exit_code, record.pending),
                         (Outcome.CANCELLED, CleanupStatus.VERIFIED, EvidenceStatus.PARTIAL, None, False))
        self.assertEqual(self.capture_checks, [(ANALYSIS, self.run_id)])
        self.assertEqual(self.captures, [self.run_id])
        self.assertIn((ANALYSIS, Mutation.STOP), self.mutations)
        self.assertEqual(self.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        bundle = self.bundle()
        self.assertIsNone(bundle.manifest.exit_code)
        self.assertEqual({scope.status for scope in bundle.manifest.coverage}, {CoverageStatus.PARTIAL})
        self.assertEqual([event.event_type for event in bundle.verify()],
                         [EventType.PROCESS_START, EventType.PROCESS_EXIT, EventType.FIXTURE_EXIT])

    def test_analysis_timeout_retains_unframed_boot_bytes_without_fixture_observations(self):
        raw = b"[    0.678] Kernel panic - not syncing: synthetic boot failure\r\n"

        def wait_for_shutdown(role, budget, paused):
            self.assertEqual((role.role, role.state, role.admitted), (ANALYSIS, "running", paused))
            with patch.object(controller, "monotonic", return_value=budget.deadline):
                budget.check()

        with (
            patch.object(_ScriptedRole, "wait_for_shutdown", new=wait_for_shutdown),
            patch(__name__ + ".transcript", return_value=(raw, b"", b"")),
        ):
            record = self.session().run()
        self.assertEqual((record.outcome, record.cleanup, record.evidence, record.exit_code, record.pending),
                         (Outcome.TIMED_OUT, CleanupStatus.VERIFIED, EvidenceStatus.UNAVAILABLE, None, False))
        self.assertEqual(self.capture_checks, [(ANALYSIS, self.run_id)])
        self.assertEqual(self.captures, [self.run_id])
        self.assertIn((ANALYSIS, Mutation.STOP), self.mutations)
        self.assertEqual(self.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        bundle = self.bundle()
        self.assertEqual(bundle.verify(), ())
        self.assertEqual({scope.status for scope in bundle.manifest.coverage}, {CoverageStatus.UNAVAILABLE})
        report = inspect_network_smoke_console(bundle, manifest_sha256=bundle.manifest.sha256, offset=0, limit=4096)
        self.assertEqual(report["recorded"], {
            "outcome": "timed-out", "cleanup": "verified", "evidence_status": "unavailable", "exit_code": None,
        })
        self.assertEqual(report["framing"], {"problem": "missing-end", "frames": []})
        self.assertEqual(b64decode(report["raw_base64"], validate=True), raw)

    def test_cancellation_before_analysis_resume_intent_skips_unattributed_capture(self):
        self.cancel_analysis_before_intent = True
        record = self.session().run(cancellation=Event())
        self.assertEqual((record.outcome, record.cleanup, record.evidence, record.exit_code, record.pending),
                         (Outcome.CANCELLED, CleanupStatus.VERIFIED, EvidenceStatus.UNAVAILABLE, None, False))
        self.assertNotIn((ANALYSIS, Mutation.RESUME), self.mutations)
        self.assertEqual(self.capture_checks, [(ANALYSIS, self.run_id)])
        self.assertEqual(self.captures, [])
        self.assertEqual(self.bundle().verify(), ())

    def test_recovery_retries_readiness_staging_without_mutating_either_role(self):
        with patch.object(NetworkSmokeEvidenceStore, "stage_simulator_readiness", side_effect=OSError("scripted spool failure")):
            record = self.session().run()
        self.assertEqual((record.outcome, record.cleanup, record.evidence, record.publication_pending),
                         (Outcome.FAILED, CleanupStatus.VERIFIED, EvidenceStatus.UNAVAILABLE, True))
        self.assertNotIn((ANALYSIS, Mutation.RESUME), self.mutations)
        self.assertEqual(self.states, {ANALYSIS: "blank", SIMULATOR: "blank"})
        prior = list(self.mutations)
        recovered = self.session().recover()
        self.assertEqual((recovered.run_id, recovered.cleanup, recovered.evidence, recovered.pending, recovered.publication_pending),
                         (self.run_id, CleanupStatus.VERIFIED, EvidenceStatus.UNAVAILABLE, False, False))
        self.assertEqual(self.mutations, prior)
        bundle = self.bundle()
        self.assert_retained_host_admission(bundle)
        self.assertEqual(bundle.verify(), ())

    def test_recovery_preserves_original_analysis_tap_scope_without_capture_options(self):
        tap = self.fixture.before.topology
        expected_scope = (tap.namespace, tap.analysis_ifindex)
        capturing = session.PairedNetworkSmokeSession(self.lab, self.root, operator_authorized=True, capture_dns=True)
        with (
            patch.object(backend, "open_paired_dns_capture", side_effect=OSError("scripted collector open failure")),
            patch.object(NetworkSmokeEvidenceStore, "publish_terminal", side_effect=OSError("scripted publication cut")),
        ):
            record = capturing.run()
        self.assertEqual((record.cleanup, record.evidence, record.publication_pending),
                         (CleanupStatus.VERIFIED, EvidenceStatus.UNAVAILABLE, True))
        self.assertNotIn((ANALYSIS, Mutation.RESUME), self.mutations)
        startup = self.evidence / ".network-smoke" / self.run_id / "simulator-startup.stage"
        original = startup.read_bytes()
        mutations = list(self.mutations)

        recovered = self.session().recover()

        self.assertEqual((recovered.run_id, recovered.cleanup, recovered.publication_pending),
                         (self.run_id, CleanupStatus.VERIFIED, False))
        self.assertEqual(self.mutations, mutations)
        self.assertEqual(startup.read_bytes(), original)
        self.assert_retained_host_admission(self.bundle(), capture_scope=expected_scope)

    def test_existing_scope_free_receipt_stays_unchanged_with_dns_selected(self):
        capturing = session.PairedNetworkSmokeSession(self.lab, self.root, operator_authorized=True, capture_dns=True)
        stage = NetworkSmokeEvidenceStore.stage_simulator_readiness

        def stage_legacy_first(store, run_id, prefix, *, host_admission):
            if store.staged_simulator_host_admission(run_id) is None:
                self.assertIsNotNone(host_admission.capture_scope)
                host_admission = replace(host_admission, capture_scope=None)
            return stage(store, run_id, prefix, host_admission=host_admission)

        with (
            patch.object(backend, "open_paired_dns_capture", side_effect=OSError("scripted collector open failure")),
            patch.object(VerifiedPairedQualification, "record", return_value=None),
            patch.object(NetworkSmokeEvidenceStore, "stage_simulator_readiness", new=stage_legacy_first),
        ):
            record = capturing.run()
        self.assertEqual((record.cleanup, record.evidence, record.publication_pending),
                         (CleanupStatus.VERIFIED, EvidenceStatus.UNAVAILABLE, False))
        self.assert_retained_host_admission(self.bundle())


class PairedStartupJournalTests(unittest.TestCase):
    def setUp(self):
        self.real_lstat = type(Path()).lstat
        self.pair = PairedNetworkSmokeBackendTests()
        self.addCleanup(self.pair.doCleanups)
        self.pair.setUp()
        self.state, self.lab, self.run_id = self.pair.root, self.pair.lab, self.pair.run_id

    def run_pair(self, *, refuse=False):
        def observe(*args, **kwargs):
            observation = self.pair.observe_startup(*args, **kwargs)
            if refuse and kwargs.get("first") is not None:
                raise PairedAdmissionError("private-marker")
            return observation

        with patch.object(backend, "observe_paired_startup", side_effect=observe):
            record = self.pair.session().run()
        return self.prepare_readback(record)

    def prepare_readback(self, record):
        self.assertEqual(self.pair.startup_checks, [False, True])
        self.assertEqual((record.cleanup, record.pending), (CleanupStatus.VERIFIED, False))
        # Readback must check the real state owner, outside the scripted provider identity.
        self.enterContext(patch.object(type(Path()), "lstat", self.real_lstat))
        self.pair.registration.reset_mock()
        self.pair.bootstrap.reset_mock()
        bundle = EvidenceBundle.open(self.pair.evidence, self.run_id)
        self.digest = bundle.manifest.sha256
        self.admission = read_paired_host_admission(bundle, self.lab.provenance)
        self.assertIsNotNone(self.admission)
        return record

    def verify(self, **changes):
        def snapshot():
            return {path.relative_to(self.state): (path.stat().st_mtime_ns, path.read_bytes())
                    for path in self.state.rglob("*") if path.is_file()}

        options = {"lab": self.lab, "run_id": self.run_id, "manifest_sha256": self.digest}
        files, mutations = snapshot(), tuple(self.pair.mutations)
        try:
            return verify_paired_startup_journals(self.state, **(options | changes))
        finally:
            self.assertEqual(snapshot(), files)
            self.assertEqual(tuple(self.pair.mutations), mutations)
            self.pair.registration.assert_not_called()
            self.pair.bootstrap.assert_not_called()

    def assert_startup(self, record):
        report = self.verify()
        self.assertIs(report["ok"], True)
        self.assertEqual(report["scope"], "paired-startup-journals")
        self.assertEqual((report["run_id"], report["manifest_sha256"]), (self.run_id, self.digest))
        self.assertEqual(report["readiness_sha256"], self.admission.readiness_sha256)
        self.assertEqual(report["before_start_sha256"], self.admission.before_start.sha256)
        self.assertEqual(report["deployment_sha256"], self.lab.sha256)
        startup = report["startup"]
        self.assertEqual(startup["artifact_id"], PAIRED_STARTUP_ARTIFACT)
        self.assertEqual(startup["size_bytes"], len(self.pair.prefix))
        self.assertEqual(startup["sha256"], sha256(self.pair.prefix).hexdigest())
        for name, frame in (("link", self.pair.ready.link), ("service", self.pair.ready.service)):
            self.assertEqual(startup[name], {"offset": frame.offset, "length": frame.length})
        self.assertEqual(report["outcome"], record.outcome.value)
        self.assertEqual(set(report["roles"]), {"analysis", "simulator"})
        for role in (ANALYSIS, SIMULATOR):
            observed = report["roles"][role.value]
            operations = [operation.value for actor, operation in self.pair.mutations if actor == role]
            self.assertEqual(observed["acknowledged_operations"], operations)
            self.assertIs(observed["resume_acknowledged"], "resume" in operations)
            identity = self.pair.roles[role].journal.identity(self.run_id)
            self.assertEqual(observed["identity_sha256"], sha256(canonical_json(asdict(identity))).hexdigest())
        with closing(sqlite3.connect(f"{(self.state / session._CONTROLLER_DB).as_uri()}?mode=ro", uri=True)) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute(
                "SELECT sequence, phase, timestamp_utc, error FROM events "
                "WHERE run_id = ? AND error IS NOT NULL ORDER BY sequence", (self.run_id,),
            )
            self.assertEqual(report["diagnostics"], [dict(row) for row in rows])
        return report

    def test_second_startup_refusal_preserves_simulator_readiness_without_analysis_resume(self):
        record = self.run_pair(refuse=True)
        self.assertEqual((record.outcome, record.evidence), (Outcome.FAILED, EvidenceStatus.UNAVAILABLE))
        self.assertEqual(self.pair.captures, [])
        report = self.assert_startup(record)
        self.assertIs(report["roles"]["simulator"]["resume_acknowledged"], True)
        self.assertIs(report["roles"]["analysis"]["resume_acknowledged"], False)
        self.assertEqual([(entry["phase"], entry["error"]) for entry in report["diagnostics"]],
                         [("execute", "PairedAdmissionError")])
        self.assertNotIn("private-marker", repr(report))

    def test_startup_refuses_unmatched_diagnostics_and_duplicate_phases_after_refusal(self):
        record = self.run_pair(refuse=True)
        self.assertEqual(record.outcome, Outcome.FAILED)
        self.assert_refuses_journal_changes(record, (
            ("orphaned execute diagnostic", session._CONTROLLER_DB,
             "DELETE FROM events WHERE phase = 'execute' AND error IS NULL AND run_id = ?", ()),
            ("wrong diagnostic phase", session._CONTROLLER_DB,
             "UPDATE events SET phase = 'stop' WHERE phase = 'execute' AND error IS NOT NULL AND run_id = ?", ()),
            ("duplicate execute", session._CONTROLLER_DB,
             "UPDATE events SET error = NULL WHERE phase = 'execute' AND error IS NOT NULL AND run_id = ?", ()),
            ("duplicate publish without recovery", session._CONTROLLER_DB,
             "INSERT INTO events (run_id, phase, timestamp_utc) SELECT run_id, phase, timestamp_utc "
             "FROM events WHERE phase = 'publish' AND run_id = ?", ()),
        ))

    def test_startup_requires_analysis_resume_for_unframed_console_without_events(self):
        raw = b"[    0.678] synthetic boot failure\r\n"
        with (
            patch.object(_ScriptedRole, "wait_for_shutdown", side_effect=TimeoutError("deadline exceeded")),
            patch(__name__ + ".transcript", return_value=(raw, b"", b"")),
        ):
            record = self.prepare_readback(self.pair.session().run())
        self.assertEqual((record.outcome, record.exit_code, record.evidence),
                         (Outcome.TIMED_OUT, None, EvidenceStatus.UNAVAILABLE))
        bundle = self.pair.bundle()
        self.assertEqual(bundle.verify(), ())
        report = inspect_network_smoke_console(bundle, manifest_sha256=self.digest, offset=0, limit=4096)
        self.assertEqual(b64decode(report["raw_base64"], validate=True), raw)
        self.assert_refuses_journal_changes(record, (
            ("missing analysis resume", session._ANALYSIS_DB,
             "DELETE FROM mutations WHERE operation = 'resume' AND run_id = ?", ()),
        ))

    def test_completed_startup_matches_both_resumes_and_requires_the_original_pins(self):
        record = self.run_pair()
        self.assertEqual(record.outcome, Outcome.COMPLETED)
        report = self.assert_startup(record)
        self.assertEqual(report["diagnostics"], [])
        self.assertTrue(all(role["resume_acknowledged"] for role in report["roles"].values()))
        for change in ({"manifest_sha256": "0" * 64}, {"run_id": "f" * 32}, {"lab": replace(self.lab, lab_id="other")}):
            with self.subTest(field=next(iter(change))), self.assertRaises(ConfigurationError):
                self.verify(**change)

    def test_startup_refuses_a_reset_withdrawn_after_role_corroboration(self):
        self.run_pair()
        check = startup_journals._corroborate

        def withdraw_reset(*args):
            result = check(*args)
            with closing(sqlite3.connect(self.state / session._ANALYSIS_DB)) as db, db:
                updated = db.execute(
                    "UPDATE mutations SET acknowledged_utc = NULL WHERE operation = 'reset' AND run_id = ?",
                    (self.run_id,),
                )
                self.assertEqual(updated.rowcount, 1)
            return result

        with patch.object(startup_journals, "_corroborate", side_effect=withdraw_reset) as read:
            with self.assertRaisesRegex(ConfigurationError, "journals changed"):
                verify_paired_startup_journals(
                    self.state, self.lab, run_id=self.run_id, manifest_sha256=self.digest,
                )
            read.assert_called_once()

    def test_startup_refuses_evidence_replacement_during_journal_checks(self):
        self.run_pair()
        read_before = startup_journals.read_retained_before_start
        for change in ("manifest", "event log", "directory"):
            root = Path(self.enterContext(TemporaryDirectory())).resolve()
            directory = copytree(self.pair.evidence / self.run_id, root / self.run_id)

            def change_evidence(*args, **kwargs):
                result = read_before(*args, **kwargs)
                if change == "manifest":
                    manifest = directory / "manifest.json"
                    altered = decode_json_object(manifest.read_bytes()) | {"limitations": ["changed during readback"]}
                    manifest.write_bytes(canonical_json(altered) + b"\n")
                elif change == "event log":
                    events = directory / "events.jsonl"
                    events.write_bytes(events.read_bytes() + b"\n")
                else:
                    directory.rename(root / "previous")
                    copytree(root / "previous", directory)
                return result

            with self.subTest(change=change), patch.object(
                startup_journals, "read_retained_before_start", side_effect=change_evidence,
            ) as reader:
                with self.assertRaises(ConfigurationError):
                    self.verify(evidence_root=root)
                reader.assert_called_once()

    def test_largest_supported_readiness_prefix_exceeds_the_controller_row_limit(self):
        extra = MAX_SIMULATOR_STARTUP_BYTES - len(self.pair.prefix)
        self.pair.prefix = b"x" * (extra - 1) + b"\n" + self.pair.prefix
        self.pair.ready = find_paired_simulator_readiness(
            self.pair.prefix, boot=self.lab.simulator.simulator_boot, peer=self.lab.simulator.peer_enrollment,
        )
        report = self.assert_startup(self.run_pair())
        self.assertEqual(report["startup"]["size_bytes"], MAX_SIMULATOR_STARTUP_BYTES)
        self.assertGreaterEqual(report["startup"]["link"]["offset"], extra)

    def test_legacy_guest_only_startup_cannot_corroborate_host_admission(self):
        stage = NetworkSmokeEvidenceStore.stage_simulator_readiness

        def guest_only(store, run_id, prefix, *, host_admission=None):
            return stage(store, run_id, prefix)

        with (
            patch.object(VerifiedPairedQualification, "record", return_value=None),
            patch.object(NetworkSmokeEvidenceStore, "stage_simulator_readiness", new=guest_only),
        ):
            record = self.pair.session().run()
        self.assertEqual(record.outcome, Outcome.COMPLETED)
        self.enterContext(patch.object(type(Path()), "lstat", self.real_lstat))
        self.pair.registration.reset_mock()
        self.pair.bootstrap.reset_mock()
        self.digest = self.pair.bundle().manifest.sha256
        with self.assertRaisesRegex(ConfigurationError, "sealed host admission"):
            self.verify()

    def test_recovered_reset_keeps_the_original_error_and_complete_capture(self):
        with patch.object(_ScriptedRole, "reset", side_effect=PreflightError("scripted reset refusal")):
            failed = self.pair.session().run()
        self.assertEqual((failed.cleanup, failed.evidence, failed.pending),
                         (CleanupStatus.FAILED, EvidenceStatus.COMPLETE, True))
        recovered = self.prepare_readback(self.pair.session().recover())
        self.assertEqual((recovered.outcome, recovered.end_utc, recovered.evidence),
                         (Outcome.FAILED, failed.end_utc, EvidenceStatus.COMPLETE))
        report = self.assert_startup(recovered)
        self.assertEqual([(row["phase"], row["error"]) for row in report["diagnostics"]],
                         [("reset", "PreflightError")])

    def test_publication_only_recovery_retains_the_original_acknowledgements(self):
        with patch.object(NetworkSmokeEvidenceStore, "publish_terminal", side_effect=OSError("scripted publication cut")):
            failed = self.pair.session().run()
        self.assertEqual((failed.cleanup, failed.publication_pending), (CleanupStatus.VERIFIED, True))
        mutations = list(self.pair.mutations)
        recovered = self.prepare_readback(self.pair.session().recover())
        self.assertEqual(self.pair.mutations, mutations)
        self.assertEqual(recovered.outcome, Outcome.COMPLETED)
        report = self.assert_startup(recovered)
        self.assertEqual([(row["phase"], row["error"]) for row in report["diagnostics"]], [("publish", "OSError")])

    def test_startup_refuses_inconsistent_settled_histories_and_substituted_readiness(self):
        record = self.run_pair()
        journal = PairedRunJournal(
            self.state / session._PAIRED_RUN_DB, deployment_sha256=self.lab.sha256,
            analysis=self.pair.roles[ANALYSIS].journal, simulator=self.pair.roles[SIMULATOR].journal,
            provider_generation=(self.lab.analysis.log.provider.daemon.pid, self.lab.analysis.log.provider.daemon.start_ticks),
        )
        ready = journal.simulator_readiness(self.run_id, boot=self.lab.simulator.simulator_boot,
                                           peer=self.lab.simulator.peer_enrollment)
        # Change only the preamble, preserving both valid console frames and their original offsets.
        changed = replace(ready, prefix=b"X" + ready.prefix[1:])
        self.assertNotEqual(changed.sha256, self.admission.readiness_sha256)
        cases = (
            ("missing analysis resume", session._ANALYSIS_DB,
             "DELETE FROM mutations WHERE operation = 'resume' AND run_id = ?", ()),
            ("missing simulator resume", session._SIMULATOR_DB,
             "DELETE FROM mutations WHERE operation = 'resume' AND run_id = ?", ()),
            ("duplicate resume", session._SIMULATOR_DB,
             "UPDATE mutations SET operation = 'resume' WHERE operation = 'stop' AND run_id = ?", ()),
            ("unacknowledged reset", session._ANALYSIS_DB,
             "UPDATE mutations SET acknowledged_utc = NULL WHERE operation = 'reset' AND run_id = ?", ()),
            ("generation", session._SIMULATOR_DB, "UPDATE enrollments SET start_ticks = ? WHERE run_id = ?",
             (str(ready.simulator.process.start_ticks + 1),)),
            ("substituted prefix", session._PAIRED_RUN_DB,
             "UPDATE paired_simulator_ready SET prefix = ?, prefix_sha256 = ?, observation_sha256 = ? WHERE run_id = ?",
             (changed.prefix, changed.prefix_sha256, changed.sha256)),
            ("controller exit", session._CONTROLLER_DB, "UPDATE runs SET exit_code = 9 WHERE run_id = ?", ()),
            ("pending publication", session._CONTROLLER_DB,
             "UPDATE runs SET pending = 1, publication_pending = 1 WHERE run_id = ?", ()),
            ("missing stop", session._CONTROLLER_DB, "DELETE FROM events WHERE phase = 'stop' AND run_id = ?", ()),
            ("missing reset", session._CONTROLLER_DB, "DELETE FROM events WHERE phase = 'reset' AND run_id = ?", ()),
            ("missing final idle check", session._CONTROLLER_DB,
             "DELETE FROM events WHERE sequence = (SELECT MAX(sequence) FROM events WHERE phase = 'verify-idle' AND run_id = ?)",
             ()),
            ("missing execute", session._CONTROLLER_DB, "DELETE FROM events WHERE phase = 'execute' AND run_id = ?", ()),
            ("substituted execute", session._CONTROLLER_DB,
             "UPDATE events SET phase = 'verify-live' WHERE phase = 'execute' AND run_id = ?", ()),
        )
        self.assert_refuses_journal_changes(record, cases)

    def assert_refuses_journal_changes(self, record, cases):
        for label, name, statement, params in cases:
            with self.subTest(label=label):
                path = self.state / name
                original = path.read_bytes()
                try:
                    with closing(sqlite3.connect(path)) as db, db:
                        self.assertEqual(db.execute(statement, (*params, self.run_id)).rowcount, 1)
                    with self.assertRaises(ConfigurationError):
                        self.verify()
                finally:
                    path.write_bytes(original)
        self.assert_startup(record)
