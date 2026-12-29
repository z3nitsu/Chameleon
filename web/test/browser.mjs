// SPDX-License-Identifier: GPL-3.0-or-later

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cp, mkdir, mkdtemp, readdir, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';
import { checkPairedPackets, checkReportPackets } from './paired-packets.mjs';
import { checkEventSearch } from './event-search.mjs';
import { checkFileActivity } from './file-activity.mjs';
import { checkOfflineReport } from './offline-report.mjs';
import { checkProcessTree } from './process-tree.mjs';
import { checkQuietCoverage } from './quiet-coverage.mjs';
import { checkWorldStudy } from './world-study.mjs';
import { checkCampaign } from './campaign.mjs';

const repository = fileURLToPath(new URL('../../', import.meta.url));
const python = process.env.CHAMELEON_PYTHON ?? (process.platform === 'win32' ? 'python' : 'python3');
const pythonEnvironment = Object.fromEntries(Object.entries(process.env)
  .filter(([key]) => !/^python|^__pyvenv_launcher__$/i.test(key)));
const pythonOptions = {
  cwd: repository, env: { ...pythonEnvironment, PYTHONDONTWRITEBYTECODE: '1', PYTHONNOUSERSITE: '1' }, windowsHide: true,
};
const installedCli = process.env.CHAMELEON_CLI;
assert.ok(installedCli === undefined || isAbsolute(installedCli), 'CHAMELEON_CLI must be an absolute executable path.');
const installedPython = process.env.CHAMELEON_INSTALLED_PYTHON;
assert.ok(installedPython === undefined || isAbsolute(installedPython),
  'CHAMELEON_INSTALLED_PYTHON must be an absolute virtual environment interpreter path.');
assert.ok(installedCli === undefined || installedPython === undefined, 'Select only one installed entry point.');
const cliProgram = installedCli ?? installedPython ?? python;
const cliPrefix = installedCli !== undefined ? [] :
  installedPython !== undefined ? ['-I', '-B', '-m', 'chameleon'] : ['-B', '-m', 'chameleon'];
const tempRoot = await realpath(tmpdir());
const temporary = await mkdtemp(join(tempRoot, 'chameleon-browser-'));
const primaryRoot = join(temporary, 'primary');
const candidateRoot = join(temporary, 'candidate');
const controllerState = join(temporary, 'controller');
const udpPacketRoot = join(temporary, 'udp-packets');
const dnsStudyRoot = join(temporary, 'dns-studies');
const isolationStudyRoot = join(temporary, 'isolation-studies');
const evidenceSeed = `
from pathlib import Path, PurePosixPath
from dataclasses import replace
import io
import json
from shutil import copytree
import sys
from unittest.mock import patch
sys.path.insert(0, 'tests')
from chameleon.console_capture import LogIdentity
from chameleon.controller import CleanupStatus, Controller, EvidenceStatus, Outcome
from chameleon.dns_frontend_probe_console import encode_dns_frontend_result
from chameleon.dns_frontend_probe_evidence import verify_dns_frontend_probe_capture
from chameleon.dns_frontend_study_packet import _prepare_study, verify_dns_frontend_study_packet
from chameleon.evidence import EvidenceBundle, EvidenceWriter
from chameleon.evidence_manifest import canonical_json
from chameleon.ethernet_broker_evidence import ETHERNET_BROKER_COLLECTOR, ingest_ethernet_broker_capture
from chameleon.guest_route_enrollment import compile_scoped_guest_routes
from chameleon.isolation_study_packet import _prepare_packet as prepare_isolation_study, verify_isolation_study_packet
from chameleon.network_dns_port import respond_to_dns_frame
from chameleon.network_environment import validate_network_environment
from chameleon.network_ethernet_shaping import ImpairmentObservation
from chameleon.network_peer_port import EthernetPeerRouter
from chameleon.network_policy import NetworkPolicy
from chameleon.packet_capture_pcap import PacketCapturePcap
from chameleon.paired_dns_capture_evidence import PairedPacketPrefix
from chameleon.paired_http_console import encode_http_console_row
from chameleon.qemu_batch_journal import BatchGeneration, BatchOwner
from chameleon.qemu_dns_frontend_study import NativeDnsFrontendObservation, NativeDnsFrontendStudyResult
from chameleon.qemu_ethernet_environment import EthernetDelivery, EthernetExchange
from chameleon.qemu_ethernet_service import EthernetPortCapture, EthernetServiceResult
from chameleon.qemu_native_launcher import NativeQemuExit
from chameleon.qemu_udp_probe_consoles import NativeUdpProbeConsole
from chameleon.scoped_route_probe_console import expected_scoped_route_readiness
from chameleon.worlds import load_world, validate_world
from cgroup_fixtures import memory_sample, with_memory_control, with_observer_namespaces
from test_broker_isolation import _packet as isolation_packet
from test_controller import LAB_ID, LAB_BINDING_SHA256, SPEC, RecordingBackend, _fail
from test_cgroup_workload_evidence import snapshot
from test_dns_frontend_probe_evidence import _dns_frame
from test_enterprise_demo import _offline_packet as enterprise_packet
from test_evidence import coverage, metadata, observed, seal
from test_fixture_network_corroboration import exchange, fixture_console, handshake
from test_fixture_profile_report import FixtureProfileReportTests
from test_http_log import LINE as HTTP_ACCESS_LINE
from test_native_workload_study import launch_profile
from test_isolation_study_packet import listener_observations, measured_observations, original_observations
from test_network_dns_port import arp_request, udp_query
from test_network_environment import grant
from test_network_peer_port import UDP_PORT, ports_for
from test_network_policy import BROKEN, GHOST, machine_settings
from test_paired_dns_capture_evidence import AFTER as TAP_AFTER, BEFORE as TAP_BEFORE, auxdata as tap_auxdata, envelope
from test_paired_dns_capture_store import _SCOPE as TAP_SCOPE
from test_paired_run_journal import launch_record
from test_paired_http_store import PairedHttpStoreTests
from test_paired_network_smoke_store import PairedNetworkSmokeStoreTests
from test_qemu_dns_environment import with_machine_world
from test_qemu_dns_frontend_study import _groups
from test_qemu_ethernet_groups import group_environments
from test_quiet_blackout_evidence import QuietBlackoutEvidenceTests, _CONFLICTING
from test_udp_peer_probe_batch_packet import BOOT, RUN as BATCH_RUN, UdpPeerProbeBatchPacketTests
from test_udp_peer_probe_packet import UdpPeerProbePacketTests

root = Path(sys.argv[1])
for identifier, world_name, phase in (('a' * 32, 'blackout', 'execute'), ('b' * 32, 'ghost-internet', 'collect')):
    world = load_world(Path('examples') / (world_name + '.v1.json'))
    fields = metadata()
    fields.update(experiment_id=identifier, world=world.settings(), world_sha256=world.sha256)
    timeline_collector = {'id': 'timeline-source', 'version': '1'}
    fields['collectors'].append(timeline_collector)
    writer = EvidenceWriter(root, fields)
    writer.add_artifact('source-log', 'test-source', io.BytesIO(b'start\\n<>\\xff\\x00xx\\r\\nfinish\\n'))
    event = observed()
    event.update(experiment_id=identifier, payload={'phase': phase})
    writer.add_event(event)
    event.update(event_id='tail-event', source_sequence=2, payload={'phase': 'report'},
                 observed_at={**event['observed_at'], 'timestamp': '2026-12-08T15:00:00.9Z'})
    writer.add_event(event)
    event.update(event_id='resource-event', source_sequence=3, event_type='resource-sample',
                 payload={'scope': 'guest', 'memory_bytes': 9223372036854775807},
                 observed_at={'basis': 'monotonic', 'clock_domain': 'test-resource', 'timestamp': 9007199254740993})
    writer.add_event(event)
    scopes = [coverage()]
    if world_name == 'ghost-internet':
        observations = [
            (4, 'parent-process', 'process-start', {'pid': 20, 'parent_pid': 0, 'executable': '/fixture/parent'}),
            (5, 'child-process', 'process-start', {'pid': 21, 'executable': '/fixture/child', 'parent_pid': 20}),
            (6, 'created-file', 'file-create', {'path': '/fixture/result.txt', 'pid': 21}),
            (8, 'later-process', 'process-start', {'pid': 22, 'executable': '/fixture/later', 'parent_pid': 20}),
            (9, 'simulator-request', 'http-request', {'method': 'GET', 'target': '/health', 'host': 'fixture.test'}),
            (10, 'simulator-response', 'http-response', {'status_code': 200, 'request_event_id': 'simulator-request'}),
        ]
        lines = [json.dumps(payload, sort_keys=True).encode('utf-8') + b'\\n' for _, _, _, payload in observations]
        writer.add_artifact('scoped-log', 'test-source', io.BytesIO(b''.join(lines)))
        offset = 0
        for (sequence, name, event_type, payload), line in zip(observations, lines, strict=True):
            writer.add_event({**observed(), 'experiment_id': identifier, 'source_sequence': sequence,
                              'event_id': name, 'event_type': event_type, 'payload': payload,
                              'raw_ref': {'artifact_id': 'scoped-log', 'offset': offset, 'length': len(line)}})
            offset += len(line)
        scopes.extend({**coverage('partial', kind), 'artifact_id': 'scoped-log'}
                      for kind in ('process-start', 'file-create', 'http-request', 'http-response'))
    role = 'baseline' if world_name == 'blackout' else 'candidate'
    first_tick = 9007199254740994 if role == 'baseline' else 9007199254741994
    timeline = []
    for index in range(110):
        name, kind, payload = f'timeline-padding-{index:03}', 'lifecycle', {'phase': 'timeline-padding'}
        clock = {'basis': 'monotonic', 'clock_domain': 'late-test-clock', 'timestamp': first_tick + index}
        if index == 67:
            name, kind = 'timeline-unrelated-resource', 'resource-sample'
            payload = {'scope': 'guest', 'memory_bytes': 9223372036854775807}
            clock = {'basis': 'monotonic', 'clock_domain': 'test-resource', 'timestamp': 9007199254741000}
        elif index == 75:
            name, payload = f'late-{role}-anchor', {'phase': 'finding-focus'}
        elif index == 85 and role == 'baseline':
            name, payload = 'late-baseline-only-anchor', {'phase': 'single-finding-focus'}
        line = f'{name} original timeline bytes\\n'.encode('ascii')
        timeline.append(({**observed(), 'experiment_id': identifier, 'collector': timeline_collector, 'source_sequence': 1 + index,
                          'event_id': name, 'event_type': kind, 'payload': payload, 'observed_at': clock}, line))
    writer.add_artifact('timeline-anchor-log', timeline_collector['id'], io.BytesIO(b''.join(line for _, line in timeline)))
    offset = 0
    for stored, line in timeline:
        writer.add_event({**stored, 'raw_ref': {'artifact_id': 'timeline-anchor-log', 'offset': offset, 'length': len(line)}})
        offset += len(line)
    seal(writer, scopes)

replay_source = EvidenceBundle.open(root, 'a' * 32)
replay_run = '8' * 32
replay_fields = {**replay_source.manifest.run.to_dict(),
                 'experiment_id': replay_run, 'replay_of': replay_source.manifest.run.experiment_id,
                 'replay_source_manifest_sha256': replay_source.manifest.sha256}
replay_writer = EvidenceWriter(root, replay_fields)
replay_writer.add_artifact('source-log', 'test-source', io.BytesIO(b'start\\nexecute\\nfinish\\n'))
replay_writer.add_event({**observed(), 'experiment_id': replay_run})
seal(replay_writer, [coverage()], exit_code=7)

independent = '9' * 32
independent_world = load_world(Path('examples/ghost-internet.v1.json'))
fields = metadata()
fields.update(experiment_id=independent, world=independent_world.settings(), world_sha256=independent_world.sha256)
fields['collectors'].append({'id': 'timeline-source', 'version': '1'})
writer = EvidenceWriter(root, fields)
clock = {'basis': 'monotonic', 'clock_domain': 'independent-candidate-clock'}
clock_origin = 9007199254745001
independent_events = [('independent-first', clock_origin), ('independent-second', clock_origin + 3)]
lines = [f'{event_id} original clock bytes\\n'.encode('ascii') for event_id, _ in independent_events]
writer.add_artifact('independent-clock-log', 'test-source', io.BytesIO(b''.join(lines)))
offset = 0
for sequence, ((event_id, stamp), line) in enumerate(zip(independent_events, lines, strict=True), 1):
    writer.add_event({**observed(), 'experiment_id': independent, 'event_id': event_id,
                      'source_sequence': sequence, 'payload': {'phase': event_id},
                      'observed_at': {**clock, 'timestamp': stamp},
                      'raw_ref': {'artifact_id': 'independent-clock-log', 'offset': offset, 'length': len(line)}})
    offset += len(line)
seal(writer, [{**coverage(), 'artifact_id': 'independent-clock-log',
               'window_start': {**clock, 'timestamp': clock_origin}, 'window_end': {**clock, 'timestamp': clock_origin + 4}}])

recorded = load_world(Path('examples/custom.v1.json')).settings()
recorded['experiment']['timeout_seconds'] = 117
recorded['network'].update(latency_ms=237, packet_loss_percent=17, loss_seed=258)
recorded = validate_world(recorded)
fields = {**metadata(), 'experiment_id': 'e' * 32, 'world': recorded.settings(), 'world_sha256': recorded.sha256}
seal(EvidenceWriter(root, fields), [coverage('unavailable')], outcome='failed', exit_code=None)

quiet = QuietBlackoutEvidenceTests()
try:
    quiet.setUp()
    complete = quiet.seal(run_id='f1' * 16)
    partial = quiet.seal(run_id='f2' * 16, trace=_CONFLICTING, outcome=Outcome.FAILED, evidence=EvidenceStatus.PARTIAL)
    quiet_runs = {}
    for label, bundle in (('complete', complete), ('partial', partial)):
        run_id = bundle.manifest.run.experiment_id
        copytree(quiet.fixture.root / run_id, root / run_id)
        quiet_runs[label] = {'id': run_id, 'manifest': bundle.manifest.sha256}
finally:
    quiet.doCleanups()

# This parent stays active across all 64 children. The final child is on the next tree page.
tree_id = 'f3' * 16
tree_fields = {**metadata(), 'experiment_id': tree_id}
tree_kinds = ('process-start', 'process-exit', 'file-create', 'file-modify', 'file-delete')
tree_fields['required_coverage'] = [{'collector_id': 'test-source', 'event_type': kind} for kind in tree_kinds]
tree_writer = EvidenceWriter(root, tree_fields)
records = [('process-start', {'pid': 300, 'parent_pid': 0, 'executable': '/fixture/group'})]
for pid in range(301, 365):
    path = '/fixture/worker-' + str(pid)
    if pid == 364:
        path += '-<mark>long-name</mark>-' + 'x' * 160
    records.append(('process-start', {'pid': pid, 'parent_pid': 300, 'executable': path}))
    records.append(('process-exit', {'pid': pid, 'exit_code': 7}))
# All file operations come after four full pages of other observations.
target = '/fixture/target.txt'
records.append(('file-create', {'pid': 300, 'path': target}))
for index in range(63):
    records.append(('file-modify', {'pid': 300, 'path': f'/fixture/group-{index}.txt'}))
records.extend([
    ('file-modify', {'pid': 300, 'path': target}),
    ('file-delete', {'pid': 300, 'path': target}),
    ('file-create', {'pid': 364, 'path': '/fixture//target.txt'}),
    ('file-modify', {'path': '../<mark>escaped</mark>-' + chr(0x202e) + 'x' * 160}),
    ('process-exit', {'pid': 300, 'exit_code': 0}),
])
lines = [canonical_json(payload) + b'\\n' for _, payload in records]
tree_writer.add_artifact('source-log', 'test-source', io.BytesIO(b''.join(lines)))
offset = 0
for sequence, ((kind, payload), line) in enumerate(zip(records, lines, strict=True), 1):
    tree_writer.add_event({**observed(), 'experiment_id': tree_id, 'source_sequence': sequence,
                           'event_id': kind + '-' + str(sequence if kind.startswith('file-') else payload['pid']), 'event_type': kind, 'payload': payload,
                           'raw_ref': {'artifact_id': 'source-log', 'offset': offset, 'length': len(line)}})
    offset += len(line)
seal(tree_writer, [coverage('complete', kind) for kind in tree_kinds])

# A separate synthetic sealed run uses the actual broker writer and raw row codec.
environment = with_machine_world(group_environments()[0], GHOST, 'slow-internet')
settings = environment.plan.settings()
next(machine for machine in settings['machines'] if machine['id'] == GHOST)['world']['network']['packet_loss_percent'] = 100
settings['allow'].append(grant(BROKEN, GHOST, 'udp', UDP_PORT))
environment = replace(environment, plan=validate_network_environment(settings))
ports = ports_for(environment)
router = EthernetPeerRouter(environment, tuple(ports.values()), apply_shaping=True)
def broker_packet(origin, target, port=UDP_PORT):
    return udp_query(source=machine_settings(environment, origin)['address'],
                     target=machine_settings(environment, target)['address'], source_mac=ports[origin].guest_mac,
                     dest_mac=ports[origin].frontend_mac, port=port, question=b'browser fixture')
sent, received = ports[GHOST], ports[BROKEN]
denied = EthernetExchange(sent, broker_packet(GHOST, BROKEN, UDP_PORT + 1), None)
affected = broker_packet(GHOST, BROKEN)
intended = router.route(sent, affected)
loss = EthernetExchange(sent, affected, None, ImpairmentObservation(
    intended.decision.shaping, 1, received, intended.frame, 'loss', 0,
))
return_packet = broker_packet(BROKEN, GHOST)
route = router.route(received, return_packet)
written = EthernetExchange(received, return_packet, EthernetDelivery(received, sent, route.decision, 'udp', route.frame))
captures = (EthernetPortCapture(sent, (denied, loss), True, (101, 102)), EthernetPortCapture(received, (written,), True, (103,)))
broker_result = EthernetServiceResult(environment.instance_id, 'ports-closed', None, captures, False,
                                      100, 104, environment.plan.sha256)
broker_world = validate_world(machine_settings(environment, GHOST)['world'])
broker_meta = {**metadata(), 'experiment_id': 'f' * 32, 'world': broker_world.settings(), 'world_sha256': broker_world.sha256,
               'collectors': [ETHERNET_BROKER_COLLECTOR.to_dict()],
               'required_coverage': [{'collector_id': ETHERNET_BROKER_COLLECTOR.id, 'event_type': 'ethernet-exchange'}]}
broker_writer = EvidenceWriter(root, broker_meta)
broker_coverage = ingest_ethernet_broker_capture(broker_writer, (environment,), (broker_result,))
seal(broker_writer, [broker_coverage.to_dict()], outcome='failed', exit_code=None)
EvidenceBundle.open(root, broker_meta['experiment_id']).verify()

# A compatible second run retains a shaped write from the same logical port.
delay_settings = environment.plan.settings()
delay_network = next(machine for machine in delay_settings['machines'] if machine['id'] == GHOST)['world']['network']
delay_network['packet_loss_percent'] = 0
delay_network.pop('loss_seed')
delayed = replace(environment, plan=validate_network_environment(delay_settings))
delay_router = EthernetPeerRouter(delayed, tuple(ports.values()), apply_shaping=True)
delayed_route = delay_router.route(sent, affected)
delay_ns = delay_network['latency_ms'] * 1_000_000
delayed_write = EthernetExchange(sent, affected, EthernetDelivery(sent, received, delayed_route.decision,
                                                                    delayed_route.kind, delayed_route.frame), ImpairmentObservation(
    delayed_route.decision.shaping, 1, received, delayed_route.frame, 'written', delay_ns,
))
delayed_return_route = delay_router.route(received, return_packet)
delayed_return = EthernetExchange(received, return_packet, EthernetDelivery(received, sent, delayed_return_route.decision,
                                                                            delayed_return_route.kind, delayed_return_route.frame))
delay_captures = (EthernetPortCapture(sent, (denied, delayed_write), True, (101, 102 + delay_ns)),
                  EthernetPortCapture(received, (delayed_return,), True, (103,)))
delayed_result = replace(broker_result, captures=delay_captures, window_end_ns=104 + delay_ns,
                         environment_sha256=delayed.plan.sha256)
delayed_world = validate_world(machine_settings(delayed, GHOST)['world'])
delay_writer = EvidenceWriter(root, {**broker_meta, 'experiment_id': '1a' * 16,
                                    'world': delayed_world.settings(), 'world_sha256': delayed_world.sha256})
delay_coverage = ingest_ethernet_broker_capture(delay_writer, (delayed,), (delayed_result,))
seal(delay_writer, [delay_coverage.to_dict()], outcome='failed', exit_code=None)

# Complete synthetic lifecycle coverage lets these sealed broker runs exercise replay readback.
broker_source = '2a' * 16
broker_successor = '2b' * 16
broker_manifest_pin = None
for identifier, replay_of in ((broker_source, None), (broker_successor, broker_source)):
    broker_replay_meta = metadata()
    broker_replay_meta.update(experiment_id=identifier, world=broker_world.settings(), world_sha256=broker_world.sha256,
                              replay_of=replay_of)
    broker_replay_meta['collectors'].append(ETHERNET_BROKER_COLLECTOR.to_dict())
    if replay_of is not None:
        broker_replay_meta['replay_source_manifest_sha256'] = broker_manifest_pin
    replay_writer = EvidenceWriter(root, broker_replay_meta)
    replay_writer.add_artifact('source-log', 'test-source', io.BytesIO(b'start\\nexecute\\nfinish\\n'))
    replay_writer.add_event({**observed(), 'experiment_id': identifier})
    replay_coverage = ingest_ethernet_broker_capture(replay_writer, (environment,), (broker_result,))
    seal(replay_writer, [coverage(), replay_coverage.to_dict()])
    if replay_of is None:
        broker_manifest_pin = EvidenceBundle.open(root, identifier).manifest.sha256

builder = FixtureProfileReportTests()
builder.root = root
builder.next_run = int('c' * 32, 16)
builder.bundle(fixture_exit=1)
builder.root = Path(sys.argv[2])
builder.root.mkdir(mode=0o700)
builder.next_run = int('d' * 32, 16)
candidate = builder.bundle(world='broken-internet', fixture_exit=0, paired=True, timeout=73)
candidate_world = candidate.manifest.run.to_dict()

def seed_corroboration(destination, run_id, *, rcode, status, retain_scope=True, include_tcp=False, interrupted=False):
    staged = PairedHttpStoreTests()
    startup = PairedNetworkSmokeStoreTests()
    try:
        staged.setUp()
        startup.setUp()
        startup.prefix = staged.prefix
        qualification = None
        if include_tcp:
            launch = launch_record(TAP_SCOPE[0].boot_id)
            clock = replace(launch.finished.clock, time_namespace_inode=2**63 + 17)
            qualification = replace(launch, finished=replace(launch.finished, clock=clock))
        admission = startup._host_admission(
            run_id=run_id, host_boot_id=TAP_SCOPE[0].boot_id, qualification=qualification,
        )
        if retain_scope:
            admission = replace(admission, capture_scope=TAP_SCOPE)
        staged._reserve(run_id=run_id, dns_scope=TAP_SCOPE, include_tcp=include_tcp)
        staged.store.stage_simulator_readiness(run_id, staged.prefix, host_admission=admission)
        staged.store.stage_capture(run_id, fixture_console(), interrupted=interrupted)
        query, response = exchange(rcode=rcode)
        pcap = PacketCapturePcap()
        pcap.append(query, seconds=1_800_000_000, nanoseconds=950_000_000)
        pcap.append(response, seconds=1_800_000_000, nanoseconds=955_000_123)
        controls = {}
        if include_tcp:
            controls = dict(zip(('syn', 'syn_ack', 'ack'), handshake(), strict=True))
            # The handshake spans a second boundary beyond JavaScript's exact integer range.
            stamps = (1_800_000_000_999_999_831, 1_800_000_001_000_000_074, 1_800_000_001_000_000_086)
            for frame, stamp in zip(controls.values(), stamps, strict=True):
                seconds, nanos = divmod(stamp, 1_000_000_000)
                pcap.append(frame, seconds=seconds, nanoseconds=nanos)
        frames = (query, response, *controls.values())
        words = (9, 129, 1, 9, 129) if include_tcp else (9, 129)
        kernel_records = tuple(tap_auxdata(frame, word) for frame, word in zip(frames, words, strict=True))
        terminal = staged._terminal(run_id=run_id)
        if interrupted:
            staged.store.stage_packet_prefix(run_id, PairedPacketPrefix(
                run_id=run_id, before=TAP_BEFORE, after=TAP_AFTER, pcap=pcap.to_bytes(), packet_records=pcap.record_count,
                include_tcp=include_tcp, limit=None, packet_auxdata=kernel_records,
            ))
            terminal = replace(terminal, outcome=Outcome.FAILED, exit_code=None, evidence=EvidenceStatus.PARTIAL)
        else:
            observed = envelope(pcap, run_id=run_id, kernel_packets=pcap.record_count, kernel_drops=0,
                                include_tcp=include_tcp, packet_auxdata=kernel_records if include_tcp else None)
            staged.store.stage_dns_capture(run_id, observed)
        access = HTTP_ACCESS_LINE.replace(b'"status":"200"', f'"status":"{status}"'.encode('ascii'))
        console = staged.prefix + encode_http_console_row(access, offset=0)
        staged.store.stage_http_capture(run_id, staged._evidence(console, run_id=run_id))
        bundle = staged.store.publish(terminal)
        copytree(staged.root / run_id, destination / run_id)
        return {'id': run_id, 'world_sha256': bundle.manifest.run.to_dict()['world_sha256'],
                'query': query.hex(), 'response': response.hex(), 'http': access.hex(),
                'tcp': {key: frame.hex() for key, frame in controls.items()}}
    finally:
        startup.doCleanups()
        staged.doCleanups()

corroboration_inputs = {
    'primary': seed_corroboration(root, '4' * 32, rcode=0, status=200, include_tcp=True),
    'prefix': seed_corroboration(root, '3a' * 16, rcode=0, status=200, interrupted=True),
    'candidate': seed_corroboration(builder.root, '5' * 32, rcode=3, status=503),
    'legacy': seed_corroboration(builder.root, '6' * 32, rcode=0, status=200, retain_scope=False),
}

# Keep a strict-compatible run outside the workspace's primary inventory.
archived_id = '7' * 32
archived_world = load_world(Path('examples/ghost-internet.v1.json'))
fields = {**metadata(), 'experiment_id': archived_id, 'world': archived_world.settings(), 'world_sha256': archived_world.sha256}
fields['collectors'].append({'id': 'timeline-source', 'version': '1'})
archived = EvidenceWriter(builder.root, fields)
archived_prefix, archived_line = b'header\\n', b'original bytes from the archived strict candidate\\n'
archived.add_artifact('archived-log', 'test-source', io.BytesIO(archived_prefix + archived_line))
archived.add_event({**observed(), 'experiment_id': archived_id, 'event_id': 'archived-evidence',
                    'payload': {'phase': 'archived-evidence'},
                    'raw_ref': {'artifact_id': 'archived-log', 'offset': len(archived_prefix), 'length': len(archived_line)}})
seal(archived, [{**coverage(), 'artifact_id': 'archived-log'}])

backend = RecordingBackend()
backend.hooks['stop'] = _fail
controller = Controller(Path(sys.argv[3]) / 'controller.sqlite3', LAB_ID, backend, lab_binding_sha256=LAB_BINDING_SHA256)
pending = controller.run(SPEC)
assert pending.recovery_required and pending.cleanup is CleanupStatus.FAILED
udp = UdpPeerProbePacketTests()
try:
    udp.setUp()
    udp.root = Path(sys.argv[4])
    packet, report = udp.make_packet()
finally:
    udp.doCleanups()
batch = UdpPeerProbeBatchPacketTests()
workload_peak = 9007199254740993
# Both inodes would round to the same JavaScript number.
namespaces = {'pid': {'device': 2**53 + 3, 'inode': 2**64 - 1}, 'time': {'device': 2**53 + 3, 'inode': 2**64 - 2}}
try:
    batch.setUp()
    batch.directory = Path(sys.argv[4]) / BATCH_RUN
    batch.directory.mkdir(mode=0o700)
    measured = batch.measured_result(exact_membership=True)
    retired = snapshot(101, 106, 1, peak=workload_peak, usage=183, pids=frozenset({measured.workload.controller_pid}))
    profile = launch_profile(tuple(role.guest for pair in batch.pairs for role in (pair.sender, pair.receiver)))
    workload = replace(measured.workload, retired=retired, launch_profile=profile)
    ceiling = 2**64 - 1
    workload = replace(workload,
        before=memory_sample(workload.before, limit=ceiling, events=(2, 0, 0, 0, 0)),
        admitted=memory_sample(workload.admitted, limit=ceiling, events=(3, 0, 0, 0, 0)),
        retired=memory_sample(workload.retired, limit=ceiling, events=(5, 2**53 + 7, 2, 0, 0)))
    workload = with_observer_namespaces(workload, namespaces=namespaces)
    _, batch_report = batch.make_packet(result=replace(measured, workload=workload))
finally:
    batch.doCleanups()

# Use the native study's packet preparation and offline verifier with synthetic sources.
# The placeholder console pins provide fixture identity without opening a native provider.
dns_root = Path(sys.argv[5])
fixture_inputs = dns_root.parent / 'dns-fixture-inputs'
fixture_inputs.mkdir(mode=0o700)
pins = iter(NativeUdpProbeConsole(PurePosixPath(f'/synthetic/dns/{i}/console'), LogIdentity(1, i), LogIdentity(1, 10 + i))
            for i in range(1, 5))
with patch('test_qemu_dns_frontend_study.observe_empty_udp_probe_console', side_effect=lambda *args, **kwargs: next(pins)):
    groups = _groups(fixture_inputs, 65534, example=Path('examples/networks/shared-dns-segments.json'))
run_id = '6' * 32
dns_clock = 9007199254740992
observed_envs, exits, resumes = [], [], []
for group in groups:
    environment = group.environment
    policy = NetworkPolicy((environment,))
    scopes, consoles = [], []
    for client, probe in zip(group.clients, group.probes, strict=True):
        port = client.guest.port
        routes = compile_scoped_guest_routes(environment.plan, probe.machine_id, port.guest_mac.hex(':'))
        raw_console = expected_scoped_route_readiness(routes) + encode_dns_frontend_result(probe, probe.expected_reply)
        consoles.append((port, raw_console))
        arp = arp_request(source=probe.local_address, target=probe.frontend_address, source_mac=port.guest_mac,
                          sender_mac=port.guest_mac)
        exchanges = []
        for ingress in (arp, _dns_frame(probe, port)):
            reply = respond_to_dns_frame(policy, port, ingress)
            exchanges.append(EthernetExchange(port, ingress, EthernetDelivery(port, port, reply.decision, reply.kind, reply.frame)))
        ordinal = len(exits) + 1
        scopes.append(EthernetPortCapture(port, tuple(exchanges), True, (dns_clock + 20 + ordinal, dns_clock + 40 + ordinal)))
        exits.append(NativeQemuExit(BatchOwner(run_id, BOOT, client.member, f'{ordinal:032x}'),
                                   BatchGeneration(2000 + ordinal, 4000 + ordinal, f'{ordinal:064x}')))
        resumes.append((client.member, dns_clock + ordinal))
    capture = EthernetServiceResult(environment.instance_id, 'ports-closed', None, tuple(scopes), False,
                                   dns_clock, dns_clock + 60, environment.plan.sha256)
    evidence = verify_dns_frontend_probe_capture(environment, ports=tuple(port for port, _ in consoles),
                                                  consoles=dict(consoles), capture=capture)
    observed_envs.append(NativeDnsFrontendObservation(tuple(consoles), capture, evidence))
dns_result = NativeDnsFrontendStudyResult(run_id, tuple(observed_envs), tuple(exits), tuple(resumes))
dns_files, dns_marker, dns_report = _prepare_study(run_id, groups, dns_result)
dns_directory = dns_root / run_id
dns_directory.mkdir(mode=0o700)
for name, raw in dns_files.items():
    (dns_directory / name).write_bytes(raw)
(dns_directory / 'complete.json').write_bytes(dns_marker)
assert verify_dns_frontend_study_packet(dns_directory) == dns_report

isolation_studies = {}
isolation_study_root = Path(sys.argv[6])
for label, run_id, generate in (('measured', '1' * 32, measured_observations),
                                ('unmeasured', '2' * 32, original_observations),
                                ('legacy', '4' * 32, measured_observations),
                                ('profiled', '5' * 32, measured_observations),
                                ('memory', '6' * 32, measured_observations),
                                ('startup', '3' * 32, listener_observations)):
    groups, result = generate()
    exits = tuple(replace(exit, owner=replace(exit.owner, run_id=run_id)) for exit in result.exits)
    workload = result.workload
    if workload is not None:
        retired = snapshot(100, 108, 1, peak=workload_peak, usage=14, pids=frozenset({workload.controller_pid}))
        profile = launch_profile(tuple(item.guest for group in groups for item in group.guests)) if label != 'legacy' else None
        workload = replace(workload, run_id=run_id, retired=retired, launch_profile=profile)
        if label in ('measured', 'memory'):
            workload = with_memory_control(workload, limit=None, events=(1, 2**64 - 1, 0, 0, 0))
        if label == 'measured':
            workload = with_observer_namespaces(workload, namespaces=namespaces)
    result = replace(result, run_id=run_id, exits=exits, workload=workload)
    if result.listener_startup is not None:
        first, second, *other = result.listener_startup
        result = replace(result, listener_startup=(replace(first, monotonic_ns=second.monotonic_ns),
                                                   replace(second, monotonic_ns=first.monotonic_ns), *other))
    files, marker = prepare_isolation_study(run_id, groups, result)
    directory = isolation_study_root / run_id
    directory.mkdir(mode=0o700)
    for name, raw in files.items():
        (directory / name).write_bytes(raw)
    (directory / 'complete.json').write_bytes(marker)
    isolation_studies[label] = verify_isolation_study_packet(directory)

print(json.dumps({
    'primary': {'canonical': recorded.canonical_json.decode('ascii'), 'sha256': recorded.sha256},
    'candidate': {'world': candidate_world['world'], 'sha256': candidate_world['world_sha256']},
    'corroboration': corroboration_inputs,
    'quiet_runs': quiet_runs,
    'tree_id': tree_id,
    'controller_run': pending.run_id,
    'udp_packet': report,
    'udp_batch': batch_report,
    'udp_workload_peak': str(workload_peak),
    'isolation_packet': (canonical_json(isolation_packet()) + b'\\n').decode('ascii'),
    'enterprise_packet': (canonical_json(enterprise_packet()) + b'\\n').decode('ascii'),
    'proxy_packet': (canonical_json(enterprise_packet(proxy=True)) + b'\\n').decode('ascii'),
    'dns_study': dns_report,
    'isolation_studies': isolation_studies,
    'dns_clock': {'start': str(dns_clock), 'end': str(dns_clock + 60), 'first_resume': str(dns_clock + 1),
                  'first_query': str(dns_clock + 41)},
}))
`;
const recoverTestController = `
from pathlib import Path
import sys
sys.path.insert(0, 'tests')
from chameleon.controller import CleanupStatus, Controller
from test_controller import LAB_ID, LAB_BINDING_SHA256, SPEC, RecordingBackend

backend = RecordingBackend()
controller = Controller(Path(sys.argv[1]) / 'controller.sqlite3', LAB_ID, backend, lab_binding_sha256=LAB_BINDING_SHA256)
restored = controller.recover(expected_spec=SPEC, expected_run_id=sys.argv[2])
assert restored.run_id == sys.argv[2] and not restored.pending and restored.cleanup is CleanupStatus.VERIFIED
assert backend.calls == ['stop', 'finalize_interrupted', 'reset', 'verify_idle']
`;

function readIsolationDocument(text) {
  return JSON.parse(text, (key, value, context) =>
    typeof value === 'number' && (key === 'window_start_ns' || key === 'window_end_ns') ? context.source : value);
}

function readExactStudyJson(text, retainInteger = token => token) {
  return JSON.parse(text, (_key, value, context) =>
    typeof value === 'number' && Number.isInteger(value) && !Number.isSafeInteger(value) ? retainInteger(context.source) : value);
}

async function checkInvalidGuestEvidence(page, origin, endpoint, packet, mutations = {}) {
  const match = url => url.origin === origin && url.pathname === `/api/v1/${endpoint}/${packet.run_id}`;
  const rejected = page.getByRole('alert').filter({ hasText: 'evidence layout' });
  const manifest = page.getByText(packet.manifest_sha256, { exact: true });
  const retry = page.getByRole('button', { name: 'Retry packet', exact: true });
  const fields = [['generation', 'argv_sha256'], ['owner', 'launch_id'], ['generation', 'pid']];
  const duplicates = fields.map(([section, field]) => [`duplicate ${field}`, report => {
    const exits = report.pairs?.flatMap(pair => pair.recorded_clean_exits) ?? report.recorded_clean_exits;
    const first = exits[0];
    const last = exits.at(-1);
    assert.notEqual(first.owner.member.domain_uuid, last.owner.member.domain_uuid);
    if (report.pairs || report.environments || endpoint === 'isolation-studies') {
      assert.notEqual(first.owner.member.instance_id, last.owner.member.instance_id);
    }
    assert.notEqual(first[section][field], last[section][field]);
    last[section][field] = first[section][field];
  }]);
  const reverseTicks = report => {
    const exits = report.pairs?.flatMap(pair => pair.recorded_clean_exits) ?? report.recorded_clean_exits;
    const first = exits[0].generation;
    const last = exits.at(-1).generation;
    assert.notDeepEqual(first.start_ticks, last.start_ticks);
    [first.start_ticks, last.start_ticks] = [last.start_ticks, first.start_ticks];
  };
  const invalid = [...duplicates, ['reversed guest start ticks', reverseTicks], ...Object.entries(mutations)];
  for (const [index, [label, mutate]] of invalid.entries()) {
    await page.route(match, async route => {
      const response = await route.fetch();
      assert.equal(response.status(), 200);
      // Preserve large numeric tokens and the wire distinction between numbers and strings.
      const report = readExactStudyJson(await response.text(), JSON.rawJSON);
      const original = JSON.stringify(report);
      mutate(report);
      const body = JSON.stringify(report);
      assert.notEqual(body, original, label);
      await route.fulfill({ response, body });
    }, { times: 1 });
    const received = page.waitForResponse(response => match(new URL(response.url())));
    if (index === 0) await page.getByRole('combobox', { name: 'Packet run ID' }).selectOption(packet.run_id);
    else await retry.click();
    assert.equal((await received).status(), 200);
    await rejected.or(manifest).first().waitFor();
    assert.equal(await rejected.count(), 1, `${endpoint} accepted ${label}`);
    assert.equal(await manifest.count(), 0);
    assert.equal(await page.locator('.workload-launch').count(), 0);
    assert.equal(await page.getByRole('combobox', { name: 'Environment instance', exact: true }).count(), 0);
    assert.equal(await page.getByRole('button', { name: 'Inspect control-forwarded', exact: true }).count(), 0);
  }
}

async function checkRegistry(page, registryRow, registryId) {
  await registryRow.click();
  const registryPane = page.getByRole('region', { name: 'Run evidence', exact: true });
  await registryPane.getByText(registryId, { exact: true }).waitFor();
  const operation = registryPane.getByRole('combobox', { name: 'Kind', exact: true });
  const registryEvents = registryPane.getByRole('table', { name: 'Timeline observations', exact: true });
  await registryEvents.getByRole('button', { name: /<mark>test<\/mark>/ }).waitFor();
  assert.equal(await registryEvents.locator('mark').count(), 0);
  await operation.selectOption('registry-value-set');
  const unnamed = registryEvents.getByRole('button', { name: /shared view · Unnamed value/ });
  const literal = registryEvents.getByRole('button', { name: /32-bit view · Value "\(Default\)"/ });
  await unnamed.waitFor();
  await literal.waitFor();
  assert.equal(await registryEvents.getByRole('button').count(), 2);
  await literal.press('Enter');
  const inspector = registryPane.getByRole('region', { name: 'Selected evidence' });
  await inspector.getByRole('button', { name: 'UTF-8', exact: true }).click();
  const selected = JSON.parse(await inspector.locator('pre.run-preview-text:visible').textContent());
  assert.equal(selected.operation, 'registry-value-set');
  assert.equal(selected.value_name, '(Default)');
  assert.equal(selected.view, '32-bit');
  await inspector.getByRole('button', { name: 'Close', exact: true }).click();
  await registryPane.getByLabel('Search full timeline').fill('no-such-value');
  await registryPane.getByRole('button', { name: 'Search run', exact: true }).click();
  await registryPane.getByRole('status').filter({ hasText: /No matching events.*Coverage is incomplete/ }).waitFor();
  assert.equal(await registryPane.getByRole('button', { name: 'Prepare replay' }).count(), 0);
}

async function checkReadOnlyWorld(page, session, version) {
  // Keep the fixture in canonical key order so the expected bytes and digest
  // are independent of the browser's world serializer.
  const world = version === 3 ? {
    experiment: { restore_snapshot: true, timeout_seconds: 3 },
    name: 'custom',
    network: {
      dns: { mode: 'simulated', response: 'nxdomain' },
      external_access: false,
      http: { enabled: true, status_code: 503 },
      https: { enabled: true, status_code: 200 },
      latency_ms: 250, loss_seed: 42, packet_loss_percent: 50,
    },
    version: 3,
  } : {
    experiment: { restore_snapshot: true, timeout_seconds: 3 },
    name: 'custom',
    network: {
      dns: { mode: 'simulated', response: 'address' },
      external_access: false,
      http: { enabled: true, outage: { count: 2, first: 3 }, status_code: 200 },
      latency_ms: 0, packet_loss_percent: 0,
    },
    version: 2,
  };
  const bytes = Buffer.from(JSON.stringify(world));
  const digest = createHash('sha256').update(bytes).digest('hex');
  const inventoryUrl = url => url.origin === session.origin && url.pathname === '/api/v1/runs'
    && !url.searchParams.has('source');
  await page.route(inventoryUrl, async route => {
    const response = await route.fetch();
    const inventory = await response.json();
    const run = inventory.runs.find(item => item.availability === 'sealed');
    assert.ok(run);
    await route.fulfill({ response, json: {
      ...inventory, next_cursor: null, runs: [{ ...run, world: 'custom', world_sha256: digest }],
    } });
  }, { times: 1 });
  await page.getByLabel('Bearer token', { exact: true }).fill(session.bearer_token);
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  const row = page.getByRole('complementary', { name: 'Experiment inventory' }).getByRole('button', { name: /^Custom run / });
  const runId = await row.locator('.run-id').getAttribute('title');
  assert.match(runId, /^[0-9a-f]{32}$/);
  const editor = page.getByRole('region', { name: 'World configuration' });
  const preset = editor.getByLabel('Preset', { exact: true });
  const timeout = editor.getByLabel('Timeout (seconds)');
  const exportButton = editor.getByRole('button', { name: 'Export JSON', exact: true });
  const heading = editor.getByRole('heading', {
    name: version === 3 ? 'Recorded service responses' : 'Recorded HTTP outage', exact: true,
  });
  async function openRecord(config) {
    await page.route(url => url.origin === session.origin && url.pathname === `/api/v1/runs/${runId}/world`,
      route => route.fulfill({ json: { experiment_id: runId, world: config, world_sha256: digest } }), { times: 1 });
    await row.click();
    await page.getByRole('button', { name: 'Open recorded world', exact: true }).click();
  }
  await page.getByRole('button', { name: 'World editor', exact: true }).click();
  await preset.selectOption('slow-internet');
  await timeout.fill('119');
  await openRecord(world);
  await heading.waitFor();
  const expected = version === 3
    ? ['NXDOMAIN', '503', '200', '250 ms', '50%', '42']
    : ['Only accepted HTTP requests count, starting at 1.', 'Requests 3–4 · HTTP 503', 'HTTP 200 from request 5 onward'];
  for (const text of [`Schema v${version} · Read only`, ...expected, runId, digest]) {
    await editor.getByText(text, { exact: true }).waitFor();
  }
  assert.equal(await editor.locator('form, input, select, textarea').count(), 0);
  const pending = page.waitForEvent('download');
  await exportButton.click();
  const download = await pending;
  assert.equal(download.suggestedFilename(), `custom.v${version}.${digest}.json`);
  assert.deepEqual(await readFile(await download.path()), bytes);
  await editor.getByRole('button', { name: 'Return to v1 editor' }).click();
  assert.equal(await preset.inputValue(), 'slow-internet');
  assert.equal(await timeout.inputValue(), '119');
  assert.equal(await exportButton.isDisabled(), true);

  // A different valid policy with the original digest must fail verification.
  const changed = structuredClone(world);
  if (version === 3) changed.network.https.status_code = 503;
  else changed.network.http.outage.first = 4;
  await openRecord(changed);
  await editor.getByRole('alert').filter({ hasText: 'The recorded world does not match the selected run.' }).waitFor();
  assert.equal(await heading.count(), 0);
  assert.equal(await exportButton.isDisabled(), true);
  assert.equal(await timeout.inputValue(), '119');
  await page.getByRole('button', { name: 'Disconnect', exact: true }).click();
  await page.getByRole('heading', { name: 'Connect to the workspace' }).waitFor();
}

async function checkObserverNamespaces(page) {
  await page.getByText('PID · device 9007199254740995 · inode 18446744073709551615', { exact: true }).waitFor();
  await page.getByText('Time · device 9007199254740995 · inode 18446744073709551614', { exact: true }).waitFor();
}

async function checkLaunchProfile(page, packet) {
  const summary = page.getByText('Recorded launch profile', { exact: true });
  await summary.click();
  const panel = page.locator('.workload-launch');
  const guests = panel.getByRole('combobox', { name: 'Guest', exact: true });
  const profile = packet.workload_resources.launch_profile;
  assert.deepEqual(await guests.locator('option').allTextContents(),
    packet.resume_ack_ns.map(member => `${member.instance_id} / ${member.machine_id}`));
  for (const member of packet.resume_ack_ns) {
    await guests.selectOption(member.domain_uuid);
    const guest = profile.guests[member.domain_uuid];
    await panel.getByText(member.domain_uuid, { exact: true }).waitFor();
    await panel.getByText(`${guest.memory_mib} MiB`, { exact: true }).waitFor();
    for (const pin of [guest.kernel_sha256, guest.initrd_sha256, guest.kernel_cmdline_sha256]) {
      await panel.getByText(pin, { exact: true }).waitFor();
    }
  }
  await panel.getByText(profile.qemu_version.join('.'), { exact: true }).waitFor();
  for (const digest of [profile.executable_sha256, ...Object.values(profile.firmware)]) {
    await panel.getByText(digest, { exact: true }).waitFor();
  }
  const desktop = page.viewportSize();
  try {
    await page.setViewportSize({ width: 390, height: 860 });
    assert.ok(await panel.evaluate(element => element.scrollWidth <= element.clientWidth + 1));
  } finally {
    await page.setViewportSize(desktop);
  }
  await summary.click();
}

async function checkManagedIsolationCli(studies, workloadPeak, options) {
  const invoke = (args) => spawnSync(cliProgram, [...cliPrefix, 'network', ...args], {
    ...options, encoding: 'utf8', timeout: 10000,
  });
  for (const study of [studies.unmeasured, studies.measured]) {
    const directory = join(isolationStudyRoot, study.run_id);
    const marker = await readFile(join(directory, 'complete.json'));
    const manifestSha256 = createHash('sha256').update(marker).digest('hex');
    assert.equal(manifestSha256, study.manifest_sha256);
    const verified = invoke(['verify-isolation-study', directory, '--manifest-sha256', manifestSha256]);
    assert.equal(verified.status, 0, verified.error?.message ?? verified.stderr);
    assert.deepEqual(readExactStudyJson(verified.stdout), { ok: true, ...study });
  }

  const measured = studies.measured;
  const directory = join(isolationStudyRoot, measured.run_id);
  assert.equal(measured.workload_resources.lifetime_memory_peak_bytes, workloadPeak);
  const stalePin = studies.unmeasured.manifest_sha256;
  assert.notEqual(stalePin, measured.manifest_sha256);
  for (const [operation, args] of [['verify-isolation-study', []], ['inspect-isolation-study', ['--kind', 'workload']]]) {
    const refused = invoke([operation, directory, '--manifest-sha256', stalePin, ...args]);
    assert.equal(refused.status, 1, refused.error?.message ?? refused.stderr);
    assert.equal(refused.stdout, '');
    const problem = JSON.parse(refused.stderr);
    assert.equal(problem.ok, false);
    assert.match(problem.error, /manifest SHA-256/);
  }

  const control = measured.controls.find(row => row.instance_id === 'beta' && row.case === 'other-environment');
  const console = measured.consoles.find(row => row.instance_id === 'alpha' && row.role === 'witness');
  for (const [kind, args, selectors, locator] of [
    ['broker', ['--instance', 'beta', '--case', control.case], { instance_id: 'beta', case: control.case }, control.broker],
    ['console', ['--instance', 'alpha', '--role', 'witness', '--phase', 'started'],
      { instance_id: 'alpha', role: 'witness', phase: 'started' }, { artifact: console.artifact, ...console.started }],
    ['workload', [], {}, { artifact: measured.workload_resources.artifact }],
  ]) {
    const original = await readFile(join(directory, locator.artifact));
    const { offset = 0, length = original.length } = locator;
    const bytes = original.subarray(offset, offset + length);
    assert.equal(bytes.length, length);
    const inspected = invoke([
      'inspect-isolation-study', directory, '--manifest-sha256', measured.manifest_sha256, '--kind', kind, ...args,
    ]);
    assert.equal(inspected.status, 0, inspected.error?.message ?? inspected.stderr);
    assert.deepEqual(JSON.parse(inspected.stdout), {
      ok: true, run_id: measured.run_id, manifest_sha256: measured.manifest_sha256, kind,
      artifact: locator.artifact, offset, length, encoding: 'base64', data: bytes.toString('base64'),
      sha256: createHash('sha256').update(bytes).digest('hex'), ...selectors,
    });
  }
}

let server;
let browser;
try {
  await Promise.all([primaryRoot, controllerState, udpPacketRoot, dnsStudyRoot, isolationStudyRoot].map(path => mkdir(path, { mode: 0o700 })));
  // Stream the fixtures so longer workspace paths cannot exceed the Windows command-line limit.
  const seeded = spawnSync(python, ['-B', '-', primaryRoot, candidateRoot, controllerState, udpPacketRoot, dnsStudyRoot,
    isolationStudyRoot], {
    ...pythonOptions, input: evidenceSeed, encoding: 'utf8', timeout: 10000,
  });
  assert.equal(seeded.status, 0, seeded.error?.message ?? seeded.stderr);
  const {
    primary: expectedRecorded, candidate: expectedCandidate, controller_run: controllerRun, udp_packet: udpPacket,
    corroboration: corroborationInputs, quiet_runs: quietRuns, tree_id: treeId,
    udp_batch: udpBatch, udp_workload_peak: workloadPeak, isolation_packet: syntheticIsolationPacket,
    enterprise_packet: syntheticEnterprisePacket, proxy_packet: syntheticProxyPacket,
    dns_study: dnsStudy, dns_clock: dnsClock,
  } = JSON.parse(seeded.stdout);
  const { isolation_studies: isolationStudies } = readExactStudyJson(seeded.stdout);

  let serverOptions = pythonOptions;
  if (installedCli !== undefined || installedPython !== undefined) {
    const cwd = join(temporary, 'working');
    await mkdir(cwd, { mode: 0o700 });
    serverOptions = {
      ...pythonOptions, cwd,
      env: { ...pythonOptions.env, PYTHONSAFEPATH: '1' },
    };
    if (installedPython !== undefined) {
      // Isolated imports must resolve to the selected environment, even with system site packages enabled.
      const origin = spawnSync(installedPython, ['-I', '-B', '-c', `
from importlib.util import find_spec
from pathlib import Path
import sys, sysconfig
expected = Path(sysconfig.get_path('purelib')) / 'chameleon' / '__init__.py'
spec = find_spec('chameleon')
if (sys.prefix == sys.base_prefix or not spec or not spec.origin
    or not expected.resolve(strict=True).is_relative_to(Path(sys.prefix).resolve(strict=True))
    or Path(spec.origin).resolve(strict=True) != expected):
    raise SystemExit('Chameleon must be installed in the selected virtual environment')
`], { ...serverOptions, encoding: 'utf8', timeout: 10000 });
      assert.equal(origin.status, 0, origin.error?.message ?? origin.stderr);
    }
    for (const [root, id] of [[primaryRoot, 'a'.repeat(32)], [candidateRoot, 'd'.repeat(32)]]) {
      const verified = spawnSync(cliProgram, [...cliPrefix, 'evidence', 'verify', root, id], {
        ...serverOptions, encoding: 'utf8', timeout: 10000,
      });
      assert.equal(verified.status, 0, verified.error?.message ?? verified.stderr);
      const evidence = JSON.parse(verified.stdout);
      assert.equal(evidence.ok, true);
      assert.equal(evidence.manifest.run.experiment_id, id);
      assert.ok(evidence.manifest.events.size_bytes > 0);
    }
    const dnsVerified = spawnSync(cliProgram, [...cliPrefix, 'network', 'verify-dns-frontend-study', join(dnsStudyRoot, dnsStudy.run_id)], {
      ...serverOptions, encoding: 'utf8', timeout: 10000,
    });
    assert.equal(dnsVerified.status, 0, dnsVerified.error?.message ?? dnsVerified.stderr);
    assert.deepEqual(JSON.parse(dnsVerified.stdout), { ok: true, ...dnsStudy });
  }
  await checkManagedIsolationCli(isolationStudies, workloadPeak, serverOptions);

  let isolationBytes = Buffer.from(syntheticIsolationPacket, 'ascii');
  if (process.platform === 'linux') {
    const generated = spawnSync(cliProgram, [...cliPrefix, 'network', 'demo-broker-isolation'], {
      ...serverOptions, timeout: 15000,
    });
    assert.equal(generated.status, 0, generated.error?.message ?? generated.stderr?.toString('utf8'));
    isolationBytes = generated.stdout;
  }
  const isolationDigest = createHash('sha256').update(isolationBytes).digest('hex');
  const isolationText = isolationBytes.toString('ascii');
  const isolationDocument = readIsolationDocument(isolationText);
  const isolationFile = join(temporary, 'isolation.json');
  await writeFile(isolationFile, isolationBytes);
  const checkedIsolation = spawnSync(cliProgram, [...cliPrefix, 'network', 'verify-broker-isolation', isolationFile], {
    ...serverOptions, encoding: 'utf8', timeout: 10000,
  });
  assert.equal(checkedIsolation.status, 0, checkedIsolation.error?.message ?? checkedIsolation.stderr);
  const isolationCliReport = readIsolationDocument(checkedIsolation.stdout);
  assert.equal(isolationCliReport.ok, true);
  assert.equal(isolationCliReport.packet_sha256, isolationDigest);

  function enterpriseCapture(example, offlinePacket) {
    if (process.platform !== 'linux') return Buffer.from(offlinePacket, 'ascii');
    const generated = spawnSync(cliProgram, [...cliPrefix, 'network', 'demo-enterprise',
      join(repository, 'examples', example), '--instances', '3'], {
      ...serverOptions, timeout: 15000,
    });
    assert.equal(generated.status, 0, generated.error?.message ?? generated.stderr?.toString('utf8'));
    return generated.stdout;
  }
  const enterpriseBytes = enterpriseCapture('enterprise-network.v1.json', syntheticEnterprisePacket);
  const proxyPacketBytes = enterpriseCapture('networks/enterprise-proxy.v3.json', syntheticProxyPacket);
  const enterpriseDigest = createHash('sha256').update(enterpriseBytes).digest('hex');
  const enterpriseDocument = readExactStudyJson(enterpriseBytes.toString('ascii'));
  const enterpriseFile = join(temporary, 'enterprise.json');
  await writeFile(enterpriseFile, enterpriseBytes);

  const serve = ['research', 'serve', primaryRoot, '--candidate-root', candidateRoot, '--controller-state', controllerState,
    '--udp-packet-root', udpPacketRoot, '--dns-study-root', dnsStudyRoot, '--isolation-study-root', isolationStudyRoot, '--workspace'];
  server = spawn(cliProgram, [...cliPrefix, ...serve], {
    ...serverOptions, stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  server.stderr.setEncoding('utf8');
  server.stderr.on('data', chunk => { stderr = (stderr + chunk).slice(-4096); });
  const lines = createInterface({ input: server.stdout });
  const line = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Workspace did not announce readiness.')), 10000);
    lines.once('line', value => { clearTimeout(timer); resolve(value); });
    server.once('exit', status => { clearTimeout(timer); reject(new Error(`Workspace exited ${status}: ${stderr}`)); });
    server.once('error', error => { clearTimeout(timer); reject(error); });
  });
  const session = JSON.parse(line);
  assert.match(session.origin, /^http:\/\/127\.0\.0\.1:[0-9]+$/);
  assert.equal(session.workspace, `${session.origin}/workspace`);
  browser = await chromium.launch({
    ...(process.env.CHAMELEON_CHROMIUM
      ? { executablePath: process.env.CHAMELEON_CHROMIUM }
      : { channel: 'chrome' }),
    headless: true,
    args: ['--disable-background-networking', '--disable-component-update'],
  });
  const context = await browser.newContext({ viewport: { width: 1400, height: 950 }, acceptDownloads: true });
  await context.route('**/*', route => new URL(route.request().url()).origin === session.origin
    ? route.continue() : route.abort());
  const page = await context.newPage();
  page.setDefaultTimeout(8000);
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', message => {
    if (message.type() === 'error' && /Content Security Policy/i.test(message.text())) errors.push(message.text());
  });
  const entry = await page.goto(session.workspace);
  assert.equal(entry.status(), 200);
  assert.match(entry.headers()['content-security-policy'], /connect-src 'self'/);
  const denied = await page.evaluate(async () => (await fetch('/api/v1/runs')).status);
  assert.equal(denied, 401);
  const controllerDenied = await page.evaluate(async () => (await fetch('/api/v1/controller/status')).status);
  assert.equal(controllerDenied, 401);
  const packetDenied = await page.evaluate(async () => (await fetch('/api/v1/udp-probes')).status);
  assert.equal(packetDenied, 401);
  const dnsDenied = await page.evaluate(async () => (await fetch('/api/v1/dns-studies')).status);
  assert.equal(dnsDenied, 401);
  const isolationStudiesDenied = await page.evaluate(async () => (await fetch('/api/v1/isolation-studies')).status);
  assert.equal(isolationStudiesDenied, 401);
  const enterprisePath = '/api/v1/network/enterprise-demo/verify';
  const enterpriseDenied = await page.evaluate(async path => (await fetch(path, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
  })).status, enterprisePath);
  assert.equal(enterpriseDenied, 401);
  await page.getByLabel('Bearer token', { exact: true }).fill('invalid-smoke-test-token');
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  await page.getByRole('alert').filter({ hasText: 'valid bearer credential' }).waitFor();
  await page.getByLabel('Bearer token', { exact: true }).fill(session.bearer_token);
  await page.getByRole('button', { name: 'Connect', exact: true }).click();

  await page.getByRole('button', { name: 'UDP probes', exact: true }).click();
  await page.getByRole('heading', { name: 'UDP probe packets', exact: true }).waitFor();
  await checkInvalidGuestEvidence(page, session.origin, 'udp-probes', udpPacket, {
    'reversed UDP exits': report => report.recorded_clean_exits.reverse(),
  });
  const udpDetail = page.waitForResponse(response => new URL(response.url()).pathname === `/api/v1/udp-probes/${udpPacket.run_id}`);
  await page.getByRole('button', { name: 'Retry packet', exact: true }).click();
  const udpDetailResponse = await udpDetail;
  assert.equal(udpDetailResponse.status(), 200, await udpDetailResponse.text());
  assert.equal(await page.getByRole('heading', { name: 'Workload resources', exact: true }).count(), 0);
  const brokerPath = join(udpPacketRoot, udpPacket.run_id, 'broker.jsonl');
  const brokerBytes = await readFile(brokerPath);
  const denial = udpPacket.exchanges.find(item => item.outcome === 'reply-denied');
  assert.ok(denial);
  await page.getByRole('button', { name: 'Inspect reply-denied', exact: true }).click();
  await page.getByRole('heading', { name: 'Raw broker exchange', exact: true }).waitFor();
  const raw = page.locator('pre').filter({ hasText: '"egress":null' });
  await raw.waitFor();
  assert.equal(await raw.textContent(), brokerBytes.subarray(denial.offset, denial.offset + denial.length).toString('utf8'));
  assert.deepEqual(await readFile(brokerPath), brokerBytes);

  try {
    await writeFile(brokerPath, Buffer.concat([brokerBytes, Buffer.from('\n')]));
    await page.getByRole('button', { name: 'Inspect control-forwarded', exact: true }).click();
    await page.getByRole('alert').filter({ hasText: 'failed verification' }).waitFor();
    assert.equal(await raw.count(), 0);
  } finally {
    await writeFile(brokerPath, brokerBytes);
  }
  await page.getByRole('button', { name: 'Verify packet again', exact: true }).click();
  await page.getByRole('button', { name: 'Inspect control-forwarded', exact: true }).click();
  const control = udpPacket.exchanges.find(item => item.outcome === 'control-forwarded');
  assert.ok(control);
  const reverified = page.getByLabel('Broker JSONL bytes', { exact: true });
  await reverified.waitFor();
  assert.equal(await reverified.textContent(), brokerBytes.subarray(control.offset, control.offset + control.length).toString('utf8'));

  await checkInvalidGuestEvidence(page, session.origin, 'udp-probes', udpBatch, {
    'namespaces without memory control': report => { delete report.workload_resources.memory_control; },
    'a missing time namespace': ({ workload_resources: w }) => { delete w.observer_namespaces.time; },
    'a repeated namespace pair': ({ workload_resources: w }) => { w.observer_namespaces.time = w.observer_namespaces.pid; },
    'an additional namespace': ({ workload_resources: w }) => { w.observer_namespaces.mnt = w.observer_namespaces.pid; },
    'an additional namespace field': ({ workload_resources: w }) => { w.observer_namespaces.pid.extra = 1; },
    'a zero device': ({ workload_resources: w }) => { w.observer_namespaces.time.device = 0; },
    'a quoted UDP inode': ({ workload_resources: w }) => { w.observer_namespaces.pid.inode = '18446744073709551615'; },
    'an overflowing inode': ({ workload_resources: w }) => { w.observer_namespaces.pid.inode = JSON.rawJSON('18446744073709551616'); },
    'an exponent in a device': ({ workload_resources: w }) => { w.observer_namespaces.time.device = JSON.rawJSON('1e0'); },
    'an overflowing leaf limit': report => { report.workload_resources.memory_control.limit_bytes = '18446744073709551616'; },
    'a fractional leaf limit rounded to one': report => {
      report.workload_resources.memory_control.limit_bytes = JSON.rawJSON('1.00000000000000000001');
    },
    'an event delta that underflows to zero': report => {
      report.workload_resources.memory_control.events_delta.oom = JSON.rawJSON('1e-400');
    },
    'a negative zero event delta': report => {
      report.workload_resources.memory_control.events_delta.oom_kill = JSON.rawJSON('-0');
    },
    'missing local events': report => { delete report.workload_resources.memory_control.events_delta.oom_kill; },
    'a negative local event delta': report => { report.workload_resources.memory_control.events_delta.low = -1; },
    'a leaf limit without a profile': report => { delete report.workload_resources.launch_profile; },
    'a duplicate traffic tag': ({ pairs }) => { pairs[1].traffic_tag_sha256 = pairs[0].traffic_tag_sha256; },
    'a resume at the exclusive window end': report => { report.resume_ack_ns.at(-1).monotonic_ns = report.window_end_ns; },
    'unordered receiver resumes': ({ resume_ack_ns: [a, b] }) => {
      [a.monotonic_ns, b.monotonic_ns] = [b.monotonic_ns, a.monotonic_ns];
    },
    'a barrier before the last receiver': report => { report.receiver_barrier_ns = report.resume_ack_ns[0].monotonic_ns; },
    'swapped receiver domains': ({ resume_ack_ns: [a, b] }) => {
      [a.domain_uuid, b.domain_uuid] = [b.domain_uuid, a.domain_uuid];
    },
  });
  const batchUrl = url => url.origin === session.origin && url.pathname === `/api/v1/udp-probes/${udpBatch.run_id}`;
  await page.route(batchUrl, async route => {
    const response = await route.fetch();
    const json = readExactStudyJson(await response.text(), JSON.rawJSON);
    json.workload_resources.launch_profile.guests[json.resume_ack_ns[0].domain_uuid].memory_mib = 192;
    await route.fulfill({ response, json });
  }, { times: 1 });
  await page.getByRole('button', { name: 'Retry packet', exact: true }).click();
  await page.getByRole('button', { name: 'Open kernel counter record', exact: true }).click();
  await page.getByRole('alert').filter({ hasText: 'launch profile differs' }).waitFor();
  assert.equal(await page.getByLabel('Kernel counter record', { exact: true }).count(), 0);
  assert.equal(await page.locator('.workload-launch').count(), 0);
  await page.route(batchUrl, async route => {
    const response = await route.fetch();
    const json = readExactStudyJson(await response.text(), JSON.rawJSON);
    json.workload_resources.memory_control.events_delta.low = 5;
    await route.fulfill({ response, json });
  }, { times: 1 });
  await page.getByRole('button', { name: 'Verify packet again', exact: true }).click();
  await page.getByRole('button', { name: 'Open kernel counter record', exact: true }).click();
  await page.getByRole('alert').filter({ hasText: 'memory limit or local event counts differ' }).waitFor();
  assert.equal(await page.getByLabel('Kernel counter record', { exact: true }).count(), 0);
  assert.equal(await page.getByText('Leaf memory limit', { exact: true }).count(), 0);

  const workload = udpBatch.workload_resources;
  const workloadPath = `/api/v1/udp-probes/${udpBatch.run_id}/workload-resources`;
  const matchesWorkload = url => url.origin === session.origin && url.pathname === workloadPath;
  const workloadBytes = await readFile(join(udpPacketRoot, udpBatch.run_id, workload.artifact));
  // Keep the digest consistent so only a check of the middle sample detects the changed inode.
  const changedSample = readExactStudyJson(workloadBytes.toString('utf8'), JSON.rawJSON);
  changedSample.admitted.observer_namespaces.pid.inode = JSON.rawJSON('18446744073709551613');
  const changedBytes = Buffer.from(JSON.stringify(changedSample) + '\n');
  const changedDigest = createHash('sha256').update(changedBytes).digest('hex');
  await page.route(batchUrl, async route => {
    const response = await route.fetch();
    const json = readExactStudyJson(await response.text(), JSON.rawJSON);
    json.workload_resources.artifact_sha256 = changedDigest;
    await route.fulfill({ response, json });
  }, { times: 1 });
  await page.route(matchesWorkload, async route => {
    const response = await route.fetch();
    const json = await response.json();
    json.artifact_sha256 = changedDigest;
    json.data = changedBytes.toString('base64');
    await route.fulfill({ response, json });
  }, { times: 1 });
  await page.getByRole('button', { name: 'Verify packet again', exact: true }).click();
  await page.getByRole('button', { name: 'Open kernel counter record', exact: true }).click();
  await page.getByRole('alert').filter({ hasText: 'observer namespaces differ' }).waitFor();
  assert.equal(await page.getByLabel('Kernel counter record', { exact: true }).count(), 0);
  assert.equal(await page.getByText('Observer namespaces', { exact: true }).count(), 0);
  await page.getByRole('button', { name: 'Verify packet again', exact: true }).click();
  await page.getByRole('heading', { name: 'Concurrent UDP probe batch', exact: true }).waitFor();
  await page.getByText('Receiver barrier', { exact: true }).waitFor();
  await page.getByText(`${udpBatch.receiver_barrier_ns} ns`, { exact: true }).waitFor();
  const resumes = page.getByRole('table', { name: 'Resume acknowledgments', exact: true });
  assert.equal(await resumes.getByRole('row').count(), udpBatch.resume_ack_ns.length + 1);
  await page.getByRole('heading', { name: 'Workload resources', exact: true }).waitFor();
  await page.getByText('Exact PIDs checked at each sample', { exact: true }).waitFor();
  await page.getByText(`${workloadPeak} bytes`, { exact: true }).waitFor();
  await page.getByText('18446744073709551615 bytes', { exact: true }).waitFor();
  await page.getByText('low 3 · high 9007199254740999 · max 2 · oom 0 · oom_kill 0', { exact: true }).waitFor();
  await checkObserverNamespaces(page);
  assert.equal(workload.membership_verification, 'exact-pid-set');
  const workloadArtifact = readExactStudyJson(workloadBytes.toString('utf8'));
  assert.equal(workloadArtifact.schema_version, 5);
  assert.deepEqual(workloadArtifact.launch_profile, workload.launch_profile);
  await checkLaunchProfile(page, udpBatch);
  const admittedPids = [workloadArtifact.controller_pid, ...workloadArtifact.guests.map(guest => guest.pid)].sort((a, b) => a - b);
  const membershipPids = text => text.trimEnd().split('\n').map(Number).sort((a, b) => a - b);
  assert.deepEqual(membershipPids(workloadArtifact.admitted.membership.before), admittedPids);
  assert.deepEqual(membershipPids(workloadArtifact.admitted.membership.after), admittedPids);
  const showWorkload = page.getByRole('button', { name: 'Open kernel counter record', exact: true });
  const workloadRaw = page.getByLabel('Kernel counter record', { exact: true });
  await page.route(matchesWorkload, async route => {
    const original = await route.fetch();
    const altered = await original.json();
    const changed = Buffer.from(altered.data, 'base64');
    changed[0] ^= 1;
    await route.fulfill({ response: original, json: { ...altered, data: changed.toString('base64') } });
  }, { times: 1 });
  await showWorkload.click();
  await page.getByRole('alert').filter({ hasText: 'The kernel counter record failed its SHA-256 check.' }).waitFor();
  assert.equal(await workloadRaw.count(), 0);
  await page.getByRole('button', { name: 'Verify packet again', exact: true }).click();
  const workloadPending = page.waitForResponse(response => matchesWorkload(new URL(response.url())));
  await showWorkload.click();
  const workloadResponse = await workloadPending;
  assert.equal(workloadResponse.status(), 200);
  assert.equal(new URL(workloadResponse.url()).searchParams.get('manifest_sha256'), udpBatch.manifest_sha256);
  const workloadRecord = await workloadResponse.json();
  assert.equal(workloadRecord.artifact_sha256, workload.artifact_sha256);
  assert.deepEqual(Buffer.from(workloadRecord.data, 'base64'), workloadBytes);
  await workloadRaw.waitFor();
  assert.equal(await workloadRaw.textContent(), workloadBytes.toString('utf8'));
  const instance = page.getByRole('combobox', { name: 'Environment instance' });
  const batchRaw = page.getByLabel('Broker JSONL bytes', { exact: true });
  const inspectBatchDenial = async pair => {
    const denial = pair.exchanges.find(item => item.outcome === 'reply-denied');
    assert.ok(denial);
    const artifact = join(udpPacketRoot, udpBatch.run_id, pair.artifacts['broker.jsonl']);
    const bytes = await readFile(artifact);
    const expected = bytes.subarray(denial.offset, denial.offset + denial.length).toString('utf8');
    await page.getByRole('button', { name: 'Inspect reply-denied', exact: true }).click();
    await batchRaw.waitFor();
    assert.equal(await batchRaw.textContent(), expected);
    return { artifact, bytes, expected };
  };
  const [first, second] = udpBatch.pairs;
  await instance.selectOption(first.instance_id);
  const firstBroker = await inspectBatchDenial(first);
  await instance.selectOption(second.instance_id);
  await batchRaw.waitFor({ state: 'detached' });
  const secondBroker = await inspectBatchDenial(second);
  assert.notEqual(firstBroker.expected, secondBroker.expected);
  try {
    await writeFile(firstBroker.artifact, Buffer.concat([firstBroker.bytes, Buffer.from('\n')]));
    await page.getByRole('button', { name: 'Inspect control-forwarded', exact: true }).click();
    await page.getByRole('alert').filter({ hasText: 'failed verification' }).waitFor();
    assert.equal(await batchRaw.count(), 0);
  } finally {
    await writeFile(firstBroker.artifact, firstBroker.bytes);
  }
  await page.getByRole('button', { name: 'Verify packet again', exact: true }).click();
  await instance.waitFor();
  assert.equal(await instance.inputValue(), second.instance_id);
  await inspectBatchDenial(second);

  const isolation = page.getByRole('region', { name: 'Local broker isolation study', exact: true });
  const isolationInput = isolation.getByLabel('Isolation packet', { exact: true });
  const isolationButton = isolation.getByRole('button', { name: 'Verify isolation packet', exact: true });
  const isolationRaw = isolation.getByLabel('Isolation broker JSONL bytes', { exact: true });
  const isolationPath = '/api/v1/network/broker-isolation/verify';
  const selectIsolation = (name, buffer) => isolationInput.setInputFiles({ name, mimeType: 'application/json', buffer });
  const verifyIsolation = async () => {
    const pending = page.waitForResponse(response => new URL(response.url()).pathname === isolationPath
      && response.request().method() === 'POST');
    await isolationButton.click();
    return pending;
  };
  await isolation.waitFor();
  assert.equal(await isolationButton.isEnabled(), false);
  await isolationInput.setInputFiles(isolationFile);
  const isolationResponse = await verifyIsolation();
  assert.equal(isolationResponse.status(), 200, await isolationResponse.text());
  assert.deepEqual(isolationResponse.request().postDataBuffer(), isolationBytes);
  const isolationReport = await isolationResponse.json();
  assert.equal(isolationReport.scope, 'local-udp-broker-isolation');
  assert.equal(isolationReport.packet_sha256, isolationDigest);
  assert.equal(isolationReport.window_start_ns, isolationDocument.window_start_ns);
  assert.equal(isolationReport.window_end_ns, isolationDocument.window_end_ns);
  assert.deepEqual({
    ...isolationReport,
    environments: isolationReport.environments.map(({ controls, ...environment }) => ({
      ...environment, controls: controls.map(({ raw_row, ...control }) => control),
    })),
  }, isolationCliReport);
  assert.deepEqual(isolationReport.environments.map(environment => environment.instance_id), ['alpha', 'beta']);
  await isolation.getByText(isolationDigest, { exact: true }).waitFor();
  for (const [instanceId, caseName, egress, outcome] of [
    ['alpha', 'other-environment', null, 'Denied'], ['beta', 'witness-control', 'witness', 'Forwarded to witness'],
  ]) {
    const table = isolation.getByRole('table', { name: `Isolation controls in ${instanceId}`, exact: true });
    await table.waitFor();
    assert.equal(await table.getByRole('row').count(), 8);
    const inspect = { name: `Inspect ${caseName} in ${instanceId}`, exact: true };
    const button = table.getByRole('button', inspect);
    const row = table.getByRole('row').filter({ has: page.getByRole('button', inspect) });
    await row.getByRole('cell', { name: outcome, exact: true }).waitFor();
    const verified = isolationReport.environments.find(environment => environment.instance_id === instanceId);
    const control = verified.controls.find(item => item.case === caseName);
    const stored = isolationDocument.environments.find(environment => environment.instance_id === instanceId);
    const recordedPort = stored.ports.find(port => port.machine_id === control.ingress_machine);
    const originalRow = Buffer.from(recordedPort.broker_jsonl, 'ascii')
      .subarray(control.offset, control.offset + control.length).toString('ascii');
    assert.equal(control.egress_machine, egress);
    assert.equal(control.raw_row, originalRow);
    assert.ok(originalRow.endsWith('\n'));
    await button.click();
    await isolationRaw.waitFor();
    assert.equal(await isolationRaw.textContent(), originalRow);
  }

  const witnessEof = '"machine_id":"witness","receive_eof":true';
  const tamperedIsolation = isolationText.replace(witnessEof, witnessEof.replace('true', 'false'));
  assert.notEqual(tamperedIsolation, isolationText);
  for (const [name, bytes] of [
    ['tampered.json', Buffer.from(tamperedIsolation, 'ascii')],
    ['malformed.json', Buffer.from('{"version":1,"version":1}', 'ascii')],
  ]) {
    await selectIsolation(name, bytes);
    await isolationRaw.waitFor({ state: 'detached' });
    assert.equal(await isolation.getByRole('table').count(), 0);
    const rejected = await verifyIsolation();
    assert.equal(rejected.status(), 400);
    await isolation.getByRole('alert').filter({ hasText: 'could not be verified' }).waitFor();
    assert.equal(await isolationRaw.count(), 0);
    assert.equal(await isolation.getByRole('table').count(), 0);
  }
  assert.deepEqual(await readFile(isolationFile), isolationBytes);

  await page.getByRole('button', { name: 'Enterprise demo', exact: true }).click();
  const enterpriseInput = page.getByLabel('Enterprise packet', { exact: true });
  const enterpriseButton = page.getByRole('button', { name: 'Verify enterprise packet', exact: true });
  const enterpriseInstance = page.getByRole('combobox', { name: 'Environment instance', exact: true });
  const verifyEnterprise = async () => {
    const pending = page.waitForResponse(response => new URL(response.url()).pathname === enterprisePath
      && response.request().method() === 'POST');
    await enterpriseButton.click();
    return pending;
  };
  await enterpriseInput.waitFor();
  assert.equal(await enterpriseButton.isEnabled(), false);
  await enterpriseInput.setInputFiles(enterpriseFile);
  const enterpriseResponse = await verifyEnterprise();
  assert.equal(enterpriseResponse.status(), 200, await enterpriseResponse.text());
  assert.deepEqual(enterpriseResponse.request().postDataBuffer(), enterpriseBytes);
  const enterpriseReport = await enterpriseResponse.json();
  assert.equal(enterpriseReport.version, 1);
  assert.equal(enterpriseReport.scope, 'local-enterprise-network-demo');
  assert.equal(enterpriseReport.packet_sha256, enterpriseDigest);
  assert.equal(enterpriseReport.instance_count, process.platform === 'linux' ? 3 : 2);
  assert.equal(enterpriseReport.window_start_ns, String(enterpriseDocument.window_start_ns));
  assert.equal(enterpriseReport.window_end_ns, String(enterpriseDocument.window_end_ns));
  assert.deepEqual(enterpriseReport.instances.map(item => item.instance_id),
    enterpriseDocument.instances.map(item => item.instance_id));
  for (const [index, verified] of enterpriseReport.instances.entries()) {
    assert.deepEqual(verified.clients, [
      { machine_id: 'workstation-a', dns_response: 'address', http_status: 200 },
      { machine_id: 'workstation-b', dns_response: 'nxdomain', http_status: 503 },
    ]);
    assert.equal(verified.peer_deliveries, 1);
    assert.equal(verified.peer_denials, 1);
    assert.deepEqual(verified.ports, enterpriseDocument.instances[index].ports.map(port => ({
      ...port, exchanges: port.exchanges.map(row => ({ ...row, completed_ns: String(row.completed_ns) })),
    })));
  }
  await enterpriseInstance.waitFor();
  assert.equal(await enterpriseInstance.inputValue(), 'instance-01');
  await page.getByText(enterpriseDigest, { exact: true }).waitFor();

  const enterpriseInspectA = page.getByRole('button', { name: 'Inspect workstation-a', exact: true });
  const enterpriseInspectB = page.getByRole('button', { name: 'Inspect workstation-b', exact: true });
  const enterpriseOutcomes = page.getByRole('table', { name: 'Verified outcomes for instance-01', exact: true });
  const firstWorkstation = enterpriseOutcomes.getByRole('row').filter({ has: enterpriseInspectA });
  const secondWorkstation = enterpriseOutcomes.getByRole('row').filter({ has: enterpriseInspectB });
  await firstWorkstation.getByRole('cell', { name: 'Address', exact: true }).waitFor();
  await firstWorkstation.getByRole('cell', { name: '200', exact: true }).waitFor();
  await firstWorkstation.getByRole('cell', { name: 'SYN forwarded', exact: true }).waitFor();
  await secondWorkstation.getByRole('cell', { name: 'NXDOMAIN', exact: true }).waitFor();
  await secondWorkstation.getByRole('cell', { name: '503', exact: true }).waitFor();
  await secondWorkstation.getByRole('cell', { name: 'SYN denied', exact: true }).waitFor();
  await enterpriseOutcomes.getByRole('cell', { name: 'SYN received', exact: true }).waitFor();

  const enterpriseIngress = page.getByLabel('Original ingress frame', { exact: true });
  const enterpriseEgress = page.getByLabel('Original egress frame', { exact: true });
  const enterpriseReceived = page.getByRole('region', { name: 'Independently received frames', exact: true });
  const inspectEnterpriseDns = async index => {
    const workstation = enterpriseDocument.instances[index].ports[0];
    await enterpriseInspectA.click();
    await page.getByRole('button', { name: 'Inspect DNS query', exact: true }).click();
    await enterpriseIngress.waitFor();
    assert.equal(await enterpriseIngress.textContent(), workstation.exchanges[0].ingress);
    assert.equal(await enterpriseEgress.textContent(), workstation.exchanges[0].egress);
    for (const [index, label] of ['DNS reply', 'HTTP SYN-ACK', 'HTTP response'].entries()) {
      assert.equal(await enterpriseReceived.getByLabel(label, { exact: true }).textContent(), workstation.received[index]);
    }
  };
  await inspectEnterpriseDns(0);
  const lastEnterprise = enterpriseDocument.instances.at(-1);
  assert.notEqual(lastEnterprise.ports[0].exchanges[0].ingress, enterpriseDocument.instances[0].ports[0].exchanges[0].ingress);
  await enterpriseInstance.selectOption(lastEnterprise.instance_id);
  await enterpriseIngress.waitFor({ state: 'detached' });
  await inspectEnterpriseDns(enterpriseDocument.instances.length - 1);
  for (const width of [390, 1024]) {
    await page.setViewportSize({ width, height: 850 });
    const [contentWidth, viewportWidth] = await page.evaluate(() => [document.documentElement.scrollWidth, window.innerWidth]);
    assert.ok(contentWidth <= viewportWidth, `Enterprise demo expanded the ${viewportWidth}px viewport to ${contentWidth}px.`);
  }
  await page.setViewportSize({ width: 1400, height: 950 });
  await enterpriseInspectB.click();
  await page.getByRole('button', { name: 'Inspect Application server SYN', exact: true }).click();
  await page.getByText('No egress written', { exact: true }).waitFor();
  assert.equal(await enterpriseIngress.textContent(), lastEnterprise.ports[1].exchanges[4].ingress);
  assert.equal(await enterpriseEgress.count(), 0);
  await page.getByRole('button', { name: 'Inspect application-server', exact: true }).click();
  assert.equal(await enterpriseReceived.getByLabel('Received application server SYN', { exact: true }).textContent(),
    lastEnterprise.ports[2].received[0]);

  // A complete packet cannot borrow a received server frame from an overlapping environment.
  const firstReceive = JSON.stringify(enterpriseDocument.instances[0].ports[2].received);
  const otherReceive = JSON.stringify(lastEnterprise.ports[2].received);
  const enterpriseText = enterpriseBytes.toString('ascii');
  const wrongEnterprise = enterpriseText.replace(`"received":${firstReceive}`, `"received":${otherReceive}`);
  assert.notEqual(wrongEnterprise, enterpriseText);
  await enterpriseInput.setInputFiles({
    name: 'changed-enterprise.json', mimeType: 'application/json', buffer: Buffer.from(wrongEnterprise, 'ascii'),
  });
  await enterpriseReceived.waitFor({ state: 'detached' });
  assert.equal(await enterpriseInstance.count(), 0);
  const rejectedEnterprise = await verifyEnterprise();
  assert.equal(rejectedEnterprise.status(), 400);
  await page.getByRole('alert').filter({ hasText: 'could not be verified' }).waitFor();
  assert.equal(await enterpriseIngress.count(), 0);

  await enterpriseInput.setInputFiles(enterpriseFile);
  await page.route(url => url.pathname === enterprisePath, async route => {
    const response = await route.fetch();
    assert.equal(response.status(), 200);
    const report = await response.json();
    assert.equal(report.packet_sha256, enterpriseDigest);
    report.instances[0].ports[0].exchanges[0].ingress = lastEnterprise.ports[0].exchanges[0].ingress;
    await route.fulfill({ response, json: report });
  }, { times: 1 });
  assert.equal((await verifyEnterprise()).status(), 200);
  await page.getByRole('alert').filter({ hasText: 'The verification response does not match the selected enterprise packet.' }).waitFor();
  assert.equal(await enterpriseInstance.count(), 0);
  assert.equal(await enterpriseIngress.count(), 0);
  // Even a response that repeats the selected bytes and digest cannot extend the exchange deadline.
  const lateCapture = readExactStudyJson(enterpriseText, JSON.rawJSON);
  const deadline = BigInt(enterpriseDocument.window_start_ns) + 10_000_000_000n;
  lateCapture.window_end_ns = JSON.rawJSON(String(deadline + 1n));
  lateCapture.instances.at(-1).ports[1].exchanges.at(-1).completed_ns = JSON.rawJSON(String(deadline));
  const lateBytes = Buffer.from(JSON.stringify(lateCapture));
  await enterpriseInput.setInputFiles({ name: 'late.json', mimeType: 'application/json', buffer: lateBytes });
  assert.equal((await verifyEnterprise()).status(), 400);
  const lateReport = structuredClone(enterpriseReport);
  lateReport.packet_sha256 = createHash('sha256').update(lateBytes).digest('hex');
  lateReport.window_end_ns = String(deadline + 1n);
  lateReport.instances.at(-1).ports[1].exchanges.at(-1).completed_ns = String(deadline);
  await page.route(url => url.pathname === enterprisePath, route => route.fulfill({ json: lateReport }), { times: 1 });
  assert.equal((await verifyEnterprise()).status(), 200);
  await page.getByRole('alert').filter({ hasText: 'The verification response does not match the selected enterprise packet.' }).waitFor();
  assert.equal(await enterpriseInstance.count(), 0);
  assert.equal(await enterpriseIngress.count(), 0);
  assert.deepEqual(await readFile(enterpriseFile), enterpriseBytes);

  await enterpriseInput.setInputFiles({
    name: 'enterprise-proxy.json', mimeType: 'application/json', buffer: proxyPacketBytes,
  });
  const proxyResponse = await verifyEnterprise();
  assert.equal(proxyResponse.status(), 200, await proxyResponse.text());
  assert.deepEqual(proxyResponse.request().postDataBuffer(), proxyPacketBytes);
  const proxyReport = await proxyResponse.json();
  assert.equal(proxyReport.version, 2);
  assert.equal(proxyReport.packet_sha256, createHash('sha256').update(proxyPacketBytes).digest('hex'));
  for (const instance of proxyReport.instances) {
    assert.deepEqual(instance.clients, [
      { machine_id: 'workstation-a', dns_response: 'address', http_status: 200, http_proxy: true, http_port: 3128 },
      { machine_id: 'workstation-b', dns_response: 'nxdomain', http_status: 503, http_proxy: false, http_port: 8080 },
    ]);
  }
  await firstWorkstation.getByRole('cell', { name: 'Simulated proxy · TCP 3128', exact: true }).waitFor();
  await secondWorkstation.getByRole('cell', { name: 'Direct · TCP 8080', exact: true }).waitFor();
  for (const mutation of [{ http_port: 8080 }, { http_proxy: false, http_port: 8080 }]) {
    const changed = structuredClone(proxyReport);
    Object.assign(changed.instances.at(-1).clients[0], mutation);
    await page.route(url => url.pathname === enterprisePath, route => route.fulfill({ json: changed }), { times: 1 });
    assert.equal((await verifyEnterprise()).status(), 200);
    await page.getByRole('alert').filter({ hasText: 'The verification response does not match the selected enterprise packet.' }).waitFor();
    assert.equal(await enterpriseInstance.count(), 0);
    assert.equal(await enterpriseOutcomes.count(), 0);
  }

  await page.getByRole('button', { name: 'DNS studies', exact: true }).click();
  await page.getByRole('heading', { name: 'DNS study packets', exact: true }).waitFor();
  await checkInvalidGuestEvidence(page, session.origin, 'dns-studies', dnsStudy, {
    'a rounded process ID': report => {
      const generation = report.recorded_clean_exits[0].generation;
      generation.pid = JSON.rawJSON(`${generation.pid}.00000000000000000001`);
    },
    'interleaved DNS environments': ({ recorded_clean_exits: exits, resume_ack_ns: acks }) => {
      const last = exits.length - 1;
      assert.notEqual(acks[0].instance_id, acks[last].instance_id);
      [exits[0], exits[last]] = [exits[last], exits[0]];
      // Swap the matching identities while preserving acknowledgment times.
      for (const i of [0, last]) Object.assign(acks[i], exits[i].owner.member);
    },
  });
  await page.getByRole('button', { name: 'Retry packet', exact: true }).click();
  await page.getByText(`${dnsClock.start}–${dnsClock.end} ns`, { exact: true }).waitFor();
  await page.getByText('Resume acknowledgments', { exact: true }).click();
  const dnsResumes = page.getByRole('table', { name: 'Recorded resume acknowledgments', exact: true });
  assert.equal(await dnsResumes.getByRole('row').count(), dnsStudy.resume_ack_ns.length + 1);
  await dnsResumes.getByText(`${dnsClock.first_resume} ns`, { exact: true }).waitFor();
  const dnsInstance = page.getByRole('combobox', { name: 'Environment instance' });
  const dnsRaw = page.getByLabel('Original bytes (base64)', { exact: true });
  const dnsDirectory = join(dnsStudyRoot, dnsStudy.run_id);
  const [alpha, beta] = dnsStudy.environments;
  const dnsClient = 'address-client';
  const openDnsArtifact = async (environment, kind, machine = dnsClient) => {
    const path = `/api/v1/dns-studies/${dnsStudy.run_id}/artifacts/${kind}`;
    const response = page.waitForResponse(item => new URL(item.url()).pathname === path && item.request().method() === 'GET');
    await page.getByRole('button', { name: `Inspect ${kind} for ${machine}`, exact: true }).click();
    const received = await response;
    assert.deepEqual(Object.fromEntries(new URL(received.url()).searchParams), {
      manifest_sha256: dnsStudy.manifest_sha256, instance_id: environment.instance_id, machine_id: machine,
    });
    return received;
  };
  const inspectDnsArtifact = async (environment, kind, machine = dnsClient) => {
    const exchange = environment.exchanges.find(item => item.machine_id === machine);
    const { artifact, offset, length } = exchange[kind];
    const file = join(dnsDirectory, artifact);
    const bytes = await readFile(file);
    const data = bytes.subarray(offset, offset + length).toString('base64');
    const response = await openDnsArtifact(environment, kind, machine);
    assert.equal(response.status(), 200);
    assert.deepEqual(await response.json(), {
      run_id: dnsStudy.run_id, manifest_sha256: dnsStudy.manifest_sha256, instance_id: environment.instance_id,
      machine_id: machine, artifact, offset, length, encoding: 'base64', data,
    });
    await dnsRaw.filter({ hasText: data }).waitFor();
    assert.equal(await dnsRaw.textContent(), data);
    return { file, bytes, data };
  };
  await dnsInstance.selectOption(alpha.instance_id);
  const clients = page.getByRole('table', { name: 'Client exchanges', exact: true });
  const addressClient = clients.getByRole('row').filter({ has: page.getByRole('rowheader', { name: dnsClient }) });
  const nxdomainClient = clients.getByRole('row').filter({ has: page.getByRole('rowheader', { name: 'nxdomain-client' }) });
  await page.getByText('shared-dns', { exact: true }).waitFor();
  for (const value of ['staff', '192.0.2.53', 'A record']) {
    await addressClient.getByRole('cell', { name: value, exact: true }).waitFor();
  }
  await addressClient.getByText(`${dnsClock.first_query} ns`, { exact: true }).waitFor();
  for (const value of ['applications', '198.51.100.53', 'NXDOMAIN']) {
    await nxdomainClient.getByRole('cell', { name: value, exact: true }).waitFor();
  }
  const alphaBroker = await inspectDnsArtifact(alpha, 'broker');
  const alphaConsole = await inspectDnsArtifact(alpha, 'console');
  await inspectDnsArtifact(alpha, 'broker', 'nxdomain-client');
  await inspectDnsArtifact(alpha, 'console', 'nxdomain-client');
  await dnsInstance.selectOption(beta.instance_id);
  await dnsRaw.waitFor({ state: 'detached' });
  const betaBroker = await inspectDnsArtifact(beta, 'broker');
  assert.notEqual(alphaBroker.data, betaBroker.data);
  try {
    const corruptConsole = Buffer.from(alphaConsole.bytes);
    corruptConsole[0] ^= 1;
    await writeFile(alphaConsole.file, corruptConsole);
    assert.equal((await openDnsArtifact(beta, 'console')).status(), 503);
    await page.getByRole('alert').filter({ hasText: 'failed verification' }).waitFor();
    assert.equal(await dnsRaw.count(), 0);
  } finally {
    await writeFile(alphaConsole.file, alphaConsole.bytes);
  }
  await page.getByRole('button', { name: 'Verify packet again', exact: true }).click();
  await dnsInstance.waitFor();
  assert.equal(await dnsInstance.inputValue(), beta.instance_id);
  await inspectDnsArtifact(beta, 'console');
  await inspectDnsArtifact(beta, 'broker', 'nxdomain-client');
  await inspectDnsArtifact(beta, 'console', 'nxdomain-client');

  await page.getByRole('button', { name: 'Isolation studies', exact: true }).click();
  await page.getByRole('heading', { name: 'Isolation study packets', exact: true }).waitFor();
  const studyRun = page.getByRole('combobox', { name: 'Packet run ID' });
  const studyInstance = page.getByRole('combobox', { name: 'Environment instance' });
  const studyControls = page.getByRole('table', { name: 'Isolation controls', exact: true });
  const studyRaw = page.getByLabel('Original isolation bytes (base64)', { exact: true });
  const studyWorkload = page.getByRole('heading', { name: 'Workload resources', exact: true });
  const { unmeasured: plainStudy, measured: measuredStudy, startup: startupStudy } = isolationStudies;
  await checkInvalidGuestEvidence(page, session.origin, 'isolation-studies', plainStudy, {
    'an exponent in the packet version': report => { report.version = JSON.rawJSON(`${report.version}e0`); },
  });
  const plainDetail = page.waitForResponse(response => new URL(response.url()).pathname === `/api/v1/isolation-studies/${plainStudy.run_id}`);
  await page.getByRole('button', { name: 'Retry packet', exact: true }).click();
  const plainResponse = await plainDetail;
  assert.equal(plainResponse.status(), 200, await plainResponse.text());
  assert.equal((await plainResponse.json()).manifest_sha256, plainStudy.manifest_sha256);
  await studyControls.waitFor();
  assert.equal(await studyWorkload.count(), 0);
  assert.equal(await page.getByRole('button', { name: /^Inspect startup sample for / }).count(), 0);

  const studyDetailPath = `/api/v1/isolation-studies/${measuredStudy.run_id}`;
  await studyRun.selectOption(isolationStudies.legacy.run_id);
  await page.getByText(/This measurement has no launch profile/).waitFor();
  const unavailableLimit = page.getByText('Limit and local event counts unavailable in this record', { exact: true });
  const unavailableNamespaces = page.getByText('This record lacks PID and time namespace IDs for comparison.', { exact: true });
  await unavailableLimit.waitFor();
  await unavailableNamespaces.waitFor();
  assert.equal(await page.locator('.workload-launch').count(), 0);
  await studyRun.selectOption(isolationStudies.profiled.run_id);
  await page.getByText('Recorded launch profile', { exact: true }).waitFor();
  await unavailableLimit.waitFor();
  await page.getByRole('button', { name: 'Inspect workload counters', exact: true }).click();
  await studyRaw.waitFor();
  assert.equal(JSON.parse(Buffer.from(await studyRaw.textContent(), 'base64')).schema_version, 3);
  await studyRun.selectOption(isolationStudies.memory.run_id);
  await page.getByText('No leaf limit (max)', { exact: true }).waitFor();
  await unavailableNamespaces.waitFor();
  await page.getByRole('button', { name: 'Inspect workload counters', exact: true }).click();
  await studyRaw.waitFor();
  assert.equal(JSON.parse(Buffer.from(await studyRaw.textContent(), 'base64')).schema_version, 4);
  await page.route(url => url.origin === session.origin && url.pathname === studyDetailPath, async route => {
    const response = await route.fetch();
    const json = await response.json();
    const [a, b] = Object.values(json.workload_resources.launch_profile.guests);
    [a.initrd_sha256, b.initrd_sha256] = [b.initrd_sha256, a.initrd_sha256];
    await route.fulfill({ response, json });
  }, { times: 1 });
  await studyRun.selectOption(measuredStudy.run_id);
  await page.getByRole('alert').filter({ hasText: 'selected run and evidence layout' }).waitFor();
  assert.equal(await page.locator('.workload-launch').count(), 0);
  await page.route(url => url.origin === session.origin && url.pathname === studyDetailPath, async route => {
    const response = await route.fetch();
    const json = await response.json();
    json.workload_resources.launch_profile.firmware['bios-256k.bin'] = '0'.repeat(64);
    await route.fulfill({ response, json });
  }, { times: 1 });
  await page.getByRole('button', { name: 'Retry packet', exact: true }).click();
  await page.getByRole('button', { name: 'Inspect workload counters', exact: true }).click();
  await page.getByRole('alert').filter({ hasText: 'launch profile differs' }).waitFor();
  assert.equal(await page.locator('.workload-launch').count(), 0);
  assert.equal(await studyRaw.count(), 0);
  for (const mutate of [
    workload => { workload.memory_control.events_delta.high = JSON.rawJSON('18446744073709551615'); },
    workload => { workload.observer_namespaces.pid.inode = JSON.rawJSON('18446744073709551615'); },
    workload => { workload.observer_namespaces.time.device = '04'; },
    workload => { workload.observer_namespaces.pid.device = '18446744073709551616'; },
  ]) {
    await page.route(url => url.origin === session.origin && url.pathname === studyDetailPath, async route => {
      const response = await route.fetch();
      const json = await response.json();
      mutate(json.workload_resources);
      await route.fulfill({ response, json });
    }, { times: 1 });
    await page.getByRole('button', { name: 'Retry packet', exact: true }).click();
    await page.getByRole('alert').filter({ hasText: 'selected run and evidence layout' }).waitFor();
  }
  await page.route(url => url.origin === session.origin && url.pathname === studyDetailPath, async route => {
    const response = await route.fetch();
    const json = await response.json();
    delete json.workload_resources.observer_namespaces;
    await route.fulfill({ response, json });
  }, { times: 1 });
  await page.getByRole('button', { name: 'Retry packet', exact: true }).click();
  await unavailableNamespaces.waitFor();
  await page.getByRole('button', { name: 'Inspect workload counters', exact: true }).click();
  await page.getByRole('alert').filter({ hasText: 'observer namespaces differ' }).waitFor();
  assert.equal(await studyRaw.count(), 0);
  await page.route(url => url.origin === session.origin && url.pathname === studyDetailPath, async route => {
    const response = await route.fetch();
    const json = await response.json();
    json.workload_resources.memory_control.limit_bytes = '0';
    await route.fulfill({ response, json });
  }, { times: 1 });
  await page.getByRole('button', { name: 'Retry packet', exact: true }).click();
  await page.getByText('0 bytes', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Inspect workload counters', exact: true }).click();
  await page.getByRole('alert').filter({ hasText: 'memory limit or local event counts differ' }).waitFor();
  assert.equal(await studyRaw.count(), 0);
  assert.equal(await page.getByText('Leaf memory limit', { exact: true }).count(), 0);
  const studyDetail = page.waitForResponse(response => new URL(response.url()).pathname === studyDetailPath);
  await page.getByRole('button', { name: 'Retry packet', exact: true }).click();
  const studyDetailResponse = await studyDetail;
  assert.equal(studyDetailResponse.status(), 200, await studyDetailResponse.text());
  const studyReport = await studyDetailResponse.json();
  assert.equal(studyReport.manifest_sha256, measuredStudy.manifest_sha256);
  assert.equal(studyReport.scope, 'retained-native-udp-isolation-study');
  assert.equal(studyReport.version, 2);
  assert.equal(studyReport.controls.length, 14);
  assert.equal(studyReport.consoles.length, 6);
  assert.equal(studyReport.listener_barrier_ns, String(measuredStudy.listener_barrier_ns));
  assert.equal(studyReport.workload_resources.membership_verification, 'exact-pid-set');
  assert.equal(studyReport.workload_resources.lifetime_memory_peak_bytes, workloadPeak);
  await studyWorkload.waitFor();
  await page.getByText('No leaf limit (max)', { exact: true }).waitFor();
  await page.getByText('low 1 · high 18446744073709551615 · max 0 · oom 0 · oom_kill 0', { exact: true }).waitFor();
  await checkObserverNamespaces(page);
  await checkLaunchProfile(page, studyReport);

  const studyDirectory = join(isolationStudyRoot, measuredStudy.run_id);
  const openStudyArtifact = async (kind, selectors, button) => {
    const artifactPath = `${studyDetailPath}/artifacts/${kind}`;
    const pending = page.waitForResponse(response => new URL(response.url()).pathname === artifactPath
      && response.request().method() === 'GET');
    await page.getByRole('button', { name: button, exact: true }).click();
    const response = await pending;
    assert.deepEqual(Object.fromEntries(new URL(response.url()).searchParams), {
      manifest_sha256: measuredStudy.manifest_sha256, ...selectors,
    });
    return response;
  };
  const inspectStudyArtifact = async (kind, selectors, button, locator) => {
    const file = join(studyDirectory, locator.artifact);
    const bytes = await readFile(file);
    const { offset = 0, length = bytes.length } = locator;
    const extent = bytes.subarray(offset, offset + length);
    const data = extent.toString('base64');
    const response = await openStudyArtifact(kind, selectors, button);
    assert.equal(response.status(), 200, await response.text());
    assert.deepEqual(await response.json(), {
      run_id: measuredStudy.run_id, manifest_sha256: measuredStudy.manifest_sha256, kind,
      artifact: locator.artifact, offset, length, encoding: 'base64', data,
      sha256: createHash('sha256').update(extent).digest('hex'), ...selectors,
    });
    await studyRaw.filter({ hasText: data }).waitFor();
    assert.equal(await studyRaw.textContent(), data);
    return { file, bytes, extent };
  };
  const deniedControl = 'other-environment';
  const deniedButton = `Inspect broker record for ${deniedControl}`;
  const inspectDeniedControl = async (instanceId) => {
    const locator = measuredStudy.controls.find(row => row.instance_id === instanceId && row.case === deniedControl).broker;
    const row = studyControls.getByRole('row').filter({ has: page.getByRole('button', { name: deniedButton, exact: true }) });
    await row.getByRole('cell', { name: 'Denied', exact: true }).waitFor();
    const subject = await inspectStudyArtifact('broker', { instance_id: instanceId, case: deniedControl }, deniedButton, locator);
    const record = JSON.parse(subject.extent.toString('ascii'));
    assert.equal(record.payload.environment_id, instanceId);
    assert.equal(record.egress_frame, '');
    return subject.extent;
  };
  await studyInstance.selectOption('alpha');
  const alphaDenial = await inspectDeniedControl('alpha');
  const alphaWitness = measuredStudy.consoles.find(row => row.instance_id === 'alpha' && row.role === 'witness');
  const alphaReceipt = await inspectStudyArtifact('console', { instance_id: 'alpha', role: 'witness', phase: 'started' },
    'Inspect started receipt for witness', { artifact: alphaWitness.artifact, ...alphaWitness.started });
  assert.match(alphaReceipt.extent.toString('ascii'), /"instance_id":"alpha","phase":"started"/);

  await studyInstance.selectOption('beta');
  await studyRaw.waitFor({ state: 'detached' });
  const betaDenial = await inspectDeniedControl('beta');
  assert.notDeepEqual(alphaDenial, betaDenial);
  await inspectStudyArtifact('workload', {}, 'Inspect workload counters', studyReport.workload_resources);

  const studyManifestFile = join(studyDirectory, 'complete.json');
  const studyManifest = await readFile(studyManifestFile);
  try {
    // Preserve a valid packet while changing the exact bytes that bind the open report.
    const changedConsole = Buffer.concat([alphaReceipt.bytes, Buffer.from('Another retained console line\n', 'ascii')]);
    const changedManifest = JSON.parse(studyManifest);
    changedManifest.artifacts[alphaWitness.artifact] = {
      sha256: createHash('sha256').update(changedConsole).digest('hex'), size_bytes: changedConsole.length,
    };
    const changedManifestBytes = Buffer.from(JSON.stringify(changedManifest) + '\n');
    await writeFile(alphaReceipt.file, changedConsole);
    await writeFile(studyManifestFile, changedManifestBytes);
    const fresh = await page.evaluate(async ({ path, token }) => {
      const response = await fetch(path, { headers: { Authorization: `Bearer ${token}` } });
      return { status: response.status, report: await response.json() };
    }, { path: studyDetailPath, token: session.bearer_token });
    assert.equal(fresh.status, 200);
    assert.equal(fresh.report.manifest_sha256, createHash('sha256').update(changedManifestBytes).digest('hex'));
    assert.notEqual(fresh.report.manifest_sha256, measuredStudy.manifest_sha256);
    const stale = await openStudyArtifact('broker', { instance_id: 'beta', case: deniedControl }, deniedButton);
    assert.equal(stale.status(), 409);
    await page.getByRole('alert').waitFor();
    assert.equal(await studyRaw.count(), 0);
  } finally {
    await writeFile(alphaReceipt.file, alphaReceipt.bytes);
    await writeFile(studyManifestFile, studyManifest);
  }

  const startupPath = `/api/v1/isolation-studies/${startupStudy.run_id}`;
  const startupDetail = page.waitForResponse(response => new URL(response.url()).pathname === startupPath);
  await studyRun.selectOption(startupStudy.run_id);
  const startupResponse = await startupDetail;
  assert.equal(startupResponse.status(), 200, await startupResponse.text());
  const startupReport = await startupResponse.json();
  assert.equal(startupReport.version, 3);
  assert.deepEqual(startupReport.listener_startup, startupStudy.listener_startup.map(sample => ({
    ...sample, monotonic_ns: String(sample.monotonic_ns),
  })));
  await studyInstance.waitFor();
  assert.equal(await studyWorkload.count(), 0);
  assert.equal(await page.getByRole('button', { name: 'Inspect startup sample for sender' }).count(), 0);
  const startupTable = page.getByRole('table', { name: 'Guest console receipts', exact: true });
  const startupButton = startupTable.getByRole('button', { name: 'Inspect startup sample for witness', exact: true });
  const sample = startupReport.listener_startup.find(item => item.instance_id === 'alpha' && item.machine_id === 'witness');
  await startupTable.getByText(`${sample.monotonic_ns} ns`, { exact: true }).waitFor();
  const startupRawPath = `${startupPath}/artifacts/console`;
  const matchesStartupRaw = url => url.pathname === startupRawPath && url.searchParams.get('phase') === 'startup-prefix';
  const startupRead = page.waitForResponse(response => matchesStartupRaw(new URL(response.url())));
  await startupButton.click();
  const startupRawResponse = await startupRead;
  assert.equal(startupRawResponse.status(), 200, await startupRawResponse.text());
  const startupSelectors = { instance_id: 'alpha', role: 'witness', phase: 'startup-prefix' };
  assert.deepEqual(Object.fromEntries(new URL(startupRawResponse.url()).searchParams), {
    manifest_sha256: startupStudy.manifest_sha256, ...startupSelectors,
  });
  const startupFile = 'alpha.witness.console';
  const startupConsole = await readFile(join(isolationStudyRoot, startupStudy.run_id, startupFile));
  const startupBytes = startupConsole.subarray(0, sample.length);
  assert.ok(startupConsole.length > startupBytes.length);
  assert.match(startupBytes.toString('ascii'), /kernel console notice\r\n$/);
  assert.equal(createHash('sha256').update(startupBytes).digest('hex'), sample.sha256);
  assert.deepEqual(await startupRawResponse.json(), {
    run_id: startupStudy.run_id, manifest_sha256: startupStudy.manifest_sha256, kind: 'console', artifact: startupFile,
    offset: 0, length: sample.length, encoding: 'base64', data: startupBytes.toString('base64'), sha256: sample.sha256,
    ...startupSelectors,
  });
  await studyRaw.filter({ hasText: startupBytes.toString('base64') }).waitFor();

  // A self-consistent replacement slice still conflicts with the verified listener sample.
  await page.route(matchesStartupRaw, async route => {
    const original = await route.fetch();
    const current = await original.json();
    const changed = Buffer.from(current.data, 'base64');
    changed[0] ^= 1;
    await route.fulfill({ response: original, json: {
      ...current, data: changed.toString('base64'), sha256: createHash('sha256').update(changed).digest('hex'),
    } });
  });
  try {
    await startupButton.click();
    await page.getByRole('alert').filter({ hasText: 'does not match the selected artifact and byte range' }).waitFor();
    assert.equal(await studyRaw.count(), 0);
  } finally {
    await page.unroute(matchesStartupRaw);
  }

  await page.getByRole('button', { name: 'Evidence', exact: true }).click();
  await page.getByRole('button', { name: `Blackout run ${'a'.repeat(32)}`, exact: true }).click();
  await page.getByRole('heading', { name: 'Run evidence' }).waitFor();
  await page.locator('.run-event-link').first().click();
  const inspector = page.getByRole('region', { name: 'Selected evidence' });
  await inspector.getByRole('heading', { name: 'Selected evidence' }).waitFor();
  await inspector.getByText('source-log', { exact: true }).waitFor();
  const expectedBytes = /3c 3e ff 00 78 78 0d 0a/i;
  const dump = await inspector.locator('pre').filter({ hasText: expectedBytes }).innerText();
  assert.match(dump, expectedBytes);
  if (process.env.CHAMELEON_SCREENSHOT) {
    await page.screenshot({ path: process.env.CHAMELEON_SCREENSHOT, fullPage: true });
  }
  const replaySource = 'a'.repeat(32);
  const replayManifestPath = join(primaryRoot, replaySource, 'manifest.json');
  const replayManifest = await readFile(replayManifestPath);
  const replayManifestSha256 = createHash('sha256').update(replayManifest).digest('hex');
  const prepareReplay = page.getByRole('button', { name: 'Prepare replay', exact: true });
  async function requestReplayPlan() {
    const waiting = page.waitForResponse(response => new URL(response.url()).pathname === '/api/v1/replay/prepare'
      && response.request().method() === 'POST');
    await prepareReplay.click();
    const response = await waiting;
    assert.deepEqual(response.request().postDataJSON(), { run_id: replaySource, manifest_sha256: replayManifestSha256 });
    return response;
  }
  try {
    const resealed = JSON.parse(replayManifest);
    resealed.limitations.push('A different retained evidence revision.');
    await writeFile(replayManifestPath, JSON.stringify(resealed) + '\n');
    assert.equal((await requestReplayPlan()).status(), 409);
    await page.getByRole('alert').filter({ hasText: 'no longer matches the requested digest' }).waitFor();
    assert.equal(await page.getByRole('button', { name: 'Export plan', exact: true }).count(), 0);
  } finally {
    await writeFile(replayManifestPath, replayManifest);
  }
  const replayResponse = await requestReplayPlan();
  assert.equal(replayResponse.status(), 200);
  const replayPlan = await replayResponse.json();
  assert.equal(replayPlan.source_manifest_sha256, replayManifestSha256);
  await page.getByRole('heading', { name: 'Replay plan prepared' }).waitFor();
  const replayDownload = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export plan', exact: true }).click();
  assert.deepEqual(JSON.parse(await readFile(await (await replayDownload).path(), 'utf8')), replayPlan);

  const verifyReplay = page.getByRole('button', { name: 'Verify replay', exact: true });
  assert.equal(await verifyReplay.count(), 0);
  const replaySuccessor = '8'.repeat(32);
  const successorManifestPath = join(primaryRoot, replaySuccessor, 'manifest.json');
  const successorManifest = await readFile(successorManifestPath);
  const successorDigest = createHash('sha256').update(successorManifest).digest('hex');
  await page.getByRole('button', { name: `Blackout run ${replaySuccessor}`, exact: true }).click();
  const verifiedLineage = page.getByRole('region', { name: 'Replay lineage verified', exact: true });
  const exportLineage = page.getByRole('button', { name: 'Export verification', exact: true });
  await verifyReplay.waitFor();
  const verificationPath = '/api/v1/replay/verify';
  async function requestReplayVerification() {
    const waiting = page.waitForResponse(response => new URL(response.url()).pathname === verificationPath
      && response.request().method() === 'POST');
    await verifyReplay.click();
    const response = await waiting;
    assert.deepEqual(response.request().postDataJSON(), { run_id: replaySuccessor, manifest_sha256: successorDigest });
    return response;
  }

  const verified = await requestReplayVerification();
  assert.equal(verified.status(), 200);
  const lineage = await verified.json();
  assert.equal(lineage.scope, 'verified-replay-lineage');
  assert.deepEqual(lineage.source, { experiment_id: replaySource, manifest_sha256: replayManifestSha256, exit_code: 0 });
  assert.deepEqual(lineage.replay, { experiment_id: replaySuccessor, manifest_sha256: successorDigest, exit_code: 7 });
  await verifiedLineage.waitFor();
  assert.deepEqual(await verifiedLineage.locator('dt').allTextContents(), ['Verified source', 'Source exit code', 'Replay exit code']);
  assert.deepEqual(await verifiedLineage.locator('dd').allTextContents(), [replaySource, '0', '7']);
  const lineageDownload = page.waitForEvent('download');
  await exportLineage.click();
  const downloadedLineage = await lineageDownload;
  assert.equal(downloadedLineage.suggestedFilename(), `chameleon-${replaySuccessor}-replay-verification.json`);
  assert.deepEqual(JSON.parse(await readFile(await downloadedLineage.path(), 'utf8')), lineage);

  for (const alter of [
    report => ({ ...report, source: { ...report.source, manifest_sha256: '0'.repeat(64) } }),
    report => ({ ...report, replay: { ...report.replay, exit_code: 0 } }),
  ]) {
    await page.route(url => url.pathname === verificationPath, async route => {
      const response = await route.fetch();
      assert.equal(response.status(), 200);
      await route.fulfill({ response, json: alter(await response.json()) });
    }, { times: 1 });
    assert.equal((await requestReplayVerification()).status(), 200);
    await page.getByRole('alert').filter({ hasText: 'The verification response does not match the selected replay evidence.' }).waitFor();
    await verifiedLineage.waitFor({ state: 'detached' });
    assert.equal(await exportLineage.count(), 0);
  }
  assert.deepEqual(await readFile(replayManifestPath), replayManifest);
  assert.deepEqual(await readFile(successorManifestPath), successorManifest);

  await page.getByRole('button', { name: `Ghost Internet run ${'b'.repeat(32)}`, exact: true }).click();
  await checkEventSearch(page, session, primaryRoot);
  const views = page.getByRole('navigation', { name: 'Evidence views' });
  await views.getByRole('button', { name: 'Processes' }).click();
  const processes = page.getByRole('table', { name: 'Processes observations' });
  await processes.getByRole('row').filter({ hasText: '/fixture/child · PID 21' })
    .getByText('Parent PID 20 · Matching start on this page', { exact: true }).waitFor();
  await processes.getByRole('row').filter({ hasText: '/fixture/later · PID 22' })
    .getByText('Reported parent PID 20 · Link unobserved on this page', { exact: true }).waitFor();
  await views.getByRole('button', { name: 'Filesystem' }).click();
  await page.getByRole('button', { name: '/fixture/result.txt', exact: true }).click();
  await inspector.locator('pre.run-preview').filter({ hasText: '{"path": "/fixture/result.txt", "pid": 21}' }).waitFor();
  await views.getByRole('button', { name: 'Network' }).click();
  await page.getByRole('button', { name: 'HTTP 200', exact: true }).click();
  await inspector.locator('pre.run-preview').filter({ hasText: '{"request_event_id": "simulator-request", "status_code": 200}' }).waitFor();
  await inspector.getByRole('button', { name: 'Inspect related event' }).click();
  await inspector.locator('pre.run-preview').filter({ hasText: '{"host": "fixture.test", "method": "GET", "target": "/health"}' }).waitFor();

  await checkProcessTree(page, session, primaryRoot, treeId);
  await checkFileActivity(page, session, primaryRoot, treeId);

  const brokerRun = 'f'.repeat(32);
  await page.getByRole('button', { name: `Slow Internet run ${brokerRun}`, exact: true }).click();
  const kind = page.getByRole('region', { name: 'Run evidence' }).getByRole('combobox', { name: /^Kind/ });
  const brokerLabels = [
    'No output · Environment left · Ingress engineering / dev-client',
    'Simulated loss · Environment left · Ingress engineering / dev-client · Intended output finance / dev-broken',
    'Broker write · Environment left · Ingress finance / dev-broken · Output engineering / dev-client',
  ];
  await kind.selectOption('ethernet-exchange');
  const brokerTimeline = page.getByRole('table', { name: 'Timeline observations' });
  for (const label of brokerLabels) await brokerTimeline.getByRole('button', { name: label, exact: true }).waitFor();
  await views.getByRole('button', { name: 'Network', exact: true }).click();
  assert.equal(await kind.inputValue(), 'ethernet-exchange');
  const brokerNetwork = page.getByRole('table', { name: 'Network observations' });
  for (const label of brokerLabels) await brokerNetwork.getByRole('button', { name: label, exact: true }).waitFor();
  const lossBytes = page.waitForResponse(response => (
    new URL(response.url()).pathname.endsWith(`/runs/${brokerRun}/events/ethernet-exchange-2/raw`)
  ));
  await brokerNetwork.getByRole('button', { name: brokerLabels[1], exact: true }).click();
  const lossResponse = await lossBytes;
  assert.equal(lossResponse.status(), 200);
  const brokerRaw = await lossResponse.json();
  assert.equal(brokerRaw.raw_ref.artifact_id, 'ethernet-frames-1');
  assert.equal(Buffer.from(brokerRaw.data, 'base64').subarray(0, 4).toString('ascii'), 'CHE1');
  await inspector.getByText('Normalized payload', { exact: true }).click();
  await inspector.locator('pre').filter({ hasText: /"disposition": "simulated-loss"/ }).waitFor();
  await inspector.getByRole('button', { name: 'Hex', exact: true }).click();
  await inspector.locator('pre.run-preview').filter({ hasText: /43 48 45 31/ }).waitFor();

  await checkQuietCoverage(page, session, quietRuns);
  await checkPairedPackets(page, session, primaryRoot, corroborationInputs.primary);
  await checkPairedPackets(page, session, primaryRoot, corroborationInputs.prefix, { interrupted: true });

  const nav = page.getByRole('navigation', { name: 'Workspace views' });
  await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  const comparison = page.locator('.compare-workspace');
  const baseline = comparison.getByRole('group', { name: /^Baseline/ });
  const candidate = comparison.getByRole('group', { name: /^Candidate/ });
  const compareMode = comparison.getByLabel('Comparison mode', { exact: true });
  const exportReport = comparison.getByRole('button', { name: 'Export report JSON', exact: true });
  const reportPosts = [];
  const requestedReports = [];
  function reportRoute(request) {
    const url = new URL(request.url());
    if (request.method() === 'POST' && url.origin === session.origin &&
        ['/api/v1/compare', '/api/v1/fixture-profiles', '/api/v1/platform-observations'].includes(url.pathname)) return url.pathname;
  }
  page.on('request', request => {
    const path = reportRoute(request);
    if (path) reportPosts.push(path);
  });
  async function compareReport(path, status = 200) {
    requestedReports.push(path);
    const pending = page.waitForResponse(response => reportRoute(response.request()) === path);
    await comparison.getByRole('button', { name: 'Compare', exact: true }).click();
    const response = await pending;
    assert.equal(response.status(), status);
    return response.body();
  }
  async function compareAfterPinMismatch(path, cohort) {
    const message = 'The comparison does not match the selected evidence. Refresh the run inventory and select the runs again.';
    let original;
    await page.route(url => url.origin === session.origin && url.pathname === path, async route => {
      const upstream = await route.fetch();
      const wire = await upstream.text();
      original = JSON.parse(wire)[cohort].runs[0];
      const pin = original.manifest_sha256;
      const changed = `${pin[0] === '0' ? '1' : '0'}${pin.slice(1)}`;
      // Replace only the digest so the strict report's 64-bit measurements retain their original digits.
      await route.fulfill({ response: upstream, body: wire.replace(pin, changed) });
    }, { times: 1 });
    const stale = JSON.parse((await compareReport(path)).toString('utf8'))[cohort].runs[0];
    assert.equal(stale.experiment_id, original.experiment_id);
    assert.match(stale.manifest_sha256, /^[0-9a-f]{64}$/);
    assert.notEqual(stale.manifest_sha256, original.manifest_sha256);
    assert.equal(await comparison.getByRole('alert').filter({ hasText: message }).innerText(), message);
    assert.equal(await comparison.getByRole('heading', { name: /^(Findings|Fixture profile results|Platform observations)$/ }).count(), 0);
    assert.equal(await exportReport.count(), 0);

    const retried = await compareReport(path);
    const restored = JSON.parse(retried.toString('utf8'))[cohort].runs[0];
    assert.equal(restored.experiment_id, original.experiment_id);
    assert.equal(restored.manifest_sha256, original.manifest_sha256);
    await exportReport.waitFor();
    assert.equal(await comparison.getByText(message, { exact: true }).count(), 0);
    return retried;
  }
  async function assertReportExport(bytes, stem) {
    const count = reportPosts.length;
    const pending = page.waitForEvent('download');
    await exportReport.click();
    const download = await pending;
    const downloaded = await download.path();
    const actual = await readFile(downloaded);
    assert.ok(actual.equals(bytes), 'Downloaded report bytes differ from the verified POST response.');
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    assert.equal(download.suggestedFilename(), `${stem}.${sha256}.json`);
    assert.equal(reportPosts.length, count);
    return downloaded;
  }
  async function assertManifestFingerprint(run, id, root) {
    assert.equal(run.experiment_id, id);
    const sealed = await readFile(join(root, id, 'manifest.json'));
    assert.equal(sealed.at(-1), 0x0a);
    assert.equal(run.manifest_sha256, createHash('sha256').update(sealed).digest('hex'));
  }

  await exportReport.waitFor({ state: 'hidden' });
  await baseline.getByRole('checkbox', { name: /aaaaaaaa/ }).check();
  const ghostWorld = await candidate.getByRole('option', { name: /^Ghost Internet/i }).getAttribute('value');
  assert.ok(ghostWorld);
  await candidate.getByRole('combobox').selectOption(ghostWorld);
  await candidate.getByRole('checkbox', { name: /bbbbbbbb/ }).check();
  // Preserve the original 64-bit tokens while changing one comparison assertion at a time.
  for (const change of [
    (report, finding) => { finding.candidate.runs[0].references[0].experiment_id = report.baseline.runs[0].experiment_id; },
    (_, finding) => { finding.candidate.observed_runs++; },
    (_, finding) => { finding.candidate.runs[0].omitted_references++; },
    (_, finding) => { finding.candidate.runs[0].references[0].raw_ref.length = 0; },
    (_, finding) => { finding.classification = 'baseline-only'; },
    (_, finding) => { finding.candidate.runs[0].observed_count = JSON.rawJSON('1.00000000000000001'); },
    report => { report.scopes[0].runs.reverse(); },
    report => { report.baseline.runs[0].cleanup = 'failed'; },
    report => { report.candidate.runs[0].evidence_status = 'partial'; },
    report => { report.baseline.runs[0].exit_code = null; },
    report => { report.candidate.runs[0].recorded_wall_duration_us++; },
    report => { delete report.baseline.runs[0].limitations; },
    report => { delete report.limitations; },
    report => { delete report.resource_measurements; },
    report => { report.resource_measurements[0].maximum_reference.raw_ref.offset++; },
    report => { report.baseline.world.name = 'ghost-internet'; },
    report => { report.candidate.world_sha256 = report.baseline.world_sha256; },
    report => { report.comparison_identity.fixture.id = 'synthetic-comparison-demo'; },
    report => { report.candidate.runs[0].exit_code = 17; },
    report => { report.comparison_identity.collectors.push(report.comparison_identity.collectors[0]); },
  ]) {
    await page.route(url => url.origin === session.origin && url.pathname === '/api/v1/compare', async route => {
      const original = await route.fetch();
      const report = JSON.parse(await original.text(), (_, value, context) =>
        typeof value === 'number' && !Number.isSafeInteger(value) ? JSON.rawJSON(context.source) : value);
      const finding = report.findings.find(item => item.candidate.runs[0].observed_count === 1);
      assert.ok(finding);
      change(report, finding);
      await route.fulfill({ response: original, json: report });
    }, { times: 1 });
    await compareReport('/api/v1/compare');
    await comparison.getByRole('alert').filter({ hasText: /unsupported|not a supported|invalid numeric token|does not match the selected evidence/ }).waitFor();
    assert.equal(await comparison.getByRole('heading', { name: 'Findings' }).count(), 0);
    assert.equal(await exportReport.count(), 0);
  }
  const strictBytes = await compareAfterPinMismatch('/api/v1/compare', 'baseline');
  await comparison.getByRole('heading', { name: 'Findings' }).waitFor();
  await comparison.getByRole('heading', { name: 'Recorded wall duration' }).waitFor();
  await comparison.getByRole('heading', { name: 'Run timelines' }).waitFor();
  await comparison.getByRole('table', { name: 'Exact timeline observations' }).waitFor();
  await comparison.getByRole('heading', { name: 'Resource measurements' }).waitFor();
  await comparison.getByRole('button', { name: '9223372036854775807', exact: true }).first().waitFor();
  const strictWire = strictBytes.toString('utf8');
  assert.match(strictWire, /"maximum_observed"\s*:\s*9223372036854775807(?=\s*[,}])/);
  const strictReport = JSON.parse(strictWire);
  await assertManifestFingerprint(strictReport.baseline.runs[0], 'a'.repeat(32), primaryRoot);
  await assertManifestFingerprint(strictReport.candidate.runs[0], 'b'.repeat(32), primaryRoot);
  assert.ok(strictReport.scopes.some(scope => scope.runs.some(run => run.coverage?.status === 'partial')));
  assert.ok(strictReport.limitations.length > 0);
  const findings = comparison.getByRole('list', { name: 'Reported findings' });
  const classification = comparison.getByLabel(/^Classification/);
  const shownInBoth = strictReport.findings.filter(finding => finding.classification === 'observed-in-both').length;
  assert.ok(shownInBoth > 0 && shownInBoth < strictReport.findings.length);
  await classification.selectOption('observed-in-both');
  assert.equal(await findings.getByRole('button').count(), shownInBoth);
  const savedStrict = await assertReportExport(strictBytes, 'chameleon-comparison');
  await classification.selectOption('all');
  const firstEventReference = comparison.getByRole('button', { name: 'first-event', exact: true }).first();
  await firstEventReference.click();
  await inspector.getByText('source-log', { exact: true }).waitFor();
  await inspector.getByRole('button', { name: 'Close', exact: true }).click();
  await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  await comparison.getByRole('heading', { name: 'Findings' }).waitFor();
  await firstEventReference.click();
  await inspector.getByText('source-log', { exact: true }).waitFor();

  const findingRun = strictReport.candidate.runs[0];
  const findingSources = [
    ['process-start', 'child-process', '{"executable": "/fixture/child", "parent_pid": 20, "pid": 21}',
      anchor => { anchor.collector.id = 'timeline-source'; }],
    ['file-create', 'created-file', '{"path": "/fixture/result.txt", "pid": 21}',
      anchor => { anchor.event_type = 'file-modify'; }],
    ['http-response', 'simulator-response', '{"request_event_id": "simulator-request", "status_code": 200}',
      anchor => { anchor.observed_at.timestamp = '2026-12-08T15:00:00.9Z'; }],
  ];
  const scopedLog = await readFile(join(primaryRoot, findingRun.experiment_id, 'artifact-scoped-log.raw'));
  const findingDetail = comparison.locator('.compare-finding-detail');
  for (const [kind, eventId, originalLine, alterAnchor] of findingSources) {
    await nav.getByRole('button', { name: 'Compare', exact: true }).click();
    const index = strictReport.findings.findIndex(finding => finding.event_type === kind && finding.candidate.runs.some(
      run => run.experiment_id === findingRun.experiment_id && run.references.some(reference => reference.event_id === eventId),
    ));
    assert.ok(index >= 0, `Expected a comparison finding for ${eventId}.`);
    await findings.getByRole('button').nth(index).click();
    const reference = strictReport.findings[index].candidate.runs.find(run => run.experiment_id === findingRun.experiment_id)
      .references.find(reference => reference.event_id === eventId);
    const rawPath = `/api/v1/runs/${findingRun.experiment_id}/events/${eventId}/raw`;
    const findingLink = findingDetail.getByRole('button', { name: eventId, exact: true });
    const matchesContext = url => url.origin === session.origin && url.pathname === `/api/v1/runs/${findingRun.experiment_id}/event-window`
      && url.searchParams.get('anchor_event_id') === eventId && url.searchParams.get('limit') === '1';
    const matchesRaw = url => url.origin === session.origin && url.pathname === rawPath;
    await page.route(matchesContext, async route => {
      assert.equal(new URL(route.request().url()).searchParams.get('manifest_sha256'), findingRun.manifest_sha256);
      const original = await route.fetch();
      assert.equal(original.status(), 200);
      const altered = await original.json();
      const [anchor] = altered.events;
      alterAnchor(anchor);
      assert.equal(anchor.event_id, eventId);
      assert.deepEqual(anchor.raw_ref, reference.raw_ref);
      await route.fulfill({ response: original, json: altered });
    }, { times: 1 });
    let rawRequested = false;
    const trackRaw = request => { if (matchesRaw(new URL(request.url()))) rawRequested = true; };
    page.on('request', trackRaw);
    await findingLink.click();
    await inspector.getByRole('alert').filter({ hasText: 'The selected observation does not match its report reference.' }).waitFor();
    page.off('request', trackRaw);
    assert.equal(rawRequested, false, `A mismatched ${eventId} anchor triggered a raw evidence request.`);
    assert.equal(await inspector.locator('pre.run-preview').count(), 0);

    await nav.getByRole('button', { name: 'Compare', exact: true }).click();
    const contextPending = page.waitForResponse(response => matchesContext(new URL(response.url())));
    const pending = page.waitForResponse(response => matchesRaw(new URL(response.url())) && response.request().method() === 'GET');
    await findingLink.click();
    const contextResponse = await contextPending;
    assert.equal(contextResponse.status(), 200);
    assert.equal(new URL(contextResponse.url()).searchParams.get('manifest_sha256'), findingRun.manifest_sha256);
    const context = await contextResponse.json();
    assert.equal(context.events[0].event_id, eventId);
    assert.deepEqual(context.events[0].raw_ref, reference.raw_ref);
    const response = await pending;
    assert.equal(response.status(), 200);
    assert.equal(new URL(response.url()).searchParams.get('manifest_sha256'), findingRun.manifest_sha256);
    assert.ok((await response.request().headerValue('authorization')) === `Bearer ${session.bearer_token}`,
      'The raw inspection request did not carry the workspace credential.');
    const raw = await response.json();
    const { artifact_id: artifact, offset, length } = reference.raw_ref;
    assert.equal(artifact, 'scoped-log');
    const expected = scopedLog.subarray(offset, offset + length);
    assert.deepEqual(expected, Buffer.from(`${originalLine}\n`, 'utf8'));
    assert.equal(raw.experiment_id, findingRun.experiment_id);
    assert.equal(raw.event_id, eventId);
    assert.equal(raw.encoding, 'base64');
    assert.deepEqual(raw.raw_ref, reference.raw_ref);
    assert.deepEqual(Buffer.from(raw.data, 'base64'), expected);
    await inspector.getByRole('button', { name: 'UTF-8', exact: true }).click();
    await inspector.locator('pre.run-preview').filter({ hasText: originalLine }).waitFor();

    const inspect = ['evidence', 'inspect', primaryRoot, findingRun.experiment_id, eventId];
    const cli = spawnSync(cliProgram, [...cliPrefix, ...inspect], {
      ...serverOptions, encoding: 'utf8', timeout: 10000,
    });
    assert.equal(cli.status, 0, cli.error?.message ?? cli.stderr);
    const original = JSON.parse(cli.stdout);
    assert.equal(original.ok, true);
    assert.equal(original.event.event_id, eventId);
    assert.deepEqual(original.event.raw_ref, reference.raw_ref);
    assert.deepEqual(Buffer.from(original.raw_base64, 'base64'), expected);
    if (kind === 'file-create') {
      const history = page.waitForResponse(response => new URL(response.url()).pathname === `/api/v1/runs/${findingRun.experiment_id}/file-activity`);
      await inspector.getByRole('button', { name: 'Open file history' }).click();
      const selection = new URL((await history).url()).searchParams;
      assert.equal(selection.get('manifest_sha256'), findingRun.manifest_sha256);
      assert.equal(selection.get('source'), 'primary');
      const activity = page.getByRole('region', { name: 'File activity', exact: true });
      await activity.getByText('Exact path', { exact: false }).first().waitFor();
      await activity.getByRole('button', { name: 'Inspect start PID 21 for created-file' }).click();
      await inspector.locator('pre.run-preview:visible').filter({ hasText: findingSources[0][2] }).waitFor();
      assert.equal(await inspector.getByText('child-process', { exact: true }).count(), 1);
    }
  }
  const staleManifest = `${findingRun.manifest_sha256[0] === '0' ? '1' : '0'}${findingRun.manifest_sha256.slice(1)}`;
  const staleFinding = await page.evaluate(async ({ path, token, manifest }) => {
    const url = new URL(path, window.location.origin);
    url.searchParams.set('manifest_sha256', manifest);
    const response = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
    return { status: response.status, body: await response.json() };
  }, {
    path: `/api/v1/runs/${findingRun.experiment_id}/events/created-file/raw`,
    token: session.bearer_token, manifest: staleManifest,
  });
  assert.equal(staleFinding.status, 409);
  assert.equal(staleFinding.body.error.code, 'incompatible');
  assert.equal(staleFinding.body.data, undefined);

  await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  const timeline = comparison.getByRole('region', { name: 'Run timelines' });
  const exactTimeline = timeline.getByRole('table', { name: 'Exact timeline observations' });
  const laneRows = role => exactTimeline.getByRole('row').filter({ has: page.getByText(role, { exact: true }) });
  const laneEvent = (role, id) => laneRows(role).filter({ has: page.getByRole('button', { name: id, exact: true }) });
  await timeline.getByText('Source timestamps go backward in stored order.', { exact: true }).waitFor();
  for (const [id, timestamp, offset] of [
    ['first-event', '2026-12-08T15:00:00.5Z', '0 ns'],
    ['tail-event', '2026-12-08T15:00:00.9Z', '400 ms'],
    ['parent-process', '2026-12-08T15:00:00.5Z', '0 ns'],
  ]) {
    const row = laneEvent('Candidate', id);
    await row.getByText(timestamp, { exact: true }).waitFor();
    await row.getByText(offset, { exact: true }).waitFor();
  }
  assert.deepEqual((await laneRows('Candidate').getByRole('button').allTextContents()).slice(0, 3),
    ['first-event', 'tail-event', 'parent-process']);
  assert.equal(await timeline.getByText('Relative source offsets', { exact: true }).count(), 0);

  const focusTimeline = comparison.getByRole('button', { name: 'View finding timeline', exact: true });
  const runStart = timeline.getByRole('button', { name: 'Show run start', exact: true });
  const strictPins = new Map([...strictReport.baseline.runs, ...strictReport.candidate.runs].map(
    run => [run.experiment_id, run.manifest_sha256],
  ));
  const lateAnchors = [
    { runId: 'a'.repeat(32), eventId: 'late-baseline-anchor', role: 'Baseline', timestamp: '9007199254741069' },
    { runId: 'b'.repeat(32), eventId: 'late-candidate-anchor', role: 'Candidate', timestamp: '9007199254742069' },
  ];
  const matchesEventWindow = ({ runId, eventId }, url, limit = 64) => url.origin === session.origin &&
    url.pathname.endsWith(`/runs/${runId}/event-window`) &&
    url.searchParams.get('anchor_event_id') === eventId && url.searchParams.get('limit') === String(limit);
  const eventWindow = (anchor, limit) => page.waitForResponse(response => matchesEventWindow(anchor, new URL(response.url()), limit));
  const anchorRow = ({ eventId }) => exactTimeline.getByRole('row').filter({
    has: page.getByRole('button', { name: eventId, exact: true }),
  });
  await exactTimeline.getByRole('button', { name: 'first-event', exact: true }).first().waitFor();
  for (const anchor of lateAnchors) assert.equal(await anchorRow(anchor).count(), 0);

  const graphToggle = comparison.getByRole('button', { name: 'Evidence graph', exact: true });
  const graphView = comparison.getByRole('region', { name: 'Finding evidence graph' });
  const graphBranch = role => graphView.getByRole('region', { name: role + ' evidence' });
  await findings.getByRole('button').filter({ hasText: '"phase":"timeline-padding"' }).click();
  await graphToggle.click();
  const selectedAnchors = lateAnchors.map((anchor, index) => ({
    ...anchor, eventId: 'timeline-padding-00' + (1 - index), timestamp: index ? '9007199254741994' : '9007199254740995',
  }));
  await graphBranch('Baseline').getByRole('button', { name: 'Event 2' }).click();
  for (const anchor of selectedAnchors) {
    const branch = graphBranch(anchor.role);
    await branch.getByText(anchor.eventId, { exact: true }).waitFor();
    await branch.getByText(new RegExp(anchor.timestamp + ' · late-test-clock')).waitFor();
    await branch.getByText(/more omitted from the report/).waitFor();
  }
  if (process.env.CHAMELEON_GRAPH_SCREENSHOT) {
    await graphView.screenshot({ path: process.env.CHAMELEON_GRAPH_SCREENSHOT });
  }
  const graphRequests = selectedAnchors.map(anchor => eventWindow(anchor));
  await graphView.getByRole('button', { name: 'Compare selected events' }).click();
  for (const [index, response] of (await Promise.all(graphRequests)).entries()) {
    assert.equal(response.status(), 200);
    const { role, runId, eventId } = selectedAnchors[index];
    assert.equal(new URL(response.url()).searchParams.get('manifest_sha256'), strictPins.get(runId));
    await laneEvent(role, eventId).getByText('Anchor', { exact: true }).waitFor();
  }
  await runStart.click();
  await exactTimeline.getByRole('button', { name: 'first-event', exact: true }).first().waitFor();
  await findings.getByRole('button').filter({ hasText: '"phase":"single-finding-focus"' }).click();
  await graphBranch('Baseline').getByText('late-baseline-only-anchor', { exact: true }).waitFor();
  assert.equal(await graphBranch('Candidate').getByRole('button', { name: /Inspect/ }).count(), 0);
  await graphView.getByRole('button', { name: 'View selected event timeline' }).waitFor();
  await graphToggle.click();

  await findings.getByRole('button').filter({ hasText: '"phase":"finding-focus"' }).click();
  const windowsPending = lateAnchors.map(anchor => eventWindow(anchor));
  await focusTimeline.click();
  const responses = await Promise.all(windowsPending);
  for (const [index, anchor] of lateAnchors.entries()) {
    assert.equal(responses[index].status(), 200);
    assert.equal(new URL(responses[index].url()).searchParams.get('manifest_sha256'), strictPins.get(anchor.runId));
    const wire = await responses[index].text();
    assert.match(wire, new RegExp(`"timestamp"\\s*:\\s*"?${anchor.timestamp}"?[,}]`));
    const window = JSON.parse(wire);
    assert.equal(window.experiment_id, anchor.runId);
    assert.equal(window.anchor_event_id, anchor.eventId);
    assert.equal(window.events.length, 64);
    const position = window.events.findIndex(event => event.event_id === anchor.eventId);
    assert.ok(position > 0 && position < window.events.length - 1);
    assert.ok(window.start_index + position >= 64);
    const anchorEvent = window.events[position];
    assert.ok(window.events.every(event => event.collector.id === anchorEvent.collector.id &&
      event.collector.version === anchorEvent.collector.version && event.observed_at.basis === anchorEvent.observed_at.basis &&
      event.observed_at.clock_domain === anchorEvent.observed_at.clock_domain));
    assert.equal(window.events.some(event => event.event_id === 'timeline-unrelated-resource'), false);
    const row = anchorRow(anchor);
    await row.getByText(anchor.role, { exact: true }).waitFor();
    await row.getByText('Anchor', { exact: true }).waitFor();
    await row.getByText('0 ns', { exact: true }).waitFor();
    await row.getByText(`${anchor.timestamp} ns`, { exact: true }).waitFor();
    for (const [eventId, expected] of [['timeline-padding-074', '−1 ns'], ['timeline-padding-076', '1 ns']]) {
      const neighbor = anchorRow({ eventId }).filter({ has: page.getByText(anchor.role, { exact: true }) });
      await neighbor.getByText(expected, { exact: true }).waitFor();
    }
  }
  await timeline.getByText('Relative source offsets', { exact: true }).waitFor();
  for (const anchor of lateAnchors) {
    const selectedContext = eventWindow(anchor, 1);
    const rawPending = page.waitForResponse(response =>
      new URL(response.url()).pathname.endsWith(`/runs/${anchor.runId}/events/${anchor.eventId}/raw`));
    await anchorRow(anchor).getByRole('button', { name: anchor.eventId, exact: true }).click();
    const contextResponse = await selectedContext;
    assert.equal(contextResponse.status(), 200);
    assert.equal(new URL(contextResponse.url()).searchParams.get('manifest_sha256'), strictPins.get(anchor.runId));
    const rawResponse = await rawPending;
    assert.equal(rawResponse.status(), 200);
    assert.equal(new URL(rawResponse.url()).searchParams.get('manifest_sha256'), strictPins.get(anchor.runId));
    const raw = await rawResponse.json();
    assert.equal(raw.raw_ref.artifact_id, 'timeline-anchor-log');
    assert.equal(Buffer.from(raw.data, 'base64').toString('ascii'), `${anchor.eventId} original timeline bytes\n`);
    await inspector.locator('pre.run-preview').filter({ hasText: `${anchor.eventId} original timeline bytes` }).waitFor();
    await inspector.getByText('timeline-source · 1', { exact: true }).waitFor();
    await inspector.getByText(`${anchor.timestamp} ns · monotonic · late-test-clock`, { exact: true }).waitFor();
    await inspector.getByText('Normalized payload', { exact: true }).click();
    await inspector.locator('pre').filter({ hasText: '"phase": "finding-focus"' }).waitFor();
    await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  }

  const candidateAnchor = lateAnchors[1];
  const candidateAnchorButton = anchorRow(candidateAnchor).getByRole('button', { name: candidateAnchor.eventId, exact: true });
  await page.route(url => url.pathname.endsWith(`/runs/${candidateAnchor.runId}/events/${candidateAnchor.eventId}/raw`), async route => {
    const original = await route.fetch();
    const altered = await original.json();
    altered.raw_ref.offset += 1;
    await route.fulfill({ response: original, json: altered });
  }, { times: 1 });
  await candidateAnchorButton.click();
  await inspector.getByRole('alert').filter({ hasText: 'The service returned a different raw evidence reference.' }).waitFor();
  assert.equal(await inspector.locator('pre.run-preview').count(), 0);
  await nav.getByRole('button', { name: 'Compare', exact: true }).click();

  await page.route(url => matchesEventWindow(candidateAnchor, url, 1), async route => {
    const stale = new URL(route.request().url());
    const manifest = strictPins.get(candidateAnchor.runId);
    stale.searchParams.set('manifest_sha256', `${manifest[0] === '0' ? '1' : '0'}${manifest.slice(1)}`);
    const response = await route.fetch({ url: stale.href });
    assert.equal(response.status(), 409);
    await route.fulfill({ response });
  }, { times: 1 });
  await candidateAnchorButton.click();
  await inspector.getByRole('alert').filter({ hasText: 'The experiment manifest no longer matches the requested digest.' }).waitFor();
  assert.equal(await inspector.locator('pre.run-preview').count(), 0);
  await nav.getByRole('button', { name: 'Compare', exact: true }).click();

  await runStart.click();
  await exactTimeline.getByRole('button', { name: 'first-event', exact: true }).first().waitFor();
  for (const anchor of lateAnchors) assert.equal(await anchorRow(anchor).count(), 0);

  const oneSide = { runId: lateAnchors[0].runId, eventId: 'late-baseline-only-anchor' };
  await findings.getByRole('button').filter({ hasText: '"phase":"single-finding-focus"' }).click();
  const oneWindow = eventWindow(oneSide);
  await focusTimeline.click();
  const oneResponse = await oneWindow;
  assert.equal(oneResponse.status(), 200);
  assert.equal(new URL(oneResponse.url()).searchParams.get('manifest_sha256'), strictPins.get(oneSide.runId));
  await anchorRow(oneSide).getByText('Anchor', { exact: true }).waitFor();
  await anchorRow(oneSide).getByText('0 ns', { exact: true }).waitFor();
  await timeline.getByText('Anchor unavailable', { exact: true }).waitFor();
  assert.equal(await timeline.getByText('Relative source offsets', { exact: true }).count(), 0);
  await runStart.click();
  await exactTimeline.getByRole('button', { name: 'first-event', exact: true }).first().waitFor();

  await page.route(url => matchesEventWindow(candidateAnchor, url), async route => {
    const original = await route.fetch();
    const wire = await original.text();
    const altered = wire.replaceAll(/("clock_domain"\s*:\s*)"late-test-clock"/g, '$1"wrong-src-clock"');
    assert.notEqual(altered, wire);
    await route.fulfill({ response: original, body: altered });
  }, { times: 1 });
  await findings.getByRole('button').filter({ hasText: '"phase":"finding-focus"' }).click();
  await focusTimeline.click();
  await timeline.getByRole('alert').filter({ hasText: 'The event window does not match the selected anchor or source.' }).waitFor();
  assert.equal(await anchorRow(candidateAnchor).count(), 0);
  const retriedWindow = eventWindow(candidateAnchor);
  await timeline.getByRole('button', { name: 'Retry candidate timeline', exact: true }).click();
  assert.equal((await retriedWindow).status(), 200);
  await anchorRow(candidateAnchor).getByText('0 ns', { exact: true }).waitFor();
  await runStart.click();
  await exactTimeline.getByRole('button', { name: 'first-event', exact: true }).first().waitFor();

  const independentRunId = '9'.repeat(32);
  await candidate.getByRole('checkbox', { name: /bbbbbbbb/ }).uncheck();
  await candidate.getByRole('checkbox', { name: /99999999/ }).check();
  const independentReport = JSON.parse((await compareReport('/api/v1/compare')).toString('utf8'));
  const independentRun = independentReport.candidate.runs[0];
  await assertManifestFingerprint(independentRun, independentRunId, primaryRoot);
  await timeline.getByText('No common collector ID, version, clock basis and domain in the loaded pages.', { exact: true }).waitFor();
  await laneEvent('Baseline', 'first-event').getByRole('cell', { name: /^2026-12-08T15:00:00\.5Z\b.*utc · test-clock$/ }).waitFor();
  for (const [id, timestamp] of [['independent-first', '9007199254745001'], ['independent-second', '9007199254745004']]) {
    const recordedTime = new RegExp(`^${timestamp} ns\\b.*monotonic · independent-candidate-clock$`);
    await laneEvent('Candidate', id).getByRole('cell', { name: recordedTime }).waitFor();
  }
  assert.deepEqual(await laneRows('Candidate').getByRole('button').allTextContents(), ['independent-first', 'independent-second']);
  assert.equal(await timeline.getByText('Relative source offsets', { exact: true }).count(), 0);
  assert.equal(await exactTimeline.getByRole('columnheader', { name: 'Relative offset', exact: true }).count(), 0);
  const independentRawPending = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === session.origin && url.pathname === `/api/v1/runs/${independentRunId}/events/independent-second/raw`;
  });
  await laneEvent('Candidate', 'independent-second').getByRole('button', { name: 'independent-second', exact: true }).click();
  const independentRaw = await independentRawPending;
  assert.equal(independentRaw.status(), 200);
  assert.equal(new URL(independentRaw.url()).searchParams.get('manifest_sha256'), independentRun.manifest_sha256);
  const independentBytes = await independentRaw.json();
  assert.equal(independentBytes.raw_ref.artifact_id, 'independent-clock-log');
  assert.equal(Buffer.from(independentBytes.data, 'base64').toString('ascii'), 'independent-second original clock bytes\n');
  await nav.getByRole('button', { name: 'Compare', exact: true }).click();

  await compareMode.selectOption('fixture-profiles');
  await exportReport.waitFor({ state: 'hidden' });
  await baseline.getByRole('checkbox', { name: /cccccccc/ }).check();
  const candidateProfile = candidate.getByRole('checkbox', { name: /dddddddd/ });
  await candidateProfile.check();
  await exportReport.waitFor({ state: 'hidden' });
  const profileBytes = await compareAfterPinMismatch('/api/v1/fixture-profiles', 'candidate');
  const profileReport = JSON.parse(profileBytes.toString('utf8'));
  await comparison.getByRole('heading', { name: 'Fixture profile results' }).waitFor();
  assert.match(await comparison.getByRole('row').filter({ hasText: /cccccccc/ }).innerText(), /unavailable/i);
  const candidateReceipt = comparison.getByRole('row').filter({ hasText: /dddddddd/ });
  await candidateReceipt.getByText(/HTTP 503/).waitFor();
  const profileRaw = page.waitForResponse(response => (
    new URL(response.url()).pathname.endsWith(`/runs/${'d'.repeat(32)}/fixture-receipts/http/raw`) &&
    new URL(response.url()).searchParams.get('source') === 'candidate'
  ));
  await candidateReceipt.getByRole('button', { name: 'Inspect HTTP receipt', exact: true }).click();
  const receiptResponse = await profileRaw;
  assert.equal(receiptResponse.status(), 200);
  assert.equal(new URL(receiptResponse.url()).searchParams.get('manifest_sha256'), profileReport.candidate.runs[0].manifest_sha256);
  await comparison.locator('pre').filter({ hasText: /"status_code"\s*:\s*503/ }).waitFor();
  await comparison.getByLabel(/^Raw byte display/).selectOption('hex');
  assert.equal(profileReport.scope, 'descriptive-fixture-profiles');
  await assertManifestFingerprint(profileReport.baseline.runs[0], 'c'.repeat(32), primaryRoot);
  await assertManifestFingerprint(profileReport.candidate.runs[0], 'd'.repeat(32), candidateRoot);
  assert.ok(profileReport.differences.some(difference => difference.field === 'timeout_seconds'));
  assert.ok(profileReport.limitations.length > 0);
  const savedProfiles = await assertReportExport(profileBytes, 'chameleon-fixture-profiles');

  await page.setViewportSize({ width: 390, height: 850 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  await page.setViewportSize({ width: 1400, height: 950 });

  const worldEditor = page.getByRole('region', { name: 'World configuration' });
  const provenance = worldEditor.getByText(/Recorded world from/i);
  const timeout = worldEditor.getByLabel('Timeout (seconds)');
  const exportWorld = worldEditor.getByRole('button', { name: 'Export JSON', exact: true });
  const candidateRunId = 'd'.repeat(32);
  const candidateWorldPending = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === session.origin && url.pathname === `/api/v1/runs/${candidateRunId}/world` &&
      url.searchParams.get('source') === 'candidate';
  });
  await candidateReceipt.getByRole('button', { name: 'Open recorded world', exact: true }).click();
  const candidateWorldResponse = await candidateWorldPending;
  assert.equal(candidateWorldResponse.status(), 200);
  assert.deepEqual(await candidateWorldResponse.json(), {
    experiment_id: candidateRunId, world: expectedCandidate.world, world_sha256: expectedCandidate.sha256,
  });
  await worldEditor.getByText('Recorded world from candidate evidence', { exact: true }).waitFor();
  await worldEditor.getByText(candidateRunId, { exact: true }).waitFor();
  await worldEditor.getByText(expectedCandidate.sha256, { exact: true }).waitFor();
  assert.equal(await timeout.inputValue(), '73');
  assert.equal(await exportWorld.isEnabled(), true);

  await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  await exportReport.waitFor();
  await candidateProfile.uncheck();
  await exportReport.waitFor({ state: 'hidden' });
  await candidateProfile.check();
  await exportReport.waitFor({ state: 'hidden' });

  // Returning to a draft after an inventory reload must not select a replacement revision by ID.
  await compareMode.selectOption('strict');
  const candidateInventoryUrl = url => url.origin === session.origin && url.pathname === '/api/v1/runs'
    && url.searchParams.get('source') === 'candidate';
  const compareButton = comparison.getByRole('button', { name: 'Compare', exact: true });
  const missingRevision = comparison.getByRole('status').filter({ hasText: 'A selected revision is missing' });
  const refresh = Promise.withResolvers();
  await page.route(candidateInventoryUrl, async route => {
    const upstream = await route.fetch();
    const inventory = await upstream.json();
    const changed = inventory.runs.find(run => run.experiment_id === candidateRunId);
    assert.equal(changed.manifest_sha256, profileReport.candidate.runs[0].manifest_sha256);
    changed.manifest_sha256 = '0'.repeat(64);
    await refresh.promise;
    await route.fulfill({ response: upstream, json: inventory });
  }, { times: 1 });
  const changedInventory = page.waitForResponse(response => candidateInventoryUrl(new URL(response.url())));
  try {
    await compareMode.selectOption('fixture-profiles');
    await candidate.getByRole('status').filter({ hasText: 'Loading candidate runs' }).waitFor();
    assert.equal(await candidateProfile.count(), 0);
    assert.equal(await compareButton.isEnabled(), false);
  } finally {
    refresh.resolve();
  }
  assert.equal((await changedInventory).status(), 200);
  await candidateProfile.waitFor();
  assert.equal(await candidateProfile.isChecked(), false);
  assert.equal(await compareButton.isEnabled(), false);
  await missingRevision.waitFor();
  await compareMode.selectOption('strict');
  const restoredInventory = page.waitForResponse(response => candidateInventoryUrl(new URL(response.url())));
  await compareMode.selectOption('fixture-profiles');
  assert.equal((await restoredInventory).status(), 200);
  await candidateProfile.waitFor();
  await missingRevision.waitFor({ state: 'hidden' });
  assert.equal(await candidateProfile.isChecked(), true);
  assert.equal(await compareButton.isEnabled(), true);

  const savedReportInput = comparison.getByLabel('Saved report', { exact: true });
  const savedReportSource = comparison.getByLabel('Candidate evidence source', { exact: true });
  const openSavedReport = comparison.getByRole('button', { name: 'Open saved report', exact: true });
  const savedVerified = comparison.getByText('Saved report verified.', { exact: true });
  async function submitSavedReport(name, bytes, source = '') {
    await savedReportSource.selectOption(source);
    await savedReportInput.setInputFiles({ name, mimeType: 'application/json', buffer: bytes });
    const pending = page.waitForResponse(response => {
      const url = new URL(response.url());
      return url.origin === session.origin && url.pathname === '/api/v1/reports/verify' && response.request().method() === 'POST';
    });
    await openSavedReport.click();
    const response = await pending;
    assert.deepEqual(response.request().postDataBuffer(), bytes);
    assert.ok(await response.request().headerValue('authorization') === `Bearer ${session.bearer_token}`,
      'Saved report verification did not use the current workspace credential.');
    assert.equal(new URL(response.url()).searchParams.get('candidate_source'), source || null);
    return response;
  }
  async function verifiedSavedReport(response, original, kind, source) {
    assert.equal(response.status(), 200);
    const body = await response.json();
    assert.equal(body.kind, kind);
    assert.equal(body.report_sha256, createHash('sha256').update(original).digest('hex'));
    assert.equal(body.candidate_source, source);
    const expected = JSON.parse(original.toString('utf8'));
    if (expected.ok === true) delete expected.ok;
    assert.deepEqual(body.report, expected);
    await savedVerified.waitFor();
    return body.report;
  }

  const readStrict = await readFile(savedStrict);
  await verifiedSavedReport(await submitSavedReport('saved-strict.json', readStrict), readStrict, 'strict', 'primary');
  await comparison.getByRole('heading', { name: 'Findings', exact: true }).waitFor();
  await assertReportExport(readStrict, 'chameleon-comparison');
  const changedStrict = Buffer.from(strictWire.replace(
    /("maximum_observed"\s*:\s*)9223372036854775807(?=\s*[,}])/, (_, field) => `${field}9223372036854775806`,
  ), 'utf8');
  assert.ok(!changedStrict.equals(readStrict));
  const rejectedReport = await submitSavedReport('changed-strict.json', changedStrict);
  assert.equal(rejectedReport.status(), 409);
  assert.equal((await rejectedReport.json()).error.code, 'incompatible');
  await comparison.getByRole('alert').filter({ hasText: /saved report/i }).waitFor();
  await exportReport.waitFor({ state: 'hidden' });
  assert.equal(await savedVerified.count(), 0);
  assert.equal(await comparison.getByRole('heading', { name: 'Findings', exact: true }).count(), 0);

  const readProfiles = await readFile(savedProfiles);
  await verifiedSavedReport(await submitSavedReport('saved-profiles.json', readProfiles), readProfiles, 'fixture-profiles', 'candidate');
  await comparison.getByRole('heading', { name: 'Fixture profile results', exact: true }).waitFor();
  await assertReportExport(readProfiles, 'chameleon-fixture-profiles');

  await baseline.getByRole('combobox').selectOption(corroborationInputs.primary.world_sha256);
  await baseline.getByRole('checkbox', { name: new RegExp(corroborationInputs.primary.id) }).check();
  await candidate.getByRole('combobox').selectOption(corroborationInputs.candidate.world_sha256);
  for (const seed of [corroborationInputs.candidate, corroborationInputs.legacy]) {
    await candidate.getByRole('checkbox', { name: new RegExp(seed.id) }).check();
  }
  const corroborationComparison = JSON.parse((await compareReport('/api/v1/fixture-profiles')).toString('utf8'));
  const corroborationPanel = comparison.getByRole('region', { name: 'Network corroboration', exact: true });
  const corroborationTable = corroborationPanel.getByRole('table', { name: 'Independent network observations', exact: true });
  const corroborationRaw = comparison.getByRole('region', { name: 'Fixture profile original bytes', exact: true });
  function isRunRoute(url, id, path) {
    return url.origin === session.origin && url.pathname === `/api/v1/runs/${id}/${path}`;
  }
  function corroborationDescriptor(id, source) {
    const runs = corroborationComparison[source === 'primary' ? 'baseline' : 'candidate'].runs;
    const descriptor = runs.find(run => run.experiment_id === id);
    assert.ok(descriptor);
    return descriptor;
  }
  async function assertCorroborationRequest(response, run, source) {
    assert.equal(response.request().method(), 'GET');
    assert.equal(await response.request().headerValue('authorization'), `Bearer ${session.bearer_token}`);
    const params = new URL(response.url()).searchParams;
    assert.equal(params.get('manifest_sha256'), run.manifest_sha256);
    assert.equal(params.get('source'), source);
  }
  async function checkIndependent(seed, source) {
    const run = corroborationDescriptor(seed.id, source);
    const directory = source === 'primary' ? primaryRoot : candidateRoot;
    await assertManifestFingerprint(run, seed.id, directory);
    const pending = page.waitForResponse(response => isRunRoute(new URL(response.url()), seed.id, 'network-corroboration'));
    const runRow = comparison.getByRole('table', { name: 'Fixture receipts by run', exact: true })
      .getByRole('row').filter({ hasText: seed.id });
    await runRow.getByRole('button', { name: 'Check independent evidence', exact: true }).click();
    const response = await pending;
    await assertCorroborationRequest(response, run, source);
    assert.equal(response.status(), 200);
    return { report: await response.json(), run, directory, source };
  }
  async function inspectCorroboration(check, reference, label, bytes, { pcap, synAck = false } = {}) {
    const path = synAck ? 'network-corroboration/syn-ack/raw' : `events/${reference.event_id}/raw`;
    const pending = page.waitForResponse(response => isRunRoute(new URL(response.url()), check.run.experiment_id, path));
    await corroborationPanel.getByRole('button', { name: label, exact: true }).click();
    const response = await pending;
    await assertCorroborationRequest(response, check.run, check.source);
    assert.equal(response.status(), 200);
    const raw = await response.json();
    assert.equal(raw.experiment_id, check.run.experiment_id);
    assert.equal(raw.event_id, synAck ? 'syn-ack' : reference.event_id);
    assert.equal(raw.encoding, 'base64');
    assert.deepEqual(raw.raw_ref, reference.raw_ref);
    const { artifact_id: artifact, offset, length } = reference.raw_ref;
    assert.equal(artifact, pcap ?? 'paired-simulator-http-log');
    const retained = await readFile(join(check.directory, check.run.experiment_id, `artifact-${artifact}.raw`));
    const original = Buffer.from(raw.data, 'base64');
    assert.deepEqual(original, retained.subarray(offset, offset + length));
    assert.deepEqual(original.subarray(pcap ? 16 : 0), Buffer.from(bytes, 'hex'));
    await corroborationRaw.getByText(`${artifact} · offset ${offset} · ${length} bytes`, { exact: true }).waitFor();
    const preview = corroborationRaw.locator('pre');
    await preview.waitFor();
    if (pcap) {
      await corroborationRaw.getByLabel(/^Raw byte display/).selectOption('hex');
      const header = original.subarray(0, 16).toString('hex').match(/../g).join(' ');
      assert.ok((await preview.textContent()).startsWith(`${offset.toString(16).padStart(8, '0')}  ${header}`));
    } else {
      assert.equal(await preview.textContent(), original.toString('utf8'));
    }
  }

  const beforeCheck = await checkIndependent(corroborationInputs.primary, 'primary');
  assert.equal(beforeCheck.report.scope, 'fixture-network-corroboration');
  assert.equal(beforeCheck.report.experiment_id, beforeCheck.run.experiment_id);
  assert.equal(beforeCheck.report.manifest_sha256, beforeCheck.run.manifest_sha256);
  assert.equal(beforeCheck.report.dns.status, 'corroborated');
  assert.equal(beforeCheck.report.http.status, 'corroborated');
  const matchedDns = corroborationTable.getByRole('row', { name: /^DNS\b/ });
  const matchedHttp = corroborationTable.getByRole('row', { name: /^HTTP\b/ });
  await matchedDns.getByText('Corroborated', { exact: true }).waitFor();
  await matchedHttp.getByText('Corroborated', { exact: true }).waitFor();
  const [tap] = beforeCheck.report.dns.independent.pairs;
  const transport = { pcap: 'paired-transport-pcap' };
  await inspectCorroboration(beforeCheck, tap.request, 'Inspect TAP query', corroborationInputs.primary.query, transport);
  await inspectCorroboration(beforeCheck, tap.response, 'Inspect TAP response', corroborationInputs.primary.response, transport);
  const setup = beforeCheck.report.tcp_tap;
  assert.equal(setup.status, 'paired-timestamps');
  assert.equal(setup.syn_to_syn_ack_ns, 243);
  assert.equal(setup.syn_ack.event_id, undefined);
  const tcpSetup = corroborationPanel.getByRole('group', { name: 'TCP setup at the analysis TAP', exact: true });
  await tcpSetup.getByText('243 ns', { exact: true }).waitFor();
  const { tcp } = corroborationInputs.primary;
  await inspectCorroboration(beforeCheck, setup.syn, 'Inspect TAP SYN', tcp.syn, transport);
  await inspectCorroboration(beforeCheck, setup.syn_ack, 'Inspect TAP SYN-ACK', tcp.syn_ack, { ...transport, synAck: true });
  await inspectCorroboration(beforeCheck, setup.ack, 'Inspect TAP ACK', tcp.ack, transport);
  await inspectCorroboration(beforeCheck, beforeCheck.report.http.independent.pairs[0].response,
    'Inspect simulator access row', corroborationInputs.primary.http);
  await checkReportPackets(page, session, beforeCheck, 4);

  await page.setViewportSize({ width: 390, height: 850 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  await page.setViewportSize({ width: 1400, height: 950 });

  for (const change of [
    value => { value.tcp_tap.syn_to_syn_ack_ns += 1; },
    value => { value.tcp_tap.syn_ack.raw_ref.offset = value.tcp_tap.syn.raw_ref.offset; },
    value => { value.dns.independent.health.kernel_packets += 1; },
    value => { value.tcp_tap.syn_ack.timestamp_ns = Number(value.tcp_tap.syn_ack.timestamp_ns); },
  ]) {
    await page.route(url => isRunRoute(url, corroborationInputs.primary.id, 'network-corroboration'), async route => {
      const upstream = await route.fetch();
      assert.equal(upstream.status(), 200);
      const value = await upstream.json();
      change(value);
      await route.fulfill({ response: upstream, json: value });
    }, { times: 1 });
    await checkIndependent(corroborationInputs.primary, 'primary');
    await corroborationPanel.getByRole('alert').getByText('The network corroboration does not match the selected fixture evidence.',
      { exact: true }).waitFor();
    assert.equal(await corroborationPanel.getByRole('button', { name: /^Inspect TAP/ }).count(), 0);
    assert.equal(await corroborationRaw.count(), 0);
  }

  await page.route(url => isRunRoute(url, corroborationInputs.candidate.id, 'network-corroboration'), async route => {
    const upstream = await route.fetch();
    assert.equal(upstream.status(), 200);
    const value = await upstream.json();
    await route.fulfill({ response: upstream, json: { ...value, manifest_sha256: beforeCheck.run.manifest_sha256 } });
  }, { times: 1 });
  const crossed = await checkIndependent(corroborationInputs.candidate, 'candidate');
  assert.equal(crossed.report.manifest_sha256, beforeCheck.run.manifest_sha256);
  assert.notEqual(crossed.report.manifest_sha256, crossed.run.manifest_sha256);
  await corroborationPanel.getByRole('alert').getByText('The network corroboration does not match the selected fixture evidence.',
    { exact: true }).waitFor();
  assert.equal(await corroborationTable.count(), 0);
  assert.equal(await corroborationRaw.count(), 0);

  const candidateCheck = await checkIndependent(corroborationInputs.candidate, 'candidate');
  assert.equal(candidateCheck.report.experiment_id, candidateCheck.run.experiment_id);
  assert.equal(candidateCheck.report.manifest_sha256, candidateCheck.run.manifest_sha256);
  assert.deepEqual([candidateCheck.report.dns.status, candidateCheck.report.http.status], ['mismatch', 'mismatch']);
  await matchedDns.getByText('Mismatch', { exact: true }).waitFor();
  await matchedDns.getByText('DNS RCODE 3 (NXDOMAIN)', { exact: true }).waitFor();
  await matchedHttp.getByText('Mismatch', { exact: true }).waitFor();
  await matchedHttp.getByText('HTTP 503', { exact: true }).waitFor();
  assert.equal(candidateCheck.report.tcp_tap, null);
  await tcpSetup.getByText('Transport observation unavailable', { exact: true }).waitFor();
  assert.equal(await tcpSetup.getByRole('button').count(), 0);
  const [dnsOnly] = candidateCheck.report.dns.independent.pairs;
  await inspectCorroboration(candidateCheck, dnsOnly.request, 'Inspect TAP query', corroborationInputs.candidate.query,
    { pcap: 'paired-dns-pcap' });
  await inspectCorroboration(candidateCheck, dnsOnly.response, 'Inspect TAP response', corroborationInputs.candidate.response,
    { pcap: 'paired-dns-pcap' });
  await inspectCorroboration(candidateCheck, candidateCheck.report.http.independent.pairs[0].response,
    'Inspect simulator access row', corroborationInputs.candidate.http);
  await checkReportPackets(page, session, candidateCheck, 2);

  const pendingTap = candidateCheck.report.dns.independent.pairs[0].request.event_id;
  const tapRoute = url => isRunRoute(url, candidateCheck.run.experiment_id, `events/${pendingTap}/raw`);
  const releaseTap = Promise.withResolvers();
  await page.route(tapRoute, async route => {
    await releaseTap.promise;
    await route.continue();
  }, { times: 1 });
  const tapRequested = page.waitForRequest(request => tapRoute(new URL(request.url())));
  try {
    await corroborationTable.getByRole('button', { name: 'Inspect TAP query', exact: true }).click();
    await tapRequested;
    await corroborationRaw.getByText('Loading original bytes…', { exact: true }).waitFor();
    await corroborationPanel.getByRole('button', { name: 'Close check', exact: true }).click();
    await corroborationPanel.waitFor({ state: 'detached' });
    assert.equal(await corroborationRaw.count(), 0);
  } finally {
    releaseTap.resolve();
  }

  const legacyCheck = await checkIndependent(corroborationInputs.legacy, 'candidate');
  assert.equal(legacyCheck.report.dns.status, 'scope-required');
  assert.equal(await corroborationPanel.getByRole('button', { name: 'Open packet sequence' }).count(), 0);
  await matchedDns.getByRole('cell', { name: 'Capture scope unavailable', exact: true }).last().waitFor();
  assert.equal(await matchedDns.getByRole('button', { name: /^Inspect TAP/ }).count(), 0);
  await matchedHttp.getByText('Corroborated', { exact: true }).waitFor();

  const archivedRunId = '7'.repeat(32);
  assert.equal(await page.getByRole('complementary', { name: 'Experiment inventory' }).getByRole('button', {
    name: new RegExp(archivedRunId),
  }).count(), 0);
  const archiveArgs = ['compare', primaryRoot, '--candidate-root', candidateRoot,
    '--baseline', 'a'.repeat(32), '--candidate', archivedRunId];
  const archivedComparison = spawnSync(cliProgram, [...cliPrefix, ...archiveArgs], { ...serverOptions, timeout: 10000 });
  assert.equal(archivedComparison.status, 0, archivedComparison.error?.message ?? archivedComparison.stderr.toString('utf8'));
  const archivedBytes = archivedComparison.stdout;
  const archivedReport = await verifiedSavedReport(await submitSavedReport('archived-strict.json', archivedBytes, 'candidate'),
    archivedBytes, 'strict', 'candidate');
  await assertReportExport(archivedBytes, 'chameleon-comparison');
  const archivedCandidate = archivedReport.candidate.runs[0];
  await assertManifestFingerprint(archivedCandidate, archivedRunId, candidateRoot);
  const archivedEventId = 'archived-evidence';
  const archivedFinding = archivedReport.findings.findIndex(finding => finding.candidate.runs.some(
    run => run.experiment_id === archivedRunId && run.references.some(reference => reference.event_id === archivedEventId),
  ));
  assert.ok(archivedFinding >= 0);
  await findings.getByRole('button').nth(archivedFinding).click();
  const archiveRawPending = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === session.origin && url.pathname === `/api/v1/runs/${archivedRunId}/events/${archivedEventId}/raw`;
  });
  await findingDetail.getByRole('button', { name: archivedEventId, exact: true }).click();
  const archiveRaw = await archiveRawPending;
  assert.equal(archiveRaw.status(), 200);
  const archiveUrl = new URL(archiveRaw.url());
  assert.equal(archiveUrl.searchParams.get('source'), 'candidate');
  assert.equal(archiveUrl.searchParams.get('manifest_sha256'), archivedCandidate.manifest_sha256);
  const archivedRaw = await archiveRaw.json();
  const archivedLine = Buffer.from('original bytes from the archived strict candidate\n', 'ascii');
  assert.deepEqual(archivedRaw.raw_ref, { artifact_id: 'archived-log', offset: 7, length: archivedLine.length });
  assert.deepEqual(Buffer.from(archivedRaw.data, 'base64'), archivedLine);
  await inspector.locator('pre.run-preview').filter({ hasText: 'original bytes from the archived strict candidate' }).waitFor();

  const recordedRunId = 'e'.repeat(32);
  const recordedRun = page.getByRole('button', { name: `Custom run ${recordedRunId}`, exact: true });
  const recordedButton = page.getByRole('button', { name: 'Open recorded world', exact: true });
  const matchesRecordedWorld = url => url.origin === session.origin && url.pathname === `/api/v1/runs/${recordedRunId}/world`;
  await recordedRun.click();
  assert.match(await recordedRun.innerText(), /failed/i);
  const worldPending = page.waitForResponse(response => matchesRecordedWorld(new URL(response.url())));
  await recordedButton.click();
  const worldResponse = await worldPending;
  assert.equal(worldResponse.status(), 200);
  assert.equal(worldResponse.request().method(), 'GET');
  assert.ok(await worldResponse.request().headerValue('authorization') === `Bearer ${session.bearer_token}`,
    'Recorded world request did not authenticate with the current session.');
  const recorded = await worldResponse.json();
  assert.equal(recorded.experiment_id, recordedRunId);
  assert.equal(recorded.world_sha256, expectedRecorded.sha256);
  assert.deepEqual(recorded.world, JSON.parse(expectedRecorded.canonical));

  await worldEditor.getByText('Recorded world from', { exact: true }).waitFor();
  await worldEditor.getByText(recordedRunId, { exact: true }).waitFor();
  assert.equal(await worldEditor.getByLabel('Preset', { exact: true }).inputValue(), 'custom');
  assert.equal(await timeout.inputValue(), '117');
  assert.equal(await worldEditor.getByLabel('Delay (ms)').inputValue(), '237');
  assert.equal(await worldEditor.getByLabel('Packet loss (%)').inputValue(), '17');
  assert.equal(await worldEditor.getByLabel('Loss seed').inputValue(), '258');
  const recordedDownloadPending = page.waitForEvent('download');
  await exportWorld.click();
  const recordedDownload = await recordedDownloadPending;
  const originalWorldBytes = await readFile(await recordedDownload.path());
  assert.deepEqual(originalWorldBytes, Buffer.from(expectedRecorded.canonical));
  assert.equal(createHash('sha256').update(originalWorldBytes).digest('hex'), recorded.world_sha256);
  assert.equal(recordedDownload.suggestedFilename(), `custom.v1.${recorded.world_sha256}.json`);

  await timeout.fill('118');
  await provenance.waitFor({ state: 'hidden' });
  assert.equal(await exportWorld.isDisabled(), true);
  await page.route(matchesRecordedWorld, async route => {
    const original = await route.fetch();
    const wire = await original.text();
    // Keep the genuine run ID and digest while substituting a different valid world.
    const altered = wire.replace(/("timeout_seconds"\s*:\s*)117/, (_, field) => `${field}247`);
    assert.notEqual(altered, wire);
    assert.equal(JSON.parse(altered).world.experiment.timeout_seconds, 247);
    await route.fulfill({ response: original, body: altered });
  }, { times: 1 });
  await recordedRun.click();
  await recordedButton.click();
  await worldEditor.getByRole('alert').filter({ hasText: 'The recorded world does not match the selected run.' }).waitFor();
  assert.equal(await timeout.inputValue(), '118');
  await provenance.waitFor({ state: 'hidden' });
  assert.equal(await exportWorld.isDisabled(), true);
  await worldEditor.getByRole('button', { name: 'Validate configuration', exact: true }).click();
  await worldEditor.getByText('Validated SHA-256', { exact: true }).waitFor();
  assert.equal(await timeout.inputValue(), '118');
  assert.equal(await exportWorld.isEnabled(), true);

  await nav.getByRole('button', { name: 'World editor' }).click();
  await page.getByRole('heading', { name: 'World configuration' }).waitFor();
  await page.getByLabel('Preset', { exact: true }).selectOption('slow-internet');
  await timeout.fill('90');
  await page.getByRole('button', { name: 'Validate configuration' }).click();
  await page.getByText('Validated SHA-256', { exact: true }).waitFor();
  const downloadPending = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export JSON' }).click();
  const download = await downloadPending;
  const exported = (await readFile(await download.path(), 'utf8')).trimEnd();
  const hash = createHash('sha256').update(exported).digest('hex');
  assert.ok(download.suggestedFilename().includes(hash));
  assert.equal(JSON.parse(exported).experiment.timeout_seconds, 90);
  assert.equal(JSON.parse(exported).network.external_access, false);
  const invalid = JSON.parse(exported);
  invalid.network.external_access = true;
  await worldEditor.getByLabel('Import JSON', { exact: true }).setInputFiles({
    name: 'invalid-world.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(invalid)),
  });
  await page.getByRole('alert').filter({ hasText: /external.access/i }).waitFor();
  await page.setViewportSize({ width: 390, height: 850 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));

  await nav.getByRole('button', { name: 'Topology editor', exact: true }).click();
  await page.getByRole('heading', { name: 'Topology editor', exact: true }).waitFor();
  const topologyName = page.getByLabel('Topology name', { exact: true });
  const topologyDigest = page.getByLabel('Topology SHA-256', { exact: true });
  const topologyImport = page.getByLabel('Import topology JSON', { exact: true });
  const exportTopology = page.getByRole('button', { name: 'Download topology JSON', exact: true });
  const validateTopologyButton = page.getByRole('button', { name: 'Validate topology', exact: true });
  const grantPort = page.getByRole('region', { name: 'Directional allow rules', exact: true }).getByLabel('Port', { exact: true });
  const validateTopologyFile = path => {
    const command = ['network', 'validate', path];
    const result = spawnSync(cliProgram, [...cliPrefix, ...command], {
      ...serverOptions, encoding: 'utf8', timeout: 10000,
    });
    assert.equal(result.status, 0, result.error?.message ?? result.stderr);
    const { ok, ...verified } = JSON.parse(result.stdout);
    assert.equal(ok, true);
    return verified;
  };
  const topologyResponse = () => page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === session.origin && url.pathname === '/api/v1/network/validate' && response.request().method() === 'POST';
  });
  const assertValidatedTopology = async (expected, trigger = () => validateTopologyButton.click()) => {
    const validated = topologyResponse();
    await trigger();
    const response = await validated;
    assert.equal(response.status(), 200);
    assert.ok(await response.request().headerValue('authorization') === `Bearer ${session.bearer_token}`,
      'Topology validation request did not authenticate with the current session.');
    assert.deepEqual(await response.json(), expected);
    await page.getByText('Topology validated.', { exact: true }).waitFor();
    assert.equal((await topologyDigest.textContent())?.trim(), expected.environment_sha256);
    assert.equal(await exportTopology.isEnabled(), true);
  };
  const flowPolicy = page.getByRole('region', { name: 'Flow policy', exact: true });
  const checkFlowButton = flowPolicy.getByRole('button', { name: 'Check flow', exact: true });
  const matchesFlowInspection = url => url.origin === session.origin && url.pathname === '/api/v1/network/inspect-flow';
  const inspectFlow = async (topology, flow) => {
    await flowPolicy.getByLabel('Flow source', { exact: true }).selectOption(flow.source);
    await flowPolicy.getByLabel('Destination IPv4', { exact: true }).fill(flow.destination_address);
    await flowPolicy.getByLabel('Flow protocol', { exact: true }).selectOption(flow.protocol);
    await flowPolicy.getByLabel('Destination port', { exact: true }).fill(String(flow.port));
    const pending = page.waitForResponse(response => matchesFlowInspection(new URL(response.url()))
      && response.request().method() === 'POST');
    await checkFlowButton.click();
    const response = await pending;
    assert.equal(response.status(), 200);
    assert.deepEqual(response.request().postDataJSON(), { ...topology, flow });
    assert.ok(await response.request().headerValue('authorization') === `Bearer ${session.bearer_token}`,
      'Flow inspection request did not authenticate with the current session.');
    const report = await response.json();
    assert.equal(report.scope, 'configured-network-policy');
    assert.equal(report.environment_sha256, topology.environment_sha256);
    assert.deepEqual(report.flow, flow);
    return report;
  };

  const enterprise = validateTopologyFile(join(repository, 'examples', 'enterprise-network.v1.json'));
  await page.getByRole('button', { name: 'Load enterprise example', exact: true }).click();
  assert.equal(await topologyName.inputValue(), enterprise.environment.name);
  const preview = page.getByRole('region', { name: 'Topology preview', exact: true });
  for (const segment of enterprise.environment.networks) await preview.getByRole('heading', { name: segment.id, exact: true }).waitFor();
  for (const machine of enterprise.environment.machines) await preview.getByText(machine.id, { exact: true }).waitFor();
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  assert.equal(await grantPort.inputValue(), '8443');
  assert.equal(await exportTopology.isDisabled(), true);
  await flowPolicy.waitFor({ state: 'hidden' });
  await assertValidatedTopology(enterprise);
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  await page.setViewportSize({ width: 1280, height: 900 });
  const topologyDownloadPending = page.waitForEvent('download');
  await exportTopology.click();
  const topologyDownload = await topologyDownloadPending;
  const topologyBytes = await readFile(await topologyDownload.path());
  assert.equal(createHash('sha256').update(topologyBytes).digest('hex'), enterprise.environment_sha256);
  assert.equal(topologyDownload.suggestedFilename(), `${enterprise.environment.name}.v1.${enterprise.environment_sha256}.json`);
  const exportedTopologyPath = join(temporary, 'downloaded-topology.json');
  await writeFile(exportedTopologyPath, topologyBytes, { flag: 'wx' });
  assert.deepEqual(validateTopologyFile(exportedTopologyPath), enterprise);

  const enterpriseGrant = { source: 'workstation-a', destination_address: '10.40.20.10', protocol: 'tcp', port: 8443 };
  const peerDecision = { kind: 'peer', destination: 'application-server', network_id: 'applications' };
  const deniedFlow = { kind: 'denied', reason: 'no-matching-policy' };
  const peerMatch = flowPolicy.getByText('Peer grant matches', { exact: true });
  const deniedMatch = flowPolicy.getByText('Denied by policy', { exact: true });
  const forward = await inspectFlow(enterprise, enterpriseGrant);
  assert.deepEqual(forward.decision, peerDecision);
  await peerMatch.waitFor();
  const reverse = await inspectFlow(enterprise, {
    ...enterpriseGrant, source: 'application-server', destination_address: '10.40.10.10',
  });
  assert.deepEqual(reverse.decision, deniedFlow);
  await deniedMatch.waitFor();
  await peerMatch.waitFor({ state: 'hidden' });

  const http = await inspectFlow(enterprise, {
    source: 'workstation-b', destination_address: '10.40.10.3', protocol: 'tcp', port: 8080,
  });
  assert.deepEqual(http.decision, { kind: 'http', service: 'offline-http', status_code: 503 });
  await flowPolicy.getByText('Simulated HTTP', { exact: true }).waitFor();

  const staffDns = { source: 'workstation-a', destination_address: '10.40.10.2', protocol: 'udp', port: 53 };
  const simulatedDns = flowPolicy.getByText('Simulated DNS', { exact: true });
  const dnsAddress = await inspectFlow(enterprise, staffDns);
  assert.deepEqual(dnsAddress.decision, {
    kind: 'dns', service: 'offline-dns', response: 'address', answer_address: '10.40.10.3',
  });
  await simulatedDns.waitFor();
  await flowPolicy.getByText(/10\.40\.10\.3/).waitFor();
  const dnsNx = await inspectFlow(enterprise, { ...staffDns, source: 'workstation-b' });
  assert.equal(dnsNx.flow.destination_address, dnsAddress.flow.destination_address);
  assert.deepEqual(dnsNx.decision, { kind: 'dns', service: 'offline-dns', response: 'nxdomain', answer_address: null });
  await simulatedDns.waitFor();
  await flowPolicy.getByText(/NXDOMAIN/i).waitFor();

  const bandwidth = id => page.getByRole('group', { name: id, exact: true })
    .getByLabel('Bandwidth cap (bps)', { exact: true });
  assert.equal(await bandwidth('offline-control').count(), 0);
  const rate = bandwidth('workstation-a');
  assert.equal(await rate.inputValue(), '');
  for (const invalidRate of ['7999', '8000.5', '1000000001', '8e3']) {
    await rate.fill(invalidRate);
    assert.equal(await rate.getAttribute('aria-invalid'), 'true');
    assert.equal(await validateTopologyButton.isDisabled(), true);
    assert.equal(await exportTopology.isDisabled(), true);
  }
  await flowPolicy.waitFor({ state: 'hidden' });
  const cappedPath = join(temporary, 'capped-topology.json');
  await writeFile(cappedPath, JSON.stringify({
    ...enterprise.environment, version: 2,
    machines: enterprise.environment.machines.map(machine => ({
      ...machine, rate_bps: machine.id === 'workstation-a' ? 8000 : null,
    })),
  }), { flag: 'wx' });
  const capped = validateTopologyFile(cappedPath);
  await rate.fill('8000');
  await assertValidatedTopology(capped);
  assert.equal((await inspectFlow(capped, enterpriseGrant)).shaping.rate_bps, 8000);
  await flowPolicy.getByText(/bandwidth cap 8000 bps/).waitFor();
  const cappedPending = page.waitForEvent('download');
  await exportTopology.click();
  const cappedFile = await cappedPending;
  const cappedBytes = await readFile(await cappedFile.path());
  assert.equal(cappedFile.suggestedFilename(), `${capped.environment.name}.v2.${capped.environment_sha256}.json`);
  assert.equal(createHash('sha256').update(cappedBytes).digest('hex'), capped.environment_sha256);
  assert.deepEqual(JSON.parse(cappedBytes.toString('utf8')), capped.environment);
  await rate.fill('');
  await assertValidatedTopology(capped, () => topologyImport.setInputFiles({
    name: cappedFile.suggestedFilename(), mimeType: 'application/json', buffer: cappedBytes,
  }));
  assert.equal(await rate.inputValue(), '8000');
  await bandwidth('workstation-b').fill('1000000000');
  assert.equal(await validateTopologyButton.isEnabled(), true);
  await bandwidth('workstation-b').fill('');
  await assertValidatedTopology(capped);

  const proxyToggle = id => page.getByRole('group', { name: id, exact: true })
    .getByRole('checkbox', { name: 'Simulated HTTP proxy', exact: true });
  const proxy = proxyToggle('workstation-b');
  assert.equal(await proxyToggle('offline-control').count(), 0);
  assert.equal(await proxy.isChecked(), false);
  const scheduleToggle = id => page.getByRole('group', { name: id, exact: true })
    .getByRole('checkbox', { name: 'Schedule HTTP outage', exact: true });
  assert.equal(await scheduleToggle('offline-control').count(), 0);
  assert.equal(await scheduleToggle('workstation-b').count(), 0);
  assert.equal(await scheduleToggle('application-server').count(), 1);
  const scheduledMachine = page.getByRole('group', { name: 'workstation-a', exact: true });
  const schedule = scheduleToggle('workstation-a');
  const firstFailed = scheduledMachine.getByLabel('First failed request', { exact: true });
  const failureCount = scheduledMachine.getByLabel('Failed request count', { exact: true });
  await schedule.check();
  await firstFailed.fill('7');
  await failureCount.fill('2');
  assert.equal(await validateTopologyButton.isDisabled(), true);
  assert.equal(await exportTopology.isDisabled(), true);
  await firstFailed.fill('3');
  const outageText = 'HTTP 503 on requests 3–4. HTTP 200 otherwise. Count accepted HTTP requests from 1.';
  await scheduledMachine.getByText(outageText, { exact: true }).waitFor();
  const outageWindow = { first: 3, count: 2 };
  const scheduledTopology = async viaProxy => {
    const path = join(temporary, viaProxy ? 'proxy-outage.json' : 'direct-outage.json');
    await writeFile(path, JSON.stringify({
      ...capped.environment, version: 4,
      machines: capped.environment.machines.map(machine => ({
        ...machine, http_proxy: viaProxy && machine.id === 'workstation-a',
        http_outage: machine.id === 'workstation-a' ? outageWindow : null,
      })),
    }), { flag: 'wx' });
    return validateTopologyFile(path);
  };
  const directOutage = await scheduledTopology(false);
  const scheduledFlow = { source: 'workstation-a', destination_address: '10.40.10.3', protocol: 'tcp', port: 8080 };
  const scheduledDecision = { kind: 'http', service: 'offline-http', status_code: 200, http_outage: outageWindow };
  await assertValidatedTopology(directOutage);
  assert.deepEqual((await inspectFlow(directOutage, scheduledFlow)).decision, scheduledDecision);
  await flowPolicy.getByText(outageText, { exact: true }).waitFor();
  await page.route(matchesFlowInspection, async route => {
    const response = await route.fetch();
    const altered = await response.json();
    altered.decision.http_outage.first = 4;
    await route.fulfill({ response, json: altered });
  }, { times: 1 });
  await checkFlowButton.click();
  await flowPolicy.getByRole('alert').filter({ hasText: 'The flow policy response does not match' }).waitFor();
  assert.equal(await flowPolicy.getByText(outageText, { exact: true }).count(), 0);
  const proxyA = proxyToggle('workstation-a');
  await proxyA.check();
  const proxyOutage = await scheduledTopology(true);
  await assertValidatedTopology(proxyOutage);
  assert.deepEqual((await inspectFlow(proxyOutage, { ...scheduledFlow, port: 3128 })).decision,
    { ...scheduledDecision, kind: 'http-proxy' });
  await flowPolicy.getByText(outageText, { exact: true }).waitFor();
  const outagePending = page.waitForEvent('download');
  await exportTopology.click();
  const outageFile = await outagePending;
  const outageBytes = await readFile(await outageFile.path());
  assert.equal(outageFile.suggestedFilename(), `${proxyOutage.environment.name}.v4.${proxyOutage.environment_sha256}.json`);
  assert.equal(createHash('sha256').update(outageBytes).digest('hex'), proxyOutage.environment_sha256);
  assert.deepEqual(JSON.parse(outageBytes.toString('utf8')), proxyOutage.environment);
  await schedule.uncheck();
  await assertValidatedTopology(proxyOutage, () => topologyImport.setInputFiles({
    name: outageFile.suggestedFilename(), mimeType: 'application/json', buffer: outageBytes,
  }));
  assert.equal(await firstFailed.inputValue(), '3');
  assert.equal(await failureCount.inputValue(), '2');
  assert.equal(await proxyA.isChecked(), true);
  await proxyA.uncheck();
  await schedule.uncheck();
  await assertValidatedTopology(capped);
  const proxyPath = join(temporary, 'proxy-topology.json');
  await writeFile(proxyPath, JSON.stringify({
    ...capped.environment, version: 3,
    machines: capped.environment.machines.map(machine => ({ ...machine, http_proxy: machine.id === 'workstation-b' })),
  }), { flag: 'wx' });
  const proxied = validateTopologyFile(proxyPath);
  await proxy.check();
  assert.equal(await exportTopology.isDisabled(), true);
  await schedule.check();
  await schedule.uncheck();
  await assertValidatedTopology(proxied);
  const proxyFlow = { source: 'workstation-b', destination_address: '10.40.10.3', protocol: 'tcp', port: 3128 };
  assert.deepEqual((await inspectFlow(proxied, proxyFlow)).decision,
    { kind: 'http-proxy', service: 'offline-http', status_code: 503 });
  await flowPolicy.getByText('Simulated HTTP proxy', { exact: true }).waitFor();
  assert.deepEqual((await inspectFlow(proxied, { ...proxyFlow, port: 8080 })).decision, deniedFlow);
  await deniedMatch.waitFor();
  assert.deepEqual((await inspectFlow(proxied, { ...proxyFlow, source: 'workstation-a', port: 8080 })).decision,
    { kind: 'http', service: 'offline-http', status_code: 200 });
  const proxyPending = page.waitForEvent('download');
  await exportTopology.click();
  const proxyFile = await proxyPending;
  const proxyBytes = await readFile(await proxyFile.path());
  assert.equal(proxyFile.suggestedFilename(), `${proxied.environment.name}.v3.${proxied.environment_sha256}.json`);
  assert.equal(createHash('sha256').update(proxyBytes).digest('hex'), proxied.environment_sha256);
  assert.deepEqual(JSON.parse(proxyBytes.toString('utf8')), proxied.environment);
  await proxy.uncheck();
  await assertValidatedTopology(capped);
  assert.deepEqual((await inspectFlow(capped, { ...proxyFlow, port: 8080 })).decision, http.decision);
  await rate.fill('');
  await assertValidatedTopology(proxied, () => topologyImport.setInputFiles({
    name: proxyFile.suggestedFilename(), mimeType: 'application/json', buffer: proxyBytes,
  }));
  assert.equal(await proxy.isChecked(), true);
  assert.equal(await rate.inputValue(), '8000');
  const proxyService = page.getByRole('group', { name: 'workstation-b', exact: true })
    .getByLabel('HTTP service', { exact: true });
  await proxyService.selectOption('');
  assert.equal(await proxy.count(), 0);
  await proxyService.selectOption('offline-http');
  assert.equal(await proxy.isChecked(), false);
  await assertValidatedTopology(capped);
  await rate.fill('');
  const uncappedProxyPath = join(temporary, 'uncapped-proxy-topology.json');
  await writeFile(uncappedProxyPath, JSON.stringify({
    ...proxied.environment, machines: proxied.environment.machines.map(machine => ({ ...machine, rate_bps: null })),
  }), { flag: 'wx' });
  await proxy.check();
  await assertValidatedTopology(validateTopologyFile(uncappedProxyPath));
  await proxy.uncheck();
  await assertValidatedTopology(enterprise);

  const renamed = 'application-api';
  const serverId = page.getByRole('group', { name: 'application-server', exact: true }).getByLabel('Machine ID', { exact: true });
  await serverId.fill(renamed);
  await flowPolicy.waitFor({ state: 'hidden' });
  assert.equal(await exportTopology.isDisabled(), true);
  assert.equal(await validateTopologyButton.isDisabled(), true);
  await serverId.press('Tab');
  await preview.getByText(renamed, { exact: true }).waitFor();
  const renamedGroup = page.getByRole('group', { name: renamed, exact: true });
  assert.equal(await renamedGroup.getByLabel('World preset', { exact: true }).evaluate(element => element === document.activeElement), true);
  assert.equal(await validateTopologyButton.isEnabled(), true);
  assert.equal(await page.getByLabel('Destination machine', { exact: true }).inputValue(), renamed);
  const brokenMachine = page.getByRole('group', { name: 'workstation-b', exact: true });
  await brokenMachine.getByLabel('World preset', { exact: true }).selectOption('ghost-internet');
  const workstationGhost = enterprise.environment.machines.find(machine => machine.id === 'workstation-a').world;
  const editedTopology = {
    ...enterprise.environment, name: 'enterprise-browser-review',
    machines: enterprise.environment.machines.map(machine => {
      if (machine.id === 'application-server') return { ...machine, id: renamed };
      if (machine.id === 'workstation-b') return { ...machine, world: workstationGhost };
      return machine;
    }),
    allow: enterprise.environment.allow.map(rule => ({ ...rule, destination: renamed, port: 8444 })),
  };
  await topologyName.fill(editedTopology.name);
  await topologyDigest.waitFor({ state: 'hidden' });
  assert.equal(await exportTopology.isDisabled(), true);
  await grantPort.fill('8444');
  const revisedTopologyPath = join(temporary, 'edited-topology.json');
  await writeFile(revisedTopologyPath, JSON.stringify(editedTopology), { flag: 'wx' });
  const revisedTopology = validateTopologyFile(revisedTopologyPath);
  assert.notEqual(revisedTopology.environment_sha256, enterprise.environment_sha256);
  await assertValidatedTopology(revisedTopology);
  await simulatedDns.waitFor({ state: 'hidden' });
  assert.deepEqual((await inspectFlow(revisedTopology, enterpriseGrant)).decision, deniedFlow);
  await deniedMatch.waitFor();
  assert.deepEqual((await inspectFlow(revisedTopology, { ...enterpriseGrant, port: 8444 })).decision,
    { ...peerDecision, destination: renamed });
  await peerMatch.waitFor();

  const duplicateName = `{"name":"first-name",${JSON.stringify({ ...editedTopology, name: 'foreign-import' }).slice(1)}`;
  const malformedTopology = topologyResponse();
  await topologyImport.setInputFiles({
    name: 'duplicate-topology.json', mimeType: 'application/json', buffer: Buffer.from(duplicateName),
  });
  assert.equal((await malformedTopology).status(), 400);
  await page.getByRole('alert').filter({ hasText: /strict UTF-8 JSON/i }).waitFor();
  assert.equal(await topologyName.inputValue(), editedTopology.name);
  assert.equal(await grantPort.inputValue(), '8444');
  assert.equal((await topologyDigest.textContent())?.trim(), revisedTopology.environment_sha256);
  assert.equal(await exportTopology.isEnabled(), true);
  await assertValidatedTopology(enterprise, () => topologyImport.setInputFiles({
    name: topologyDownload.suggestedFilename(), mimeType: 'application/json', buffer: topologyBytes,
  }));
  assert.equal(await topologyName.inputValue(), enterprise.environment.name);
  assert.equal(await grantPort.inputValue(), '8443');
  await peerMatch.waitFor({ state: 'hidden' });
  assert.deepEqual((await inspectFlow(enterprise, enterpriseGrant)).decision, peerDecision);
  await peerMatch.waitFor();
  await page.route(matchesFlowInspection, async route => {
    const response = await route.fetch();
    assert.equal(response.status(), 200);
    const current = await response.json();
    assert.equal(current.environment_sha256, enterprise.environment_sha256);
    await route.fulfill({ response, json: { ...current, environment_sha256: revisedTopology.environment_sha256 } });
  }, { times: 1 });
  await flowPolicy.getByLabel('Destination port', { exact: true }).fill('8444');
  await checkFlowButton.click();
  await page.getByRole('alert').filter({ hasText: 'The flow policy response does not match the checked topology or query.' }).waitFor();
  await peerMatch.waitFor({ state: 'hidden' });
  await deniedMatch.waitFor({ state: 'hidden' });

  const controllerStatus = page.getByRole('region', { name: 'Controller status' });
  const statusResponse = () => page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === session.origin && url.pathname === '/api/v1/controller/status' && response.request().method() === 'GET';
  });
  const controllerFiles = async () => Object.fromEntries(await Promise.all((await readdir(controllerState)).map(async name => [
    name, createHash('sha256').update(await readFile(join(controllerState, name))).digest('hex'),
  ])));
  const beforeReading = await controllerFiles();
  const statusPending = statusResponse();
  await nav.getByRole('button', { name: 'Controller', exact: true }).click();
  const statusFromServer = await statusPending;
  assert.equal(statusFromServer.status(), 200);
  const status = await statusFromServer.json();
  assert.equal(status.configured, true);
  assert.equal(status.status, 'recovery-required');
  assert.equal(status.record.run_id, controllerRun);
  assert.equal(status.record.cleanup, 'failed');
  assert.equal(status.latest_event.phase, 'finish');
  await controllerStatus.getByRole('heading', { name: 'Controller status', exact: true }).waitFor();
  await controllerStatus.getByText('Recovery required', { exact: true }).waitFor();
  await controllerStatus.getByText('Latest recorded phase', { exact: true }).waitFor();
  await controllerStatus.getByText(status.latest_event.timestamp_utc, { exact: true }).waitFor();
  await controllerStatus.getByText(controllerRun, { exact: true }).waitFor();
  const checkedAt = controllerStatus.locator('time').last();
  const initialCheckedAt = Date.parse(await checkedAt.getAttribute('datetime'));
  assert.ok(Number.isFinite(initialCheckedAt));
  assert.deepEqual(await controllerFiles(), beforeReading);
  for (const width of [320, 390, 400]) {
    await page.setViewportSize({ width, height: 850 });
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
      `Controller status and navigation overflowed the ${width}px viewport.`);
  }

  const recovered = spawnSync(python, ['-B', '-c', recoverTestController, controllerState, controllerRun], {
    ...pythonOptions, encoding: 'utf8', timeout: 10000,
  });
  assert.equal(recovered.status, 0, recovered.error?.message ?? recovered.stderr);
  const afterRecovery = await controllerFiles();
  assert.notDeepEqual(afterRecovery, beforeReading);
  const refreshed = statusResponse();
  await controllerStatus.getByRole('button', { name: 'Refresh status', exact: true }).click();
  const refreshedResponse = await refreshed;
  assert.equal(refreshedResponse.status(), 200);
  const latest = await refreshedResponse.json();
  assert.equal(latest.configured, true);
  assert.equal(latest.status, 'no-pending-run');
  assert.equal(latest.record, null);
  assert.equal(latest.latest_event, null);
  await controllerStatus.getByText('No pending run', { exact: true }).waitFor();
  assert.equal(await controllerStatus.getByText(controllerRun, { exact: true }).count(), 0);
  assert.ok(Date.parse(await checkedAt.getAttribute('datetime')) > initialCheckedAt);
  assert.deepEqual(await controllerFiles(), afterRecovery);

  await page.setViewportSize({ width: 1400, height: 950 });
  await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  await compareMode.selectOption('strict');
  const lossRunId = 'f'.repeat(32);
  const delayedRunId = '1a'.repeat(16);
  const readRunWorld = async runId => JSON.parse(await readFile(join(primaryRoot, runId, 'manifest.json'), 'utf8')).run.world_sha256;
  await baseline.getByRole('combobox').selectOption(await readRunWorld(lossRunId));
  await candidate.getByRole('combobox').selectOption(await readRunWorld(delayedRunId));
  await baseline.getByRole('checkbox', { name: /ffffffff/ }).check();
  await candidate.getByRole('checkbox', { name: /1a1a1a1a/ }).check();
  const brokerReportBytes = await compareReport('/api/v1/compare');
  const brokerReport = JSON.parse(brokerReportBytes.toString('utf8'));
  assert.equal(brokerReport.schema_version, 2);
  assert.equal(brokerReport.omitted_broker_measurements, 0);
  const lostRow = brokerReport.broker_measurements.find(row => row.experiment_id === lossRunId && row.observed_simulated_losses);
  const waitedRow = brokerReport.broker_measurements.find(row => row.experiment_id === delayedRunId && row.wait);
  assert.ok(lostRow && waitedRow);
  assert.equal(lostRow.wait, null);
  assert.equal(waitedRow.wait.min_ns, waitedRow.configured_delay_ms * 1_000_000);
  assert.equal(waitedRow.wait.min_ns, waitedRow.wait.max_ns);
  const brokerTable = comparison.getByRole('table', { name: 'Broker measurements', exact: true });
  await brokerTable.waitFor();
  const brokerExport = await assertReportExport(brokerReportBytes, 'chameleon-comparison');
  for (const [action, ref, pin] of [
    [/Inspect simulated loss/, lostRow.simulated_loss_reference, brokerReport.baseline.runs[0].manifest_sha256],
    [/Minimum/, waitedRow.wait.min_reference, brokerReport.candidate.runs[0].manifest_sha256],
  ]) {
    const rawPending = page.waitForResponse(response => {
      const url = new URL(response.url());
      return url.origin === session.origin && url.pathname === `/api/v1/runs/${ref.experiment_id}/events/${ref.event_id}/raw`;
    });
    await brokerTable.getByRole('button', { name: action }).click();
    const rawResponse = await rawPending;
    assert.equal(rawResponse.status(), 200);
    assert.equal(new URL(rawResponse.url()).searchParams.get('manifest_sha256'), pin);
    const raw = await rawResponse.json();
    assert.deepEqual(raw.raw_ref, ref.raw_ref);
    assert.equal(Buffer.from(raw.data, 'base64').subarray(0, 4).toString('ascii'), 'CHE1');
    await nav.getByRole('button', { name: 'Compare', exact: true }).click();
    await brokerTable.waitFor();
  }
  const savedBroker = await readFile(brokerExport);
  await verifiedSavedReport(await submitSavedReport('saved-broker.json', savedBroker), savedBroker, 'strict', 'primary');
  await brokerTable.waitFor();
  await page.setViewportSize({ width: 390, height: 850 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    'Broker measurements overflowed the mobile viewport.');

  const brokerSourceRun = '2a'.repeat(16);
  const brokerSuccessorRun = '2b'.repeat(16);
  const runButton = id => page.getByRole('button', { name: `Slow Internet run ${id}`, exact: true });
  const replayRequestResponse = path => page.waitForResponse(response => new URL(response.url()).pathname === path &&
    response.request().method() === 'POST');
  await page.setViewportSize({ width: 1400, height: 950 });
  await runButton(brokerSourceRun).click();
  const sourcePin = createHash('sha256').update(await readFile(join(primaryRoot, brokerSourceRun, 'manifest.json'))).digest('hex');
  await page.route(url => url.pathname === '/api/v1/replay/prepare', async route => {
    const response = await route.fetch();
    const plan = await response.json();
    assert.equal(plan.schema_version, 2);
    plan.network_plans[0].plan.name = 'substituted-topology';
    await route.fulfill({ response, json: plan });
  }, { times: 1 });
  const invalidPlanPending = replayRequestResponse('/api/v1/replay/prepare');
  await page.getByRole('button', { name: 'Prepare replay', exact: true }).click();
  assert.equal((await invalidPlanPending).status(), 200);
  await page.getByRole('alert').filter({ hasText: 'The replay plan has invalid recorded network inputs.' }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Export topology JSON', exact: true }).count(), 0);

  const planPending = replayRequestResponse('/api/v1/replay/prepare');
  await page.getByRole('button', { name: 'Prepare replay', exact: true }).click();
  const planResponse = await planPending;
  assert.equal(planResponse.status(), 200);
  assert.deepEqual(planResponse.request().postDataJSON(), { run_id: brokerSourceRun, manifest_sha256: sourcePin });
  const brokerReplayPlan = await planResponse.json();
  assert.equal(brokerReplayPlan.schema_version, 2);
  assert.equal(brokerReplayPlan.network_plans.length, 1);
  assert.equal(brokerReplayPlan.network_environments.length, 1);
  const [recordedEnvironment] = brokerReplayPlan.network_environments;
  const [recordedTopology] = brokerReplayPlan.network_plans;
  assert.equal(recordedTopology.plan_sha256, recordedEnvironment.plan_sha256);
  await page.getByRole('heading', { name: 'Recorded network environments', exact: true }).waitFor();
  const topologyPending = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Export topology JSON', exact: true }).click();
  const replayTopology = await topologyPending;
  assert.equal(replayTopology.suggestedFilename(), `${recordedTopology.plan.name}.v1.${recordedEnvironment.plan_sha256}.json`);
  const replayTopologyBytes = await readFile(await replayTopology.path());
  assert.equal(createHash('sha256').update(replayTopologyBytes).digest('hex'), recordedEnvironment.plan_sha256);
  const exportedTopology = spawnSync(cliProgram, [...cliPrefix, 'replay', 'export-topology', primaryRoot, brokerSourceRun,
    recordedEnvironment.instance_id, '--manifest-sha256', sourcePin], { ...serverOptions, timeout: 10000 });
  assert.equal(exportedTopology.status, 0, exportedTopology.error?.message ?? exportedTopology.stderr.toString());
  assert.deepEqual(exportedTopology.stdout, replayTopologyBytes);
  await page.setViewportSize({ width: 390, height: 850 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    'Recorded replay network environments overflowed the mobile viewport.');

  await runButton(brokerSuccessorRun).click();
  const lineagePending = replayRequestResponse('/api/v1/replay/verify');
  await page.getByRole('button', { name: 'Verify replay', exact: true }).click();
  const brokerLineageResponse = await lineagePending;
  assert.equal(brokerLineageResponse.status(), 200);
  const brokerLineage = await brokerLineageResponse.json();
  assert.equal(brokerLineage.schema_version, 2);
  assert.deepEqual(brokerLineage.network_environments, brokerReplayPlan.network_environments);
  await page.getByRole('region', { name: 'Replay lineage verified', exact: true })
    .getByRole('heading', { name: 'Recorded network environments', exact: true }).waitFor();

  await checkWorldStudy(page, session, { python, pythonOptions, primaryRoot, candidateRoot });
  assert.deepEqual(await page.evaluate(() => [localStorage.length, sessionStorage.length]), [0, 0]);
  await page.getByRole('button', { name: 'Disconnect', exact: true }).click();
  await page.getByRole('heading', { name: 'Connect to the workspace' }).waitFor();
  assert.deepEqual(reportPosts, requestedReports);
  await checkReadOnlyWorld(page, session, 2);
  await checkReadOnlyWorld(page, session, 3);
  // Add examples to a mixed inventory after the earlier pagination and coverage checks.
  const registry = spawnSync(python, ['-B', '-c', `
from pathlib import Path
import sys
sys.path.insert(0, 'tests')
from test_registry_events import registry_bundle
print(registry_bundle(Path(sys.argv[1])).manifest.run.experiment_id)
`, primaryRoot], { ...pythonOptions, encoding: 'utf8', timeout: 10000 });
  assert.equal(registry.status, 0, registry.error?.message ?? registry.stderr);
  const registryId = registry.stdout.trim();
  assert.match(registryId, /^[a-f0-9]{32}$/);
  const demo = join(temporary, 'comparison-demo');
  const generated = spawnSync(cliProgram, [...cliPrefix, 'demo', 'comparison', demo], {
    ...serverOptions, encoding: 'utf8', timeout: 15000,
  });
  assert.equal(generated.status, 0, generated.error?.message ?? generated.stderr);
  const receipt = JSON.parse(generated.stdout);
  if (process.platform === 'linux') {
    const destination = join(demo, 'report.html');
    const exported = spawnSync(cliProgram, [...cliPrefix, 'export-html', join(demo, 'comparison.json'),
      join(demo, 'evidence'), destination], { ...serverOptions, encoding: 'utf8', timeout: 15000 });
    assert.equal(exported.status, 0, exported.error?.message ?? exported.stderr);
    await checkOfflineReport(browser, await readFile(destination), JSON.parse(exported.stdout), receipt);
  }
  for (const { experiment_id: id } of [...receipt.baseline, ...receipt.candidate]) {
    assert.match(id, /^[a-f0-9]{32}$/);
    await cp(join(demo, 'evidence', id), join(primaryRoot, id), { recursive: true, force: false, errorOnExist: true });
  }
  await page.getByLabel('Bearer token', { exact: true }).fill(session.bearer_token);
  await page.getByRole('button', { name: 'Connect', exact: true }).click();
  const demoRow = page.getByRole('button', { name: new RegExp(receipt.inspect.experiment_id + ' .*Synthetic demo') });
  await page.locator('.run-row').first().waitFor();
  const moreRuns = page.getByRole('button', { name: 'Load more runs' });
  const registryRow = page.getByRole('button', { name: new RegExp(' run ' + registryId + '$') });
  while ((await demoRow.count() === 0 || await registryRow.count() === 0) && await moreRuns.isVisible()) {
    const rows = await page.locator('.run-row').count();
    await moreRuns.click();
    await page.locator('.run-row').nth(rows).waitFor();
  }
  await checkRegistry(page, registryRow, registryId);
  await demoRow.click();
  const demoNotice = page.locator('.run-workspace > p').filter({ hasText: 'Synthetic demo · No VM ran.' });
  await demoNotice.waitFor();
  await page.getByRole('button', { name: 'Open recorded world', exact: true }).waitFor();
  assert.equal(await page.getByRole('button', { name: 'Prepare replay' }).count(), 0);
  await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  const windows = spawnSync(python, ['-B', '-c', `
from pathlib import Path
import sys
sys.path.insert(0, 'tests')
from chameleon.evidence_manifest import canonical_json
from test_windows_comparison import windows_comparison
sys.stdout.buffer.write(canonical_json(windows_comparison(Path(sys.argv[1]))))
`, primaryRoot], { ...pythonOptions, timeout: 15000 });
  assert.equal(windows.status, 0, windows.error?.message ?? windows.stderr?.toString('utf8'));
  await verifiedSavedReport(await submitSavedReport('windows.json', windows.stdout),
    windows.stdout, 'strict', 'primary');
  await comparison.getByRole('heading', { name: 'Findings', exact: true }).waitFor();
  await comparison.getByText(/Outcome unverified.*evidence partial.*cleanup unverified/i).first().waitFor();
  await assertReportExport(windows.stdout, 'chameleon-comparison');
  const sysmon = spawnSync(python, ['-B', '-c', `
from base64 import b64encode
from pathlib import Path
import sys
sys.path.insert(0, 'tests')
from chameleon.evidence_manifest import canonical_json
from chameleon.research_api import ResearchAPI
from chameleon.windows_bundle import import_windows_trace
from test_windows_sysmon import FILE, GUID, KEY, digest, line, sysmon_context, sysmon_event, sysmon_trace
root = Path(sys.argv[1])
before, after = "ae" * 16, "be" * 16
inbound = sysmon_event(3, 230, Initiated="false", Protocol="udp", SourceIp="2001:db8::A",
                       SourcePort="53000", DestinationIp="2001:db8::b", DestinationPort="53")
write = sysmon_event(11, 240, TargetFilename=FILE)
deletion = sysmon_event(26, 250)
value_set = sysmon_event(13, 225, EventType="SetValue", TargetObject=KEY + r"\\Mode", Details="private-value-bytes")
value_delete = sysmon_event(12, 226, EventType="DeleteValue", TargetObject=KEY + r"\\(Default)")
for run_id, guid in ((before, GUID.replace("0123", "abcd")), (after, GUID)):
    rows = [sysmon_event(1, 205, ProcessGuid=guid), sysmon_event(12, 224, ProcessGuid=guid)]
    views = {"224": "64-bit"}
    metadata = {}
    if run_id == after:
        rows.extend((value_set, value_delete, inbound, write, deletion))
        views.update({"225": "64-bit", "226": "shared"})
        metadata["registry_value_names"] = {"225": "Mode", "226": ""}
    trace = sysmon_trace(*rows, sysmon_event(5, 277, ProcessGuid=guid))
    context = line(sysmon_context(trace, experiment_id=run_id, root_process_guid=guid, registry_views=views, **metadata))
    import_windows_trace(root, context, trace, context_sha256=digest(context))
report = ResearchAPI(root).compare([before], [after]).to_dict()
sys.stdout.buffer.write(canonical_json({"report": b64encode(canonical_json(report)).decode("ascii"),
                                        "value_set": value_set.decode("utf-8"),
                                        "write": write.decode("utf-8"),
                                        "deletion": deletion.decode("utf-8")}))
`, primaryRoot], { ...pythonOptions, timeout: 15000 });
  assert.equal(sysmon.status, 0, sysmon.error?.message ?? sysmon.stderr?.toString('utf8'));
  const sysmonFixture = JSON.parse(sysmon.stdout.toString('utf8'));
  const sysmonBytes = Buffer.from(sysmonFixture.report, 'base64');
  assert.equal(sysmonBytes.includes('private-value-bytes'), false);
  const sysmonReport = await verifiedSavedReport(await submitSavedReport('sysmon.json', sysmonBytes),
    sysmonBytes, 'strict', 'primary');
  await comparison.locator('p').filter({ hasText: 'Sysmon XML' }).locator('strong')
    .filter({ hasText: /^Offline Windows evidence$/ }).waitFor();
  for (const [kind, name, id] of [['registry-value-set', 'Mode', 'windows-225'], ['registry-value-delete', '', 'windows-226']]) {
    const value = sysmonReport.findings.find(item => item.event_type === kind);
    assert.equal(value.classification, 'indeterminate');
    assert.equal(value.normalized.value_name, name);
    assert.equal(value.baseline.runs[0].observed_count, null);
    assert.equal(value.candidate.runs[0].references[0].event_id, id);
    await findings.getByRole('button').filter({ hasText: kind.replaceAll('-', ' ') }).waitFor();
  }
  const sysmonWrite = sysmonReport.findings.find(item => item.event_type === 'file-create-or-overwrite');
  assert.equal(sysmonWrite.classification, 'indeterminate');
  assert.equal(sysmonWrite.baseline.runs[0].comparison_limited_by, 'coverage-missing');
  assert.equal(sysmonWrite.baseline.runs[0].observed_count, null);
  assert.equal(sysmonWrite.candidate.runs[0].references[0].event_id, 'windows-240');
  await findings.getByRole('button').filter({ hasText: /file create or overwrite/i }).waitFor();
  const inboundFinding = sysmonReport.findings.find(item => item.event_type === 'connection-inbound');
  assert.equal(inboundFinding.classification, 'indeterminate');
  assert.equal(inboundFinding.baseline.runs[0].comparison_limited_by, 'coverage-missing');
  assert.equal(inboundFinding.candidate.runs[0].comparison_limited_by, 'coverage-partial');
  await findings.getByRole('button').filter({ hasText: /connection inbound/i })
    .filter({ hasText: '2001:db8::A' }).filter({ hasText: '2001:db8::b' }).waitFor();
  const deletionIndex = sysmonReport.findings.findIndex(item => item.event_type === 'file-delete');
  assert.ok(deletionIndex >= 0);
  assert.equal(sysmonReport.findings[deletionIndex].classification, 'indeterminate');
  await findings.getByRole('button').nth(deletionIndex).click();
  const sysmonRun = sysmonReport.candidate.runs[0];
  const sysmonRaw = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === session.origin && response.request().method() === 'GET'
      && url.pathname === `/api/v1/runs/${sysmonRun.experiment_id}/events/windows-250/raw`;
  });
  await findingDetail.getByRole('button', { name: 'windows-250', exact: true }).click();
  const sysmonResponse = await sysmonRaw;
  assert.equal(sysmonResponse.status(), 200);
  assert.equal(new URL(sysmonResponse.url()).searchParams.get('manifest_sha256'), sysmonRun.manifest_sha256);
  assert.deepEqual(Buffer.from((await sysmonResponse.json()).data, 'base64'), Buffer.from(sysmonFixture.deletion));
  const sysmonPane = page.getByRole('region', { name: 'Run evidence', exact: true });
  await sysmonPane.getByText('Offline Windows evidence', { exact: true }).waitFor();
  const sysmonInspector = sysmonPane.getByRole('region', { name: 'Selected evidence', exact: true });
  const recordId = sysmonInspector.locator('dl > div').filter({ has: page.getByText('Event record ID', { exact: true }) });
  await recordId.locator('dt').waitFor();
  await recordId.getByText('250', { exact: true }).waitFor();
  await sysmonInspector.getByRole('button', { name: 'UTF-8', exact: true }).click();
  const deletionPreview = sysmonInspector.locator('pre.run-preview-text:visible');
  await deletionPreview.filter({ hasText: '筆記 &amp; notes.txt' }).waitFor();
  assert.equal(await deletionPreview.textContent(), sysmonFixture.deletion);
  const timelineKind = sysmonPane.getByRole('combobox', { name: 'Kind', exact: true });
  await timelineKind.selectOption('registry-value-set');
  const selectedTimeline = sysmonPane.getByRole('table', { name: 'Timeline observations' });
  await selectedTimeline.getByRole('button', { name: /64-bit view · Value "Mode"/ }).click();
  await sysmonInspector.getByRole('button', { name: 'UTF-8', exact: true }).click();
  assert.equal(await sysmonInspector.locator('pre.run-preview-text:visible').textContent(), sysmonFixture.value_set);
  await timelineKind.selectOption('registry-value-delete');
  await selectedTimeline.getByRole('button', { name: /shared view · Unnamed value/ }).waitFor();
  await timelineKind.selectOption('file-delete');
  await selectedTimeline.getByRole('button').click();
  await sysmonInspector.getByRole('button', { name: 'Open file history' }).click();
  const sysmonFiles = sysmonPane.getByRole('region', { name: 'File activity', exact: true });
  const writeEdge = sysmonFiles.getByRole('listitem').filter({ hasText: 'create or overwrite' });
  await writeEdge.getByRole('button', { name: 'Inspect start PID 42 for windows-240' }).waitFor();
  await sysmonPane.getByRole('combobox', { name: 'Kind', exact: true }).selectOption('file-create-or-overwrite');
  await writeEdge.getByRole('button', { name: /筆記 & notes\.txt/ }).click();
  await recordId.getByText('240', { exact: true }).waitFor();
  await sysmonInspector.getByRole('button', { name: 'UTF-8', exact: true }).click();
  assert.equal(await sysmonInspector.locator('pre.run-preview-text:visible').textContent(), sysmonFixture.write);
  assert.equal(await sysmonFiles.getByRole('listitem').count(), 1);
  await sysmonPane.getByRole('navigation', { name: 'Evidence views' })
    .getByRole('button', { name: 'Network', exact: true }).click();
  await sysmonPane.getByRole('combobox', { name: 'Kind', exact: true }).selectOption('connection-inbound');
  await sysmonPane.getByRole('table', { name: 'Network observations' })
    .getByRole('button', { name: 'Inbound udp · Source 2001:db8::A port 53000 · Destination 2001:db8::b port 53 · PID 42',
      exact: true }).waitFor();
  await sysmonPane.getByRole('navigation', { name: 'Evidence views' })
    .getByRole('button', { name: 'Processes', exact: true }).click();
  await sysmonPane.getByRole('table', { name: 'Processes observations' })
    .getByRole('row').filter({ hasText: 'process exit' })
    .getByText('Start observed on this page', { exact: true }).waitFor();
  assert.equal(await sysmonPane.getByRole('button', { name: /replay/i }).count(), 0);
  await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  const application = spawnSync(python, ['-B', '-c', `
import sys
from pathlib import Path
sys.path.insert(0, 'tests')
from test_application_trace import write_bundle, plan_settings, world_console
from chameleon.comparison import compare_bundles
from chameleon.evidence_manifest import canonical_json
def guest(name):
    return write_bundle(Path(sys.argv[1]), world_console(name), **plan_settings(name))
result = compare_bundles([guest('ghost-internet')], [guest('broken-internet')])
sys.stdout.buffer.write(canonical_json(result.to_dict()))
`, primaryRoot], { ...pythonOptions, timeout: 15000 });
  assert.equal(application.status, 0, application.error?.message ?? application.stderr?.toString('utf8'));
  await verifiedSavedReport(await submitSavedReport('applications.json', application.stdout),
    application.stdout, 'strict', 'primary');
  const services = comparison.locator('section.panel').filter({ hasText: 'Guest service responses' });
  await services.getByText('DNS A fixture.test', { exact: true }).waitFor();
  await services.getByText('GET fixture.test/', { exact: true }).waitFor();
  assert.equal(await services.getByText('Different observed codes', { exact: true }).count(), 2);
  assert.equal(await services.getByRole('button').count(), 4);
  await services.getByText('503', { exact: true }).waitFor();
  await comparison.getByRole('heading', { name: 'Resource measurements', exact: true }).waitFor();
  const shared = spawnSync(python, ['-B', '-c', `
import sys
from dataclasses import replace
from pathlib import Path
sys.path.insert(0, 'tests')
from test_application_shared_trace import shared_bundle, BASE
from chameleon.application_packets import PacketScheduler
from chameleon.comparison import compare_bundles
from chameleon.evidence_manifest import canonical_json
root = Path(sys.argv[1])
def api(policy):
    return shared_bundle(root, policy, scheduler=PacketScheduler(None),
                         route={"host": "api.fixture.test", "target": "/health"})
result = compare_bundles([api(replace(BASE, delay_ms=25))], [api(replace(BASE, broken=True, delay_ms=5))])
sys.stdout.buffer.write(canonical_json(result.to_dict()))
`, primaryRoot], { ...pythonOptions, timeout: 15000 });
  assert.equal(shared.status, 0, shared.error?.message ?? shared.stderr?.toString('utf8'));
  await verifiedSavedReport(await submitSavedReport('shared.json', shared.stdout), shared.stdout, 'strict', 'primary');
  await comparison.getByRole('heading', { name: 'Application network', exact: true }).waitFor();
  const queueTable = comparison.getByRole('table', { name: 'Application network by run' });
  assert.equal(await queueTable.getByText('1 written · 0 dropped', { exact: true }).count(), 2);
  assert.equal(await queueTable.getByText('TLS starts · 1', { exact: true }).count(), 2);
  await queueTable.locator('summary').first().click();
  await queueTable.getByText(JSON.parse(shared.stdout).application_network.runs[0].session, { exact: true }).waitFor();
  await page.setViewportSize({ width: 390, height: 850 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    'Application network measurements overflowed the mobile viewport.');
  await page.setViewportSize({ width: 1400, height: 950 });
  await services.getByText('HTTPS GET api.fixture.test:443/health', { exact: true }).waitFor();
  assert.equal(await services.getByText('Different observed codes', { exact: true }).count(), 1);
  assert.equal(await services.getByRole('button').count(), 2);
  const demoReport = await readFile(join(demo, 'comparison.json'));
  await verifiedSavedReport(await submitSavedReport('comparison.json', demoReport), demoReport, 'strict', 'primary');
  await comparison.locator('p').filter({ hasText: 'Synthetic demo · No VM ran.' }).waitFor();
  const demoFindings = comparison.getByRole('list', { name: 'Reported findings' }).getByRole('button');
  const http503 = demoFindings.filter({ hasText: '503' });
  const presence = comparison.getByRole('region', { name: 'Presence across runs', exact: true });
  const checkPresence = async expected => {
    await presence.waitFor();
    const summary = (await presence.innerText()).replace(/\s+/g, ' ');
    for (const label of expected) assert.ok(summary.includes(label), `Missing "${label}" in "${summary}"`);
  };
  await http503.click();
  await checkPresence(['Baseline 0/3', 'Candidate 2/2', 'Change +6/6']);
  await demoFindings.filter({ hasText: /file delete/i }).filter({ hasText: '/demo/request.tmp' }).click();
  await checkPresence(['Baseline 3/3', 'Candidate 0/2 to 1/2', 'Change −6/6 to −3/6']);
  await presence.getByText(/missing evidence/i).waitFor();
  const demoViewport = page.viewportSize();
  await page.setViewportSize({ width: 390, height: 850 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    'The presence range overflowed the mobile viewport.');
  await page.setViewportSize(demoViewport);
  await http503.click();
  await graphToggle.click();
  const demoGraphReport = JSON.parse(demoReport);
  const demoFinding = demoGraphReport.findings.find(finding => finding.normalized.status_code === 503);
  const graphRuns = role => graphBranch(role).getByRole('group', { name: role + ' runs' }).getByRole('button');
  assert.equal(await graphRuns('Baseline').count(), 3);
  assert.equal(await graphRuns('Candidate').count(), 2);
  await graphBranch('Baseline').getByText('B1 · Observed absence', { exact: true }).waitFor();
  assert.equal(await graphBranch('Baseline').getByRole('button', { name: /Inspect/ }).count(), 0);
  await graphRuns('Candidate').nth(1).click();
  const selectedDemo = demoGraphReport.candidate.runs[1];
  const demoReference = demoFinding.candidate.runs[1].references[0];
  await graphBranch('Candidate').getByText(selectedDemo.experiment_id, { exact: true }).waitFor();
  await graphBranch('Candidate').getByText('Manifest SHA-256').click();
  await graphBranch('Candidate').getByText(selectedDemo.manifest_sha256, { exact: true }).waitFor();
  await page.setViewportSize({ width: 390, height: 850 });
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth),
    'The finding evidence graph overflowed the mobile viewport.');
  const graphRaw = page.waitForResponse(response =>
    new URL(response.url()).pathname === `/api/v1/runs/${selectedDemo.experiment_id}/events/${demoReference.event_id}/raw`);
  await graphBranch('Candidate').getByRole('button', { name: /Inspect candidate bytes/ }).click();
  const graphResponse = await graphRaw;
  assert.equal(graphResponse.status(), 200);
  assert.equal(new URL(graphResponse.url()).searchParams.get('manifest_sha256'), selectedDemo.manifest_sha256);
  await demoNotice.waitFor();
  await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  await graphToggle.click();
  const { experiment_id: demoId, event_id: eventId } = receipt.inspect;
  const originalResponse = page.waitForResponse(response =>
    new URL(response.url()).pathname === `/api/v1/runs/${demoId}/events/${eventId}/raw`);
  await comparison.locator(`.compare-finding-detail button[title^="${demoId} · ${eventId} ·"]`).click();
  const demoResponse = await originalResponse;
  assert.equal(demoResponse.status(), 200);
  assert.equal(new URL(demoResponse.url()).searchParams.get('manifest_sha256'), receipt.inspect.manifest_sha256);
  const demoBytes = await demoResponse.json();
  const demoSample = JSON.parse(Buffer.from(demoBytes.data, 'base64').toString('utf8'));
  assert.equal(demoSample.synthetic, true);
  assert.equal(demoSample.payload.status_code, 503);
  await demoNotice.waitFor();
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  const linuxRun = '001a'.repeat(8);
  const windowsRun = '001b'.repeat(8);
  const nonSysmon = '001c'.repeat(8);
  const reimport = '001d'.repeat(8);
  const platforms = spawnSync(python, ['-B', '-c', `
import sys
from pathlib import Path
sys.path.insert(0, 'tests')
from test_application_console_v2 import console
from test_application_trace import write_bundle
from test_platform_observations import selection
from test_windows_comparison import sources
from test_windows_bundle import digest
from chameleon.windows_bundle import import_windows_trace
primary, secondary = map(Path, sys.argv[1:3])
write_bundle(primary, console(b"delete 9007199254740993 61", finish=b"9007199254740994 0 0 partial"), run_id=sys.argv[3])
selection(secondary, sys.argv[4])
selection(secondary, sys.argv[6])
context, trace = sources(sys.argv[5])
import_windows_trace(secondary, context, trace, context_sha256=digest(context))
`, primaryRoot, candidateRoot, linuxRun, windowsRun, nonSysmon, reimport], { ...pythonOptions, timeout: 15000 });
  assert.equal(platforms.status, 0, platforms.error?.message ?? platforms.stderr?.toString('utf8'));
  await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  await compareMode.selectOption('platform-observations');
  await baseline.getByRole('checkbox', { name: new RegExp(linuxRun) }).check();
  await candidate.getByRole('checkbox', { name: new RegExp(windowsRun) }).check();
  assert.equal(await candidate.getByRole('checkbox', { name: new RegExp(nonSysmon) }).count(), 0);
  const platformRoute = '/api/v1/platform-observations';
  const duplicateRun = candidate.getByRole('checkbox', { name: new RegExp(reimport) });
  await duplicateRun.check();
  await compareReport(platformRoute, 409);
  await comparison.getByRole('alert').filter({ hasText: 'Choose only one Windows selection per computer and process GUID.' }).waitFor();
  assert.equal(await exportReport.count(), 0);
  await duplicateRun.uncheck();
  function earlierReport(report) {
    report.schema_version = 1;
    report.limitations.pop();
    return report;
  }
  function parsePlatformReport(text) {
    return JSON.parse(text, (_, value, context) =>
      typeof value === 'number' && !Number.isSafeInteger(value) ? JSON.rawJSON(context.source) : value);
  }
  for (const change of [
    earlierReport,
    report => { report.candidate.summary['root-exit'].observed_runs++; },
    report => { report.baseline.runs[0].observations['root-start'].example.experiment_id = windowsRun; },
    report => { report.baseline.runs[0].observations['file-removal'].example.raw_ref.offset = 0; },
    report => { report.candidate.runs[0].observations['root-start'].example.source_sequence = 2 ** 53; },
  ]) {
    await page.route(url => url.origin === session.origin && url.pathname === platformRoute, async route => {
      const response = await route.fetch();
      const report = parsePlatformReport(await response.text());
      change(report);
      await route.fulfill({ response, body: JSON.stringify(report) });
    }, { times: 1 });
    await compareReport(platformRoute);
    await comparison.getByRole('alert').filter({ hasText: 'The platform observation report is inconsistent.' }).waitFor();
    assert.equal(await exportReport.count(), 0);
  }
  const platformBytes = await compareAfterPinMismatch(platformRoute, 'candidate');
  assert.ok(platformBytes.includes('9007199254740993'));
  const platformTable = comparison.getByRole('table', { name: 'Observed runs by platform' });
  await platformTable.getByRole('row').filter({ hasText: 'File removal' }).getByText('1 unknown').waitFor();
  const linuxTable = comparison.getByRole('table', { name: 'Linux observations by run' });
  const windowsTable = comparison.getByRole('table', { name: 'Windows observations by run' });
  await linuxTable.getByText('Coverage partial', { exact: true }).waitFor();
  assert.equal(await windowsTable.getByText('Coverage unavailable', { exact: true }).count(), 2);
  await page.setViewportSize({ width: 390, height: 850 });
  await comparison.locator('summary').filter({ hasText: 'Recorded SHA-256 digests' }).first().click();
  assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  await page.setViewportSize({ width: 1400, height: 950 });
  await assertReportExport(platformBytes, 'chameleon-platform-observations');
  await compareMode.selectOption('fixture-profiles');
  await exportReport.waitFor({ state: 'hidden' });
  const originalVersion = Buffer.from(JSON.stringify(earlierReport(parsePlatformReport(platformBytes.toString('utf8')))));
  await verifiedSavedReport(await submitSavedReport('platforms-v1.json', originalVersion),
    originalVersion, 'platform-observations', 'candidate');
  const warning = comparison.getByText(/can count the same Sysmon process more than once/);
  await warning.waitFor();
  await assertReportExport(originalVersion, 'chameleon-platform-observations');
  const platformReport = await verifiedSavedReport(await submitSavedReport('platforms.json', platformBytes),
    platformBytes, 'platform-observations', 'candidate');
  assert.equal(platformReport.schema_version, 2);
  assert.equal(await warning.count(), 0);
  assert.equal(await compareMode.inputValue(), 'platform-observations');
  await assertReportExport(platformBytes, 'chameleon-platform-observations');
  for (const [table, source, group, operation, artifact, root] of [
    [windowsTable, 'candidate', platformReport.candidate, 'root-start', 'windows-trace', candidateRoot],
    [linuxTable, 'primary', platformReport.baseline, 'file-removal', 'application-console', primaryRoot],
  ]) {
    const run = group.runs[0];
    const { event_id: eventId, raw_ref: ref } = run.observations[operation].example;
    const raw = page.waitForResponse(response => new URL(response.url()).pathname ===
      `/api/v1/runs/${run.experiment_id}/events/${eventId}/raw`);
    await table.getByRole('button', { name: 'Open ' + eventId, exact: true }).click();
    const response = await raw;
    assert.equal(response.status(), 200);
    const params = new URL(response.url()).searchParams;
    assert.equal(params.get('source'), source);
    assert.equal(params.get('manifest_sha256'), run.manifest_sha256);
    const original = await readFile(join(root, run.experiment_id, 'artifact-' + artifact + '.raw'));
    assert.deepEqual(Buffer.from((await response.json()).data, 'base64'), original.subarray(ref.offset, ref.offset + ref.length));
    await nav.getByRole('button', { name: 'Compare', exact: true }).click();
  }
  assert.deepEqual(reportPosts, requestedReports);
  assert.deepEqual(errors, []);
  await nav.getByRole('button', { name: 'Campaigns', exact: true }).click();
  await page.getByRole('heading', { name: 'Connect a campaign' }).waitFor();
  await checkCampaign({ browser, temporary, python, pythonOptions, cliProgram, cliPrefix, serverOptions });
  const source = installedCli !== undefined ? 'installed console' : installedPython !== undefined ? 'installed module' : 'checkout';
  console.log(`Browser checks passed through the ${source} for application intake, campaign templates, verified campaign members, timeline search, synthetic comparison inspection, authentication, scoped evidence, process lineage and file activity, Ethernet broker, UDP packets, local broker isolation, enterprise demo packets, native isolation and DNS study packets, finding timelines, comparison reports and exports, fixture network corroboration, five-world studies, replay preparation and verification, recorded world export, topology validation and export, and read-only controller status.`);
} finally {
  await browser?.close();
  if (server && server.exitCode === null && server.signalCode === null) {
    const closed = new Promise(resolve => server.once('close', resolve));
    server.kill();
    await closed;
  }
  const resolved = await realpath(temporary);
  if (dirname(resolved) === tempRoot && basename(resolved).startsWith('chameleon-browser-')) {
    await rm(resolved, { recursive: true, force: true });
  }
}
