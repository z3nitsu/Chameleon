# SPDX-License-Identifier: GPL-3.0-or-later
"""Operator-started paired network smoke runs, recovery and local replay."""

import os
import sqlite3
import stat
from contextlib import closing
from dataclasses import dataclass
from os import scandir
from pathlib import Path
from threading import Event

from .config import ConfigurationError
from .console_capture import LogIdentity
from .controller import ContainmentRejected, Controller, RunRecord
from .evidence import EvidenceBundle
from .evidence_storage import EvidenceStorageBinding
from .http_log import HTTP_LOG_COLLECTOR
from .network_smoke_enrollment import _require_paired_measurement_capture
from .network_smoke_evidence import network_smoke_collection_profile
from .network_smoke_store import (
    NetworkSmokeEvidenceStore, read_paired_dns_capture_evidence, read_paired_resource_evidence, verify_paired_http_events,
)
from .paired_baseline_capture import require_paired_baseline_domain
from .paired_domain_control import PairedDomainControl
from .paired_launch import PairedQualification, VerifiedPairedQualification
from .paired_network_smoke_backend import (
    PacketCheckpointObserver, PairedNetworkSmokeBackend, PairedNetworkSmokeLab, TapSampleObserver,
)
from .paired_network_smoke_evidence import (
    PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_COLLECTOR, read_paired_network_smoke_provenance,
    verify_paired_network_smoke_readiness,
)
from .paired_qdisc_evidence import PAIRED_QDISC_COLLECTOR
from .paired_qualification import verify_launch_qualification
from .paired_resource_evidence import PAIRED_RESOURCE_COLLECTORS
from .paired_run_journal import PairedRunJournal
from .paired_state import (
    _ANALYSIS_DB, _PAIRED_RUN_DB, _ROLE_FILES, _SIMULATOR_DB, paired_lifecycle_bootstrap, register_paired_state,
)
from .paired_dns_capture_evidence import PAIRED_TRANSPORT_PCAP_COLLECTOR
from .pcap import PCAP_COLLECTOR
from .replay import ReplayError, ReplayLab, prepare_bundle_replay
from .smoke_cli import (
    _CONTROLLER_DB, _MUTATION_DB, _SQLITE_SUFFIXES, _STATE_FILES, _entry_if_present, _private_database, _private_path,
    _require_linux, _state_bootstrap_lock,
)
from .simulator_link import LinkRole
from .smoke_journal import Mutation, SmokeJournal
from .virtualization import PreflightError


_PAIR_JOURNALS = frozenset((_CONTROLLER_DB, _ANALYSIS_DB, _SIMULATOR_DB, _PAIRED_RUN_DB))
_ROLE_ACTIVITY = ("mutations", "enrollments", "simulator_host_boots", "simulator_ready_records")


def _require_local_evidence_directory(info: os.stat_result, identity: LogIdentity, account: int) -> None:
    if (
        not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        or info.st_uid != account or info.st_dev != identity.device
    ):
        raise ConfigurationError("Paired evidence requires an operator-owned local 0700 directory")


def _check_lifecycle_journals(
    state: Path, lab: PairedNetworkSmokeLab, present: set[str], *, initializing: bool,
) -> None:
    """Verify existing files before any schema-creating constructor can open them."""
    analysis, simulator = lab.analysis.sha256, lab.simulator.sha256
    checks = (
        (_CONTROLLER_DB, "lab", "lab_id, lab_binding_sha256", (lab.lab_id, lab.sha256), ("runs", "events")),
        (_ANALYSIS_DB, "deployment", "sha256", (analysis,), _ROLE_ACTIVITY),
        (_SIMULATOR_DB, "deployment", "sha256", (simulator,), _ROLE_ACTIVITY),
        (_PAIRED_RUN_DB, "paired_deployment", "deployment_sha256, analysis_sha256, simulator_sha256",
         (lab.sha256, analysis, simulator), ("paired_before_start", "paired_simulator_ready")),
    )
    for name, identity_table, columns, expected, activity in checks:
        if name not in present:
            continue
        try:
            # Allow SQLite to roll back a hot journal, while forbidding creation.
            uri = f"{(state / name).as_uri()}?mode=rw"
            with closing(sqlite3.connect(uri, uri=True)) as db:
                required = (identity_table, *activity)
                placeholders = ",".join("?" for _ in required)
                tables = {row[0] for row in db.execute(
                    f"SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ({placeholders})", required,
                )}
                recorded = []
                if identity_table in tables:
                    recorded = db.execute(f"SELECT singleton, {columns} FROM {identity_table}").fetchmany(2)
                if recorded != [(1, *expected)] and (recorded or not initializing):
                    raise ConfigurationError("An existing paired journal lacks its exact deployment identity")
                if not initializing and tables != set(required):
                    raise ConfigurationError("An existing paired journal lacks its lifecycle tables")
                if initializing and any(
                    db.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() for table in activity if table in tables
                ):
                    raise ConfigurationError("An initializing paired journal already contains lifecycle activity")
        except sqlite3.Error as exc:
            raise ConfigurationError("Could not verify an existing paired journal") from exc


@dataclass(frozen=True, slots=True)
class PairedEvidenceLocation:
    """Identities for checking existing paired state across a read-only operation."""

    root: Path
    state_identity: LogIdentity
    evidence_identity: LogIdentity


class PairedNetworkSmokeSession:
    """Bind an operator-authorized pair to one private lifecycle journal and lease."""

    def __init__(
        self, lab: PairedNetworkSmokeLab, state_root: Path, *, operator_authorized: bool, capture_dns: bool = False,
        capture_tcp: bool = False, capture_http: bool = False, capture_resources: bool = False,
        qualification: PairedQualification | None = None,
    ) -> None:
        if operator_authorized is not True or type(lab) is not PairedNetworkSmokeLab or type(capture_dns) is not bool:
            raise ConfigurationError("Paired network smoke requires an explicitly authorized lab")
        if type(capture_tcp) is not bool or (capture_tcp and not capture_dns):
            raise ConfigurationError("TCP control capture requires explicit paired DNS capture selection")
        if type(capture_http) is not bool:
            raise ConfigurationError("Paired HTTP access collection requires an explicit selection")
        if type(capture_resources) is not bool:
            raise ConfigurationError("Paired QEMU resource collection requires an explicit selection")
        if capture_http and lab.world.settings()["network"]["http"]["enabled"] is not True:
            raise ConfigurationError("Paired HTTP access collection requires an enabled HTTP simulator")
        _require_linux()
        self._lab = lab
        self._qualification = qualification
        self._capture_dns = capture_dns
        self._capture_tcp = capture_tcp
        self._capture_http = capture_http
        self._capture_resources = capture_resources
        self._state = _private_path(state_root, "paired network smoke state")
        policy = lab.analysis.log
        mounts = (policy.provider.logs.serial, policy.simulator_serial, policy.provider.logs.diagnostics)
        if any(self._state.is_relative_to(mount.directory) for mount in mounts):
            raise ConfigurationError("Paired state and evidence must be outside the capped log mounts")
        self._log_devices = frozenset(mount.directory_identity.device for mount in mounts)

    def _state_identity(self) -> LogIdentity:
        info = self._state.lstat()
        if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.geteuid():
            raise ConfigurationError("Paired state requires an existing operator-owned 0700 directory")
        identity = LogIdentity(info.st_dev, info.st_ino)
        if identity.device in self._log_devices:
            raise ConfigurationError("Paired state must be outside the capped log filesystems")
        return identity

    def _evidence_storage(self, identity: LogIdentity) -> EvidenceStorageBinding | None:
        lab = self._lab
        if lab.evidence_storage is None:
            return None
        excluded = self._log_devices | {lab.analysis.storage.filesystem_device, lab.simulator.storage.filesystem_device}
        return EvidenceStorageBinding(lab.evidence_storage, self._state, identity, lab.sha256, excluded_devices=excluded)

    def _controller(
        self, *, allow_new: bool, replay_of: str | None = None, paused_only: bool = False,
        replay_source_manifest_sha256: str | None = None,
        launch: VerifiedPairedQualification | None = None,
        on_packet_checkpoint: PacketCheckpointObserver | None = None,
        on_tap_sample: TapSampleObserver | None = None,
    ) -> Controller:
        state, lab = self._state, self._lab
        account = os.geteuid()
        if allow_new or replay_of is not None or on_packet_checkpoint is not None:
            link = lab.analysis.topology.link
            for role, endpoint in ((lab.analysis, link.analysis), (lab.simulator, link.simulator)):
                try:
                    require_paired_baseline_domain(endpoint, role.binding, role.baseline_xml)
                except PreflightError as exc:
                    raise PreflightError(f"Invalid paired {role.role.value} baseline. {exc}") from exc
            lab.require_console_directories(account)
        identity = self._state_identity()
        storage = self._evidence_storage(identity)
        if storage is not None:
            storage.observe()
        enrollment = lab.enrollment
        register_paired_state(enrollment, state, identity, existing_only=not allow_new)
        with _state_bootstrap_lock(state, identity) as fd:
            phase = paired_lifecycle_bootstrap(enrollment, state, identity, fd)
            present = set()
            for name in (*_STATE_FILES, *_ROLE_FILES):
                entry = _entry_if_present(name, fd)
                if entry is not None:
                    if name.startswith(_MUTATION_DB) or not _private_database(entry, identity.device, account):
                        raise ConfigurationError("The paired state contains an unsafe or single-domain journal or sidecar")
                    present.add(name)
            evidence_info = _entry_if_present("evidence", fd)
            if storage is not None and evidence_info is not None:
                raise ConfigurationError("Separate paired evidence storage conflicts with existing state/evidence")
            if evidence_info is not None:
                _require_local_evidence_directory(evidence_info, identity, account)
            if phase is None and allow_new and not present and evidence_info is None:
                if storage is not None:
                    storage.bind(allow_new=True)
                phase = paired_lifecycle_bootstrap(enrollment, state, identity, fd, phase="initializing")
            initializing = phase == "initializing"
            if initializing:
                if not allow_new:
                    raise ConfigurationError("Retry paired paused qualification to finish initializing this enrolled state")
                if any(name.startswith(f"{_CONTROLLER_DB}.lease") for name in present) or any(
                    any(f"{name}{suffix}" in present for suffix in _SQLITE_SUFFIXES[1:])
                    for name in _PAIR_JOURNALS - present
                ):
                    raise ConfigurationError("Initializing paired state contains a controller lease or orphaned journal sidecar")
                if storage is not None:
                    storage.verify(require_empty=True)
                elif evidence_info is not None:
                    with scandir(state / "evidence") as entries:
                        if next(entries, None) is not None:
                            raise ConfigurationError("Initializing paired state already contains evidence")
            else:
                if not _PAIR_JOURNALS <= present or (storage is None and evidence_info is None):
                    raise ConfigurationError("Existing paired state requires the complete original journal and evidence set")
                if storage is not None:
                    storage.verify()
            _check_lifecycle_journals(state, lab, present, initializing=initializing)
            if storage is None and evidence_info is None:
                os.mkdir("evidence", mode=0o700, dir_fd=fd)

            analysis_journal = SmokeJournal(state / _ANALYSIS_DB, deployment_sha256=lab.analysis.sha256)
            simulator_journal = SmokeJournal(state / _SIMULATOR_DB, deployment_sha256=lab.simulator.sha256)
            daemon = lab.analysis.log.provider.daemon
            journal = PairedRunJournal(
                state / _PAIRED_RUN_DB, deployment_sha256=lab.sha256, analysis=analysis_journal,
                simulator=simulator_journal, provider_generation=(daemon.pid, daemon.start_ticks),
                blank_definitions=lab.blank_definitions,
            )

            def guard(role: LinkRole, run_id: str, operation: Mutation) -> None:
                if paused_only and operation is Mutation.RESUME:
                    raise ContainmentRejected("Paused qualification forbids domain resume")
                journal.require_mutation(role, run_id, operation, boot=lab.simulator.simulator_boot, peer=lab.simulator.peer_enrollment)

            analysis = PairedDomainControl(lab.analysis, analysis_journal, operator_authorized=True, require_mutation=guard)
            simulator = PairedDomainControl(lab.simulator, simulator_journal, operator_authorized=True, require_mutation=guard)
            evidence = (
                NetworkSmokeEvidenceStore(storage.root, verify_root=storage.verify) if storage is not None
                else NetworkSmokeEvidenceStore(state / "evidence")
            )
            backend = PairedNetworkSmokeBackend(lab, analysis, simulator, journal, evidence,
                                                operator_authorized=True, launch=launch, replay_of=replay_of, capture_dns=self._capture_dns,
                                                capture_tcp=self._capture_tcp, capture_http=self._capture_http,
                                                capture_resources=self._capture_resources,
                                                on_packet_checkpoint=on_packet_checkpoint, on_tap_sample=on_tap_sample,
                                                replay_source_manifest_sha256=replay_source_manifest_sha256)
            operation = {
                "paused_observer": backend.qualify_paused,
                "paused_cleanup_observer": backend.paused_cleanup_report,
            } if paused_only else {"publisher": backend}
            controller = Controller(state / _CONTROLLER_DB, lab.lab_id, backend,
                                    lab_binding_sha256=lab.sha256, **operation)
            os.fsync(fd)
            if phase != "ready":
                paired_lifecycle_bootstrap(enrollment, state, identity, fd, phase="ready")
        return controller

    def run(
        self, *, cancellation: Event | None = None, on_packet_checkpoint: PacketCheckpointObserver | None = None,
        on_tap_sample: TapSampleObserver | None = None,
    ) -> RunRecord:
        """Optionally observe an existing deployment's running TAPs and last packet batch before statistics."""
        if on_packet_checkpoint is not None and (not callable(on_packet_checkpoint) or not self._capture_dns):
            raise ConfigurationError("The checkpoint observer requires packet capture and a callable")
        if on_tap_sample is not None and (not callable(on_tap_sample) or on_packet_checkpoint is None):
            raise ConfigurationError("Live TAP sampling requires a packet checkpoint observer")
        spec = self._lab.run_spec
        _require_paired_measurement_capture(
            spec.fixture_sha256, capture_dns=self._capture_dns, capture_tcp=self._capture_tcp,
        )
        launch = verify_launch_qualification(self._lab, self._state, self._qualification)
        controller = self._controller(
            allow_new=on_packet_checkpoint is None, launch=launch,
            on_packet_checkpoint=on_packet_checkpoint, on_tap_sample=on_tap_sample,
        )
        return controller.run(spec, cancellation=cancellation)

    def qualify_paused(self, *, cancellation: Event | None = None) -> tuple[RunRecord, dict[str, object] | None]:
        """Check the original pair while paused and return only after verified cleanup."""
        if any((self._capture_dns, self._capture_tcp, self._capture_http, self._capture_resources)):
            raise ConfigurationError("Paused qualification does not enroll fixture collectors")
        return self._controller(allow_new=True, paused_only=True).qualify_paused(self._lab.run_spec, cancellation=cancellation)

    def recover(self) -> RunRecord | None:
        """Reconcile a pending paired run without resuming either guest."""
        spec = self._lab.run_spec
        return self._controller(allow_new=False).recover(expected_spec=spec)

    def existing_evidence(self) -> PairedEvidenceLocation:
        """Resolve and verify the enrolled evidence directory without initializing state."""
        identity = self._state_identity()
        storage = self._evidence_storage(identity)
        evidence_root = self._state / "evidence"
        try:
            evidence_info = evidence_root.lstat()
        except FileNotFoundError:
            evidence_info = None
        if storage is not None:
            if evidence_info is not None:
                raise ConfigurationError("Separate paired evidence storage conflicts with existing state/evidence")
            storage.verify()
            return PairedEvidenceLocation(storage.root, identity, storage.policy.directory_identity)
        if evidence_info is None:
            raise ConfigurationError("Existing paired state requires the complete original journal and evidence set")
        if evidence_root.resolve(strict=True) != evidence_root:
            raise ConfigurationError("Paired replay requires the original unlinked evidence directory")
        _require_local_evidence_directory(evidence_info, identity, os.geteuid())
        return PairedEvidenceLocation(evidence_root, identity, LogIdentity(evidence_info.st_dev, evidence_info.st_ino))

    def replay(
        self, source_experiment_id: str, *, cancellation: Event | None = None, manifest_sha256: str | None = None,
    ) -> RunRecord:
        """Verify the sealed pair, world and collector policy before replay."""
        spec = self._lab.run_spec
        _require_paired_measurement_capture(
            spec.fixture_sha256, capture_dns=self._capture_dns, capture_tcp=self._capture_tcp,
        )
        location = self.existing_evidence()
        bundle = EvidenceBundle.open(location.root, source_experiment_id)
        plan = prepare_bundle_replay(bundle, manifest_sha256=manifest_sha256)
        binding = self._lab.analysis.binding
        expected_lab = ReplayLab(self._lab.sha256, binding.domain_uuid, binding.snapshot_name, binding.snapshot_xml_sha256)
        profile = network_smoke_collection_profile(spec.fixture_sha256)
        sources = [*profile.collectors, PAIRED_ENROLLMENT_COLLECTOR, PAIRED_STARTUP_COLLECTOR]
        if self._capture_dns:
            sources.append(PAIRED_TRANSPORT_PCAP_COLLECTOR if self._capture_tcp else PCAP_COLLECTOR)
        if self._capture_http:
            sources.append(HTTP_LOG_COLLECTOR)
        if self._capture_resources:
            sources.extend(PAIRED_RESOURCE_COLLECTORS)
        if self._lab.capture_qdisc:
            sources.append(PAIRED_QDISC_COLLECTOR)
        collectors = tuple(sorted((source.id, source.version) for source in sources))
        if plan.lab != expected_lab or plan.run_spec() != spec or (
            plan.collectors != collectors or plan.required_coverage != profile.required_coverage
        ):
            raise ReplayError("The source differs from the enrolled paired deployment, world or collector policy")
        provenance = read_paired_network_smoke_provenance(bundle)
        if provenance != self._lab.provenance:
            raise ReplayError("The source paired provenance differs from the reviewed deployment")
        verify_paired_network_smoke_readiness(bundle, provenance)
        if self._capture_dns:
            topology = self._lab.analysis.topology
            read_paired_dns_capture_evidence(
                bundle, expected_scope=(topology.namespace, topology.analysis_ifindex), include_tcp=self._capture_tcp,
            )
        if self._capture_http:
            verify_paired_http_events(bundle, verified_events=bundle.events())
        if self._capture_resources:
            read_paired_resource_evidence(bundle)
        if self.existing_evidence() != location:
            raise ConfigurationError("The paired evidence directory changed during replay verification")
        controller = self._controller(
            allow_new=False, replay_of=plan.source_experiment_id, replay_source_manifest_sha256=plan.source_manifest_sha256,
            launch=verify_launch_qualification(self._lab, self._state, self._qualification),
        )
        return controller.run(spec, cancellation=cancellation)
