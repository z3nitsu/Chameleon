# SPDX-License-Identifier: GPL-3.0-or-later
"""Manage one enrolled zero-NIC network-smoke domain under the caller's lease."""

import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
from functools import partial
from hashlib import sha256
from math import isfinite
from pathlib import PurePosixPath
from time import monotonic, sleep

from .console_capture import ConsoleCaptureResult, LogIdentity
from .controller import Budget, ContainmentRejected
from .direct_log_provider import MonolithicDirectLogProviderPolicy
from .evidence_manifest import canonical_json
from .host_link_identity import HostLinkIdentityError, read_host_boot_id
from .libvirt_control import CommandRunner, _READ_VIRSH, _VIRSH, _run_virsh
from .network_smoke_definition import (
    network_smoke_console_path, prepare_network_smoke_definition, validate_network_smoke_definition,
    verify_defined_network_smoke_xml,
)
from .network_smoke_enrollment import NetworkSmokeBuildReceipt
from .network_smoke_direct_logs import (
    NetworkSmokeDirectProvider, NetworkSmokeDirectProviderPolicy, inspect_network_smoke_direct_logs,
    inspect_network_smoke_direct_provider,
)
from .probe_profile import NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE
from .qemu_runtime import QemuRuntimeFacts, inspect_network_smoke_zero_nic_runtime
from .smoke_admission import _PausedProbeFacts, _ProbeEnrollment, _ProbeObserver
from .smoke_capture import MAX_SMOKE_CONSOLE_BYTES
from .smoke_control import _DirectBootLab, _DirectBootLibvirtControl, _define_xml, _generation
from .smoke_definition import _PreparedProbeDefinition, _recover_probe_console
from .smoke_journal import Mutation, ProcessGeneration, SmokeJournal, SmokeRunIdentity
from .virtlogd import VirtlogdFacts, VirtlogdPolicy
from .virtualization import PreflightError, _MAX_XML_BYTES


_SHA256 = re.compile(r"[0-9a-f]{64}")
_RESTORED = (Mutation.RESTORE,)
_PAUSED = (*_RESTORED, Mutation.DEFINE_NETWORK_SMOKE, Mutation.START_PAUSED)
_RESUMED = (*_PAUSED, Mutation.RESUME)
_STOPPED = (*_RESUMED, Mutation.STOP)
_RUNNING_REASONS = (b"running (unpaused)", b"paused (shutting down)")
type _LogPolicy = VirtlogdPolicy | NetworkSmokeDirectProviderPolicy
type _LogFacts = VirtlogdFacts | NetworkSmokeDirectProvider


@dataclass(frozen=True, slots=True)
class NetworkSmokeLab(_DirectBootLab[_LogPolicy]):
    """Enrolled zero-NIC image, physical domain, and console-attribution policy."""

    image: NetworkSmokeBuildReceipt
    console_attribution_policy_sha256: str | None = None

    def __post_init__(self) -> None:
        _DirectBootLab.__post_init__(self)
        if (
            type(self.image) is not NetworkSmokeBuildReceipt or self.image.mode != "zero-nic"
            or self.image.kernel_command_line != NETWORK_SMOKE_ZERO_NIC_KERNEL_COMMAND_LINE
            or self.image.archive_sha256 != self.boot.initrd.sha256
        ):
            raise PreflightError("The network smoke lab requires its reviewed zero-NIC image and initrd pin")
        if type(self.log) is NetworkSmokeDirectProviderPolicy:
            if self.console_attribution_policy_sha256 is not None:
                raise PreflightError("Direct logging uses its own enrolled native observation policy")
            if self.storage.filesystem_device in (
                self.log.logs.serial.directory_identity.device, self.log.logs.diagnostics.directory_identity.device,
            ):
                raise PreflightError("The VM disk must be outside both direct log mounts")
        elif type(self.log) is not VirtlogdPolicy or (
            type(self.console_attribution_policy_sha256) is not str
            or _SHA256.fullmatch(self.console_attribution_policy_sha256) is None
        ):
            raise PreflightError("The network smoke lab requires an enrolled console-attribution policy digest")

    @property
    def sha256(self) -> str:
        if type(self.log) is not NetworkSmokeDirectProviderPolicy:
            profile = "zero-nic-network-smoke-v1"
        elif type(self.log.daemon) is MonolithicDirectLogProviderPolicy:
            profile = "zero-nic-network-smoke-direct-monolithic-v1"
        else:
            profile = "zero-nic-network-smoke-direct-v1"
        return sha256(canonical_json({
            "profile": profile, **self._policy_document(), "image": self.image.to_dict(),
            "console_attribution_policy_sha256": self.console_attribution_policy_sha256,
        })).hexdigest()

    @property
    def log_policy_sha256(self) -> str:
        if type(self.log) is NetworkSmokeDirectProviderPolicy:
            return sha256(canonical_json(asdict(self.log))).hexdigest()
        assert self.console_attribution_policy_sha256 is not None
        return self.console_attribution_policy_sha256


@dataclass(frozen=True, slots=True)
class NetworkSmokeConsoleContext:
    """Exact expected identities for an independently qualified console observation."""

    run_id: str
    host_boot_id: str
    deployment_sha256: str
    policy_sha256: str
    binding_sha256: str
    inactive_xml_sha256: str
    active_xml_sha256: str
    output_path: str
    output_identity: LogIdentity
    directory_identity: LogIdentity
    qemu: QemuRuntimeFacts
    logger: _LogFacts


@dataclass(frozen=True, slots=True)
class NetworkSmokeConsoleAttribution:
    """The external observer's matched context and stable association evidence digest."""

    context: NetworkSmokeConsoleContext
    association_sha256: str


@dataclass(frozen=True, slots=True)
class PausedNetworkSmokeFacts(_PausedProbeFacts[_LogFacts]):
    """Observed paused configuration and independently attributed output path."""

    attribution: NetworkSmokeConsoleAttribution


ConsoleAttributionObserver = Callable[[NetworkSmokeConsoleContext, Budget], NetworkSmokeConsoleAttribution]


class NetworkSmokeLibvirtControl(_DirectBootLibvirtControl[NetworkSmokeLab, _ProbeEnrollment, PausedNetworkSmokeFacts]):
    """Control the enrolled zero-NIC fixture with mandatory console attribution.

    The caller holds the registered domain lease. The dedicated direct-file
    profile verifies its actual serial and diagnostics sinks. The virtlogd
    profile requires a separately qualified observer for the daemon's pipe
    association. Each observation runs under the same enrolled provider.
    """

    _definition_operation = Mutation.DEFINE_NETWORK_SMOKE

    def __init__(
        self, lab: NetworkSmokeLab, journal: SmokeJournal, *, operator_authorized: bool,
        observe_console: ConsoleAttributionObserver | None = None, runner: CommandRunner = _run_virsh,
        define: Callable[[bytes, Budget], bytes] | None = None,
    ) -> None:
        if operator_authorized is not True or type(lab) is not NetworkSmokeLab:
            raise ContainmentRejected("Network smoke requires the authorized deployment and its qualified console observer")
        if type(lab.log) is NetworkSmokeDirectProviderPolicy:
            if observe_console is not None or define is not None:
                raise ContainmentRejected("The direct profile requires native attribution and endpoint-bound definitions")
            endpoint = lab.log.uri
            provider_runner = runner

            def run_direct(argv: tuple[str, ...], limit: int, budget: Budget) -> bytes:
                if not any(argv[:len(prefix)] == prefix for prefix in (_READ_VIRSH, _VIRSH)):
                    raise ContainmentRejected("Direct logging permits only a bound local libvirt invocation")
                return provider_runner((*argv[:2], endpoint, *argv[3:]), limit, budget)

            runner = run_direct
            define = partial(_define_xml, connection_uri=endpoint)
            observe_console = self._observe_direct_console
        elif not callable(observe_console):
            raise ContainmentRejected("Network smoke requires the authorized deployment and its qualified console observer")
        super().__init__(
            lab, journal, deployment_sha256=lab.sha256, runner=runner, define=_define_xml if define is None else define,
            qemu_sha256=lab.log.logs.qemu_sha256 if type(lab.log) is NetworkSmokeDirectProviderPolicy else None,
        )
        self._observe_console = observe_console
        self._admitted: PausedNetworkSmokeFacts | None = None

    def _inspect_logger(self, budget: Budget) -> _LogFacts:
        if type(self.lab.log) is NetworkSmokeDirectProviderPolicy:
            return inspect_network_smoke_direct_provider(self.lab.log, self.lab.boot, budget, operator_authorized=True)
        return super()._inspect_logger(budget)

    def _require_direct_scope(self, budget: Budget) -> None:
        if type(self.lab.log) is NetworkSmokeDirectProviderPolicy:
            self._inspect_logger(budget)
            if self._read(("list", "--all", "--uuid"), budget).split() != [self.lab.binding.domain_uuid.encode("ascii")]:
                raise ContainmentRejected("The direct logging provider must contain only the enrolled domain")

    def verify_idle(self, budget: Budget) -> bool:
        self._require_direct_scope(budget)
        return super().verify_idle(budget)

    @staticmethod
    def _check_budget(budget: Budget) -> None:
        if type(budget) is not Budget or type(budget.deadline) not in (int, float) or not isfinite(budget.deadline):
            raise ContainmentRejected("Network smoke requires a finite stage deadline")
        budget.check()

    def _read_host_boot(self, budget: Budget) -> str:
        self._check_budget(budget)
        try:
            return read_host_boot_id()
        except TimeoutError:
            raise
        except (OSError, HostLinkIdentityError) as exc:
            raise ContainmentRejected("The enrolled network smoke host boot identity is unavailable") from exc

    def _require_current_boot(self, budget: Budget) -> str:
        boot_id = self._read_host_boot(budget)
        self._journal.require_settled()
        self._journal.require_host_boot(budget.run_id, boot_id)
        budget.check()
        return boot_id

    def _before_mutation(self, budget: Budget) -> None:
        self._require_current_boot(budget)
        self._require_direct_scope(budget)

    def restore(self, budget: Budget) -> None:
        self._prepared = self._admitted = None
        boot_id = self._read_host_boot(budget)
        self._journal.require_settled()
        if self._journal.acknowledged_operations(budget.run_id):
            raise ContainmentRejected("Network smoke restore requires a fresh run")
        self._require_direct_scope(budget)
        self._journal.bind_host_boot(budget.run_id, boot_id)
        super().restore(budget)

    def prepare_start(self, budget: Budget) -> PausedNetworkSmokeFacts:
        self._prepared = None
        self._require_current_boot(budget)
        if self._journal.acknowledged_operations(budget.run_id) != _RESTORED:
            raise ContainmentRejected("Network smoke start requires its acknowledged same-run blank restore")
        self._require_direct_scope(budget)
        return super().prepare_start(budget)

    def resume(self, budget: Budget, facts: PausedNetworkSmokeFacts) -> None:
        try:
            boot_id = self._require_current_boot(budget)
            if self._journal.acknowledged_operations(budget.run_id) != _PAUSED:
                raise ContainmentRejected("Network smoke resume requires its acknowledged paused startup")
            if type(facts) is not PausedNetworkSmokeFacts or self._prepared is None or self._prepared[1] != facts:
                raise ContainmentRejected("Network smoke resume requires its fresh same-run paused observation")
            self._require_identity(budget, facts, boot_id)
            self._require_direct_scope(budget)
            self._resume(budget, facts)
            self._admitted = facts
        finally:
            self._prepared = None

    def _require_identity(self, budget: Budget, facts: PausedNetworkSmokeFacts, boot_id: str) -> SmokeRunIdentity:
        context = facts.attribution.context
        identity = self._journal.identity(budget.run_id)
        if (
            facts.run_id != budget.run_id or context.host_boot_id != boot_id or context.deployment_sha256 != self.lab.sha256
            or identity != SmokeRunIdentity(context.output_identity, context.directory_identity,
                                            context.inactive_xml_sha256, _generation(facts.qemu))
        ):
            raise ContainmentRejected("The network smoke observation differs from the durable run enrollment")
        return identity

    def _require_admitted(self, budget: Budget, facts: PausedNetworkSmokeFacts | None) -> SmokeRunIdentity:
        boot_id = self._require_current_boot(budget)
        if (
            type(facts) is not PausedNetworkSmokeFacts or self._admitted != facts
            or self._journal.acknowledged_operations(budget.run_id) not in (_RESUMED, _STOPPED)
        ):
            raise ContainmentRejected("Network smoke observation requires the same-run acknowledged attributed resume")
        return self._require_identity(budget, facts, boot_id)

    def wait_for_shutdown(
        self, budget: Budget, *, on_running: Callable[[ProcessGeneration], None] | None = None,
    ) -> bool:
        """Wait for shutdown while checking the admitted QEMU generation and definition."""
        facts = self._admitted
        identity = self._require_admitted(budget, facts)
        self._require_direct_scope(budget)
        assert facts is not None
        while True:
            self._require_current_boot(budget)
            try:
                reason, name, active = self._status(budget)
            except PreflightError:
                reason, name, active = self._status(budget)
            if active is None:
                self._verify_stopped_probe(budget, identity)
                self._require_current_boot(budget)
                return reason == b"shut off (shutdown)"
            self._check_running_status(facts, reason, name, active)
            try:
                first = self._active_runtime(name, active, budget)
                raw_active = self._domain(("dumpxml",), budget, _MAX_XML_BYTES)
                raw_inactive = self._inactive(budget)
                final, last_name, last_active = self._status(budget)
                if last_active is not None:
                    self._check_running_status(facts, final, last_name, last_active)
                    second = self._active_runtime(last_name, last_active, budget)
                else:
                    second = None
            except PreflightError:
                # The admitted guest can finish between provider queries.
                if self._status(budget)[2] is None:
                    continue
                raise
            if (
                first != facts.qemu or (second is not None and second != facts.qemu)
                or sha256(raw_active).hexdigest() != facts.active_xml_sha256
                or sha256(raw_inactive).hexdigest() != identity.definition_sha256
            ):
                raise ContainmentRejected("The network smoke runtime or XML changed after admission")
            self._require_current_boot(budget)
            if on_running is not None and last_active is not None and final == _RUNNING_REASONS[0]:
                on_running(_generation(facts.qemu))
                budget.check()
            sleep(min(0.1, max(0, budget.deadline - monotonic())))

    @staticmethod
    def _check_running_status(facts: PausedNetworkSmokeFacts, reason: bytes, name: str, active: int) -> None:
        if (name, active) != (facts.qemu.domain_name, facts.qemu.active_id) or reason not in _RUNNING_REASONS:
            raise ContainmentRejected("The observed running domain differs from the admitted network smoke generation")

    def stop(self, budget: Budget) -> None:
        self._prepared = None
        if self._cleanup_untouched_run(budget):
            return
        self._require_current_boot(budget)
        self._require_direct_scope(budget)
        super().stop(budget)

    def reset(self, budget: Budget) -> None:
        self._prepared = self._admitted = None
        if self._cleanup_untouched_run(budget):
            return
        self._require_current_boot(budget)
        self._require_direct_scope(budget)
        super().reset(budget)

    def _cleanup_untouched_run(self, budget: Budget) -> bool:
        self._check_budget(budget)
        self._journal.require_settled()
        if self._journal.acknowledged_operations(budget.run_id) or self._journal.identity(budget.run_id) is not None:
            return False
        # The controller records its cleanup obligation before entering restore.
        # Only a verified blank, idle baseline can discharge that untouched run.
        return self.verify_idle(budget)

    def capture(self, budget: Budget, *, expected_log: object | None = None) -> ConsoleCaptureResult | None:
        raise ContainmentRejected("Network smoke requires its attributed run fact for console capture")

    def capture_admitted(self, budget: Budget, facts: PausedNetworkSmokeFacts) -> ConsoleCaptureResult:
        """Read the enrolled shutdown console only for an acknowledged attributed run."""
        identity = self._require_admitted(budget, facts)
        self._require_direct_scope(budget)
        self._verify_stopped_probe(budget, identity)
        captured = super().capture(budget, expected_log=facts.log)
        self._verify_stopped_probe(budget, identity)
        self._require_admitted(budget, facts)
        if captured is None or captured.identity != identity.output:
            raise ContainmentRejected("Network smoke capture differs from its enrolled console inode")
        return captured

    def _prepare_definition(self, budget: Budget, snapshot: bytes) -> _PreparedProbeDefinition:
        return prepare_network_smoke_definition(
            self.lab.binding, baseline_xml=self.lab.baseline_xml, snapshot_xml=snapshot,
            boot_policy=self.lab.boot, run_id=budget.run_id, image=self.lab.image,
        )

    def _digest_definition(self, budget: Budget, inactive: bytes, snapshot: bytes) -> str:
        return verify_defined_network_smoke_xml(
            self.lab.binding, baseline_xml=self.lab.baseline_xml, snapshot_xml=snapshot,
            boot_policy=self.lab.boot, run_id=budget.run_id, image=self.lab.image, observed_xml=inactive,
        )

    def _enroll(
        self, budget: Budget, prepared: _PreparedProbeDefinition, digest: str, logger: _LogFacts,
    ) -> _ProbeEnrollment:
        return _ProbeEnrollment(
            budget.run_id, self.lab.binding, self.lab.baseline_xml, digest, self.lab.boot, prepared.boot,
            self.lab.qemu, self.lab.log, logger, prepared.output_path, prepared.output_identity,
        )

    def _observe_direct_console(self, context: NetworkSmokeConsoleContext, budget: Budget) -> NetworkSmokeConsoleAttribution:
        policy = self.lab.log
        if type(policy) is not NetworkSmokeDirectProviderPolicy or type(context.logger) is not NetworkSmokeDirectProvider:
            raise ContainmentRejected("Direct console attribution requires the enrolled provider and checked storage limits")
        observed = inspect_network_smoke_direct_logs(
            policy.logs, context.logger.storage, self.lab.binding, boot=self.lab.boot, qemu=self.lab.qemu,
            domain_name=context.qemu.domain_name, active_id=context.qemu.active_id, output=context.output_identity,
            directory=context.directory_identity, budget=budget, operator_authorized=True,
        )
        serial = observed.serial
        self._require_started_qemu(serial.executable)
        if (serial.run_id, serial.host_boot_id, serial.binding_sha256, serial.runtime) != (
            context.run_id, context.host_boot_id, context.binding_sha256, context.qemu,
        ):
            raise ContainmentRejected("The direct log writer differs from the exact paused run")
        return NetworkSmokeConsoleAttribution(context, sha256(canonical_json(asdict(observed))).hexdigest())

    def _observe_paused(self, enrolled: _ProbeEnrollment, budget: Budget) -> PausedNetworkSmokeFacts:
        boot_id = self._require_current_boot(budget)
        observer = _ProbeObserver(partial(self._runner, budget=budget))

        def validate_profile(binding, *, baseline_xml, snapshot_xml, inactive_xml, inactive_sha256,
                             active_xml, active_id, **_paths):
            validate_network_smoke_definition(
                binding, baseline_xml=baseline_xml, snapshot_xml=snapshot_xml, boot_policy=enrolled.boot_policy,
                run_id=enrolled.run_id, image=self.lab.image, inactive_xml=inactive_xml, inactive_sha256=inactive_sha256,
                active_xml=active_xml, active_id=active_id,
            )

        def sample() -> _PausedProbeFacts:
            return observer._check(
                enrolled, budget, validate_profile=validate_profile, inspect_runtime=inspect_network_smoke_zero_nic_runtime,
                inspect_log=self._inspect_logger if type(self.lab.log) is NetworkSmokeDirectProviderPolicy else None,
            )

        expected_output = network_smoke_console_path(self.lab.boot, budget.run_id)
        if enrolled.output_path != expected_output:
            raise ContainmentRejected("The paused network smoke console differs from its enrolled path")
        first = sample()
        context = NetworkSmokeConsoleContext(
            enrolled.run_id, boot_id, self.lab.sha256, self.lab.log_policy_sha256,
            first.binding_sha256, enrolled.inactive_sha256, first.active_xml_sha256, expected_output,
            first.output_identity, LogIdentity(first.boot.directory_filesystem_device, first.boot.directory_inode),
            first.qemu, first.log,
        )
        try:
            attributed = self._observe_console(context, budget)
        except TimeoutError:
            raise
        except (OSError, PreflightError) as exc:
            raise PreflightError("The external network smoke console observation is unavailable") from exc
        budget.check()
        if (
            type(attributed) is not NetworkSmokeConsoleAttribution or type(attributed.context) is not NetworkSmokeConsoleContext
            or attributed.context != context or type(attributed.association_sha256) is not str
            or _SHA256.fullmatch(attributed.association_sha256) is None
        ):
            raise PreflightError("The external network smoke console association did not match the paused run")
        if sample() != first or self._require_current_boot(budget) != boot_id:
            raise PreflightError("The paused network smoke domain changed during external console attribution")
        return PausedNetworkSmokeFacts(
            first.run_id, first.binding_sha256, first.active_xml_sha256, first.qemu, first.boot, first.log,
            first.output_identity, attributed,
        )

    def _verify_active_definition(
        self, budget: Budget, inactive: bytes, snapshot: bytes, digest: str, active_xml: bytes, active_id: int,
    ) -> None:
        validate_network_smoke_definition(
            self.lab.binding, baseline_xml=self.lab.baseline_xml, snapshot_xml=snapshot, boot_policy=self.lab.boot,
            run_id=budget.run_id, image=self.lab.image, inactive_xml=inactive, inactive_sha256=digest,
            active_xml=active_xml, active_id=active_id,
        )

    def _active_runtime(self, name: str, active: int, budget: Budget) -> QemuRuntimeFacts:
        budget.check()
        return inspect_network_smoke_zero_nic_runtime(
            self.lab.binding, domain_name=name, active_id=active, kernel_path=self.lab.boot.kernel.path,
            initrd_path=self.lab.boot.initrd.path, policy=self.lab.qemu,
        )

    def _recover_console(self, budget: Budget, identity: SmokeRunIdentity) -> ConsoleCaptureResult:
        return _recover_probe_console(
            self.lab.boot, PurePosixPath(network_smoke_console_path(self.lab.boot, budget.run_id)),
            expected_identity=identity.output, directory_identity=identity.directory, max_bytes=MAX_SMOKE_CONSOLE_BYTES,
        )
