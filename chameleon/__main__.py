# SPDX-License-Identifier: GPL-3.0-or-later
"""Local experiment configuration and evidence inspection commands."""

import argparse
import base64
import json
import sys
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from .cli_arguments import parse_arguments
from .config import ConfigurationError, read_json_object
from .paired_launch import qualification_from_args
from .worlds import load_world

if TYPE_CHECKING:
    from .link_topology import NetworkNamespaceIdentity
    from .windows_study_trial import StudyTrialPin


def _managed_call[**P](
    options: argparse.Namespace, command: Callable[P, tuple[int, dict[str, object]]], /, *args: P.args, **kwargs: P.kwargs,
) -> tuple[int, dict[str, object]]:
    if not getattr(options, "measure_controller", False):
        return command(*args, **kwargs)
    from .controller_usage import measure_controller

    return measure_controller(lambda: command(*args, **kwargs))


def _required_leaf_memory(values: list[str] | None) -> int | None:
    if values is None:
        return None
    if len(values) != 1:
        raise ConfigurationError("Supply --require-leaf-memory-bytes only once")
    value = values[0]
    if not 1 <= len(value) <= 20 or not value.isascii() or not value.isdecimal() or value.startswith("0"):
        raise ConfigurationError("The required memory.max limit must be a positive decimal byte count")
    return int(value)


def _reviewed_provider(values: list[list[str]] | None) -> tuple[int, int, str, str] | None:
    if values is None:
        return None
    if len(values) != 1:
        raise ConfigurationError("Supply --reviewed-provider only once")
    pid, ticks, executable, argv = values[0]
    if any(not 1 <= len(n) <= 20 or not n.isascii() or not n.isdecimal() or n.startswith("0") for n in (pid, ticks)):
        raise ConfigurationError("Expected canonical positive decimal PID and start ticks")
    return int(pid), int(ticks), executable, argv


def _recovery_limits(**options: list[int] | None) -> dict[str, int]:
    limits = {}
    for key, values in options.items():
        if values is not None:
            if len(values) != 1:
                raise ConfigurationError("Supply each recovery timeout at most once")
            limits[key] = values[0]
    return limits


def _campaign(args: argparse.Namespace) -> dict[str, object]:
    if args.action == "identify-volume":
        from .campaign_rebuild import identify_volume

        return identify_volume(args.destination, args.destination_mount, **_recovery_limits(timeout=args.timeout))
    if args.action in ("rebuild", "inspect-rebuild"):
        from .campaign_rebuild import inspect_rebuild, rebuild_campaign

        operation = inspect_rebuild if args.action == "inspect-rebuild" else rebuild_campaign
        pins = {}
        if args.action == "inspect-rebuild":
            pins = {"inventory_sha256": args.inventory_sha256, "report_set_sha256": args.report_set_sha256}
        return operation(args.output, args.evidence, args.destination, args.plan_sha256,
                         records_sha256=args.records_sha256, campaign_sha256=args.campaign_sha256,
                         destination_mount=args.destination_mount,
                         destination_volume_sha256=args.destination_volume_sha256,
                         **pins, **_recovery_limits(timeout=args.timeout))
    if args.action == "diagnose":
        from .campaign_diagnosis import diagnose_campaign

        return diagnose_campaign(args.output, args.evidence, args.plan_sha256, journals=args.journal,
                                 **_recovery_limits(timeout=args.timeout))
    receipt = getattr(args, "records_receipt", None)
    publication = {"records_receipt": receipt} if receipt is not None else {}
    schedule = None
    if getattr(args, "schedule", None) is not None:
        from .campaign_schedule import read_schedule

        schedule = read_schedule(args.schedule, "shared" if args.action.endswith("-shared") else "standalone")
    repeat = schedule["repeat"] if schedule else getattr(args, "repeat", None)
    if args.action.endswith("-shared"):
        from .shared_campaign import (
            plan_shared_campaign, run_shared_campaign, summarize_shared_campaign, verify_shared_campaign,
        )

        if args.action == "summarize-shared":
            return summarize_shared_campaign(args.output, args.evidence, args.campaign_sha256)
        if args.action == "verify-shared":
            return verify_shared_campaign(args.output, args.evidence, args.campaign_sha256)
        groups = tuple(args.group)
        overrides = {"schedule": schedule} if schedule else {}
        if args.action == "plan-shared":
            return plan_shared_campaign(groups, args.store, repeat=repeat, **overrides)
        return run_shared_campaign(
            groups, args.store, repeat=repeat, key=args.private_key,
            plan_sha256=args.plan_sha256, authorized=args.authorize_guests == 1,
            output=args.output, evidence=args.evidence, **overrides, **publication,
        )

    from .application_campaign import plan_campaign, run_campaign, verify_campaign

    if args.action == "verify":
        return verify_campaign(args.output, args.evidence, args.campaign_sha256)
    worlds = tuple(schedule["worlds"] if schedule else args.worlds.split(","))
    if args.action == "plan":
        return plan_campaign(args.profile, args.store, args.sha256, worlds=worlds, repeat=repeat)
    return run_campaign(
        args.profile, args.store, args.sha256, worlds=worlds, repeat=repeat,
        plan_sha256=args.plan_sha256, authorized=args.authorize_guests == 1,
        output=args.output, evidence=args.evidence, **publication,
    )


def main(argv: list[str] | None = None) -> int:
    args = parse_arguments(sys.argv[1:] if argv is None else argv)
    try:
        if args.command == "research":
            return _serve_research(
                args.root, args.port, workspace=args.workspace, candidate_root=args.candidate_root,
                controller_state=args.controller_state, udp_packet_root=args.udp_packet_root, dns_study_root=args.dns_study_root,
                isolation_study_root=args.isolation_study_root,
                campaign_root=args.campaign_root, campaign_plan_sha256=args.campaign_plan_sha256,
            )
        if (args.command == "blackout" and args.action in ("run", "recover")) or (
            args.command == "replay" and args.action == "execute"
        ):
            from .smoke_cli import run_blackout_command

            if args.command == "blackout":
                exit_code, output = _managed_call(
                    args, run_blackout_command, args.action, lab_path=args.lab, state_path=args.state, world_path=args.world,
                )
            else:
                pin = {} if args.manifest_sha256 is None else {"source_manifest_sha256": args.manifest_sha256}
                exit_code, output = _managed_call(
                    args, run_blackout_command, "replay", lab_path=args.lab, state_path=args.state,
                    replay_source=args.experiment_id, **pin,
                )
            print(json.dumps(output, indent=2, sort_keys=True))
            return exit_code
        if args.command == "check-install":
            from .installation import check_installation

            output = check_installation(args.venv, args.wheel_sha256, entry_point=Path(__file__))
        elif args.command == "blackout" and args.action == "measure-storage":
            output = _blackout_storage(args.lab)
        elif args.command == "campaign":
            output = _campaign(args)
            if args.action == "summarize-shared":
                _write_canonical_json(output)
            else:
                print(json.dumps(output, indent=2, sort_keys=True))
            return 0 if output["ok"] else 1
        elif args.command == "windows":
            if args.action == "check-inspection-scope":
                from .windows_inspection_scope import check_inspection_scope

                output = check_inspection_scope(
                    include_enrollment=args.include_enrollment is True, probe_transport=args.probe_transport,
                    probe_guard=args.probe_guard,
                    operator_authorized=args.operator_authorized is True,
                    management_namespace=_management_namespace(args.management_namespace),
                )
                print(json.dumps(output, indent=2, sort_keys=True), file=sys.stdout if output["ok"] else sys.stderr)
                return 0 if output["ok"] else 1
            if args.action == "plan-observation-study":
                from .evidence_manifest import EvidenceError
                from .windows_observation_plan import plan_observation_study

                try:
                    output = plan_observation_study(
                        args.source, deployment=args.deployment, deployment_sha256=args.deployment_sha256,
                        snapshot_name=args.snapshot_name, snapshot_sha256=args.snapshot_sha256,
                        provider_sha256=args.provider_sha256, collector_sha256=args.collector_sha256,
                        collector_config_sha256=args.collector_config_sha256, computer=args.computer,
                        user_sid_sha256=args.user_sid_sha256, world=args.world,
                        application=_pinned_input(args.windows_application),
                        control=_pinned_input(args.control_invocation), changed=_pinned_input(args.changed_invocation),
                        control_ids=args.control_ids, changed_ids=args.changed_ids,
                        require_collector_profile=args.require_collector_profile is True,
                        require_prelaunch=args.require_prelaunch is True,
                        accept_initial_pair=args.accept_initial_collector_pair is True,
                    )
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action in ("verify-export-session", "diagnose-export-session"):
                from time import monotonic

                from .controller import Budget
                from .evidence_manifest import EvidenceError
                from .windows_export_frame import ExportBinding
                from .windows_export_session import diagnose_guest_session, verify_guest_session

                try:
                    review = dict(
                        binding=ExportBinding(
                            trial=_guest_trial(args), copy_sha256=args.copy_sha256,
                            include_registry_values=args.include_registry_values is True,
                        ),
                        budget=Budget(args.experiment_id, monotonic() + 120),
                        prelaunch_receipt_sha256=args.prelaunch_receipt_sha256,
                        trial_receipt_sha256=args.trial_receipt_sha256,
                    )
                    if args.action == "diagnose-export-session":
                        if args.dispatch_approval is not None:
                            directory, consumed, preflight, handoff = args.dispatch_approval
                            review["dispatch_approval"] = (Path(directory), consumed, preflight, handoff)
                        output = diagnose_guest_session(destination=args.session, **review)
                    else:
                        destination, session_pin = _pinned_input(args.session)
                        output = verify_guest_session(destination=destination, session_sha256=session_pin,
                                                      handoff_sha256=args.handoff_sha256, **review)
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
                except TimeoutError as exc:
                    raise ConfigurationError("The Windows export session review deadline elapsed") from exc
            elif args.action == "verify-guest-preflight":
                from .evidence_manifest import EvidenceError
                from .windows_guest_preflight import verify_guest_preflight

                try:
                    output = verify_guest_preflight(
                        trial=_guest_trial(args), copy_sha256=args.copy_sha256,
                        account=_pinned_input(args.account_receipt), prelaunch=_pinned_input(args.prelaunch_receipt),
                        archive=_pinned_input(args.prelaunch_archive), computer=args.computer,
                        include_registry_values=args.include_registry_values is True,
                    )
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "check-guest-account":
                from .evidence_manifest import EvidenceError
                from .windows_guest_account import check_guest_account

                try:
                    output = check_guest_account(
                        trial=_guest_trial(args), copy_sha256=args.copy_sha256,
                        operator_authorized=args.operator_authorized is True,
                        check_fixture_access=args.check_fixture_access is True,
                        check_registry_access=args.check_registry_access is True,
                    )
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action in (
                "compare-guest-prelaunch", "compare-guest-capture", "export-guest-prelaunch", "export-guest-trial",
            ):
                from .evidence_manifest import EvidenceError
                from .windows_guest_capture import GuestCapture, TrialExport
                from .windows_guest_prelaunch import compare_guest_prelaunch

                try:
                    capture = None
                    if args.action == "compare-guest-capture":
                        capture = GuestCapture(
                            prelaunch_receipt_sha256=args.prelaunch_receipt_sha256,
                            context=_pinned_input(args.trial_context), archive=_pinned_input(args.trial_archive),
                        )
                    elif args.action == "export-guest-trial":
                        from .windows_guest_preflight import read_guest_receipt

                        receipt = _optional_pin(args.dispatch_receipt)
                        capture = TrialExport(
                            directory=args.archive_directory, prelaunch_receipt_sha256=args.prelaunch_receipt_sha256,
                            dispatch=read_guest_receipt(*receipt) if receipt is not None else None,
                        )
                    output = compare_guest_prelaunch(
                        trial=_guest_trial(args),
                        copy_sha256=args.copy_sha256, archive=_optional_pin(getattr(args, "prelaunch_archive", None)),
                        export_directory=args.archive_directory if args.action == "export-guest-prelaunch" else None,
                        computer=args.computer, operator_authorized=args.operator_authorized is True,
                        include_registry_values=args.include_registry_values is True,
                        running_collector=None if args.running_collector is None else (
                            args.running_collector[0], Path(args.running_collector[1]),
                        ),
                        capture=capture,
                    )
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action in ("prepare-study-trial", "verify-study-trial"):
                from .evidence_manifest import EvidenceError
                from .windows_study_trial import study_trial

                application, control, changed = args.trial_files
                try:
                    output = study_trial(
                        args.trials, study_plan=_pinned_input(args.study_plan), deployment=args.deployment,
                        experiment_id=args.experiment_id, application=application, control=control, changed=changed,
                        collector=args.collector, collector_config=args.collector_config,
                        cold=getattr(args, "cold", None), trial_sha256=getattr(args, "trial_sha256", None),
                    )
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "prepare-observation-inputs":
                from .evidence_manifest import EvidenceError
                from .windows_study_collector import prepare_observation_inputs

                try:
                    output = prepare_observation_inputs(
                        args.destination, application=_pinned_input(args.windows_application),
                        drive_letter="C" if args.drive_letter is None else args.drive_letter,
                        unquoted_image=args.unquoted_image is True,
                    )
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "verify-study-collector":
                from .evidence_manifest import EvidenceError
                from .windows_study_collector import verify_study_collector

                try:
                    output = verify_study_collector(
                        study_plan=_pinned_input(args.study_plan), collector=args.collector,
                        collector_config=args.collector_config, control=_pinned_input(args.control_invocation),
                        changed=_pinned_input(args.changed_invocation),
                    )
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "verify-inspection-provider":
                from .windows_provider import verify_inspection_provider

                output = verify_inspection_provider(qemu=tuple(args.qemu), swtpm=tuple(args.swtpm))
            elif args.action == "inspect-application":
                from .windows_application import inspect_application

                output = inspect_application(args.source, sha256_pin=args.application_sha256)
            elif args.action == "verify-inputs":
                from .windows_inputs import verify_windows_inputs

                output = verify_windows_inputs(
                    media=tuple(args.media), uefi_code=tuple(args.uefi_code), uefi_vars=tuple(args.uefi_vars),
                )
            elif args.action == "plan-deployment":
                from .windows_deployment import plan_deployment

                output = plan_deployment(
                    vm_uuid=args.vm_uuid, machine=args.machine, vcpus=args.vcpus, memory_mib=args.memory_mib,
                    disk_bytes=args.disk_bytes, media=tuple(args.media), uefi_code=tuple(args.uefi_code),
                    uefi_vars=tuple(args.uefi_vars),
                )
            elif args.action == "prepare-install":
                from .windows_snapshot import prepare_install

                output = prepare_install(
                    args.destination, args.deployment, args.deployment_sha256, media=args.media,
                    uefi_code=args.uefi_code, uefi_vars=args.uefi_vars,
                )
            elif args.action == "diagnose-paused-inspection":
                from .windows_inspection_review import diagnose_paused_inspection

                output = diagnose_paused_inspection(
                    args.source, args.deployment, args.deployment_sha256, args.snapshot_sha256, args.run_id,
                    claim_sha256=args.claim_sha256, provider_sha256=args.provider_sha256,
                    trial_sha256=args.trial_sha256, inspection_policy_sha256=args.inspection_policy_sha256,
                )
            elif args.action == "verify-supervised-inspection":
                from .windows_supervisor_inputs import review_supervised_inputs

                output = review_supervised_inputs(
                    journal=args.source, supervisor_journal=args.supervisor_journal,
                    observation_journal=args.observation_journal, deployment=args.deployment,
                    pins=_pinned_input(args.pins),
                )
            elif args.action == "verify-paused-inspection":
                from .windows_inspection_review import verify_paused_inspection

                output = verify_paused_inspection(
                    args.source, args.deployment, args.deployment_sha256, args.snapshot_sha256, args.run_id,
                    claim_sha256=args.claim_sha256, result_sha256=args.result_sha256,
                    provider_sha256=args.provider_sha256, trial_sha256=args.trial_sha256,
                    inspection_policy_sha256=args.inspection_policy_sha256,
                )
            elif args.action == "verify-claimed-restore":
                from .windows_restored_files import verify_claimed_restore

                output = verify_claimed_restore(
                    args.source, args.deployment, args.deployment_sha256, args.snapshot_sha256, args.run_id,
                )
            elif args.action in ("compare-claimed-restore", "prepare-replacement", "verify-replacement"):
                from .windows_restored_files import ReplacementRequest, compare_claimed_restore

                replacement = None
                if args.action != "compare-claimed-restore":
                    replacement = ReplacementRequest(
                        action=args.action, directory=args.replacement, state_sha256=args.state_sha256,
                        copy_sha256=getattr(args, "copy_sha256", None),
                    )
                output = compare_claimed_restore(
                    args.source, args.deployment, args.deployment_sha256, args.snapshot_sha256, args.run_id,
                    registry=args.registry, claim_sha256=args.claim_sha256, baseline=args.baseline,
                    confirm_processes_retired=args.confirm_processes_retired, replacement=replacement,
                )
            elif args.action == "retire-claimed-restore":
                from .windows_restored_files import retire_claimed_restore

                output = retire_claimed_restore(
                    args.source, args.deployment, args.deployment_sha256, args.snapshot_sha256, args.run_id,
                    registry=args.registry, claim_sha256=args.claim_sha256,
                    confirm_processes_retired=args.confirm_processes_retired,
                )
            elif args.action == "verify-deployment":
                from .windows_deployment import verify_deployment

                output = verify_deployment(
                    args.deployment, args.deployment_sha256, media=args.media,
                    uefi_code=args.uefi_code, uefi_vars=args.uefi_vars,
                )
            else:
                from .windows_snapshot import windows_snapshot

                output = windows_snapshot(
                    args.action, args.source, deployment=args.deployment, deployment_sha256=args.deployment_sha256,
                    destination=getattr(args, "destination", None), snapshot_sha256=getattr(args, "snapshot_sha256", None),
                    require_state_sha256=getattr(args, "require_state_sha256", None),
                    restored=getattr(args, "restored", None) is True,
                    inspect_gpt=getattr(args, "inspect_gpt", None) is True,
                )
        elif args.command == "application":
            from .applications import import_application, inspect_application, verify_application

            if args.action == "inspect":
                output = inspect_application(args.source)
            elif args.action == "check-host":
                from .application_host import check_host

                if any(values and len(values) != 1 for values in (args.guests, args.qemu_version, args.qemu_sha256)):
                    raise ConfigurationError("Supply each host check option at most once")
                output = check_host(guests=args.guests[0] if args.guests else 1,
                                    qemu_version=args.qemu_version[0] if args.qemu_version else None,
                                    qemu_sha256=args.qemu_sha256[0] if args.qemu_sha256 else None)
                print(json.dumps(output, indent=2, sort_keys=True))
                return 0 if output["ok"] else 1
            elif args.action == "capacity":
                from .application_group import capacity_report

                if args.runs and len(args.runs) != 1:
                    raise ConfigurationError("Supply --runs at most once")
                output = capacity_report(args.runs[0] if args.runs else None)
            elif args.action in ("verify-shared", "recover-shared"):
                from .application_roster import recover_shared, verify_shared

                if len(args.plan_sha256) != 1:
                    raise ConfigurationError("Supply --plan-sha256 exactly once")
                members = [(Path(path), value) for path, value in args.member]
                if args.action == "recover-shared":
                    from .application_deadline import recover_one

                    if len(args.session) != 1:
                        raise ConfigurationError("Supply --session exactly once")
                    output = recover_one(lambda: recover_shared(args.plan, args.plan_sha256[0], args.session[0], members),
                                         **_recovery_limits(timeout=args.timeout))
                else:
                    output = verify_shared(args.plan, args.plan_sha256[0], members)
            elif args.action in ("plan-shared", "run-shared"):
                from .application_group import shared_applications

                if len(args.store) != 1:
                    raise ConfigurationError("Supply --store exactly once")
                if args.action == "run-shared":
                    if len(args.private_key) != 1 or len(args.plan_sha256) != 1 or args.authorize_guests != 1:
                        raise ConfigurationError("Supply each shared launch option exactly once")
                    output = shared_applications(args.enrollment, args.store[0], key=args.private_key[0],
                                                 pin=args.plan_sha256[0], authorized=True)
                    print(json.dumps(output, indent=2, sort_keys=True))
                    return 0 if output["ok"] else 1
                output = shared_applications(args.enrollment, args.store[0])
            elif args.action in ("enroll-storage", "storage-health", "begin-repair", "finish-repair"):
                from .application_repair import begin_repair, enroll_storage, finish_repair, storage_health

                if args.action == "finish-repair":
                    if len(args.repair_sha256) != 1:
                        raise ConfigurationError("Supply --repair-sha256 exactly once")
                    output = finish_repair(args.runs, args.repair_sha256[0])
                else:
                    operation = {"enroll-storage": enroll_storage, "storage-health": storage_health,
                                 "begin-repair": begin_repair}[args.action]
                    output = operation(args.runs)
            elif args.action == "backup-runs":
                from .application_backup import backup_runs

                output = backup_runs(args.backup, [(Path(p), pin) for p, pin in args.run],
                                     [(Path(p), pin) for p, pin in args.plan or []])
            elif args.action in ("verify-backup", "replicate-backup", "restore-backup", "recover-groups"):
                if len(args.sha256) != 1:
                    raise ConfigurationError("Supply --sha256 exactly once")
                if args.action == "recover-groups":
                    from .application_coordinator import recover_groups

                    limits = _recovery_limits(timeout=args.timeout, group_timeout=args.group_timeout)
                    output = recover_groups(args.inventory, args.sha256[0], **limits)
                    print(json.dumps(output, indent=2, sort_keys=True))
                    return 0 if output["ok"] else 1
                from .application_backup import replicate_backup, restore_backup, verify_backup

                limits = _recovery_limits(timeout=args.timeout, source_timeout=args.source_timeout)
                if args.action == "replicate-backup":
                    output = replicate_backup(args.backup, args.destination, args.sha256[0], **limits)
                elif args.action == "restore-backup":
                    output = restore_backup(args.backup, args.destination, args.sha256[0], replicas=args.replica, **limits)
                else:
                    output = verify_backup(args.backup, args.sha256[0], replicas=args.replica, **limits)
                    print(json.dumps(output, indent=2, sort_keys=True))
                    return 0 if output["ok"] else 1
            elif args.action == "recover":
                from .application_deadline import recover_one
                from .application_run import recover_application

                if args.idle_incident_sha256 and len(args.idle_incident_sha256) != 1:
                    raise ConfigurationError("Supply --idle-incident-sha256 at most once")
                incident = args.idle_incident_sha256[0] if args.idle_incident_sha256 else None
                output = recover_one(lambda: recover_application(args.runs, idle_incident=incident),
                                     **_recovery_limits(timeout=args.timeout))
            elif args.action in ("verify-run", "export-trace"):
                if len(args.receipt_sha256) != 1:
                    raise ConfigurationError("Supply --receipt-sha256 exactly once")
                if args.action == "export-trace":
                    from .application_trace import export_trace

                    output = export_trace(args.directory, args.evidence, args.receipt_sha256[0])
                else:
                    from .application_run import verify_run

                    output = verify_run(args.directory, args.receipt_sha256[0])
            elif len(args.store) != 1 or len(args.sha256) != 1:
                raise ConfigurationError("Supply --store and --sha256 exactly once each")
            elif args.action == "import":
                output = import_application(args.source, args.store[0], args.sha256[0])
            elif args.action in ("plan", "run"):
                if args.world and len(args.world) != 1:
                    raise ConfigurationError("Supply --world at most once")
                world = args.world[0] if args.world else None
                if len(args.profile) != 1:
                    raise ConfigurationError("Supply --profile exactly once")
                if args.action == "run":
                    from .application_run import run_application

                    if len(args.plan_sha256) != 1 or args.authorize_guest != 1:
                        raise ConfigurationError("Supply the guest authorization and plan digest once")
                    output = run_application(
                        args.profile[0], args.store[0], args.sha256[0],
                        plan_sha256=args.plan_sha256[0], authorized=True, world=world,
                    )
                    print(json.dumps(output, indent=2, sort_keys=True))
                    return 0 if output["ok"] else 1
                from .application_guest import prepare_guest

                image = prepare_guest(args.profile[0], args.store[0], args.sha256[0], world=world)
                output = {"ok": True, "plan_sha256": image.digest, "plan": json.loads(image.manifest),
                          "execution_allowed": False}
            else:
                output = verify_application(args.store[0], args.sha256[0])
        elif args.command == "demo":
            from .comparison_demo import create_comparison_demo

            output = {"ok": True, **create_comparison_demo(args.destination)}
        elif args.command == "world":
            plan = load_world(args.config)
            if args.action == "compile":
                from .simulation import compile_simulation

                output = {"ok": True, **compile_simulation(plan).to_dict()}
            elif args.action == "export":
                output = plan.settings()
            else:
                output = {"ok": True, "world_sha256": plan.sha256, "world": plan.settings()}
        elif args.command == "network":
            if args.action == "demo-broker":
                from .broker_demo import run_broker_demo

                output = run_broker_demo(args.config, instances=args.instances)
            elif args.action == "verify-broker-demo":
                from .broker_demo import verify_broker_demo_packet

                output = verify_broker_demo_packet(args.packet, instance_id=args.instance, outcome=args.outcome)
            elif args.action == "demo-broker-isolation":
                from .broker_isolation import run_broker_isolation

                output = run_broker_isolation()
            elif args.action == "verify-broker-isolation":
                from .broker_isolation import verify_broker_isolation_packet

                if args.packet_sha256 is not None and len(args.packet_sha256) != 1:
                    raise ConfigurationError("Supply --packet-sha256 only once")
                output = verify_broker_isolation_packet(
                    args.packet, expected_packet_sha256=args.packet_sha256[0] if args.packet_sha256 else None,
                )
            elif args.action == "demo-enterprise":
                from .enterprise_demo import run_enterprise_demo

                output = run_enterprise_demo(args.config, instances=args.instances)
            elif args.action == "verify-enterprise-demo":
                from .enterprise_demo_evidence import verify_enterprise_demo_packet

                output = verify_enterprise_demo_packet(args.packet, expected_packet_sha256=args.packet_sha256)
            elif args.action == "check-kvm":
                from .qemu_kvm import check_kvm_api

                code, output = check_kvm_api()
                print(json.dumps(output, indent=2, sort_keys=True), file=sys.stderr if code else sys.stdout)
                return code
            elif args.action == "check-unix-diag":
                from .host_link_identity import pin_network_namespace
                from .link_topology import LinkTopologyError
                from .unix_diag_capability import hold_unix_diag_capability

                try:
                    with pin_network_namespace() as namespace, hold_unix_diag_capability(namespace) as capability:
                        output = {"ok": True, "scope": "read-only-linux-prerequisites", "handler": capability.source}
                except LinkTopologyError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "check-native-transports":
                from .qemu_transport_preflight import check_native_transport_primitives

                code, output = check_native_transport_primitives(operator_authorized=args.operator_authorized, timeout=args.timeout)
                print(json.dumps(output, indent=2, sort_keys=True), file=sys.stderr if code else sys.stdout)
                return code
            elif args.action == "status-native-run":
                from .native_run_status import native_run_status_command

                code, output = native_run_status_command(
                    lab=args.lab, profile=args.profile, topology=args.topology, run_id=args.run_id,
                    rollback_interrupted_write=args.rollback_interrupted_write, operator_authorized=args.operator_authorized,
                )
                print(json.dumps(output, indent=2, sort_keys=True), file=sys.stderr if code else sys.stdout)
                return code
            elif args.action == "init-native-state":
                from .boot_artifacts import _canonical_path
                from .controller import RecoveryRequired
                from .network_environment import MAX_MACHINES
                from .qemu_batch_journal import BatchMember
                from .qemu_native_state import create_native_qemu_state

                if args.operator_authorized is not True:
                    raise ConfigurationError("Native QEMU state initialization requires explicit operator authorization")
                if not _canonical_path(args.root):
                    raise ConfigurationError("Native QEMU state requires a canonical absolute Linux directory")
                if len(args.member) > MAX_MACHINES:
                    raise ConfigurationError(f"Native QEMU state supports at most {MAX_MACHINES} members")
                try:
                    state = create_native_qemu_state(
                        PurePosixPath(args.root), deployment_sha256=args.deployment_sha256,
                        members=tuple(BatchMember(*member) for member in args.member), operator_authorized=True,
                    )
                except (OSError, RecoveryRequired, ValueError) as exc:
                    raise ConfigurationError(str(exc)) from exc
                output = {"ok": True, "state": {
                    "root": state.root.as_posix(), "uid": state.uid, "device": state.device,
                    "directory_inode": state.directory_inode, "journal_inode": state.journal_inode,
                    "deployment_sha256": state.deployment_sha256,
                }}
            elif args.action == "verify-udp-probe":
                from .udp_peer_probe_files import verify_udp_peer_probe_files

                output = {"ok": True, **verify_udp_peer_probe_files(
                    args.config, enrollment_path=args.enrollment, sender_path=args.sender_console,
                    receiver_path=args.receiver_console, broker_path=args.broker_trace,
                )}
            elif args.action == "enroll-udp-probe":
                from .qemu_udp_probe_lab import enroll_udp_probe_command

                output = enroll_udp_probe_command(
                    args.config, recipe=args.recipe, operator_authorized=args.operator_authorized, timeout=args.timeout,
                )
            elif args.action == "enroll-udp-probe-batch":
                from .qemu_udp_probe_batch_lab import enroll_udp_probe_batch_command

                if (args.images is None) != (args.images_sha256 is None):
                    raise ConfigurationError("Supply --images and --images-sha256 together.")
                image_options = {} if args.images is None else {"images": args.images, "images_sha256": args.images_sha256}
                output = enroll_udp_probe_batch_command(
                    recipe=args.recipe, operator_authorized=args.operator_authorized, timeout=args.timeout, **image_options,
                )
            elif args.action == "enroll-dns-frontend-study":
                from .qemu_dns_frontend_lab import enroll_dns_frontend_study_command
                from .qemu_dns_frontend_study import NativeDnsFrontendActiveRun

                if (args.images is None) != (args.images_sha256 is None):
                    raise ConfigurationError("Supply --images and --images-sha256 together.")
                image_options = {} if args.images is None else {"images": args.images, "images_sha256": args.images_sha256}
                try:
                    output = enroll_dns_frontend_study_command(
                        recipe=args.recipe, operator_authorized=args.operator_authorized, timeout=args.timeout, **image_options,
                    )
                except NativeDnsFrontendActiveRun as exc:
                    print(json.dumps({"ok": False, "run_id": exc.run_id, "error": str(exc)}), file=sys.stderr)
                    return 1
            elif args.action in (
                "check-dns-frontend-study", "qualify-dns-frontend-study", "qualify-dns-frontend-study-paused",
                "recover-dns-frontend-study", "show-dns-frontend-study-paused", "resume-dns-frontend-study-publication",
            ):
                from .qemu_dns_frontend_cli import (
                    check_dns_frontend_study_command, qualify_dns_frontend_study_command,
                    qualify_dns_frontend_study_paused_command, recover_dns_frontend_study_command,
                    resume_dns_frontend_study_publication_command, show_dns_frontend_study_paused_command,
                )

                options = {"lab": args.lab, "operator_authorized": args.operator_authorized}
                if args.action == "check-dns-frontend-study":
                    code, output = check_dns_frontend_study_command(timeout=args.timeout, **options)
                elif args.action == "qualify-dns-frontend-study":
                    code, output = qualify_dns_frontend_study_command(
                        output=args.output, timeout=args.timeout, cleanup_timeout=args.cleanup_timeout,
                        expected_enrollment_sha256=args.enrollment_sha256, **options,
                    )
                elif args.action == "qualify-dns-frontend-study-paused":
                    code, output = qualify_dns_frontend_study_paused_command(
                        timeout=args.timeout, cleanup_timeout=args.cleanup_timeout,
                        expected_enrollment_sha256=args.enrollment_sha256, **options,
                    )
                elif args.action == "show-dns-frontend-study-paused":
                    code, output = show_dns_frontend_study_paused_command(run_id=args.run_id, **options)
                elif args.action == "resume-dns-frontend-study-publication":
                    code, output = resume_dns_frontend_study_publication_command(
                        output=args.output, run_id=args.run_id, timeout=args.timeout,
                        legacy_manifest_sha256=args.legacy_manifest_sha256, **options,
                    )
                else:
                    code, output = recover_dns_frontend_study_command(run_id=args.run_id, cleanup_timeout=args.cleanup_timeout, **options)
                print(json.dumps(output, indent=2, sort_keys=True), file=sys.stderr if code else sys.stdout)
                return code
            elif args.action in ("verify-dns-frontend-study", "inspect-dns-frontend-study"):
                from .dns_frontend_study_packet import inspect_dns_frontend_study_artifact, verify_dns_frontend_study_packet

                try:
                    report = verify_dns_frontend_study_packet(args.packet) if args.action == "verify-dns-frontend-study" else (
                        inspect_dns_frontend_study_artifact(
                            args.packet, instance_id=args.instance, machine_id=args.machine, kind=args.kind,
                            manifest_sha256=args.manifest_sha256,
                        )
                    )
                except (OSError, ValueError) as exc:
                    raise ConfigurationError(str(exc)) from exc
                output = {"ok": True, **report}
            elif args.action == "enroll-isolation-study":
                from .config import MAX_CONFIG_BYTES
                from .evidence_manifest import canonical_json
                from .qemu_isolation_lab import enroll_isolation_study_command

                output = enroll_isolation_study_command(
                    recipe=args.recipe, operator_authorized=args.operator_authorized, timeout=args.timeout,
                )
                encoded = canonical_json(output)
                if len(encoded) + 1 > MAX_CONFIG_BYTES:
                    raise ConfigurationError("The observed isolation enrollment exceeds the lab configuration byte limit")
                print(encoded.decode("utf-8"))
                return 0
            elif args.action in (
                "check-isolation-study", "qualify-isolation-study", "qualify-isolation-study-paused",
                "show-isolation-study-paused", "recover-isolation-study", "resume-isolation-study-publication",
            ):
                from .qemu_isolation_cli import (
                    check_isolation_study_command, qualify_isolation_study_command, qualify_isolation_study_paused_command,
                    recover_isolation_study_command, resume_isolation_study_publication_command, show_isolation_study_paused_command,
                )

                options = {"lab": args.lab, "operator_authorized": args.operator_authorized}
                if args.action == "check-isolation-study":
                    code, output = check_isolation_study_command(timeout=args.timeout, **options)
                elif args.action == "qualify-isolation-study":
                    code, output = qualify_isolation_study_command(
                        output=args.output, timeout=args.timeout, cleanup_timeout=args.cleanup_timeout,
                        measure_workload_cgroup=args.measure_workload_cgroup,
                        required_leaf_memory_bytes=_required_leaf_memory(args.require_leaf_memory_bytes),
                        expected_enrollment_sha256=args.enrollment_sha256, **options,
                    )
                elif args.action == "qualify-isolation-study-paused":
                    code, output = qualify_isolation_study_paused_command(
                        timeout=args.timeout, cleanup_timeout=args.cleanup_timeout,
                        expected_enrollment_sha256=args.enrollment_sha256, **options,
                    )
                elif args.action == "show-isolation-study-paused":
                    code, output = show_isolation_study_paused_command(run_id=args.run_id, **options)
                elif args.action == "resume-isolation-study-publication":
                    code, output = resume_isolation_study_publication_command(
                        output=args.output, run_id=args.run_id, timeout=args.timeout, **options,
                    )
                else:
                    code, output = recover_isolation_study_command(run_id=args.run_id, cleanup_timeout=args.cleanup_timeout, **options)
                print(json.dumps(output, indent=2, sort_keys=True), file=sys.stderr if code else sys.stdout)
                return code
            elif args.action in ("verify-isolation-study", "inspect-isolation-study"):
                from .isolation_study_packet import inspect_isolation_study_artifact, verify_isolation_study_packet

                try:
                    if args.action == "verify-isolation-study":
                        report = verify_isolation_study_packet(args.packet, expected_manifest_sha256=args.manifest_sha256)
                    else:
                        report = inspect_isolation_study_artifact(
                            args.packet, manifest_sha256=args.manifest_sha256, kind=args.kind,
                            instance_id=args.instance, case=args.case, role=args.role, phase=args.phase,
                        )
                except (OSError, ValueError) as exc:
                    raise ConfigurationError(str(exc)) from exc
                output = {"ok": True, **report}
            elif args.action == "compare-workloads":
                from .native_workload_study import compare_native_workloads

                try:
                    packets = tuple((Path(path), pin) for path, pin in args.packet)
                    output = {"ok": True, **compare_native_workloads(
                        packets, kind=args.kind, include_storage=args.include_storage,
                        require_observer_namespaces=args.require_observer_namespaces,
                        required_leaf_memory_bytes=_required_leaf_memory(args.require_leaf_memory_bytes),
                    )}
                except (OSError, ValueError) as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "measure-packet-storage":
                from .native_packet_allocation import EvidenceAllocationError, measure_native_packet_allocation

                try:
                    output = {"ok": True, **measure_native_packet_allocation(
                        args.packet, kind=args.kind, manifest_sha256=args.manifest_sha256,
                    )}
                except EvidenceAllocationError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action in ("check-udp-probe", "qualify-udp-probe", "recover-udp-probe", "resume-udp-probe-publication"):
                from .qemu_udp_probe_cli import (
                    check_udp_probe_command, qualify_udp_probe_command, recover_udp_probe_command, resume_udp_probe_publication_command,
                )

                options = {"lab": args.lab, "operator_authorized": args.operator_authorized}
                if args.action == "check-udp-probe":
                    code, output = check_udp_probe_command(args.config, timeout=args.timeout, **options)
                elif args.action == "qualify-udp-probe":
                    code, output = qualify_udp_probe_command(
                        args.config, output=args.output, timeout=args.timeout, cleanup_timeout=args.cleanup_timeout,
                        expected_enrollment_sha256=args.enrollment_sha256, **options,
                    )
                elif args.action == "resume-udp-probe-publication":
                    code, output = resume_udp_probe_publication_command(
                        args.config, output=args.output, run_id=args.run_id, timeout=args.timeout, **options,
                    )
                else:
                    code, output = recover_udp_probe_command(
                        args.config, run_id=args.run_id, cleanup_timeout=args.cleanup_timeout, **options,
                    )
                print(json.dumps(output, indent=2, sort_keys=True), file=sys.stderr if code else sys.stdout)
                return code
            elif args.action in (
                "check-udp-probe-batch", "qualify-udp-probe-batch", "qualify-udp-probe-batch-paused", "recover-udp-probe-batch",
                "show-udp-probe-batch-paused", "resume-udp-probe-batch-publication",
            ):
                from .qemu_udp_probe_batch_cli import (
                    check_udp_probe_batch_command, qualify_udp_probe_batch_command, qualify_udp_probe_batch_paused_command,
                    recover_udp_probe_batch_command, resume_udp_probe_batch_publication_command, show_udp_probe_batch_paused_command,
                )

                options = {"lab": args.lab, "operator_authorized": args.operator_authorized}
                if args.action == "check-udp-probe-batch":
                    code, output = check_udp_probe_batch_command(timeout=args.timeout, **options)
                elif args.action == "qualify-udp-probe-batch":
                    code, output = qualify_udp_probe_batch_command(
                        output=args.output, timeout=args.timeout, cleanup_timeout=args.cleanup_timeout,
                        measure_workload_cgroup=args.measure_workload_cgroup,
                        required_leaf_memory_bytes=_required_leaf_memory(args.require_leaf_memory_bytes),
                        expected_enrollment_sha256=args.enrollment_sha256, **options,
                    )
                elif args.action == "qualify-udp-probe-batch-paused":
                    code, output = qualify_udp_probe_batch_paused_command(
                        timeout=args.timeout, cleanup_timeout=args.cleanup_timeout,
                        expected_enrollment_sha256=args.enrollment_sha256, **options,
                    )
                elif args.action == "show-udp-probe-batch-paused":
                    code, output = show_udp_probe_batch_paused_command(run_id=args.run_id, **options)
                elif args.action == "resume-udp-probe-batch-publication":
                    code, output = resume_udp_probe_batch_publication_command(
                        output=args.output, run_id=args.run_id, timeout=args.timeout, **options,
                    )
                else:
                    code, output = recover_udp_probe_batch_command(
                        run_id=args.run_id, cleanup_timeout=args.cleanup_timeout, **options,
                    )
                print(json.dumps(output, indent=2, sort_keys=True), file=sys.stderr if code else sys.stdout)
                return code
            elif args.action in ("verify-udp-probe-packet", "verify-udp-probe-batch-packet"):
                verification_options = {}
                if args.action == "verify-udp-probe-batch-packet":
                    from .udp_peer_probe_batch_packet import verify_udp_probe_batch_packet as verify_packet

                    if args.manifest_sha256 is not None:
                        verification_options["expected_manifest_sha256"] = args.manifest_sha256
                else:
                    from .udp_peer_probe_packet import verify_udp_probe_packet as verify_packet

                try:
                    output = {"ok": True, **verify_packet(args.packet, **verification_options)}
                except (OSError, ValueError) as exc:
                    raise ConfigurationError(str(exc)) from exc
            else:
                from .network_environment import validate_network_environment

                environment = validate_network_environment(read_json_object(args.config))
                if args.action == "check-adapter":
                    from dataclasses import asdict

                    from .qemu_network_scope import unsupported_qemu_network_requirements

                    missing = unsupported_qemu_network_requirements(environment, peer_routing=args.adapter == "qemu-ethernet")
                    output = {
                        "ok": not missing, "scope": "declared-network-capabilities", "adapter": args.adapter,
                        "environment_sha256": environment.sha256, "missing": [asdict(item) for item in missing],
                    }
                    print(json.dumps(output, indent=2, sort_keys=True))
                    return 1 if missing else 0
                output = {"ok": True, "environment_sha256": environment.sha256, "environment": environment.settings()}
        elif args.command == "preflight":
            output = _check_lab(args.binding, paused=args.paused, storage_policy=args.storage_policy)
        elif args.command == "network-smoke":
            from .network_smoke_cli import run_network_smoke_command

            manifest_sha256 = getattr(args, "manifest_sha256", None)
            pin = {} if manifest_sha256 is None else {"source_manifest_sha256": manifest_sha256}
            exit_code, output = _managed_call(
                args, run_network_smoke_command, args.action, lab_path=args.lab, state_path=getattr(args, "state", None),
                operator_authorized=args.operator_authorized,
                include_storage=getattr(args, "include_storage", False),
                capture_resources=getattr(args, "capture_resources", False),
                world_path=getattr(args, "world", None), source_experiment_id=getattr(args, "experiment_id", None), **pin,
            )
            print(json.dumps(output, indent=2, sort_keys=True))
            return exit_code
        elif args.command == "paired":
            from .paired_cli import (
                prepare_paired_link, prepare_paired_provider, prepare_paired_role_baseline, render_paired_link,
                render_paired_role_baseline, run_paired_command, run_paired_link_check, run_paired_preflight,
            )
            from .paired_qualification import show_paired_paused_report, verify_paired_paused_report

            if args.action == "preflight":
                output = run_paired_preflight(args.lab, include_storage=args.include_storage)
            elif args.action == "prepare-link":
                output = prepare_paired_link(args.recipe, operator_authorized=args.operator_authorized)
            elif args.action == "prepare-provider":
                output = prepare_paired_provider(args.recipe, operator_authorized=args.operator_authorized)
            elif args.action == "assemble-lab":
                from .evidence_manifest import canonical_json
                from .paired_lab_assembly import assemble_paired_lab

                print(canonical_json(assemble_paired_lab(args.recipe)).decode("ascii"))
                return 0
            elif args.action == "render-link":
                output = render_paired_link(args.enrollment, args.format)
            elif args.action == "render-baseline":
                xml = render_paired_role_baseline(
                    args.enrollment, args.role, refusal_endpoint=args.refusal_endpoint, name=args.name,
                    disk_path=args.disk, machine=args.machine, memory_mib=args.memory_mib, vcpus=args.vcpus,
                )
                sys.stdout.write(xml.decode("utf-8"))
                return 0
            elif args.action == "prepare-baseline":
                output = prepare_paired_role_baseline(
                    args.enrollment, args.role, refusal_endpoint=args.refusal_endpoint,
                    baseline_path=args.baseline_xml, snapshot_path=args.snapshot_xml,
                    disk_path=args.disk, snapshot_name=args.snapshot_name, owner_uid=args.owner_uid,
                    max_file_bytes=args.max_file_bytes, max_virtual_bytes=args.max_virtual_bytes,
                )
            elif args.action == "render-device-refusal":
                from .device_refusal_capture import render_device_refusal

                xml = render_device_refusal(
                    baseline_path=args.baseline, endpoint_path=args.refusal_endpoint, case=args.case, share_path=args.share,
                )
                if hasattr(sys.stdout, "buffer"):
                    sys.stdout.buffer.write(xml)
                else:
                    sys.stdout.write(xml.decode("utf-8"))
                return 0
            elif args.action == "check-device-refusal":
                from .device_refusal_capture import check_device_refusal

                output = check_device_refusal(
                    baseline_path=args.baseline, endpoint_path=args.refusal_endpoint, socket_id=args.socket_id,
                    case=args.case, domain_sha256=args.domain_sha256, share_path=args.share, receipt_path=args.receipt,
                    reviewed_provider=_reviewed_provider(args.reviewed_provider),
                    operator_authorized=args.operator_authorized,
                )
            elif args.action == "qualify-link-controls":
                from .paired_control_session import qualify_host_link

                output = qualify_host_link(
                    args.enrollment, operator_authorized=args.operator_authorized, exclusive_idle_link=args.exclusive_idle_link,
                )
            elif args.action == "verify-link-controls":
                from .paired_link_controls import verify_control_files

                output = verify_control_files(
                    args.enrollment, ruleset=args.ruleset, report=args.report, report_sha256=args.report_sha256,
                    require_transfer_clock=args.require_transfer_clock,
                )
            elif args.action == "check-link":
                output = run_paired_link_check(
                    args.enrollment, operator_authorized=args.operator_authorized, include_channels=args.include_channels,
                    include_observation=args.include_observation,
                )
            elif args.action == "show-paused":
                exit_code, output = show_paired_paused_report(args.state, run_id=args.run)
                print(json.dumps(output, indent=2, sort_keys=True))
                return exit_code
            elif args.action == "verify-paused":
                output = verify_paired_paused_report(
                    args.lab, args.state, run_id=args.run, report_sha256=args.report_sha256,
                    corroborate_journals=args.corroborate_journals, ruleset=args.ruleset,
                    require_quiet_link=args.require_quiet_link, require_transfer_clock=args.require_transfer_clock,
                    require_stable_framing=args.require_stable_framing,
                    link_controls=(
                        Path(args.link_controls[0]), args.link_controls[1], Path(args.link_controls[2]), args.link_controls[3],
                    ) if args.link_controls else None,
                )
            elif args.action == "verify-interruption":
                from .paired_interruption_receipt import verify_paired_interruption
                from .paired_lab_config import load_paired_lab

                output = verify_paired_interruption(
                    args.state, load_paired_lab(args.lab), receipt=args.receipt, receipt_sha256=args.receipt_sha256,
                    evidence_root=args.evidence_root, require_tap_features=args.require_tap_features,
                )
            elif args.action == "verify-startup":
                from .paired_lab_config import load_paired_lab
                from .paired_startup_journals import verify_paired_startup_journals

                check_controls = args.require_quiet_link or args.require_stable_framing or any(
                    value is not None for value in (args.qualification, args.ruleset, args.link_controls)
                )
                prior = qualification_from_args(args) if check_controls else None
                lab = load_paired_lab(args.lab)
                if args.require_interruption_reference:
                    from .paired_interruption_evidence import verify_interruption_reference

                    output = verify_interruption_reference(
                        args.state, args.evidence_root, lab, args.run, args.manifest_sha256, qualification=prior,
                    )
                else:
                    output = verify_paired_startup_journals(
                        args.state, lab, run_id=args.run, manifest_sha256=args.manifest_sha256,
                        evidence_root=args.evidence_root, qualification=prior,
                    )
            else:
                manifest_sha256 = getattr(args, "manifest_sha256", None)
                pin = {} if manifest_sha256 is None else {"source_manifest_sha256": manifest_sha256}
                qualification = {"qualification": qualification_from_args(args)} if args.action in ("run", "replay") else {}
                exit_code, output = _managed_call(
                    args, run_paired_command, args.action, lab_path=args.lab, state_path=args.state,
                    source_experiment_id=getattr(args, "experiment_id", None),
                    capture_dns=getattr(args, "capture_dns", False), capture_tcp=getattr(args, "capture_tcp", False),
                    capture_http=getattr(args, "capture_http", False),
                    capture_resources=getattr(args, "capture_resources", False),
                    operator_authorized=getattr(args, "operator_authorized", False), **pin, **qualification,
                )
                print(json.dumps(output, indent=2, sort_keys=True))
                return exit_code
        elif args.command == "evidence":
            if args.action == "corroborate-network-smoke":
                output = _corroborate_network_smoke(args.root, args.experiment_id, args.manifest_sha256, args.dns_scope)
            elif args.action in ("import-windows-trace", "preview-windows-import"):
                output = _windows_import(args)
            elif args.action == "review-windows-study":
                from .evidence_manifest import EvidenceError
                from .windows_observation import TrialArchive
                from .windows_observation_study import review_study
                from .windows_study_capture import TrialCapture
                from .windows_study_export import StudyApproval, StudyExport

                try:
                    output = {"ok": True, **review_study(
                        args.root, comparison=_pinned_input(args.comparison),
                        application=_pinned_input(args.windows_application),
                        control=_pinned_input(args.control_invocation), changed=_pinned_input(args.changed_invocation),
                        user_sid_sha256=args.user_sid_sha256,
                        study_plan=_optional_pin(args.study_plan),
                        archives=None if args.trial_evtx is None else [
                            TrialArchive(run, Path(context), pin, Path(archive), rendered)
                            for run, context, pin, archive, rendered in args.trial_evtx
                        ],
                        captures=None if args.trial_capture is None else [
                            TrialCapture(run, Path(before), pin, receipt, Path(capture), digest, trial, copy)
                            for run, before, pin, receipt, capture, digest, trial, copy in args.trial_capture
                        ],
                        exports=None if args.trial_export is None else [
                            StudyExport(run, Path(directory), session, before, after, trial, copy,
                                        None if handoff == "none" else handoff)
                            for run, directory, session, before, after, trial, copy, handoff in args.trial_export
                        ],
                        approvals=None if args.trial_approval is None else [
                            StudyApproval(run, Path(directory), pin) for run, directory, pin in args.trial_approval
                        ],
                        preflights=args.trial_preflight,
                        collector_files=None if args.study_collector is None else tuple(args.study_collector),
                    )}
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "review-windows-observation":
                from .evidence_manifest import EvidenceError
                from .windows_observation import review_observation

                application, app_pin = args.windows_application
                invocation, launch_pin = args.windows_invocation
                try:
                    output = {"ok": True, **review_observation(
                        args.root, args.experiment_id, manifest_sha256=args.manifest_sha256,
                        application=Path(application), application_sha256=app_pin,
                        invocation=Path(invocation), invocation_sha256=launch_pin,
                        condition=args.condition, user_sid_sha256=args.user_sid_sha256,
                    )}
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "check-windows-prelaunch":
                from .evidence_manifest import EvidenceError
                from .windows_observation_plan import check_prelaunch_archive

                try:
                    output = check_prelaunch_archive(
                        args.trace, args.trace_sha256, args.computer, study_plan=_pinned_input(args.study_plan),
                        experiment_id=args.experiment_id, application=_pinned_input(args.windows_application),
                        include_registry_values=args.include_registry_values is True,
                    )
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "find-windows-processes":
                from .evidence_manifest import EvidenceError
                from .windows_trace import find_windows_processes

                path, pin = args.windows_application
                try:
                    output = {"ok": True, **find_windows_processes(
                        args.trace, args.trace_sha256, args.computer, Path(path), pin, archive=args.saved_evtx is True,
                        invocation=_optional_pin(args.windows_invocation),
                        include_registry_values=args.include_registry_values is True,
                        check_collector_window=args.check_collector_window is True,
                        collector_config_sha256=args.collector_config_sha256,
                        accept_initial_pair=args.accept_initial_collector_pair is True,
                        report_final_profile=args.report_final_profile is True,
                        report_collector_errors=args.report_collector_errors is True,
                    )}
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "inspect-windows-trace":
                from .evidence_manifest import EvidenceError
                from .windows_trace import inspect_windows_trace

                try:
                    output = {"ok": True, **inspect_windows_trace(
                        args.trace, experiment_id=args.experiment_id, sha256_pin=args.trace_sha256, sequence=args.sequence,
                    )}
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action in ("process-tree", "file-activity"):
                from .research_api import ResearchAPI, ResearchAPIError

                try:
                    api = ResearchAPI(args.root)
                    project = api.file_activity if args.action == "file-activity" else api.process_tree
                    output = {"ok": True, **project(
                        args.experiment_id, manifest_sha256=args.manifest_sha256, after=args.after, limit=args.limit,
                    )}
                except ResearchAPIError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "inspect-paired-packets":
                from .evidence import EvidenceBundle, EvidenceError
                from .paired_packet_inspection import inspect_paired_packets

                try:
                    output = {"ok": True, **inspect_paired_packets(
                        EvidenceBundle.open(args.root, args.experiment_id), manifest_sha256=args.manifest_sha256,
                        record=args.record, include_raw=args.include_raw, expected_scope=_parse_dns_scope(args.dns_scope),
                    )}
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action in ("inspect-fixture-receipt", "inspect-tcp-syn-ack"):
                from .research_api import ResearchAPI, ResearchAPIError

                try:
                    api = ResearchAPI(args.root)
                    if args.action == "inspect-tcp-syn-ack":
                        inspection = api.inspect_tcp_syn_ack(args.experiment_id, manifest_sha256=args.manifest_sha256)
                    else:
                        inspection = api.inspect_fixture_receipt(args.experiment_id, args.kind, manifest_sha256=args.manifest_sha256)
                except ResearchAPIError as exc:
                    raise ConfigurationError(str(exc)) from exc
                output = {"ok": True, "manifest_sha256": args.manifest_sha256, **inspection.to_dict()}
            elif args.action == "inspect-network-smoke-console":
                from .evidence import EvidenceBundle, EvidenceError
                from .network_smoke_console_inspection import inspect_network_smoke_console

                try:
                    output = {"ok": True, **inspect_network_smoke_console(
                        EvidenceBundle.open(args.root, args.experiment_id), manifest_sha256=args.manifest_sha256,
                        offset=args.offset, limit=args.limit,
                    )}
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "verify-paired-dns-measurement":
                output = _verify_paired_dns_measurement(
                    args.root, args.experiment_id, args.manifest_sha256, include_query_checksums=args.include_query_checksums,
                    include_checksums=args.include_checksums,
                )
            elif args.action == "prepare-paired-dns-measurements":
                from .paired_dns_study import PairedDnsStudyError, prepare_paired_dns_study

                try:
                    plan = prepare_paired_dns_study(
                        reference_root=args.reference_root, shaped_root=args.shaped_root,
                        reference_runs=args.reference_run, shaped_runs=args.shaped_run,
                    )
                except PairedDnsStudyError as exc:
                    raise ConfigurationError(str(exc)) from exc
                _write_canonical_json(plan.to_dict())
                return 0
            elif args.action == "compare-paired-dns-measurements":
                output = _compare_paired_dns_measurements(args.plan, args.reference_root, args.shaped_root)
            elif args.action == "verify-blackout-observations":
                output = _verify_blackout_observations(
                    args.root, args.experiment_id, args.manifest_sha256, include_collection=args.include_collection,
                )
            elif args.action == "verify-controller-usage":
                from .controller_usage import verify_controller_usage

                output = verify_controller_usage(
                    args.root, args.experiment_id, manifest_sha256=args.manifest_sha256,
                    report=args.report, report_sha256=args.report_sha256,
                )
            elif args.action == "verify-qemu-resources":
                output = _verify_qemu_resources(args.root, args.experiment_id, args.manifest_sha256)
            elif args.action == "measure-storage":
                from .evidence_allocation import EvidenceAllocationError, measure_evidence_allocation

                try:
                    output = {"ok": True, **measure_evidence_allocation(
                        args.root, args.experiment_id, manifest_sha256=args.manifest_sha256, include_spool=args.include_spool,
                    )}
                except EvidenceAllocationError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "measure-journal-storage":
                from .evidence_manifest import EvidenceError
                from .journal_storage import measure_journal_storage

                try:
                    output = {"ok": True, **measure_journal_storage(args.state, deployment_sha256=args.deployment_sha256)}
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action in ("compare-idle-storage", "compare-journal-storage"):
                from .evidence_manifest import EvidenceError
                from .idle_storage_comparison import compare_idle_storage
                from .journal_storage_comparison import compare_journal_storage

                compare_storage = compare_idle_storage if args.action == "compare-idle-storage" else compare_journal_storage
                try:
                    output = {"ok": True, **compare_storage(
                        args.before, args.after, before_sha256=args.before_sha256, after_sha256=args.after_sha256,
                    )}
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "inspect-cgroup":
                from .cgroup_resources import CgroupResourceError, observe_current_cgroup

                try:
                    output = {"ok": True, **observe_current_cgroup()}
                except (CgroupResourceError, TimeoutError) as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "verify-netem-calibration":
                output = _verify_netem_calibration(args.console, args.sha256)
            elif args.action == "verify-device-refusals":
                from .device_refusal_evidence import verify_device_refusals
                from .evidence_manifest import EvidenceError

                try:
                    receipts = tuple((Path(path), pin) for path, pin in args.receipt)
                    reviewed = None
                    if args.reviewed_domains is not None:
                        if len(args.reviewed_domains) != 1:
                            raise ConfigurationError("Supply --reviewed-domains only once")
                        clean, nic, share = args.reviewed_domains[0]
                        reviewed = (clean, nic, share)
                    output = {"ok": True, **verify_device_refusals(
                        receipts, reviewed_domains=reviewed, reviewed_provider=_reviewed_provider(args.reviewed_provider),
                    )}
                except EvidenceError as exc:
                    raise ConfigurationError(str(exc)) from exc
            elif args.action == "verify-link-qualification":
                from .link_qualification_console import verify_link_qualification_console

                output = {"ok": True, **verify_link_qualification_console(
                    args.console, sha256=args.sha256, ruleset_sha256=args.ruleset_sha256,
                    rendered_sha256=args.rendered_sha256,
                )}
            elif args.action == "verify-paired-link-qualification":
                from .paired_link_qualification_console import verify_paired_link_qualification_console

                output = {"ok": True, **verify_paired_link_qualification_console(
                    args.console, sha256=args.sha256, require_transfer_clock=args.require_transfer_clock,
                )}
            elif args.action == "prepare-world-repeatability":
                _write_canonical_json(_prepare_world_repeatability(args.root, args.run, args.dns_scope))
                return 0
            elif args.action == "verify-world-repeatability":
                output = _verify_world_repeatability(
                    args.plan, args.root, include_resources=args.include_resources, include_storage=args.include_storage,
                    include_spool=args.include_spool, idle_storage=args.idle_storage, journal_storage=args.journal_storage,
                    include_timing=args.include_timing,
                    plan_sha256=_study_pin(args.plan_sha256), controller_reports=args.controller_report,
                    require_separated_commands=args.require_separated_commands,
                    require_resource_intervals=args.require_resource_intervals,
                )
                from .world_repeatability import study_requirements_met

                met = study_requirements_met(
                    output, require_resource_intervals=args.require_resource_intervals,
                    require_separated_commands=args.require_separated_commands,
                )
                report = {"ok": met, **output}
                if args.canonical:
                    _write_canonical_json(report)
                else:
                    print(json.dumps(report, indent=2, sort_keys=True))
                return 0 if met else 1
            elif args.action == "compare-world-repeatability":
                from .world_repeatability import WorldRepeatabilityError
                from .world_repeatability_plan import load_world_repeatability_plan
                from .world_study_comparison import compare_world_repeatability

                baseline_pin, candidate_pin = _study_pin(args.plan_sha256) or (None, None)
                try:
                    output = {"ok": True, **compare_world_repeatability(
                        load_world_repeatability_plan(args.baseline_plan, expected_sha256=baseline_pin),
                        load_world_repeatability_plan(args.candidate_plan, expected_sha256=candidate_pin),
                        _repeatability_roots(args.root), candidate_root=args.candidate_root,
                    )}
                except WorldRepeatabilityError as exc:
                    raise ConfigurationError(str(exc)) from exc
            else:
                output = _check_evidence(
                    args.root, args.experiment_id, args.action, getattr(args, "event_id", None),
                    manifest_sha256=getattr(args, "manifest_sha256", None),
                    windows_application=getattr(args, "windows_application", None),
                    windows_invocation=getattr(args, "windows_invocation", None),
                    windows_source=getattr(args, "windows_source", None), sequence=getattr(args, "sequence", None),
                )
        elif args.command == "compare":
            output = _compare(
                args.root, args.baseline, args.candidate, candidate_root=args.candidate_root,
                fixture_profiles=args.fixture_profiles, platform_observations=args.platform_observations,
            )
        elif args.command == "export-html":
            from .html_report import export_html_report

            if args.candidate_root and len(args.candidate_root) > 1:
                raise ConfigurationError("Supply --candidate-root only once")
            output = export_html_report(
                args.report, args.root, args.destination,
                candidate_root=args.candidate_root[0] if args.candidate_root else None,
            )
        elif args.command in ("verify-report", "summarize-report"):
            from .comparison_verification import ReportVerificationError, summarize_report, verify_comparison_report

            try:
                if args.command == "summarize-report":
                    result = summarize_report(args.report, args.root, report_sha256=args.report_sha256,
                                              candidate_root=args.candidate_root)
                else:
                    result = verify_comparison_report(args.report, args.root, candidate_root=args.candidate_root).to_dict()
            except ReportVerificationError as exc:
                raise ConfigurationError(str(exc)) from exc
            output = {"ok": True, **result}
        elif args.command == "status":
            from .controller_status import ControllerStatusError, inspect_controller_status

            try:
                observed = inspect_controller_status(args.state, run_id=args.run, include_history=args.history)
            except ControllerStatusError as exc:
                raise ConfigurationError(str(exc)) from exc
            output = {"ok": True, **observed.to_dict()}
        elif args.command == "replay" and args.action == "verify":
            from .evidence import EvidenceBundle, EvidenceError
            from .replay_verification import replay_source_pin, verify_replay_bundles

            try:
                successor = EvidenceBundle.open(args.root, args.experiment_id)
                source_id, _ = replay_source_pin(successor, manifest_sha256=args.manifest_sha256)
                original = EvidenceBundle.open(args.source_root or args.root, source_id)
                output = {"ok": True, **verify_replay_bundles(original, successor)}
            except EvidenceError as exc:
                raise ConfigurationError(str(exc)) from exc
        else:
            from .evidence import EvidenceError
            from .replay import ReplayError, prepare_replay

            try:
                plan = prepare_replay(args.root, args.experiment_id, manifest_sha256=args.manifest_sha256)
                if args.action == "export-topology":
                    topology = dict(plan.network_environments).get(args.instance_id)
                    if topology is None:
                        raise ReplayError("The replay source has no verified broker topology for the selected instance")
                    stream = getattr(sys.stdout, "buffer", None)
                    if stream is None:
                        sys.stdout.write(topology.canonical_json.decode("ascii"))
                    else:
                        stream.write(topology.canonical_json)
                    return 0
                output = {"ok": True, **plan.to_dict()}
            except EvidenceError as exc:
                raise ConfigurationError(str(exc)) from exc
    except ConfigurationError as exc:
        failure = {"ok": False, "error": str(exc)}
        if args.command == "campaign" and args.action in ("rebuild", "identify-volume", "inspect-rebuild"):
            from .application_deadline import RecoveryTimeout, WriteTimeout

            if isinstance(exc, RecoveryTimeout):
                failure.update(timed_out=True, cleanup_pending=exc.cleanup_pending,
                               publication="unconfirmed" if isinstance(exc, WriteTimeout) else "not_authorized")
        print(json.dumps(failure), file=sys.stderr)
        return 1
    if args.command in ("compare", "summarize-report") or (
        args.command == "windows" and args.action in (
            "check-guest-account", "compare-guest-prelaunch", "compare-guest-capture", "verify-guest-preflight",
            "export-guest-prelaunch", "export-guest-trial", "verify-export-session", "diagnose-export-session",
        )
    ) or (
        args.command == "evidence" and args.action in (
            "review-windows-observation", "review-windows-study", "check-windows-prelaunch",
        )
    ):
        _write_canonical_json(output)
    elif args.command == "network" and args.action in ("demo-broker", "demo-broker-isolation", "demo-enterprise"):
        print(json.dumps(output, separators=(",", ":"), sort_keys=True))
    else:
        print(json.dumps(output, indent=2, sort_keys=True))
    return 0


def _serve_research(
    root: Path, port: int, *, workspace: bool, candidate_root: Path | None = None, controller_state: Path | None = None,
    udp_packet_root: Path | None = None, dns_study_root: Path | None = None,
    isolation_study_root: Path | None = None,
    campaign_root: Path | None = None, campaign_plan_sha256: str | None = None,
) -> int:
    from .research_api import ResearchAPI, ResearchAPIError
    from .research_http import create_research_server

    if not 0 <= port <= 65535:
        raise ConfigurationError("Research port must be between 0 and 65535")
    try:
        api = ResearchAPI(
            root, candidate_root=candidate_root, controller_state=controller_state,
            udp_packet_root=udp_packet_root, dns_study_root=dns_study_root,
            isolation_study_root=isolation_study_root,
            campaign_root=campaign_root, campaign_plan_sha256=campaign_plan_sha256,
        )
        server = create_research_server(api, port=port, workspace=workspace)
    except ResearchAPIError as exc:
        raise ConfigurationError(str(exc)) from exc
    except OSError as exc:
        raise ConfigurationError("Could not bind the research API to IPv4 loopback") from exc

    try:
        with server:
            session = {"origin": server.origin, "bearer_token": server.bearer_token}
            if workspace:
                session["workspace"] = f"{server.origin}/workspace"
            print(json.dumps(session), flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def _blackout_storage(path: Path) -> dict[str, object]:
    from time import monotonic
    from uuid import uuid4

    from .blackout_storage import measure_blackout_storage
    from .controller import Budget
    from .smoke_cli import load_smoke_lab
    from .virtualization import PreflightError

    lab = load_smoke_lab(path)
    try:
        return {"ok": True, **measure_blackout_storage(lab, Budget(uuid4().hex, monotonic() + 60))}
    except PreflightError as exc:
        raise ConfigurationError(str(exc)) from exc
    except TimeoutError as exc:
        raise ConfigurationError("The Blackout storage inspection deadline elapsed") from exc
    except OSError as exc:
        raise ConfigurationError("Could not inspect the enrolled Blackout guest files") from exc


def _check_lab(path: Path, *, paused: bool, storage_policy: Path | None) -> dict[str, object]:
    from .virtualization import LabBinding, PausedPreflight, PreflightError, StaticPreflight

    try:
        binding = LabBinding.from_mapping(read_json_object(path))
        if paused:
            return {"ok": True, **PausedPreflight().check(binding).to_dict()}
        preflight = StaticPreflight()
        receipt = preflight.check(binding)
        output = {"ok": True, "lab_binding_sha256": binding.sha256, **receipt.to_dict()}
        if storage_policy is not None:
            from .storage import StoragePolicy, inspect_storage

            policy = StoragePolicy.from_mapping(read_json_object(storage_policy))
            disk = inspect_storage(binding, policy)
            preflight.check(binding)
            output["storage"] = disk.to_dict()
    except PreflightError as exc:
        raise ConfigurationError(str(exc)) from exc
    return output


def _pinned_input(option: list[str]) -> tuple[Path, str]:
    path, expected = option
    return Path(path), expected


def _guest_trial(args: argparse.Namespace) -> "StudyTrialPin":
    from .windows_study_trial import StudyTrialPin

    application, control, changed = args.trial_files
    return StudyTrialPin(
        study_plan=_pinned_input(args.study_plan), experiment_id=args.experiment_id,
        trial_sha256=args.trial_sha256, application=application, control=control, changed=changed,
        collector=args.collector, collector_config=args.collector_config,
    )


def _optional_pin(option: list[str] | None) -> tuple[Path, str] | None:
    return None if option is None else _pinned_input(option)


def _windows_import(args: argparse.Namespace) -> dict[str, object]:
    from hashlib import sha256

    from .config import MAX_CONFIG_BYTES
    from .evidence_manifest import EvidenceError
    from .local_input import read_local_input
    from .windows_bundle import preview_windows_import, seal_windows_import, select_source
    from .windows_trace import MAX_TRACE_BYTES

    invocation = _optional_pin(args.windows_invocation)
    if invocation is not None and args.windows_application is None:
        raise ConfigurationError("A Windows invocation check requires --windows-application")
    context = read_local_input(args.context, limit=MAX_CONFIG_BYTES, label="Windows context")
    pin = args.context_sha256
    selection = {}
    try:
        if args.study_plan is not None:
            from .windows_observation_plan import check_planned_import

            if args.windows_application is None or invocation is None:
                raise ConfigurationError("A Windows study import requires --windows-application and --windows-invocation")
            selection.update(check_planned_import(
                context, pin, archive=args.saved_evtx is True, study_plan=_pinned_input(args.study_plan),
                application=_pinned_input(args.windows_application), invocation=invocation,
            ))
        elif args.windows_application is not None:
            from .windows_bundle import check_import_application

            source_path, expected = args.windows_application
            selection["application_check"] = check_import_application(
                context, pin, Path(source_path), expected, archive=args.saved_evtx,
            )
        if args.saved_evtx or args.select_process:
            selected = select_source(context, args.trace, context_sha256=pin, archive=args.saved_evtx is True)
            selection.update(selected.receipt(getattr(args, "sequence", None)))
            context, trace = selected.context, selected.trace
            pin = sha256(context).hexdigest()
            selection["trace_sha256"] = sha256(trace).hexdigest()
        else:
            trace = read_local_input(args.trace, limit=MAX_TRACE_BYTES, label="Windows trace")
        if args.action == "preview-windows-import":
            preview = preview_windows_import(
                context, trace, context_sha256=pin, sequence=args.sequence, invocation=invocation,
            )
            return {"ok": True, **preview, **selection}
        manifest, checks = seal_windows_import(args.root, context, trace, context_sha256=pin, invocation=invocation)
        selection.update(checks)
    except EvidenceError as exc:
        raise ConfigurationError(str(exc)) from exc
    return {
        "ok": True, "mode": "offline-windows-trace", "experiment_id": manifest.run.experiment_id,
        "context_sha256": pin, "manifest_sha256": manifest.sha256, **selection,
        "event_count": manifest.event_count, "evidence_status": manifest.evidence_status.value,
        "outcome": manifest.outcome.value, "cleanup": manifest.cleanup.value,
        "limitations": list(manifest.limitations),
    }


def _check_evidence(
    root: Path, experiment_id: str, action: str, event_id: str | None, *, manifest_sha256: str | None = None,
    windows_invocation: list[str] | None = None,
    windows_application: list[str] | None = None, windows_source: list[str] | None = None, sequence: int | None = None,
) -> dict[str, object]:
    from .evidence import EvidenceBundle, EvidenceError, inspect_pending
    from .evidence_manifest import _SHA256
    from .observation_verification import read_verified_timeline

    try:
        if sequence is not None and windows_source is None:
            raise EvidenceError("Verifying a sequence requires an original Windows source")
        if windows_invocation and not windows_application:
            raise EvidenceError("A Windows invocation check requires --windows-application")
        if (windows_application or windows_source) and (action != "verify" or manifest_sha256 is None):
            raise EvidenceError("Verifying Windows inputs requires a pinned experiment manifest")
        if action == "pending":
            return {"ok": True, "pending": inspect_pending(root, experiment_id).to_dict()}
        if manifest_sha256 is not None and not _SHA256.fullmatch(manifest_sha256):
            raise EvidenceError("Invalid experiment manifest SHA-256")
        bundle = EvidenceBundle.open(root, experiment_id)
        if manifest_sha256 is not None and bundle.manifest.sha256 != manifest_sha256:
            raise EvidenceError("The experiment manifest no longer matches the requested SHA-256")
        events = read_verified_timeline(bundle).events
        if action == "verify":
            result = {
                "ok": True,
                "evidence_status": bundle.manifest.evidence_status.value,
                "manifest": bundle.manifest.to_dict(),
            }
            if windows_application is not None:
                from .windows_bundle import check_sysmon_application

                source_path, expected = windows_application
                result["application_check"] = check_sysmon_application(bundle.manifest.run, Path(source_path), expected)
            if windows_invocation is not None:
                from .windows_bundle import check_retained_invocation

                path, expected = windows_invocation
                result["invocation_check"] = check_retained_invocation(
                    bundle, Path(path), expected, verified_start=events[0],
                )
            if windows_source is not None:
                from .windows_bundle import check_sysmon_source

                context, pin, source, *rendered = windows_source
                result.update(check_sysmon_source(
                    bundle.manifest, events, Path(context), pin, Path(source),
                    rendered_xml_sha256=rendered[0] if rendered else None, sequence=sequence,
                ))
            return result
        for event in events:
            if event.event_id == event_id:
                original = base64.b64encode(bundle.inspect(event.raw_ref)).decode("ascii")
                report = {"ok": True, "event": event.to_dict(), "raw_base64": original}
                if manifest_sha256 is not None:
                    report["manifest_sha256"] = manifest_sha256
                return report
        raise EvidenceError("Event was not found in the evidence bundle")
    except EvidenceError as exc:
        raise ConfigurationError(str(exc)) from exc


def _management_namespace(values: list[str] | None) -> "NetworkNamespaceIdentity | None":
    from .link_topology import LinkTopologyError, NetworkNamespaceIdentity

    if values is None:
        return None
    boot_id, device, inode = values
    try:
        if not all(s.isascii() and s.isdecimal() and len(s) <= 20 and not s.startswith("0") for s in (device, inode)):
            raise ValueError
        return NetworkNamespaceIdentity(boot_id=boot_id, device=int(device), inode=int(inode))
    except (ValueError, LinkTopologyError):
        raise ConfigurationError("Expected the management boot UUID and positive decimal device and inode") from None


def _parse_dns_scope(dns_scope: list[str] | None) -> "tuple[NetworkNamespaceIdentity, int] | None":
    from .link_topology import LinkTopologyError, NetworkNamespaceIdentity

    if dns_scope is None:
        return None
    boot_id, device, inode, ifindex = dns_scope
    try:
        namespace = NetworkNamespaceIdentity(boot_id=boot_id, device=int(device), inode=int(inode))
        return namespace, int(ifindex)
    except (ValueError, LinkTopologyError) as exc:
        raise ConfigurationError("DNS scope requires a valid boot UUID and numeric namespace and interface identities") from exc


def _corroborate_network_smoke(
    root: Path, experiment_id: str, manifest_sha256: str, dns_scope: list[str] | None,
) -> dict[str, object]:
    from .evidence import EvidenceBundle, EvidenceError
    from .fixture_network_corroboration import FixtureNetworkCorroborationError, corroborate_fixture_network

    expected_scope = _parse_dns_scope(dns_scope)
    try:
        bundle = EvidenceBundle.open(root, experiment_id)
        return {"ok": True, **corroborate_fixture_network(bundle, manifest_sha256=manifest_sha256, expected_dns_scope=expected_scope)}
    except (EvidenceError, FixtureNetworkCorroborationError) as exc:
        raise ConfigurationError(str(exc)) from exc


def _verify_paired_dns_measurement(
    root: Path, experiment_id: str, manifest_sha256: str, *, include_query_checksums: bool, include_checksums: bool,
) -> dict[str, object]:
    from .evidence import EvidenceBundle, EvidenceError
    from .paired_dns_measurement_evidence import verify_paired_dns_measurement

    try:
        bundle = EvidenceBundle.open(root, experiment_id)
        report = verify_paired_dns_measurement(
            bundle, manifest_sha256=manifest_sha256, include_query_checksums=include_query_checksums,
            include_checksums=include_checksums,
        )
        return {"ok": True, **report}
    except EvidenceError as exc:
        raise ConfigurationError(str(exc)) from exc


def _write_canonical_json(document: dict[str, object]) -> None:
    from .evidence_manifest import canonical_json

    encoded = canonical_json(document) + b"\n"
    stream = getattr(sys.stdout, "buffer", None)
    if stream is None:
        sys.stdout.write(encoded.decode("ascii"))
    else:
        stream.write(encoded)


def _compare_paired_dns_measurements(plan_path: Path, reference_root: Path, shaped_root: Path) -> dict[str, object]:
    from .paired_dns_study import PairedDnsStudyError, compare_paired_dns_study
    from .paired_dns_study_plan import load_paired_dns_study_plan

    plan = load_paired_dns_study_plan(plan_path)
    try:
        return {"ok": True, **compare_paired_dns_study(plan, reference_root=reference_root, shaped_root=shaped_root)}
    except PairedDnsStudyError as exc:
        raise ConfigurationError(str(exc)) from exc


def _verify_blackout_observations(
    root: Path, experiment_id: str, manifest_sha256: str, *, include_collection: bool,
) -> dict[str, object]:
    from .blackout_observation_evidence import verify_blackout_observations
    from .evidence import EvidenceBundle, EvidenceError

    try:
        bundle = EvidenceBundle.open(root, experiment_id)
        return {"ok": True, **verify_blackout_observations(
            bundle, manifest_sha256=manifest_sha256, include_collection=include_collection,
        )}
    except EvidenceError as exc:
        raise ConfigurationError(str(exc)) from exc


def _verify_qemu_resources(root: Path, experiment_id: str, manifest_sha256: str) -> dict[str, object]:
    from .evidence import EvidenceBundle, EvidenceError
    from .resource_qualification import ResourceQualificationError, verify_qemu_resources

    try:
        bundle = EvidenceBundle.open(root, experiment_id)
        return {"ok": True, **verify_qemu_resources(bundle, manifest_sha256=manifest_sha256)}
    except (EvidenceError, ResourceQualificationError) as exc:
        raise ConfigurationError(str(exc)) from exc


def _verify_netem_calibration(console: Path, sha256: str) -> dict[str, object]:
    from .netem_calibration import NetemCalibrationError
    from .netem_calibration_console import verify_netem_calibration_console

    try:
        return {"ok": True, **verify_netem_calibration_console(console, sha256=sha256)}
    except NetemCalibrationError as exc:
        raise ConfigurationError(str(exc)) from exc


def _repeatability_roots(world_roots: list[list[str]]) -> dict[str, Path]:
    from .worlds import WORLD_NAMES

    roots = {world: Path(directory) for world, directory in world_roots}
    if len(world_roots) != len(WORLD_NAMES) or roots.keys() != set(WORLD_NAMES):
        raise ConfigurationError("Specify exactly one --root for each reviewed world")
    return roots


def _prepare_world_repeatability(
    world_roots: list[list[str]], run_selections: list[list[str]], dns_scopes: list[list[str]] | None,
) -> dict[str, object]:
    from .world_repeatability import WorldRepeatabilityError, prepare_world_repeatability
    from .worlds import WORLD_NAMES

    roots = _repeatability_roots(world_roots)
    run_ids: dict[str, list[str]] = {name: [] for name in WORLD_NAMES}
    for name, identifier in run_selections:
        if name not in run_ids:
            raise ConfigurationError("A repeatability run requires a reviewed world name")
        run_ids[name].append(identifier)
    scopes: dict[str, object] = {}
    for identifier, boot_id, device, inode, ifindex in dns_scopes or ():
        if identifier in scopes:
            raise ConfigurationError("Specify each repeatability DNS scope at most once")
        try:
            scopes[identifier] = {
                "boot_id": boot_id, "device": int(device), "inode": int(inode), "analysis_ifindex": int(ifindex),
            }
        except ValueError as exc:
            raise ConfigurationError("DNS scope requires numeric namespace and interface identities") from exc
    try:
        return prepare_world_repeatability(roots, run_ids, dns_scopes=scopes).to_dict()
    except WorldRepeatabilityError as exc:
        raise ConfigurationError(str(exc)) from exc


def _study_pin[T](values: list[T] | None) -> T | None:
    if values is None:
        return None
    if len(values) != 1:
        raise ConfigurationError("Supply --plan-sha256 only once")
    return values[0]


def _verify_world_repeatability(
    plan_path: Path, world_roots: list[list[str]], *, include_resources: bool, include_storage: bool,
    include_spool: bool = False, idle_storage: list[list[str]] | None = None, journal_storage: list[list[str]] | None = None,
    include_timing: bool = False,
    plan_sha256: str | None = None, controller_reports: list[list[str]] | None = None,
    require_separated_commands: bool = False, require_resource_intervals: bool = False,
) -> dict[str, object]:
    from .controller_usage import ControllerReportPin
    from .world_repeatability import StorageReportPair, WorldRepeatabilityError, verify_world_repeatability
    from .world_repeatability_plan import load_world_repeatability_plan

    roots = _repeatability_roots(world_roots)
    reports = None
    if controller_reports is not None:
        reports = {}
        for run_id, path, digest in controller_reports:
            if run_id in reports:
                raise ConfigurationError("Specify --controller-report only once per experiment")
            reports[run_id] = ControllerReportPin(path=Path(path), sha256=digest)

    def storage_pairs(rows: list[list[str]] | None, option: str) -> dict[str, StorageReportPair] | None:
        if rows is None:
            return None
        pairs = {}
        for name, before, left_pin, after, right_pin in rows:
            if name not in roots or name in pairs:
                raise ConfigurationError(f"Specify exactly one {option} pair for each reviewed world")
            pairs[name] = StorageReportPair(
                before=Path(before), before_sha256=left_pin, after=Path(after), after_sha256=right_pin,
            )
        return pairs

    try:
        return verify_world_repeatability(
            load_world_repeatability_plan(plan_path, expected_sha256=plan_sha256), roots,
            include_resources=include_resources, include_storage=include_storage,
            include_spool=include_spool, include_timing=include_timing, controller_reports=reports,
            require_separated_commands=require_separated_commands, require_resource_intervals=require_resource_intervals,
            idle_storage=storage_pairs(idle_storage, "--idle-storage"),
            journal_storage=storage_pairs(journal_storage, "--journal-storage"),
        )
    except WorldRepeatabilityError as exc:
        raise ConfigurationError(str(exc)) from exc


def _compare(
    root: Path, baseline: list[str], candidate: list[str], *, candidate_root: Path | None = None,
    fixture_profiles: bool = False, platform_observations: bool = False,
) -> dict[str, object]:
    from .comparison import MAX_RUNS_PER_COHORT, ComparisonError, compare_bundles
    from .evidence import EvidenceBundle, EvidenceError

    if len(baseline) > MAX_RUNS_PER_COHORT or len(candidate) > MAX_RUNS_PER_COHORT:
        raise ConfigurationError(f"Each cohort supports up to {MAX_RUNS_PER_COHORT} runs")
    try:
        baseline_bundles = [EvidenceBundle.open(root, run_id) for run_id in baseline]
        candidate_bundles = [EvidenceBundle.open(candidate_root or root, run_id) for run_id in candidate]
        if platform_observations:
            from .platform_observations import report_platform_observations

            return {"ok": True, **report_platform_observations(baseline_bundles, candidate_bundles)}
        if fixture_profiles:
            from .fixture_profile_report import report_fixture_profiles

            return {"ok": True, **report_fixture_profiles(baseline_bundles, candidate_bundles)}
        return {"ok": True, **compare_bundles(baseline_bundles, candidate_bundles).to_dict()}
    except (ComparisonError, EvidenceError) as exc:
        raise ConfigurationError(str(exc)) from exc


if __name__ == "__main__":
    raise SystemExit(main())
