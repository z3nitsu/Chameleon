# SPDX-License-Identifier: GPL-3.0-or-later
"""Command-line syntax and private argument diagnostics."""

import argparse
from pathlib import Path
from typing import Never

from .application_worlds import APPLICATION_WORLDS
from .paired_launch import add_qualification_arguments, add_transfer_requirements
from .worlds import DEFAULT_TIMEOUT_SECONDS


_WINDOWS_INPUTS = {
    "--media": "Installation image",
    "--uefi-code": "UEFI firmware code",
    "--uefi-vars": "UEFI variable template",
}
_PRIVATE_IDENTITIES = {
    *_WINDOWS_INPUTS, "--deployment", "--deployment-sha256", "--snapshot-sha256", "--require-state-sha256",
    "--vm-uuid", "--run-id", "--claim-sha256", "--result-sha256", "--registry", "--confirm-processes-retired",
    "--qemu", "--swtpm", "--provider-sha256", "--include-enrollment", "--probe-transport", "--probe-guard",
    "--management-namespace", "--running-collector", "--trial-archive", "--trial-context", "--prelaunch-receipt-sha256",
    "--account-receipt", "--prelaunch-receipt", "--trial-preflight", "--study-collector", "--archive-directory",
    "--comparison", "--control-invocation", "--changed-invocation", "--study-plan", "--trial-evtx", "--trial-capture",
    "--trial-export", "--trial-approval", "--dispatch-approval", "--dispatch-receipt",
    "--trial-files", "--trial-sha256", "--copy-sha256", "--prelaunch-archive", "--experiment-id", "--inspection-policy-sha256",
    "--control-ids", "--changed-ids", "--collector-sha256", "--collector-config-sha256", "--collector", "--collector-config",
    "--computer", "--context-sha256", "--trace-sha256", "--select-process", "--saved-evtx",
    "--windows-application", "--windows-invocation", "--application-sha256", "--windows-xml", "--windows-evtx",
    "--user-sid-sha256", "--venv", "--wheel-sha256",
}


def _controller_option(operation: argparse.ArgumentParser) -> None:
    operation.add_argument(
        "--measure-controller", action="store_true",
        help="Record Linux controller CPU, elapsed time and process lifetime peak RSS through publication",
    )


def _workload_options(operation: argparse.ArgumentParser) -> None:
    operation.add_argument(
        "--measure-workload-cgroup", action="store_true",
        help="Measure the controller and guests in an operator-provisioned exclusive cgroup v2 leaf",
    )
    operation.add_argument(
        "--require-leaf-memory-bytes", action="append", metavar="BYTES",
        help="Require this exact finite memory.max before launch with --measure-workload-cgroup",
    )


def _add_reviewed_provider(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--reviewed-provider", action="append", nargs=4, metavar=("PID", "START_TICKS", "EXE_SHA256", "ARGV_SHA256"),
        help="Require the independently reviewed libvirtd generation, executable and raw command line",
    )


class _PrivateArgumentParser(argparse.ArgumentParser):
    """Keep raw argument values out of syntax diagnostics for private enrollments."""

    def error(self, message: str) -> Never:
        super().error("Invalid arguments. Use --help to review the required options.")


class _Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest, None) is not None:
            parser.error(f"Supply {option_string} only once")
        setattr(namespace, self.dest, True if self.nargs == 0 else values)


def _study_invocations(parser: argparse.ArgumentParser) -> None:
    for condition in ("control", "changed"):
        parser.add_argument(f"--{condition}-invocation", action=_Once, nargs=2, required=True, metavar=("PATH", "SHA256"),
                            help=f"Private launch record shared by all {condition} trials")


def _campaign_options(parser: argparse.ArgumentParser) -> None:
    actions = parser.add_subparsers(dest="action", required=True)
    plan = actions.add_parser("plan", help="Preview ordered cohorts without launching guests", allow_abbrev=False)
    run = actions.add_parser("run", help="Run a reviewed schedule sequentially on Linux", allow_abbrev=False)
    verify = actions.add_parser("verify", help="Recompute comparisons from retained evidence", allow_abbrev=False)
    shared_plan = actions.add_parser("plan-shared", help="Preview ordered shared service groups", allow_abbrev=False)
    shared_run = actions.add_parser("run-shared", help="Run reviewed shared service groups on Linux", allow_abbrev=False)
    shared_verify = actions.add_parser("verify-shared", help="Verify retained shared campaign evidence", allow_abbrev=False)
    shared_summary = actions.add_parser("summarize-shared", allow_abbrev=False,
                                        help="Verify a shared campaign and summarize each machine across groups")
    diagnose = actions.add_parser("diagnose", help="Inspect stopped campaign records without recovery or launch", allow_abbrev=False)
    diagnose.add_argument("--plan-sha256", action=_Once, required=True, help="Reviewed campaign plan digest")
    diagnose.add_argument("--journal", nargs=2, action="append", metavar=("MACHINE", "ROOT"),
                          help="Optional private run root for every machine. Use application for standalone runs")
    diagnose.add_argument("--timeout", action="append", type=int, help="Overall diagnostic deadline in seconds")
    identify = actions.add_parser("identify-volume", help="Read a replacement volume identity without writing",
                                  allow_abbrev=False)
    rebuild = actions.add_parser("rebuild", help="Reconstruct reports offline in a fresh directory", allow_abbrev=False)
    inspect = actions.add_parser("inspect-rebuild", help="Check leases and interrupted reports without writing",
                                 allow_abbrev=False)
    inspect.add_argument("--inventory-sha256", action=_Once,
                         help="Require the destination inventory from a previous successful inspection")
    inspect.add_argument("--report-set-sha256", action=_Once,
                         help="Match published reports and staged name and size across a file-level restore")
    for command in (identify, rebuild, inspect):
        command.add_argument("--destination", type=Path, action=_Once, required=True,
                             help="Private report directory, empty for reconstruction")
        command.add_argument("--destination-mount", type=Path, action=_Once, required=command is not rebuild,
                             help="Require the destination to be on this exact non-root Linux mount")
        command.add_argument("--timeout", action="append", type=int, help="Overall deadline in seconds")
    for command in (rebuild, inspect):
        command.add_argument("--destination-volume-sha256", action=_Once, required=command is inspect,
                             help="Independently retained volume digest, requires --destination-mount")
        command.add_argument("--plan-sha256", action=_Once, required=True, help="Reviewed campaign plan digest")
        pins = command.add_mutually_exclusive_group(required=True)
        pins.add_argument("--records-sha256", action=_Once, help="Independently saved digest of the complete exports")
        pins.add_argument("--campaign-sha256", action=_Once, help="Independently saved original campaign digest")
    for command in (plan, run):
        command.add_argument("--profile", type=Path, action=_Once, required=True, help="Private guest profile")
        command.add_argument("--sha256", action=_Once, required=True, help="Approved application digest")
        command.add_argument("--worlds", action=_Once,
                             help="Comma-separated worlds with the baseline first. Choose from " + ", ".join(APPLICATION_WORLDS))
    for command in (shared_plan, shared_run):
        command.add_argument("--group", type=Path, action="append", required=True, metavar="FILE",
                             help="Supply 2 to 8 groups, baseline first, or one template with --schedule")
    shared_run.add_argument("--private-key", type=Path, action=_Once, required=True, metavar="FILE")
    for command in (plan, run, shared_plan, shared_run):
        command.add_argument("--store", type=Path, action=_Once, required=True, help="Private application store")
        command.add_argument("--repeat", type=int, action=_Once, help="Runs per world or group (2 to 8)")
        command.add_argument("--schedule", type=Path, action=_Once, help="Private workspace schedule instead of explicit repetitions and policies")
    for command in (run, verify, shared_run, shared_verify, shared_summary, diagnose, rebuild, inspect):
        command.add_argument("--output", type=Path, action=_Once, required=True, help="Private campaign report directory")
        command.add_argument("--evidence", type=Path, action=_Once, required=True, help="Private campaign evidence directory")
    for command in (run, shared_run):
        command.add_argument("--records-receipt", type=Path, action=_Once, metavar="FILE",
                             help="Save the export digest in a separate private directory before writing reports")
        command.add_argument("--plan-sha256", action=_Once, required=True, help="Reviewed campaign plan digest")
        command.add_argument("--authorize-guests", action="count", required=True, help="Authorize this complete guest schedule")
    for command in (verify, shared_verify, shared_summary):
        command.add_argument("--campaign-sha256", action=_Once, required=True, help="Independently retained campaign digest")


def parse_arguments(argv: list[str]) -> argparse.Namespace:
    # argparse can report unknown options at the root and invalid values in
    # subparsers. Use the same diagnostic policy throughout this invocation.
    private = "windows" in argv or argv[:1] in (["application"], ["campaign"], ["export-html"], ["check-install"])
    private = private or tuple(argv[:2]) in {
        ("paired", "render-baseline"), ("paired", "prepare-baseline"),
        ("paired", "render-device-refusal"), ("paired", "check-device-refusal"),
        ("evidence", "find-windows-processes"), ("evidence", "review-windows-observation"),
        ("evidence", "review-windows-study"), ("evidence", "check-windows-prelaunch"),
        ("evidence", "verify-device-refusals"), ("evidence", "preview-windows-import"),
        ("evidence", "import-windows-trace"), ("evidence", "inspect-windows-trace"), ("evidence", "verify"),
    }
    # Misplaced input options can make argparse interpret a private path as the command.
    private = private or any(arg.partition("=")[0] in _PRIVATE_IDENTITIES for arg in argv)
    parser_type = _PrivateArgumentParser if private else argparse.ArgumentParser
    parser = parser_type(prog="python -m chameleon")
    commands = parser.add_subparsers(dest="command", required=True)
    install = commands.add_parser("check-install", help="Check this runtime against a local wheel installation", allow_abbrev=False)
    install.add_argument("--venv", action=_Once, type=Path, required=True, help="Expected virtual environment directory")
    install.add_argument("--wheel-sha256", action=_Once, required=True, help="Expected digest of the installed local wheel")
    _campaign_options(commands.add_parser("campaign", help="Compare standalone worlds or shared service groups", allow_abbrev=False))

    windows = commands.add_parser("windows", help="Check Windows evidence, inputs and powered-off state", allow_abbrev=False)
    operations = windows.add_subparsers(dest="action", required=True)
    scope = operations.add_parser(
        "check-inspection-scope", help="Check the current Linux controller scope without accessing a guest",
        allow_abbrev=False,
    )
    scope.add_argument("--include-enrollment", action=_Once, nargs=0,
                       help="Include private scope identifiers only after all scope checks pass")
    scope.add_argument("--management-namespace", action=_Once, nargs=3, metavar=("BOOT_ID", "DEVICE", "INODE"),
                       help="Require a different network namespace on the same Linux boot and nsfs device")
    scope.add_argument("--probe-transport", action=_Once, metavar="CONTROLLER_PROFILE",
                       help="Check private sockets and shared descriptor tables under the enrolled AppArmor profile")
    scope.add_argument("--probe-guard", action=_Once, metavar="CONTROLLER_PROFILE",
                       help="Check the guard filter, waiting descriptors and refusal on EOF without a provider")
    scope.add_argument("--operator-authorized", action=_Once, nargs=0,
                       help="Confirm permission to start one inert child for the selected probe")
    records = operations.add_parser(
        "prepare-observation-inputs", help="Write two Windows fixture launch records and a Sysmon profile offline",
        allow_abbrev=False,
    )
    records.add_argument("destination", type=Path, help="Existing empty private directory")
    records.add_argument("--windows-application", action=_Once, nargs=2, required=True, metavar=("PATH", "SHA256"),
                         help="Reviewed observation executable and independent digest")
    records.add_argument("--drive-letter", action=_Once, help="Uppercase guest drive letter (default C)")
    records.add_argument("--unquoted-image", action=_Once, nargs=0, help="Omit double quotes in both command lines")
    observation = operations.add_parser(
        "plan-observation-study", help="Bind Sysmon trial IDs and reviewed inputs to a verified Linux-hosted cold snapshot",
        allow_abbrev=False,
    )
    observation.add_argument("source", help="Private read-only Windows snapshot directory")
    observation.add_argument("--world", type=Path, action=_Once, required=True, help="Blackout world file")
    observation.add_argument("--snapshot-name", action=_Once, required=True, help="Recorded snapshot label")
    observation.add_argument("--computer", action=_Once, required=True, help="Expected Sysmon computer name")
    observation.add_argument("--require-collector-profile", action=_Once, nargs=0,
                             help="Require saved Sysmon start and profile records for every trial")
    observation.add_argument("--require-prelaunch", action=_Once, nargs=0,
                             help="Require a pinned prelaunch archive prefix with --require-collector-profile")
    observation.add_argument("--accept-initial-collector-pair", action=_Once, nargs=0,
                             help="Also accept a pinned configuration at record 1 and service start at record 2")
    for option, label in (
        ("snapshot", "v2 cold snapshot"), ("provider", "inspection provider"),
        ("collector", "Sysmon executable"), ("collector-config", "Sysmon configuration"),
        ("user-sid", "guest account SID in ASCII without a line ending"),
    ):
        observation.add_argument(f"--{option}-sha256", action=_Once, required=True, help=f"Independent digest of the {label}")
    observation.add_argument("--windows-application", action=_Once, nargs=2, required=True, metavar=("PATH", "SHA256"),
                             help="Reviewed observation executable and independent digest")
    _study_invocations(observation)
    observation.add_argument("--control-ids", action=_Once, nargs="+", required=True, help="Two to eight control IDs")
    observation.add_argument("--changed-ids", action=_Once, nargs="+", required=True, help="One to eight changed IDs")
    collector = operations.add_parser(
        "verify-study-collector", help="Check staged Sysmon files against a pinned observation plan without running them",
        allow_abbrev=False,
    )
    collector.add_argument("--study-plan", action=_Once, nargs=2, required=True, metavar=("PATH", "SHA256"),
                           help="Saved study receipt and its independent plan_sha256")
    collector.add_argument("--collector", type=Path, action=_Once, required=True, help="Reviewed x64 console executable")
    collector.add_argument("--collector-config", type=Path, action=_Once, required=True, help="Fixture Sysmon XML profile")
    _study_invocations(collector)
    for action, description in (
        ("prepare-study-trial", "Restore one Windows study trial without launching a guest"),
        ("verify-study-trial", "Recheck an unclaimed Windows trial against its preparation digest"),
        ("check-guest-account", "Check the calling Windows token against a prepared observation trial"),
        ("verify-guest-preflight", "Reproduce both guest checks offline against the prepared trial and saved EVTX"),
        ("verify-export-session", "Recheck both retained Windows exports on Linux without rendering events"),
        ("diagnose-export-session", "Inspect an unpublished Windows export on Linux after receiver retirement"),
        ("export-guest-prelaunch", "Save and compare a new Sysmon archive in the authorized Windows guest"),
        ("export-guest-trial", "Save the guest trial archive and verify the recorded invocation and collector window"),
        ("compare-guest-prelaunch", "Compare a prepared trial's saved EVTX with the local guest Sysmon channel"),
        ("compare-guest-capture", "Compare a trial's saved process selection with the local guest Sysmon channel"),
    ):
        trial = operations.add_parser(action, help=description, allow_abbrev=False)
        if action == "prepare-study-trial":
            trial.add_argument("cold", help="Private read-only Windows snapshot directory")
        else:
            trial.add_argument("--trial-sha256", action=_Once, required=True, help="Independent preparation digest")
        if action not in ("prepare-study-trial", "verify-study-trial"):
            trial.add_argument("--copy-sha256", action=_Once, required=True, help="Digest from the host trial preparation")
        exporting = action in ("export-guest-prelaunch", "export-guest-trial")
        channel_check = exporting or action in ("compare-guest-prelaunch", "compare-guest-capture")
        if channel_check or action == "verify-guest-preflight":
            if exporting:
                target = "before.evtx" if action == "export-guest-prelaunch" else "trial.evtx"
                trial.add_argument("--archive-directory", type=Path, action=_Once, required=True,
                                   help=f"Existing empty private local directory for {target}")
            if action != "export-guest-prelaunch":
                trial.add_argument("--prelaunch-archive", action=_Once, nargs=2, required=True, metavar=("EVTX", "SHA256"))
            trial.add_argument("--computer", action=_Once, required=True, help="Exact computer name in the export")
        session_review = action in ("verify-export-session", "diagnose-export-session")
        if channel_check or session_review or action == "verify-guest-preflight":
            trial.add_argument("--include-registry-values", action=_Once, nargs=0, help="Include Sysmon event 13")
        if action == "check-guest-account":
            trial.add_argument("--operator-authorized", action=_Once, nargs=0, required=True,
                               help="Confirm permission to check the calling process's Windows account")
            trial.add_argument("--check-fixture-access", action=_Once, nargs=0,
                               help="Check the planned fixture image and private directory under this token")
            trial.add_argument("--check-registry-access", action=_Once, nargs=0,
                               help="Check the 64-bit registry destination without creating the fixture key")
        elif session_review:
            verify = action == "verify-export-session"
            if verify:
                trial.add_argument("--session", action=_Once, nargs=2, required=True, metavar=("DIRECTORY", "SHA256"),
                                   help="Private export directory and independent digest of session.json without a newline")
                trial.add_argument("--handoff-sha256", action=_Once,
                                   help="Independent observer digest, required for version 2 and omitted for version 1")
            else:
                trial.add_argument("--session", action=_Once, type=Path, required=True, metavar="DIRECTORY",
                                   help="Private export directory with a retained prelaunch and no session.json")
                trial.add_argument(
                    "--dispatch-approval", action=_Once, nargs=4,
                    metavar=("DIRECTORY", "CONSUMED_SHA256", "PREFLIGHT_SHA256", "HANDOFF_SHA256"),
                    help="Check site consumption for an interrupted export using independently retained pins",
                )
            trial.add_argument("--prelaunch-receipt-sha256", action=_Once, required=True,
                               help="Retained digest of the original prelaunch line including its final LF")
            trial.add_argument("--trial-receipt-sha256", action=_Once, required=verify,
                               help="Retained digest of the original trial line including its final LF")
        elif action == "verify-guest-preflight":
            trial.add_argument("--account-receipt", action=_Once, nargs=2, required=True, metavar=("JSON", "SHA256"),
                               help="Account receipt including both fixture and registry access checks")
            trial.add_argument("--prelaunch-receipt", action=_Once, nargs=2, required=True, metavar=("JSON", "SHA256"),
                               help="Prelaunch receipt including the running collector observation")
        elif channel_check:
            permission = "read and export" if exporting else "read"
            trial.add_argument("--operator-authorized", action=_Once, nargs=0, required=True,
                               help=f"Confirm permission to {permission} this guest's local Sysmon channel")
            trial.add_argument("--running-collector", action=_Once, nargs=2, required=action != "compare-guest-prelaunch",
                               metavar=("SERVICE", "IMAGE"),
                               help="Check Sysmon or Sysmon64 and its absolute installed executable path")
            if action in ("compare-guest-capture", "export-guest-trial"):
                trial.add_argument("--prelaunch-receipt-sha256", action=_Once, required=True,
                                   help="Digest of the original version 2 guest prelaunch output including its final LF")
            if action == "export-guest-trial":
                trial.add_argument("--dispatch-receipt", action=_Once, nargs=2, metavar=("JSON", "SHA256"),
                                   help="Match a pinned guest dispatch receipt to the original Sysmon process start")
            if action == "compare-guest-capture":
                trial.add_argument("--trial-context", action=_Once, nargs=2, required=True, metavar=("PATH", "SHA256"))
                trial.add_argument("--trial-archive", action=_Once, nargs=2, required=True, metavar=("EVTX", "SHA256"))
        else:
            trial.add_argument("trials", help="Existing private parent of the trial directories")
            trial.add_argument("--deployment", type=Path, action=_Once, required=True, help="Private deployment receipt")
        trial.add_argument("--study-plan", action=_Once, nargs=2, required=True, metavar=("PATH", "SHA256"))
        trial.add_argument("--experiment-id", action=_Once, required=True, help="Planned control or changed ID")
        trial.add_argument("--trial-files", type=Path, action=_Once, nargs=3, required=True,
                           metavar=("APPLICATION", "CONTROL_INVOCATION", "CHANGED_INVOCATION"))
        trial.add_argument("--collector", type=Path, action=_Once, required=True, help="Staged Sysmon executable")
        trial.add_argument("--collector-config", type=Path, action=_Once, required=True, help="Staged Sysmon profile")
    provider = operations.add_parser(
        "verify-inspection-provider", help="Verify QEMU and swtpm executables on Linux without starting them",
        allow_abbrev=False,
    )
    for option in ("--qemu", "--swtpm"):
        provider.add_argument(option, action=_Once, required=True, nargs=2, metavar=("PATH", "SHA256"),
                              help="Canonical executable path and independently retained file digest")
    application = operations.add_parser(
        "inspect-application", help="Check a pinned x64 Windows executable without loading it", allow_abbrev=False,
    )
    application.add_argument("source", type=Path, help="Local copy of the reviewed Windows application")
    application.add_argument("--application-sha256", action=_Once, required=True, help="Independent whole-file digest")
    inputs = operations.add_parser(
        "verify-inputs", help="Verify three read-only files on Linux without launching a guest", allow_abbrev=False,
    )
    plan = operations.add_parser(
        "plan-deployment", help="Bind staged inputs to a disconnected Windows machine profile", allow_abbrev=False,
    )
    plan.add_argument("--vm-uuid", action=_Once, required=True, help="Canonical, nonzero machine UUID")
    plan.add_argument("--machine", action=_Once, required=True, help="Exact QEMU pc-q35 major.minor machine type")
    plan.add_argument("--vcpus", type=int, action=_Once, required=True, help="Virtual CPU count")
    plan.add_argument("--memory-mib", type=int, action=_Once, required=True, help="Guest memory in MiB")
    plan.add_argument("--disk-bytes", type=int, action=_Once, required=True, help="Raw disk logical length in bytes")
    verify = operations.add_parser(
        "verify-deployment", help="Recheck all staged inputs against a pinned deployment plan", allow_abbrev=False,
    )
    prepare = operations.add_parser(
        "prepare-install", help="Create blank Windows disk and variable storage without booting", allow_abbrev=False,
    )
    prepare.add_argument("destination", help="New machine directory under a private parent")
    claimed = operations.add_parser(
        "verify-claimed-restore", help="Check a consumed Windows copy after a paused inspection", allow_abbrev=False,
    )
    review = operations.add_parser(
        "verify-paused-inspection", allow_abbrev=False,
        help="Check a closed Windows inspection journal against independent pins without touching the guest",
    )
    review.add_argument("source", help="Private directory containing the four completed inspection records")
    review.add_argument("--result-sha256", action=_Once, required=True,
                        help="Independent result digest from the confirmed controller return")
    supervision = operations.add_parser(
        "verify-supervised-inspection", allow_abbrev=False,
        help="Reconcile a closed Linux supervisor's decisions and observations with the Windows controller journal",
    )
    supervision.add_argument("source", help="Private controller journal directory")
    supervision.add_argument("--supervisor-journal", action=_Once, required=True,
                             help="Separate private directory of supervisor decisions")
    supervision.add_argument("--observation-journal", action=_Once, required=True,
                             help="Separate private directory of Linux process observations")
    supervision.add_argument("--deployment", type=Path, action=_Once, required=True,
                             help="Private plan-deployment receipt")
    supervision.add_argument("--pins", action=_Once, nargs=2, required=True, metavar=("PATH", "SHA256"),
                             help="Independent private supervision inputs and trusted digest")
    diagnosis = operations.add_parser(
        "diagnose-paused-inspection", allow_abbrev=False,
        help="List consistent records in a stopped Windows inspection journal without confirming the outcome",
    )
    diagnosis.add_argument("source", help="Private journal directory after the controller has stopped")
    for command in (review, diagnosis):
        command.add_argument("--provider-sha256", action=_Once,
                             help="Required for v2 through v4 records, from independent verify-inspection-provider output")
        command.add_argument("--trial-sha256", action=_Once,
                             help="Required for trial records, from independent prepare-study-trial output")
        command.add_argument("--inspection-policy-sha256", action=_Once,
                             help="Required for v4 records, from the independently enrolled Linux inspection policy")
    retire = operations.add_parser(
        "retire-claimed-restore", allow_abbrev=False,
        help="Archive a Windows reservation after an unchanged paused inspection and confirmed shutdown",
    )
    compare_claim = operations.add_parser(
        "compare-claimed-restore", allow_abbrev=False,
        help="Compare a stopped Windows copy with its cold baseline while retaining the reservation",
    )
    prepare_replacement = operations.add_parser(
        "prepare-replacement", allow_abbrev=False,
        help="Restore a new copy from a pinned Windows baseline under the original active reservation",
    )
    verify_replacement = operations.add_parser(
        "verify-replacement", allow_abbrev=False,
        help="Recheck a replacement and the reserved Windows copy against independent pins",
    )
    verify_replacement.add_argument("--copy-sha256", action=_Once, required=True,
                                    help="Independent copy identity from prepare-replacement")
    for command in (prepare_replacement, verify_replacement):
        command.add_argument("--replacement", action=_Once, required=True, help="Separate private restore directory")
        command.add_argument("--state-sha256", action=_Once, required=True,
                             help="Consumed state digest retained from compare-claimed-restore")
    comparisons = compare_claim, prepare_replacement, verify_replacement
    for command in comparisons:
        command.add_argument("--baseline", action=_Once, required=True, help="Private read-only cold snapshot directory")
    for command in (retire, *comparisons):
        command.add_argument("--registry", type=Path, action=_Once, required=True, help="Shared private Windows reservation root")
        command.add_argument("--confirm-processes-retired", action=_Once, nargs=0, required=True,
                             help="Confirm independent verification that QEMU and swtpm have exited")
    for command in (review, diagnosis, retire, *comparisons):
        command.add_argument("--claim-sha256", action=_Once, required=True, help="Independent digest of the original provider claim")
    for command in (claimed, retire, *comparisons):
        command.add_argument("source", help="Powered-off, previously claimed restore directory")
    for command in (claimed, retire, *comparisons, review, diagnosis):
        command.add_argument("--run-id", action=_Once, required=True, help="Independently recorded claim run ID")
        command.add_argument("--snapshot-sha256", action=_Once, required=True, help="Independently retained v2 snapshot digest")
    for command in (verify, prepare, claimed, retire, *comparisons, review, diagnosis, observation):
        command.add_argument("--deployment", type=Path, action=_Once, required=True, help="Private plan-deployment receipt")
        command.add_argument("--deployment-sha256", action=_Once, required=True, help="Independently retained deployment digest")
    for option, description in _WINDOWS_INPUTS.items():
        for command in (inputs, plan):
            command.add_argument(option, required=True, action=_Once, nargs=2, metavar=("PATH", "SHA256"), help=description)
        for command in (verify, prepare):
            command.add_argument(option, required=True, action=_Once, metavar="PATH", help=description)

    for action, help_text in (
        ("inspect-state", "Fingerprint a powered-off machine before copying its state"),
        ("capture-snapshot", "Copy powered-off state into a new read-only snapshot"),
        ("restore-snapshot", "Create an independent writable copy of a pinned snapshot"),
        ("verify-snapshot", "Check the snapshot or a fresh restore against its pin"),
    ):
        snapshot = operations.add_parser(action, help=help_text, allow_abbrev=False)
        snapshot.add_argument("source", help="Private directory containing disk, UEFI variables and TPM state")
        if action in ("capture-snapshot", "restore-snapshot"):
            snapshot.add_argument("destination", help="New directory under a private parent")
        if action == "verify-snapshot":
            snapshot.add_argument("--restored", action=_Once, nargs=0, help="Expect a fresh writable restore")
        if action in ("inspect-state", "verify-snapshot"):
            snapshot.add_argument("--inspect-gpt", action=_Once, nargs=0, help="Check mirrored partition tables with a pinned deployment")
        if action == "capture-snapshot":
            snapshot.add_argument("--require-state-sha256", action=_Once,
                                  help="Require the reviewed inspect-state digest before copying with a pinned deployment")
        snapshot.add_argument("--deployment", type=Path, action=_Once, required=action == "inspect-state",
                              help="Pinned plan-deployment receipt for version 2 snapshots")
        snapshot.add_argument("--deployment-sha256", action=_Once, required=True, help="Reviewed machine binding")
        if action in ("restore-snapshot", "verify-snapshot"):
            snapshot.add_argument("--snapshot-sha256", action=_Once, required=True, help="Independently retained snapshot digest")

    application = commands.add_parser("application", help="Inspect, retain and provision reviewed Linux applications")
    intake = application.add_subparsers(dest="action", required=True)
    host = intake.add_parser("check-host", help="Check local prerequisites without starting a guest", allow_abbrev=False)
    host.add_argument("--guests", type=int, action="append", help="Required concurrent guest capacity (default 1)")
    host.add_argument("--qemu-version", action="append", help="Check a reviewed QEMU version with --qemu-sha256")
    host.add_argument("--qemu-sha256", action="append", help="Expected SHA-256 of the trusted QEMU executable")
    capacity = intake.add_parser("capacity", help="Estimate shared guest capacity without preparing or starting VMs",
                                 allow_abbrev=False)
    capacity.add_argument("--runs", type=Path, action="append", help="Include a private guest journal filesystem")
    inspect = intake.add_parser("inspect", help="Identify a bounded x86-64 ELF file")
    inspect.add_argument("source", type=Path)
    retain = intake.add_parser("import", help="Store a digest-pinned application privately on Linux", allow_abbrev=False)
    retain.add_argument("source", type=Path)
    check = intake.add_parser("verify", help="Verify a stored application on Linux", allow_abbrev=False)
    plan = intake.add_parser("plan", help="Prepare a diskless guest manifest without starting a VM", allow_abbrev=False)
    guest = intake.add_parser("run", help="Run one reviewed static executable only inside a disposable KVM guest",
                              allow_abbrev=False)
    guest.add_argument("--plan-sha256", required=True, action="append", help="Reviewed plan digest")
    guest.add_argument("--authorize-guest", required=True, action="count", help="Authorize this one isolated VM launch")
    shared_plan = intake.add_parser("plan-shared", help="Review a private service group", allow_abbrev=False)
    shared_run = intake.add_parser("run-shared", help="Run an approved private service group", allow_abbrev=False)
    for operation in (shared_plan, shared_run):
        operation.add_argument("enrollment", type=Path)
        operation.add_argument("--store", type=Path, required=True, action="append")
    shared_run.add_argument("--private-key", type=Path, required=True, action="append")
    shared_run.add_argument("--plan-sha256", required=True, action="append")
    shared_run.add_argument("--authorize-guests", required=True, action="count")
    roster = intake.add_parser("verify-shared", help="Verify admitted guest journals against a saved group plan",
                               allow_abbrev=False)
    recovery = intake.add_parser("recover-shared", help="Recover an admitted session across private run roots",
                                 allow_abbrev=False)
    for operation in (roster, recovery):
        operation.add_argument("plan", type=Path, help="Saved JSON output of plan-shared")
        operation.add_argument("--plan-sha256", required=True, action="append")
    recovery.add_argument("--session", required=True, action="append")
    recovery.add_argument("--member", required=True, action="append", nargs=2, metavar=("RUN_ROOT", "RUN_ID"))
    roster.add_argument("--member", required=True, action="append", nargs=2, metavar=("RUN_DIRECTORY", "RECEIPT_SHA256"))
    verified = intake.add_parser("verify-run", help="Check a completed guest run against a trusted receipt digest",
                                 allow_abbrev=False)
    export = intake.add_parser("export-trace", help="Seal a verified guest trace for comparison", allow_abbrev=False)
    for operation in (verified, export):
        operation.add_argument("directory", type=Path, help="Private directory for the completed run")
        operation.add_argument("--receipt-sha256", action="append", required=True, help="Previously retained receipt digest")
    export.add_argument("evidence", type=Path, help="Separate private evidence root")
    recover = intake.add_parser("recover", help="Reconcile an interrupted run without starting a guest", allow_abbrev=False)
    recover.add_argument("runs", type=Path, help="Private run root from the guest profile")
    recover.add_argument("--idle-incident-sha256", action="append", help="Confirm an independently verified idle incident")
    groups = intake.add_parser("recover-groups", help="Reconcile independent witnessed sessions", allow_abbrev=False)
    groups.add_argument("inventory", type=Path, help="Private recovery inventory")
    groups.add_argument("--sha256", required=True, action="append", help="Reviewed digest of exact inventory bytes")
    groups.add_argument("--group-timeout", type=int, action="append", metavar="SECONDS",
                        help="Limit each inventory read or session (default 30 seconds)")
    for operation in (recover, recovery, groups):
        operation.add_argument("--timeout", type=int, action="append", metavar="SECONDS",
                               help="Total recovery deadline (default 120 seconds)")
    archive = intake.add_parser("backup-runs", help="Archive pinned, retired guest journals", allow_abbrev=False)
    archive.add_argument("backup", type=Path, help="New directory on independent backup storage")
    archive.add_argument("--run", required=True, action="append", nargs=2, metavar=("DIRECTORY", "RECEIPT_SHA256"))
    archive.add_argument("--plan", action="append", nargs=2, metavar=("PREVIEW", "PLAN_SHA256"))
    for action, help_text in (("verify-backup", "Check all backup evidence and group memberships"),
                              ("replicate-backup", "Copy a verified backup to independent storage"),
                              ("restore-backup", "Restore verified journals to fresh witnessed storage")):
        operation = intake.add_parser(action, help=help_text, allow_abbrev=False)
        operation.add_argument("backup", type=Path, help="Private backup directory")
        if action == "restore-backup":
            operation.add_argument("destination", type=Path, help="New replacement tree or matching interrupted restore")
        if action == "replicate-backup":
            operation.add_argument("destination", type=Path, help="New replica or matching verified copy")
        else:
            operation.add_argument("--replica", type=Path, action="append",
                                   help="Additional backup to audit or try in order (repeat up to 15 times)")
        operation.add_argument("--sha256", required=True, action="append", help="Previously retained backup digest")
        operation.add_argument("--source-timeout", type=int, action="append", metavar="SECONDS",
                               help="Limit each read or placement check (default 10 seconds)")
        operation.add_argument("--timeout", type=int, action="append", metavar="SECONDS",
                               help="Total backup operation deadline (default 120 seconds)")
    for action, description in (
        ("enroll-storage", "Bind a run root to CHAMELEON_STORAGE_STATE on a separate volume"),
        ("storage-health", "Probe both enrolled filesystems without clearing quarantine"),
        ("begin-repair", "Block admission and record intent before external filesystem repair"),
        ("finish-repair", "Check the repaired volume before explicit journal recovery"),
    ):
        storage = intake.add_parser(action, help=description, allow_abbrev=False)
        storage.add_argument("runs", type=Path, help="Private run root from the guest profile")
        if action == "finish-repair":
            storage.add_argument("--repair-sha256", required=True, action="append", help="Pinned begin-repair digest")
    for operation in (plan, guest):
        operation.add_argument("--world", choices=APPLICATION_WORLDS, action="append",
                               help="Select a zero-NIC application world. Omit for legacy Blackout.")
        operation.add_argument("--profile", type=Path, required=True, action="append", help="Private approved guest profile")
    for operation in (retain, check, plan, guest):
        operation.add_argument("--store", type=Path, action="append", required=True, help="Existing private directory")
        operation.add_argument("--sha256", action="append", required=True, help="Expected application SHA-256")

    demo = commands.add_parser("demo", help="Create synthetic teaching data without running a guest")
    tutorial = demo.add_subparsers(dest="action", required=True).add_parser(
        "comparison", help="Build five synthetic evidence bundles and verify a differential report",
    )
    tutorial.add_argument("destination", type=Path, help="New directory under a private parent")

    world = commands.add_parser("world", help="Validate a world document")
    actions = world.add_subparsers(dest="action", required=True)
    validate = actions.add_parser("validate", help="Print the effective settings and SHA-256")
    validate.add_argument("config", type=Path, help="Path to a versioned JSON world")
    export = actions.add_parser("export", help="Print a standalone effective world document for sharing")
    export.add_argument("config", type=Path, help="Path to a versioned JSON world")
    compile_world = actions.add_parser("compile", help="Print a deterministic simulator configuration export")
    compile_world.add_argument("config", type=Path, help="Path to a versioned JSON world")

    network = commands.add_parser("network", help="Validate a multi-VM simulation environment")
    network_actions = network.add_subparsers(dest="action", required=True)
    validate_network = network_actions.add_parser("validate", help="Print the effective topology and SHA-256")
    validate_network.add_argument("config", type=Path, help="Path to a versioned JSON network environment")
    check_adapter = network_actions.add_parser("check-adapter", help="Check whether an adapter implements the topology")
    check_adapter.add_argument("config", type=Path, help="Path to a versioned JSON network environment")
    check_adapter.add_argument("--adapter", required=True, choices=("qemu-ethernet", "qemu-dns"))
    broker_demo = network_actions.add_parser("demo-broker", help="Run the concurrent UDP fixture on local Unix sockets")
    broker_demo.add_argument("config", metavar="TOPOLOGY", type=Path, help="Path to the reviewed UDP peer topology JSON")
    broker_demo.add_argument("--instances", metavar="COUNT", type=int, default=2, help="Independent fixture instances (2 to 32, default 2)")
    verify_demo = network_actions.add_parser("verify-broker-demo", help="Verify or inspect a saved local broker demonstration")
    verify_demo.add_argument("packet", type=Path, help="Path to the saved demonstration JSON")
    verify_demo.add_argument("--instance", help="Environment ID, such as alpha, beta or instance-03")
    verify_demo.add_argument("--outcome", help="Exchange outcome from the verified report")
    network_actions.add_parser("demo-broker-isolation", help="Record fixed isolation controls on local Unix socketpairs")
    verify_isolation = network_actions.add_parser(
        "verify-broker-isolation", help="Replay a saved local broker isolation packet", allow_abbrev=False,
    )
    verify_isolation.add_argument("packet", type=Path, help="Path to the saved isolation packet JSON")
    verify_isolation.add_argument("--packet-sha256", action="append", help="Previously recorded SHA-256 of the packet bytes")
    enterprise_demo = network_actions.add_parser("demo-enterprise", help="Exercise shared services and peer policy on private Unix sockets")
    enterprise_demo.add_argument("config", metavar="TOPOLOGY", type=Path, help="Path to the reviewed enterprise topology JSON")
    enterprise_demo.add_argument("--instances", metavar="COUNT", type=int, default=2,
                                 help="Independent enterprise instances (2 to 32, default 2)")
    verify_enterprise = network_actions.add_parser("verify-enterprise-demo", help="Verify a saved enterprise demonstration packet")
    verify_enterprise.add_argument("packet", type=Path, help="Path to the saved enterprise packet JSON")
    verify_enterprise.add_argument("--packet-sha256", help="Previously recorded SHA-256 of the packet bytes")
    network_actions.add_parser("check-kvm", help="Check access to the Linux KVM system API without creating a VM")
    network_actions.add_parser("check-unix-diag", help="Check Linux socket diagnostic prerequisites without opening a socket")
    check_transports = network_actions.add_parser(
        "check-native-transports", help="Exercise native Linux transport permissions using owned local resources",
    )
    check_transports.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the current lab scope")
    check_transports.add_argument("--timeout", type=int, default=10, help="Operation deadline in seconds")
    init_native_state = network_actions.add_parser("init-native-state", help="Initialize one private native QEMU batch journal")
    init_native_state.add_argument("root", help="New absolute Linux state directory beneath an existing trusted parent")
    init_native_state.add_argument("--deployment-sha256", required=True, help="Enrolled deployment SHA-256")
    init_native_state.add_argument(
        "--member", required=True, action="append", nargs=3, metavar=("INSTANCE", "MACHINE", "DOMAIN_UUID"),
        help="One enrolled machine and its domain UUID. Repeat for each member.",
    )
    init_native_state.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
    native_run_status = network_actions.add_parser("status-native-run", help="Inspect an enrolled native QEMU run journal")
    native_run_status.add_argument("--lab", required=True, type=Path, help="Original protected native deployment enrollment JSON")
    native_run_status.add_argument(
        "--profile", required=True, choices=("udp-probe", "udp-probe-batch", "dns-frontend-study", "isolation-study"),
        help="Type of the enrolled native probe or study",
    )
    native_run_status.add_argument("--topology", type=Path, help="Original topology document for the single UDP probe")
    native_run_status.add_argument("--run", dest="run_id", help="Select an exact retained run ID")
    native_run_status.add_argument("--rollback-interrupted-write", action="store_true", help="Permit SQLite to roll back a verified interrupted journal write")
    native_run_status.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
    verify_udp_probe = network_actions.add_parser("verify-udp-probe", help="Verify retained UDP probe captures offline")
    verify_udp_probe.add_argument("config", type=Path, help="Path to the probe's network environment JSON")
    verify_udp_probe.add_argument("--enrollment", required=True, type=Path, help="Independent adapter enrollment JSON")
    verify_udp_probe.add_argument("--sender-console", required=True, type=Path, help="Stopped sender console bytes")
    verify_udp_probe.add_argument("--receiver-console", required=True, type=Path, help="Stopped receiver console bytes")
    verify_udp_probe.add_argument("--broker-trace", required=True, type=Path, help="Canonical broker trace JSONL")
    enroll_udp_probe = network_actions.add_parser("enroll-udp-probe", help="Print the private native UDP deployment JSON")
    enroll_udp_probe.add_argument("config", metavar="TOPOLOGY", type=Path, help="Path to the probe's network environment JSON")
    enroll_udp_probe.add_argument("--recipe", required=True, type=Path, help="Protected native UDP enrollment recipe")
    enroll_udp_probe.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
    enroll_udp_probe.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Enrollment deadline in seconds")
    enroll_udp_batch = network_actions.add_parser("enroll-udp-probe-batch", help="Print the private native UDP batch enrollment JSON")
    enroll_udp_batch.add_argument("--recipe", required=True, type=Path, help="Protected native UDP batch enrollment recipe")
    enroll_udp_batch.add_argument("--images", type=Path, metavar="COMPLETE_JSON", help="Protected build manifest (requires --images-sha256)")
    enroll_udp_batch.add_argument("--images-sha256", metavar="SHA256", help="SHA-256 of the reviewed build manifest (requires --images)")
    enroll_udp_batch.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
    enroll_udp_batch.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Enrollment deadline in seconds")
    check_udp_probe = network_actions.add_parser("check-udp-probe", help="Check native UDP probe readiness without starting guests")
    qualify_udp_probe = network_actions.add_parser("qualify-udp-probe", help="Run the enrolled native UDP peer fixture")
    recover_udp_probe = network_actions.add_parser("recover-udp-probe", help="Retire an enrolled native UDP probe run")
    resume_udp_probe_publication = network_actions.add_parser(
        "resume-udp-probe-publication", help="Complete publication of a retired UDP probe packet",
    )
    for operation in (check_udp_probe, qualify_udp_probe, recover_udp_probe, resume_udp_probe_publication):
        operation.add_argument("config", type=Path, help="Path to the probe's network environment JSON")
        operation.add_argument("--lab", required=True, type=Path, help="Private native UDP deployment enrollment JSON")
        operation.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the enrolled deployment")
    for operation in (qualify_udp_probe, recover_udp_probe):
        operation.add_argument("--cleanup-timeout", type=int, default=30, help="Independent cleanup budget in seconds")
    check_udp_probe.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Readiness deadline in seconds")
    qualify_udp_probe.add_argument("--output", required=True, type=Path, help="Existing private evidence directory")
    qualify_udp_probe.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Probe deadline in seconds")
    enrollment_pin = {"metavar": "SHA256", "help": "Require the enrollment digest reported by readiness"}
    qualify_udp_probe.add_argument("--enrollment-sha256", **enrollment_pin)
    recover_udp_probe.add_argument("run_id", help="Original run ID as 32 lowercase hexadecimal characters")
    resume_udp_probe_publication.add_argument("run_id", help="Original run ID as 32 lowercase hexadecimal characters")
    resume_udp_probe_publication.add_argument("--output", required=True, type=Path, help="Original private evidence root directory")
    resume_udp_probe_publication.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Publication deadline in seconds")
    verify_udp_packet = network_actions.add_parser("verify-udp-probe-packet", help="Verify a completed managed UDP probe packet")
    verify_udp_packet.add_argument("packet", type=Path, help="Completed probe packet directory")
    for action, description in (
        ("check", "Check native UDP batch readiness without starting guests"),
        ("qualify", "Run the enrolled native UDP batch and retain its packet"),
        ("qualify-paused", "Check the whole enrolled UDP batch while paused and retire it"),
        ("recover", "Retire the original native UDP batch"),
    ):
        command = "qualify-udp-probe-batch-paused" if action == "qualify-paused" else f"{action}-udp-probe-batch"
        operation = network_actions.add_parser(command, help=description)
        operation.add_argument("--lab", required=True, type=Path, help="Private native UDP batch enrollment JSON")
        operation.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
        if action in ("qualify", "qualify-paused"):
            operation.add_argument("--enrollment-sha256", **enrollment_pin)
        if action != "recover":
            operation.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Operation deadline in seconds")
        if action != "check":
            operation.add_argument("--cleanup-timeout", type=int, default=30, help="Independent cleanup budget in seconds")
        if action == "qualify":
            operation.add_argument("--output", required=True, type=Path, help="Existing private evidence directory")
            _workload_options(operation)
        if action == "recover":
            operation.add_argument("run_id", help="Original run ID as 32 lowercase hexadecimal characters")
    show_paused_udp_batch = network_actions.add_parser(
        "show-udp-probe-batch-paused", help="Read a retired UDP batch admission report",
    )
    show_paused_udp_batch.add_argument("run_id", help="Original run ID as 32 lowercase hexadecimal characters")
    show_paused_udp_batch.add_argument("--lab", required=True, type=Path, help="Private native UDP batch enrollment JSON")
    show_paused_udp_batch.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
    resume_udp_batch_publication = network_actions.add_parser(
        "resume-udp-probe-batch-publication", help="Complete publication of a retired UDP batch packet",
    )
    resume_udp_batch_publication.add_argument("run_id", help="Original run ID as 32 lowercase hexadecimal characters")
    resume_udp_batch_publication.add_argument("--lab", required=True, type=Path, help="Original protected UDP batch enrollment JSON")
    resume_udp_batch_publication.add_argument("--output", required=True, type=Path, help="Original private evidence root directory")
    resume_udp_batch_publication.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
    resume_udp_batch_publication.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Publication deadline in seconds")
    verify_udp_batch_packet = network_actions.add_parser(
        "verify-udp-probe-batch-packet", help="Verify a completed native UDP batch packet",
    )
    verify_udp_batch_packet.add_argument("packet", type=Path, help="Completed batch packet directory")
    verify_udp_batch_packet.add_argument("--manifest-sha256", help="Previously recorded SHA-256 of the complete marker")

    enroll_dns_study = network_actions.add_parser("enroll-dns-frontend-study", help="Print the protected native DNS enrollment")
    enroll_dns_study.add_argument("--recipe", required=True, type=Path, help="Protected native DNS study recipe")
    enroll_dns_study.add_argument("--images", type=Path, metavar="COMPLETE_JSON", help="Protected build manifest (requires --images-sha256)")
    enroll_dns_study.add_argument("--images-sha256", metavar="SHA256", help="SHA-256 of the reviewed build manifest (requires --images)")
    enroll_dns_study.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
    enroll_dns_study.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Enrollment deadline in seconds")
    for action, description in (
        ("check", "Check native DNS study readiness without starting guests"),
        ("qualify", "Run the enrolled native DNS study and retain its packet"),
        ("qualify-paused", "Check the whole enrolled DNS study while paused and retire it"),
        ("recover", "Retire the original native DNS study"),
    ):
        command = "qualify-dns-frontend-study-paused" if action == "qualify-paused" else f"{action}-dns-frontend-study"
        operation = network_actions.add_parser(command, help=description)
        operation.add_argument("--lab", required=True, type=Path, help="Protected native DNS study enrollment JSON")
        operation.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
        if action in ("qualify", "qualify-paused"):
            operation.add_argument("--enrollment-sha256", **enrollment_pin)
        if action != "recover":
            operation.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Operation deadline in seconds")
        if action != "check":
            operation.add_argument("--cleanup-timeout", type=int, default=30, help="Independent cleanup budget in seconds")
        if action == "qualify":
            operation.add_argument("--output", required=True, type=Path, help="Existing private evidence directory")
        if action == "recover":
            operation.add_argument("run_id", help="Original run ID as 32 lowercase hexadecimal characters")
    show_paused_dns = network_actions.add_parser("show-dns-frontend-study-paused", help="Read a retired DNS admission report")
    show_paused_dns.add_argument("run_id", help="Original run ID as 32 lowercase hexadecimal characters")
    show_paused_dns.add_argument("--lab", required=True, type=Path, help="Protected native DNS study enrollment JSON")
    show_paused_dns.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
    resume_dns_publication = network_actions.add_parser(
        "resume-dns-frontend-study-publication", help="Complete publication of a retired DNS study packet",
    )
    resume_dns_publication.add_argument("run_id", help="Original run ID as 32 lowercase hexadecimal characters")
    resume_dns_publication.add_argument("--lab", required=True, type=Path, help="Protected native DNS study enrollment JSON")
    resume_dns_publication.add_argument("--output", required=True, type=Path, help="Original private evidence root directory")
    resume_dns_publication.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
    resume_dns_publication.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Publication deadline in seconds")
    resume_dns_publication.add_argument("--legacy-manifest-sha256", metavar="SHA256",
                                        help="Original manifest digest for a legacy DNS publication receipt")
    verify_dns_study = network_actions.add_parser("verify-dns-frontend-study", help="Verify a completed native DNS study packet")
    verify_dns_study.add_argument("packet", type=Path, help="Completed DNS study packet directory")
    inspect_dns_study = network_actions.add_parser("inspect-dns-frontend-study", help="Read original verified DNS study bytes")
    inspect_dns_study.add_argument("packet", type=Path, help="Completed DNS study packet directory")
    inspect_dns_study.add_argument("--manifest-sha256", required=True, help="Manifest digest from the verified report")
    inspect_dns_study.add_argument("--instance", required=True, help="Enrolled environment instance ID")
    inspect_dns_study.add_argument("--machine", required=True, help="Enrolled machine ID")
    inspect_dns_study.add_argument("--kind", required=True, choices=("broker", "console"), help="Original broker row or guest receipt")
    enroll_isolation = network_actions.add_parser("enroll-isolation-study", help="Observe and print the protected isolation lab enrollment")
    enroll_isolation.add_argument("--recipe", required=True, type=Path, help="Protected isolation study recipe")
    enroll_isolation.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
    enroll_isolation.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Enrollment deadline in seconds")
    for action, description in (
        ("check", "Check native isolation study readiness without starting guests"),
        ("qualify", "Run the fixed native isolation study and retain its packet"),
        ("qualify-paused", "Check all enrolled isolation guests while paused and retire them"),
        ("recover", "Retire the original native isolation study"),
    ):
        command = "qualify-isolation-study-paused" if action == "qualify-paused" else f"{action}-isolation-study"
        operation = network_actions.add_parser(command, help=description)
        operation.add_argument("--lab", required=True, type=Path, help="Protected native isolation study enrollment JSON")
        operation.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
        if action in ("qualify", "qualify-paused"):
            operation.add_argument("--enrollment-sha256", **enrollment_pin)
        if action != "recover":
            operation.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Operation deadline in seconds")
        if action != "check":
            operation.add_argument("--cleanup-timeout", type=int, default=30, help="Independent cleanup budget in seconds")
        if action == "qualify":
            operation.add_argument("--output", required=True, type=Path, help="Existing private evidence directory")
            _workload_options(operation)
        if action == "recover":
            operation.add_argument("run_id", help="Original run ID as 32 lowercase hexadecimal characters")
    show_paused_isolation = network_actions.add_parser("show-isolation-study-paused", help="Read a retired isolation admission report")
    show_paused_isolation.add_argument("run_id", help="Original run ID as 32 lowercase hexadecimal characters")
    show_paused_isolation.add_argument("--lab", required=True, type=Path, help="Original protected isolation study enrollment JSON")
    show_paused_isolation.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
    resume_isolation_publication = network_actions.add_parser(
        "resume-isolation-study-publication", help="Complete publication of a retired isolation study packet",
    )
    resume_isolation_publication.add_argument("run_id", help="Original run ID as 32 lowercase hexadecimal characters")
    resume_isolation_publication.add_argument("--lab", required=True, type=Path, help="Original protected isolation study enrollment JSON")
    resume_isolation_publication.add_argument("--output", required=True, type=Path, help="Original private evidence root directory")
    resume_isolation_publication.add_argument("--operator-authorized", action="store_true", help="Confirm authority over the deployment")
    resume_isolation_publication.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECONDS, help="Publication deadline in seconds")
    verify_isolation_study = network_actions.add_parser("verify-isolation-study", help="Verify a completed native isolation study packet")
    verify_isolation_study.add_argument("packet", type=Path, help="Completed isolation study packet directory")
    verify_isolation_study.add_argument("--manifest-sha256", help="Previously recorded SHA-256 of the complete marker")
    inspect_isolation_study = network_actions.add_parser("inspect-isolation-study", help="Read original verified isolation study bytes")
    inspect_isolation_study.add_argument("packet", type=Path, help="Completed isolation study packet directory")
    inspect_isolation_study.add_argument("--manifest-sha256", required=True, help="Manifest digest from the verified report")
    inspect_isolation_study.add_argument("--kind", required=True, choices=("broker", "console", "workload"), help="Record to inspect")
    inspect_isolation_study.add_argument("--instance", help="Enrolled environment instance ID for broker and console records")
    inspect_isolation_study.add_argument("--case", help="Reported control case for a broker record")
    inspect_isolation_study.add_argument("--role", choices=("sender", "receiver", "witness"), help="Enrolled role for a console record")
    inspect_isolation_study.add_argument("--phase", choices=("routes", "started", "success", "startup-prefix"),
                                         help="Reported phase for a console record")
    packet_storage = network_actions.add_parser("measure-packet-storage", help="Measure the current Linux allocation of a verified native packet")
    packet_storage.add_argument("packet", type=Path, help="Completed native network packet directory")
    packet_storage.add_argument("--kind", required=True, choices=("udp-probe", "udp-batch", "dns-study", "isolation-study"))
    packet_storage.add_argument("--manifest-sha256", required=True, help="Previously recorded SHA-256 of the complete marker")
    workloads = network_actions.add_parser("compare-workloads", help="Verify and compare repeated native cgroup measurements")
    workloads.add_argument("--kind", required=True, choices=("udp-batch", "isolation-study"))
    workloads.add_argument("--require-leaf-memory-bytes", action="append", metavar="BYTES",
                           help="Require this exact finite leaf memory.max in every verified workload")
    workloads.add_argument(
        "--require-observer-namespaces", action="store_true",
        help="Require matching recorded PID and time namespaces for every measured packet",
    )
    workloads.add_argument("--include-storage", action="store_true", help="Also measure current packet allocation on Linux")
    workloads.add_argument("--packet", required=True, nargs=2, action="append", metavar=("DIRECTORY", "MANIFEST_SHA256"),
                           help="A completed packet and its recorded digest, repeated once per run")

    preflight = commands.add_parser("preflight", help="Inspect one dedicated Blackout VM without changing it")
    preflight.add_argument("binding", type=Path, help="Path to the operator's JSON lab binding")
    preflight_mode = preflight.add_mutually_exclusive_group()
    preflight_mode.add_argument("--paused", action="store_true", help="Inspect an already-paused Blackout domain")
    preflight_mode.add_argument("--storage-policy", type=Path, help="Also verify the enrolled offline QCOW2 file")

    paired = commands.add_parser("paired", help="Inspect and operate an enrolled connected lab")
    paired_actions = paired.add_subparsers(dest="action", required=True)
    paired_prepare_link = paired_actions.add_parser("prepare-link", help="Sample enrollment identities in a prepared namespace")
    paired_prepare_link.add_argument("--recipe", required=True, type=Path, help="Protected recipe with the bridge and reviewed endpoints")
    paired_prepare_link.add_argument("--operator-authorized", action="store_true", help="Confirm authority for the dedicated namespace queries")
    paired_prepare_provider = paired_actions.add_parser("prepare-provider", help="Observe an already prepared provider and its log mounts")
    paired_prepare_provider.add_argument("--recipe", required=True, type=Path, help="Protected reviewed provider and log-mount recipe")
    paired_prepare_provider.add_argument("--operator-authorized", action="store_true", help="Confirm authority for the local endpoint checks")
    paired_assemble = paired_actions.add_parser("assemble-lab", help="Assemble and validate a paired lab from protected input files")
    paired_assemble.add_argument("--recipe", required=True, type=Path, help="Protected lab assembly recipe and sidecar references")
    paired_render_link = paired_actions.add_parser("render-link", help="Render offline firewall or image policy JSON")
    paired_render_link.add_argument("--enrollment", required=True, type=Path, help="Private paired topology and sysfs view JSON")
    paired_render_link.add_argument("--format", required=True, choices=("nftables", "image-policy"), help="JSON format to write to stdout")
    paired_render_baseline = paired_actions.add_parser("render-baseline", help="Render a blank domain template for one paired role")
    paired_prepare_baseline = paired_actions.add_parser("prepare-baseline", help="Derive role pins from saved XML and an offline disk")
    for baseline in (paired_render_baseline, paired_prepare_baseline):
        selection = baseline.add_mutually_exclusive_group(required=True)
        selection.add_argument("--enrollment", type=Path, help="Private paired topology and sysfs view JSON")
        selection.add_argument("--refusal-endpoint", type=Path, help="Protected endpoint JSON for an offline device refusal test")
        baseline.add_argument("--role", choices=("analysis", "simulator"), help="Required only with --enrollment")
        baseline.add_argument("--disk", required=True, help="Absolute canonical QCOW2 path for this role")
    paired_render_baseline.add_argument("--name", required=True, help="Name of the dedicated libvirt domain")
    paired_render_baseline.add_argument("--machine", required=True, help="Exact versioned QEMU Q35 machine type")
    paired_render_baseline.add_argument("--memory-mib", required=True, type=int)
    paired_render_baseline.add_argument("--vcpus", type=int, default=1)
    paired_prepare_baseline.add_argument("--baseline-xml", required=True, type=Path, help="Protected original inactive domain XML")
    paired_prepare_baseline.add_argument("--snapshot-xml", required=True, type=Path, help="Protected original snapshot XML")
    paired_prepare_baseline.add_argument("--snapshot-name", required=True, help="Reviewed powered-off internal snapshot name")
    paired_prepare_baseline.add_argument("--owner-uid", required=True, type=int, help="Expected owner of the enrolled disk")
    paired_prepare_baseline.add_argument("--max-file-bytes", required=True, type=int)
    paired_prepare_baseline.add_argument("--max-virtual-bytes", required=True, type=int)
    device = paired_actions.add_parser(
        "check-device-refusal", allow_abbrev=False,
        help="Capture one powered-off control on a dedicated read-only libvirt endpoint",
    )
    definition = paired_actions.add_parser(
        "render-device-refusal", allow_abbrev=False,
        help="Render private inactive XML for offline review without contacting libvirt",
    )
    for selection in (definition, device):
        selection.add_argument("--baseline", metavar="PATH", required=True, help="Protected clean baseline from prepare-baseline")
        selection.add_argument("--refusal-endpoint", metavar="PATH", required=True, help="Protected disposable endpoint JSON")
        selection.add_argument("--case", required=True, choices=("clean", "disabled-nic", "read-only-share"))
        selection.add_argument("--share", help="Canonical empty 0700 share directory for the read-only-share case only")
    device.add_argument("--operator-authorized", action="store_true", help="Confirm exclusive use of the disposable provider")
    _add_reviewed_provider(device)
    device.add_argument("--socket-id", required=True, metavar="DEVICE:INODE", help="Reviewed read-only provider socket")
    device.add_argument("--domain-sha256", required=True, help="Independent SHA-256 of the current inactive XML")
    device.add_argument("--receipt", metavar="PATH", required=True, help="New private receipt file under a 0700 directory")
    transfers = paired_actions.add_parser("qualify-link-controls", help="Exercise an exclusively held paired link with both guests off")
    transfers.add_argument("--enrollment", required=True, type=Path, help="Private paired topology and sysfs view JSON")
    transfers.add_argument("--operator-authorized", action="store_true", help="Authorize temporary TAP attachments and fixed local controls")
    transfers.add_argument("--exclusive-idle-link", action="store_true", help="Confirm the isolated link is idle and reserved for this check")
    controls = paired_actions.add_parser("verify-link-controls", help="Verify retained paired host transfer controls offline")
    controls.add_argument("--enrollment", required=True, type=Path, help="Original paired link enrollment")
    controls.add_argument("--ruleset", required=True, type=Path, help="Original native nftables listing")
    controls.add_argument("--report", required=True, type=Path, help="Retained paired link control report")
    controls.add_argument("--report-sha256", required=True, help="Independently retained report SHA-256")
    controls.add_argument(
        "--require-transfer-clock", action="store_true", help="Require matching boot and time namespace readings",
    )
    paired_link = paired_actions.add_parser("check-link", help="Inspect the enrolled host network without libvirt")
    paired_link.add_argument("--enrollment", required=True, type=Path, help="Private paired topology and sysfs view JSON")
    paired_link.add_argument("--operator-authorized", action="store_true", help="Confirm authority for the dedicated namespace queries")
    detail = paired_link.add_mutually_exclusive_group()
    detail.add_argument("--include-channels", action="store_true", help="Retain both pairs of TAP channel readings")
    detail.add_argument("--include-observation", action="store_true", help="Retain the entire idle link observation")
    paired_preflight = paired_actions.add_parser("preflight", help="Verify the enrolled provider, link and idle domains")
    paired_preflight.add_argument("--lab", required=True, type=Path, help="Private paired operator enrollment JSON")
    paired_preflight.add_argument("--include-storage", action="store_true", help="Measure both disks and enrolled boot files")
    paired_paused_report = paired_actions.add_parser("show-paused", help="Read a retained successful paused qualification")
    paired_paused_report.add_argument("--state", required=True, type=Path, help="Existing private paired state directory")
    paired_paused_report.add_argument("--run", help="Run UUID as 32 lowercase hex characters (default: latest retained)")
    paired_verify_paused = paired_actions.add_parser("verify-paused", help="Verify a retained qualification against the original lab and report digest")
    paired_verify_paused.add_argument("--lab", required=True, type=Path, help="Protected original paired operator enrollment JSON")
    paired_verify_paused.add_argument("--state", required=True, type=Path, help="Existing private paired state directory")
    paired_verify_paused.add_argument("--run", required=True, help="Run UUID as 32 lowercase hex characters")
    paired_verify_paused.add_argument("--report-sha256", required=True, help="Independently retained paused report SHA-256")
    paired_verify_paused.add_argument(
        "--ruleset", type=Path, help="Match a protected native nftables listing to all three link observations in a version 3 or 4 report",
    )
    paired_verify_paused.add_argument(
        "--link-controls", nargs=4, metavar=("BEFORE", "BEFORE_SHA256", "AFTER", "AFTER_SHA256"),
        help="Verify pinned transfer reports around paused admission with --ruleset and --corroborate-journals",
    )
    paired_verify_paused.add_argument(
        "--require-transfer-clock", action="store_true",
        help="Require both --link-controls reports and paused admission to share a verified host clock",
    )
    add_transfer_requirements(paired_verify_paused)
    paired_verify_paused.add_argument("--corroborate-journals", action="store_true", help="Cross-check the complete paired lifecycle journals")
    paired_startup = paired_actions.add_parser("verify-startup", help="Match sealed simulator startup to both role journals")
    add_qualification_arguments(paired_startup, required=False)
    paired_startup.add_argument(
        "--require-interruption-reference", action="store_true",
        help="Require a completed paired run with the original DNS exchange and matching packet totals",
    )
    paired_startup.add_argument("--lab", required=True, type=Path, help="Protected original paired operator enrollment JSON")
    paired_startup.add_argument("--state", required=True, type=Path, help="Existing private paired state directory")
    paired_startup.add_argument("--run", required=True, help="Recorded run UUID as 32 lowercase hex characters")
    paired_startup.add_argument("--manifest-sha256", required=True, help="Independently retained evidence manifest SHA-256")
    paired_startup.add_argument("--evidence-root", type=Path, help="Private evidence root for separate storage or a backup")
    interruption = paired_actions.add_parser(
        "verify-interruption", allow_abbrev=False, help="Check a pinned interruption receipt against both runs and journals",
    )
    interruption.add_argument(
        "--require-tap-features", action="store_true",
        help="Require verified host TAP observations from before, during and after the interruption",
    )
    interruption.add_argument("--lab", required=True, type=Path, help="Protected original paired operator enrollment JSON")
    interruption.add_argument("--state", required=True, type=Path, help="Existing private paired state directory")
    interruption.add_argument("--receipt", required=True, type=Path, help="Original saved interruption qualification output")
    interruption.add_argument("--receipt-sha256", required=True, help="Independently retained SHA-256 of the receipt bytes")
    interruption.add_argument("--evidence-root", type=Path, help="Private evidence root for separate storage or a backup")
    for action, description in (
        ("run", "Run the reviewed paired network fixture"),
        ("recover", "Recover the paired lab's pending controller record"),
        ("replay", "Replay a sealed paired run in its original deployment"),
        ("qualify-paused", "Check both enrolled guests while paused, then restore their baselines"),
    ):
        operation = paired_actions.add_parser(action, help=description, allow_abbrev=False)
        operation.add_argument("--lab", required=True, type=Path, help="Private paired operator enrollment JSON")
        operation.add_argument("--state", required=True, type=Path, help="Existing private paired state directory")
        if action == "replay":
            operation.add_argument("experiment_id", help="Sealed source UUID as 32 lowercase hex characters")
            operation.add_argument("--manifest-sha256", help="Expected source manifest SHA-256 from the replay plan")
        if action == "qualify-paused":
            operation.add_argument("--operator-authorized", action="store_true", help="Confirm authority to start and restore both enrolled guests")
        if action in ("run", "replay"):
            _controller_option(operation)
            add_qualification_arguments(operation)
            operation.add_argument("--capture-dns", action="store_true", help="Collect scoped IPv4 UDP DNS packets")
            operation.add_argument("--capture-tcp", action="store_true", help="Include TCP control evidence with DNS capture")
            operation.add_argument("--capture-http", action="store_true", help="Collect enrolled simulator HTTP access rows")
            operation.add_argument("--capture-resources", action="store_true", help="Sample the two enrolled host QEMU processes")

    network_smoke = commands.add_parser("network-smoke", help="Operate the reviewed network fixture in an enrolled zero-NIC lab")
    network_smoke_actions = network_smoke.add_subparsers(dest="action", required=True)
    for action, description in (
        ("preflight", "Inspect the enrolled provider, inactive baseline and boot files"),
        ("run", "Run the reviewed network fixture in Blackout"),
        ("recover", "Recover the zero-NIC lab's pending controller record"),
        ("replay", "Replay a sealed network fixture run in its original zero-NIC lab"),
    ):
        operation = network_smoke_actions.add_parser(action, help=description)
        operation.add_argument("--lab", required=True, type=Path, help="Private zero-NIC network smoke enrollment JSON")
        if action != "preflight":
            operation.add_argument("--state", required=True, type=Path, help="Private state directory for this deployment")
        else:
            operation.add_argument("--include-storage", action="store_true", help="Measure the disk and enrolled boot files")
        operation.add_argument("--operator-authorized", required=True, action="store_true",
                               help="Confirm authority over the enrolled deployment")
        if action == "replay":
            operation.add_argument("experiment_id", help="Sealed source UUID as 32 lowercase hex characters")
            operation.add_argument("--manifest-sha256", help="Expected source manifest SHA-256 from the replay plan")
        elif action != "preflight":
            operation.add_argument("--world", required=True, type=Path, help="Reviewed Blackout v1 world JSON")
        if action in ("run", "replay"):
            _controller_option(operation)
        if action == "run":
            operation.add_argument("--capture-resources", action="store_true", help="Sample the enrolled host QEMU process")

    blackout = commands.add_parser("blackout", help="Inspect storage, run or recover an enrolled Blackout fixture")
    blackout_actions = blackout.add_subparsers(dest="action", required=True)
    storage = blackout_actions.add_parser("measure-storage", help="Measure the offline disk and verified boot files")
    storage.add_argument("--lab", required=True, type=Path, help="Private Blackout smoke or quiet enrollment JSON")
    for action, description in (
        ("run", "Run the reviewed Blackout smoke through the controller"),
        ("recover", "Recover the lab's pending controller record"),
    ):
        operation = blackout_actions.add_parser(action, help=description)
        if action == "run":
            _controller_option(operation)
        operation.add_argument("--lab", required=True, type=Path, help="Private operator enrollment JSON")
        operation.add_argument("--state", required=True, type=Path, help="Existing private state directory")
        operation.add_argument("--world", required=True, type=Path, help="Reviewed Blackout v1 world JSON")

    status = commands.add_parser("status", help="Read an existing managed controller journal")
    status.add_argument("state", type=Path, help="Private Blackout or paired controller state directory")
    status.add_argument("--run", metavar="EXPERIMENT_ID", help="Inspect an exact recorded experiment instead of the pending run")
    status.add_argument("--history", action="store_true", help="Include the selected run's recorded phases and error identifiers")

    evidence = commands.add_parser("evidence", help="Verify and inspect local evidence bundles")
    operations = evidence.add_subparsers(dest="action", required=True)
    ingest = operations.add_parser(
        "import-windows-trace", allow_abbrev=False, help="Seal pinned Windows observations for offline comparison",
    )
    ingest.add_argument("root", type=Path, help="Existing private local evidence directory")
    preview = operations.add_parser(
        "preview-windows-import", allow_abbrev=False, help="Check Windows import inputs without writing evidence",
    )
    for operation in (ingest, preview):
        operation.add_argument("context", type=Path, help="Windows observation context including the trace digest")
        operation.add_argument("trace", type=Path, help="Windows JSON Lines trace, Sysmon XML or saved EVTX archive")
        operation.add_argument("--context-sha256", action=_Once, required=True, help="Independent SHA-256 of the context file")
        source = operation.add_mutually_exclusive_group()
        source.add_argument("--select-process", action=_Once, nargs=0,
                            help="Keep only the context process GUID from a mixed Sysmon XML file")
        source.add_argument("--saved-evtx", action=_Once, nargs=0,
                            help="On Windows, select the context process from a pinned local Sysmon archive")
    preview.add_argument("--sequence", action=_Once, type=int, help="Include one observation and its source bytes in base64")
    lookup = operations.add_parser(
        "find-windows-processes", allow_abbrev=False, help="Find Sysmon process starts for a pinned application",
    )
    prelaunch = operations.add_parser(
        "check-windows-prelaunch", allow_abbrev=False, help="Check a saved prelaunch Sysmon archive against a study plan",
    )
    prelaunch.add_argument("trace", type=Path, help="Local saved Sysmon EVTX archive on Windows")
    prelaunch.add_argument("--experiment-id", action=_Once, required=True, help="Planned Windows trial ID")
    lookup.add_argument("trace", type=Path, help="Saved Sysmon XML or EVTX file")
    for operation in (lookup, prelaunch):
        operation.add_argument("--trace-sha256", action=_Once, required=True, help="Whole-file digest of the saved source")
        operation.add_argument("--computer", action=_Once, required=True, help="Expected guest computer name in every record")
        operation.add_argument("--include-registry-values", action=_Once, nargs=0,
                               help="Include Sysmon value writes (ID 13) when querying a saved EVTX archive")
    lookup.add_argument("--saved-evtx", action=_Once, nargs=0, help="On Windows, query a saved Sysmon archive")
    lookup.add_argument("--check-collector-window", action=_Once, nargs=0,
                        help="Count Sysmon collector changes and errors during each candidate in a saved EVTX archive")
    lookup.add_argument("--collector-config-sha256", action=_Once,
                        help="Check the recorded profile at each start with --saved-evtx --check-collector-window")
    lookup.add_argument("--accept-initial-collector-pair", action=_Once, nargs=0,
                        help="Check the initial installation pair with --collector-config-sha256")
    lookup.add_argument("--report-final-profile", action=_Once, nargs=0,
                        help="With --collector-config-sha256, show the recorded profile at the end of the saved query")
    lookup.add_argument("--report-collector-errors", action=_Once, nargs=0,
                        help="With --check-collector-window, summarize Sysmon errors across the entire saved query")
    windows = operations.add_parser(
        "inspect-windows-trace", allow_abbrev=False, help="Inspect a pinned offline Windows JSON Lines trace",
    )
    windows.add_argument("trace", type=Path, help="Single Windows trace file in private storage")
    windows.add_argument("experiment_id", help="Expected experiment UUID as 32 lowercase hex characters")
    windows.add_argument("--trace-sha256", action=_Once, required=True, help="Independently retained SHA-256 of the entire trace")
    windows.add_argument("--sequence", action=_Once, type=int, help="Return one observation and its exact source line in base64")
    verify = operations.add_parser("verify", help="Verify integrity and print the experiment manifest", allow_abbrev=False)
    verify.add_argument("root", type=Path, help="Private evidence root directory")
    verify.add_argument("experiment_id", help="Experiment UUID as 32 lowercase hex characters")
    verify.add_argument("--manifest-sha256", action=_Once, help="Previously recorded digest of the sealed manifest")
    original = verify.add_mutually_exclusive_group()
    original.add_argument(
        "--windows-xml", dest="windows_source", action=_Once, nargs=3, metavar=("CONTEXT", "CONTEXT_SHA256", "XML"),
        help="Reproduce a mixed Sysmon XML selection against the pinned manifest",
    )
    original.add_argument(
        "--windows-evtx", dest="windows_source", action=_Once, nargs=4,
        metavar=("CONTEXT", "CONTEXT_SHA256", "EVTX", "RENDERED_SHA256"),
        help="On Windows, reproduce a saved Sysmon archive selection and check the original rendered XML digest",
    )
    verify.add_argument("--sequence", action=_Once, type=int,
                        help="Locate a Sysmon record in the supplied Windows source and the verified selection")
    review = operations.add_parser(
        "review-windows-observation", allow_abbrev=False,
        help="Review recorded operations of the Windows observation fixture without running it",
    )
    review.add_argument("root", type=Path, help="Private evidence root directory")
    review.add_argument("experiment_id", help="Sealed Sysmon experiment ID")
    review.add_argument("--manifest-sha256", action=_Once, required=True, help="Independent digest of the sealed manifest")
    review.add_argument("--condition", action=_Once, required=True, choices=("control", "changed"))
    study = operations.add_parser(
        "review-windows-study", allow_abbrev=False,
        help="Check repeated controls and changed trials in one pinned Windows comparison",
    )
    study.add_argument("root", type=Path, help="Private evidence root for both cohorts")
    study.add_argument("--comparison", action=_Once, nargs=2, required=True, metavar=("PATH", "SHA256"),
                       help="Saved strict comparison with at least two controls and one changed trial")
    study.add_argument(
        "--trial-evtx", action="append", nargs=5,
        metavar=("ID", "CONTEXT", "CONTEXT_SHA256", "ARCHIVE", "RENDERED_SHA256"),
        help="Reproduce a saved Sysmon archive on Windows. Supply once per trial with --study-plan",
    )
    study.add_argument(
        "--trial-capture", action="append", nargs=8,
        metavar=("ID", "BEFORE_EVTX", "BEFORE_SHA256", "PRELAUNCH_RECEIPT_SHA256",
                 "CAPTURE_JSON", "CAPTURE_SHA256", "TRIAL_SHA256", "COPY_SHA256"),
        help="Reproduce both guest receipts from saved evidence. Supply once per trial with --trial-evtx",
    )
    study.add_argument(
        "--trial-export", action="append", nargs=8,
        metavar=("ID", "DIRECTORY", "SESSION_SHA256", "PRELAUNCH_RECEIPT_SHA256", "TRIAL_RECEIPT_SHA256",
                 "TRIAL_SHA256", "COPY_SHA256", "HANDOFF_SHA256_OR_NONE"),
        help="Reproduce a paired export per trial with --trial-evtx and --trial-preflight. Use none for a v1 session",
    )
    study.add_argument(
        "--trial-approval", action="append", nargs=3, metavar=("ID", "DIRECTORY", "CONSUMED_SHA256"),
        help="Match each dispatched export to both site records and an independently retained consumption digest",
    )
    study.add_argument(
        "--trial-preflight", action="append", nargs=2, metavar=("ID", "SHA256"),
        help="Digest of the offline preflight review including its final LF. Supply per capture or export with --study-collector",
    )
    study.add_argument(
        "--study-collector", type=Path, action=_Once, nargs=2, metavar=("EXE", "PROFILE"),
        help="Reviewed collector and configuration for checking all prepared trial digests",
    )
    for operation in (ingest, preview, study, prelaunch):
        operation.add_argument("--study-plan", action=_Once, nargs=2, required=operation is prelaunch, metavar=("PATH", "SHA256"),
                               help="Require the recorded Windows study plan and its independently retained plan_sha256")
    _study_invocations(study)
    for operation in (review, study):
        operation.add_argument("--user-sid-sha256", action=_Once, required=True,
                               help="SHA-256 of the guest account SID in ASCII without a line ending")
    for operation in (preview, ingest, verify, lookup, review):
        operation.add_argument(
            "--windows-invocation", action=_Once, nargs=2, required=operation is review, metavar=("PATH", "SHA256"),
            help="Check the exact Sysmon start against a private launch record (requires --windows-application)",
        )
    for operation in (preview, ingest, verify, lookup, review, study, prelaunch):
        operation.add_argument(
            "--windows-application", action=_Once, nargs=2, required=operation in (lookup, review, study, prelaunch),
            metavar=("PATH", "SHA256"),
            help="Match Sysmon process creation to a pinned local x64 application (verify also needs --manifest-sha256)",
        )
    for command, label, description in (
        ("process-tree", "process nodes", "Page process lifetimes and parent links from verified events"),
        ("file-activity", "file observations", "Page file operations and their observed process starts"),
    ):
        activity = operations.add_parser(command, help=description)
        activity.add_argument("root", type=Path, help="Private evidence root directory")
        activity.add_argument("experiment_id", metavar="RUN_ID", help="Experiment UUID as 32 lowercase hex characters")
        activity.add_argument("--manifest-sha256", required=True, help="Previously recorded digest of the sealed manifest")
        activity.add_argument("--after", type=int, default=0, help=f"Number of {label} already read (default 0)")
        activity.add_argument("--limit", type=int, default=64, help=f"Maximum {label} to return (1 to 64, default 64)")
    inspect = operations.add_parser("inspect", help="Print one event and its original bytes encoded as base64")
    inspect.add_argument("root", type=Path, help="Private evidence root directory")
    inspect.add_argument("experiment_id", help="Experiment UUID as 32 lowercase hex characters")
    inspect.add_argument("event_id", help="Normalized event identifier")
    inspect.add_argument("--manifest-sha256", help="Previously recorded digest of the sealed manifest")
    inspect_receipt = operations.add_parser("inspect-fixture-receipt", help="Read original bytes for a reviewed fixture receipt")
    inspect_receipt.add_argument("root", type=Path, help="Private evidence root directory")
    inspect_receipt.add_argument("experiment_id", help="Experiment UUID as 32 lowercase hex characters")
    inspect_receipt.add_argument("kind", choices=("dns", "http", "terminal"), help="Fixture receipt kind")
    inspect_receipt.add_argument("--manifest-sha256", required=True, help="Previously recorded digest of the sealed manifest")
    syn_ack = operations.add_parser("inspect-tcp-syn-ack", help="Read the unique SYN-ACK in a verified network smoke handshake")
    syn_ack.add_argument("root", type=Path, help="Private evidence root directory")
    syn_ack.add_argument("experiment_id", help="Experiment UUID as 32 lowercase hex characters")
    syn_ack.add_argument("--manifest-sha256", required=True, help="Previously recorded digest of the sealed manifest")
    console = operations.add_parser(
        "inspect-network-smoke-console", help="Inspect retained analysis console bytes even when no fixture events were recorded",
    )
    console.add_argument("root", type=Path, help="Private evidence root directory")
    console.add_argument("experiment_id", metavar="RUN_ID", help="Experiment UUID as 32 lowercase hex characters")
    console.add_argument("--manifest-sha256", required=True, help="Previously recorded digest of the sealed manifest")
    console.add_argument("--offset", type=int, default=0, help="First byte in the retained console (default 0)")
    console.add_argument("--limit", type=int, default=4096, help="Maximum bytes to return (1 to 32768, default 4096)")
    packets = operations.add_parser(
        "inspect-paired-packets", help="Inspect verified paired TAP records, including frames without a normalized event",
    )
    packets.add_argument("root", type=Path, help="Private evidence root directory")
    packets.add_argument("experiment_id", metavar="RUN_ID", help="Experiment UUID as 32 lowercase hex characters")
    packets.add_argument("--manifest-sha256", required=True, help="Previously recorded digest of the sealed manifest")
    packets.add_argument("--record", type=int, help="One-based PCAP record number (default all retained records)")
    packets.add_argument("--include-raw", action="store_true", help="Include the original PCAP record headers and frames in base64")
    pending = operations.add_parser("pending", help="Verify raw files indexed before a bundle was sealed")
    pending.add_argument("root", type=Path, help="Private evidence root directory")
    pending.add_argument("experiment_id", help="Experiment UUID as 32 lowercase hex characters")
    corroborate = operations.add_parser(
        "corroborate-network-smoke", help="Check reviewed fixture receipts against independently collected DNS and HTTP evidence",
    )
    corroborate.add_argument("root", type=Path, help="Private evidence root directory")
    corroborate.add_argument("experiment_id", help="Experiment UUID as 32 lowercase hex characters")
    corroborate.add_argument("--manifest-sha256", required=True, help="Previously recorded digest of the sealed manifest")
    for operation in (corroborate, packets):
        operation.add_argument(
            "--dns-scope", nargs=4, metavar=("BOOT_UUID", "DEVICE", "NAMESPACE_INODE", "ANALYSIS_IFINDEX"),
            help="Independent analysis TAP and namespace identities from the original paired enrollment",
        )
    measurement = operations.add_parser(
        "verify-paired-dns-measurement", help="Match retained DNS measurement attempts to their original TAP records",
    )
    measurement.add_argument("root", type=Path, help="Private evidence root directory")
    measurement.add_argument("experiment_id", metavar="RUN_ID", help="Experiment UUID as 32 lowercase hex characters")
    measurement.add_argument("--manifest-sha256", required=True, help="Previously recorded digest of the sealed manifest")
    checksums = measurement.add_mutually_exclusive_group()
    checksums.add_argument("--include-checksums", action="store_true",
                           help="Report DNS query and reply checksum forms with original capture references")
    checksums.add_argument("--include-query-checksums", action="store_true",
                           help="Check the UDP checksum form of every retained queue query at the TAP and simulator")
    prepare_measurements = operations.add_parser(
        "prepare-paired-dns-measurements", help="Verify sealed DNS measurement cohorts and emit their portable study plan",
    )
    for cohort in ("reference", "shaped"):
        prepare_measurements.add_argument(
            f"--{cohort}-run", required=True, action="append", metavar="RUN_ID",
            help=f"Select one {cohort} experiment. Repeat for each run in the cohort.",
        )
    measurement_study = operations.add_parser(
        "compare-paired-dns-measurements", help="Compare pinned reference and shaped DNS measurement runs",
    )
    measurement_study.add_argument("plan", type=Path, help="Versioned JSON plan pinning both worlds and their sealed runs")
    for operation in (prepare_measurements, measurement_study):
        operation.add_argument("--reference-root", required=True, type=Path, help="Private evidence root for the unshaped runs")
        operation.add_argument("--shaped-root", required=True, type=Path, help="Private evidence root for the shaped runs")
    blackout_observations = operations.add_parser(
        "verify-blackout-observations", help="Verify retained Blackout observations against their original evidence",
    )
    blackout_observations.add_argument("root", type=Path, help="Private evidence root directory")
    blackout_observations.add_argument("experiment_id", metavar="RUN_ID", help="Experiment UUID as 32 lowercase hex characters")
    blackout_observations.add_argument(
        "--manifest-sha256", required=True, metavar="SHA256", help="Previously recorded digest of the sealed manifest",
    )
    blackout_observations.add_argument(
        "--include-collection", action="store_true", help="Show console frame references and collector diagnostics",
    )
    usage = operations.add_parser(
        "verify-controller-usage", help="Check a saved Linux controller measurement against sealed evidence",
        allow_abbrev=False,
    )
    usage.add_argument("root", type=Path, help="Private evidence root directory")
    usage.add_argument("experiment_id", help="Experiment UUID as 32 lowercase hex characters")
    usage.add_argument("--manifest-sha256", required=True, help="Previously recorded digest of the sealed manifest")
    usage.add_argument("--report", required=True, type=Path, help="Original JSON output from the run or replay")
    usage.add_argument("--report-sha256", required=True, help="SHA-256 of the original report bytes")
    resources = operations.add_parser("verify-qemu-resources", help="Verify retained QEMU resource samples and their raw evidence")
    resources.add_argument("root", type=Path, help="Private evidence root directory")
    resources.add_argument("experiment_id", help="Experiment UUID as 32 lowercase hex characters")
    resources.add_argument("--manifest-sha256", required=True, help="Previously recorded digest of the sealed manifest")
    allocation = operations.add_parser("measure-storage", help="Measure the current Linux allocation of a verified evidence bundle")
    allocation.add_argument("root", type=Path, help="Private evidence root directory")
    allocation.add_argument("experiment_id", metavar="RUN_ID", help="Experiment UUID as 32 lowercase hex characters")
    allocation.add_argument("--manifest-sha256", required=True, help="Previously recorded digest of the sealed manifest")
    allocation.add_argument("--include-spool", action="store_true", help="Verify and count retained controller inputs")
    journal_storage = operations.add_parser(
        "measure-journal-storage", help="Measure a Linux deployment's controller and role journal files", allow_abbrev=False,
    )
    journal_storage.add_argument("state", type=Path, help="Private managed controller state directory")
    journal_storage.add_argument("--deployment-sha256", required=True, help="Previously recorded deployment binding digest")
    for action, label in (("compare-idle-storage", "idle guest"), ("compare-journal-storage", "managed journal")):
        comparison = operations.add_parser(action, help=f"Compare two pinned {label} storage reports", allow_abbrev=False)
        for point in ("before", "after"):
            comparison.add_argument(f"--{point}", required=True, type=Path, help=f"Original {point} report")
            comparison.add_argument(f"--{point}-sha256", required=True, help=f"Recorded digest of the {point} report")
    operations.add_parser("inspect-cgroup", help="Read current Linux cgroup v2 CPU and memory counters")
    calibration = operations.add_parser("verify-netem-calibration", help="Verify retained guest-local netem calibration evidence")
    calibration.add_argument("console", type=Path, metavar="CONSOLE", help="Original console from the stopped calibration guest")
    calibration.add_argument("--sha256", required=True, metavar="DIGEST", help="Previously recorded SHA-256 of the console bytes")
    device_checks = operations.add_parser(
        "verify-device-refusals", allow_abbrev=False,
        help="Recheck a powered-off clean, NIC, clean, share and clean device series",
    )
    _add_reviewed_provider(device_checks)
    device_checks.add_argument(
        "--reviewed-domains", action="append", nargs=3, metavar=("CLEAN_SHA256", "NIC_SHA256", "SHARE_SHA256"),
        help="Match every observation to the three independently reviewed inactive XML digests",
    )
    device_checks.add_argument(
        "--receipt", action="append", required=True, nargs=2, metavar=("PATH", "SHA256"),
        help="Private control receipt and its independently saved digest, repeated five times in observation order",
    )
    link = operations.add_parser("verify-link-qualification", help="Verify retained guest bridge qualification records")
    link.add_argument("console", type=Path, help="Original console from the bridge qualification guest")
    link.add_argument("--sha256", required=True, help="Previously recorded SHA-256 of the console bytes")
    link_pin = link.add_mutually_exclusive_group(required=True)
    link_pin.add_argument("--ruleset-sha256", help="Version 1 or 2 digest of the inspected ruleset")
    link_pin.add_argument("--rendered-sha256", help="Version 3 or 4 policy digest from the bridge frame image receipt")
    paired_link = operations.add_parser(
        "verify-paired-link-qualification", help="Verify the retained guest paired link qualification record",
    )
    paired_link.add_argument("console", type=Path, help="Original console from the paired link qualification guest")
    paired_link.add_argument("--sha256", required=True, help="Previously recorded SHA-256 of the console bytes")
    paired_link.add_argument(
        "--require-transfer-clock", action="store_true",
        help="Require combined guest controls with matching boot and time namespace observations",
    )
    prepare_repeatability = operations.add_parser(
        "prepare-world-repeatability", help="Pin explicit sealed run cohorts in a portable repeatability plan",
    )
    prepare_repeatability.add_argument(
        "--run", required=True, action="append", nargs=2, metavar=("WORLD", "RUN_ID"),
        help="Select one experiment in a world cohort. Repeat for every run.",
    )
    prepare_repeatability.add_argument(
        "--dns-scope", action="append", nargs=5, metavar=("RUN_ID", "BOOT_UUID", "DEVICE", "NAMESPACE_INODE", "IFINDEX"),
        help="Independently recorded analysis TAP scope for a selected run with a legacy capture.",
    )
    repeatability = operations.add_parser(
        "verify-world-repeatability", help="Check the recorded outcomes of a sealed network smoke study across worlds",
    )
    repeatability.add_argument("plan", type=Path, help="Versioned JSON plan pinning each world and sealed run")
    repeatability.add_argument("--plan-sha256", action="append", metavar="SHA256",
                               help="Require the independently recorded canonical plan digest before opening runs")
    repeatability.add_argument(
        "--controller-report", action="append", nargs=3, metavar=("RUN_ID", "PATH", "SHA256"),
        help="Verify saved controller measurements. Repeat once for each selected experiment.",
    )
    repeatability.add_argument(
        "--require-separated-commands", action="store_true",
        help="Require positive gaps between all selected commands through publication, using pinned controller reports",
    )
    repeatability.add_argument("--canonical", action="store_true",
                               help="Write compact, sorted report JSON with a single trailing line feed")
    repeatability.add_argument("--include-timing", action="store_true",
                               help="Report recorded controller durations, gaps and overlaps across the selected runs")
    repeatability.add_argument("--include-resources", action="store_true",
                               help="Verify per-role QEMU samples and report retained bytes for each world")
    repeatability.add_argument(
        "--require-resource-intervals", action="store_true",
        help="Require admission-bound QEMU sample intervals for every role and run. With --require-separated-commands, "
             "also require distinct guest generations in a common PID and time namespace.",
    )
    repeatability.add_argument("--include-storage", action="store_true",
                               help="Include resource observations and measure sealed Linux storage by run, world and study")
    repeatability.add_argument("--include-spool", action="store_true",
                               help="Include storage and verify retained recovery inputs for every selected run on Linux")
    for option, label in (("--idle-storage", "idle preflights"), ("--journal-storage", "journal measurements")):
        repeatability.add_argument(
            option, action="append", nargs=5, metavar=("WORLD", "BEFORE", "BEFORE_SHA256", "AFTER", "AFTER_SHA256"),
            help=f"Verify pinned {label} around the selected runs. Repeat once for each world.",
        )
    study_comparison = operations.add_parser(
        "compare-world-repeatability", help="Compare two pinned studies with one replaced world cohort",
    )
    study_comparison.add_argument("baseline_plan", type=Path, help="Original repeatability plan")
    study_comparison.add_argument("candidate_plan", type=Path, help="Plan retaining the same controls and world hashes")
    study_comparison.add_argument(
        "--plan-sha256", action="append", nargs=2, metavar=("BASELINE_SHA256", "CANDIDATE_SHA256"),
        help="Require both independent canonical plan digests in baseline and candidate order",
    )
    study_comparison.add_argument("--candidate-root", type=Path, required=True, help="Root of the replacement cohort only")
    for operation in (prepare_repeatability, repeatability, study_comparison):
        operation.add_argument(
            "--root", required=True, action="append", nargs=2, metavar=("WORLD", "DIRECTORY"),
            help="Private evidence root for a reviewed world. Repeat once for each world.",
        )

    compare = commands.add_parser("compare", help="Compare cohorts of sealed evidence bundles")
    compare.add_argument("root", type=Path, help="Private evidence root for baseline runs and, by default, candidate runs")
    compare.add_argument("--baseline", required=True, nargs="+", metavar="EXPERIMENT_ID", help="Baseline runs")
    compare.add_argument("--candidate", required=True, nargs="+", metavar="EXPERIMENT_ID", help="Candidate runs")
    compare.add_argument("--candidate-root", type=Path, help="Private evidence root for candidate runs")
    mode = compare.add_mutually_exclusive_group()
    mode.add_argument("--fixture-profiles", action="store_true", help="Report reviewed network fixture observations across deployments")
    mode.add_argument("--platform-observations", action="store_true",
                      help="Describe Linux application traces alongside Windows Sysmon selections")

    verify_report = commands.add_parser("verify-report", help="Reproduce a saved comparison against its sealed source bundles")
    verify_report.add_argument("report", type=Path, help="Comparison JSON from the CLI or workspace")
    verify_report.add_argument("root", type=Path, help="Private evidence root for baseline runs and, by default, candidate runs")
    verify_report.add_argument("--candidate-root", type=Path, help="Private evidence root for candidate runs")

    summarize = commands.add_parser("summarize-report", allow_abbrev=False,
                                    help="Summarize variation and missing observations in a pinned strict comparison")
    summarize.add_argument("report", type=Path, help="Saved comparison JSON")
    summarize.add_argument("root", type=Path, help="Private evidence root")
    summarize.add_argument("--report-sha256", action=_Once, required=True, help="Digest of the exact saved report bytes")
    summarize.add_argument("--candidate-root", type=Path, action=_Once, help="Separate evidence root for candidate runs")

    html = commands.add_parser("export-html", help="Recompute a strict comparison and write private offline HTML",
                               allow_abbrev=False)
    html.add_argument("report", type=Path, help="Saved strict comparison JSON")
    html.add_argument("root", type=Path, help="Private evidence root for baseline and, by default, candidate runs")
    html.add_argument("destination", type=Path, help="New .html file in a private directory outside the evidence")
    html.add_argument("--candidate-root", type=Path, action="append", help="Separate candidate evidence root")

    research = commands.add_parser("research", help="Serve the private loopback research API")
    research_actions = research.add_subparsers(dest="action", required=True)
    serve = research_actions.add_parser("serve", help="Start the read-only JSON service")
    serve.add_argument("root", type=Path, help="Private evidence root directory")
    serve.add_argument("--candidate-root", type=Path, help="Optional second private evidence root for fixture profiles")
    serve.add_argument("--controller-state", type=Path, help="Optional existing private controller state directory")
    serve.add_argument("--campaign-root", type=Path, action=_Once, help="Private campaign output directory for the primary evidence root")
    serve.add_argument("--campaign-plan-sha256", action=_Once, help="Reviewed plan digest for --campaign-root")
    serve.add_argument("--udp-packet-root", type=Path, help="Optional existing private root for completed UDP probe packets")
    serve.add_argument("--dns-study-root", type=Path, help="Optional existing private root for completed shared DNS studies")
    serve.add_argument("--isolation-study-root", type=Path, help="Optional existing private root for completed managed UDP isolation studies")
    serve.add_argument("--port", type=int, default=0, help="IPv4 loopback port, or 0 for an available port")
    serve.add_argument("--workspace", action="store_true", help="Serve the built graphical workspace")

    replay = commands.add_parser("replay", help="Prepare, execute, or verify a replay")
    replay_actions = replay.add_subparsers(dest="action", required=True)
    prepare = replay_actions.add_parser("prepare", help="Verify and export a replay plan without starting a run")
    prepare.add_argument("root", type=Path, help="Private evidence root directory")
    prepare.add_argument("experiment_id", help="Experiment UUID as 32 lowercase hex characters")
    prepare.add_argument("--manifest-sha256", help="Previously recorded source manifest SHA-256")
    export_topology = replay_actions.add_parser("export-topology", help="Export the effective network topology of a verified replay source instance")
    export_topology.add_argument("root", type=Path, help="Private evidence root directory")
    export_topology.add_argument("experiment_id", help="Source UUID as 32 lowercase hex characters")
    export_topology.add_argument("instance_id", help="Recorded broker environment instance ID")
    export_topology.add_argument("--manifest-sha256", help="Previously recorded source manifest SHA-256")
    execute = replay_actions.add_parser("execute", help="Replay an eligible source in its enrolled Blackout lab")
    _controller_option(execute)
    execute.add_argument("experiment_id", help="Sealed source UUID as 32 lowercase hex characters")
    execute.add_argument("--lab", required=True, type=Path, help="Private operator enrollment JSON")
    execute.add_argument("--state", required=True, type=Path, help="Existing state directory containing source evidence")
    execute.add_argument("--manifest-sha256", help="Expected source manifest SHA-256 from the replay plan")
    verify_replay = replay_actions.add_parser("verify", help="Verify a completed replay against its recorded source")
    verify_replay.add_argument("root", type=Path, help="Private evidence root containing the completed replay")
    verify_replay.add_argument("experiment_id", help="Replay UUID as 32 lowercase hex characters")
    verify_replay.add_argument("--source-root", type=Path, help="Separate private evidence root containing the original run")
    verify_replay.add_argument("--manifest-sha256", help="Previously recorded manifest SHA-256 of the replay")

    args = parser.parse_args(argv)
    if args.command == "campaign" and hasattr(args, "schedule"):
        shared = args.action.endswith("-shared")
        if args.schedule is None:
            if args.repeat is None or (not shared and args.worlds is None):
                parser.error("Choose an explicit schedule or a schedule file")
        elif args.repeat is not None or (len(args.group) != 1 if shared else args.worlds is not None):
            parser.error("Use --schedule without explicit policies and with exactly one shared template")
    if args.command == "campaign" and args.action in ("run", "run-shared") and args.authorize_guests != 1:
        parser.error("Supply the campaign authorization once")
    if args.command == "paired" and args.action in ("render-baseline", "prepare-baseline"):
        if (args.enrollment is None) != (args.role is None):
            parser.error("Use --enrollment with --role, or --refusal-endpoint alone")
    return args
