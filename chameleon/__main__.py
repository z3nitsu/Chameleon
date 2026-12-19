# SPDX-License-Identifier: GPL-3.0-or-later
"""Local experiment configuration and evidence inspection commands."""

import argparse
import base64
import json
import sys
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Never

from .config import ConfigurationError, read_json_object
from .paired_launch import add_qualification_arguments, add_transfer_requirements, qualification_from_args
from .worlds import DEFAULT_TIMEOUT_SECONDS, load_world

if TYPE_CHECKING:
    from .link_topology import NetworkNamespaceIdentity


def _controller_option(operation: argparse.ArgumentParser) -> None:
    operation.add_argument(
        "--measure-controller", action="store_true",
        help="Record Linux controller CPU, elapsed time and process lifetime peak RSS through publication",
    )


def _managed_call[**P](
    options: argparse.Namespace, command: Callable[P, tuple[int, dict[str, object]]], /, *args: P.args, **kwargs: P.kwargs,
) -> tuple[int, dict[str, object]]:
    if not getattr(options, "measure_controller", False):
        return command(*args, **kwargs)
    from .controller_usage import measure_controller

    return measure_controller(lambda: command(*args, **kwargs))


def _workload_options(operation: argparse.ArgumentParser) -> None:
    operation.add_argument(
        "--measure-workload-cgroup", action="store_true",
        help="Measure the controller and guests in an operator-provisioned exclusive cgroup v2 leaf",
    )
    operation.add_argument(
        "--require-leaf-memory-bytes", action="append", metavar="BYTES",
        help="Require this exact finite memory.max before launch with --measure-workload-cgroup",
    )


def _required_leaf_memory(values: list[str] | None) -> int | None:
    if values is None:
        return None
    if len(values) != 1:
        raise ConfigurationError("Supply --require-leaf-memory-bytes only once")
    value = values[0]
    if not 1 <= len(value) <= 20 or not value.isascii() or not value.isdecimal() or value.startswith("0"):
        raise ConfigurationError("The required memory.max limit must be a positive decimal byte count")
    return int(value)


def _add_reviewed_provider(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--reviewed-provider", action="append", nargs=4, metavar=("PID", "START_TICKS", "EXE_SHA256", "ARGV_SHA256"),
        help="Require the independently reviewed libvirtd generation, executable and raw command line",
    )


def _reviewed_provider(values: list[list[str]] | None) -> tuple[int, int, str, str] | None:
    if values is None:
        return None
    if len(values) != 1:
        raise ConfigurationError("Supply --reviewed-provider only once")
    pid, ticks, executable, argv = values[0]
    if any(not 1 <= len(n) <= 20 or not n.isascii() or not n.isdecimal() or n.startswith("0") for n in (pid, ticks)):
        raise ConfigurationError("Expected canonical positive decimal PID and start ticks")
    return int(pid), int(ticks), executable, argv


class _PrivateArgumentParser(argparse.ArgumentParser):
    """Keep raw argument values out of syntax diagnostics for private enrollments."""

    def error(self, message: str) -> Never:
        super().error("Invalid arguments. Use --help to review the required options.")


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    # argparse can report unknown options at the root and invalid values in
    # subparsers. Use the same diagnostic policy throughout this invocation.
    private = argv[:1] in (["application"], ["export-html"]) or tuple(argv[:2]) in {
        ("paired", "render-baseline"), ("paired", "prepare-baseline"),
        ("paired", "render-device-refusal"), ("paired", "check-device-refusal"),
        ("evidence", "verify-device-refusals"),
    }
    parser_type = _PrivateArgumentParser if private else argparse.ArgumentParser
    parser = parser_type(prog="python -m chameleon")
    commands = parser.add_subparsers(dest="command", required=True)

    application = commands.add_parser("application", help="Inspect and retain offline Linux applications without execution")
    intake = application.add_subparsers(dest="action", required=True)
    inspect = intake.add_parser("inspect", help="Identify a bounded x86-64 ELF file")
    inspect.add_argument("source", type=Path)
    retain = intake.add_parser("import", help="Store a digest-pinned application privately on Linux", allow_abbrev=False)
    retain.add_argument("source", type=Path)
    check = intake.add_parser("verify", help="Verify a stored application on Linux", allow_abbrev=False)
    for operation in (retain, check):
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
    verify_isolation = network_actions.add_parser("verify-broker-isolation", help="Replay a saved local broker isolation packet")
    verify_isolation.add_argument("packet", type=Path, help="Path to the saved isolation packet JSON")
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
    verify = operations.add_parser("verify", help="Verify integrity and print the experiment manifest")
    verify.add_argument("root", type=Path, help="Private evidence root directory")
    verify.add_argument("experiment_id", help="Experiment UUID as 32 lowercase hex characters")
    verify.add_argument("--manifest-sha256", help="Previously recorded digest of the sealed manifest")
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
    compare.add_argument("--fixture-profiles", action="store_true", help="Report reviewed network fixture observations across deployments")

    verify_report = commands.add_parser("verify-report", help="Reproduce a saved comparison against its sealed source bundles")
    verify_report.add_argument("report", type=Path, help="Comparison JSON from the CLI or workspace")
    verify_report.add_argument("root", type=Path, help="Private evidence root for baseline runs and, by default, candidate runs")
    verify_report.add_argument("--candidate-root", type=Path, help="Private evidence root for candidate runs")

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
    if args.command == "paired" and args.action in ("render-baseline", "prepare-baseline"):
        if (args.enrollment is None) != (args.role is None):
            parser.error("Use --enrollment with --role, or --refusal-endpoint alone")
    try:
        if args.command == "research":
            return _serve_research(
                args.root, args.port, workspace=args.workspace, candidate_root=args.candidate_root,
                controller_state=args.controller_state, udp_packet_root=args.udp_packet_root, dns_study_root=args.dns_study_root,
                isolation_study_root=args.isolation_study_root,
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
        if args.command == "blackout" and args.action == "measure-storage":
            output = _blackout_storage(args.lab)
        elif args.command == "application":
            from .applications import import_application, inspect_application, verify_application

            if args.action == "inspect":
                output = inspect_application(args.source)
            elif len(args.store) != 1 or len(args.sha256) != 1:
                raise ConfigurationError("Supply --store and --sha256 exactly once each")
            elif args.action == "import":
                output = import_application(args.source, args.store[0], args.sha256[0])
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

                output = verify_broker_isolation_packet(args.packet)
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
                )
        elif args.command == "compare":
            output = _compare(
                args.root, args.baseline, args.candidate, candidate_root=args.candidate_root, fixture_profiles=args.fixture_profiles,
            )
        elif args.command == "export-html":
            from .html_report import export_html_report

            if args.candidate_root and len(args.candidate_root) > 1:
                raise ConfigurationError("Supply --candidate-root only once")
            output = export_html_report(
                args.report, args.root, args.destination,
                candidate_root=args.candidate_root[0] if args.candidate_root else None,
            )
        elif args.command == "verify-report":
            from .comparison_verification import ReportVerificationError, verify_comparison_report

            try:
                verified = verify_comparison_report(args.report, args.root, candidate_root=args.candidate_root)
            except ReportVerificationError as exc:
                raise ConfigurationError(str(exc)) from exc
            output = {"ok": True, **verified.to_dict()}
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
        print(json.dumps({"ok": False, "error": str(exc)}), file=sys.stderr)
        return 1
    if args.command == "compare" or (
        args.command == "network" and args.action in ("demo-broker", "demo-broker-isolation", "demo-enterprise")
    ):
        print(json.dumps(output, separators=(",", ":"), sort_keys=True))
    else:
        print(json.dumps(output, indent=2, sort_keys=True))
    return 0


def _serve_research(
    root: Path, port: int, *, workspace: bool, candidate_root: Path | None = None, controller_state: Path | None = None,
    udp_packet_root: Path | None = None, dns_study_root: Path | None = None,
    isolation_study_root: Path | None = None,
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


def _check_evidence(
    root: Path, experiment_id: str, action: str, event_id: str | None, *, manifest_sha256: str | None = None,
) -> dict[str, object]:
    from .evidence import EvidenceBundle, EvidenceError, inspect_pending
    from .evidence_manifest import _SHA256
    from .observation_verification import read_verified_timeline

    try:
        if action == "pending":
            return {"ok": True, "pending": inspect_pending(root, experiment_id).to_dict()}
        if manifest_sha256 is not None and not _SHA256.fullmatch(manifest_sha256):
            raise EvidenceError("Invalid experiment manifest SHA-256")
        bundle = EvidenceBundle.open(root, experiment_id)
        if manifest_sha256 is not None and bundle.manifest.sha256 != manifest_sha256:
            raise EvidenceError("The experiment manifest no longer matches the requested SHA-256")
        events = read_verified_timeline(bundle).events
        if action == "verify":
            return {
                "ok": True,
                "evidence_status": bundle.manifest.evidence_status.value,
                "manifest": bundle.manifest.to_dict(),
            }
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
    root: Path, baseline: list[str], candidate: list[str], *, candidate_root: Path | None = None, fixture_profiles: bool = False,
) -> dict[str, object]:
    from .comparison import MAX_RUNS_PER_COHORT, ComparisonError, compare_bundles
    from .evidence import EvidenceBundle, EvidenceError

    if len(baseline) > MAX_RUNS_PER_COHORT or len(candidate) > MAX_RUNS_PER_COHORT:
        raise ConfigurationError(f"Each cohort supports up to {MAX_RUNS_PER_COHORT} runs")
    try:
        baseline_bundles = [EvidenceBundle.open(root, run_id) for run_id in baseline]
        candidate_bundles = [EvidenceBundle.open(candidate_root or root, run_id) for run_id in candidate]
        if fixture_profiles:
            from .fixture_profile_report import report_fixture_profiles

            return {"ok": True, **report_fixture_profiles(baseline_bundles, candidate_bundles)}
        return {"ok": True, **compare_bundles(baseline_bundles, candidate_bundles).to_dict()}
    except (ComparisonError, EvidenceError) as exc:
        raise ConfigurationError(str(exc)) from exc


if __name__ == "__main__":
    raise SystemExit(main())
