# SPDX-License-Identifier: GPL-3.0-or-later
"""Configure and observe the fixed egress scheduler in the paired simulator guest."""

from __future__ import annotations

import json
import os
import re
import selectors
import socket
import stat
import subprocess
import sys
from contextlib import ExitStack
from dataclasses import dataclass, field
from math import isfinite
from time import monotonic

from .config import _finite_float, _invalid_constant, _unique_object
from .host_link_identity import PinnedNetworkNamespace, _open_directory, _read_entry, _require_procfs, pin_network_namespace
from .link_topology import LinkTopologyError
from .route_netlink import LinkIdentity, RouteNetlinkError, inspect_link
from .simulation import NetemPlan
from .worlds import MAX_LATENCY_MS, MAX_LOSS_PERCENT, MAX_LOSS_SEED


_TC = "/usr/sbin/tc"
_INTERFACE = "eth0"
_MARKER = b"chameleon.simulator=paired-v1"
_VERSION = (_TC, "-Version")
_READ = (_TC, "-json", "-details", "qdisc", "show", "dev", _INTERFACE, "invisible")
_ADD = (_TC, "qdisc", "add", "dev", _INTERFACE, "root", "handle", "1:", "netem")
_MAX_OUTPUT_BYTES = 8192
_MAX_COMMAND_SECONDS = 2.0
_REAP_SECONDS = 0.25
_VERSION_LINE = re.compile(rb"tc utility, iproute2-([0-9][A-Za-z0-9.+-]{0,47})(?:, libbpf [0-9][A-Za-z0-9.+-]{0,47})?\n")
_DEFAULT_PRIOMAP = (1, 2, 2, 2, 1, 2, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1)
_QDISC_FIELDS = frozenset({"kind", "handle", "root", "options", "refcnt", "dev"})


class SimulatorNetemError(RuntimeError):
    """The paired simulator's requested egress checks could not be established."""


@dataclass(frozen=True, slots=True)
class SimulatorNetemObservation:
    """The selected configuration and retained native qdisc listing."""

    ifindex: int
    kernel_release: str
    tc_version: str
    plan: NetemPlan | None
    qdisc_kind: str
    qdisc_handle: str
    observed_seed: int | None
    raw_qdisc: bytes = field(repr=False)


def _require_paired_init() -> str:
    if sys.platform != "linux" or os.getpid() != 1 or os.geteuid() != 0:
        raise SimulatorNetemError("Simulator netem requires the reviewed Linux guest PID 1")
    kernel = os.uname()
    if kernel.machine != "x86_64" or not re.fullmatch(r"[0-9][A-Za-z0-9._+-]{0,127}", kernel.release):
        raise SimulatorNetemError("Simulator netem requires an attributable x86-64 guest kernel")
    with ExitStack() as stack:
        proc = _open_directory(stack, "/proc")
        _require_procfs(proc)
        arguments = _read_entry(proc, "cmdline", 4096).split()
    if b"--" in arguments:
        arguments = arguments[:arguments.index(b"--")]
    markers = [argument for argument in arguments if argument.split(b"=", 1)[0] == b"chameleon.simulator"]
    if markers != [_MARKER]:
        raise SimulatorNetemError("Simulator netem requires the exact paired guest boot marker")
    return kernel.release


def _tc_identity() -> tuple[int, ...]:
    for path in ("/", "/usr", "/usr/sbin"):
        info = os.stat(path, follow_symlinks=False)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise SimulatorNetemError("The fixed simulator tc directory is outside the trusted guest profile")
    info = os.stat(_TC, follow_symlinks=False)
    if (
        not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or not info.st_mode & stat.S_IXUSR
        or info.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID) or info.st_size <= 0
    ):
        raise SimulatorNetemError("The fixed simulator tc executable is outside the trusted guest profile")
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise SimulatorNetemError("The simulator netem operation timed out")
    return remaining


def _run_tc(argv: tuple[str, ...], deadline: float) -> bytes:
    deadline = min(deadline, monotonic() + _MAX_COMMAND_SECONDS)
    _remaining(deadline)
    with selectors.DefaultSelector() as selector:
        process = subprocess.Popen(
            argv, cwd="/", env={"LC_ALL": "C"}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, close_fds=True, bufsize=0,
        )
        try:
            stdout, stderr = process.stdout, process.stderr
            if stdout is None or stderr is None:
                raise SimulatorNetemError("The simulator tc output pipes are unavailable")
            selector.register(stdout, selectors.EVENT_READ)
            selector.register(stderr, selectors.EVENT_READ)
            output = bytearray()
            while selector.get_map():
                events = selector.select(_remaining(deadline))
                if not events:
                    raise SimulatorNetemError("The simulator netem operation timed out")
                for key, _ in events:
                    _remaining(deadline)
                    if key.fileobj is stderr:
                        if os.read(key.fd, 1):
                            raise SimulatorNetemError("The simulator tc command reported diagnostics")
                        selector.unregister(stderr)
                        continue
                    chunk = os.read(key.fd, _MAX_OUTPUT_BYTES + 1 - len(output))
                    if not chunk:
                        selector.unregister(stdout)
                        continue
                    output.extend(chunk)
                    if len(output) > _MAX_OUTPUT_BYTES:
                        raise SimulatorNetemError("The simulator tc output exceeded its byte limit")
            if process.wait(timeout=_remaining(deadline)) != 0:
                raise SimulatorNetemError("The simulator tc command failed")
            _remaining(deadline)
            return bytes(output)
        except subprocess.TimeoutExpired:
            raise SimulatorNetemError("The simulator netem operation timed out") from None
        finally:
            try:
                if process.poll() is None:
                    process.kill()
                    try:
                        process.wait(timeout=_REAP_SECONDS)
                    except subprocess.TimeoutExpired:
                        raise SimulatorNetemError("The stopped simulator tc command could not be reaped") from None
            finally:
                for stream in (process.stdout, process.stderr):
                    if stream is not None:
                        stream.close()


def _add_arguments(plan: NetemPlan) -> tuple[str, ...]:
    if (
        type(plan) is not NetemPlan or plan.direction != "simulator-egress"
        or type(plan.queue_limit_packets) is not int or plan.queue_limit_packets != 1000
        or type(plan.delay_ms) is not int or not 0 <= plan.delay_ms <= MAX_LATENCY_MS
        or type(plan.packet_loss_percent) is not int or not 0 <= plan.packet_loss_percent <= MAX_LOSS_PERCENT
        or not (plan.delay_ms or plan.packet_loss_percent)
    ):
        raise SimulatorNetemError("The simulator netem plan differs from the fixed compiler profile")
    args = (*_ADD, "limit", str(plan.queue_limit_packets))
    if plan.delay_ms:
        args += ("delay", f"{plan.delay_ms}ms")
    if plan.packet_loss_percent:
        if type(plan.loss_seed) is not int or not 1 <= plan.loss_seed <= MAX_LOSS_SEED:
            raise SimulatorNetemError("The simulator packet loss plan requires its bounded seed")
        args += ("loss", "random", f"{plan.packet_loss_percent}%", "seed", str(plan.loss_seed))
    elif plan.loss_seed is not None:
        raise SimulatorNetemError("The simulator netem seed requires nonzero packet loss")
    return args


def _qdisc_options(raw: bytes, *, kind: str, handle: str) -> dict[str, object]:
    if type(raw) is not bytes or not 0 < len(raw) <= _MAX_OUTPUT_BYTES:
        raise SimulatorNetemError("The simulator qdisc listing is missing or exceeds its byte limit")
    try:
        records = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object,
                             parse_float=_finite_float, parse_constant=_invalid_constant)
    except (ValueError, RecursionError) as exc:
        raise SimulatorNetemError("The simulator qdisc listing has invalid JSON") from exc
    if type(records) is not list or len(records) != 1 or type(records[0]) is not dict:
        raise SimulatorNetemError("The simulator egress must have exactly one observed root scheduler")
    row = records[0]
    reference = row.get("refcnt", 1)
    options = row.get("options")
    if (
        row.keys() - _QDISC_FIELDS or (row.get("kind"), row.get("handle")) != (kind, handle)
        or row.get("root") is not True or row.get("dev", _INTERFACE) != _INTERFACE
        or type(reference) is not int or not 1 <= reference < 2**32 or type(options) is not dict
    ):
        raise SimulatorNetemError("The simulator qdisc differs from the reviewed egress scheduler")
    return options


def _require_baseline(raw: bytes) -> None:
    options = _qdisc_options(raw, kind="pfifo_fast", handle="0:")
    priomap = options.get("priomap")
    if (
        options.keys() != {"bands", "priomap", "multiqueue"} or type(options["bands"]) is not int
        or options["bands"] != 3 or options["multiqueue"] is not False or type(priomap) is not list
        or any(type(band) is not int for band in priomap) or tuple(priomap) != _DEFAULT_PRIOMAP
    ):
        raise SimulatorNetemError("The simulator root pfifo_fast options differ from the fresh single-queue default")


def _require_numbers(options: object, expected: dict[str, float]) -> None:
    if type(options) is not dict or options.keys() != expected.keys() or any(
        type(options[key]) not in (float, int) or options[key] != value for key, value in expected.items()
    ):
        raise SimulatorNetemError("A simulator netem impairment differs from its requested value")


def _verify_netem(raw: bytes, plan: NetemPlan) -> int:
    options = _qdisc_options(raw, kind="netem", handle="1:")
    expected = {"limit", "ecn", "gap", "seed"}
    if plan.delay_ms:
        expected.add("delay")
    if plan.packet_loss_percent:
        expected.add("loss-random")
    if (
        options.keys() != expected or type(options.get("limit")) is not int
        or options["limit"] != plan.queue_limit_packets or options["ecn"] is not False
        or type(options["gap"]) is not int or options["gap"] != 0
    ):
        raise SimulatorNetemError("The simulator netem readback is missing controls or has unexpected options")
    seed = options["seed"]
    if type(seed) is not int or not 0 <= seed < 2**64 or (plan.loss_seed is not None and seed != plan.loss_seed):
        raise SimulatorNetemError("The simulator netem seed could not be verified")
    if plan.delay_ms:
        _require_numbers(options["delay"], {"delay": plan.delay_ms / 1000, "jitter": 0, "correlation": 0})
    if plan.packet_loss_percent:
        _require_numbers(options["loss-random"], {"loss": plan.packet_loss_percent / 100, "correlation": 0})
    return seed


def _inspect_egress() -> LinkIdentity:
    link = inspect_link(socket.if_nametoindex(_INTERFACE), expected_name=_INTERFACE)
    if not link.admin_up or link.master_ifindex is not None or link.num_tx_queues != 1:
        raise SimulatorNetemError("The enrolled simulator interface must be up, independent and single-queue")
    return link


def _recheck(namespace: PinnedNetworkNamespace, link: LinkIdentity, executable: tuple[int, ...]) -> None:
    namespace.recheck()
    if _inspect_egress() != link or _tc_identity() != executable:
        raise SimulatorNetemError("The simulator egress link or tc executable changed during configuration")


def configure_simulator_netem(plan: NetemPlan | None, *, deadline: float) -> SimulatorNetemObservation:
    """Verify a fresh scheduler and apply at most one fixed eth0 root netem.

    The caller has established the dedicated guest, link, immutable image and
    sole control of network configuration. A failed write or readback requires
    the caller to refuse startup and recover the disposable guest. The retained
    listing describes settings, with packet effects measured independently.
    """
    try:
        valid_deadline = type(deadline) in (float, int) and isfinite(deadline)
    except OverflowError:
        valid_deadline = False
    if not valid_deadline:
        raise SimulatorNetemError("Simulator netem requires a finite guest deadline")
    _remaining(deadline)
    add = _add_arguments(plan) if plan is not None else None
    try:
        kernel_release = _require_paired_init()
        executable = _tc_identity()
        with pin_network_namespace() as namespace:
            link = _inspect_egress()
            version = _VERSION_LINE.fullmatch(_run_tc(_VERSION, deadline))
            if version is None:
                raise SimulatorNetemError("The simulator tc version output is outside the reviewed profile")
            raw = _run_tc(_READ, deadline)
            _require_baseline(raw)
            _recheck(namespace, link, executable)
            kind, handle, seed = "pfifo_fast", "0:", None
            if add is not None:
                if _run_tc(add, deadline):
                    raise SimulatorNetemError("The simulator netem request produced unexpected output")
                raw = _run_tc(_READ, deadline)
                seed = _verify_netem(raw, plan)
                kind, handle = "netem", "1:"
                _recheck(namespace, link, executable)
            _remaining(deadline)
            return SimulatorNetemObservation(link.ifindex, kernel_release, version[1].decode("ascii"), plan,
                                             kind, handle, seed, raw)
    except SimulatorNetemError:
        raise
    except (OSError, subprocess.SubprocessError, LinkTopologyError, RouteNetlinkError) as exc:
        raise SimulatorNetemError("The enrolled simulator netem state could not be established") from exc
