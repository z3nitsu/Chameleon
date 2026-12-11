# SPDX-License-Identifier: GPL-3.0-or-later
"""Calibrate the fixed egress scheduler inside an enrolled zero-NIC guest."""

from contextlib import ExitStack
import json
import os
import re
import socket
import stat
import subprocess
import sys
from time import monotonic_ns

from chameleon.host_link_identity import PinnedNetworkNamespace, _descend, _open_directory, _read_entry, pin_network_namespace
from chameleon.link_topology import LinkTopologyError
from chameleon.link_upper_state import _require_sysfs
from chameleon.route_netlink import LinkIdentity, inspect_link
from chameleon.simulation import NetemPlan
from chameleon.simulator_netem import (
    _TC, _VERSION, _VERSION_LINE, SimulatorNetemError, _add_arguments, _remaining, _run_tc, _tc_identity,
)
from chameleon.tap_descriptor import _TUNGETIFF
from tools.qualify_link_guest import (
    _COMMAND_TIMEOUT, _ENV, _HOST_TAP_MACS, _IFF_NO_PI, _IFF_TAP, _IFREQ, _IP, QualificationError,
    _check_guest, _open_tap, _park_init, _poweroff, _visible,
)


_MARKER = b"chameleon.netem_qualification=1"
_PREFIX = "CHAMELEON_NETEM_QUALIFICATION_V1 "
_BRIDGE = "chqualbr0"
_SENDER, _RECEIVER = "chqualta0", "eth0"
_TAPS = (_SENDER, _RECEIVER)
_BRIDGE_MAC = "02:00:00:00:77:01"
_NAMES = ("lo", _BRIDGE, *_TAPS)
_READ = (_TC, "-json", "-details", "-statistics", "qdisc", "show", "dev", _RECEIVER, "invisible")
_BASELINE = (_TC, "qdisc", "replace", "dev", _RECEIVER, "root", "handle", "1:", "pfifo", "limit", "1000")
_DELETE = (_TC, "qdisc", "del", "dev", _RECEIVER, "root")


def _report(status: str) -> None:
    print(_PREFIX + status, flush=True)


def _run_ip(arguments: tuple[str, ...], deadline: float) -> None:
    subprocess.run(
        (_IP, *arguments), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env=_ENV, cwd="/", close_fds=True, timeout=min(_COMMAND_TIMEOUT, _remaining(deadline)), check=True,
    )


def _check_tap(descriptor: int, name: str) -> None:
    import fcntl

    info = os.fstat(descriptor)
    access = fcntl.fcntl(descriptor, fcntl.F_GETFL)
    observed, flags = _IFREQ.unpack(fcntl.ioctl(descriptor, _TUNGETIFF, bytes(_IFREQ.size)))
    if (
        info.st_uid != 0 or not stat.S_ISCHR(info.st_mode) or (os.major(info.st_rdev), os.minor(info.st_rdev)) != (10, 200)
        or os.get_inheritable(descriptor) or access & os.O_ACCMODE != os.O_RDWR or not access & os.O_NONBLOCK
        or observed.rstrip(b"\0") != name.encode("ascii") or flags != (_IFF_TAP | _IFF_NO_PI)
    ):
        raise QualificationError("The owned nonpersistent TAP descriptor changed")


def _observe_topology(namespace: PinnedNetworkNamespace, descriptors: tuple[int, ...]) -> tuple[LinkIdentity, ...]:
    namespace.recheck()
    inventory = {name: index for index, name in socket.if_nameindex()}
    if inventory.keys() != set(_NAMES) or inventory["lo"] != 1 or len(set(inventory.values())) != len(_NAMES):
        raise QualificationError("The active guest link inventory differs from the calibration topology")
    links = tuple(inspect_link(inventory[name], expected_name=name) for name in _NAMES)
    loopback, bridge, *taps = links
    if (
        loopback.master_ifindex is not None or bridge.kind != "bridge" or bridge.master_ifindex is not None or not bridge.admin_up
        or bridge.xdp_attached is True
        or any(
            link.kind != "tun" or link.tun_mode != "tap" or link.persistent is not False or not link.admin_up
            or link.master_ifindex != bridge.ifindex or link.num_tx_queues != 1 or link.tun_packet_info is not False
            or link.xdp_attached is True
            for link in taps
        )
    ):
        raise QualificationError("The guest bridge and single-queue TAP settings changed")
    with ExitStack() as held:
        sysfs = _open_directory(held, "/sys")
        _require_sysfs(sysfs)
        net = _descend(held, sysfs, "devices", "virtual", "net")
        if set(os.listdir(net)) != set(_NAMES):
            raise QualificationError("The mounted guest contains an unexpected virtual link")
        bridge_dir = _open_directory(held, _BRIDGE, parent=net)
        members = _open_directory(held, "brif", parent=bridge_dir)
        settings = _open_directory(held, "bridge", parent=bridge_dir)
        if set(os.listdir(members)) != set(_TAPS) or any(
            _read_entry(settings, field, 8) != b"0\n" for field in ("stp_state", "vlan_filtering", "multicast_snooping")
        ):
            raise QualificationError("The guest bridge ports or forwarding settings changed")
        for name, mac in zip((_BRIDGE, *_TAPS), (_BRIDGE_MAC, *_HOST_TAP_MACS), strict=True):
            device = _open_directory(held, name, parent=net)
            if (
                _read_entry(device, "ifindex", 16) != f"{inventory[name]}\n".encode("ascii")
                or _read_entry(device, "address", 18) != (mac + "\n").encode("ascii")
            ):
                raise QualificationError("The attributed guest links changed identity")
            if name in _TAPS and any(_read_entry(device, field, 16) != b"-1\n" for field in ("owner", "group")):
                raise QualificationError("The guest TAP has delegated ownership")
    for descriptor, name in zip(descriptors, _TAPS, strict=True):
        _check_tap(descriptor, name)
    namespace.recheck()
    return links


def _configure_links(deadline: float) -> None:
    _run_ip((
        "link", "add", "name", _BRIDGE, "address", _BRIDGE_MAC, "type", "bridge",
        "stp_state", "0", "vlan_filtering", "0", "mcast_snooping", "0",
    ), deadline)
    for tap, mac in zip(_TAPS, _HOST_TAP_MACS, strict=True):
        _run_ip(("link", "set", "dev", tap, "address", mac, "master", _BRIDGE), deadline)
    for name in (_BRIDGE, *_TAPS):
        _run_ip(("link", "set", "dev", name, "up"), deadline)


def _replace_qdisc(plan: NetemPlan | None, deadline: float) -> None:
    command = _BASELINE
    if plan is not None:
        executable, qdisc, _, *arguments = _add_arguments(plan)
        command = (executable, qdisc, "replace", *arguments)
    if _run_tc(command, deadline):
        raise QualificationError("The fixed qdisc replacement produced unexpected output")


def _qualify(kernel_release: str) -> bytes:
    from chameleon.netem_calibration import CALIBRATION_CASES, inspect_calibration_qdisc, verify_netem_calibration
    from tools.netem_calibration_probe import MAX_CALIBRATION_NS, observe_case

    deadline_ns = monotonic_ns() + MAX_CALIBRATION_NS
    deadline = deadline_ns / 1_000_000_000
    executable = _tc_identity()
    version = _VERSION_LINE.fullmatch(_run_tc(_VERSION, deadline))
    if version is None or _tc_identity() != executable:
        raise QualificationError("The fixed tc executable or version could not be verified")
    stages = []
    with pin_network_namespace() as namespace, ExitStack() as held:
        descriptors = tuple(_open_tap(held, name) for name in _TAPS)
        _configure_links(deadline)
        links = _observe_topology(namespace, descriptors)

        def recheck() -> None:
            _remaining(deadline)
            if _tc_identity() != executable or _observe_topology(namespace, descriptors) != links:
                raise QualificationError("The calibration topology or tc executable changed during the case")

        sender, receiver = descriptors
        for case in CALIBRATION_CASES:
            recheck()
            # Replacing an existing netem qdisc of the same kind and handle
            # can retain its old counters and change it in place.
            if stages and _run_tc(_DELETE, deadline):
                raise QualificationError("The previous qdisc removal produced unexpected output")
            _replace_qdisc(case.plan, deadline)
            before = _run_tc(_READ, deadline)
            inspect_calibration_qdisc(case, before)
            recheck()
            samples = observe_case(sender, receiver, case, deadline_ns=deadline_ns)
            recheck()
            after = _run_tc(_READ, deadline)
            inspect_calibration_qdisc(case, after)
            recheck()
            stages.append({
                "name": case.name, "qdisc_before": before.decode("ascii"), "qdisc_after": after.decode("ascii"), "samples": samples,
            })
    evidence = json.dumps({
        "schema_version": 1, "scope": "guest-netem-calibration", "kernel_release": kernel_release,
        "tc_version": version[1].decode("ascii"), "stages": stages,
    }, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    verify_netem_calibration(evidence)
    _remaining(deadline)
    return evidence


def main() -> int:
    if sys.platform != "linux" or os.getpid() != 1:
        _report("REFUSED INVOCATION")
        return 2
    try:
        kernel = os.uname()
        if (
            os.getresuid() != (0, 0, 0) or kernel.machine != "x86_64" or len(sys.argv) != 1
            or re.fullmatch(r"[0-9][A-Za-z0-9._+-]{0,127}", kernel.release) is None
        ):
            raise QualificationError("Unsupported invocation")
        _check_guest(marker=_MARKER)
    except (ImportError, OSError, ValueError, QualificationError, LinkTopologyError):
        _park_init("REFUSED GUEST_GUARD", reporter=_report)

    try:
        _report("LOOPBACK_ONLY")
        evidence = _qualify(kernel.release)
        _report("EVIDENCE " + evidence.decode("ascii"))
        _report("PASS")
    except (ImportError, OSError, subprocess.SubprocessError, ValueError, QualificationError, SimulatorNetemError, LinkTopologyError) as exc:
        _report(f"FAIL {type(exc).__name__} {_visible(str(exc))[:100]}")
    finally:
        _poweroff(reporter=_report)


if __name__ == "__main__":
    raise SystemExit(main())
