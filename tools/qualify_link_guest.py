# SPDX-License-Identifier: GPL-3.0-or-later
"""Qualify the fixed firewall in an externally verified zero-NIC guest.

The reviewed initramfs wrapper mounts procfs, sysfs and devtmpfs and execs
isolated Python as PID 1 with console stdout. Stage the reviewed chameleon
package, iproute2, nft and BusyBox in the guest image. The guest kernel must
provide TUN, bridge, nftables and Netfilter hook observation. Use the boot markers
chameleon.link_qualification=1 and ipv6.disable=1. The caller enforces a
guest lifetime limit and verifies shutdown independently.

The reported results cover these two guest-owned TAPs and fixed controls.
Their scope is native firewall qualification inside the disposable guest.
"""

from __future__ import annotations

from base64 import b64encode
from collections.abc import Callable
import os
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
from contextlib import ExitStack
from dataclasses import dataclass
from typing import TYPE_CHECKING, BinaryIO, NoReturn

if TYPE_CHECKING:
    from chameleon.host_link_identity import PinnedNetworkNamespace
    from chameleon.link_hook_inventory import LinkHookInventoryFacts
    from chameleon.link_topology import LinkTopologyPolicy


_IP = "/usr/sbin/ip"
_NFT = "/usr/sbin/nft"
_BUSYBOX = "/bin/busybox"
_ENV = {"LANG": "C", "LC_ALL": "C"}
_HOST_TAP_MACS = ("02:00:00:00:77:02", "02:00:00:00:77:03")
_TUNSETIFF = 0x400454CA  # Linux x86-64 _IOW('T', 202, int).
_IFF_TAP = 0x0002
_IFF_NO_PI = 0x1000
_IFF_TUN_EXCL = 0x8000
_IFREQ = struct.Struct("=16sH22x")
_COMMAND_TIMEOUT = 3.0
_DELIVERY_SECONDS = 1.0
# Reserve room for the initial 48 KiB listing in base64, markers and final status
# in the 128 KiB console. Each of the eighteen controls emits two payloads.
_MAX_CONTROL_BYTES = 3000


class QualificationError(RuntimeError):
    """A required guest observation or control was unavailable."""


def _report(status: str) -> None:
    print(f"CHAMELEON_LINK_QUALIFICATION_V4 {status}", flush=True)


def _configure_frame_console(fd: int) -> None:
    import fcntl
    import termios

    info = os.fstat(fd)
    if (
        not stat.S_ISCHR(info.st_mode) or (os.major(info.st_rdev), os.minor(info.st_rdev)) != (4, 64)
        or fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_WRONLY
    ):
        raise QualificationError("The fixture requires output-only ttyS0")
    try:
        attrs = termios.tcgetattr(fd)
        attrs[0] &= ~(termios.IXON | termios.IXOFF | termios.IXANY)
        attrs[1] &= ~termios.OPOST
        attrs[2] &= ~(termios.CRTSCTS | termios.CSIZE | termios.PARENB | termios.CSTOPB)
        attrs[2] |= termios.CLOCAL | termios.CS8
        attrs[3] &= ~(termios.ECHO | termios.ECHONL)
        attrs[4] = attrs[5] = termios.B115200
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        if termios.tcgetattr(fd)[5] != termios.B115200:
            raise QualificationError("The fixture requires a 115200 baud console")
    except termios.error as exc:
        raise QualificationError("Could not configure the fixture console") from exc


def _report_shutdown(status: str) -> None:
    import termios

    _report(status)
    try:
        # The provider's external deadline also bounds a stalled UART.
        termios.tcdrain(sys.stdout.fileno())
    except (OSError, termios.error):
        _report("FAIL CONSOLE_DRAIN")


def _report_listing(listing: bytes) -> None:
    from chameleon.link_control_evidence import LISTING_CHUNK_BYTES, MAX_LISTING_BYTES

    if not 0 < len(listing) <= MAX_LISTING_BYTES:
        raise QualificationError("The guest firewall listing exceeds the console evidence budget")
    _report(f"RULESET_SIZE {len(listing)}")
    for offset in range(0, len(listing), LISTING_CHUNK_BYTES):
        chunk = b64encode(listing[offset:offset + LISTING_CHUNK_BYTES]).decode("ascii")
        _report(f"RULESET_BYTES {offset} {chunk}")


def _visible(message: str) -> str:
    return "".join(character if character.isascii() and character.isprintable() else "?" for character in message)


def _check_guest(marker: bytes = b"chameleon.link_qualification=1") -> None:
    from chameleon.host_link_identity import _read_entry, _require_procfs

    proc = os.open("/proc", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        _require_procfs(proc)
        tokens = _read_entry(proc, "cmdline", 4096).split()
    finally:
        os.close(proc)
    if b"--" in tokens or [token for token in tokens if token.startswith(b"chameleon.")] != [marker]:
        raise QualificationError("Unexpected qualification boot arguments")
    for expected in (marker, b"ipv6.disable=1"):
        key = expected.partition(b"=")[0] + b"="
        if [token for token in tokens if token.startswith(key)] != [expected]:
            raise QualificationError("Missing or ambiguous boot marker")
    if socket.if_nameindex() != [(1, "lo")] or os.listdir("/sys/class/net") != ["lo"]:
        raise QualificationError("The initial guest topology differs from loopback only")


def _run(argv: tuple[str, ...]) -> None:
    subprocess.run(
        argv, stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env=_ENV, cwd="/", close_fds=True, timeout=_COMMAND_TIMEOUT, check=True,
    )


def _list_ruleset(limit: int) -> bytes:
    status, data = _read_nft(("-j", "-a", "list", "ruleset"), limit)
    if status != 0:
        raise QualificationError("Ruleset listing failed")
    return data


def _load_ruleset(rendered: bytes) -> None:
    with os.fdopen(os.memfd_create("qualification-ruleset", os.MFD_CLOEXEC), "w+b") as source:
        source.write(rendered)
        source.seek(0)
        status, errors = _read_nft(("-j", "-f", "-"), 32 * 1024, source=source, capture_errors=True)
    if status != 0:
        for line in errors.decode("utf-8", "replace").splitlines()[:8]:
            _report(f"RULESET_DIAGNOSTIC {_visible(line)[:144]}")
        raise QualificationError("Ruleset load failed")


def _read_nft(
    arguments: tuple[str, ...], limit: int, *, source: BinaryIO | int = subprocess.DEVNULL, capture_errors: bool = False,
) -> tuple[int, bytes]:
    deadline = time.monotonic() + _COMMAND_TIMEOUT
    process = subprocess.Popen(
        (_NFT, *arguments), stdin=source,
        stdout=subprocess.DEVNULL if capture_errors else subprocess.PIPE,
        stderr=subprocess.PIPE if capture_errors else subprocess.DEVNULL,
        env=_ENV, cwd="/", close_fds=True,
    )
    stream = process.stderr if capture_errors else process.stdout
    try:
        if stream is None:
            raise QualificationError("Missing nft output pipe")
        data = bytearray()
        fd = stream.fileno()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
                raise QualificationError("nft output exceeded its deadline")
            chunk = os.read(fd, min(65536, limit + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > limit:
                raise QualificationError("nft output exceeded its byte limit")
        return process.wait(timeout=max(0, deadline - time.monotonic())), bytes(data)
    finally:
        if stream is not None:
            stream.close()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=1.0)


def _open_tap(stack: ExitStack, name: str) -> int:
    import fcntl

    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if not stat.S_ISCHR(info.st_mode) or (os.major(info.st_rdev), os.minor(info.st_rdev)) != (10, 200):
        raise QualificationError("The guest TUN character device differs from the reviewed node")
    encoded = name.encode("ascii")
    request = _IFREQ.pack(encoded, _IFF_TAP | _IFF_NO_PI | _IFF_TUN_EXCL)
    reply = fcntl.ioctl(fd, _TUNSETIFF, request)
    if reply[:16].rstrip(b"\0") != encoded:
        raise QualificationError("The kernel assigned a different TAP name")
    return fd


def _tap_counts(indices: tuple[int, int], bridge: int) -> dict[str, dict[str, int]]:
    from dataclasses import asdict
    from chameleon.link_control_evidence import FRAME_TAPS
    from chameleon.route_netlink import inspect_link_counters

    counts = {}
    for role, index, tap in zip(("analysis", "simulator"), indices, FRAME_TAPS, strict=True):
        link, counters = inspect_link_counters(index, expected_name=tap)
        if (
            not link.admin_up or link.master_ifindex != bridge or link.kind != "tun" or link.tun_mode != "tap"
            or link.persistent is not False or link.tun_packet_info is not False or link.xdp_attached is not False
        ):
            raise QualificationError("The dedicated guest TAP settings changed during the controls")
        counts[role] = asdict(counters)
    return counts


@dataclass(frozen=True, slots=True)
class _FirewallReader:
    """Bind every listing and hook dump to one namespace and ruleset generation."""

    policy: LinkTopologyPolicy
    namespace: PinnedNetworkNamespace
    generation: int

    def check_generation(self) -> None:
        from chameleon.nftables_generation import read_nftables_generation

        observed = read_nftables_generation(self.policy, namespace=self.namespace, operator_authorized=True)
        if observed != self.generation:
            raise QualificationError("The guest firewall generation changed during the controls")

    def read(self) -> bytes:
        from chameleon.link_control_evidence import MAX_LISTING_BYTES

        self.check_generation()
        listing = _list_ruleset(MAX_LISTING_BYTES)
        self.check_generation()
        return listing


def _exercise_controls(taps: tuple[int, int], reader: _FirewallReader, listing: bytes) -> bytes:
    from chameleon.evidence_manifest import canonical_json
    from chameleon.link_control_evidence import QUIET_WINDOW_NS, link_controls, verify_link_control
    from chameleon.link_drop_evidence import MAX_FRAME_INTERVAL_NS, record_drop_sample

    bridge = reader.policy.link.bridge.ifindex
    indices = (reader.policy.analysis_ifindex, reader.policy.simulator_ifindex)
    deadline = time.monotonic_ns() + MAX_FRAME_INTERVAL_NS
    previous = None
    for index, direction in enumerate(("analysis", "simulator")):
        sender, receiver = taps[index], taps[1 - index]
        for control in link_controls(direction):
            before = _tap_counts(indices, bridge)
            reader.check_generation()
            if select.select(taps, [], [], 0)[0]:
                raise QualificationError("A guest TAP already has a queued frame")
            start = time.monotonic_ns()
            if start >= deadline:
                raise QualificationError("The guest frame controls exceeded their deadline")
            if os.write(sender, control.frame) != len(control.frame):
                raise QualificationError("Incomplete guest TAP frame write")
            sent = time.monotonic_ns()
            timeout = _DELIVERY_SECONDS if control.allowed else QUIET_WINDOW_NS / 1_000_000_000
            ready = select.select(taps, [], [], timeout)[0]
            if ready != ([receiver] if control.allowed else []):
                raise QualificationError("The guest TAP delivery differs from the fixed frame control")
            received = os.read(receiver, 2048).hex() if ready else None
            end = time.monotonic_ns()
            after = _tap_counts(indices, bridge)
            if select.select(taps, [], [], 0)[0]:
                raise QualificationError("Unexpected trailing guest TAP traffic")
            payload = canonical_json({
                "direction": direction, "control": control.name, "sent": control.frame.hex(), "received": received,
                "before_ns": start, "sent_ns": sent, "after_ns": end, "before": before, "after": after,
                "analysis_ifindex": indices[0], "simulator_ifindex": indices[1], "bridge_ifindex": bridge,
            })
            previous = verify_link_control(payload, direction, control, previous)
            current = reader.read()
            drops = record_drop_sample(reader.policy.link, listing, current, reader.generation, direction, control)
            if len(payload) + len(drops) > _MAX_CONTROL_BYTES:
                raise QualificationError("The guest frame and drop records exceed the console budget")
            if time.monotonic_ns() > deadline:
                raise QualificationError("The guest frame controls exceeded their deadline")
            _report("FRAME " + payload.decode("ascii"))
            _report("DROPS " + drops.decode("ascii"))
            listing = current
        _report(("ANALYSIS_TO_SIMULATOR_PASS", "SIMULATOR_TO_ANALYSIS_PASS")[index])
    return listing


def _inspect_hooks(reader: _FirewallReader, listing: bytes) -> LinkHookInventoryFacts:
    from chameleon.link_hook_inventory import inspect_link_hook_inventory
    from chameleon.netfilter_hook_reader import read_link_hook_inventory

    interfaces = dict(socket.if_nameindex())
    reader.check_generation()
    observation = read_link_hook_inventory(reader.policy, namespace=reader.namespace, operator_authorized=True)
    facts = inspect_link_hook_inventory(reader.policy, observation=observation)
    if reader.read() != listing or dict(socket.if_nameindex()) != interfaces:
        raise QualificationError("The enrolled guest link or ruleset changed during inspection")
    expected = {**dict(facts.enrolled_devices), "lo": 1}
    if {name: index for index, name in interfaces.items()} != expected:
        raise QualificationError("The guest bridge and TAP indices differ from the checked hook inventory")
    return facts


def _checked_transfers(taps: tuple[int, int], reader: _FirewallReader, listing: bytes) -> None:
    initial = _inspect_hooks(reader, listing)
    _report(f"GENERATION {reader.generation}")
    _report(f"HOOKS_READY {initial.query_count} {initial.matched_registrations}")
    last_listing = _exercise_controls(taps, reader, listing)
    final = _inspect_hooks(reader, last_listing)
    if final != initial:
        raise QualificationError("The namespace, TAP identities or firewall observations changed across the controls")
    _report(f"HOOKS_MATCHED {final.query_count} {final.matched_registrations}")
    _report(f"GENERATION_MATCHED {reader.generation}")


def _qualify() -> None:
    from chameleon.host_link_identity import pin_network_namespace
    from chameleon.link_control_evidence import (
        BRIDGE_MAC, FRAME_BRIDGE as _BRIDGE, FRAME_TAPS as _TAPS, bridge_frame_policy,
    )
    from chameleon.link_drop_counters import render_counted_firewall
    from chameleon.link_drop_evidence import require_initial_listing
    from chameleon.link_firewall import MAX_FIREWALL_JSON_BYTES
    from chameleon.link_topology import LinkTopologyPolicy
    from chameleon.nftables_generation import read_nftables_generation

    stage = "LINK_SETUP"
    try:
        with ExitStack() as stack:
            taps = tuple(_open_tap(stack, name) for name in _TAPS)
            _run((_IP, "link", "add", "name", _BRIDGE, "address", BRIDGE_MAC,
                  "type", "bridge", "stp_state", "0", "vlan_filtering", "0"))
            for tap, mac in zip(_TAPS, _HOST_TAP_MACS, strict=True):
                _run((_IP, "link", "set", "dev", tap, "address", mac, "master", _BRIDGE))
            policy = bridge_frame_policy(socket.if_nametoindex(_BRIDGE))

            stage = "RULESET_LOAD"
            rendered = render_counted_firewall(policy)
            if not 0 < len(rendered) <= MAX_FIREWALL_JSON_BYTES:
                raise QualificationError("Rendered policy exceeds its byte limits")
            _load_ruleset(rendered)
            stage = "RULESET_INSPECT"
            namespace = stack.enter_context(pin_network_namespace())
            topology = LinkTopologyPolicy(
                link=policy, namespace=namespace.identity,
                analysis_ifindex=socket.if_nametoindex(policy.analysis.tap_name),
                simulator_ifindex=socket.if_nametoindex(policy.simulator.tap_name),
            )
            generation = read_nftables_generation(topology, namespace=namespace, operator_authorized=True)
            reader = _FirewallReader(topology, namespace, generation)
            listing = reader.read()
            _report_listing(listing)
            firewall = require_initial_listing(policy, listing)
            _report(f"RULESET_MATCHED {firewall.ruleset_sha256}")

            stage = "LINK_ACTIVATION"
            for name in (_BRIDGE, *_TAPS):
                _run((_IP, "link", "set", "dev", name, "up"))
            if {name for _, name in socket.if_nameindex()} != {"lo", _BRIDGE, *_TAPS}:
                raise QualificationError("The active topology includes an unexpected interface")
            if set(os.listdir(f"/sys/class/net/{_BRIDGE}/brif")) != set(_TAPS):
                raise QualificationError("The bridge membership differs from the owned TAP pair")

            stage = "FRAME_CONTROLS"
            _checked_transfers(taps, reader, listing)
    except (OSError, subprocess.SubprocessError, ValueError, QualificationError) as exc:
        _report(f"FAIL {stage} {type(exc).__name__} {_visible(str(exc))[:100]}")
    else:
        _report("PASS")


def _park_init(status: str, *, reporter: Callable[[str], None] = _report) -> NoReturn:
    # Keep PID 1 alive for the caller's external timeout if shutdown is
    # unauthorized or unavailable. Exiting PID 1 causes a kernel panic.
    try:
        reporter(status)
    finally:
        while True:
            signal.pause()


def _poweroff(*, reporter: Callable[[str], None] = _report) -> NoReturn:
    try:
        reporter("POWEROFF")
    finally:
        try:
            _run((_BUSYBOX, "poweroff", "-f"))
        finally:
            _park_init("FAIL POWEROFF", reporter=reporter)


def main() -> int:
    if sys.platform != "linux" or os.getpid() != 1:
        _report("REFUSED INVOCATION")
        return 2
    try:
        if (
            os.getresuid() != (0, 0, 0) or os.getresgid() != (0, 0, 0)
            or os.uname().machine != "x86_64" or len(sys.argv) != 1
            or sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 14)
            or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode)
        ):
            raise QualificationError("Unsupported invocation")
        _check_guest()
        _configure_frame_console(sys.stdout.fileno())
    except (ImportError, OSError, ValueError, QualificationError):
        _park_init("REFUSED GUEST_GUARD")

    try:
        _report("LOOPBACK_ONLY")
        _qualify()
    except ImportError:
        _report("FAIL RUNTIME")
    finally:
        _poweroff(reporter=_report_shutdown)


if __name__ == "__main__":
    raise SystemExit(main())
