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
import ipaddress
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
from typing import BinaryIO, NoReturn


_IP = "/usr/sbin/ip"
_NFT = "/usr/sbin/nft"
_BUSYBOX = "/bin/busybox"
_ENV = {"LANG": "C", "LC_ALL": "C"}
_BRIDGE = "chqualbr0"
_TAPS = ("chqualta0", "chqualtb0")
_HOST_TAP_MACS = ("02:00:00:00:77:02", "02:00:00:00:77:03")
_FRAME_MACS = ("02:00:00:00:78:01", "02:00:00:00:78:02")
_DOMAIN_UUIDS = ("00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002")
_TUNSETIFF = 0x400454CA  # Linux x86-64 _IOW('T', 202, int).
_IFF_TAP = 0x0002
_IFF_NO_PI = 0x1000
_IFF_TUN_EXCL = 0x8000
_IFREQ = struct.Struct("=16sH22x")
_COMMAND_TIMEOUT = 3.0
_BLOCK_SECONDS = 0.4
_DELIVERY_SECONDS = 1.0
_RULESET_EVIDENCE_LIMIT = 48 * 1024


class QualificationError(RuntimeError):
    """A required guest observation or control was unavailable."""


def _report(status: str) -> None:
    print(f"CHAMELEON_LINK_QUALIFICATION_V1 {status}", flush=True)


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
    if b"--" in tokens:
        raise QualificationError("Unexpected init argument separator")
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


def _ethernet(source: bytes, peer: bytes, ether_type: int, payload: bytes) -> bytes:
    return (peer + source + struct.pack("!H", ether_type) + payload).ljust(60, b"\0")


def _ipv4(source: bytes, peer: bytes) -> bytes:
    payload = b"CHAMELEON FIXED LINK IPV4 CONTROL"
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, 253, 0, source, peer)
    total = sum(struct.unpack("!10H", header))
    total = (total & 0xFFFF) + (total >> 16)
    checksum = ~(total + (total >> 16)) & 0xFFFF
    return header[:10] + struct.pack("!H", checksum) + header[12:] + payload


def _check_frame(sender: int, receiver: int, frame: bytes, *, allow: bool) -> None:
    if os.write(sender, frame) != len(frame):
        raise QualificationError("Incomplete guest TAP frame write")
    timeout = _DELIVERY_SECONDS if allow else _BLOCK_SECONDS
    if not select.select([receiver], [], [], timeout)[0]:
        if allow:
            raise QualificationError("Expected control frame was unavailable")
        return
    observed = os.read(receiver, 2048)
    if not allow or observed != frame:
        raise QualificationError("Unexpected frame was observed on the peer TAP")


def _exercise_direction(sender: int, receiver: int, source: tuple[bytes, bytes], peer: tuple[bytes, bytes]) -> None:
    source_mac, source_ip = source
    peer_mac, peer_ip = peer
    ipv4 = _ipv4(source_ip, peer_ip)
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, source_mac, source_ip, b"\0" * 6, peer_ip)
    ipv6 = struct.pack(
        "!IHBB16s16s", 6 << 28, 0, 59, 64, ipaddress.IPv6Address("2001:db8::1").packed,
        ipaddress.IPv6Address("2001:db8::2").packed,
    )
    allowed_ipv4 = _ethernet(source_mac, peer_mac, 0x0800, ipv4)
    _check_frame(sender, receiver, _ethernet(source_mac, b"\xff" * 6, 0x0806, arp), allow=True)
    _check_frame(sender, receiver, allowed_ipv4, allow=True)
    _check_frame(sender, receiver, _ethernet(bytes.fromhex("020000007803"), peer_mac, 0x0800, ipv4), allow=False)
    _check_frame(sender, receiver, _ethernet(source_mac, peer_mac, 0x86DD, ipv6), allow=False)
    _check_frame(sender, receiver, allowed_ipv4, allow=True)


def _inspect_hooks(link, ruleset_sha256: str) -> None:
    from chameleon.host_link_identity import pin_network_namespace
    from chameleon.link_firewall import MAX_FIREWALL_JSON_BYTES, inspect_link_firewall
    from chameleon.link_hook_inventory import inspect_link_hook_inventory
    from chameleon.link_topology import LinkTopologyPolicy
    from chameleon.netfilter_hook_reader import read_link_hook_inventory

    with pin_network_namespace() as namespace:
        interfaces = dict(socket.if_nameindex())
        policy = LinkTopologyPolicy(
            link=link, namespace=namespace.identity,
            analysis_ifindex=socket.if_nametoindex(_TAPS[0]), simulator_ifindex=socket.if_nametoindex(_TAPS[1]),
        )
        observation = read_link_hook_inventory(policy, namespace=namespace, operator_authorized=True)
        facts = inspect_link_hook_inventory(policy, observation=observation)
        after = inspect_link_firewall(link, ruleset_json=_list_ruleset(MAX_FIREWALL_JSON_BYTES))
        namespace.recheck()
        if dict(socket.if_nameindex()) != interfaces or after.ruleset_sha256 != ruleset_sha256:
            raise QualificationError("The enrolled guest link or ruleset changed during inspection")
        _report(f"HOOKS_MATCHED {facts.query_count} {facts.matched_registrations}")


def _qualify() -> None:
    from chameleon.link_firewall import (
        ANALYSIS_ADDRESS, MAX_FIREWALL_JSON_BYTES, LinkFirewallError, inspect_link_firewall, render_link_firewall,
    )
    from chameleon.simulation import SIMULATOR_ADDRESS
    from chameleon.simulator_link import LinkBridge, LinkEndpoint, SimulatorLinkPolicy

    stage = "LINK_SETUP"
    try:
        with ExitStack() as stack:
            taps = tuple(_open_tap(stack, name) for name in _TAPS)
            _run((_IP, "link", "add", "name", _BRIDGE, "address", "02:00:00:00:77:01",
                  "type", "bridge", "stp_state", "0", "vlan_filtering", "0"))
            for tap, mac in zip(_TAPS, _HOST_TAP_MACS, strict=True):
                _run((_IP, "link", "set", "dev", tap, "address", mac, "master", _BRIDGE))
            analysis, simulator = (
                LinkEndpoint(uuid, tap, mac, pci_bus=1)
                for uuid, tap, mac in zip(_DOMAIN_UUIDS, _TAPS, _FRAME_MACS, strict=True)
            )
            policy = SimulatorLinkPolicy(analysis, simulator, LinkBridge(_BRIDGE, socket.if_nametoindex(_BRIDGE)))

            stage = "RULESET_LOAD"
            rendered = render_link_firewall(policy)
            if not 0 < len(rendered) <= MAX_FIREWALL_JSON_BYTES:
                raise QualificationError("Rendered policy exceeds its byte limits")
            _load_ruleset(rendered)
            stage = "RULESET_INSPECT"
            listing = _list_ruleset(MAX_FIREWALL_JSON_BYTES)
            try:
                firewall = inspect_link_firewall(policy, ruleset_json=listing)
            except LinkFirewallError:
                if len(listing) <= _RULESET_EVIDENCE_LIMIT:
                    for offset in range(0, len(listing), 1920):
                        chunk = b64encode(listing[offset:offset + 1920]).decode("ascii")
                        _report(f"RULESET_BYTES {offset} {chunk}")
                raise
            _report(f"RULESET_MATCHED {firewall.ruleset_sha256}")

            stage = "LINK_ACTIVATION"
            for name in (_BRIDGE, *_TAPS):
                _run((_IP, "link", "set", "dev", name, "up"))
            if {name for _, name in socket.if_nameindex()} != {"lo", _BRIDGE, *_TAPS}:
                raise QualificationError("The active topology includes an unexpected interface")
            if set(os.listdir(f"/sys/class/net/{_BRIDGE}/brif")) != set(_TAPS):
                raise QualificationError("The bridge membership differs from the owned TAP pair")

            stage = "FRAME_CONTROLS"
            endpoints = [
                (bytes.fromhex(mac.replace(":", "")), ipaddress.IPv4Address(ip).packed)
                for mac, ip in zip(_FRAME_MACS, (ANALYSIS_ADDRESS, SIMULATOR_ADDRESS), strict=True)
            ]
            _exercise_direction(taps[0], taps[1], endpoints[0], endpoints[1])
            _report("ANALYSIS_TO_SIMULATOR_PASS")
            _exercise_direction(taps[1], taps[0], endpoints[1], endpoints[0])
            _report("SIMULATOR_TO_ANALYSIS_PASS")

            stage = "HOOK_INVENTORY"
            _inspect_hooks(policy, firewall.ruleset_sha256)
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
        if os.geteuid() != 0 or os.uname().machine != "x86_64" or len(sys.argv) != 1:
            raise QualificationError("Unsupported invocation")
        _check_guest()
    except (ImportError, OSError, ValueError, QualificationError):
        _park_init("REFUSED GUEST_GUARD")

    try:
        _report("LOOPBACK_ONLY")
        _qualify()
    except ImportError:
        _report("FAIL RUNTIME")
    finally:
        _poweroff()


if __name__ == "__main__":
    raise SystemExit(main())
