# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise paired host-link preparation and readback in a zero-NIC guest."""

from contextlib import ExitStack
from dataclasses import asdict
from hashlib import sha256
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
from time import monotonic
from typing import NoReturn

from chameleon.config import MAX_CONFIG_BYTES, decode_json_object
from chameleon.evidence_manifest import canonical_json
from chameleon.host_link_identity import _descend, _open_directory, _read_entry, _require_procfs, pin_network_namespace
from chameleon.link_firewall import MAX_FIREWALL_JSON_BYTES, render_link_firewall
from chameleon.link_upper_state import _require_sysfs
from chameleon.paired_lab_config import load_paired_link
from chameleon.route_netlink import require_loopback_only


_MARKER = b"chameleon.paired_link_qualification=1"
_PREFIX = b"CHAMELEON_PAIRED_LINK_QUALIFICATION_V1 "
_SCOPE = "guest-paired-link-qualification"
_BRIDGE = "chpaired0"
_ANALYSIS_TAP, _SIMULATOR_TAP = "chana0", "chsim0"
_TAPS = (_ANALYSIS_TAP, _SIMULATOR_TAP)
_DEVICES = (_BRIDGE, *_TAPS)
_RECIPE = {
    "schema_version": 1,
    "bridge_name": _BRIDGE,
    "analysis": {
        "domain_uuid": "11111111-1111-4111-8111-111111111111",
        "tap_name": _ANALYSIS_TAP,
        "mac_address": "02:00:00:00:77:01",
        "pci_bus": 1,
    },
    "simulator": {
        "domain_uuid": "22222222-2222-4222-8222-222222222222",
        "tap_name": _SIMULATOR_TAP,
        "mac_address": "02:00:00:00:77:02",
        "pci_bus": 1,
    },
}
_RELEASE_DIR = "/etc/chameleon"
_RELEASE_NAME = "paired-link-kernel.release"
_WORK_DIR = Path("/run/paired-link-qualification")
_RECIPE_PATH = _WORK_DIR / "recipe.json"
_ENROLLMENT_PATH = _WORK_DIR / "enrollment.json"
_FIREWALL_PATH = _WORK_DIR / "firewall.json"
_IP, _TC, _NFT = "/usr/sbin/ip", "/usr/sbin/tc", "/usr/sbin/nft"
_CLI = ("/usr/bin/python3.14", "-I", "-S", "-B", "-m", "chameleon", "paired")
_ENV = {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/bin"}
_OVERALL_SECONDS = 60.0
_COMMAND_SECONDS = 5.0
_CHECK_SECONDS = 45.0
_MAX_REPORT_BYTES = 4096
_DIGEST = re.compile(r"[0-9a-f]{64}")
_RELEASE = re.compile(rb"[0-9][A-Za-z0-9._+-]{0,127}\n")


class QualificationError(RuntimeError):
    """The private guest did not establish the requested qualification."""


def _remaining(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise TimeoutError("Guest qualification deadline elapsed")
    return remaining


def _guest_kernel() -> str:
    kernel = os.uname()
    if (
        os.getresuid() != (0, 0, 0) or os.getresgid() != (0, 0, 0) or kernel.machine != "x86_64"
        or sys.implementation.name != "cpython" or sys.version_info[:2] != (3, 14)
        or not (sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode) or len(sys.argv) != 1
    ):
        raise QualificationError("Unexpected guest invocation")
    with ExitStack() as stack:
        proc = _open_directory(stack, "/proc")
        _require_procfs(proc)
        cmdline = _read_entry(proc, "cmdline", 4096)
        tokens = cmdline.split()
        if (
            not cmdline.endswith(b"\n") or any(byte in cmdline for byte in (b"\0", b'"', b"'", b"\\")) or b"--" in tokens
            or [token for token in tokens if token.startswith(b"chameleon.")] != [_MARKER]
            or any(token == b"ipv6.disable" or token.startswith(b"ipv6.disable=") for token in tokens)
        ):
            raise QualificationError("Unexpected guest boot arguments")

        release_dir = _open_directory(stack, _RELEASE_DIR)
        info = os.stat(_RELEASE_NAME, dir_fd=release_dir, follow_symlinks=False)
        if (
            not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o444
            or (info.st_uid, info.st_gid, info.st_nlink) != (0, 0, 1)
        ):
            raise QualificationError("Missing protected guest kernel release")
        release = _read_entry(release_dir, _RELEASE_NAME, 129)
        if _RELEASE.fullmatch(release) is None or release[:-1].decode("ascii") != kernel.release:
            raise QualificationError("Unexpected guest kernel release")

        sysfs = _open_directory(stack, "/sys")
        _require_sysfs(sysfs)
        net = _descend(stack, sysfs, "devices", "virtual", "net")
        with os.scandir(net) as entries:
            first = next(entries, None)
            if first is None or first.name != "lo" or next(entries, None) is not None:
                raise QualificationError("Unexpected initial guest sysfs inventory")
    return kernel.release


def _run(argv: tuple[str, ...], *, deadline: float, seconds: float = _COMMAND_SECONDS, limit: int = 0) -> bytes:
    end = min(deadline, monotonic() + seconds)
    _remaining(end)
    with selectors.DefaultSelector() as ready:
        process = subprocess.Popen(
            argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            cwd="/", env=_ENV, close_fds=True, start_new_session=True,
        )
        assert process.stdout is not None
        try:
            output = bytearray()
            fd = process.stdout.fileno()
            ready.register(fd, selectors.EVENT_READ)
            while True:
                if not ready.select(_remaining(end)):
                    raise TimeoutError("Guest command output deadline elapsed")
                data = os.read(fd, min(8192, limit + 1 - len(output)))
                if not data:
                    break
                output.extend(data)
                if len(output) > limit:
                    raise QualificationError("Guest command exceeded its output bound")
            if process.wait(timeout=_remaining(end)) != 0:
                raise QualificationError("Guest command did not succeed")
            _remaining(end)
            return bytes(output)
        finally:
            process.stdout.close()
            if process.returncode is None:
                # Before wait reaps the session leader, its PID cannot be reused.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=1.0)


def _set_guest_controls(device: str, controls: tuple[tuple[str, str, bytes], ...], deadline: float) -> None:
    with ExitStack() as stack:
        proc = _open_directory(stack, "/proc")
        _require_procfs(proc)
        for family, setting, value in controls:
            _remaining(deadline)
            parent = _descend(stack, proc, "sys", "net", family, "conf", device)
            descriptor = os.open(setting, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, descriptor)
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode) or info.st_dev != os.fstat(proc).st_dev or info.st_uid != 0
                or os.write(descriptor, value) != len(value)
            ):
                raise QualificationError("Could not set the exact guest link control")


def _configure_link(deadline: float) -> None:
    _run((
        _IP, "link", "add", "name", _BRIDGE, "numtxqueues", "1", "numrxqueues", "1", "type", "bridge",
        "stp_state", "0", "vlan_filtering", "0", "vlan_default_pvid", "0", "group_fwd_mask", "0", "mcast_querier", "0",
    ), deadline=deadline)
    for tap in _TAPS:
        _run((_IP, "tuntap", "add", "dev", tap, "mode", "tap", "user", "0", "vnet_hdr"), deadline=deadline)
        _run((_IP, "link", "set", "dev", tap, "master", _BRIDGE), deadline=deadline)

    proxies = (("ipv4", "proxy_arp", b"0\n"), ("ipv4", "proxy_arp_pvlan", b"0\n"), ("ipv6", "proxy_ndp", b"0\n"))
    _set_guest_controls("all", proxies, deadline)
    for device in _DEVICES:
        _set_guest_controls(device, (("ipv6", "disable_ipv6", b"1\n"), *proxies), deadline)
    for device in _DEVICES:
        _run((_IP, "link", "set", "dev", device, "up"), deadline=deadline)
        _run((_TC, "qdisc", "replace", "dev", device, "root", "handle", "1:", "noqueue"), deadline=deadline)


def _write_new(path: Path, raw: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
        stream.write(raw)


def _stage_inputs(deadline: float) -> tuple[dict[str, object], str, str]:
    _WORK_DIR.mkdir(mode=0o700)
    _write_new(_RECIPE_PATH, canonical_json(_RECIPE) + b"\n")
    raw = _run(
        (*_CLI, "prepare-link", "--recipe", str(_RECIPE_PATH), "--operator-authorized"),
        deadline=deadline, seconds=_CHECK_SECONDS, limit=MAX_CONFIG_BYTES,
    )
    enrollment = decode_json_object(raw)
    _write_new(_ENROLLMENT_PATH, raw)
    topology, _ = load_paired_link(_ENROLLMENT_PATH)
    if (
        topology.link.bridge.name != _BRIDGE or asdict(topology.link.analysis) != _RECIPE["analysis"]
        or asdict(topology.link.simulator) != _RECIPE["simulator"]
    ):
        raise QualificationError("The prepared enrollment differs from the fixed guest recipe")

    render = (*_CLI, "render-link", "--enrollment", str(_ENROLLMENT_PATH), "--format")
    policy = decode_json_object(_run((*render, "image-policy"), deadline=deadline, limit=MAX_CONFIG_BYTES))
    if policy != asdict(topology.link):
        raise QualificationError("The rendered image policy differs from enrollment")
    raw_firewall = _run((*render, "nftables"), deadline=deadline, limit=MAX_FIREWALL_JSON_BYTES)
    firewall = render_link_firewall(topology.link)
    if decode_json_object(raw_firewall) != decode_json_object(firewall):
        raise QualificationError("The rendered firewall differs from the enrolled policy")
    _write_new(_FIREWALL_PATH, raw_firewall)
    return enrollment, topology.link.sha256, sha256(firewall).hexdigest()


def _inspect_link(link_sha256: str, deadline: float) -> dict[str, object]:
    _run((_NFT, "--check", "--json", "--file", str(_FIREWALL_PATH)), deadline=deadline)
    _run((_NFT, "--json", "--file", str(_FIREWALL_PATH)), deadline=deadline)
    raw = _run(
        (*_CLI, "check-link", "--enrollment", str(_ENROLLMENT_PATH), "--operator-authorized"),
        deadline=deadline, seconds=_CHECK_SECONDS, limit=MAX_CONFIG_BYTES,
    )
    checked = decode_json_object(raw)
    observation = checked.get("link_observation_sha256")
    if (
        checked.keys() != {"ok", "scope", "link_policy_sha256", "link_observation_sha256", "live_containment_verified"}
        or checked["ok"] is not True or checked["scope"] != "paired-host-link"
        or checked["link_policy_sha256"] != link_sha256 or checked["live_containment_verified"] is not False
        or type(observation) is not str or _DIGEST.fullmatch(observation) is None
    ):
        raise QualificationError("The checked link report differs from its required scope")
    return checked


def _emit(document: bytes) -> None:
    sys.stdout.buffer.write(_PREFIX + document + b"\n")
    sys.stdout.buffer.flush()


def _park() -> NoReturn:
    # The host enforces shutdown independently. Never exit PID 1 to a kernel panic.
    while True:
        signal.pause()


def _poweroff() -> NoReturn:
    try:
        subprocess.run(
            ("/bin/busybox", "poweroff", "-f"), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, env=_ENV, cwd="/", close_fds=True, timeout=2.0,
        )
    except (OSError, subprocess.SubprocessError):
        pass
    _park()


def main() -> int:
    if sys.platform != "linux" or os.getpid() != 1:
        return 2
    deadline = monotonic() + _OVERALL_SECONDS
    try:
        release = _guest_kernel()
    except (OSError, ValueError, RuntimeError):
        _emit(b"FAIL GUEST_GUARD")
        # A failed guest guard gives no authority to power down the current OS.
        _park()
    stage = "INITIAL_LINK"
    try:
        with pin_network_namespace() as pinned:
            require_loopback_only(deadline=deadline)
            pinned.recheck()
            stage = "LINK_SETUP"
            _configure_link(deadline)
            stage = "PREPARE_RENDER"
            enrollment, link_sha256, firewall_sha256 = _stage_inputs(deadline)
            stage = "CHECK_LINK"
            checked = _inspect_link(link_sha256, deadline)
            pinned.recheck()
        stage = "REPORT"
        document = canonical_json({
            "schema_version": 1, "scope": _SCOPE, "kernel_release": release,
            "enrollment": enrollment, "rendered_firewall_sha256": firewall_sha256, "link_check": checked,
        })
        if len(document) > _MAX_REPORT_BYTES:
            raise QualificationError("Guest receipt exceeds its output bound")
        _remaining(deadline)
        _emit(document)
    except (OSError, subprocess.SubprocessError, ValueError, RuntimeError):
        _emit(b"FAIL " + stage.encode("ascii"))
    finally:
        _poweroff()


if __name__ == "__main__":
    raise SystemExit(main())
